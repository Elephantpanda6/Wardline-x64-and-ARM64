use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Maximum number of concurrent IPC client sessions served in parallel.
/// Matches `nMaxInstances = 16` in the Zig hardened named pipe constructor.
pub const MAX_CONCURRENT_IPC_CLIENTS: usize = 16;

const CLIENT_IO_DEADLINE: Duration = Duration::from_secs(30);
const MAX_REQUESTS_PER_CONNECTION: usize = 256;
const MAX_CONNECTION_DURATION: Duration = Duration::from_secs(120);
const DEFAULT_CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(120);
const FRAME_READ_CHUNK_BYTES: usize = 64 * 1024;

static SHUTDOWN_HANDLER_LOCK: Mutex<()> = Mutex::new(());
static SHUTDOWN_HANDLER_INSTALLED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_SIGNALED: AtomicBool = AtomicBool::new(false);

struct ActiveClientGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveClientGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_reserve_client_slot(
    active: &AtomicUsize,
    max_clients: usize,
) -> Option<ActiveClientGuard<'_>> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= max_clients {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ActiveClientGuard(active)),
            Err(observed) => cur = observed,
        }
    }
}

fn should_stop(stop: &AtomicBool) -> bool {
    if stop.load(Ordering::Acquire) {
        return true;
    }
    if SHUTDOWN_HANDLER_INSTALLED.load(Ordering::Acquire)
        && SHUTDOWN_SIGNALED.load(Ordering::Acquire)
    {
        stop.store(true, Ordering::Release);
        return true;
    }
    false
}

/// Returns whether a process shutdown signal has been observed after
/// [`install_shutdown_handler`] was registered.
pub fn shutdown_signal_received() -> bool {
    SHUTDOWN_HANDLER_INSTALLED.load(Ordering::Acquire) && SHUTDOWN_SIGNALED.load(Ordering::Acquire)
}

/// Installs an async-signal-safe OS shutdown handler (`SIGINT`/`SIGTERM` on Unix,
/// `SetConsoleCtrlHandler` on Windows) so IPC server loops exit cleanly and run RAII
/// cleanup guards.
pub fn install_shutdown_handler(stop: Arc<AtomicBool>) -> io::Result<()> {
    let _guard = SHUTDOWN_HANDLER_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !SHUTDOWN_HANDLER_INSTALLED.load(Ordering::Acquire) {
        impl_ipc::install_os_shutdown_handler()?;
        SHUTDOWN_HANDLER_INSTALLED.store(true, Ordering::Release);
    }
    if SHUTDOWN_SIGNALED.load(Ordering::Acquire) {
        stop.store(true, Ordering::Release);
    }
    Ok(())
}

#[cfg(windows)]
mod impl_ipc {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, BOOL, ERROR_BROKEN_PIPE, ERROR_IO_INCOMPLETE,
        ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NOT_FOUND, ERROR_NO_DATA, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
        HLOCAL, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Console::{
        SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
        CTRL_SHUTDOWN_EVENT,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
    };
    use windows_sys::Win32::System::IO::{CancelIo, CancelIoEx, GetOverlappedResult, OVERLAPPED};

    use super::{
        should_stop, try_reserve_client_slot, CLIENT_IO_DEADLINE, DEFAULT_CLIENT_CONNECT_TIMEOUT,
        DEFAULT_CLIENT_IO_TIMEOUT, FRAME_READ_CHUNK_BYTES, MAX_CONCURRENT_IPC_CLIENTS,
        MAX_CONNECTION_DURATION, MAX_REQUESTS_PER_CONNECTION, SHUTDOWN_SIGNALED,
    };

    #[derive(Clone, Copy)]
    enum PipeEnd {
        Server,
        Client,
    }

    unsafe extern "system" fn win_console_ctrl_handler(ctrl_type: u32) -> BOOL {
        if matches!(
            ctrl_type,
            CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT
        ) {
            SHUTDOWN_SIGNALED.store(true, Ordering::Release);
            return 1;
        }
        0
    }

    pub(super) fn install_os_shutdown_handler() -> io::Result<()> {
        let ok = unsafe { SetConsoleCtrlHandler(Some(win_console_ctrl_handler), 1) };
        if ok == 0 {
            return Err(io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32
            ));
        }
        Ok(())
    }

    pub(super) struct OwnedWinHandle(pub(super) HANDLE);

    // SAFETY: Win32 kernel HANDLEs are process-wide (not thread-affine). `OwnedWinHandle`
    // enforces unique ownership, and all overlapped operations are cancelled and drained
    // before any handle transfer or close.
    unsafe impl Send for OwnedWinHandle {}

    impl Drop for OwnedWinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct OwnedLocalSd(PSECURITY_DESCRIPTOR);

    impl Drop for OwnedLocalSd {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    struct WakeEvent(OwnedWinHandle);

    // SAFETY: Win32 `SetEvent` / `ResetEvent` on a manual-reset event HANDLE are thread-safe
    // and the event HANDLE remains valid for the lifetime of `Arc<WakeEvent>`.
    unsafe impl Send for WakeEvent {}
    unsafe impl Sync for WakeEvent {}

    impl WakeEvent {
        fn new() -> io::Result<Self> {
            Ok(Self(new_manual_event()?))
        }

        fn raw(&self) -> HANDLE {
            (self.0).0
        }

        fn signal(&self) {
            unsafe {
                let _ = SetEvent((self.0).0);
            }
        }

        fn reset(&self) {
            unsafe {
                let _ = ResetEvent((self.0).0);
            }
        }
    }

    struct RecycledPipeHandle {
        pipe: Option<OwnedWinHandle>,
        return_tx: mpsc::Sender<OwnedWinHandle>,
        wake_event: Arc<WakeEvent>,
    }

    impl Drop for RecycledPipeHandle {
        fn drop(&mut self) {
            if let Some(pipe) = self.pipe.take() {
                unsafe {
                    let _ = CancelIoEx(pipe.0, std::ptr::null());
                    let _ = DisconnectNamedPipe(pipe.0);
                }
                // Return the disconnected handle to the server pool without closing it so >= 1
                // kernel pipe handle stays open for the entire server lifetime. Signal the accept
                // loop immediately so the returned handle is re-armed for ConnectNamedPipe.
                let _ = self.return_tx.send(pipe);
                self.wake_event.signal();
            }
        }
    }

    struct ArmedPipeListener {
        pipe: Option<OwnedWinHandle>,
        event: OwnedWinHandle,
        // Heap-pinned OVERLAPPED so moving ArmedPipeListener inside Vec never moves the
        // address held by the kernel during a pending ConnectNamedPipe IRP.
        ov: Box<OVERLAPPED>,
        pending: bool,
    }

    impl Drop for ArmedPipeListener {
        fn drop(&mut self) {
            if self.pending {
                if let Some(ref pipe) = self.pipe {
                    cancel_and_drain_overlapped(pipe.0, self.ov.as_mut(), PipeEnd::Server);
                }
                self.pending = false;
            }
        }
    }

    enum ArmOutcome {
        ConnectedNow(OwnedWinHandle),
        Pending(ArmedPipeListener),
    }

    fn arm_pipe_listener(pipe: OwnedWinHandle, stop: &AtomicBool) -> io::Result<ArmOutcome> {
        let event = new_manual_event()?;
        let mut ov: Box<OVERLAPPED> = Box::new(unsafe { std::mem::zeroed() });
        loop {
            if should_stop(stop) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "server shutdown requested",
                ));
            }
            unsafe {
                let _ = ResetEvent(event.0);
                *ov = std::mem::zeroed();
            }
            ov.hEvent = event.0;
            let ok = unsafe { ConnectNamedPipe(pipe.0, ov.as_mut()) };
            if ok != 0 {
                return Ok(ArmOutcome::ConnectedNow(pipe));
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                return Ok(ArmOutcome::ConnectedNow(pipe));
            }
            if err == ERROR_IO_PENDING {
                return Ok(ArmOutcome::Pending(ArmedPipeListener {
                    pipe: Some(pipe),
                    event,
                    ov,
                    pending: true,
                }));
            }
            if err == ERROR_NO_DATA || err == ERROR_BROKEN_PIPE {
                unsafe {
                    let _ = DisconnectNamedPipe(pipe.0);
                }
                continue;
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }
    }

    fn encode_wide_nul(s: &str) -> io::Result<Vec<u16>> {
        if s.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPC pipe name must not contain interior NUL bytes",
            ));
        }
        Ok(OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect())
    }

    fn build_owner_only_pipe_sd() -> io::Result<OwnedLocalSd> {
        let sid = crate::acl::current_user_sid_string()
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        let sddl = format!("D:P(A;OICI;GA;;;{sid})(A;OICI;GA;;;SY)");
        let sddl_w: Vec<u16> = OsStr::new(&sddl)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32
            ));
        }
        Ok(OwnedLocalSd(sd))
    }

    fn create_subsequent_pipe_instance(
        pipe_name: &str,
        max_instances: u32,
    ) -> io::Result<OwnedWinHandle> {
        let wide = encode_wide_nul(pipe_name)?;
        let owned_sd = build_owner_only_pipe_sd()?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: owned_sd.0,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                max_instances,
                65536,
                65536,
                0,
                &sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32
            ));
        }
        Ok(OwnedWinHandle(handle))
    }

    fn is_pipe_eof_win32(code: u32) -> bool {
        matches!(
            code,
            ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_NO_DATA
        )
    }

    #[cfg(test)]
    pub(super) fn create_first_pipe_for_test(
        pipe_name: &str,
        max_instances: u32,
    ) -> io::Result<isize> {
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_FIRST_PIPE_INSTANCE;

        let wide = encode_wide_nul(pipe_name)?;
        let owned_sd = build_owner_only_pipe_sd()?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: owned_sd.0,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                max_instances,
                65536,
                65536,
                0,
                &sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32
            ));
        }
        Ok(handle as isize)
    }

    fn new_manual_event() -> io::Result<OwnedWinHandle> {
        let ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if ev.is_null() {
            return Err(io::Error::from_raw_os_error(
                unsafe { GetLastError() } as i32
            ));
        }
        Ok(OwnedWinHandle(ev))
    }

    fn cancel_and_drain_overlapped(pipe: HANDLE, ov: &mut OVERLAPPED, end: PipeEnd) {
        unsafe {
            if CancelIoEx(pipe, ov) == 0 {
                let err = GetLastError();
                if err != ERROR_NOT_FOUND {
                    match end {
                        PipeEnd::Server => {
                            let _ = DisconnectNamedPipe(pipe);
                        }
                        PipeEnd::Client => {
                            let _ = CancelIo(pipe);
                        }
                    }
                }
            }
            let mut transferred: u32 = 0;
            loop {
                let ok = GetOverlappedResult(pipe, ov, &mut transferred, 1);
                if ok != 0 {
                    break;
                }
                let err = GetLastError();
                if err != ERROR_IO_INCOMPLETE {
                    break;
                }
                std::thread::yield_now();
            }
        }
    }

    fn wait_overlapped(
        pipe: HANDLE,
        event: HANDLE,
        ov: &mut OVERLAPPED,
        stop: Option<&AtomicBool>,
        deadline: Option<Instant>,
        end: PipeEnd,
    ) -> io::Result<u32> {
        loop {
            if let Some(s) = stop {
                if should_stop(s) {
                    cancel_and_drain_overlapped(pipe, ov, end);
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "server shutdown requested",
                    ));
                }
            }
            let wait_ms = if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    cancel_and_drain_overlapped(pipe, ov, end);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "IPC I/O deadline exceeded",
                    ));
                }
                let rem = dl.saturating_duration_since(now);
                let cap_ms: u128 = if stop.is_some() {
                    100
                } else {
                    u32::MAX as u128 - 1
                };
                u32::try_from(rem.as_millis().min(cap_ms))
                    .unwrap_or(100)
                    .max(1)
            } else {
                100
            };
            let w = unsafe { WaitForSingleObject(event, wait_ms) };
            if w == WAIT_OBJECT_0 {
                let mut transferred: u32 = 0;
                let ok = unsafe { GetOverlappedResult(pipe, ov, &mut transferred, 1) };
                if ok != 0 {
                    return Ok(transferred);
                }
                let err = unsafe { GetLastError() };
                if err == ERROR_MORE_DATA {
                    return Ok(transferred);
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            } else if w != WAIT_TIMEOUT {
                let err = unsafe { GetLastError() };
                cancel_and_drain_overlapped(pipe, ov, end);
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
    }

    fn accept_client(pipe: HANDLE, event: HANDLE, stop: &AtomicBool) -> io::Result<()> {
        loop {
            if should_stop(stop) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "server shutdown requested",
                ));
            }
            unsafe {
                let _ = ResetEvent(event);
            }
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = event;

            let ok = unsafe { ConnectNamedPipe(pipe, &mut ov) };
            if ok != 0 {
                return Ok(());
            }
            let err = unsafe { GetLastError() };
            match err {
                ERROR_PIPE_CONNECTED => return Ok(()),
                ERROR_NO_DATA | ERROR_BROKEN_PIPE => {
                    unsafe {
                        let _ = DisconnectNamedPipe(pipe);
                    }
                    continue;
                }
                ERROR_IO_PENDING => {
                    match wait_overlapped(pipe, event, &mut ov, Some(stop), None, PipeEnd::Server) {
                        Ok(_) => return Ok(()),
                        Err(e)
                            if matches!(
                                e.raw_os_error(),
                                Some(code)
                                    if code == ERROR_NO_DATA as i32
                                        || code == ERROR_BROKEN_PIPE as i32
                            ) =>
                        {
                            unsafe {
                                let _ = DisconnectNamedPipe(pipe);
                            }
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                other => return Err(io::Error::from_raw_os_error(other as i32)),
            }
        }
    }

    fn read_exact_overlapped(
        pipe: HANDLE,
        event: HANDLE,
        buf: &mut [u8],
        stop: Option<&AtomicBool>,
        deadline: Instant,
        end: PipeEnd,
    ) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            if let Some(s) = stop {
                if should_stop(s) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "server shutdown requested",
                    ));
                }
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "IPC I/O deadline exceeded",
                ));
            }
            unsafe {
                let _ = ResetEvent(event);
            }
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = event;
            let rem = u32::try_from(buf.len() - offset).unwrap_or(u32::MAX);
            // Pass NULL for lpNumberOfBytesRead on overlapped handles and retrieve exact
            // transferred bytes via GetOverlappedResult.
            let ok = unsafe {
                ReadFile(
                    pipe,
                    buf[offset..].as_mut_ptr(),
                    rem,
                    std::ptr::null_mut(),
                    &mut ov,
                )
            };
            if ok != 0 {
                let mut got: u32 = 0;
                let gor = unsafe { GetOverlappedResult(pipe, &ov, &mut got, 0) };
                if gor == 0 {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_MORE_DATA {
                        if is_pipe_eof_win32(err) {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "pipe closed",
                            ));
                        }
                        return Err(io::Error::from_raw_os_error(err as i32));
                    }
                }
                if got == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe EOF"));
                }
                offset += got as usize;
                continue;
            }
            let err = unsafe { GetLastError() };
            match err {
                ERROR_MORE_DATA => {
                    let mut got: u32 = 0;
                    let gor = unsafe { GetOverlappedResult(pipe, &ov, &mut got, 1) };
                    if gor == 0 {
                        let gor_err = unsafe { GetLastError() };
                        if gor_err != ERROR_MORE_DATA {
                            if is_pipe_eof_win32(gor_err) {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "pipe closed on partial message",
                                ));
                            }
                            return Err(io::Error::from_raw_os_error(gor_err as i32));
                        }
                    }
                    if got == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "pipe closed on partial message",
                        ));
                    }
                    offset += got as usize;
                }
                ERROR_IO_PENDING => {
                    let got = match wait_overlapped(pipe, event, &mut ov, stop, Some(deadline), end)
                    {
                        Ok(n) => n,
                        Err(e)
                            if matches!(
                                e.raw_os_error(),
                                Some(code) if code >= 0 && is_pipe_eof_win32(code as u32)
                            ) =>
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "pipe closed",
                            ));
                        }
                        Err(e) => return Err(e),
                    };
                    if got == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
                    }
                    offset += got as usize;
                }
                code if is_pipe_eof_win32(code) => {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
                }
                other => return Err(io::Error::from_raw_os_error(other as i32)),
            }
        }
        Ok(())
    }

    fn read_frame_body_overlapped(
        pipe: HANDLE,
        event: HANDLE,
        len: usize,
        stop: Option<&AtomicBool>,
        deadline: Instant,
        end: PipeEnd,
    ) -> io::Result<Vec<u8>> {
        let mut payload = Vec::with_capacity(len.min(FRAME_READ_CHUNK_BYTES));
        while payload.len() < len {
            let start = payload.len();
            let step = (len - start).min(FRAME_READ_CHUNK_BYTES);
            payload.resize(start + step, 0);
            read_exact_overlapped(
                pipe,
                event,
                &mut payload[start..start + step],
                stop,
                deadline,
                end,
            )?;
        }
        Ok(payload)
    }

    fn write_all_overlapped(
        pipe: HANDLE,
        event: HANDLE,
        buf: &[u8],
        stop: Option<&AtomicBool>,
        deadline: Instant,
        end: PipeEnd,
    ) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            if let Some(s) = stop {
                if should_stop(s) {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "server shutdown requested",
                    ));
                }
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "IPC I/O deadline exceeded",
                ));
            }
            unsafe {
                let _ = ResetEvent(event);
            }
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = event;
            let rem = u32::try_from(buf.len() - offset).unwrap_or(u32::MAX);
            // Pass NULL for lpNumberOfBytesWritten on overlapped handles and retrieve exact
            // transferred bytes via GetOverlappedResult.
            let ok = unsafe {
                WriteFile(
                    pipe,
                    buf[offset..].as_ptr(),
                    rem,
                    std::ptr::null_mut(),
                    &mut ov,
                )
            };
            if ok != 0 {
                let mut written: u32 = 0;
                let gor = unsafe { GetOverlappedResult(pipe, &ov, &mut written, 0) };
                if gor == 0 {
                    let err = unsafe { GetLastError() };
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
                if written == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "pipe write completed with 0 bytes transferred",
                    ));
                }
                offset += written as usize;
                continue;
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let sent = wait_overlapped(pipe, event, &mut ov, stop, Some(deadline), end)?;
                if sent == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "overlapped pipe write completed with 0 bytes transferred",
                    ));
                }
                offset += sent as usize;
            } else {
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
        Ok(())
    }

    pub(super) struct PipeServerConfig {
        pub(super) max_frame_bytes: usize,
        pub(super) max_sessions: Option<usize>,
        pub(super) io_deadline: Duration,
        pub(super) max_conn_duration: Duration,
        pub(super) max_requests_per_conn: usize,
    }

    fn serve_win32_connection<F, G>(
        pipe: HANDLE,
        event: HANDLE,
        cfg: &PipeServerConfig,
        stop: &AtomicBool,
        mut on_payload: F,
        mut on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
        G: FnMut(usize) -> Result<Vec<u8>, String>,
    {
        let conn_deadline = Instant::now() + cfg.max_conn_duration;
        let mut requests = 0usize;

        while !should_stop(stop) {
            let now = Instant::now();
            if now >= conn_deadline || requests >= cfg.max_requests_per_conn {
                break;
            }
            let req_deadline = (now + cfg.io_deadline).min(conn_deadline);

            let mut hdr = [0u8; 4];
            if read_exact_overlapped(
                pipe,
                event,
                &mut hdr,
                Some(stop),
                req_deadline,
                PipeEnd::Server,
            )
            .is_err()
            {
                break;
            }

            let len = u32::from_le_bytes(hdr) as usize;
            let invalid_len = len == 0 || len > cfg.max_frame_bytes;
            let wire = if invalid_len {
                on_invalid_len(len).map_err(io::Error::other)?
            } else {
                let payload = match read_frame_body_overlapped(
                    pipe,
                    event,
                    len,
                    Some(stop),
                    req_deadline,
                    PipeEnd::Server,
                ) {
                    Ok(p) => p,
                    Err(_) => break,
                };
                on_payload(&payload).map_err(io::Error::other)?
            };

            // Grant a fresh io_deadline for writing the completed reply (never clamped to
            // conn_deadline), then enforce conn_deadline before reading the next request.
            let write_deadline = Instant::now() + cfg.io_deadline;
            if write_all_overlapped(
                pipe,
                event,
                &wire,
                Some(stop),
                write_deadline,
                PipeEnd::Server,
            )
            .is_err()
            {
                break;
            }
            requests += 1;
            if invalid_len
                || requests >= cfg.max_requests_per_conn
                || Instant::now() >= conn_deadline
            {
                // On Win32 named pipes, DisconnectNamedPipe discards unread bytes still in the
                // kernel buffer. Wait briefly for client EOF (close after reading reply) or next
                // request byte (proving the client already consumed the reply), capped so stalled
                // clients cannot pin the worker.
                let drain_deadline = Instant::now() + cfg.io_deadline.min(Duration::from_secs(2));
                let mut drain = [0u8; 1];
                let _ = read_exact_overlapped(
                    pipe,
                    event,
                    &mut drain,
                    Some(stop),
                    drain_deadline,
                    PipeEnd::Server,
                );
                break;
            }
        }
        Ok(())
    }

    pub(super) fn serve_win32_handle_with_config<F, G>(
        raw_pipe: usize,
        cfg: PipeServerConfig,
        stop: &AtomicBool,
        ready_signal: Option<mpsc::Sender<()>>,
        mut on_payload: F,
        mut on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
        G: FnMut(usize) -> Result<Vec<u8>, String>,
    {
        let pipe = OwnedWinHandle(raw_pipe as HANDLE);
        let event = new_manual_event()?;

        if let Some(tx) = ready_signal {
            let _ = tx.send(());
        }

        let mut served = 0usize;
        while !should_stop(stop) {
            if let Some(limit) = cfg.max_sessions {
                if served >= limit {
                    break;
                }
            }

            match accept_client(pipe.0, event.0, stop) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                Err(e) => return Err(e),
            }

            let conn_res = serve_win32_connection(
                pipe.0,
                event.0,
                &cfg,
                stop,
                &mut on_payload,
                &mut on_invalid_len,
            );
            unsafe {
                let _ = DisconnectNamedPipe(pipe.0);
            }
            conn_res?;
            served += 1;
        }
        Ok(())
    }

    pub fn serve_win32_handle<F, G>(
        raw_pipe: usize,
        max_frame_bytes: usize,
        stop: &AtomicBool,
        max_sessions: Option<usize>,
        ready_signal: Option<mpsc::Sender<()>>,
        on_payload: F,
        on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
        G: FnMut(usize) -> Result<Vec<u8>, String>,
    {
        serve_win32_handle_with_config(
            raw_pipe,
            PipeServerConfig {
                max_frame_bytes,
                max_sessions,
                io_deadline: CLIENT_IO_DEADLINE,
                max_conn_duration: MAX_CONNECTION_DURATION,
                max_requests_per_conn: MAX_REQUESTS_PER_CONNECTION,
            },
            stop,
            ready_signal,
            on_payload,
            on_invalid_len,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn serve_win32_pipe_concurrent_with_config<F, G>(
        pipe_name: &str,
        raw_first_pipe: isize,
        cfg: PipeServerConfig,
        stop: &AtomicBool,
        ready_signal: Option<mpsc::Sender<()>>,
        on_payload: F,
        on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: Fn(&[u8]) -> Result<Vec<u8>, String> + Sync,
        G: Fn(usize) -> Result<Vec<u8>, String> + Sync,
    {
        let first_handle = raw_first_pipe as HANDLE;
        if first_handle.is_null() || first_handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid initial named pipe handle",
            ));
        }
        let _ = encode_wide_nul(pipe_name)?;

        let wake_event = Arc::new(WakeEvent::new()?);
        let active_clients = AtomicUsize::new(0);
        let active_clients_ref = &active_clients;
        let max_clients = MAX_CONCURRENT_IPC_CLIENTS;

        let mut armed: Vec<ArmedPipeListener> = Vec::with_capacity(max_clients);
        let mut ready_to_dispatch: Vec<OwnedWinHandle> = Vec::new();
        match arm_pipe_listener(OwnedWinHandle(first_handle), stop) {
            Ok(ArmOutcome::ConnectedNow(h)) => ready_to_dispatch.push(h),
            Ok(ArmOutcome::Pending(listener)) => armed.push(listener),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if let Some(tx) = ready_signal {
                    let _ = tx.send(());
                }
                return Ok(());
            }
            Err(e) => return Err(e),
        }

        if let Some(tx) = ready_signal {
            let _ = tx.send(());
        }

        let cfg_ref = &cfg;
        let on_payload_ref = &on_payload;
        let on_invalid_len_ref = &on_invalid_len;

        std::thread::scope(|scope| -> io::Result<()> {
            let (return_tx, return_rx) = mpsc::channel::<OwnedWinHandle>();
            let mut accepted = 0usize;
            let mut created_instances = 1usize;
            let mut instance_cap_reached = false;
            let mut loop_res: io::Result<()> = Ok(());

            while !should_stop(stop) {
                if let Some(limit) = cfg_ref.max_sessions {
                    if accepted >= limit {
                        break;
                    }
                }

                // Reset wake_event BEFORE draining return_rx so any send+signal arriving after
                // try_recv sees empty leaves wake_event signaled (zero lost-wakeup window).
                wake_event.reset();
                let mut return_arm_err: Option<io::Error> = None;
                while let Ok(returned) = return_rx.try_recv() {
                    match arm_pipe_listener(returned, stop) {
                        Ok(ArmOutcome::ConnectedNow(h)) => ready_to_dispatch.push(h),
                        Ok(ArmOutcome::Pending(listener)) => armed.push(listener),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                        Err(e) => {
                            return_arm_err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(e) = return_arm_err {
                    loop_res = Err(e);
                    break;
                }

                if ready_to_dispatch.is_empty() && armed.is_empty() {
                    if !instance_cap_reached && created_instances < max_clients {
                        match create_subsequent_pipe_instance(pipe_name, max_clients as u32) {
                            Ok(h) => {
                                created_instances += 1;
                                match arm_pipe_listener(h, stop) {
                                    Ok(ArmOutcome::ConnectedNow(c)) => ready_to_dispatch.push(c),
                                    Ok(ArmOutcome::Pending(listener)) => armed.push(listener),
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                                    Err(e) => {
                                        loop_res = Err(e);
                                        break;
                                    }
                                }
                            }
                            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                                instance_cap_reached = true;
                            }
                            Err(e) => {
                                loop_res = Err(e);
                                break;
                            }
                        }
                    }
                    if ready_to_dispatch.is_empty() && armed.is_empty() {
                        let _ = unsafe { WaitForSingleObject(wake_event.raw(), 50) };
                        continue;
                    }
                }

                if ready_to_dispatch.is_empty() {
                    let mut wait_handles: [HANDLE; MAX_CONCURRENT_IPC_CLIENTS + 1] =
                        [std::ptr::null_mut(); MAX_CONCURRENT_IPC_CLIENTS + 1];
                    wait_handles[0] = wake_event.raw();
                    let count = 1 + armed.len();
                    for (idx, listener) in armed.iter().enumerate() {
                        wait_handles[1 + idx] = listener.event.0;
                    }
                    let rc = unsafe {
                        WaitForMultipleObjects(count as u32, wait_handles.as_ptr(), 0, 50)
                    };
                    if rc == WAIT_TIMEOUT {
                        continue;
                    }
                    if rc == WAIT_OBJECT_0 {
                        continue;
                    }
                    if rc > WAIT_OBJECT_0 && ((rc - WAIT_OBJECT_0) as usize) < count {
                        let idx = (rc - WAIT_OBJECT_0) as usize - 1;
                        let mut listener = armed.swap_remove(idx);
                        listener.pending = false;
                        let pipe = listener
                            .pipe
                            .take()
                            .expect("armed listener always owns a pipe handle");
                        let mut transferred: u32 = 0;
                        let ok = unsafe {
                            GetOverlappedResult(pipe.0, listener.ov.as_mut(), &mut transferred, 0)
                        };
                        if ok != 0 {
                            ready_to_dispatch.push(pipe);
                        } else {
                            let err = unsafe { GetLastError() };
                            if err == ERROR_NO_DATA
                                || err == ERROR_BROKEN_PIPE
                                || err == ERROR_PIPE_NOT_CONNECTED
                            {
                                unsafe {
                                    let _ = DisconnectNamedPipe(pipe.0);
                                }
                                match arm_pipe_listener(pipe, stop) {
                                    Ok(ArmOutcome::ConnectedNow(c)) => ready_to_dispatch.push(c),
                                    Ok(ArmOutcome::Pending(l)) => armed.push(l),
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                                    Err(e) => {
                                        loop_res = Err(e);
                                        break;
                                    }
                                }
                            } else {
                                loop_res = Err(io::Error::from_raw_os_error(err as i32));
                                break;
                            }
                        }
                    } else {
                        let err = unsafe { GetLastError() };
                        loop_res = Err(io::Error::from_raw_os_error(err as i32));
                        break;
                    }
                }

                let Some(connected_pipe) = ready_to_dispatch.pop() else {
                    continue;
                };

                // Pre-create and immediately arm one standby instance while `connected_pipe` is
                // still open so the kernel pipe object NEVER drops to 0 open handles (zero
                // anti-squatting gap) and bursty clients avoid ERROR_PIPE_BUSY retries.
                let want_more_sessions = if let Some(limit) = cfg_ref.max_sessions {
                    accepted + 1 < limit
                } else {
                    true
                };
                if armed.is_empty()
                    && ready_to_dispatch.is_empty()
                    && !instance_cap_reached
                    && created_instances < max_clients
                    && want_more_sessions
                {
                    match create_subsequent_pipe_instance(pipe_name, max_clients as u32) {
                        Ok(standby) => {
                            created_instances += 1;
                            match arm_pipe_listener(standby, stop) {
                                Ok(ArmOutcome::ConnectedNow(c)) => ready_to_dispatch.push(c),
                                Ok(ArmOutcome::Pending(l)) => armed.push(l),
                                Err(_) => {}
                            }
                        }
                        Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                            instance_cap_reached = true;
                        }
                        Err(_) => {}
                    }
                }

                let slot_guard = loop {
                    if let Some(g) = try_reserve_client_slot(active_clients_ref, max_clients) {
                        break Some(g);
                    }
                    if should_stop(stop) {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                };
                let Some(slot_guard) = slot_guard else {
                    unsafe {
                        let _ = DisconnectNamedPipe(connected_pipe.0);
                    }
                    drop(connected_pipe);
                    break;
                };

                let recycled = RecycledPipeHandle {
                    pipe: Some(connected_pipe),
                    return_tx: return_tx.clone(),
                    wake_event: Arc::clone(&wake_event),
                };

                let spawned = std::thread::Builder::new()
                    .name("wardline-ipc-win".into())
                    .spawn_scoped(scope, move || {
                        // Declare `_recycled` before `_slot_guard` so on worker exit:
                        // `_slot_guard` decrements `active_clients` FIRST, then `_recycled`
                        // disconnects, returns the pipe handle, and wakes the accept loop.
                        let _recycled = recycled;
                        let _slot_guard = slot_guard;
                        let Ok(worker_event) = new_manual_event() else {
                            return;
                        };
                        let Some(pipe_handle) = _recycled.pipe.as_ref().map(|h| h.0) else {
                            return;
                        };
                        let _ = serve_win32_connection(
                            pipe_handle,
                            worker_event.0,
                            cfg_ref,
                            stop,
                            on_payload_ref,
                            on_invalid_len_ref,
                        );
                    });

                if spawned.is_err() {
                    // Failed spawn dropped the closure, releasing `slot_guard` and returning
                    // the disconnected pipe handle to `return_rx`.
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }

                accepted += 1;
            }

            // Cancel and drain all pending ConnectNamedPipe IRPs, then drop pool receiver so
            // in-flight workers close their handles cleanly as they finish and join.
            drop(armed);
            drop(ready_to_dispatch);
            drop(return_rx);
            loop_res
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn serve_win32_pipe_concurrent<F, G>(
        pipe_name: &str,
        raw_first_pipe: isize,
        max_frame_bytes: usize,
        stop: &AtomicBool,
        max_sessions: Option<usize>,
        ready_signal: Option<mpsc::Sender<()>>,
        on_payload: F,
        on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: Fn(&[u8]) -> Result<Vec<u8>, String> + Sync,
        G: Fn(usize) -> Result<Vec<u8>, String> + Sync,
    {
        serve_win32_pipe_concurrent_with_config(
            pipe_name,
            raw_first_pipe,
            PipeServerConfig {
                max_frame_bytes,
                max_sessions,
                io_deadline: CLIENT_IO_DEADLINE,
                max_conn_duration: MAX_CONNECTION_DURATION,
                max_requests_per_conn: MAX_REQUESTS_PER_CONNECTION,
            },
            stop,
            ready_signal,
            on_payload,
            on_invalid_len,
        )
    }

    pub struct LocalIpcClient {
        pipe: OwnedWinHandle,
        event: OwnedWinHandle,
        io_timeout: Duration,
    }

    impl LocalIpcClient {
        pub fn connect(pipe_name: &str) -> io::Result<Self> {
            Self::connect_with_timeout(
                pipe_name,
                DEFAULT_CLIENT_CONNECT_TIMEOUT,
                DEFAULT_CLIENT_IO_TIMEOUT,
            )
        }

        pub fn connect_with_timeout(
            pipe_name: &str,
            connect_timeout: Duration,
            io_timeout: Duration,
        ) -> io::Result<Self> {
            let wide = encode_wide_nul(pipe_name)?;
            let connect_deadline = Instant::now() + connect_timeout;

            loop {
                let raw = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        std::ptr::null(),
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED,
                        std::ptr::null_mut(),
                    )
                };
                if raw != INVALID_HANDLE_VALUE {
                    let pipe = OwnedWinHandle(raw);
                    let event = new_manual_event()?;
                    return Ok(Self {
                        pipe,
                        event,
                        io_timeout,
                    });
                }

                let err = unsafe { GetLastError() };
                if err == ERROR_PIPE_BUSY {
                    let now = Instant::now();
                    if now >= connect_deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "named pipe busy: connect timeout exceeded",
                        ));
                    }
                    let remaining = connect_deadline.saturating_duration_since(now);
                    let wait_ms = u32::try_from(remaining.as_millis().min(250))
                        .unwrap_or(250)
                        .max(1);
                    let waited = unsafe { WaitNamedPipeW(wide.as_ptr(), wait_ms) };
                    if waited == 0 {
                        let now2 = Instant::now();
                        if now2 >= connect_deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "named pipe busy: connect timeout exceeded",
                            ));
                        }
                        let sleep_dur = connect_deadline
                            .saturating_duration_since(now2)
                            .min(Duration::from_millis(25));
                        std::thread::sleep(sleep_dur);
                    }
                    continue;
                }
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }

        pub fn exchange_framed(
            &mut self,
            wire: &[u8],
            max_frame_bytes: usize,
        ) -> io::Result<Vec<u8>> {
            let write_deadline = Instant::now() + self.io_timeout;
            write_all_overlapped(
                self.pipe.0,
                self.event.0,
                wire,
                None,
                write_deadline,
                PipeEnd::Client,
            )?;

            let read_deadline = Instant::now() + self.io_timeout;
            let mut hdr = [0u8; 4];
            read_exact_overlapped(
                self.pipe.0,
                self.event.0,
                &mut hdr,
                None,
                read_deadline,
                PipeEnd::Client,
            )?;
            let len = u32::from_le_bytes(hdr) as usize;
            if len == 0 || len > max_frame_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("response frame length {len} outside 1..={max_frame_bytes}"),
                ));
            }
            read_frame_body_overlapped(
                self.pipe.0,
                self.event.0,
                len,
                None,
                read_deadline,
                PipeEnd::Client,
            )
        }
    }
}

#[cfg(unix)]
mod impl_ipc {
    use std::io::{self, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{mpsc, Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    use super::{
        should_stop, try_reserve_client_slot, CLIENT_IO_DEADLINE, DEFAULT_CLIENT_CONNECT_TIMEOUT,
        DEFAULT_CLIENT_IO_TIMEOUT, FRAME_READ_CHUNK_BYTES, MAX_CONCURRENT_IPC_CLIENTS,
        MAX_CONNECTION_DURATION, MAX_REQUESTS_PER_CONNECTION, SHUTDOWN_SIGNALED,
    };

    const CLIENT_IO_POLL: Duration = Duration::from_millis(200);

    unsafe extern "C" fn unix_shutdown_signal_handler(_sig: libc::c_int) {
        SHUTDOWN_SIGNALED.store(true, Ordering::Release);
    }

    pub(super) fn install_os_shutdown_handler() -> io::Result<()> {
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = unix_shutdown_signal_handler as *const () as libc::sighandler_t;
        sa.sa_flags = 0;
        if unsafe { libc::sigemptyset(&mut sa.sa_mask) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    static BIND_UMASK_LOCK: Mutex<()> = Mutex::new(());

    struct UmaskGuard<'a> {
        _guard: MutexGuard<'a, ()>,
        prev: libc::mode_t,
    }

    impl<'a> UmaskGuard<'a> {
        fn acquire_077() -> Self {
            let guard = BIND_UMASK_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let prev = unsafe { libc::umask(0o077) };
            Self {
                _guard: guard,
                prev,
            }
        }
    }

    impl Drop for UmaskGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::umask(self.prev);
            }
        }
    }

    struct SocketCleanupGuard<'a>(&'a Path);

    impl Drop for SocketCleanupGuard<'_> {
        fn drop(&mut self) {
            if let Ok(meta) = self.0.symlink_metadata() {
                if meta.file_type().is_socket() {
                    let _ = std::fs::remove_file(self.0);
                }
            }
        }
    }

    pub(super) fn verify_or_create_private_ipc_dir(
        parent: &Path,
        allow_sticky_system_tmp: bool,
    ) -> io::Result<()> {
        match std::fs::symlink_metadata(parent) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            Err(e) => return Err(e),
        }

        #[cfg(target_os = "macos")]
        let inspect_parent = if allow_sticky_system_tmp && parent == Path::new("/tmp") {
            Path::new("/private/tmp")
        } else {
            parent
        };
        #[cfg(not(target_os = "macos"))]
        let inspect_parent = parent;

        let meta = std::fs::symlink_metadata(inspect_parent)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("IPC directory '{}' must not be a symlink", parent.display()),
            ));
        }
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("IPC parent '{}' is not a directory", parent.display()),
            ));
        }

        let mode = meta.permissions().mode();
        let my_uid = unsafe { libc::geteuid() };
        let is_sticky_system_tmp = allow_sticky_system_tmp
            && (mode & 0o1000) != 0
            && (inspect_parent == Path::new("/tmp")
                || (cfg!(target_os = "macos") && inspect_parent == Path::new("/private/tmp"))
                || inspect_parent == std::env::temp_dir().as_path());
        if !is_sticky_system_tmp {
            if meta.uid() != my_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "IPC directory '{}' owned by uid {} (expected {my_uid})",
                        parent.display(),
                        meta.uid()
                    ),
                ));
            }
            if (mode & 0o077) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "IPC directory '{}' must be owner-only (mode {:o})",
                        parent.display(),
                        mode & 0o777
                    ),
                ));
            }
        }
        Ok(())
    }

    fn bind_hardened_unix_listener(
        sock_path: &Path,
    ) -> io::Result<(UnixListener, SocketCleanupGuard<'_>)> {
        if let Some(parent) = sock_path.parent() {
            if !parent.as_os_str().is_empty() {
                verify_or_create_private_ipc_dir(parent, true)?;
            }
        }

        match sock_path.symlink_metadata() {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlink at unix socket path '{}'",
                            sock_path.display()
                        ),
                    ));
                }
                if !meta.file_type().is_socket() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing to overwrite non-socket file at unix socket path '{}'",
                            sock_path.display()
                        ),
                    ));
                }
                if UnixStream::connect(sock_path).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "socket '{}' is already owned by an active guard daemon",
                            sock_path.display()
                        ),
                    ));
                }
                std::fs::remove_file(sock_path)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        // Hold umask(0o077) across bind() so the socket inode has zero group/other permissions from creation.
        let listener = {
            let _umask = UmaskGuard::acquire_077();
            UnixListener::bind(sock_path)?
        };
        let cleanup = SocketCleanupGuard(sock_path);
        std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok((listener, cleanup))
    }

    fn is_transient_resource_accept_err(e: &io::Error) -> bool {
        matches!(
            e.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        )
    }

    fn read_exact_with_stop(
        stream: &mut UnixStream,
        buf: &mut [u8],
        stop: &AtomicBool,
        deadline: Instant,
    ) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            if should_stop(stop) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "server shutdown requested",
                ));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "client read deadline exceeded",
                ));
            }
            let op_start = Instant::now();
            match stream.read(&mut buf[offset..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "client closed unix socket",
                    ));
                }
                Ok(n) => offset += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "client read deadline exceeded",
                        ));
                    }
                    if op_start.elapsed() < Duration::from_millis(1) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn read_frame_body_with_stop(
        stream: &mut UnixStream,
        len: usize,
        stop: &AtomicBool,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        let mut payload = Vec::with_capacity(len.min(FRAME_READ_CHUNK_BYTES));
        while payload.len() < len {
            let start = payload.len();
            let step = (len - start).min(FRAME_READ_CHUNK_BYTES);
            payload.resize(start + step, 0);
            read_exact_with_stop(stream, &mut payload[start..start + step], stop, deadline)?;
        }
        Ok(payload)
    }

    fn write_all_with_stop(
        stream: &mut UnixStream,
        buf: &[u8],
        stop: &AtomicBool,
        deadline: Instant,
    ) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            if should_stop(stop) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "server shutdown requested",
                ));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "client write deadline exceeded",
                ));
            }
            let op_start = Instant::now();
            match stream.write(&buf[offset..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "unix socket write returned 0 bytes",
                    ));
                }
                Ok(n) => offset += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "client write deadline exceeded",
                        ));
                    }
                    if op_start.elapsed() < Duration::from_millis(1) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn verify_peer_uid(stream: &UnixStream) -> io::Result<()> {
        let my_uid = unsafe { libc::geteuid() };
        #[cfg(target_os = "linux")]
        {
            let mut cred = libc::ucred {
                pid: 0,
                uid: libc::uid_t::MAX,
                gid: libc::gid_t::MAX,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut cred as *mut libc::ucred).cast(),
                    &mut len,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if (len as usize) != std::mem::size_of::<libc::ucred>() || cred.pid <= 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("invalid SO_PEERCRED payload (len={len}, pid={})", cred.pid),
                ));
            }
            if cred.uid != my_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("peer uid {} rejected (expected {})", cred.uid, my_uid),
                ));
            }
            Ok(())
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        {
            let mut peer_uid: libc::uid_t = libc::uid_t::MAX;
            let mut peer_gid: libc::gid_t = libc::gid_t::MAX;
            let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut peer_uid, &mut peer_gid) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if peer_uid != my_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("peer uid {peer_uid} rejected (expected {my_uid})"),
                ));
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
        {
            let _ = (stream, my_uid);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "peer UID authentication unsupported on this Unix target",
            ))
        }
    }

    pub(super) struct UnixServerConfig {
        pub(super) max_frame_bytes: usize,
        pub(super) max_sessions: Option<usize>,
        pub(super) io_deadline: Duration,
        pub(super) max_conn_duration: Duration,
        pub(super) max_requests_per_conn: usize,
    }

    fn serve_unix_connection<F, G>(
        stream: &mut UnixStream,
        cfg: &UnixServerConfig,
        stop: &AtomicBool,
        mut on_payload: F,
        mut on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
        G: FnMut(usize) -> Result<Vec<u8>, String>,
    {
        let conn_deadline = Instant::now() + cfg.max_conn_duration;
        let mut requests = 0usize;

        while !should_stop(stop) {
            if requests >= cfg.max_requests_per_conn {
                break;
            }
            let now = Instant::now();
            if now >= conn_deadline {
                break;
            }
            let req_deadline = (now + cfg.io_deadline).min(conn_deadline);

            let mut hdr = [0u8; 4];
            if read_exact_with_stop(stream, &mut hdr, stop, req_deadline).is_err() {
                break;
            }

            let len = u32::from_le_bytes(hdr) as usize;
            let invalid_len = len == 0 || len > cfg.max_frame_bytes;
            let wire = if invalid_len {
                on_invalid_len(len).map_err(io::Error::other)?
            } else {
                let payload = match read_frame_body_with_stop(stream, len, stop, req_deadline) {
                    Ok(p) => p,
                    Err(_) => break,
                };
                on_payload(&payload).map_err(io::Error::other)?
            };

            // Grant a fresh io_deadline for writing the completed reply (never clamped to
            // conn_deadline), then enforce conn_deadline before reading the next request.
            let write_deadline = Instant::now() + cfg.io_deadline;
            if write_all_with_stop(stream, &wire, stop, write_deadline).is_err()
                || stream.flush().is_err()
                || invalid_len
            {
                break;
            }
            requests += 1;
        }
        Ok(())
    }

    pub(super) fn serve_unix_uds_with_config<F, G>(
        sock_path_str: &str,
        cfg: UnixServerConfig,
        stop: &AtomicBool,
        ready_signal: Option<mpsc::Sender<()>>,
        mut on_payload: F,
        mut on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
        G: FnMut(usize) -> Result<Vec<u8>, String>,
    {
        let sock_path = Path::new(sock_path_str);
        let (listener, _sock_cleanup) = bind_hardened_unix_listener(sock_path)?;

        if let Some(tx) = ready_signal {
            let _ = tx.send(());
        }

        let mut served = 0usize;
        while !should_stop(stop) {
            if let Some(limit) = cfg.max_sessions {
                if served >= limit {
                    break;
                }
            }

            let mut stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(e) if is_transient_resource_accept_err(&e) => {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
                Err(e) => return Err(e),
            };

            if stream.set_nonblocking(false).is_err() {
                continue;
            }
            if let Err(e) = stream.set_read_timeout(Some(CLIENT_IO_POLL)) {
                if e.kind() != io::ErrorKind::InvalidInput {
                    continue;
                }
            }
            if let Err(e) = stream.set_write_timeout(Some(CLIENT_IO_POLL)) {
                if e.kind() != io::ErrorKind::InvalidInput {
                    continue;
                }
            }
            if verify_peer_uid(&stream).is_err() {
                continue;
            }

            serve_unix_connection(
                &mut stream,
                &cfg,
                stop,
                &mut on_payload,
                &mut on_invalid_len,
            )?;
            served += 1;
        }

        Ok(())
    }

    pub fn serve_unix_uds<F, G>(
        sock_path_str: &str,
        max_frame_bytes: usize,
        stop: &AtomicBool,
        max_sessions: Option<usize>,
        ready_signal: Option<mpsc::Sender<()>>,
        on_payload: F,
        on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
        G: FnMut(usize) -> Result<Vec<u8>, String>,
    {
        serve_unix_uds_with_config(
            sock_path_str,
            UnixServerConfig {
                max_frame_bytes,
                max_sessions,
                io_deadline: CLIENT_IO_DEADLINE,
                max_conn_duration: MAX_CONNECTION_DURATION,
                max_requests_per_conn: MAX_REQUESTS_PER_CONNECTION,
            },
            stop,
            ready_signal,
            on_payload,
            on_invalid_len,
        )
    }

    pub(super) fn serve_unix_uds_concurrent_with_config<F, G>(
        sock_path_str: &str,
        cfg: UnixServerConfig,
        stop: &AtomicBool,
        ready_signal: Option<mpsc::Sender<()>>,
        on_payload: F,
        on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: Fn(&[u8]) -> Result<Vec<u8>, String> + Sync,
        G: Fn(usize) -> Result<Vec<u8>, String> + Sync,
    {
        let sock_path = Path::new(sock_path_str);
        // Keep `SocketCleanupGuard` strictly OUTSIDE `std::thread::scope` so the socket path is
        // unlinked only after every scoped worker thread has finished and joined.
        let (listener, _sock_cleanup) = bind_hardened_unix_listener(sock_path)?;

        if let Some(tx) = ready_signal {
            let _ = tx.send(());
        }

        let active_clients = AtomicUsize::new(0);
        let active_clients_ref = &active_clients;
        let max_clients = MAX_CONCURRENT_IPC_CLIENTS;
        let cfg_ref = &cfg;
        let on_payload_ref = &on_payload;
        let on_invalid_len_ref = &on_invalid_len;

        std::thread::scope(|scope| -> io::Result<()> {
            let mut accepted = 0usize;

            while !should_stop(stop) {
                if let Some(limit) = cfg_ref.max_sessions {
                    if accepted >= limit {
                        break;
                    }
                }

                if active_clients_ref.load(Ordering::Acquire) >= max_clients {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }

                let mut stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(e) if is_transient_resource_accept_err(&e) => {
                        std::thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                    Err(e) => return Err(e),
                };

                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                if let Err(e) = stream.set_read_timeout(Some(CLIENT_IO_POLL)) {
                    if e.kind() != io::ErrorKind::InvalidInput {
                        continue;
                    }
                }
                if let Err(e) = stream.set_write_timeout(Some(CLIENT_IO_POLL)) {
                    if e.kind() != io::ErrorKind::InvalidInput {
                        continue;
                    }
                }

                // Authenticate peer UID BEFORE reserving a worker slot or incrementing `accepted`.
                if verify_peer_uid(&stream).is_err() {
                    continue;
                }

                let Some(slot_guard) = try_reserve_client_slot(active_clients_ref, max_clients)
                else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };

                let spawned = std::thread::Builder::new()
                    .name("wardline-ipc-uds".into())
                    .spawn_scoped(scope, move || {
                        let _slot_guard = slot_guard;
                        let _ = serve_unix_connection(
                            &mut stream,
                            cfg_ref,
                            stop,
                            on_payload_ref,
                            on_invalid_len_ref,
                        );
                    });

                if spawned.is_err() {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }

                accepted += 1;
            }
            Ok(())
        })
    }

    pub fn serve_unix_uds_concurrent<F, G>(
        pipe_name: &str,
        max_frame_bytes: usize,
        stop: &AtomicBool,
        max_sessions: Option<usize>,
        ready_signal: Option<mpsc::Sender<()>>,
        on_payload: F,
        on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: Fn(&[u8]) -> Result<Vec<u8>, String> + Sync,
        G: Fn(usize) -> Result<Vec<u8>, String> + Sync,
    {
        serve_unix_uds_concurrent_with_config(
            pipe_name,
            UnixServerConfig {
                max_frame_bytes,
                max_sessions,
                io_deadline: CLIENT_IO_DEADLINE,
                max_conn_duration: MAX_CONNECTION_DURATION,
                max_requests_per_conn: MAX_REQUESTS_PER_CONNECTION,
            },
            stop,
            ready_signal,
            on_payload,
            on_invalid_len,
        )
    }

    fn read_exact_deadline(
        stream: &mut UnixStream,
        buf: &mut [u8],
        deadline: Instant,
    ) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "IPC client read deadline exceeded",
                ));
            }
            let rem = deadline
                .saturating_duration_since(now)
                .max(Duration::from_millis(1));
            // On macOS (XNU), setsockopt(SO_RCVTIMEO) returns EINVAL on a Unix domain socket
            // whose peer has already closed, even while unread reply bytes remain in the kernel
            // receive buffer. Ignore InvalidInput here (connect_with_timeout already set the
            // socket timeout) so stream.read() drains buffered bytes and reports UnexpectedEof.
            if let Err(e) = stream.set_read_timeout(Some(rem)) {
                if e.kind() != io::ErrorKind::InvalidInput {
                    return Err(e);
                }
            }
            let op_start = Instant::now();
            match stream.read(&mut buf[offset..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "server closed unix socket",
                    ));
                }
                Ok(n) => offset += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "IPC client read deadline exceeded",
                        ));
                    }
                    if op_start.elapsed() < Duration::from_millis(1) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn read_frame_body_client(
        stream: &mut UnixStream,
        len: usize,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        let mut body = Vec::with_capacity(len.min(FRAME_READ_CHUNK_BYTES));
        while body.len() < len {
            let start = body.len();
            let step = (len - start).min(FRAME_READ_CHUNK_BYTES);
            body.resize(start + step, 0);
            read_exact_deadline(stream, &mut body[start..start + step], deadline)?;
        }
        Ok(body)
    }

    fn write_all_deadline(
        stream: &mut UnixStream,
        buf: &[u8],
        deadline: Instant,
    ) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "IPC client write deadline exceeded",
                ));
            }
            let rem = deadline
                .saturating_duration_since(now)
                .max(Duration::from_millis(1));
            if let Err(e) = stream.set_write_timeout(Some(rem)) {
                if e.kind() != io::ErrorKind::InvalidInput {
                    return Err(e);
                }
            }
            let op_start = Instant::now();
            match stream.write(&buf[offset..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "unix socket write returned 0 bytes",
                    ));
                }
                Ok(n) => offset += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "IPC client write deadline exceeded",
                        ));
                    }
                    if op_start.elapsed() < Duration::from_millis(1) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub struct LocalIpcClient {
        stream: UnixStream,
        io_timeout: Duration,
    }

    impl LocalIpcClient {
        pub fn connect(pipe_name: &str) -> io::Result<Self> {
            Self::connect_with_timeout(
                pipe_name,
                DEFAULT_CLIENT_CONNECT_TIMEOUT,
                DEFAULT_CLIENT_IO_TIMEOUT,
            )
        }

        pub fn connect_with_timeout(
            pipe_name: &str,
            connect_timeout: Duration,
            io_timeout: Duration,
        ) -> io::Result<Self> {
            let connect_deadline = Instant::now() + connect_timeout;
            let effective_io = io_timeout.max(Duration::from_millis(1));

            loop {
                match UnixStream::connect(pipe_name) {
                    Ok(stream) => {
                        stream.set_nonblocking(false)?;
                        stream.set_read_timeout(Some(effective_io))?;
                        stream.set_write_timeout(Some(effective_io))?;
                        verify_peer_uid(&stream)?;
                        return Ok(Self { stream, io_timeout });
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        let now = Instant::now();
                        if now >= connect_deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "unix socket busy: connect timeout exceeded",
                            ));
                        }
                        let sleep_dur = connect_deadline
                            .saturating_duration_since(now)
                            .min(Duration::from_millis(25));
                        std::thread::sleep(sleep_dur);
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        pub fn exchange_framed(
            &mut self,
            wire: &[u8],
            max_frame_bytes: usize,
        ) -> io::Result<Vec<u8>> {
            let write_deadline = Instant::now() + self.io_timeout;
            write_all_deadline(&mut self.stream, wire, write_deadline)?;
            self.stream.flush()?;

            let read_deadline = Instant::now() + self.io_timeout;
            let mut hdr = [0u8; 4];
            read_exact_deadline(&mut self.stream, &mut hdr, read_deadline)?;
            let len = u32::from_le_bytes(hdr) as usize;
            if len == 0 || len > max_frame_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("response frame length {len} outside 1..={max_frame_bytes}"),
                ));
            }
            read_frame_body_client(&mut self.stream, len, read_deadline)
        }
    }
}

pub use impl_ipc::LocalIpcClient;

/// Returns the platform-appropriate default local IPC endpoint.
///
/// On Windows, returns the canonical Named Pipe path `\\.\pipe\wardline_guard`.
/// On Unix, prefers `$XDG_RUNTIME_DIR/wardline/guard.sock` when set and non-empty,
/// falling back to `/tmp/wardline-<euid>/guard.sock`, and best-effort creates the
/// parent directory with `0o700` owner-only permissions.
pub fn default_ipc_endpoint() -> String {
    #[cfg(windows)]
    {
        r"\\.\pipe\wardline_guard".to_string()
    }
    #[cfg(unix)]
    {
        use std::path::PathBuf;

        let path = match std::env::var("XDG_RUNTIME_DIR") {
            Ok(dir) if !dir.trim().is_empty() => {
                PathBuf::from(dir).join("wardline").join("guard.sock")
            }
            _ => {
                let euid = unsafe { libc::geteuid() };
                PathBuf::from(format!("/tmp/wardline-{euid}/guard.sock"))
            }
        };
        if let Some(parent) = path.parent() {
            // Never chmod a pre-existing potentially squatted/symlinked directory; only create
            // with 0o700 if missing and verify strict owner-only directory invariants.
            let _ = impl_ipc::verify_or_create_private_ipc_dir(parent, false);
        }
        path.to_string_lossy().into_owned()
    }
}

#[cfg(windows)]
pub fn serve_win32_handle<F, G>(
    raw_pipe: usize,
    max_frame_bytes: usize,
    stop: &AtomicBool,
    max_sessions: Option<usize>,
    ready_signal: Option<std::sync::mpsc::Sender<()>>,
    on_payload: F,
    on_invalid_len: G,
) -> io::Result<()>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
    G: FnMut(usize) -> Result<Vec<u8>, String>,
{
    impl_ipc::serve_win32_handle(
        raw_pipe,
        max_frame_bytes,
        stop,
        max_sessions,
        ready_signal,
        on_payload,
        on_invalid_len,
    )
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn serve_win32_pipe_concurrent<F, G>(
    pipe_name: &str,
    raw_first_pipe: isize,
    max_frame_bytes: usize,
    stop: &AtomicBool,
    max_sessions: Option<usize>,
    ready_signal: Option<std::sync::mpsc::Sender<()>>,
    on_payload: F,
    on_invalid_len: G,
) -> io::Result<()>
where
    F: Fn(&[u8]) -> Result<Vec<u8>, String> + Sync,
    G: Fn(usize) -> Result<Vec<u8>, String> + Sync,
{
    impl_ipc::serve_win32_pipe_concurrent(
        pipe_name,
        raw_first_pipe,
        max_frame_bytes,
        stop,
        max_sessions,
        ready_signal,
        on_payload,
        on_invalid_len,
    )
}

#[cfg(unix)]
pub fn serve_unix_uds<F, G>(
    sock_path: &str,
    max_frame_bytes: usize,
    stop: &AtomicBool,
    max_sessions: Option<usize>,
    ready_signal: Option<std::sync::mpsc::Sender<()>>,
    on_payload: F,
    on_invalid_len: G,
) -> io::Result<()>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
    G: FnMut(usize) -> Result<Vec<u8>, String>,
{
    impl_ipc::serve_unix_uds(
        sock_path,
        max_frame_bytes,
        stop,
        max_sessions,
        ready_signal,
        on_payload,
        on_invalid_len,
    )
}

#[cfg(unix)]
pub fn serve_unix_uds_concurrent<F, G>(
    pipe_name: &str,
    max_frame_bytes: usize,
    stop: &AtomicBool,
    max_sessions: Option<usize>,
    ready_signal: Option<std::sync::mpsc::Sender<()>>,
    on_payload: F,
    on_invalid_len: G,
) -> io::Result<()>
where
    F: Fn(&[u8]) -> Result<Vec<u8>, String> + Sync,
    G: Fn(usize) -> Result<Vec<u8>, String> + Sync,
{
    impl_ipc::serve_unix_uds_concurrent(
        pipe_name,
        max_frame_bytes,
        stop,
        max_sessions,
        ready_signal,
        on_payload,
        on_invalid_len,
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::impl_ipc::{serve_unix_uds_concurrent_with_config, UnixServerConfig};
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};

    fn make_short_uds_dir(tag: &str) -> std::path::PathBuf {
        let short_id = (uuid::Uuid::new_v4().as_u128() & 0xffff_ffff) as u32;
        let dir = std::path::PathBuf::from("/tmp").join(format!(
            "wl_ipc_{tag}_{}_{:08x}",
            std::process::id(),
            short_id
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        dir
    }

    fn frame_bytes(payload: &[u8]) -> Vec<u8> {
        let mut resp = Vec::with_capacity(4 + payload.len());
        resp.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        resp.extend_from_slice(payload);
        resp
    }

    #[test]
    fn uds_server_sets_0600_mode_and_authenticates_same_uid_peer() {
        let dir = make_short_uds_dir("m");
        let sock = dir.join("g.sock");
        let sock_str = sock.to_string_lossy().into_owned();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (tx, rx) = mpsc::channel();
        let srv_path = sock_str.clone();
        let handle = std::thread::spawn(move || {
            serve_unix_uds(
                &srv_path,
                4096,
                &stop_srv,
                Some(1),
                Some(tx),
                |payload| Ok(frame_bytes(payload)),
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });

        rx.recv().unwrap();
        let mode = std::fs::symlink_metadata(&sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let mut client = LocalIpcClient::connect(&sock_str).unwrap();
        let reply = client.exchange_framed(&frame_bytes(b"ping"), 4096).unwrap();
        assert_eq!(reply, b"ping");
        drop(client);

        handle.join().unwrap();
        assert!(
            !sock.exists(),
            "socket file must be cleaned up on server exit"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_server_rejects_squatted_parent_dir_and_non_socket_file() {
        let root = make_short_uds_dir("sq");
        let stop = AtomicBool::new(false);

        // 1. World-readable (0755) parent dir MUST fail closed.
        let wide_dir = root.join("wide");
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&wide_dir)
            .unwrap();
        std::fs::set_permissions(&wide_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let wide_err = serve_unix_uds(
            &wide_dir.join("g.sock").to_string_lossy(),
            4096,
            &stop,
            Some(1),
            None,
            |_| Ok(Vec::new()),
            |_| Ok(Vec::new()),
        )
        .expect_err("0755 parent must be rejected");
        assert_eq!(wide_err.kind(), io::ErrorKind::PermissionDenied);

        // 2. Symlink parent dir MUST fail closed.
        let priv_dir = root.join("priv");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&priv_dir)
            .unwrap();
        let sym_dir = root.join("sym_parent");
        std::os::unix::fs::symlink(&priv_dir, &sym_dir).unwrap();
        let sym_err = serve_unix_uds(
            &sym_dir.join("g.sock").to_string_lossy(),
            4096,
            &stop,
            Some(1),
            None,
            |_| Ok(Vec::new()),
            |_| Ok(Vec::new()),
        )
        .expect_err("symlink parent must be rejected");
        assert_eq!(sym_err.kind(), io::ErrorKind::PermissionDenied);

        // 3. Existing regular file at socket path MUST be rejected without unlinking it!
        let regular_file = priv_dir.join("precious.txt");
        std::fs::write(&regular_file, b"do-not-delete").unwrap();
        let file_err = serve_unix_uds(
            &regular_file.to_string_lossy(),
            4096,
            &stop,
            Some(1),
            None,
            |_| Ok(Vec::new()),
            |_| Ok(Vec::new()),
        )
        .expect_err("non-socket file must be rejected");
        assert_eq!(file_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(&regular_file).unwrap(), b"do-not-delete");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn uds_server_honors_stop_while_client_is_idle_and_drops_socket() {
        let dir = make_short_uds_dir("st");
        let sock = dir.join("g.sock");
        let sock_str = sock.to_string_lossy().into_owned();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (tx, rx) = mpsc::channel();
        let srv_path = sock_str.clone();
        let handle = std::thread::spawn(move || {
            serve_unix_uds(
                &srv_path,
                4096,
                &stop_srv,
                None,
                Some(tx),
                |_| Ok(Vec::new()),
                |_| Ok(Vec::new()),
            )
            .unwrap();
        });

        rx.recv().unwrap();
        let _idle_client = UnixStream::connect(&sock).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        stop.store(true, Ordering::Release);

        handle.join().unwrap();
        assert!(!sock.exists(), "RAII guard must remove socket on stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_concurrent_slow_client_does_not_block_fast_client() {
        let dir = make_short_uds_dir("cc");
        let sock = dir.join("g.sock");
        let sock_str = sock.to_string_lossy().into_owned();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (slow_entered_tx, slow_entered_rx) = mpsc::channel();
        let slow_entered_tx = Arc::new(Mutex::new(Some(slow_entered_tx)));
        let srv_path = sock_str.clone();

        let srv = std::thread::spawn(move || {
            serve_unix_uds_concurrent(
                &srv_path,
                4096,
                &stop_srv,
                Some(2),
                Some(ready_tx),
                move |payload| {
                    if payload == b"slow" {
                        if let Some(tx) = slow_entered_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        std::thread::sleep(Duration::from_millis(800));
                        Ok(frame_bytes(b"slow-ok"))
                    } else {
                        Ok(frame_bytes(b"fast-ok"))
                    }
                },
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });

        ready_rx.recv().unwrap();

        let slow_path = sock_str.clone();
        let slow_client = std::thread::spawn(move || {
            let mut c = LocalIpcClient::connect(&slow_path).unwrap();
            c.exchange_framed(&frame_bytes(b"slow"), 4096).unwrap()
        });

        slow_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("slow handler entered");

        let fast_start = Instant::now();
        let mut fast = LocalIpcClient::connect(&sock_str).unwrap();
        let fast_reply = fast.exchange_framed(&frame_bytes(b"fast"), 4096).unwrap();
        let fast_elapsed = fast_start.elapsed();
        drop(fast);

        assert_eq!(fast_reply, b"fast-ok");
        assert!(
            fast_elapsed < Duration::from_millis(500),
            "fast client was blocked by slow client: {fast_elapsed:?}"
        );
        assert_eq!(slow_client.join().unwrap(), b"slow-ok");

        srv.join().unwrap();
        assert!(!sock.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_concurrent_handles_burst_exceeding_max_clients() {
        let dir = make_short_uds_dir("br");
        let sock = dir.join("g.sock");
        let sock_str = sock.to_string_lossy().into_owned();
        let total = MAX_CONCURRENT_IPC_CLIENTS + 10;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::channel();
        let srv_path = sock_str.clone();

        let srv = std::thread::spawn(move || {
            serve_unix_uds_concurrent(
                &srv_path,
                4096,
                &stop_srv,
                Some(total),
                Some(ready_tx),
                |payload| {
                    std::thread::sleep(Duration::from_millis(15));
                    Ok(frame_bytes(payload))
                },
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });

        ready_rx.recv().unwrap();

        let clients: Vec<_> = (0..total)
            .map(|i| {
                let p = sock_str.clone();
                std::thread::spawn(move || {
                    let mut c = LocalIpcClient::connect_with_timeout(
                        &p,
                        Duration::from_secs(10),
                        Duration::from_secs(10),
                    )
                    .expect("burst client connect");
                    let msg = format!("burst-{i}");
                    let reply = c
                        .exchange_framed(&frame_bytes(msg.as_bytes()), 4096)
                        .unwrap();
                    assert_eq!(reply, msg.as_bytes());
                })
            })
            .collect();

        for h in clients {
            h.join().unwrap();
        }
        srv.join().unwrap();
        assert!(!sock.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_client_connect_with_timeout_times_out_on_stalled_server() {
        let dir = make_short_uds_dir("to");
        let sock = dir.join("g.sock");
        let sock_str = sock.to_string_lossy().into_owned();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let srv_path = sock_str.clone();

        let srv = std::thread::spawn(move || {
            serve_unix_uds_concurrent(
                &srv_path,
                4096,
                &stop_srv,
                Some(1),
                Some(ready_tx),
                move |_| {
                    let _ = release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5));
                    Ok(frame_bytes(b"late"))
                },
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });

        ready_rx.recv().unwrap();
        let mut client = LocalIpcClient::connect_with_timeout(
            &sock_str,
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .unwrap();
        let start = Instant::now();
        let err = client
            .exchange_framed(&frame_bytes(b"hang"), 4096)
            .expect_err("stalled server must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));

        let _ = release_tx.send(());
        drop(client);
        stop.store(true, Ordering::Release);
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_truncated_16mib_frame_fails_with_unexpected_eof_without_giant_alloc() {
        let dir = make_short_uds_dir("tr");

        // 1. Client side: server advertises a 16 MiB response body, writes 16 bytes, and closes.
        let cli_sock = dir.join("c.sock");
        let cli_sock_str = cli_sock.to_string_lossy().into_owned();
        let listener = UnixListener::bind(&cli_sock).unwrap();
        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_hdr = [0u8; 4];
            stream.read_exact(&mut req_hdr).unwrap();
            let req_len = u32::from_le_bytes(req_hdr) as usize;
            let mut req_body = vec![0u8; req_len];
            stream.read_exact(&mut req_body).unwrap();
            let fake_16mib = (16u32 * 1024 * 1024).to_le_bytes();
            stream.write_all(&fake_16mib).unwrap();
            stream.write_all(&[0xAAu8; 16]).unwrap();
            stream.flush().unwrap();
        });

        let mut client = LocalIpcClient::connect_with_timeout(
            &cli_sock_str,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .unwrap();
        let err = client
            .exchange_framed(&frame_bytes(b"hi"), 16 * 1024 * 1024)
            .expect_err("truncated 16 MiB response must fail");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        srv.join().unwrap();

        // 2. Server side: client sends a 16 MiB header + 16 bytes and closes; next client succeeds.
        let srv_sock = dir.join("s.sock");
        let srv_sock_str = srv_sock.to_string_lossy().into_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::channel();
        let srv_path = srv_sock_str.clone();
        let srv2 = std::thread::spawn(move || {
            serve_unix_uds_concurrent(
                &srv_path,
                16 * 1024 * 1024,
                &stop_srv,
                None,
                Some(ready_tx),
                |payload| Ok(frame_bytes(payload)),
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });
        ready_rx.recv().unwrap();

        {
            let mut bad = UnixStream::connect(&srv_sock).unwrap();
            bad.write_all(&(16u32 * 1024 * 1024).to_le_bytes()).unwrap();
            bad.write_all(&[0xBBu8; 16]).unwrap();
            bad.flush().unwrap();
        }
        let mut good = LocalIpcClient::connect(&srv_sock_str).unwrap();
        let reply = good
            .exchange_framed(&frame_bytes(b"ok"), 16 * 1024 * 1024)
            .unwrap();
        assert_eq!(reply, b"ok");
        drop(good);
        stop.store(true, Ordering::Release);
        srv2.join().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_long_handler_exceeding_max_conn_duration_still_delivers_reply() {
        let dir = make_short_uds_dir("lg");
        let sock = dir.join("g.sock");
        let sock_str = sock.to_string_lossy().into_owned();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::channel();
        let srv_path = sock_str.clone();

        let srv = std::thread::spawn(move || {
            serve_unix_uds_concurrent_with_config(
                &srv_path,
                UnixServerConfig {
                    max_frame_bytes: 4096,
                    max_sessions: Some(1),
                    io_deadline: Duration::from_secs(2),
                    max_conn_duration: Duration::from_millis(120),
                    max_requests_per_conn: 4,
                },
                &stop_srv,
                Some(ready_tx),
                |payload| {
                    std::thread::sleep(Duration::from_millis(260));
                    Ok(frame_bytes(payload))
                },
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });

        ready_rx.recv().unwrap();
        let mut client = LocalIpcClient::connect(&sock_str).unwrap();
        let reply = client.exchange_framed(&frame_bytes(b"long"), 4096).unwrap();
        assert_eq!(reply, b"long");
        drop(client);

        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, windows))]
mod win_tests {
    use super::impl_ipc::{
        create_first_pipe_for_test, serve_win32_handle_with_config,
        serve_win32_pipe_concurrent_with_config, OwnedWinHandle, PipeServerConfig,
    };
    use super::{serve_win32_pipe_concurrent, LocalIpcClient, MAX_CONCURRENT_IPC_CLIENTS};
    use std::io::{self, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    fn unique_pipe_name(tag: &str) -> String {
        format!(
            r"\\.\pipe\wardline_ipc_{tag}_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        )
    }

    fn frame_bytes(payload: &[u8]) -> Vec<u8> {
        let mut resp = Vec::with_capacity(4 + payload.len());
        resp.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        resp.extend_from_slice(payload);
        resp
    }

    fn create_test_first_pipe(pipe_name: &str, max_instances: u32) -> isize {
        create_first_pipe_for_test(pipe_name, max_instances)
            .expect("create hardened first test pipe")
    }

    #[test]
    fn owned_win_handle_ignores_null_and_invalid_handle_value_on_drop() {
        drop(OwnedWinHandle(std::ptr::null_mut()));
        drop(OwnedWinHandle(INVALID_HANDLE_VALUE));
    }

    #[test]
    fn win32_pipe_read_timeout_disconnects_stalled_client_without_hanging_server() {
        let pipe_name = unique_pipe_name("timeout");
        let raw_pipe = create_test_first_pipe(&pipe_name, 4) as usize;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (tx, rx) = mpsc::channel();

        let srv = std::thread::spawn(move || {
            serve_win32_handle_with_config(
                raw_pipe,
                PipeServerConfig {
                    max_frame_bytes: 4096,
                    max_sessions: Some(2),
                    io_deadline: Duration::from_millis(250),
                    max_conn_duration: Duration::from_secs(5),
                    max_requests_per_conn: 4,
                },
                &stop_srv,
                Some(tx),
                |payload| Ok(frame_bytes(payload)),
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });

        rx.recv().unwrap();

        // Session 1: stalled client writes only 2 of 4 header bytes and holds the pipe open.
        let mut stalled = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pipe_name)
            .expect("open stalled client");
        stalled.write_all(&[4u8, 0u8]).unwrap();
        stalled.flush().unwrap();

        // Session 2: healthy client connects and completes a roundtrip promptly after the
        // server times out and disconnects the stalled client without hanging in FlushFileBuffers.
        let started = Instant::now();
        std::thread::sleep(Duration::from_millis(350));
        let mut healthy = LocalIpcClient::connect(&pipe_name).expect("connect healthy");
        let reply = healthy
            .exchange_framed(&frame_bytes(b"pong"), 4096)
            .expect("roundtrip");
        assert_eq!(reply, b"pong");
        drop(healthy);
        drop(stalled);

        srv.join().expect("server exits cleanly after 2 sessions");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "server took too long to recover from stalled client: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn win32_concurrent_slow_client_does_not_block_fast_client() {
        let pipe_name = unique_pipe_name("conc");
        let first_pipe = create_test_first_pipe(&pipe_name, MAX_CONCURRENT_IPC_CLIENTS as u32);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (slow_entered_tx, slow_entered_rx) = mpsc::channel();
        let slow_entered_tx = Arc::new(Mutex::new(Some(slow_entered_tx)));
        let srv_pipe = pipe_name.clone();

        let srv = std::thread::spawn(move || {
            serve_win32_pipe_concurrent(
                &srv_pipe,
                first_pipe,
                4096,
                &stop_srv,
                Some(2),
                Some(ready_tx),
                move |payload| {
                    if payload == b"slow" {
                        if let Some(tx) = slow_entered_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        std::thread::sleep(Duration::from_millis(800));
                        Ok(frame_bytes(b"slow-ok"))
                    } else {
                        Ok(frame_bytes(b"fast-ok"))
                    }
                },
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });

        ready_rx.recv().unwrap();

        let slow_pipe = pipe_name.clone();
        let slow_client = std::thread::spawn(move || {
            let mut c = LocalIpcClient::connect(&slow_pipe).expect("connect slow");
            c.exchange_framed(&frame_bytes(b"slow"), 4096)
                .expect("slow roundtrip")
        });

        slow_entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("slow handler entered");

        let fast_start = Instant::now();
        let mut fast = LocalIpcClient::connect(&pipe_name).expect("connect fast");
        let fast_reply = fast
            .exchange_framed(&frame_bytes(b"fast"), 4096)
            .expect("fast roundtrip");
        let fast_elapsed = fast_start.elapsed();
        drop(fast);

        assert_eq!(fast_reply, b"fast-ok");
        assert!(
            fast_elapsed < Duration::from_millis(500),
            "fast client was blocked by slow client: {fast_elapsed:?}"
        );
        assert_eq!(slow_client.join().unwrap(), b"slow-ok");

        srv.join().unwrap();
    }

    #[test]
    fn win32_concurrent_recycles_handles_across_more_than_max_clients() {
        let pipe_name = unique_pipe_name("recycle");
        let first_pipe = create_test_first_pipe(&pipe_name, MAX_CONCURRENT_IPC_CLIENTS as u32);
        let total = MAX_CONCURRENT_IPC_CLIENTS + 10;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::channel();
        let srv_pipe = pipe_name.clone();

        let srv = std::thread::spawn(move || {
            serve_win32_pipe_concurrent(
                &srv_pipe,
                first_pipe,
                4096,
                &stop_srv,
                Some(total),
                Some(ready_tx),
                |payload| {
                    std::thread::sleep(Duration::from_millis(15));
                    Ok(frame_bytes(payload))
                },
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });

        ready_rx.recv().unwrap();

        let clients: Vec<_> = (0..total)
            .map(|i| {
                let p = pipe_name.clone();
                std::thread::spawn(move || {
                    let mut c = LocalIpcClient::connect_with_timeout(
                        &p,
                        Duration::from_secs(10),
                        Duration::from_secs(10),
                    )
                    .expect("burst client connect");
                    let msg = format!("burst-{i}");
                    let reply = c
                        .exchange_framed(&frame_bytes(msg.as_bytes()), 4096)
                        .expect("burst exchange");
                    assert_eq!(reply, msg.as_bytes());
                })
            })
            .collect();

        for h in clients {
            h.join().unwrap();
        }
        srv.join().unwrap();
    }

    #[test]
    fn win32_client_connect_with_timeout_times_out_on_stalled_or_busy_server() {
        // 1. I/O timeout against a server handler that stalls.
        let pipe_name = unique_pipe_name("cli_io_to");
        let first_pipe = create_test_first_pipe(&pipe_name, MAX_CONCURRENT_IPC_CLIENTS as u32);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let srv_pipe = pipe_name.clone();

        let srv = std::thread::spawn(move || {
            serve_win32_pipe_concurrent(
                &srv_pipe,
                first_pipe,
                4096,
                &stop_srv,
                Some(1),
                Some(ready_tx),
                move |_| {
                    let _ = release_rx
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5));
                    Ok(frame_bytes(b"late"))
                },
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });

        ready_rx.recv().unwrap();
        let mut client = LocalIpcClient::connect_with_timeout(
            &pipe_name,
            Duration::from_secs(2),
            Duration::from_millis(200),
        )
        .expect("connect");
        let io_start = Instant::now();
        let err = client
            .exchange_framed(&frame_bytes(b"hang"), 4096)
            .expect_err("stalled server must trigger client I/O timeout");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(io_start.elapsed() < Duration::from_secs(2));

        let _ = release_tx.send(());
        drop(client);
        stop.store(true, Ordering::Release);
        srv.join().unwrap();

        // 2. Connect timeout against a single-instance pipe occupied by another client.
        let busy_pipe = unique_pipe_name("cli_conn_to");
        let busy_wide: Vec<u16> = Path::new(&busy_pipe)
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let busy_raw = unsafe {
            CreateNamedPipeW(
                busy_wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(busy_raw, INVALID_HANDLE_VALUE);
        let _busy_srv = OwnedWinHandle(busy_raw);
        let _holder = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&busy_pipe)
            .expect("occupy sole pipe instance");

        let conn_start = Instant::now();
        let conn_err = match LocalIpcClient::connect_with_timeout(
            &busy_pipe,
            Duration::from_millis(200),
            Duration::from_millis(200),
        ) {
            Ok(_) => panic!("busy pipe must time out on connect_with_timeout"),
            Err(e) => e,
        };
        assert_eq!(conn_err.kind(), io::ErrorKind::TimedOut);
        assert!(conn_start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn win32_truncated_16mib_frame_fails_with_unexpected_eof_without_giant_alloc() {
        // 1. Client side: raw server advertises a 16 MiB body, writes 16 bytes, and disconnects.
        let cli_pipe = unique_pipe_name("trunc_cli");
        let cli_wide: Vec<u16> = Path::new(&cli_pipe)
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let raw_srv = unsafe {
            CreateNamedPipeW(
                cli_wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                65536,
                65536,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(raw_srv, INVALID_HANDLE_VALUE);
        let srv_handle = OwnedWinHandle(raw_srv);

        let srv = std::thread::spawn(move || {
            let _ = unsafe { ConnectNamedPipe(srv_handle.0, std::ptr::null_mut()) };
            let mut req = [0u8; 6];
            let mut read_total = 0usize;
            while read_total < req.len() {
                let mut got: u32 = 0;
                let ok = unsafe {
                    ReadFile(
                        srv_handle.0,
                        req[read_total..].as_mut_ptr(),
                        (req.len() - read_total) as u32,
                        &mut got,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || got == 0 {
                    break;
                }
                read_total += got as usize;
            }
            let mut payload = Vec::with_capacity(20);
            payload.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
            payload.extend_from_slice(&[0xAAu8; 16]);
            let mut written: u32 = 0;
            let _ = unsafe {
                WriteFile(
                    srv_handle.0,
                    payload.as_ptr(),
                    payload.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            // Drop `srv_handle` (CloseHandle) WITHOUT calling DisconnectNamedPipe so the
            // buffered 16 MiB header + 16 bytes remain readable by the client before EOF.
            drop(srv_handle);
        });

        let mut client = LocalIpcClient::connect_with_timeout(
            &cli_pipe,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .expect("connect truncated server");
        let err = client
            .exchange_framed(&frame_bytes(b"hi"), 16 * 1024 * 1024)
            .expect_err("truncated 16 MiB frame must fail");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        drop(client);
        srv.join().unwrap();

        // 2. Server side: client sends a 16 MiB header + 16 bytes and closes; next client succeeds.
        let srv_pipe = unique_pipe_name("trunc_srv");
        let first_pipe = create_test_first_pipe(&srv_pipe, MAX_CONCURRENT_IPC_CLIENTS as u32);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::channel();
        let srv_name = srv_pipe.clone();

        let srv2 = std::thread::spawn(move || {
            serve_win32_pipe_concurrent(
                &srv_name,
                first_pipe,
                16 * 1024 * 1024,
                &stop_srv,
                None,
                Some(ready_tx),
                |payload| Ok(frame_bytes(payload)),
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });
        ready_rx.recv().unwrap();

        {
            let mut bad = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&srv_pipe)
                .expect("open bad client");
            bad.write_all(&(16u32 * 1024 * 1024).to_le_bytes()).unwrap();
            bad.write_all(&[0xBBu8; 16]).unwrap();
            bad.flush().unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }

        let mut good = LocalIpcClient::connect(&srv_pipe).expect("connect healthy client");
        let reply = good
            .exchange_framed(&frame_bytes(b"ok"), 16 * 1024 * 1024)
            .expect("healthy roundtrip");
        assert_eq!(reply, b"ok");
        drop(good);
        stop.store(true, Ordering::Release);
        srv2.join().unwrap();
    }

    #[test]
    fn win32_long_handler_exceeding_max_conn_duration_still_delivers_reply() {
        let pipe_name = unique_pipe_name("long_reply");
        let first_pipe = create_test_first_pipe(&pipe_name, MAX_CONCURRENT_IPC_CLIENTS as u32);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (ready_tx, ready_rx) = mpsc::channel();
        let srv_pipe = pipe_name.clone();

        let srv = std::thread::spawn(move || {
            serve_win32_pipe_concurrent_with_config(
                &srv_pipe,
                first_pipe,
                PipeServerConfig {
                    max_frame_bytes: 4096,
                    max_sessions: Some(1),
                    io_deadline: Duration::from_secs(2),
                    max_conn_duration: Duration::from_millis(120),
                    max_requests_per_conn: 4,
                },
                &stop_srv,
                Some(ready_tx),
                |payload| {
                    std::thread::sleep(Duration::from_millis(260));
                    Ok(frame_bytes(payload))
                },
                |_| Ok(vec![0, 0, 0, 0]),
            )
            .unwrap();
        });

        ready_rx.recv().unwrap();
        let mut client = LocalIpcClient::connect(&pipe_name).expect("connect");
        let reply = client
            .exchange_framed(&frame_bytes(b"long"), 4096)
            .expect("long handler reply must still be delivered");
        assert_eq!(reply, b"long");
        drop(client);

        srv.join().unwrap();
    }
}

#[cfg(test)]
mod default_endpoint_tests {
    use super::*;

    #[test]
    fn install_shutdown_handler_is_idempotent() {
        let stop = Arc::new(AtomicBool::new(false));
        install_shutdown_handler(Arc::clone(&stop)).expect("first install");
        install_shutdown_handler(Arc::clone(&stop)).expect("second install");
        assert!(!stop.load(Ordering::Acquire));
        assert!(!shutdown_signal_received());
    }

    #[test]
    fn default_ipc_endpoint_matches_platform_convention() {
        let endpoint = default_ipc_endpoint();
        #[cfg(windows)]
        {
            assert_eq!(endpoint, r"\\.\pipe\wardline_guard");
        }
        #[cfg(unix)]
        {
            assert!(
                endpoint.ends_with("/guard.sock"),
                "unexpected unix endpoint: {endpoint}"
            );
            match std::env::var("XDG_RUNTIME_DIR") {
                Ok(dir) if !dir.trim().is_empty() => {
                    let expected = std::path::PathBuf::from(dir)
                        .join("wardline")
                        .join("guard.sock");
                    assert_eq!(endpoint, expected.to_string_lossy());
                }
                _ => {
                    let euid = unsafe { libc::geteuid() };
                    assert_eq!(endpoint, format!("/tmp/wardline-{euid}/guard.sock"));
                }
            }
        }
    }
}
