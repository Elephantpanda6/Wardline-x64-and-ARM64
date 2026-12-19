use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CLIENT_IO_DEADLINE: Duration = Duration::from_secs(30);
const MAX_REQUESTS_PER_CONNECTION: usize = 256;
const MAX_CONNECTION_DURATION: Duration = Duration::from_secs(120);

static SHUTDOWN_HANDLER_LOCK: Mutex<()> = Mutex::new(());
static SHUTDOWN_HANDLER_INSTALLED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_SIGNALED: AtomicBool = AtomicBool::new(false);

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
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, BOOL, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_MORE_DATA,
        ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows_sys::Win32::System::Console::{
        SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
        CTRL_SHUTDOWN_EVENT,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, DisconnectNamedPipe, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    use super::{
        should_stop, CLIENT_IO_DEADLINE, MAX_CONNECTION_DURATION, MAX_REQUESTS_PER_CONNECTION,
        SHUTDOWN_SIGNALED,
    };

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

    impl Drop for OwnedWinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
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

    fn cancel_and_drain_overlapped(pipe: HANDLE, ov: &mut OVERLAPPED) {
        unsafe {
            let _ = CancelIoEx(pipe, ov);
            let mut transferred: u32 = 0;
            let _ = GetOverlappedResult(pipe, ov, &mut transferred, 1);
        }
    }

    fn wait_overlapped_or_stop(
        pipe: HANDLE,
        event: HANDLE,
        ov: &mut OVERLAPPED,
        stop: &AtomicBool,
        deadline: Option<Instant>,
    ) -> io::Result<u32> {
        loop {
            if should_stop(stop) {
                cancel_and_drain_overlapped(pipe, ov);
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "server shutdown requested",
                ));
            }
            let wait_ms = if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    cancel_and_drain_overlapped(pipe, ov);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "IPC I/O deadline exceeded",
                    ));
                }
                let rem = dl.saturating_duration_since(now);
                u32::try_from(rem.as_millis().min(100))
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
                cancel_and_drain_overlapped(pipe, ov);
                return Err(io::Error::from_raw_os_error(err as i32));
            }
        }
    }

    fn accept_client(pipe: HANDLE, event: HANDLE, stop: &AtomicBool) -> io::Result<()> {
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
            ERROR_PIPE_CONNECTED => Ok(()),
            ERROR_IO_PENDING => {
                let _ = wait_overlapped_or_stop(pipe, event, &mut ov, stop, None)?;
                Ok(())
            }
            other => Err(io::Error::from_raw_os_error(other as i32)),
        }
    }

    fn read_exact_overlapped(
        pipe: HANDLE,
        event: HANDLE,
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
                    "IPC I/O deadline exceeded",
                ));
            }
            unsafe {
                let _ = ResetEvent(event);
            }
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = event;
            let rem = u32::try_from(buf.len() - offset).unwrap_or(u32::MAX);
            let mut read_now: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    pipe,
                    buf[offset..].as_mut_ptr(),
                    rem,
                    &mut read_now,
                    &mut ov,
                )
            };
            if ok != 0 {
                if read_now == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe EOF"));
                }
                offset += read_now as usize;
                continue;
            }
            let err = unsafe { GetLastError() };
            match err {
                ERROR_MORE_DATA => {
                    let mut got: u32 = 0;
                    let ok = unsafe { GetOverlappedResult(pipe, &ov, &mut got, 1) };
                    let advanced = if ok != 0 || unsafe { GetLastError() } == ERROR_MORE_DATA {
                        got as usize
                    } else {
                        read_now as usize
                    };
                    if advanced == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "pipe closed on partial message",
                        ));
                    }
                    offset += advanced;
                }
                ERROR_IO_PENDING => {
                    let got = wait_overlapped_or_stop(pipe, event, &mut ov, stop, Some(deadline))?;
                    if got == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
                    }
                    offset += got as usize;
                }
                ERROR_BROKEN_PIPE => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "client disconnected",
                    ));
                }
                other => return Err(io::Error::from_raw_os_error(other as i32)),
            }
        }
        Ok(())
    }

    fn write_all_overlapped(
        pipe: HANDLE,
        event: HANDLE,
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
                    "IPC I/O deadline exceeded",
                ));
            }
            unsafe {
                let _ = ResetEvent(event);
            }
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = event;
            let rem = u32::try_from(buf.len() - offset).unwrap_or(u32::MAX);
            let mut written: u32 = 0;
            let ok = unsafe { WriteFile(pipe, buf[offset..].as_ptr(), rem, &mut written, &mut ov) };
            if ok != 0 {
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
                let sent = wait_overlapped_or_stop(pipe, event, &mut ov, stop, Some(deadline))?;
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

    pub(super) fn serve_win32_handle_with_config<F, G>(
        raw_pipe: usize,
        cfg: PipeServerConfig,
        stop: &AtomicBool,
        ready_signal: Option<std::sync::mpsc::Sender<()>>,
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

            let conn_deadline = Instant::now() + cfg.max_conn_duration;
            let mut requests = 0usize;

            while !should_stop(stop) {
                let now = Instant::now();
                if now >= conn_deadline {
                    break;
                }
                let req_deadline = if requests >= cfg.max_requests_per_conn {
                    (now + cfg.io_deadline.min(Duration::from_millis(500))).min(conn_deadline)
                } else {
                    (now + cfg.io_deadline).min(conn_deadline)
                };

                let mut hdr = [0u8; 4];
                if read_exact_overlapped(pipe.0, event.0, &mut hdr, stop, req_deadline).is_err() {
                    break;
                }
                if requests >= cfg.max_requests_per_conn {
                    break;
                }

                let len = u32::from_le_bytes(hdr) as usize;
                let invalid_len = len == 0 || len > cfg.max_frame_bytes;
                let wire = if invalid_len {
                    on_invalid_len(len).map_err(io::Error::other)?
                } else {
                    let mut payload = vec![0u8; len];
                    if read_exact_overlapped(pipe.0, event.0, &mut payload, stop, req_deadline)
                        .is_err()
                    {
                        break;
                    }
                    on_payload(&payload).map_err(io::Error::other)?
                };

                let write_deadline = (Instant::now() + cfg.io_deadline).min(conn_deadline);
                if write_all_overlapped(pipe.0, event.0, &wire, stop, write_deadline).is_err()
                    || invalid_len
                {
                    break;
                }
                requests += 1;
            }

            unsafe {
                let _ = DisconnectNamedPipe(pipe.0);
            }
            served += 1;
        }
        Ok(())
    }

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

    pub struct LocalIpcClient {
        stream: File,
    }

    impl LocalIpcClient {
        pub fn connect(pipe_name: &str) -> io::Result<Self> {
            let wide: Vec<u16> = Path::new(pipe_name)
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            for attempt in 0..140 {
                match OpenOptions::new().read(true).write(true).open(pipe_name) {
                    Ok(file) => return Ok(Self { stream: file }),
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && attempt < 139 => {
                        let waited = unsafe { WaitNamedPipeW(wide.as_ptr(), 250) };
                        if waited == 0 {
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "named pipe busy after retries",
            ))
        }

        pub fn exchange_framed(
            &mut self,
            wire: &[u8],
            max_frame_bytes: usize,
        ) -> io::Result<Vec<u8>> {
            self.stream.write_all(wire)?;
            self.stream.flush()?;
            let mut hdr = [0u8; 4];
            self.stream.read_exact(&mut hdr)?;
            let len = u32::from_le_bytes(hdr) as usize;
            if len == 0 || len > max_frame_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("response frame length {len} outside 1..={max_frame_bytes}"),
                ));
            }
            let mut body = vec![0u8; len];
            self.stream.read_exact(&mut body)?;
            Ok(body)
        }
    }
}

#[cfg(unix)]
mod impl_ipc {
    use std::io::{self, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    use super::{
        should_stop, CLIENT_IO_DEADLINE, MAX_CONNECTION_DURATION, MAX_REQUESTS_PER_CONNECTION,
        SHUTDOWN_SIGNALED,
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

        let meta = std::fs::symlink_metadata(parent)?;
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
            && (parent == Path::new("/tmp") || parent == std::env::temp_dir().as_path());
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

    fn read_exact_with_stop(
        stream: &mut UnixStream,
        buf: &mut [u8],
        stop: &AtomicBool,
        deadline: Duration,
    ) -> io::Result<()> {
        let start = Instant::now();
        let mut offset = 0usize;
        while offset < buf.len() {
            if should_stop(stop) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "server shutdown requested",
                ));
            }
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
                    if start.elapsed() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "client read deadline exceeded",
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn write_all_with_stop(
        stream: &mut UnixStream,
        buf: &[u8],
        stop: &AtomicBool,
        deadline: Duration,
    ) -> io::Result<()> {
        let start = Instant::now();
        let mut offset = 0usize;
        while offset < buf.len() {
            if should_stop(stop) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "server shutdown requested",
                ));
            }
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
                    if start.elapsed() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "client write deadline exceeded",
                        ));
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
            let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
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

    pub fn serve_unix_uds<F, G>(
        sock_path_str: &str,
        max_frame_bytes: usize,
        stop: &AtomicBool,
        max_sessions: Option<usize>,
        ready_signal: Option<std::sync::mpsc::Sender<()>>,
        mut on_payload: F,
        mut on_invalid_len: G,
    ) -> io::Result<()>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
        G: FnMut(usize) -> Result<Vec<u8>, String>,
    {
        let sock_path = Path::new(sock_path_str);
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
                        format!("refusing symlink at unix socket path '{sock_path_str}'"),
                    ));
                }
                if !meta.file_type().is_socket() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing to overwrite non-socket file at unix socket path '{sock_path_str}'"
                        ),
                    ));
                }
                if UnixStream::connect(sock_path).is_ok() {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!(
                            "socket '{sock_path_str}' is already owned by an active guard daemon"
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
        let _sock_cleanup = SocketCleanupGuard(sock_path);
        std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        if let Some(tx) = ready_signal {
            let _ = tx.send(());
        }

        let mut served = 0usize;
        while !should_stop(stop) {
            if let Some(limit) = max_sessions {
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
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };

            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(CLIENT_IO_POLL));
            let _ = stream.set_write_timeout(Some(CLIENT_IO_POLL));
            if verify_peer_uid(&stream).is_err() {
                continue;
            }

            let conn_deadline = Instant::now() + MAX_CONNECTION_DURATION;
            let mut requests = 0usize;

            while !should_stop(stop) {
                if requests >= MAX_REQUESTS_PER_CONNECTION {
                    break;
                }
                let remaining_conn = match conn_deadline.checked_duration_since(Instant::now()) {
                    Some(rem) if !rem.is_zero() => rem,
                    _ => break,
                };
                let req_timeout = CLIENT_IO_DEADLINE.min(remaining_conn);

                let mut hdr = [0u8; 4];
                if read_exact_with_stop(&mut stream, &mut hdr, stop, req_timeout).is_err() {
                    break;
                }

                let len = u32::from_le_bytes(hdr) as usize;
                let invalid_len = len == 0 || len > max_frame_bytes;
                let wire = if invalid_len {
                    on_invalid_len(len).map_err(io::Error::other)?
                } else {
                    let mut payload = vec![0u8; len];
                    let payload_rem = match conn_deadline.checked_duration_since(Instant::now()) {
                        Some(rem) if !rem.is_zero() => rem,
                        _ => break,
                    };
                    if read_exact_with_stop(
                        &mut stream,
                        &mut payload,
                        stop,
                        CLIENT_IO_DEADLINE.min(payload_rem),
                    )
                    .is_err()
                    {
                        break;
                    }
                    on_payload(&payload).map_err(io::Error::other)?
                };

                let write_rem = match conn_deadline.checked_duration_since(Instant::now()) {
                    Some(rem) if !rem.is_zero() => rem,
                    _ => break,
                };
                if write_all_with_stop(&mut stream, &wire, stop, CLIENT_IO_DEADLINE.min(write_rem))
                    .is_err()
                    || stream.flush().is_err()
                    || invalid_len
                {
                    break;
                }
                requests += 1;
            }
            served += 1;
        }

        Ok(())
    }

    pub struct LocalIpcClient {
        stream: UnixStream,
    }

    impl LocalIpcClient {
        pub fn connect(pipe_name: &str) -> io::Result<Self> {
            for attempt in 0..40 {
                match UnixStream::connect(pipe_name) {
                    Ok(stream) => {
                        verify_peer_uid(&stream)?;
                        return Ok(Self { stream });
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) && attempt < 39 =>
                    {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "unix socket busy after retries",
            ))
        }

        pub fn exchange_framed(
            &mut self,
            wire: &[u8],
            max_frame_bytes: usize,
        ) -> io::Result<Vec<u8>> {
            self.stream.write_all(wire)?;
            self.stream.flush()?;
            let mut hdr = [0u8; 4];
            self.stream.read_exact(&mut hdr)?;
            let len = u32::from_le_bytes(hdr) as usize;
            if len == 0 || len > max_frame_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("response frame length {len} outside 1..={max_frame_bytes}"),
                ));
            }
            let mut body = vec![0u8; len];
            self.stream.read_exact(&mut body)?;
            Ok(body)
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn uds_server_sets_0600_mode_and_authenticates_same_uid_peer() {
        let short_id = (uuid::Uuid::new_v4().as_u128() & 0xffff_ffff) as u32;
        let dir = std::path::PathBuf::from("/tmp").join(format!(
            "wl_ipc_{}_{:08x}",
            std::process::id(),
            short_id
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let sock = dir.join("g.sock");
        let sock_str = sock.to_string_lossy().into_owned();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel();
        let srv_path = sock_str.clone();
        let handle = std::thread::spawn(move || {
            serve_unix_uds(
                &srv_path,
                4096,
                &stop_srv,
                Some(1),
                Some(tx),
                |payload| {
                    let mut resp = Vec::with_capacity(4 + payload.len());
                    resp.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                    resp.extend_from_slice(payload);
                    Ok(resp)
                },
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
        let mut wire = Vec::new();
        wire.extend_from_slice(&4u32.to_le_bytes());
        wire.extend_from_slice(b"ping");
        let reply = client.exchange_framed(&wire, 4096).unwrap();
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
        let short_id = (uuid::Uuid::new_v4().as_u128() & 0xffff_ffff) as u32;
        let root = std::path::PathBuf::from("/tmp").join(format!(
            "wl_ipc_sq_{}_{:08x}",
            std::process::id(),
            short_id
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();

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
        let short_id = (uuid::Uuid::new_v4().as_u128() & 0xffff_ffff) as u32;
        let dir = std::path::PathBuf::from("/tmp").join(format!(
            "wl_ipc_stop_{}_{:08x}",
            std::process::id(),
            short_id
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let sock = dir.join("g.sock");
        let sock_str = sock.to_string_lossy().into_owned();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel();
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
        // Connect an idle client that never sends any bytes, then signal stop.
        let _idle_client = UnixStream::connect(&sock).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        stop.store(true, Ordering::Release);

        handle.join().unwrap();
        assert!(!sock.exists(), "RAII guard must remove socket on stop");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, windows))]
mod win_tests {
    use super::impl_ipc::{serve_win32_handle_with_config, OwnedWinHandle, PipeServerConfig};
    use super::LocalIpcClient;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    #[test]
    fn owned_win_handle_ignores_null_and_invalid_handle_value_on_drop() {
        drop(OwnedWinHandle(std::ptr::null_mut()));
        drop(OwnedWinHandle(INVALID_HANDLE_VALUE));
    }

    #[test]
    fn win32_pipe_read_timeout_disconnects_stalled_client_without_hanging_server() {
        let pipe_name = format!(
            r"\\.\pipe\wardline_ipc_timeout_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        let wide: Vec<u16> = Path::new(&pipe_name)
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let raw_handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                4,
                65536,
                65536,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(raw_handle, INVALID_HANDLE_VALUE);
        let raw_pipe = raw_handle as usize;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel();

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
                |payload| {
                    let mut resp = Vec::with_capacity(4 + payload.len());
                    resp.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                    resp.extend_from_slice(payload);
                    Ok(resp)
                },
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
        let mut wire = Vec::new();
        wire.extend_from_slice(&4u32.to_le_bytes());
        wire.extend_from_slice(b"pong");
        let reply = healthy.exchange_framed(&wire, 4096).expect("roundtrip");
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
