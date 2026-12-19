use std::io;
use std::sync::atomic::AtomicBool;

#[cfg(windows)]
mod impl_ipc {
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_MORE_DATA,
        ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, ReadFile, WriteFile};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, DisconnectNamedPipe, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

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
    ) -> io::Result<u32> {
        loop {
            if stop.load(Ordering::Acquire) {
                cancel_and_drain_overlapped(pipe, ov);
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "server shutdown requested",
                ));
            }
            let w = unsafe { WaitForSingleObject(event, 100) };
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
                let _ = wait_overlapped_or_stop(pipe, event, &mut ov, stop)?;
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
    ) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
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
                    let got = wait_overlapped_or_stop(pipe, event, &mut ov, stop)?;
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
    ) -> io::Result<()> {
        let mut offset = 0usize;
        while offset < buf.len() {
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
                let sent = wait_overlapped_or_stop(pipe, event, &mut ov, stop)?;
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

    pub fn serve_win32_handle<F, G>(
        raw_pipe: usize,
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
        let pipe = OwnedWinHandle(raw_pipe as HANDLE);
        let event = new_manual_event()?;

        if let Some(tx) = ready_signal {
            let _ = tx.send(());
        }

        let mut served = 0usize;
        while !stop.load(Ordering::Acquire) {
            if let Some(limit) = max_sessions {
                if served >= limit {
                    break;
                }
            }

            match accept_client(pipe.0, event.0, stop) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => break,
                Err(e) => return Err(e),
            }

            loop {
                let mut hdr = [0u8; 4];
                if read_exact_overlapped(pipe.0, event.0, &mut hdr, stop).is_err() {
                    break;
                }

                let len = u32::from_le_bytes(hdr) as usize;
                let invalid_len = len == 0 || len > max_frame_bytes;
                let wire = if invalid_len {
                    on_invalid_len(len).map_err(io::Error::other)?
                } else {
                    let mut payload = vec![0u8; len];
                    if read_exact_overlapped(pipe.0, event.0, &mut payload, stop).is_err() {
                        break;
                    }
                    on_payload(&payload).map_err(io::Error::other)?
                };

                if write_all_overlapped(pipe.0, event.0, &wire, stop).is_err() || invalid_len {
                    break;
                }
            }

            unsafe {
                let _ = FlushFileBuffers(pipe.0);
                let _ = DisconnectNamedPipe(pipe.0);
            }
            served += 1;
        }
        Ok(())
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

    const CLIENT_IO_POLL: Duration = Duration::from_millis(200);
    const CLIENT_IO_DEADLINE: Duration = Duration::from_secs(30);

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
            if stop.load(Ordering::Acquire) {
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
            if stop.load(Ordering::Acquire) {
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
        while !stop.load(Ordering::Acquire) {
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

            while !stop.load(Ordering::Acquire) {
                let mut hdr = [0u8; 4];
                if read_exact_with_stop(&mut stream, &mut hdr, stop, CLIENT_IO_DEADLINE).is_err() {
                    break;
                }

                let len = u32::from_le_bytes(hdr) as usize;
                let invalid_len = len == 0 || len > max_frame_bytes;
                let wire = if invalid_len {
                    on_invalid_len(len).map_err(io::Error::other)?
                } else {
                    let mut payload = vec![0u8; len];
                    if read_exact_with_stop(&mut stream, &mut payload, stop, CLIENT_IO_DEADLINE)
                        .is_err()
                    {
                        break;
                    }
                    on_payload(&payload).map_err(io::Error::other)?
                };

                if write_all_with_stop(&mut stream, &wire, stop, CLIENT_IO_DEADLINE).is_err()
                    || stream.flush().is_err()
                    || invalid_len
                {
                    break;
                }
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
                    Ok(stream) => return Ok(Self { stream }),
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
    use super::impl_ipc::OwnedWinHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

    #[test]
    fn owned_win_handle_ignores_null_and_invalid_handle_value_on_drop() {
        drop(OwnedWinHandle(std::ptr::null_mut()));
        drop(OwnedWinHandle(INVALID_HANDLE_VALUE));
    }
}

#[cfg(test)]
mod default_endpoint_tests {
    use super::*;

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
