use std::collections::hash_map::RandomState;
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::protocol::{
    read_guest_frame, write_guest_frame, GuestRequest, GuestResponse, MAX_EXEC_TIMEOUT_MS,
    MAX_GUEST_FRAME_BYTES, MAX_OUTPUT_BYTES,
};
use crate::validator::{
    is_symlink_or_reparse, resolve_confined_workspace_path, validate_exec_request, GUEST_FIXED_PATH,
};

const MAX_EXEC_CAPTURE_BYTES: usize = 1_048_576;
const POST_EXIT_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

static PUT_TEMP_NONCE_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[cfg(unix)]
fn unix_nofollow_flag() -> i32 {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        0o100_000 // 0x8000 on Linux aarch64
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    {
        0o400_000 // 0x20000 on Linux x86_64/x86/riscv64
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "aarch64"),
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
        ),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn unix_nonblock_flag() -> i32 {
    #[cfg(target_os = "linux")]
    {
        0o004_000 // 0x800 on Linux x86_64/aarch64/x86/riscv64
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn is_unix_symlink_open_err(err: &io::Error) -> bool {
    let Some(code) = err.raw_os_error() else {
        return false;
    };
    #[cfg(target_os = "linux")]
    {
        code == 40 // ELOOP
    }
    #[cfg(target_os = "macos")]
    {
        code == 62 // ELOOP
    }
    #[cfg(target_os = "freebsd")]
    {
        code == 62 || code == 31 // ELOOP or EMLINK
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        let _ = code;
        false
    }
}

fn unpredictable_put_temp_name(put_count: u64) -> String {
    let seq = PUT_TEMP_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let mut h1 = RandomState::new().build_hasher();
    h1.write_u32(std::process::id());
    h1.write_u64(put_count);
    h1.write_u64(seq);
    h1.write_u128(nanos);
    let hi = h1.finish();

    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(hi);
    h2.write_u64(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let lo = h2.finish();

    format!(".wl_put_{hi:016x}{lo:016x}.tmp")
}

/// Reads up to `cap` bytes from `reader`, then continues draining any remaining bytes
/// until EOF so the child process never receives `SIGPIPE`/`EPIPE` on over-cap output.
/// Retries transparently on `EINTR`.
fn read_capped_and_drain<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let mut scratch = [0u8; 4096];
    let mut truncated = false;
    loop {
        match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                let avail = cap.saturating_sub(buf.len());
                let take = avail.min(n);
                if take > 0 {
                    buf.extend_from_slice(&scratch[..take]);
                }
                if n > take {
                    truncated = true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (buf, truncated)
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    reader: Option<R>,
    cap: usize,
) -> Option<mpsc::Receiver<(Vec<u8>, bool)>> {
    let reader = reader?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let res = read_capped_and_drain(reader, cap);
        let _ = tx.send(res);
    });
    Some(rx)
}

fn collect_bounded_reader(
    rx: Option<mpsc::Receiver<(Vec<u8>, bool)>>,
    deadline: Instant,
) -> (Vec<u8>, bool) {
    let Some(rx) = rx else {
        return (Vec::new(), false);
    };
    let rem = deadline.saturating_duration_since(Instant::now());
    rx.recv_timeout(rem).unwrap_or_else(|_| (Vec::new(), true))
}

fn clamp_exec_timeout_ms(timeout_ms: Option<u32>) -> u32 {
    timeout_ms.unwrap_or(30_000).clamp(50, MAX_EXEC_TIMEOUT_MS)
}

pub struct GuestAgentHandler {
    workspace_root: PathBuf,
    exec_count: u64,
    put_file_count: u64,
    get_file_count: u64,
}

impl GuestAgentHandler {
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            exec_count: 0,
            put_file_count: 0,
            get_file_count: 0,
        }
    }

    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Processes a single `GuestRequest` and returns `(response, should_shutdown)`.
    pub fn handle(&mut self, req: GuestRequest) -> (GuestResponse, bool) {
        match req {
            GuestRequest::Heartbeat => (
                GuestResponse::HeartbeatAck {
                    pid: std::process::id(),
                    workspace: self.workspace_root.display().to_string(),
                },
                false,
            ),
            GuestRequest::Metrics => (
                GuestResponse::MetricsAck {
                    pid: std::process::id(),
                    exec_count: self.exec_count,
                    put_file_count: self.put_file_count,
                    get_file_count: self.get_file_count,
                },
                false,
            ),
            GuestRequest::Shutdown => (GuestResponse::ShutdownAck, true),
            GuestRequest::PutFile {
                rel_path,
                content_b64,
                executable,
            } => {
                self.put_file_count = self.put_file_count.saturating_add(1);
                (
                    self.handle_put_file(&rel_path, &content_b64, executable),
                    false,
                )
            }
            GuestRequest::GetFile {
                rel_path,
                max_bytes,
            } => {
                self.get_file_count = self.get_file_count.saturating_add(1);
                (self.handle_get_file(&rel_path, max_bytes), false)
            }
            GuestRequest::Exec {
                executable,
                args,
                working_dir,
                env,
                timeout_ms,
            } => {
                self.exec_count = self.exec_count.saturating_add(1);
                (
                    self.handle_exec(&executable, &args, working_dir.as_deref(), &env, timeout_ms),
                    false,
                )
            }
        }
    }

    fn verify_put_parent_and_target(&self, rel_path: &str, target: &Path) -> Result<(), String> {
        let rechecked = resolve_confined_workspace_path(&self.workspace_root, rel_path)
            .map_err(|e| e.to_string())?;
        if rechecked != target {
            return Err("target path changed during validation".into());
        }
        let Some(parent) = target.parent() else {
            return Err("target path has no parent directory".into());
        };
        if !parent.starts_with(&self.workspace_root) {
            return Err(format!(
                "target parent '{}' escaped workspace root",
                parent.display()
            ));
        }
        let parent_meta = fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
        if is_symlink_or_reparse(&parent_meta) || !parent_meta.is_dir() {
            return Err(format!(
                "target parent '{}' must be a real directory inside workspace",
                parent.display()
            ));
        }
        match fs::symlink_metadata(target) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(format!(
                        "target '{}' is a symlink or reparse point",
                        target.display()
                    ));
                }
                if meta.is_dir() {
                    return Err(format!("target '{}' is a directory", target.display()));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        Ok(())
    }

    fn handle_put_file(
        &self,
        rel_path: &str,
        content_b64: &str,
        executable: bool,
    ) -> GuestResponse {
        let bytes = match B64.decode(content_b64.as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                return GuestResponse::error(
                    "invalid_base64",
                    format!("PutFile base64 decode failed: {e}"),
                );
            }
        };
        if bytes.len() > MAX_GUEST_FRAME_BYTES {
            return GuestResponse::error(
                "file_too_large",
                format!("PutFile size {} exceeds frame limit", bytes.len()),
            );
        }

        let target = match resolve_confined_workspace_path(&self.workspace_root, rel_path) {
            Ok(p) => p,
            Err(e) => {
                return GuestResponse::error("path_violation", e.to_string());
            }
        };

        let Some(parent) = target.parent() else {
            return GuestResponse::error("path_violation", "missing target parent directory");
        };
        if !parent.starts_with(&self.workspace_root) {
            return GuestResponse::error(
                "path_violation",
                format!(
                    "target parent '{}' escaped workspace root",
                    parent.display()
                ),
            );
        }

        if let Err(e) = fs::create_dir_all(parent) {
            return GuestResponse::error("io_error", e.to_string());
        }

        // Verify parent directory is non-symlink inside workspace_root and target is not a
        // symlink/reparse/directory right before creating the temp file.
        if let Err(msg) = self.verify_put_parent_and_target(rel_path, &target) {
            return GuestResponse::error("path_violation", msg);
        }

        let tmp_path = parent.join(unpredictable_put_temp_name(self.put_file_count));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if executable { 0o700 } else { 0o600 })
                .custom_flags(unix_nofollow_flag());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
        }

        match opts.open(&tmp_path) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) {
                    let _ = fs::remove_file(&tmp_path);
                    return GuestResponse::error("io_error", e.to_string());
                }
                drop(f);
                // Re-verify parent & target confinement right before rename.
                if let Err(msg) = self.verify_put_parent_and_target(rel_path, &target) {
                    let _ = fs::remove_file(&tmp_path);
                    return GuestResponse::error("path_violation", msg);
                }
                if let Err(e) = fs::rename(&tmp_path, &target) {
                    let _ = fs::remove_file(&tmp_path);
                    return GuestResponse::error("io_error", e.to_string());
                }
                #[cfg(not(unix))]
                let _ = executable;
                GuestResponse::PutFileOk {
                    rel_path: rel_path.to_string(),
                    bytes_written: bytes.len(),
                }
            }
            Err(e) => GuestResponse::error("io_error", e.to_string()),
        }
    }

    fn handle_get_file(&self, rel_path: &str, max_bytes: Option<usize>) -> GuestResponse {
        let target = match resolve_confined_workspace_path(&self.workspace_root, rel_path) {
            Ok(p) => p,
            Err(e) => {
                return GuestResponse::error("path_violation", e.to_string());
            }
        };

        let pre_meta = match fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(e) => {
                return GuestResponse::error("io_error", e.to_string());
            }
        };
        if is_symlink_or_reparse(&pre_meta) {
            return GuestResponse::error(
                "path_violation",
                format!("symlink/reparse read blocked at '{}'", target.display()),
            );
        }
        if !pre_meta.is_file() {
            return GuestResponse::error(
                "path_violation",
                format!("target '{}' is not a regular file", target.display()),
            );
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(unix_nofollow_flag() | unix_nonblock_flag());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let f = match opts.open(&target) {
            Ok(f) => f,
            Err(e) => {
                #[cfg(unix)]
                if is_unix_symlink_open_err(&e) {
                    return GuestResponse::error(
                        "path_violation",
                        format!("symlink open blocked at '{}'", target.display()),
                    );
                }
                return GuestResponse::error("io_error", e.to_string());
            }
        };

        let fd_meta = match f.metadata() {
            Ok(m) => m,
            Err(e) => return GuestResponse::error("io_error", e.to_string()),
        };
        if !fd_meta.is_file() {
            return GuestResponse::error(
                "path_violation",
                format!(
                    "opened handle for '{}' is not a regular file",
                    target.display()
                ),
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fd_meta.dev() != pre_meta.dev() || fd_meta.ino() != pre_meta.ino() {
                return GuestResponse::error(
                    "path_violation",
                    format!("file identity changed while opening '{}'", target.display()),
                );
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (fd_meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return GuestResponse::error(
                    "path_violation",
                    format!("reparse point read blocked at '{}'", target.display()),
                );
            }
        }

        let cap = max_bytes.unwrap_or(MAX_OUTPUT_BYTES).min(MAX_OUTPUT_BYTES);
        let mut buf = Vec::new();
        if let Err(e) = f.take((cap as u64) + 1).read_to_end(&mut buf) {
            return GuestResponse::error("io_error", e.to_string());
        }
        let truncated = buf.len() > cap;
        if truncated {
            buf.truncate(cap);
        }
        GuestResponse::GetFileOk {
            rel_path: rel_path.to_string(),
            content_b64: B64.encode(&buf),
            truncated,
        }
    }

    fn handle_exec(
        &self,
        executable: &str,
        args: &[String],
        working_dir: Option<&str>,
        env: &[(String, String)],
        timeout_ms: Option<u32>,
    ) -> GuestResponse {
        if let Err(e) = validate_exec_request(executable, args, working_dir, env) {
            return GuestResponse::error("validation_failed", e.to_string());
        }

        let cwd = match working_dir {
            None | Some(".") => self.workspace_root.clone(),
            Some(rel) => match resolve_confined_workspace_path(&self.workspace_root, rel) {
                Ok(p) => p,
                Err(e) => {
                    return GuestResponse::error("path_violation", e.to_string());
                }
            },
        };

        let mut cmd = Command::new(executable);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
            cmd.env("PATH", GUEST_FIXED_PATH);
        }
        #[cfg(windows)]
        {
            let _ = GUEST_FIXED_PATH;
            if let Ok(sr) = std::env::var("SystemRoot") {
                cmd.env("SystemRoot", &sr);
                cmd.env("PATH", format!(r"{sr}\System32"));
            }
        }

        for (k, v) in env {
            // Never inject unresolved secret placeholders into guest OS environment directly.
            if !v.starts_with("secret:") {
                cmd.env(k, v);
            }
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return GuestResponse::error("spawn_failed", e.to_string());
            }
        };

        let stream_cap = MAX_OUTPUT_BYTES.min(MAX_EXEC_CAPTURE_BYTES);
        let out_rx = spawn_bounded_reader(child.stdout.take(), stream_cap);
        let err_rx = spawn_bounded_reader(child.stderr.take(), stream_cap);

        let timeout = Duration::from_millis(u64::from(clamp_exec_timeout_ms(timeout_ms)));
        let start = Instant::now();
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        timed_out = true;
                        let _ = child.kill();
                        break child.wait().unwrap_or_else(|_| {
                            // Fallback status if wait fails after kill
                            #[cfg(unix)]
                            {
                                use std::os::unix::process::ExitStatusExt;
                                std::process::ExitStatus::from_raw(9)
                            }
                            #[cfg(windows)]
                            {
                                use std::os::windows::process::ExitStatusExt;
                                std::process::ExitStatus::from_raw(1)
                            }
                        });
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let drain_deadline = Instant::now() + POST_EXIT_DRAIN_TIMEOUT;
                    let _ = collect_bounded_reader(out_rx, drain_deadline);
                    let _ = collect_bounded_reader(err_rx, drain_deadline);
                    return GuestResponse::error("wait_failed", e.to_string());
                }
            }
        };

        let drain_deadline = Instant::now() + POST_EXIT_DRAIN_TIMEOUT;
        let (stdout, out_trunc) = collect_bounded_reader(out_rx, drain_deadline);
        let (stderr, err_trunc) = collect_bounded_reader(err_rx, drain_deadline);

        #[cfg(unix)]
        let exit_code = {
            use std::os::unix::process::ExitStatusExt;
            match status.code() {
                Some(c) => c,
                None => status.signal().map(|sig| 128 + sig).unwrap_or(137),
            }
        };
        #[cfg(not(unix))]
        let exit_code = status.code().unwrap_or(1);

        GuestResponse::ExecResult {
            exit_code,
            stdout_b64: B64.encode(&stdout),
            stderr_b64: B64.encode(&stderr),
            timed_out,
            truncated: out_trunc || err_trunc,
            stdout_truncated: out_trunc,
            stderr_truncated: err_trunc,
        }
    }

    pub fn serve_framed<R: Read, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> io::Result<()> {
        while let Some(req) = read_guest_frame(reader)? {
            let (resp, shutdown) = self.handle(req);
            write_guest_frame(writer, &resp)?;
            if shutdown {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{encode_guest_frame, MAX_ERROR_MESSAGE_BYTES};

    #[test]
    fn read_capped_and_drain_drains_overcap_to_eof_and_retries_eintr() {
        struct FlakyReader {
            data: Vec<u8>,
            pos: usize,
            interrupted: bool,
        }
        impl Read for FlakyReader {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "EINTR"));
                }
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let n = out.len().min(self.data.len() - self.pos).min(1024);
                out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let payload: Vec<u8> = (0..(16 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut r = FlakyReader {
            data: payload.clone(),
            pos: 0,
            interrupted: false,
        };
        let (captured, truncated) = read_capped_and_drain(&mut r, 4096);
        assert!(truncated);
        assert_eq!(captured.len(), 4096);
        assert_eq!(captured, payload[..4096]);
        assert_eq!(r.pos, payload.len(), "reader must drain to EOF");
    }

    #[test]
    fn max_exec_capture_both_streams_fit_inside_guest_frame() {
        let resp = GuestResponse::ExecResult {
            exit_code: 0,
            stdout_b64: B64.encode(vec![b'A'; MAX_EXEC_CAPTURE_BYTES]),
            stderr_b64: B64.encode(vec![b'E'; MAX_EXEC_CAPTURE_BYTES]),
            timed_out: false,
            truncated: true,
            stdout_truncated: true,
            stderr_truncated: true,
        };
        let frame = encode_guest_frame(&resp).expect("2x 1 MiB base64 must fit in 4 MiB frame");
        assert!(frame.len() <= MAX_GUEST_FRAME_BYTES + 4);
    }

    #[test]
    fn bounded_reader_does_not_hang_when_pipe_writer_stays_open() {
        // Simulate a detached grandchild holding stdout/stderr open indefinitely after exit.
        let (tx, rx) = mpsc::channel::<(Vec<u8>, bool)>();
        let deadline = Instant::now() + Duration::from_millis(80);
        let start = Instant::now();
        let (buf, trunc) = collect_bounded_reader(Some(rx), deadline);
        drop(tx);
        assert!(buf.is_empty());
        assert!(trunc, "timed-out drain must report truncated=true");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "bounded drain must return promptly"
        );
    }

    #[test]
    fn clamp_exec_timeout_enforces_lower_and_upper_bounds() {
        assert_eq!(clamp_exec_timeout_ms(None), 30_000);
        assert_eq!(clamp_exec_timeout_ms(Some(0)), 50);
        assert_eq!(clamp_exec_timeout_ms(Some(10)), 50);
        assert_eq!(clamp_exec_timeout_ms(Some(1_500)), 1_500);
        assert_eq!(clamp_exec_timeout_ms(Some(u32::MAX)), MAX_EXEC_TIMEOUT_MS);
    }

    #[test]
    fn unpredictable_put_temp_names_are_unique_and_non_sequential() {
        let n1 = unpredictable_put_temp_name(1);
        let n2 = unpredictable_put_temp_name(1);
        assert_ne!(n1, n2);
        assert!(n1.starts_with(".wl_put_"));
        assert!(n1.ends_with(".tmp"));
        assert!(n1.len() >= 40);
    }

    #[test]
    fn oversized_error_response_truncates_and_encodes_inside_frame_limit() {
        let huge = "🔥".repeat(MAX_GUEST_FRAME_BYTES / 2);
        let direct = GuestResponse::Error {
            code: "err".into(),
            message: huge.clone(),
        };
        let wire =
            encode_guest_frame(&direct).expect("oversized Error must truncate before encode");
        assert!(wire.len() <= MAX_GUEST_FRAME_BYTES + 4);
        let decoded: GuestResponse = serde_json::from_slice(&wire[4..]).expect("valid utf8 json");
        match decoded {
            GuestResponse::Error { message, .. } => {
                assert!(message.len() <= MAX_ERROR_MESSAGE_BYTES);
            }
            other => panic!("expected Error, got {other:?}"),
        }

        let constructed = GuestResponse::error("validation_failed", huge);
        match constructed {
            GuestResponse::Error { message, .. } => {
                assert!(message.len() <= MAX_ERROR_MESSAGE_BYTES);
            }
            other => panic!("expected Error, got {other:?}"),
        }
    }
}
