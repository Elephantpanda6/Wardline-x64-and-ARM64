use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::protocol::{
    read_guest_frame, write_guest_frame, GuestRequest, GuestResponse, MAX_GUEST_FRAME_BYTES,
    MAX_OUTPUT_BYTES,
};
use crate::validator::{resolve_confined_workspace_path, validate_exec_request, GUEST_FIXED_PATH};

const MAX_EXEC_CAPTURE_BYTES: usize = 1_048_576;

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

    fn handle_put_file(
        &self,
        rel_path: &str,
        content_b64: &str,
        executable: bool,
    ) -> GuestResponse {
        let bytes = match B64.decode(content_b64.as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                return GuestResponse::Error {
                    code: "invalid_base64".into(),
                    message: format!("PutFile base64 decode failed: {e}"),
                };
            }
        };
        if bytes.len() > MAX_GUEST_FRAME_BYTES {
            return GuestResponse::Error {
                code: "file_too_large".into(),
                message: format!("PutFile size {} exceeds frame limit", bytes.len()),
            };
        }

        let target = match resolve_confined_workspace_path(&self.workspace_root, rel_path) {
            Ok(p) => p,
            Err(e) => {
                return GuestResponse::Error {
                    code: "path_violation".into(),
                    message: e.to_string(),
                };
            }
        };

        if let Some(parent) = target.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return GuestResponse::Error {
                    code: "io_error".into(),
                    message: e.to_string(),
                };
            }
        }

        // Reject symlink at target right before atomic temp-write + rename (eliminates O_FOLLOW race).
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return GuestResponse::Error {
                    code: "path_violation".into(),
                    message: format!("target '{}' is a symlink", target.display()),
                };
            }
        }

        let parent = target.parent().unwrap_or(&self.workspace_root);
        let tmp_name = format!(".wl_put_{}_{}", std::process::id(), self.put_file_count);
        let tmp_path = parent.join(tmp_name);
        let _ = fs::remove_file(&tmp_path);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if executable { 0o700 } else { 0o600 });
        }

        match opts.open(&tmp_path) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(&bytes).and_then(|_| f.sync_all()) {
                    let _ = fs::remove_file(&tmp_path);
                    return GuestResponse::Error {
                        code: "io_error".into(),
                        message: e.to_string(),
                    };
                }
                drop(f);
                if let Err(e) = fs::rename(&tmp_path, &target) {
                    let _ = fs::remove_file(&tmp_path);
                    return GuestResponse::Error {
                        code: "io_error".into(),
                        message: e.to_string(),
                    };
                }
                #[cfg(not(unix))]
                let _ = executable;
                GuestResponse::PutFileOk {
                    rel_path: rel_path.to_string(),
                    bytes_written: bytes.len(),
                }
            }
            Err(e) => GuestResponse::Error {
                code: "io_error".into(),
                message: e.to_string(),
            },
        }
    }

    fn handle_get_file(&self, rel_path: &str, max_bytes: Option<usize>) -> GuestResponse {
        let target = match resolve_confined_workspace_path(&self.workspace_root, rel_path) {
            Ok(p) => p,
            Err(e) => {
                return GuestResponse::Error {
                    code: "path_violation".into(),
                    message: e.to_string(),
                };
            }
        };
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return GuestResponse::Error {
                    code: "path_violation".into(),
                    message: format!("symlink read blocked at '{}'", target.display()),
                };
            }
        }
        let cap = max_bytes.unwrap_or(MAX_OUTPUT_BYTES).min(MAX_OUTPUT_BYTES);
        match fs::File::open(&target) {
            Ok(f) => {
                let mut buf = Vec::new();
                if let Err(e) = f.take((cap as u64) + 1).read_to_end(&mut buf) {
                    return GuestResponse::Error {
                        code: "io_error".into(),
                        message: e.to_string(),
                    };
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
            Err(e) => GuestResponse::Error {
                code: "io_error".into(),
                message: e.to_string(),
            },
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
            return GuestResponse::Error {
                code: "validation_failed".into(),
                message: e.to_string(),
            };
        }

        let cwd = match working_dir {
            Some(rel) => match resolve_confined_workspace_path(&self.workspace_root, rel) {
                Ok(p) => p,
                Err(e) => {
                    return GuestResponse::Error {
                        code: "path_violation".into(),
                        message: e.to_string(),
                    };
                }
            },
            None => self.workspace_root.clone(),
        };

        let mut cmd = Command::new(executable);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        cmd.env("PATH", GUEST_FIXED_PATH);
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
                return GuestResponse::Error {
                    code: "spawn_failed".into(),
                    message: e.to_string(),
                };
            }
        };

        let stream_cap = MAX_OUTPUT_BYTES.min(MAX_EXEC_CAPTURE_BYTES);
        let out_reader = child
            .stdout
            .take()
            .map(|out| thread::spawn(move || read_capped_and_drain(out, stream_cap)));
        let err_reader = child
            .stderr
            .take()
            .map(|err| thread::spawn(move || read_capped_and_drain(err, stream_cap)));

        let timeout = Duration::from_millis(u64::from(timeout_ms.unwrap_or(30_000).max(50)));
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
                    return GuestResponse::Error {
                        code: "wait_failed".into(),
                        message: e.to_string(),
                    };
                }
            }
        };

        let (stdout, out_trunc) = out_reader
            .and_then(|h| h.join().ok())
            .unwrap_or_else(|| (Vec::new(), false));
        let (stderr, err_trunc) = err_reader
            .and_then(|h| h.join().ok())
            .unwrap_or_else(|| (Vec::new(), false));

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
    use crate::protocol::encode_guest_frame;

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
}
