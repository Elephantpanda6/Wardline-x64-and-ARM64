use std::fs::File;
use std::ptr::null_mut;

use serde::{Deserialize, Serialize};

use crate::{
    build_spawn_request_buffers, wl_spawn_streaming, wl_stream_poll_or_wait, wl_stream_terminate,
    EngineStatus, SandboxError, SpawnConfig, WlStreamExit, WlStreamHandle,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamExit {
    pub status: EngineStatus,
    pub win32_error: u32,
    pub exit_code: u32,
    pub exited: bool,
    pub timed_out: bool,
    pub oom_killed: bool,
    pub peak_memory_bytes: u64,
    pub cpu_time_us: u64,
}

/// Safe RAII wrapper around a long-lived sandboxed child process spawned via C-ABI v4
/// `wl_spawn_streaming`.
///
/// Handle ownership invariant (zero double-close):
/// - `stdin`, `stdout`, `stderr` are transferred immediately into `std::fs::File`.
/// - `process_handle` / `aux_handle` (Windows Job Object) remain owned by the Zig engine
///   and are terminated & closed idempotently in `wl_stream_terminate` on `Drop`.
pub struct SandboxedChild {
    raw: WlStreamHandle,
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
    detail: String,
    terminated: bool,
}

#[cfg(windows)]
fn os_handle_to_file(raw: usize) -> Option<File> {
    use std::os::windows::io::FromRawHandle;
    if raw == 0 || raw == usize::MAX {
        return None;
    }
    Some(unsafe { File::from_raw_handle(raw as *mut std::ffi::c_void) })
}

#[cfg(unix)]
fn os_handle_to_file(raw: usize) -> Option<File> {
    use std::os::unix::io::FromRawFd;
    if raw == usize::MAX {
        return None;
    }
    let fd = i32::try_from(raw).ok()?;
    if fd < 0 {
        return None;
    }
    Some(unsafe { File::from_raw_fd(fd) })
}

pub fn spawn_streaming(cfg: &SpawnConfig) -> Result<SandboxedChild, SandboxError> {
    let bufs = build_spawn_request_buffers(cfg);
    let req = bufs.as_ffi_request(cfg);

    let mut handle = WlStreamHandle::default();
    let mut detail_buf = vec![0u8; 512];
    let mut detail_len: usize = 0;

    let code = unsafe {
        wl_spawn_streaming(
            &req,
            &mut handle,
            if detail_buf.is_empty() {
                null_mut()
            } else {
                detail_buf.as_mut_ptr()
            },
            detail_buf.len(),
            &mut detail_len,
        )
    };
    detail_buf.truncate(detail_len.min(detail_buf.len()));
    let detail = String::from_utf8_lossy(&detail_buf).into_owned();
    let status = EngineStatus::from_u32(code);
    if status != EngineStatus::Ok {
        return Err(SandboxError::Engine {
            status,
            win32_error: handle.win32_error,
            detail,
        });
    }

    let stdin = os_handle_to_file(handle.stdin_handle);
    let stdout = os_handle_to_file(handle.stdout_handle);
    let stderr = os_handle_to_file(handle.stderr_handle);
    // Clear raw pipe slots so nothing ever inspects them after transfer to Rust File.
    handle.stdin_handle = 0;
    handle.stdout_handle = 0;
    handle.stderr_handle = 0;

    Ok(SandboxedChild {
        raw: handle,
        stdin,
        stdout,
        stderr,
        detail,
        terminated: false,
    })
}

impl SandboxedChild {
    pub fn pid(&self) -> u32 {
        self.raw.pid
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }

    pub fn flags(&self) -> u32 {
        self.raw.flags
    }

    pub fn take_stdin(&mut self) -> Option<File> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<File> {
        self.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<File> {
        self.stderr.take()
    }

    pub fn poll_exit(&self, wait_ms: u32) -> StreamExit {
        let mut raw_exit = WlStreamExit::default();
        let code = unsafe { wl_stream_poll_or_wait(&self.raw, wait_ms, &mut raw_exit) };
        StreamExit {
            status: EngineStatus::from_u32(code),
            win32_error: raw_exit.win32_error,
            exit_code: raw_exit.exit_code,
            exited: raw_exit.exited != 0,
            timed_out: raw_exit.timed_out != 0,
            oom_killed: raw_exit.oom_killed != 0,
            peak_memory_bytes: raw_exit.peak_memory_bytes,
            cpu_time_us: raw_exit.cpu_time_us,
        }
    }

    pub fn terminate(&mut self) -> EngineStatus {
        self.stdin.take();
        self.stdout.take();
        self.stderr.take();
        if self.terminated {
            return EngineStatus::Ok;
        }
        self.terminated = true;
        let code = unsafe { wl_stream_terminate(&mut self.raw) };
        EngineStatus::from_u32(code)
    }
}

impl Drop for SandboxedChild {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}
