use std::fs::File;
use std::ptr::null_mut;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use wardline_core::IsolationLevel;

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

struct StreamState {
    raw: WlStreamHandle,
    terminated: bool,
    cached_exit: Option<StreamExit>,
}

/// Safe RAII wrapper around a long-lived sandboxed child process spawned via C-ABI v4
/// `wl_spawn_streaming`.
///
/// Handle ownership invariant (zero double-close / zero PID-reuse kill):
/// - `stdin`, `stdout`, `stderr` are transferred immediately into `std::fs::File`.
/// - `process_handle` / `aux_handle` (Windows Job Object) and POSIX `pid` are synchronized
///   through `Mutex<StreamState>`. Once `poll_exit` observes `exited != 0`, the exit result is
///   cached, POSIX `pid` is zeroed so `terminate()`/`Drop` never kill or re-`wait4` an already
///   reaped PID, and Windows kernel handles are closed once idempotently.
pub struct SandboxedChild {
    state: Mutex<StreamState>,
    pid: u32,
    flags: u32,
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
    detail: String,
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

fn validate_streaming_isolation_for_os(
    target_os: &str,
    isolation: IsolationLevel,
) -> Result<(), SandboxError> {
    if isolation == IsolationLevel::L2 {
        return Err(SandboxError::Engine {
            status: EngineStatus::IsolationUnavailable,
            win32_error: 0,
            detail: format!(
                "{target_os} native C-ABI streaming spawn does not support {isolation:?} (use dedicated L2 MicroVM driver)"
            ),
        });
    }
    if isolation == IsolationLevel::L1_5 && !matches!(target_os, "windows" | "macos") {
        return Err(SandboxError::Engine {
            status: EngineStatus::IsolationUnavailable,
            win32_error: 0,
            detail: format!(
                "{target_os} streaming spawn does not support {isolation:?} (prevents silent downgrade to L1)"
            ),
        });
    }
    Ok(())
}

pub fn spawn_streaming(cfg: &SpawnConfig) -> Result<SandboxedChild, SandboxError> {
    validate_streaming_isolation_for_os(std::env::consts::OS, cfg.isolation)?;
    let bufs =
        build_spawn_request_buffers(cfg).map_err(|(status, detail)| SandboxError::Engine {
            status,
            win32_error: 0,
            detail,
        })?;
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
    let pid = handle.pid;
    let flags = handle.flags;
    // Clear raw pipe slots so nothing ever inspects them after transfer to Rust File.
    handle.stdin_handle = 0;
    handle.stdout_handle = 0;
    handle.stderr_handle = 0;

    Ok(SandboxedChild {
        state: Mutex::new(StreamState {
            raw: handle,
            terminated: false,
            cached_exit: None,
        }),
        pid,
        flags,
        stdin,
        stdout,
        stderr,
        detail,
    })
}

impl SandboxedChild {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }

    pub fn flags(&self) -> u32 {
        self.flags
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
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = state.cached_exit {
            return cached;
        }
        if state.terminated {
            return StreamExit {
                status: EngineStatus::Ok,
                win32_error: 0,
                exit_code: 0,
                exited: true,
                timed_out: false,
                oom_killed: false,
                peak_memory_bytes: 0,
                cpu_time_us: 0,
            };
        }
        let mut raw_exit = WlStreamExit::default();
        let code = unsafe { wl_stream_poll_or_wait(&state.raw, wait_ms, &mut raw_exit) };
        let exit = StreamExit {
            status: EngineStatus::from_u32(code),
            win32_error: raw_exit.win32_error,
            exit_code: raw_exit.exit_code,
            exited: raw_exit.exited != 0,
            timed_out: raw_exit.timed_out != 0,
            oom_killed: raw_exit.oom_killed != 0,
            peak_memory_bytes: raw_exit.peak_memory_bytes,
            cpu_time_us: raw_exit.cpu_time_us,
        };
        if exit.exited {
            state.cached_exit = Some(exit);
            #[cfg(windows)]
            {
                // Close Job/Process kernel handles once exit status and accounting are read.
                let _ = unsafe { wl_stream_terminate(&mut state.raw) };
            }
            #[cfg(not(windows))]
            {
                // POSIX child was already reaped by wait4; zero PID so terminate()/Drop
                // can never signal a reused PID or call wait4 a second time.
                state.raw.pid = 0;
            }
            state.terminated = true;
        }
        exit
    }

    pub fn terminate(&mut self) -> EngineStatus {
        self.stdin.take();
        self.stdout.take();
        self.stderr.take();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.terminated {
            return EngineStatus::Ok;
        }
        state.terminated = true;
        let code = unsafe { wl_stream_terminate(&mut state.raw) };
        #[cfg(not(windows))]
        {
            state.raw.pid = 0;
        }
        EngineStatus::from_u32(code)
    }
}

impl Drop for SandboxedChild {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_isolation_validation_rejects_unsupported_l1_5_and_all_l2_across_oses() {
        for os in ["linux", "freebsd", "openbsd", "netbsd"] {
            assert!(validate_streaming_isolation_for_os(os, IsolationLevel::L0).is_ok());
            assert!(validate_streaming_isolation_for_os(os, IsolationLevel::L1).is_ok());
            assert!(matches!(
                validate_streaming_isolation_for_os(os, IsolationLevel::L1_5),
                Err(SandboxError::Engine {
                    status: EngineStatus::IsolationUnavailable,
                    ..
                })
            ));
            assert!(matches!(
                validate_streaming_isolation_for_os(os, IsolationLevel::L2),
                Err(SandboxError::Engine {
                    status: EngineStatus::IsolationUnavailable,
                    ..
                })
            ));
        }

        // Windows (LPAC + L1.5 mitigations) and macOS (Seatbelt single-process L1.5) support L1.5
        // streaming natively, while L2 MicroVMs remain rejected across all OSes.
        for os in ["windows", "macos"] {
            assert!(validate_streaming_isolation_for_os(os, IsolationLevel::L0).is_ok());
            assert!(validate_streaming_isolation_for_os(os, IsolationLevel::L1).is_ok());
            assert!(validate_streaming_isolation_for_os(os, IsolationLevel::L1_5).is_ok());
            assert!(matches!(
                validate_streaming_isolation_for_os(os, IsolationLevel::L2),
                Err(SandboxError::Engine {
                    status: EngineStatus::IsolationUnavailable,
                    ..
                })
            ));
        }
    }

    #[test]
    fn spawn_streaming_rejects_nul_and_newline_inputs_before_ffi() {
        let mut cfg = SpawnConfig {
            executable: "/bin/echo".into(),
            isolation: IsolationLevel::L0,
            ..Default::default()
        };
        cfg.rw_paths.push("/work\n/etc".into());
        assert!(matches!(
            spawn_streaming(&cfg),
            Err(SandboxError::Engine {
                status: EngineStatus::InvalidArg,
                ..
            })
        ));

        let l2_cfg = SpawnConfig {
            executable: "/bin/true".into(),
            isolation: IsolationLevel::L2,
            ..Default::default()
        };
        assert!(matches!(
            spawn_streaming(&l2_cfg),
            Err(SandboxError::Engine {
                status: EngineStatus::IsolationUnavailable,
                ..
            })
        ));

        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let l15_cfg = SpawnConfig {
                executable: "/bin/true".into(),
                isolation: IsolationLevel::L1_5,
                ..Default::default()
            };
            assert!(matches!(
                spawn_streaming(&l15_cfg),
                Err(SandboxError::Engine {
                    status: EngineStatus::IsolationUnavailable,
                    ..
                })
            ));
        }
    }

    #[test]
    fn cached_exit_short_circuits_poll_and_terminate_without_re_signaling_pid() {
        let cached = StreamExit {
            status: EngineStatus::Ok,
            win32_error: 0,
            exit_code: 42,
            exited: true,
            timed_out: false,
            oom_killed: false,
            peak_memory_bytes: 1024,
            cpu_time_us: 250,
        };
        let mut child = SandboxedChild {
            state: Mutex::new(StreamState {
                raw: WlStreamHandle::default(),
                terminated: true,
                cached_exit: Some(cached),
            }),
            pid: 999_999,
            flags: 0,
            stdin: None,
            stdout: None,
            stderr: None,
            detail: "synthetic".into(),
        };
        assert_eq!(child.pid(), 999_999);
        assert_eq!(child.poll_exit(0), cached);
        assert_eq!(child.poll_exit(100), cached);
        assert_eq!(child.terminate(), EngineStatus::Ok);
        assert_eq!(child.poll_exit(0), cached);
    }
}
