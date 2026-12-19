use std::io;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use thiserror::Error;

use crate::daemon::{handle_request_mutex, GuardEngine, GuardEngineSlot};
use crate::protocol::{encode_frame, GuardRequest, GuardResponse, MAX_IPC_FRAME_BYTES};

#[derive(Debug, Error)]
pub enum PipeError {
    #[error("sandbox IPC endpoint creation failed: {0}")]
    Create(#[from] wardline_sandbox::SandboxError),
    #[error("IPC I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("IPC framing error: {0}")]
    Frame(String),
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn encode_response_frame(resp: &GuardResponse) -> Result<Vec<u8>, String> {
    match encode_frame(resp) {
        Ok(frame) => Ok(frame),
        Err(e) => {
            let err_resp = GuardResponse::Error {
                code: "response_too_large".into(),
                message: format!(
                    "response exceeded maximum IPC frame size ({})",
                    truncate_utf8(&e, 256)
                ),
            };
            encode_frame(&err_resp)
        }
    }
}

fn dispatch_payload_mutex<S: GuardEngineSlot>(
    engine: &Mutex<S>,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let resp = match serde_json::from_slice::<GuardRequest>(payload) {
        Ok(req) => handle_request_mutex(engine, req),
        Err(e) => GuardResponse::Error {
            code: "invalid_json".into(),
            message: e.to_string(),
        },
    };
    encode_response_frame(&resp)
}

fn invalid_len_frame(len: usize) -> Result<Vec<u8>, String> {
    let resp = GuardResponse::Error {
        code: "bad_frame_len".into(),
        message: format!("frame length {len} outside 1..={MAX_IPC_FRAME_BYTES}"),
    };
    encode_frame(&resp)
}

fn serve_hardened_pipe_mutex<S: GuardEngineSlot + Send>(
    pipe_name: &str,
    engine: &Mutex<S>,
    stop: Arc<AtomicBool>,
    max_sessions: Option<usize>,
    ready_signal: Option<std::sync::mpsc::Sender<()>>,
) -> Result<(), PipeError> {
    #[cfg(windows)]
    {
        wardline_sandbox::harden_current_process_dacl()?;
        let raw_pipe = wardline_sandbox::create_hardened_pipe(pipe_name)?;
        wardline_platform::ipc::serve_win32_pipe_concurrent(
            pipe_name,
            raw_pipe as isize,
            MAX_IPC_FRAME_BYTES,
            &stop,
            max_sessions,
            ready_signal,
            |payload| dispatch_payload_mutex(engine, payload),
            invalid_len_frame,
        )?;
        Ok(())
    }
    #[cfg(unix)]
    {
        wardline_platform::ipc::serve_unix_uds_concurrent(
            pipe_name,
            MAX_IPC_FRAME_BYTES,
            &stop,
            max_sessions,
            ready_signal,
            |payload| dispatch_payload_mutex(engine, payload),
            invalid_len_frame,
        )?;
        Ok(())
    }
}

pub fn serve_hardened_pipe_concurrent(
    pipe_name: &str,
    engine: &Mutex<GuardEngine>,
    stop: Arc<AtomicBool>,
    max_sessions: Option<usize>,
    ready_signal: Option<std::sync::mpsc::Sender<()>>,
) -> Result<(), PipeError> {
    serve_hardened_pipe_mutex(pipe_name, engine, stop, max_sessions, ready_signal)
}

pub fn serve_hardened_pipe(
    pipe_name: &str,
    engine: &mut GuardEngine,
    stop: Arc<AtomicBool>,
    max_sessions: Option<usize>,
    ready_signal: Option<std::sync::mpsc::Sender<()>>,
) -> Result<(), PipeError> {
    let shared = Mutex::new(engine);
    serve_hardened_pipe_mutex(pipe_name, &shared, stop, max_sessions, ready_signal)
}

pub struct PipeClient {
    inner: wardline_platform::ipc::LocalIpcClient,
}

impl PipeClient {
    pub fn connect(pipe_name: &str) -> Result<Self, PipeError> {
        let inner = wardline_platform::ipc::LocalIpcClient::connect(pipe_name)?;
        Ok(Self { inner })
    }

    pub fn connect_with_timeout(
        pipe_name: &str,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<Self, PipeError> {
        let inner = wardline_platform::ipc::LocalIpcClient::connect_with_timeout(
            pipe_name,
            connect_timeout,
            io_timeout,
        )?;
        Ok(Self { inner })
    }

    pub fn request(&mut self, req: &GuardRequest) -> Result<GuardResponse, PipeError> {
        let wire = encode_frame(req).map_err(PipeError::Frame)?;
        let body = self.inner.exchange_framed(&wire, MAX_IPC_FRAME_BYTES)?;
        serde_json::from_slice(&body).map_err(|e| PipeError::Frame(e.to_string()))
    }
}

pub fn send_pipe_request(pipe_name: &str, req: &GuardRequest) -> Result<GuardResponse, PipeError> {
    let mut client = PipeClient::connect(pipe_name)?;
    client.request(req)
}

pub fn send_pipe_request_with_timeout(
    pipe_name: &str,
    req: &GuardRequest,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<GuardResponse, PipeError> {
    let mut client = PipeClient::connect_with_timeout(pipe_name, connect_timeout, io_timeout)?;
    client.request(req)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    use crate::daemon::{GuardEngine, GuardRuntimeConfig};
    use crate::protocol::GuardResponse;
    use wardline_policy::CompiledPolicy;

    #[test]
    fn hardened_pipe_roundtrip_serves_health_and_policy_denial() {
        let policy = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "pipe-test"
[execution]
isolation = "L1"
deny_lolbins = true
"#,
        )
        .unwrap();
        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: std::env::temp_dir(),
            vault: None,
            approvals: None,
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: None,
            cert_root_pubkey: None,
            require_cert: false,
        });

        #[cfg(windows)]
        let pipe_name = format!(r"\\.\pipe\wardline_guard_rt_{}", std::process::id());
        #[cfg(unix)]
        let pipe_name = std::env::temp_dir()
            .join(format!("wardline_guard_rt_{}.sock", std::process::id()))
            .to_string_lossy()
            .into_owned();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let pipe_srv = pipe_name.clone();
        let (tx, rx) = std::sync::mpsc::channel();

        let srv = std::thread::spawn(move || {
            serve_hardened_pipe(&pipe_srv, &mut engine, stop_srv, Some(1), Some(tx)).unwrap();
        });
        rx.recv().unwrap();

        let mut client = PipeClient::connect(&pipe_name).unwrap();
        let health = client.request(&GuardRequest::Health).unwrap();
        match health {
            GuardResponse::Ok { payload } => {
                assert_eq!(payload["policy_name"], "pipe-test");
            }
            other => panic!("expected Health Ok, got {other:?}"),
        }

        let denied = client
            .request(&GuardRequest::RunTool {
                executable: "powershell.exe".into(),
                args: vec![],
                working_dir: None,
                env_overrides: vec![],
                cert_chain: None,
                approval_ticket_id: None,
            })
            .unwrap();
        assert!(matches!(denied, GuardResponse::Denied { .. }));

        drop(client);
        srv.join().unwrap();
    }

    #[test]
    fn oversized_response_encodes_bounded_error_frame_instead_of_failing() {
        let huge = GuardResponse::Ok {
            payload: serde_json::json!({
                "blob": "A".repeat(MAX_IPC_FRAME_BYTES + 1024),
            }),
        };
        assert!(encode_frame(&huge).is_err());

        let wire = encode_response_frame(&huge)
            .expect("oversized response must fall back to compact response_too_large frame");
        assert!(wire.len() > 4);
        let len = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
        assert_eq!(len + 4, wire.len());
        assert!(len <= MAX_IPC_FRAME_BYTES);
        let decoded: GuardResponse = serde_json::from_slice(&wire[4..]).unwrap();
        match decoded {
            GuardResponse::Error { code, message } => {
                assert_eq!(code, "response_too_large");
                assert!(message.contains("maximum IPC frame size"));
            }
            other => panic!("expected response_too_large Error, got {other:?}"),
        }
    }
}
