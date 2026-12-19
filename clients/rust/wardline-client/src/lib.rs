#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const EXIT_APPROVAL_REQUIRED: i32 = 3;
pub const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_IPC_TIMEOUT: Duration = Duration::from_millis(86_400_000);
const IPC_READ_CHUNK_BYTES: usize = 64 * 1024;
#[cfg(any(windows, test))]
const WIN_ERROR_PIPE_BUSY: i32 = 231;
const PIPE_BUSY_MAX_RETRIES: usize = 40;
#[cfg(any(windows, test))]
const WINDOWS_PIPE_PREFIX: &str = "\\\\.\\pipe\\";

fn pipe_busy_backoff(attempt: usize) -> Duration {
    match attempt {
        0..=9 => Duration::from_millis(25),
        10..=24 => Duration::from_millis(50),
        _ => Duration::from_millis(100),
    }
}

#[cfg(windows)]
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\wardline_guard";

#[cfg(unix)]
fn current_unix_uid() -> std::io::Result<u32> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    #[cfg(target_os = "linux")]
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        return Ok(meta.uid());
    }

    let probe_path = std::env::temp_dir().join(format!(
        ".wardline-uid-probe-{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe_path)?;
    let meta_res = file.metadata();
    drop(file);
    let _ = std::fs::remove_file(&probe_path);
    Ok(meta_res?.uid())
}

#[cfg(any(unix, test))]
fn default_unix_pipe_name_from(xdg_runtime_dir: Option<&str>, uid: Option<u32>) -> String {
    if let Some(raw) = xdg_runtime_dir {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !trimmed.contains('\0') && trimmed.starts_with('/') {
            let base = trimmed.trim_end_matches('/');
            if base.is_empty() {
                return "/wardline/guard.sock".to_string();
            }
            return format!("{base}/wardline/guard.sock");
        }
    }
    if let Some(id) = uid {
        return format!("/tmp/wardline-{id}/guard.sock");
    }
    if let Ok(uid_str) = std::env::var("UID") {
        let trimmed = uid_str.trim();
        if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return format!("/tmp/wardline-{trimmed}/guard.sock");
        }
    }
    format!("/tmp/wardline-pid-{}/guard.sock", std::process::id())
}

/// Returns the platform-appropriate default local IPC endpoint.
///
/// On Windows, returns `\\.\pipe\wardline_guard`.
/// On Unix, returns `$XDG_RUNTIME_DIR/wardline/guard.sock` when `XDG_RUNTIME_DIR`
/// is set, non-empty, and absolute, or `/tmp/wardline-<euid>/guard.sock` otherwise.
pub fn default_pipe_name() -> String {
    #[cfg(windows)]
    {
        DEFAULT_PIPE_NAME.to_string()
    }
    #[cfg(unix)]
    {
        let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
        default_unix_pipe_name_from(xdg.as_deref(), current_unix_uid().ok())
    }
    #[cfg(not(any(unix, windows)))]
    {
        String::new()
    }
}

#[cfg(any(windows, test))]
fn validate_windows_pipe_name(name: &str) -> Result<(), ClientError> {
    let Some(leaf) = name.strip_prefix(WINDOWS_PIPE_PREFIX) else {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid Windows named pipe '{name}': must start with '{WINDOWS_PIPE_PREFIX}'"),
        )));
    };
    if leaf.is_empty() {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid Windows named pipe '{name}': missing pipe name"),
        )));
    }
    if leaf == "." || leaf.contains("..") {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid Windows named pipe '{name}': relative traversal not allowed"),
        )));
    }
    if !leaf
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "invalid Windows named pipe '{name}': pipe component must match [A-Za-z0-9._-]+"
            ),
        )));
    }
    Ok(())
}

#[cfg(any(unix, test))]
fn validate_unix_pipe_name(name: &str) -> Result<(), ClientError> {
    if name.is_empty() {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid Unix socket path: empty path",
        )));
    }
    if name.contains('\0') {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid Unix socket path: contains NUL byte",
        )));
    }
    Ok(())
}

/// Validates the local IPC endpoint path before attempting to open or connect.
///
/// On Windows, requires exact `\\.\pipe\` prefix followed by a single non-empty
/// `[A-Za-z0-9._-]+` component (blocking remote UNC/SMB paths, `\\?\`, traversal,
/// and arbitrary local file paths). On Unix, rejects empty paths and embedded NUL bytes.
pub fn validate_pipe_name(name: &str) -> Result<(), ClientError> {
    #[cfg(windows)]
    {
        validate_windows_pipe_name(name)
    }
    #[cfg(unix)]
    {
        validate_unix_pipe_name(name)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = name;
        Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unsupported IPC platform",
        )))
    }
}

#[cfg(unix)]
fn verify_unix_socket_path(pipe_name: &str) -> Result<(), ClientError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let meta = std::fs::symlink_metadata(pipe_name)?;
    if meta.file_type().is_symlink() {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing symlink at unix socket path '{pipe_name}'"),
        )));
    }
    if !meta.file_type().is_socket() {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing non-socket path '{pipe_name}'"),
        )));
    }
    let mode = meta.permissions().mode();
    if (mode & 0o077) != 0 {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing insecure unix socket permissions {:04o} on '{pipe_name}' (must be owner-only)",
                mode & 0o777
            ),
        )));
    }
    let expected_uid = current_unix_uid()?;
    if meta.uid() != expected_uid {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "unix socket '{pipe_name}' owned by uid {} (expected {expected_uid})",
                meta.uid()
            ),
        )));
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn is_win_pipe_busy(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(WIN_ERROR_PIPE_BUSY) || err.kind() == std::io::ErrorKind::WouldBlock
}

#[cfg(any(unix, test))]
fn is_unix_connect_retryable(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

fn clamp_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        DEFAULT_IPC_TIMEOUT
    } else {
        timeout.min(MAX_IPC_TIMEOUT)
    }
}

fn connect_with_retry<T, F, P>(
    timeout: Duration,
    mut connect: F,
    is_retryable: P,
    timeout_msg: &str,
) -> Result<T, ClientError>
where
    F: FnMut() -> std::io::Result<T>,
    P: Fn(&std::io::Error) -> bool,
{
    let effective = clamp_timeout(timeout);
    let deadline = Instant::now()
        .checked_add(effective)
        .or_else(|| Instant::now().checked_add(DEFAULT_IPC_TIMEOUT));
    let mut last_err = None;
    for attempt in 0..=PIPE_BUSY_MAX_RETRIES {
        match connect() {
            Ok(conn) => return Ok(conn),
            Err(err) => {
                if is_retryable(&err) && attempt < PIPE_BUSY_MAX_RETRIES {
                    let sleep_for = if let Some(dl) = deadline {
                        let now = Instant::now();
                        if now >= dl {
                            return Err(ClientError::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                timeout_msg,
                            )));
                        }
                        pipe_busy_backoff(attempt).min(dl.saturating_duration_since(now))
                    } else {
                        pipe_busy_backoff(attempt)
                    };
                    last_err = Some(err);
                    thread::sleep(sleep_for);
                    continue;
                }
                return Err(ClientError::Io(err));
            }
        }
    }
    Err(ClientError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, timeout_msg)
    })))
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Encodes arbitrary bytes using standard RFC 4648 base64 with `=` padding.
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuardRequest {
    Health,
    CapabilityLearn,
    BrokerFileRead {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<usize>,
        #[serde(default, skip_serializing_if = "is_false")]
        as_opaque_handle: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_hosts: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allow_fs_write: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    BrokerFileWrite {
        path: String,
        content_b64: String,
        #[serde(default)]
        append: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_ticket_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    ProvenanceStatus,
    SessionAdvancePhase {
        target_phase: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    OpaqueMint {
        content_b64: String,
        #[serde(default)]
        allowed_hosts: Vec<String>,
        #[serde(default)]
        allow_fs_write: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    OpaqueInspect {
        handle: String,
    },
    EscrowBegin {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    EscrowStatus,
    EscrowCommit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_ticket_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    EscrowRollback {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    PolicyReload {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    ConsoleSnapshot {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    CertRevokeList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    SubagentSpawn {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_agent_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_actions: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_phase: Option<String>,
        #[serde(default)]
        isolated_escrow: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    SubagentList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    SubagentRevoke {
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_chain: Option<Value>,
    },
    Scoped {
        agent_id: String,
        request: Box<Value>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GuardResponse {
    Ok {
        payload: Value,
    },
    ApprovalRequired {
        ticket_id: Uuid,
        action_digest_hex: String,
        scope_key: String,
        reason: String,
    },
    Denied {
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remediation: Option<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("approval required ({ticket_id}, scope={scope_key}): {reason}")]
    ApprovalRequired {
        ticket_id: Uuid,
        action_digest_hex: String,
        scope_key: String,
        reason: String,
    },
    #[error("action denied: {reason}")]
    Denied {
        reason: String,
        remediation: Option<String>,
    },
    #[error("guard error ({code}): {message}")]
    GuardError { code: String, message: String },
    #[error("CLI exited with code {code}: {stderr}")]
    CliExit { code: i32, stderr: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid IPC frame length {0}")]
    InvalidFrame(usize),
}

pub fn encode_ipc_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, ClientError> {
    let body = serde_json::to_vec(value)?;
    if body.len() > MAX_IPC_FRAME_BYTES {
        return Err(ClientError::InvalidFrame(body.len()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn read_ipc_frame<R: Read>(reader: &mut R) -> Result<GuardResponse, ClientError> {
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr)?;
    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(ClientError::InvalidFrame(len));
    }
    let mut buf = Vec::with_capacity(len.min(IPC_READ_CHUNK_BYTES));
    let n = reader.by_ref().take(len as u64).read_to_end(&mut buf)?;
    if n != len {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("truncated IPC frame body: expected {len} bytes, got {n}"),
        )));
    }
    Ok(serde_json::from_slice(&buf)?)
}

pub fn unwrap_checked(resp: GuardResponse) -> Result<Value, ClientError> {
    match resp {
        GuardResponse::Ok { payload } => Ok(payload),
        GuardResponse::ApprovalRequired {
            ticket_id,
            action_digest_hex,
            scope_key,
            reason,
        } => Err(ClientError::ApprovalRequired {
            ticket_id,
            action_digest_hex,
            scope_key,
            reason,
        }),
        GuardResponse::Denied {
            reason,
            remediation,
        } => Err(ClientError::Denied {
            reason,
            remediation,
        }),
        GuardResponse::Error { code, message } => Err(ClientError::GuardError { code, message }),
    }
}

pub fn with_cert_chain(mut req: Value, cert_chain: Option<&Value>) -> Value {
    if let (Some(chain), Some(obj)) = (cert_chain, req.as_object_mut()) {
        obj.insert("cert_chain".to_string(), chain.clone());
    }
    req
}

pub(crate) fn build_health_request() -> Value {
    serde_json::json!({ "op": "health" })
}

pub(crate) fn build_learn_request() -> Value {
    serde_json::json!({ "op": "capability_learn" })
}

pub(crate) fn build_run_tool_request(
    executable: &str,
    args: &[&str],
    working_dir: Option<&str>,
    env_overrides: &[(&str, &str)],
    approval_ticket_id: Option<Uuid>,
    cert_chain: Option<&Value>,
) -> Value {
    let env_pairs: Vec<[&str; 2]> = env_overrides.iter().map(|(k, v)| [*k, *v]).collect();
    let mut req = serde_json::json!({
        "op": "run_tool",
        "executable": executable,
        "args": args,
        "env_overrides": env_pairs,
    });
    if let Some(wd) = working_dir {
        req["working_dir"] = Value::String(wd.to_string());
    }
    if let Some(t) = approval_ticket_id {
        req["approval_ticket_id"] = Value::String(t.to_string());
    }
    with_cert_chain(req, cert_chain)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_http_fetch_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    grant_id: Option<&str>,
    timeout_ms: Option<u64>,
    approval_ticket_id: Option<Uuid>,
    cert_chain: Option<&Value>,
) -> Value {
    let header_pairs: Vec<[&str; 2]> = headers.iter().map(|(k, v)| [*k, *v]).collect();
    let mut req = serde_json::json!({
        "op": "http_fetch",
        "method": method.trim().to_ascii_uppercase(),
        "url": url,
        "headers": header_pairs,
    });
    if let Some(b) = body {
        req["body_b64"] = Value::String(encode_base64(b));
    }
    if let Some(g) = grant_id {
        req["grant_id"] = Value::String(g.to_string());
    }
    if let Some(ms) = timeout_ms {
        req["timeout_ms"] = Value::from(ms);
    }
    if let Some(t) = approval_ticket_id {
        req["approval_ticket_id"] = Value::String(t.to_string());
    }
    with_cert_chain(req, cert_chain)
}

pub(crate) fn build_policy_reload_request(cert_chain: Option<&Value>) -> Value {
    with_cert_chain(serde_json::json!({ "op": "policy_reload" }), cert_chain)
}

pub(crate) fn build_console_snapshot_request(cert_chain: Option<&Value>) -> Value {
    with_cert_chain(serde_json::json!({ "op": "console_snapshot" }), cert_chain)
}

pub(crate) fn build_approval_decide_request(
    ticket_id: Uuid,
    approve: bool,
    approver: Option<&str>,
    cert_chain: Option<&Value>,
) -> Value {
    let mut req = serde_json::json!({
        "op": "approval_decide",
        "ticket_id": ticket_id.to_string(),
        "approve": approve,
    });
    if let Some(who) = approver {
        req["approver"] = Value::String(who.to_string());
    }
    with_cert_chain(req, cert_chain)
}

pub(crate) fn build_cert_revoke_list_request(cert_chain: Option<&Value>) -> Value {
    with_cert_chain(serde_json::json!({ "op": "cert_revoke_list" }), cert_chain)
}

pub(crate) fn build_authenticated_request(
    inner_request: Value,
    cert_proof: &Value,
) -> Result<Value, ClientError> {
    if inner_request.get("op").and_then(Value::as_str) == Some("authenticated") {
        return Err(ClientError::GuardError {
            code: "invalid_request".to_string(),
            message: "nested Authenticated request wrapper is not allowed".to_string(),
        });
    }
    Ok(serde_json::json!({
        "op": "authenticated",
        "request": inner_request,
        "cert_proof": cert_proof,
    }))
}

pub(crate) fn build_subagent_spawn_request(
    label: &str,
    parent_agent_id: Option<&str>,
    max_actions: Option<u64>,
    initial_phase: Option<&str>,
    isolated_escrow: bool,
    cert_chain: Option<&Value>,
) -> Value {
    let mut req = serde_json::json!({
        "op": "subagent_spawn",
        "label": label,
        "isolated_escrow": isolated_escrow,
    });
    if let Some(parent) = parent_agent_id {
        req["parent_agent_id"] = Value::String(parent.to_string());
    }
    if let Some(limit) = max_actions {
        req["max_actions"] = Value::from(limit);
    }
    if let Some(phase) = initial_phase {
        req["initial_phase"] = Value::String(phase.to_string());
    }
    with_cert_chain(req, cert_chain)
}

pub(crate) fn build_subagent_list_request(cert_chain: Option<&Value>) -> Value {
    with_cert_chain(serde_json::json!({ "op": "subagent_list" }), cert_chain)
}

pub(crate) fn build_subagent_revoke_request(
    agent_id: &str,
    reason: Option<&str>,
    cert_chain: Option<&Value>,
) -> Value {
    let mut req = serde_json::json!({
        "op": "subagent_revoke",
        "agent_id": agent_id,
    });
    if let Some(why) = reason {
        req["reason"] = Value::String(why.to_string());
    }
    with_cert_chain(req, cert_chain)
}

pub(crate) fn build_scoped_request(
    agent_id: &str,
    inner_request: Value,
) -> Result<Value, ClientError> {
    if inner_request.get("op").and_then(Value::as_str) == Some("scoped") {
        return Err(ClientError::GuardError {
            code: "invalid_request".to_string(),
            message: "nested Scoped request wrapper is not allowed".to_string(),
        });
    }
    Ok(serde_json::json!({
        "op": "scoped",
        "agent_id": agent_id,
        "request": inner_request,
    }))
}

pub(crate) fn build_fs_read_request(
    path: &str,
    max_bytes: Option<usize>,
    cert_chain: Option<&Value>,
) -> Value {
    let mut req = serde_json::json!({
        "op": "broker_file_read",
        "path": path,
    });
    if let Some(m) = max_bytes {
        req["max_bytes"] = Value::from(m);
    }
    with_cert_chain(req, cert_chain)
}

pub(crate) fn build_fs_read_opaque_request(
    path: &str,
    allowed_hosts: &[&str],
    allow_fs_write: bool,
    max_bytes: Option<usize>,
    cert_chain: Option<&Value>,
) -> Value {
    let mut req = serde_json::json!({
        "op": "broker_file_read",
        "path": path,
        "as_opaque_handle": true,
        "allowed_hosts": allowed_hosts,
        "allow_fs_write": allow_fs_write,
    });
    if let Some(m) = max_bytes {
        req["max_bytes"] = Value::from(m);
    }
    with_cert_chain(req, cert_chain)
}

pub(crate) fn build_fs_write_request(
    path: &str,
    content: &[u8],
    append: bool,
    approval_ticket_id: Option<Uuid>,
    cert_chain: Option<&Value>,
) -> Value {
    let mut req = serde_json::json!({
        "op": "broker_file_write",
        "path": path,
        "content_b64": encode_base64(content),
        "append": append,
    });
    if let Some(t) = approval_ticket_id {
        req["approval_ticket_id"] = Value::String(t.to_string());
    }
    with_cert_chain(req, cert_chain)
}

pub(crate) fn build_provenance_status_request() -> Value {
    serde_json::json!({ "op": "provenance_status" })
}

pub(crate) fn build_session_advance_phase_request(
    target_phase: &str,
    cert_chain: Option<&Value>,
) -> Value {
    with_cert_chain(
        serde_json::json!({
            "op": "session_advance_phase",
            "target_phase": target_phase,
        }),
        cert_chain,
    )
}

pub(crate) fn build_opaque_mint_request(
    bytes: &[u8],
    allowed_hosts: &[&str],
    allow_fs_write: bool,
    ttl_secs: Option<u64>,
    cert_chain: Option<&Value>,
) -> Value {
    let mut req = serde_json::json!({
        "op": "opaque_mint",
        "content_b64": encode_base64(bytes),
        "allowed_hosts": allowed_hosts,
        "allow_fs_write": allow_fs_write,
    });
    if let Some(ttl) = ttl_secs {
        req["ttl_secs"] = Value::from(ttl);
    }
    with_cert_chain(req, cert_chain)
}

pub(crate) fn build_opaque_inspect_request(handle: &str) -> Value {
    serde_json::json!({
        "op": "opaque_inspect",
        "handle": handle,
    })
}

pub(crate) fn build_escrow_begin_request(label: Option<&str>, cert_chain: Option<&Value>) -> Value {
    let mut req = serde_json::json!({ "op": "escrow_begin" });
    if let Some(l) = label {
        req["label"] = Value::String(l.to_string());
    }
    with_cert_chain(req, cert_chain)
}

pub(crate) fn build_escrow_status_request() -> Value {
    serde_json::json!({ "op": "escrow_status" })
}

pub(crate) fn build_escrow_commit_request(
    approval_ticket_id: Option<Uuid>,
    cert_chain: Option<&Value>,
) -> Value {
    let mut req = serde_json::json!({ "op": "escrow_commit" });
    if let Some(t) = approval_ticket_id {
        req["approval_ticket_id"] = Value::String(t.to_string());
    }
    with_cert_chain(req, cert_chain)
}

pub(crate) fn build_escrow_rollback_request(cert_chain: Option<&Value>) -> Value {
    with_cert_chain(serde_json::json!({ "op": "escrow_rollback" }), cert_chain)
}

pub(crate) fn parse_json_cli_output(
    success: bool,
    code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<Value, ClientError> {
    if success {
        if stdout.is_empty() {
            return Ok(serde_json::json!({}));
        }
        return serde_json::from_slice::<Value>(stdout).map_err(ClientError::Json);
    }
    if code == Some(EXIT_APPROVAL_REQUIRED) && !stdout.is_empty() {
        if let Ok(parsed) = serde_json::from_slice::<Value>(stdout) {
            return Ok(parsed);
        }
    }
    Err(ClientError::CliExit {
        code: code.unwrap_or(-1),
        stderr: String::from_utf8_lossy(stderr).into_owned(),
    })
}

#[derive(Debug, Clone)]
pub struct WardlineClient {
    pub wardline_bin: String,
    pub pipe_name: String,
    pub timeout: Duration,
}

impl Default for WardlineClient {
    fn default() -> Self {
        Self {
            wardline_bin: "wardline".to_string(),
            pipe_name: default_pipe_name(),
            timeout: DEFAULT_IPC_TIMEOUT,
        }
    }
}

impl WardlineClient {
    pub fn new(wardline_bin: impl Into<String>, pipe_name: impl Into<String>) -> Self {
        Self {
            wardline_bin: wardline_bin.into(),
            pipe_name: pipe_name.into(),
            timeout: DEFAULT_IPC_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = clamp_timeout(timeout);
        self
    }

    fn effective_timeout(&self) -> Duration {
        clamp_timeout(self.timeout)
    }

    pub fn pipe_request(&self, req: &Value) -> Result<GuardResponse, ClientError> {
        validate_pipe_name(&self.pipe_name)?;
        let frame = encode_ipc_frame(req)?;
        let timeout = self.effective_timeout();
        #[cfg(unix)]
        {
            verify_unix_socket_path(&self.pipe_name)?;
            let mut stream = connect_with_retry(
                timeout,
                || std::os::unix::net::UnixStream::connect(&self.pipe_name),
                is_unix_connect_retryable,
                "unix socket busy after retries",
            )?;
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;
            stream.write_all(&frame)?;
            stream.flush()?;
            read_ipc_frame(&mut stream)
        }
        #[cfg(windows)]
        {
            let mut fh = connect_with_retry(
                timeout,
                || {
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&self.pipe_name)
                },
                is_win_pipe_busy,
                "pipe busy",
            )?;
            fh.write_all(&frame)?;
            fh.flush()?;
            read_ipc_frame(&mut fh)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (frame, timeout);
            Err(ClientError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unsupported IPC platform",
            )))
        }
    }

    pub fn with_cert_chain(req: Value, cert_chain: Option<&Value>) -> Value {
        crate::with_cert_chain(req, cert_chain)
    }

    pub fn pipe_request_with_cert(
        &self,
        req: Value,
        cert_chain: Option<&Value>,
    ) -> Result<GuardResponse, ClientError> {
        let req = crate::with_cert_chain(req, cert_chain);
        self.pipe_request(&req)
    }

    pub fn run_json_cli(&self, args: &[&str]) -> Result<Value, ClientError> {
        let output = Command::new(&self.wardline_bin).args(args).output()?;
        parse_json_cli_output(
            output.status.success(),
            output.status.code(),
            &output.stdout,
            &output.stderr,
        )
    }

    pub fn doctor(&self) -> Result<Value, ClientError> {
        self.run_json_cli(&["doctor", "--json"])
    }

    pub fn policy_show(&self, policy: &str) -> Result<Value, ClientError> {
        self.run_json_cli(&["policy", "show", "--policy", policy, "--json"])
    }

    pub fn audit_stats(&self, log_path: &str) -> Result<Value, ClientError> {
        self.run_json_cli(&["audit", "stats", "--log", log_path, "--json"])
    }

    pub fn health(&self) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_health_request())?)
    }

    pub fn fs_read(&self, path: &str, max_bytes: Option<usize>) -> Result<Value, ClientError> {
        self.fs_read_with_cert(path, max_bytes, None)
    }

    pub fn fs_read_with_cert(
        &self,
        path: &str,
        max_bytes: Option<usize>,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_fs_read_request(path, max_bytes, cert_chain))?)
    }

    pub fn fs_read_opaque(
        &self,
        path: &str,
        allowed_hosts: &[&str],
        allow_fs_write: bool,
    ) -> Result<Value, ClientError> {
        self.fs_read_opaque_with_options(path, allowed_hosts, allow_fs_write, None, None)
    }

    pub fn fs_read_opaque_with_options(
        &self,
        path: &str,
        allowed_hosts: &[&str],
        allow_fs_write: bool,
        max_bytes: Option<usize>,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_fs_read_opaque_request(
            path,
            allowed_hosts,
            allow_fs_write,
            max_bytes,
            cert_chain,
        ))?)
    }

    pub fn fs_write(
        &self,
        path: &str,
        content: impl AsRef<[u8]>,
        append: bool,
        approval_ticket_id: Option<Uuid>,
    ) -> Result<Value, ClientError> {
        self.fs_write_with_cert(path, content, append, approval_ticket_id, None)
    }

    pub fn fs_write_with_cert(
        &self,
        path: &str,
        content: impl AsRef<[u8]>,
        append: bool,
        approval_ticket_id: Option<Uuid>,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_fs_write_request(
            path,
            content.as_ref(),
            append,
            approval_ticket_id,
            cert_chain,
        ))?)
    }

    pub fn learn(&self) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_learn_request())?)
    }

    pub fn provenance_status(&self) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_provenance_status_request())?)
    }

    pub fn session_advance_phase(&self, target_phase: &str) -> Result<Value, ClientError> {
        self.session_advance_phase_with_cert(target_phase, None)
    }

    pub fn session_advance_phase_with_cert(
        &self,
        target_phase: &str,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_session_advance_phase_request(
            target_phase,
            cert_chain,
        ))?)
    }

    pub fn opaque_mint(
        &self,
        bytes: &[u8],
        allowed_hosts: &[&str],
        allow_fs_write: bool,
        ttl_secs: Option<u64>,
    ) -> Result<Value, ClientError> {
        self.opaque_mint_with_cert(bytes, allowed_hosts, allow_fs_write, ttl_secs, None)
    }

    pub fn opaque_mint_with_cert(
        &self,
        bytes: &[u8],
        allowed_hosts: &[&str],
        allow_fs_write: bool,
        ttl_secs: Option<u64>,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_opaque_mint_request(
            bytes,
            allowed_hosts,
            allow_fs_write,
            ttl_secs,
            cert_chain,
        ))?)
    }

    pub fn opaque_inspect(&self, handle: &str) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_opaque_inspect_request(handle))?)
    }

    pub fn escrow_begin(&self, label: Option<&str>) -> Result<Value, ClientError> {
        self.escrow_begin_with_cert(label, None)
    }

    pub fn escrow_begin_with_cert(
        &self,
        label: Option<&str>,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_escrow_begin_request(label, cert_chain))?)
    }

    pub fn escrow_status(&self) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_escrow_status_request())?)
    }

    pub fn escrow_commit(&self, approval_ticket_id: Option<Uuid>) -> Result<Value, ClientError> {
        self.escrow_commit_with_cert(approval_ticket_id, None)
    }

    pub fn escrow_commit_with_cert(
        &self,
        approval_ticket_id: Option<Uuid>,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(
            self.pipe_request(&build_escrow_commit_request(approval_ticket_id, cert_chain))?,
        )
    }

    pub fn escrow_rollback(&self) -> Result<Value, ClientError> {
        self.escrow_rollback_with_cert(None)
    }

    pub fn escrow_rollback_with_cert(
        &self,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_escrow_rollback_request(cert_chain))?)
    }

    pub fn run_tool_ipc(
        &self,
        executable: &str,
        args: &[&str],
        working_dir: Option<&str>,
        env_overrides: &[(&str, &str)],
        approval_ticket_id: Option<Uuid>,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_run_tool_request(
            executable,
            args,
            working_dir,
            env_overrides,
            approval_ticket_id,
            cert_chain,
        ))?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn http_fetch(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        grant_id: Option<&str>,
        timeout_ms: Option<u64>,
        approval_ticket_id: Option<Uuid>,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_http_fetch_request(
            method,
            url,
            headers,
            body,
            grant_id,
            timeout_ms,
            approval_ticket_id,
            cert_chain,
        ))?)
    }

    pub fn policy_reload(&self) -> Result<Value, ClientError> {
        self.policy_reload_with_cert(None)
    }

    pub fn policy_reload_with_cert(
        &self,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_policy_reload_request(cert_chain))?)
    }

    pub fn console_snapshot(&self, cert_chain: Option<&Value>) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_console_snapshot_request(cert_chain))?)
    }

    pub fn approval_decide(
        &self,
        ticket_id: Uuid,
        approve: bool,
        approver: Option<&str>,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_approval_decide_request(
            ticket_id, approve, approver, cert_chain,
        ))?)
    }

    pub fn cert_revoke_list(&self, cert_chain: Option<&Value>) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_cert_revoke_list_request(cert_chain))?)
    }

    pub fn send_authenticated(
        &self,
        inner_request: Value,
        cert_proof: &Value,
    ) -> Result<Value, ClientError> {
        let wrapped = build_authenticated_request(inner_request, cert_proof)?;
        unwrap_checked(self.pipe_request(&wrapped)?)
    }

    pub fn subagent_spawn(
        &self,
        label: &str,
        parent_agent_id: Option<&str>,
        max_actions: Option<u64>,
        initial_phase: Option<&str>,
        isolated_escrow: bool,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_subagent_spawn_request(
            label,
            parent_agent_id,
            max_actions,
            initial_phase,
            isolated_escrow,
            cert_chain,
        ))?)
    }

    pub fn subagent_list(&self, cert_chain: Option<&Value>) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_subagent_list_request(cert_chain))?)
    }

    pub fn subagent_revoke(
        &self,
        agent_id: &str,
        reason: Option<&str>,
        cert_chain: Option<&Value>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(
            self.pipe_request(&build_subagent_revoke_request(agent_id, reason, cert_chain))?,
        )
    }

    pub fn send_scoped(
        &self,
        agent_id: &str,
        request: impl Serialize,
    ) -> Result<Value, ClientError> {
        let inner = serde_json::to_value(request)?;
        let wrapped = build_scoped_request(agent_id, inner)?;
        unwrap_checked(self.pipe_request(&wrapped)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn rfc4648_base64_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
        assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode_base64(&[0x00, 0xff, 0x80]), "AP+A");
    }

    #[test]
    fn ipc_framing_and_typed_errors() {
        let resp = GuardResponse::Ok {
            payload: serde_json::json!({"ok": true}),
        };
        let frame = encode_ipc_frame(&resp).unwrap();
        let decoded = read_ipc_frame(&mut Cursor::new(frame)).unwrap();
        assert_eq!(decoded, resp);

        let tid = Uuid::new_v4();
        let err = unwrap_checked(GuardResponse::ApprovalRequired {
            ticket_id: tid,
            action_digest_hex: "deadbeef".into(),
            scope_key: "exec:cargo".into(),
            reason: "gate".into(),
        })
        .unwrap_err();
        assert!(matches!(err, ClientError::ApprovalRequired { .. }));

        let den = unwrap_checked(GuardResponse::Denied {
            reason: "blocked".into(),
            remediation: Some("fix policy".into()),
        })
        .unwrap_err();
        assert!(matches!(
            den,
            ClientError::Denied {
                remediation: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn wire_protocol_requests_use_op_and_content_b64() {
        assert_eq!(build_health_request(), serde_json::json!({"op": "health"}));
        assert_eq!(
            build_learn_request(),
            serde_json::json!({"op": "capability_learn"})
        );
        assert_eq!(
            build_fs_read_request("notes.txt", Some(128), None),
            serde_json::json!({
                "op": "broker_file_read",
                "path": "notes.txt",
                "max_bytes": 128
            })
        );
        assert_eq!(
            build_fs_read_opaque_request("secret.txt", &["api.example.com"], true, None, None),
            serde_json::json!({
                "op": "broker_file_read",
                "path": "secret.txt",
                "as_opaque_handle": true,
                "allowed_hosts": ["api.example.com"],
                "allow_fs_write": true
            })
        );

        let tid = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        assert_eq!(
            build_fs_write_request("out.txt", b"foobar", true, Some(tid), None),
            serde_json::json!({
                "op": "broker_file_write",
                "path": "out.txt",
                "content_b64": "Zm9vYmFy",
                "append": true,
                "approval_ticket_id": "11111111-1111-1111-1111-111111111111"
            })
        );

        assert_eq!(
            build_provenance_status_request(),
            serde_json::json!({"op": "provenance_status"})
        );
        assert_eq!(
            build_session_advance_phase_request("run", None),
            serde_json::json!({"op": "session_advance_phase", "target_phase": "run"})
        );
        assert_eq!(
            build_opaque_mint_request(b"secret", &["api.github.com"], false, Some(60), None),
            serde_json::json!({
                "op": "opaque_mint",
                "content_b64": "c2VjcmV0",
                "allowed_hosts": ["api.github.com"],
                "allow_fs_write": false,
                "ttl_secs": 60
            })
        );
        assert_eq!(
            build_opaque_inspect_request("wl://cap/0123456789abcdef0123456789abcdef"),
            serde_json::json!({
                "op": "opaque_inspect",
                "handle": "wl://cap/0123456789abcdef0123456789abcdef"
            })
        );
        assert_eq!(
            build_escrow_begin_request(Some("tx-1"), None),
            serde_json::json!({"op": "escrow_begin", "label": "tx-1"})
        );
        assert_eq!(
            build_escrow_status_request(),
            serde_json::json!({"op": "escrow_status"})
        );
        assert_eq!(
            build_escrow_commit_request(Some(tid), None),
            serde_json::json!({
                "op": "escrow_commit",
                "approval_ticket_id": "11111111-1111-1111-1111-111111111111"
            })
        );
        assert_eq!(
            build_escrow_rollback_request(None),
            serde_json::json!({"op": "escrow_rollback"})
        );

        let cert = serde_json::json!({"nodes": []});
        assert_eq!(
            build_run_tool_request(
                "git",
                &["status", "--short"],
                Some("."),
                &[("RUST_LOG", "info")],
                Some(tid),
                Some(&cert),
            ),
            serde_json::json!({
                "op": "run_tool",
                "executable": "git",
                "args": ["status", "--short"],
                "working_dir": ".",
                "env_overrides": [["RUST_LOG", "info"]],
                "approval_ticket_id": "11111111-1111-1111-1111-111111111111",
                "cert_chain": {"nodes": []}
            })
        );
        assert_eq!(
            build_http_fetch_request(
                "post",
                "https://api.example.com/v1/items",
                &[("Accept", "application/json")],
                Some(b"foobar"),
                Some("grant-1"),
                Some(5000),
                Some(tid),
                Some(&cert),
            ),
            serde_json::json!({
                "op": "http_fetch",
                "method": "POST",
                "url": "https://api.example.com/v1/items",
                "headers": [["Accept", "application/json"]],
                "body_b64": "Zm9vYmFy",
                "grant_id": "grant-1",
                "timeout_ms": 5000,
                "approval_ticket_id": "11111111-1111-1111-1111-111111111111",
                "cert_chain": {"nodes": []}
            })
        );
        assert_eq!(
            build_policy_reload_request(None),
            serde_json::json!({"op": "policy_reload"})
        );
        assert_eq!(
            build_policy_reload_request(Some(&cert)),
            serde_json::json!({"op": "policy_reload", "cert_chain": {"nodes": []}})
        );
        assert_eq!(
            build_console_snapshot_request(None),
            serde_json::json!({"op": "console_snapshot"})
        );
        assert_eq!(
            build_console_snapshot_request(Some(&cert)),
            serde_json::json!({"op": "console_snapshot", "cert_chain": {"nodes": []}})
        );
        assert_eq!(
            build_approval_decide_request(tid, true, None, None),
            serde_json::json!({
                "op": "approval_decide",
                "ticket_id": "11111111-1111-1111-1111-111111111111",
                "approve": true
            })
        );
        assert_eq!(
            build_approval_decide_request(tid, false, Some("secops"), Some(&cert)),
            serde_json::json!({
                "op": "approval_decide",
                "ticket_id": "11111111-1111-1111-1111-111111111111",
                "approve": false,
                "approver": "secops",
                "cert_chain": {"nodes": []}
            })
        );
        assert_eq!(
            build_cert_revoke_list_request(None),
            serde_json::json!({"op": "cert_revoke_list"})
        );
        assert_eq!(
            build_cert_revoke_list_request(Some(&cert)),
            serde_json::json!({"op": "cert_revoke_list", "cert_chain": {"nodes": []}})
        );

        let proof = serde_json::json!({
            "nonce": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            "timestamp_unix": 1_750_000_000u64,
            "signature": [9, 8, 7, 6]
        });
        let wrapped =
            build_authenticated_request(build_console_snapshot_request(Some(&cert)), &proof)
                .expect("build_authenticated_request failed");
        assert_eq!(
            wrapped,
            serde_json::json!({
                "op": "authenticated",
                "request": {"op": "console_snapshot", "cert_chain": {"nodes": []}},
                "cert_proof": proof
            })
        );
        assert!(matches!(
            build_authenticated_request(wrapped, &proof),
            Err(ClientError::GuardError { .. })
        ));
        assert_eq!(
            with_cert_chain(build_escrow_begin_request(Some("tx-2"), None), None),
            serde_json::json!({"op": "escrow_begin", "label": "tx-2"})
        );
        assert_eq!(
            WardlineClient::with_cert_chain(
                build_escrow_begin_request(Some("tx-2"), None),
                Some(&cert)
            ),
            serde_json::json!({
                "op": "escrow_begin",
                "label": "tx-2",
                "cert_chain": {"nodes": []}
            })
        );
        assert_eq!(pipe_busy_backoff(0), Duration::from_millis(25));
        assert_eq!(pipe_busy_backoff(15), Duration::from_millis(50));
        assert_eq!(pipe_busy_backoff(30), Duration::from_millis(100));
    }

    #[test]
    fn subagent_and_scoped_wire_serialization() {
        let cert = serde_json::json!({"nodes": []});

        let spawn_bare = GuardRequest::SubagentSpawn {
            label: "worker-a".to_string(),
            parent_agent_id: None,
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: None,
        };
        assert_eq!(
            serde_json::to_value(&spawn_bare).unwrap(),
            build_subagent_spawn_request("worker-a", None, None, None, false, None)
        );
        assert_eq!(
            serde_json::to_value(&spawn_bare).unwrap(),
            serde_json::json!({
                "op": "subagent_spawn",
                "label": "worker-a",
                "isolated_escrow": false
            })
        );

        let spawn_full = GuardRequest::SubagentSpawn {
            label: "worker-b".to_string(),
            parent_agent_id: Some("parent-1".to_string()),
            max_actions: Some(10),
            initial_phase: Some("run".to_string()),
            isolated_escrow: true,
            cert_chain: Some(cert.clone()),
        };
        let spawn_full_val = serde_json::to_value(&spawn_full).unwrap();
        assert_eq!(
            spawn_full_val,
            build_subagent_spawn_request(
                "worker-b",
                Some("parent-1"),
                Some(10),
                Some("run"),
                true,
                Some(&cert),
            )
        );
        assert_eq!(
            serde_json::from_value::<GuardRequest>(spawn_full_val).unwrap(),
            spawn_full
        );

        let list_req = GuardRequest::SubagentList {
            cert_chain: Some(cert.clone()),
        };
        assert_eq!(
            serde_json::to_value(&list_req).unwrap(),
            build_subagent_list_request(Some(&cert))
        );
        assert_eq!(
            build_subagent_list_request(None),
            serde_json::json!({"op": "subagent_list"})
        );

        let revoke_req = GuardRequest::SubagentRevoke {
            agent_id: "agent-1".to_string(),
            reason: Some("done".to_string()),
            cert_chain: Some(cert.clone()),
        };
        let revoke_val = serde_json::to_value(&revoke_req).unwrap();
        assert_eq!(
            revoke_val,
            build_subagent_revoke_request("agent-1", Some("done"), Some(&cert))
        );
        assert_eq!(
            serde_json::from_value::<GuardRequest>(revoke_val).unwrap(),
            revoke_req
        );

        let scoped_req = GuardRequest::Scoped {
            agent_id: "agent-1".to_string(),
            request: Box::new(serde_json::to_value(GuardRequest::ProvenanceStatus).unwrap()),
        };
        let scoped_val = serde_json::to_value(&scoped_req).unwrap();
        assert_eq!(
            scoped_val,
            build_scoped_request("agent-1", build_provenance_status_request()).unwrap()
        );
        assert_eq!(
            serde_json::from_value::<GuardRequest>(scoped_val.clone()).unwrap(),
            scoped_req
        );
        assert!(matches!(
            build_scoped_request("agent-2", scoped_val),
            Err(ClientError::GuardError { .. })
        ));
    }

    #[test]
    fn default_endpoint_and_timeout_defaults() {
        let def = default_pipe_name();
        assert!(!def.is_empty(), "default_pipe_name must not be empty");
        assert_ne!(
            def, "/tmp/wardline_guard.sock",
            "default_pipe_name must not use shared world-writable path"
        );
        validate_pipe_name(&def).expect("default_pipe_name must pass validate_pipe_name");
        #[cfg(windows)]
        assert_eq!(def, DEFAULT_PIPE_NAME);

        assert_eq!(
            default_unix_pipe_name_from(Some("/run/user/1000"), Some(1000)),
            "/run/user/1000/wardline/guard.sock"
        );
        assert_eq!(
            default_unix_pipe_name_from(Some("/run/user/1000/"), Some(1000)),
            "/run/user/1000/wardline/guard.sock"
        );
        assert_eq!(
            default_unix_pipe_name_from(Some("relative/dir"), Some(1000)),
            "/tmp/wardline-1000/guard.sock"
        );
        assert_eq!(
            default_unix_pipe_name_from(Some(""), Some(1000)),
            "/tmp/wardline-1000/guard.sock"
        );
        assert_eq!(
            default_unix_pipe_name_from(Some("   "), Some(1000)),
            "/tmp/wardline-1000/guard.sock"
        );
        assert_eq!(
            default_unix_pipe_name_from(Some("/run/user\0bad"), Some(1000)),
            "/tmp/wardline-1000/guard.sock"
        );
        assert_eq!(
            default_unix_pipe_name_from(None, Some(1000)),
            "/tmp/wardline-1000/guard.sock"
        );

        let client = WardlineClient::default();
        assert_eq!(client.timeout, Duration::from_secs(30));
        assert_eq!(
            WardlineClient::new("wardline", "p").timeout,
            Duration::from_secs(30)
        );
        assert_eq!(
            client.clone().with_timeout(Duration::from_secs(7)).timeout,
            Duration::from_secs(7)
        );
        assert_eq!(
            client.with_timeout(Duration::ZERO).timeout,
            DEFAULT_IPC_TIMEOUT
        );
    }

    #[test]
    fn read_ipc_frame_handles_truncated_max_len_and_large_payload() {
        // 4-byte 16 MiB header with 0 payload bytes must fail with UnexpectedEof without upfront 16 MiB allocation.
        let hdr_only = (MAX_IPC_FRAME_BYTES as u32).to_le_bytes();
        let err = read_ipc_frame(&mut Cursor::new(&hdr_only[..]))
            .expect_err("truncated 16 MiB header must fail");
        assert!(
            matches!(err, ClientError::Io(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
            "expected UnexpectedEof, got {err:?}"
        );

        // 4-byte 16 MiB header with small partial body also fails cleanly with UnexpectedEof.
        let mut partial = hdr_only.to_vec();
        partial.extend_from_slice(br#"{"status":"ok"#);
        let partial_err = read_ipc_frame(&mut Cursor::new(&partial))
            .expect_err("truncated partial body must fail");
        assert!(
            matches!(partial_err, ClientError::Io(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof),
            "expected UnexpectedEof, got {partial_err:?}"
        );

        // Zero and >MAX_IPC_FRAME_BYTES headers fail with InvalidFrame.
        let zero_hdr = 0u32.to_le_bytes();
        assert!(matches!(
            read_ipc_frame(&mut Cursor::new(&zero_hdr[..])),
            Err(ClientError::InvalidFrame(0))
        ));
        let over_hdr = ((MAX_IPC_FRAME_BYTES + 1) as u32).to_le_bytes();
        assert!(matches!(
            read_ipc_frame(&mut Cursor::new(&over_hdr[..])),
            Err(ClientError::InvalidFrame(n)) if n == MAX_IPC_FRAME_BYTES + 1
        ));

        // Multi-chunk (>64 KiB) valid response roundtrips cleanly.
        let big = "a".repeat(100_000);
        let resp = GuardResponse::Ok {
            payload: serde_json::json!({ "blob": big }),
        };
        let encoded = encode_ipc_frame(&resp).expect("encode large frame");
        assert!(encoded.len() > IPC_READ_CHUNK_BYTES);
        let decoded = read_ipc_frame(&mut Cursor::new(encoded)).expect("decode large frame");
        assert_eq!(decoded, resp);
    }

    #[test]
    fn extreme_timeout_duration_is_capped_and_never_panics() {
        let capped = WardlineClient::default().with_timeout(Duration::MAX);
        assert_eq!(capped.timeout, MAX_IPC_TIMEOUT);
        assert_eq!(capped.effective_timeout(), MAX_IPC_TIMEOUT);

        let direct = WardlineClient {
            timeout: Duration::MAX,
            ..Default::default()
        };
        assert_eq!(direct.effective_timeout(), MAX_IPC_TIMEOUT);

        let ok = connect_with_retry(
            Duration::MAX,
            || Ok::<_, std::io::Error>("connected"),
            is_unix_connect_retryable,
            "timed out",
        )
        .expect("connect_with_retry(Duration::MAX) must not panic");
        assert_eq!(ok, "connected");

        let refused = connect_with_retry::<(), _, _>(
            Duration::MAX,
            || Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
            is_unix_connect_retryable,
            "timed out",
        )
        .expect_err("non-retryable error must fail cleanly");
        assert!(matches!(
            refused,
            ClientError::Io(ref e) if e.kind() == std::io::ErrorKind::ConnectionRefused
        ));
    }

    #[test]
    fn validate_pipe_name_rejects_unc_and_local_files() {
        for ok in [
            r"\\.\pipe\wardline_guard",
            r"\\.\pipe\wardline-test_1.0",
            r"\\.\pipe\A.B_C-9",
        ] {
            validate_windows_pipe_name(ok)
                .unwrap_or_else(|e| panic!("expected valid Windows pipe '{ok}': {e}"));
        }

        for bad in [
            "",
            "\\\\.\\pipe\\",
            r"\\evil.example\pipe\wardline_guard",
            r"\\127.0.0.1\pipe\wardline_guard",
            r"\\?\pipe\wardline_guard",
            r"\\.\PIPE\wardline_guard",
            r"\\.\pipe\sub\wardline_guard",
            r"\\.\pipe\sub/wardline_guard",
            r"\\.\pipe\..",
            r"\\.\pipe\foo..bar",
            r"\\.\pipe\.",
            r"\\.\pipe\foo:bar",
            "\\\\.\\pipe\\foo\0bar",
            r"\\.\pipe\has space",
            r"C:\Windows\Temp\overwrite.txt",
            "relative_local_file.txt",
        ] {
            let Err(err) = validate_windows_pipe_name(bad) else {
                panic!("expected Windows pipe '{bad}' to be rejected");
            };
            assert!(
                matches!(err, ClientError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidInput),
                "expected InvalidInput for '{bad}', got {err:?}"
            );
        }

        for ok in [
            "/tmp/wardline-1000/guard.sock",
            "/run/user/1000/wardline/guard.sock",
        ] {
            validate_unix_pipe_name(ok)
                .unwrap_or_else(|e| panic!("expected valid Unix socket path '{ok}': {e}"));
        }
        for bad in ["", "/tmp/bad\0.sock"] {
            let Err(err) = validate_unix_pipe_name(bad) else {
                panic!("expected Unix socket path '{bad}' to be rejected");
            };
            assert!(
                matches!(err, ClientError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidInput),
                "expected InvalidInput for '{bad}', got {err:?}"
            );
        }

        // Empty pipe name is rejected before any I/O on all OSes.
        let empty_err = WardlineClient::new("wardline", "")
            .health()
            .expect_err("expected empty pipe_name to be rejected");
        assert!(matches!(
            empty_err,
            ClientError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidInput
        ));

        #[cfg(windows)]
        {
            let probe = std::env::temp_dir().join(format!(
                "wardline_must_not_create_{}.txt",
                Uuid::new_v4().simple()
            ));
            let err = WardlineClient::new("wardline", probe.to_string_lossy().into_owned())
                .health()
                .expect_err("expected local file path to be rejected on Windows");
            assert!(matches!(
                err,
                ClientError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidInput
            ));
            assert!(!probe.exists(), "rejected path must not be created");

            let unc_err = WardlineClient::new("wardline", r"\\evil.example\pipe\wardline_guard")
                .health()
                .expect_err("expected UNC path to be rejected on Windows");
            assert!(matches!(
                unc_err,
                ClientError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidInput
            ));
        }
    }

    #[test]
    fn cert_chain_and_max_bytes_protocol_parity() {
        let cert = serde_json::json!({"nodes": [{"id": "n1"}]});
        let tid = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();

        assert_eq!(
            build_policy_reload_request(Some(&cert)),
            serde_json::json!({"op": "policy_reload", "cert_chain": cert})
        );
        assert_eq!(
            build_escrow_rollback_request(Some(&cert)),
            serde_json::json!({"op": "escrow_rollback", "cert_chain": cert})
        );
        assert_eq!(
            build_session_advance_phase_request("run", Some(&cert)),
            serde_json::json!({
                "op": "session_advance_phase",
                "target_phase": "run",
                "cert_chain": cert
            })
        );
        assert_eq!(
            build_fs_read_request("notes.txt", Some(128), Some(&cert)),
            serde_json::json!({
                "op": "broker_file_read",
                "path": "notes.txt",
                "max_bytes": 128,
                "cert_chain": cert
            })
        );
        assert_eq!(
            build_fs_read_opaque_request(
                "secret.txt",
                &["api.example.com"],
                false,
                Some(256),
                Some(&cert),
            ),
            serde_json::json!({
                "op": "broker_file_read",
                "path": "secret.txt",
                "as_opaque_handle": true,
                "allowed_hosts": ["api.example.com"],
                "allow_fs_write": false,
                "max_bytes": 256,
                "cert_chain": cert
            })
        );
        assert_eq!(
            build_fs_write_request("out.txt", b"foobar", false, Some(tid), Some(&cert)),
            serde_json::json!({
                "op": "broker_file_write",
                "path": "out.txt",
                "content_b64": "Zm9vYmFy",
                "append": false,
                "approval_ticket_id": "11111111-1111-1111-1111-111111111111",
                "cert_chain": cert
            })
        );
        assert_eq!(
            build_opaque_mint_request(b"secret", &["api.github.com"], true, Some(60), Some(&cert)),
            serde_json::json!({
                "op": "opaque_mint",
                "content_b64": "c2VjcmV0",
                "allowed_hosts": ["api.github.com"],
                "allow_fs_write": true,
                "ttl_secs": 60,
                "cert_chain": cert
            })
        );
        assert_eq!(
            build_escrow_begin_request(Some("tx-1"), Some(&cert)),
            serde_json::json!({
                "op": "escrow_begin",
                "label": "tx-1",
                "cert_chain": cert
            })
        );
        assert_eq!(
            build_escrow_commit_request(Some(tid), Some(&cert)),
            serde_json::json!({
                "op": "escrow_commit",
                "approval_ticket_id": "11111111-1111-1111-1111-111111111111",
                "cert_chain": cert
            })
        );

        let rollback_bare = GuardRequest::EscrowRollback { cert_chain: None };
        assert_eq!(
            serde_json::to_value(&rollback_bare).unwrap(),
            serde_json::json!({"op": "escrow_rollback"})
        );
        let rollback_cert = GuardRequest::EscrowRollback {
            cert_chain: Some(cert.clone()),
        };
        let rollback_val = serde_json::to_value(&rollback_cert).unwrap();
        assert_eq!(rollback_val, build_escrow_rollback_request(Some(&cert)));
        assert_eq!(
            serde_json::from_value::<GuardRequest>(rollback_val).unwrap(),
            rollback_cert
        );

        let read_req = GuardRequest::BrokerFileRead {
            path: "secret.txt".to_string(),
            max_bytes: Some(256),
            as_opaque_handle: true,
            allowed_hosts: vec!["api.example.com".to_string()],
            allow_fs_write: Some(false),
            cert_chain: Some(cert.clone()),
        };
        let read_val = serde_json::to_value(&read_req).unwrap();
        assert_eq!(
            read_val,
            build_fs_read_opaque_request(
                "secret.txt",
                &["api.example.com"],
                false,
                Some(256),
                Some(&cert),
            )
        );
        assert_eq!(
            serde_json::from_value::<GuardRequest>(read_val).unwrap(),
            read_req
        );
    }

    #[test]
    fn run_json_cli_fails_closed_on_corrupt_stdout() {
        assert!(matches!(
            parse_json_cli_output(true, Some(0), b"not-json", b""),
            Err(ClientError::Json(_))
        ));
        assert!(matches!(
            parse_json_cli_output(true, Some(0), b"{\"truncated\":", b""),
            Err(ClientError::Json(_))
        ));
        assert!(matches!(
            parse_json_cli_output(true, Some(0), b"   \n", b""),
            Err(ClientError::Json(_))
        ));
        assert_eq!(
            parse_json_cli_output(true, Some(0), b"", b"").unwrap(),
            serde_json::json!({})
        );
        assert_eq!(
            parse_json_cli_output(true, Some(0), b"{\"ok\":true}", b"").unwrap(),
            serde_json::json!({"ok": true})
        );
        assert_eq!(
            parse_json_cli_output(
                false,
                Some(EXIT_APPROVAL_REQUIRED),
                b"{\"ticket_id\":\"t1\"}",
                b""
            )
            .unwrap(),
            serde_json::json!({"ticket_id": "t1"})
        );
        assert!(matches!(
            parse_json_cli_output(false, Some(EXIT_APPROVAL_REQUIRED), b"corrupt", b"need ok"),
            Err(ClientError::CliExit {
                code: EXIT_APPROVAL_REQUIRED,
                ..
            })
        ));
        assert!(matches!(
            parse_json_cli_output(false, Some(1), b"{\"ok\":true}", b"failed"),
            Err(ClientError::CliExit { code: 1, .. })
        ));

        #[cfg(windows)]
        let live_err = WardlineClient::new("cmd", DEFAULT_PIPE_NAME)
            .run_json_cli(&["/C", "echo", "not-valid-json"])
            .expect_err("expected corrupt stdout on exit 0 to fail with Json error");
        #[cfg(unix)]
        let live_err = WardlineClient::new("sh", default_pipe_name())
            .run_json_cli(&["-c", "printf 'not-valid-json'"])
            .expect_err("expected corrupt stdout on exit 0 to fail with Json error");
        #[cfg(any(windows, unix))]
        assert!(
            matches!(live_err, ClientError::Json(_)),
            "expected ClientError::Json, got {live_err:?}"
        );
    }

    #[test]
    fn connect_retry_handles_would_block_and_interrupted() {
        assert!(is_unix_connect_retryable(&std::io::Error::from(
            std::io::ErrorKind::WouldBlock
        )));
        assert!(is_unix_connect_retryable(&std::io::Error::from(
            std::io::ErrorKind::Interrupted
        )));
        assert!(!is_unix_connect_retryable(&std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused
        )));
        assert!(!is_unix_connect_retryable(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));

        assert!(is_win_pipe_busy(&std::io::Error::from_raw_os_error(
            WIN_ERROR_PIPE_BUSY
        )));
        assert!(is_win_pipe_busy(&std::io::Error::from(
            std::io::ErrorKind::WouldBlock
        )));
        assert!(!is_win_pipe_busy(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));

        let mut attempts = 0usize;
        let conn = connect_with_retry(
            Duration::from_secs(2),
            || {
                attempts += 1;
                match attempts {
                    1 | 2 => Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
                    3 => Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
                    _ => Ok("connected"),
                }
            },
            is_unix_connect_retryable,
            "unix socket busy after retries",
        )
        .expect("retry loop should recover from WouldBlock/Interrupted");
        assert_eq!(conn, "connected");
        assert_eq!(attempts, 4);

        let mut refused_attempts = 0usize;
        let refused = connect_with_retry::<(), _, _>(
            Duration::from_secs(2),
            || {
                refused_attempts += 1;
                Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
            },
            is_unix_connect_retryable,
            "unix socket busy after retries",
        )
        .expect_err("ConnectionRefused must fail immediately without retry");
        assert_eq!(refused_attempts, 1);
        assert!(matches!(
            refused,
            ClientError::Io(ref e) if e.kind() == std::io::ErrorKind::ConnectionRefused
        ));

        let timed_out = connect_with_retry::<(), _, _>(
            Duration::from_millis(60),
            || Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
            is_unix_connect_retryable,
            "unix socket busy after retries",
        )
        .expect_err("continuous WouldBlock must time out");
        assert!(matches!(
            timed_out,
            ClientError::Io(ref e) if e.kind() == std::io::ErrorKind::TimedOut
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_verification_and_timeout_roundtrip() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        use std::os::unix::net::UnixListener;

        struct CleanupDir(std::path::PathBuf);
        impl Drop for CleanupDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let short_id = (Uuid::new_v4().as_u128() & 0xffff_ffff) as u32;
        let dir = std::path::PathBuf::from("/tmp")
            .join(format!("wl-rs-{}-{short_id:08x}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("create short unix test dir");
        let _cleanup = CleanupDir(dir.clone());

        let sock_path = dir.join("guard.sock");
        let sock_str = sock_path.to_string_lossy().into_owned();
        let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");

        // 1. Valid 0o600 socket owned by current EUID succeeds.
        let srv_listener = listener.try_clone().expect("clone listener");
        let srv = thread::spawn(move || {
            let (mut stream, _) = srv_listener.accept().expect("accept");
            let mut hdr = [0u8; 4];
            stream.read_exact(&mut hdr).expect("read hdr");
            let len = u32::from_le_bytes(hdr) as usize;
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).expect("read body");
            let resp = encode_ipc_frame(&GuardResponse::Ok {
                payload: serde_json::json!({"pong": true}),
            })
            .expect("encode resp");
            stream.write_all(&resp).expect("write resp");
            stream.flush().expect("flush resp");
        });

        let client = WardlineClient::new("wardline", &sock_str);
        let pong = client.health().expect("health against valid 0600 socket");
        assert_eq!(pong, serde_json::json!({"pong": true}));
        srv.join().expect("server thread");

        // 2. Group/world-accessible socket (0o644) must fail closed.
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        let wide_err = client
            .health()
            .expect_err("expected 0644 socket to be rejected");
        assert!(matches!(
            wide_err,
            ClientError::Io(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied
        ));
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .expect("restore chmod 0600");

        // 3. Symlink to a valid socket must fail closed.
        let sym_path = dir.join("link.sock");
        std::os::unix::fs::symlink(&sock_path, &sym_path).expect("symlink");
        let sym_err = WardlineClient::new("wardline", sym_path.to_string_lossy().into_owned())
            .health()
            .expect_err("expected symlink socket to be rejected");
        assert!(matches!(
            sym_err,
            ClientError::Io(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied
        ));

        // 4. Regular file at socket path must fail closed without altering content.
        let reg_path = dir.join("regular.txt");
        std::fs::write(&reg_path, b"precious").expect("write regular file");
        let reg_err = WardlineClient::new("wardline", reg_path.to_string_lossy().into_owned())
            .health()
            .expect_err("expected regular file to be rejected");
        assert!(matches!(
            reg_err,
            ClientError::Io(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied
        ));
        assert_eq!(std::fs::read(&reg_path).unwrap(), b"precious");

        // 5. Windows-style \\ path on Unix must never fall through to OpenOptions::open.
        let win_style = r"\\.\pipe\wardline_must_not_open";
        let win_err = WardlineClient::new("wardline", win_style)
            .health()
            .expect_err("expected Windows pipe path to fail on Unix");
        assert!(matches!(win_err, ClientError::Io(_)));
        assert!(!std::path::Path::new(win_style).exists());

        // 6. Configured timeout bounds stalled reads on UnixStream.
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let stall_listener = listener.try_clone().expect("clone stall listener");
        let stall_srv = thread::spawn(move || {
            if let Ok((_conn, _)) = stall_listener.accept() {
                let _ = stop_rx.recv_timeout(Duration::from_secs(5));
            }
        });
        let timeout_client =
            WardlineClient::new("wardline", &sock_str).with_timeout(Duration::from_millis(120));
        let started = Instant::now();
        let timeout_err = timeout_client
            .health()
            .expect_err("expected stalled server to time out");
        let _ = stop_tx.send(());
        stall_srv.join().expect("stall server thread");
        assert!(
            matches!(
                timeout_err,
                ClientError::Io(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    )
            ),
            "expected WouldBlock/TimedOut error, got {timeout_err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "timeout took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn live_contract_pipe() {
        let Ok(pipe) = std::env::var("WARDLINE_LIVE_TEST_PIPE") else {
            return;
        };
        if pipe.is_empty() {
            return;
        }
        let client = WardlineClient::new("wardline", pipe);
        let health = client.health().expect("health failed");
        assert!(
            health.get("policy_name").is_some(),
            "unexpected health: {health}"
        );

        let learn = client.learn().expect("learn failed");
        assert!(
            learn.get("policy_name").is_some(),
            "unexpected learn: {learn}"
        );

        let prov = client
            .provenance_status()
            .expect("provenance_status failed");
        assert!(
            prov.get("session_phase").is_some() || prov.get("phase").is_some(),
            "unexpected provenance: {prov}"
        );

        let minted = client
            .opaque_mint(b"RUST_LIVE_SECRET_99", &[], true, Some(60))
            .expect("opaque_mint failed");
        let handle = minted
            .get("handle")
            .or_else(|| minted.get("opaque_handle"))
            .and_then(|v| v.as_str())
            .expect("missing handle in opaque_mint response");
        assert!(handle.starts_with("wl://cap/"), "bad handle: {handle}");

        let inspected = client
            .opaque_inspect(handle)
            .expect("opaque_inspect failed");
        let inspected_json = inspected.to_string();
        assert!(
            !inspected_json.contains("RUST_LIVE_SECRET_99"),
            "raw secret leaked in opaque_inspect: {inspected_json}"
        );

        let _ = client
            .escrow_begin(Some("rust-live"))
            .expect("escrow_begin failed");
        let _ = client.escrow_status().expect("escrow_status failed");
        let _ = client.escrow_rollback().expect("escrow_rollback failed");

        let reloaded = client.policy_reload().expect("policy_reload failed");
        assert!(
            reloaded.get("outcome").is_some(),
            "unexpected policy_reload payload: {reloaded}"
        );

        let snap = client
            .console_snapshot(None)
            .expect("console_snapshot failed");
        assert!(
            snap.get("policy_name").is_some() && snap.get("panic_frozen").is_some(),
            "unexpected console_snapshot payload: {snap}"
        );

        let crl = client
            .cert_revoke_list(None)
            .expect("cert_revoke_list failed");
        assert!(
            crl.get("revoked_certs").is_some() && crl.get("revoked_prefixes").is_some(),
            "unexpected cert_revoke_list payload: {crl}"
        );

        let fetch_err = client
            .http_fetch(
                "get",
                "https://example.com/",
                &[],
                None,
                None,
                Some(2000),
                None,
                None,
            )
            .expect_err("expected http_fetch to be denied when egress is blocked");
        assert!(
            matches!(fetch_err, ClientError::Denied { .. }),
            "expected ClientError::Denied from blocked http_fetch, got: {fetch_err:?}"
        );

        let spawned = client
            .subagent_spawn("rust-live-worker", None, Some(10), None, false, None)
            .expect("subagent_spawn failed");
        let agent_id = spawned
            .get("agent_id")
            .or_else(|| spawned.get("subagent").and_then(|s| s.get("agent_id")))
            .and_then(Value::as_str)
            .expect("missing agent_id in subagent_spawn payload")
            .to_string();
        assert!(!agent_id.is_empty(), "empty agent_id: {spawned}");

        let listed = client.subagent_list(None).expect("subagent_list failed");
        assert!(
            listed.to_string().contains(&agent_id),
            "spawned subagent {agent_id} missing from subagent_list payload: {listed}"
        );

        let scoped_prov = client
            .send_scoped(&agent_id, GuardRequest::ProvenanceStatus)
            .expect("send_scoped(provenance_status) failed");
        assert!(
            scoped_prov.get("session_phase").is_some() || scoped_prov.get("phase").is_some(),
            "unexpected scoped provenance payload: {scoped_prov}"
        );

        let _ = client
            .subagent_revoke(&agent_id, Some("rust contract cleanup"), None)
            .expect("subagent_revoke failed");

        let post_revoke = client.send_scoped(&agent_id, GuardRequest::ProvenanceStatus);
        assert!(
            post_revoke.is_err(),
            "expected revoked subagent {agent_id} scoped call to fail closed"
        );
    }
}
