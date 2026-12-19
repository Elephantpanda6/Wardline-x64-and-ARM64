#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::process::Command;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const EXIT_APPROVAL_REQUIRED: i32 = 3;
const WIN_ERROR_PIPE_BUSY: i32 = 231;
const PIPE_BUSY_MAX_RETRIES: usize = 40;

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
pub const DEFAULT_PIPE_NAME: &str = "/tmp/wardline_guard.sock";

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
    ProvenanceStatus,
    SessionAdvancePhase {
        target_phase: String,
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
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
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

pub(crate) fn build_policy_reload_request() -> Value {
    serde_json::json!({ "op": "policy_reload" })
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

pub(crate) fn build_fs_read_request(path: &str, max_bytes: Option<usize>) -> Value {
    let mut req = serde_json::json!({
        "op": "broker_file_read",
        "path": path,
    });
    if let Some(m) = max_bytes {
        req["max_bytes"] = Value::from(m);
    }
    req
}

pub(crate) fn build_fs_read_opaque_request(
    path: &str,
    allowed_hosts: &[&str],
    allow_fs_write: bool,
) -> Value {
    serde_json::json!({
        "op": "broker_file_read",
        "path": path,
        "as_opaque_handle": true,
        "allowed_hosts": allowed_hosts,
        "allow_fs_write": allow_fs_write,
    })
}

pub(crate) fn build_fs_write_request(
    path: &str,
    content: &[u8],
    append: bool,
    approval_ticket_id: Option<Uuid>,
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
    req
}

pub(crate) fn build_provenance_status_request() -> Value {
    serde_json::json!({ "op": "provenance_status" })
}

pub(crate) fn build_session_advance_phase_request(target_phase: &str) -> Value {
    serde_json::json!({
        "op": "session_advance_phase",
        "target_phase": target_phase,
    })
}

pub(crate) fn build_opaque_mint_request(
    bytes: &[u8],
    allowed_hosts: &[&str],
    allow_fs_write: bool,
    ttl_secs: Option<u64>,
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
    req
}

pub(crate) fn build_opaque_inspect_request(handle: &str) -> Value {
    serde_json::json!({
        "op": "opaque_inspect",
        "handle": handle,
    })
}

pub(crate) fn build_escrow_begin_request(label: Option<&str>) -> Value {
    let mut req = serde_json::json!({ "op": "escrow_begin" });
    if let Some(l) = label {
        req["label"] = Value::String(l.to_string());
    }
    req
}

pub(crate) fn build_escrow_status_request() -> Value {
    serde_json::json!({ "op": "escrow_status" })
}

pub(crate) fn build_escrow_commit_request(approval_ticket_id: Option<Uuid>) -> Value {
    let mut req = serde_json::json!({ "op": "escrow_commit" });
    if let Some(t) = approval_ticket_id {
        req["approval_ticket_id"] = Value::String(t.to_string());
    }
    req
}

pub(crate) fn build_escrow_rollback_request() -> Value {
    serde_json::json!({ "op": "escrow_rollback" })
}

#[derive(Debug, Clone)]
pub struct WardlineClient {
    pub wardline_bin: String,
    pub pipe_name: String,
}

impl Default for WardlineClient {
    fn default() -> Self {
        Self {
            wardline_bin: "wardline".to_string(),
            pipe_name: DEFAULT_PIPE_NAME.to_string(),
        }
    }
}

impl WardlineClient {
    pub fn new(wardline_bin: impl Into<String>, pipe_name: impl Into<String>) -> Self {
        Self {
            wardline_bin: wardline_bin.into(),
            pipe_name: pipe_name.into(),
        }
    }

    pub fn pipe_request(&self, req: &Value) -> Result<GuardResponse, ClientError> {
        let frame = encode_ipc_frame(req)?;
        #[cfg(unix)]
        {
            if !self.pipe_name.starts_with(r"\\") {
                let mut stream = std::os::unix::net::UnixStream::connect(&self.pipe_name)?;
                stream.write_all(&frame)?;
                stream.flush()?;
                return read_ipc_frame(&mut stream);
            }
        }
        let mut last_err = None;
        for attempt in 0..=PIPE_BUSY_MAX_RETRIES {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.pipe_name)
            {
                Ok(mut fh) => {
                    fh.write_all(&frame)?;
                    fh.flush()?;
                    return read_ipc_frame(&mut fh);
                }
                Err(err) => {
                    let is_busy = err.raw_os_error() == Some(WIN_ERROR_PIPE_BUSY)
                        || err.kind() == std::io::ErrorKind::WouldBlock;
                    if is_busy && attempt < PIPE_BUSY_MAX_RETRIES {
                        last_err = Some(err);
                        thread::sleep(pipe_busy_backoff(attempt));
                        continue;
                    }
                    return Err(ClientError::Io(err));
                }
            }
        }
        Err(ClientError::Io(last_err.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "pipe busy")
        })))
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
        if !output.stdout.is_empty() {
            if let Ok(parsed) = serde_json::from_slice::<Value>(&output.stdout) {
                if output.status.success() || output.status.code() == Some(EXIT_APPROVAL_REQUIRED) {
                    return Ok(parsed);
                }
            }
        }
        if output.status.success() {
            return Ok(serde_json::json!({}));
        }
        Err(ClientError::CliExit {
            code: output.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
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
        unwrap_checked(self.pipe_request(&build_fs_read_request(path, max_bytes))?)
    }

    pub fn fs_read_opaque(
        &self,
        path: &str,
        allowed_hosts: &[&str],
        allow_fs_write: bool,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_fs_read_opaque_request(
            path,
            allowed_hosts,
            allow_fs_write,
        ))?)
    }

    pub fn fs_write(
        &self,
        path: &str,
        content: impl AsRef<[u8]>,
        append: bool,
        approval_ticket_id: Option<Uuid>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_fs_write_request(
            path,
            content.as_ref(),
            append,
            approval_ticket_id,
        ))?)
    }

    pub fn learn(&self) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_learn_request())?)
    }

    pub fn provenance_status(&self) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_provenance_status_request())?)
    }

    pub fn session_advance_phase(&self, target_phase: &str) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_session_advance_phase_request(target_phase))?)
    }

    pub fn opaque_mint(
        &self,
        bytes: &[u8],
        allowed_hosts: &[&str],
        allow_fs_write: bool,
        ttl_secs: Option<u64>,
    ) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_opaque_mint_request(
            bytes,
            allowed_hosts,
            allow_fs_write,
            ttl_secs,
        ))?)
    }

    pub fn opaque_inspect(&self, handle: &str) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_opaque_inspect_request(handle))?)
    }

    pub fn escrow_begin(&self, label: Option<&str>) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_escrow_begin_request(label))?)
    }

    pub fn escrow_status(&self) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_escrow_status_request())?)
    }

    pub fn escrow_commit(&self, approval_ticket_id: Option<Uuid>) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_escrow_commit_request(approval_ticket_id))?)
    }

    pub fn escrow_rollback(&self) -> Result<Value, ClientError> {
        unwrap_checked(self.pipe_request(&build_escrow_rollback_request())?)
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
        unwrap_checked(self.pipe_request(&build_policy_reload_request())?)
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
            build_fs_read_request("notes.txt", Some(128)),
            serde_json::json!({
                "op": "broker_file_read",
                "path": "notes.txt",
                "max_bytes": 128
            })
        );
        assert_eq!(
            build_fs_read_opaque_request("secret.txt", &["api.example.com"], true),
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
            build_fs_write_request("out.txt", b"foobar", true, Some(tid)),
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
            build_session_advance_phase_request("run"),
            serde_json::json!({"op": "session_advance_phase", "target_phase": "run"})
        );
        assert_eq!(
            build_opaque_mint_request(b"secret", &["api.github.com"], false, Some(60)),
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
            build_escrow_begin_request(Some("tx-1")),
            serde_json::json!({"op": "escrow_begin", "label": "tx-1"})
        );
        assert_eq!(
            build_escrow_status_request(),
            serde_json::json!({"op": "escrow_status"})
        );
        assert_eq!(
            build_escrow_commit_request(Some(tid)),
            serde_json::json!({
                "op": "escrow_commit",
                "approval_ticket_id": "11111111-1111-1111-1111-111111111111"
            })
        );
        assert_eq!(
            build_escrow_rollback_request(),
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
            build_policy_reload_request(),
            serde_json::json!({"op": "policy_reload"})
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
            with_cert_chain(build_escrow_begin_request(Some("tx-2")), None),
            serde_json::json!({"op": "escrow_begin", "label": "tx-2"})
        );
        assert_eq!(
            WardlineClient::with_cert_chain(build_escrow_begin_request(Some("tx-2")), Some(&cert)),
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
