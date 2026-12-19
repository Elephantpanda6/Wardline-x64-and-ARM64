#![forbid(unsafe_code)]

pub mod fs_safe;
pub mod gateway;
pub mod http;
pub mod learn;
pub mod poisoning;
pub mod registry;
#[cfg(feature = "tls")]
pub mod tls;
pub mod wrap;

pub use gateway::{
    GatewayDecisionLog, GatewayServerConfig, McpGateway, UpstreamMcpBackend, MAX_GATEWAY_DECISIONS,
};
pub use http::{
    parse_http_request_slice, start_mcp_http_server, McpHttpConfig, McpHttpHandle,
    MCP_HTTP_PROTOCOL_VERSION,
};
pub use poisoning::{
    canonical_tool_digest, has_high_severity_findings, scan_tool_definition,
    try_canonical_tool_digest, PinVerification, PoisonFinding, PoisonSeverity, ToolPinEntry,
    ToolPinStore, MAX_PIN_LOCKFILE_BYTES, MAX_TOOL_DESCRIPTION_BYTES,
};

use std::io::{BufRead, Write};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;
use wardline_cert::{CertAuthority, WardCertChain};
use wardline_core::NetMethod;
use wardline_guard::pipe_server::send_pipe_request;
use wardline_guard::protocol::{compute_request_pop_digest, GuardRequest, GuardResponse};
use wardline_policy::{PolicyManifest, SessionPhase};

use crate::learn::LearnRecorder;

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub const MAX_RPC_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_RPC_ID_LEN: usize = 256;

/// Reads a single newline-delimited UTF-8 frame bounded strictly to `max_bytes`.
/// Prevents unbounded memory allocation DoS on malformed streams without newlines.
pub fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            if nl_pos > max_bytes.saturating_sub(buf.len()) {
                let to_consume = nl_pos + 1;
                reader.consume(to_consume);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("line exceeds bounded frame limit of {max_bytes} bytes"),
                ));
            }
            buf.extend_from_slice(&avail[..nl_pos]);
            reader.consume(nl_pos + 1);
            break;
        }
        let chunk_len = avail.len();
        if chunk_len > max_bytes.saturating_sub(buf.len()) {
            let max_drain_bytes = max_bytes.saturating_mul(4);
            let mut drained: usize = chunk_len;
            reader.consume(chunk_len);
            if drained > max_drain_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "oversized newline-free stream exceeded drain limit",
                ));
            }
            // Drain remaining bytes until newline or EOF so caller stream stays aligned,
            // aborting with BrokenPipe if discarded bytes exceed max_drain_bytes.
            loop {
                let rest = reader.fill_buf()?;
                if rest.is_empty() {
                    break;
                }
                if let Some(p) = rest.iter().position(|&b| b == b'\n') {
                    if p > max_drain_bytes.saturating_sub(drained) {
                        let budget = max_drain_bytes.saturating_sub(drained);
                        reader.consume(budget);
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "oversized newline-free stream exceeded drain limit",
                        ));
                    }
                    reader.consume(p + 1);
                    break;
                }
                let n = rest.len();
                if n > max_drain_bytes.saturating_sub(drained) {
                    let budget = max_drain_bytes.saturating_sub(drained);
                    reader.consume(budget);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "oversized newline-free stream exceeded drain limit",
                    ));
                }
                reader.consume(n);
                drained += n;
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("line exceeds bounded frame limit of {max_bytes} bytes"),
            ));
        }
        buf.extend_from_slice(avail);
        reader.consume(chunk_len);
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

pub fn server_name() -> &'static str {
    "wardline-mcp"
}

pub trait GuardTransport {
    fn send(&mut self, req: GuardRequest) -> Result<GuardResponse, String>;

    /// Optional concurrent dispatch path for stateless or internally synchronized transports
    /// (such as [`NamedPipeTransport`]). Return `Ok(result)` when dispatched via `&self`, or
    /// `Err(req)` to fall back to [`GuardTransport::send`] under a transport-local write lock.
    fn try_send_shared(
        &self,
        req: GuardRequest,
    ) -> Result<Result<GuardResponse, String>, Box<GuardRequest>> {
        Err(Box::new(req))
    }
}

#[derive(Debug, Clone)]
pub struct NamedPipeTransport {
    pipe_name: String,
}

impl NamedPipeTransport {
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
        }
    }

    fn send_inner(&self, req: &GuardRequest) -> Result<GuardResponse, String> {
        send_pipe_request(&self.pipe_name, req)
            .map_err(|e| format!("pipe request failed '{}': {e}", self.pipe_name))
    }
}

impl GuardTransport for NamedPipeTransport {
    fn send(&mut self, req: GuardRequest) -> Result<GuardResponse, String> {
        self.send_inner(&req)
    }

    fn try_send_shared(
        &self,
        req: GuardRequest,
    ) -> Result<Result<GuardResponse, String>, Box<GuardRequest>> {
        Ok(self.send_inner(&req))
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum JsonRpcResponse {
    Ok {
        jsonrpc: &'static str,
        id: Value,
        result: Value,
    },
    Err {
        jsonrpc: &'static str,
        id: Value,
        error: JsonRpcError,
    },
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

fn rpc_ok(id: Value, result: Value) -> Value {
    serde_json::to_value(JsonRpcResponse::Ok {
        jsonrpc: "2.0",
        id,
        result,
    })
    .unwrap_or_default()
}

fn rpc_err(id: Value, code: i32, message: impl Into<String>) -> Value {
    serde_json::to_value(JsonRpcResponse::Err {
        jsonrpc: "2.0",
        id,
        error: JsonRpcError {
            code,
            message: message.into(),
        },
    })
    .unwrap_or_default()
}

fn is_valid_rpc_id(id: &Value) -> bool {
    match id {
        Value::Null | Value::Number(_) => true,
        Value::String(s) => s.len() <= MAX_RPC_ID_LEN,
        Value::Bool(_) | Value::Array(_) | Value::Object(_) => false,
    }
}

fn tool_catalog() -> Value {
    json!({
        "tools": [
            {
                "name": "wardline_exec",
                "description": "Execute a native binary inside Wardline L0/L1/L1.5/L2 OS kernel isolation with policy, architecture, and resource enforcement.",
                "inputSchema": {
                    "type": "object",
                    "required": ["executable"],
                    "properties": {
                        "executable": { "type": "string" },
                        "args": { "type": "array", "items": { "type": "string" } },
                        "working_dir": { "type": "string" },
                        "env_overrides": {
                            "type": "array",
                            "items": { "type": "array", "items": { "type": "string" }, "minItems": 2, "maxItems": 2 }
                        },
                        "cert_chain": { "type": "object" },
                        "approval_ticket_id": { "type": "string" },
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_fetch",
                "description": "Perform an SSRF-pinned pure-Rust TLS HTTPS/HTTP request through the host proxy with optional destination-bound vault credential injection and output secret scrubbing.",
                "inputSchema": {
                    "type": "object",
                    "required": ["method", "url"],
                    "properties": {
                        "method": { "type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] },
                        "url": { "type": "string" },
                        "headers": {
                            "type": "array",
                            "items": { "type": "array", "items": { "type": "string" }, "minItems": 2, "maxItems": 2 }
                        },
                        "body": { "type": "string" },
                        "body_b64": { "type": "string" },
                        "grant_id": { "type": "string" },
                        "timeout_ms": { "type": "integer" },
                        "cert_chain": { "type": "object" },
                        "approval_ticket_id": { "type": "string" },
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_fs_read",
                "description": "Read a workspace file via the host symlink/reparse-safe file broker (optionally returning an opaque capability handle).",
                "inputSchema": {
                    "type": "object",
                    "required": ["path"],
                    "properties": {
                        "path": { "type": "string" },
                        "max_bytes": { "type": "integer" },
                        "as_opaque_handle": { "type": "boolean" },
                        "allowed_hosts": { "type": "array", "items": { "type": "string" } },
                        "allow_fs_write": { "type": "boolean" },
                        "cert_chain": { "type": "object" },
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_fs_write",
                "description": "Write a workspace file via the host symlink/reparse-safe file broker (supports CoW escrow and durable approval gating).",
                "inputSchema": {
                    "type": "object",
                    "required": ["path"],
                    "properties": {
                        "path": { "type": "string" },
                        "content": { "type": "string" },
                        "content_b64": { "type": "string" },
                        "append": { "type": "boolean" },
                        "cert_chain": { "type": "object" },
                        "approval_ticket_id": { "type": "string" },
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_learn",
                "description": "Inspect active host OS/architecture capabilities, sandbox isolation settings, and permitted capability roots/destinations (zero secret values exposed).",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "wardline_provenance_status",
                "description": "Inspect current PE-OCH provenance taint label, session phase, opaque handle count, and escrow state.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_session_advance",
                "description": "Monotonically advance the guard session phase (setup -> run; never reversible).",
                "inputSchema": {
                    "type": "object",
                    "required": ["target_phase"],
                    "properties": {
                        "target_phase": { "type": "string", "enum": ["setup", "run"] },
                        "cert_chain": { "type": "object" },
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_opaque_mint",
                "description": "Mint a sink-confined opaque capability handle backed by host-held confidential bytes.",
                "inputSchema": {
                    "type": "object",
                    "required": ["content_b64"],
                    "properties": {
                        "content_b64": { "type": "string" },
                        "allowed_hosts": { "type": "array", "items": { "type": "string" } },
                        "allow_fs_write": { "type": "boolean" },
                        "ttl_secs": { "type": "integer" },
                        "cert_chain": { "type": "object" },
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_opaque_inspect",
                "description": "Inspect metadata of an active opaque capability handle without revealing its underlying bytes.",
                "inputSchema": {
                    "type": "object",
                    "required": ["handle"],
                    "properties": {
                        "handle": { "type": "string" },
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_escrow_begin",
                "description": "Begin a Copy-on-Write shadow workspace escrow transaction.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "label": { "type": "string" },
                        "cert_chain": { "type": "object" },
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_escrow_status",
                "description": "Inspect the active CoW escrow transaction status and workspace diff.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_escrow_commit",
                "description": "Commit the active CoW escrow shadow workspace back to host workspace after re-validating policy and approvals.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "approval_ticket_id": { "type": "string" },
                        "cert_chain": { "type": "object" },
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_escrow_rollback",
                "description": "Discard the active CoW escrow shadow workspace leaving host files untouched.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cert_chain": { "type": "object" },
                        "agent_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "wardline_policy_reload",
                "description": "Trigger fail-closed hot-reload of the guard policy manifest preserving operator_forbid monotonicity.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cert_chain": { "type": "object" }
                    }
                }
            },
            {
                "name": "wardline_subagent_spawn",
                "description": "Spawn a scoped subagent session with optional parent lineage, action budget, initial session phase, and isolated CoW escrow.",
                "inputSchema": {
                    "type": "object",
                    "required": ["label"],
                    "properties": {
                        "label": { "type": "string" },
                        "parent_agent_id": { "type": "string" },
                        "max_actions": { "type": "integer" },
                        "initial_phase": { "type": "string", "enum": ["setup", "run"] },
                        "isolated_escrow": { "type": "boolean" },
                        "cert_chain": { "type": "object" }
                    }
                }
            },
            {
                "name": "wardline_subagent_list",
                "description": "List active subagent sessions registered with the Guard daemon.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cert_chain": { "type": "object" }
                    }
                }
            },
            {
                "name": "wardline_subagent_revoke",
                "description": "Revoke an active subagent session (and its descendants) immediately.",
                "inputSchema": {
                    "type": "object",
                    "required": ["agent_id"],
                    "properties": {
                        "agent_id": { "type": "string" },
                        "reason": { "type": "string" },
                        "cert_chain": { "type": "object" }
                    }
                }
            }
        ]
    })
}

fn tool_catalog_for(operator_bound_cert: bool) -> Value {
    let mut catalog = tool_catalog();
    if operator_bound_cert {
        if let Some(tools) = catalog.get_mut("tools").and_then(Value::as_array_mut) {
            for tool in tools {
                if let Some(props) = tool
                    .get_mut("inputSchema")
                    .and_then(|s| s.get_mut("properties"))
                    .and_then(Value::as_object_mut)
                {
                    props.remove("cert_chain");
                }
            }
        }
    }
    catalog
}

#[derive(Deserialize)]
struct ExecArgs {
    executable: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    working_dir: Option<String>,
    #[serde(default)]
    env_overrides: Vec<(String, String)>,
    #[serde(default)]
    cert_chain: Option<WardCertChain>,
    #[serde(default)]
    approval_ticket_id: Option<Uuid>,
}

#[derive(Deserialize)]
struct FetchArgs {
    method: String,
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    body_b64: Option<String>,
    #[serde(default)]
    grant_id: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    cert_chain: Option<WardCertChain>,
    #[serde(default)]
    approval_ticket_id: Option<Uuid>,
}

#[derive(Deserialize)]
struct ReadArgs {
    path: String,
    #[serde(default)]
    max_bytes: Option<usize>,
    #[serde(default)]
    as_opaque_handle: bool,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    #[serde(default)]
    allow_fs_write: Option<bool>,
    #[serde(default)]
    cert_chain: Option<WardCertChain>,
}

#[derive(Deserialize)]
struct WriteArgs {
    path: String,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    content_b64: Option<String>,
    #[serde(default)]
    append: bool,
    #[serde(default)]
    cert_chain: Option<WardCertChain>,
    #[serde(default)]
    approval_ticket_id: Option<Uuid>,
}

#[derive(Deserialize)]
struct SubagentSpawnArgs {
    label: String,
    #[serde(default)]
    parent_agent_id: Option<String>,
    #[serde(default)]
    max_actions: Option<u64>,
    #[serde(default)]
    initial_phase: Option<String>,
    #[serde(default)]
    isolated_escrow: bool,
    #[serde(default)]
    cert_chain: Option<WardCertChain>,
}

#[derive(Deserialize)]
struct SubagentRevokeArgs {
    agent_id: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    cert_chain: Option<WardCertChain>,
}

fn parse_subagent_phase(raw: &str) -> Result<SessionPhase, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "setup" | "plan" => Ok(SessionPhase::Setup),
        "run" | "execute" | "verify" => Ok(SessionPhase::Run),
        other => Err(format!(
            "invalid session phase '{other}'; expected 'setup' or 'run'"
        )),
    }
}

fn is_scopeable_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "wardline_exec"
            | "wardline_fetch"
            | "wardline_fs_read"
            | "wardline_fs_write"
            | "wardline_provenance_status"
            | "wardline_session_advance"
            | "wardline_opaque_mint"
            | "wardline_opaque_inspect"
            | "wardline_escrow_begin"
            | "wardline_escrow_status"
            | "wardline_escrow_commit"
            | "wardline_escrow_rollback"
    )
}

fn parse_method(m: &str) -> Result<NetMethod, String> {
    match m.trim().to_ascii_uppercase().as_str() {
        "GET" => Ok(NetMethod::Get),
        "HEAD" => Ok(NetMethod::Head),
        "POST" => Ok(NetMethod::Post),
        "PUT" => Ok(NetMethod::Put),
        "PATCH" => Ok(NetMethod::Patch),
        "DELETE" => Ok(NetMethod::Delete),
        other => Err(format!("unsupported HTTP method '{other}'")),
    }
}

fn guard_response_to_mcp_tool_result(resp: GuardResponse) -> Value {
    match resp {
        GuardResponse::Ok { payload } => json!({
            "content": [{
                "type": "text",
                "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string())
            }],
            "isError": false
        }),
        GuardResponse::ApprovalRequired {
            ticket_id,
            action_digest_hex,
            scope_key,
            reason,
        } => json!({
            "content": [{
                "type": "text",
                "error_kind": "approval_required",
                "text": serde_json::to_string_pretty(&json!({
                    "status": "approval_required",
                    "error_kind": "approval_required",
                    "ticket_id": ticket_id,
                    "action_digest_hex": action_digest_hex,
                    "scope_key": scope_key,
                    "reason": reason
                })).unwrap_or_default()
            }],
            "error_kind": "approval_required",
            "isError": true
        }),
        GuardResponse::Denied {
            reason,
            remediation,
        } => json!({
            "content": [{
                "type": "text",
                "error_kind": "denied",
                "text": match remediation {
                    Some(hint) => format!("DENIED: {reason}\nRemediation: {hint}"),
                    None => format!("DENIED: {reason}"),
                }
            }],
            "error_kind": "denied",
            "isError": true
        }),
        GuardResponse::Error { code, message } => json!({
            "content": [{
                "type": "text",
                "error_kind": "runtime_error",
                "text": format!("ERROR ({code}): {message}")
            }],
            "error_kind": "runtime_error",
            "isError": true
        }),
    }
}

pub(crate) enum PreparedJsonRpc<T> {
    Notification,
    Immediate(Value),
    GuardCall {
        id: Value,
        request: GuardRequest,
        transport: Arc<RwLock<T>>,
    },
}

enum ScopedStep<'a> {
    Inner(&'a mut GuardRequest),
    Leaf(&'a mut GuardRequest),
}

fn peel_scoped(req: &mut GuardRequest) -> ScopedStep<'_> {
    match req {
        GuardRequest::Scoped { request, .. } => ScopedStep::Inner(request.as_mut()),
        other => ScopedStep::Leaf(other),
    }
}

pub struct McpServer<T: GuardTransport> {
    transport: Arc<RwLock<T>>,
    learn: Option<LearnRecorder>,
    operator_cert: Option<WardCertChain>,
    holder_authority: Option<CertAuthority>,
}

impl<T: GuardTransport> McpServer<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport: Arc::new(RwLock::new(transport)),
            learn: None,
            operator_cert: None,
            holder_authority: None,
        }
    }

    pub fn with_learn(transport: T) -> Self {
        Self {
            transport: Arc::new(RwLock::new(transport)),
            learn: Some(LearnRecorder::default()),
            operator_cert: None,
            holder_authority: None,
        }
    }

    pub fn with_operator_cert(
        mut self,
        cert: WardCertChain,
        holder_seed: Option<[u8; 32]>,
    ) -> Self {
        self.operator_cert = Some(cert);
        self.holder_authority = holder_seed.map(|s| {
            let zeroized = zeroize::Zeroizing::new(s);
            CertAuthority::from_seed(*zeroized)
        });
        self
    }

    fn inject_operator_cert(mut req: &mut GuardRequest, cert: &WardCertChain) -> bool {
        loop {
            match peel_scoped(req) {
                ScopedStep::Inner(inner) => {
                    req = inner;
                }
                ScopedStep::Leaf(leaf) => {
                    return match leaf {
                        GuardRequest::RunTool { cert_chain, .. }
                        | GuardRequest::HttpFetch { cert_chain, .. }
                        | GuardRequest::BrokerFileRead { cert_chain, .. }
                        | GuardRequest::BrokerFileWrite { cert_chain, .. }
                        | GuardRequest::OpaqueMint { cert_chain, .. }
                        | GuardRequest::EscrowBegin { cert_chain, .. }
                        | GuardRequest::EscrowCommit { cert_chain, .. }
                        | GuardRequest::EscrowRollback { cert_chain }
                        | GuardRequest::SessionAdvancePhase { cert_chain, .. }
                        | GuardRequest::PolicyReload { cert_chain }
                        | GuardRequest::ConsoleSnapshot { cert_chain }
                        | GuardRequest::ApprovalDecide { cert_chain, .. }
                        | GuardRequest::CertRevokeList { cert_chain }
                        | GuardRequest::SubagentSpawn { cert_chain, .. }
                        | GuardRequest::SubagentList { cert_chain }
                        | GuardRequest::SubagentRevoke { cert_chain, .. } => {
                            *cert_chain = Some(cert.clone());
                            true
                        }
                        GuardRequest::Scoped { .. }
                        | GuardRequest::Health
                        | GuardRequest::CapabilityLearn
                        | GuardRequest::ProvenanceStatus
                        | GuardRequest::OpaqueInspect { .. }
                        | GuardRequest::EscrowStatus
                        | GuardRequest::Authenticated { .. } => false,
                    };
                }
            }
        }
    }

    fn attach_operator_cert_and_pop(&self, mut req: GuardRequest) -> Result<GuardRequest, String> {
        let Some(ref cert) = self.operator_cert else {
            return Ok(req);
        };
        let is_cert_bearing = Self::inject_operator_cert(&mut req, cert);
        if !is_cert_bearing {
            return Ok(req);
        }
        if let Some(ref holder) = self.holder_authority {
            let leaf_cert_id = cert
                .nodes
                .last()
                .map(|n| n.claim.cert_id)
                .ok_or_else(|| "operator WardCert chain is empty".to_string())?;
            let digest = compute_request_pop_digest(&req)?;
            let proof = holder.sign_request_proof(leaf_cert_id, &digest, unix_now_secs());
            return Ok(GuardRequest::Authenticated {
                request: Box::new(req),
                cert_proof: proof,
            });
        }
        Ok(req)
    }

    pub fn render_learn_diff_toml(&self, baseline: Option<&PolicyManifest>) -> Option<String> {
        self.learn.as_ref().map(|r| r.render_toml_diff(baseline))
    }

    fn build_guard_request(&self, tool_name: &str, args: Value) -> Result<GuardRequest, String> {
        let scope_agent_id = if is_scopeable_tool(tool_name) {
            match args.get("agent_id") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        return Err(
                            "invalid 'agent_id': must not be empty or whitespace".to_string()
                        );
                    }
                    Some(trimmed.to_string())
                }
                Some(_) => return Err("invalid 'agent_id': expected string".to_string()),
            }
        } else {
            None
        };

        let inner = match tool_name {
            "wardline_exec" => {
                let a: ExecArgs =
                    serde_json::from_value(args).map_err(|e| format!("invalid params: {e}"))?;
                GuardRequest::RunTool {
                    executable: a.executable,
                    args: a.args,
                    working_dir: a.working_dir,
                    env_overrides: a.env_overrides,
                    cert_chain: a.cert_chain,
                    approval_ticket_id: a.approval_ticket_id,
                }
            }
            "wardline_fetch" => {
                let a: FetchArgs =
                    serde_json::from_value(args).map_err(|e| format!("invalid params: {e}"))?;
                let body_b64 = match (a.body_b64, a.body) {
                    (Some(b64), _) => Some(b64),
                    (None, Some(txt)) => Some(B64.encode(txt.as_bytes())),
                    (None, None) => None,
                };
                GuardRequest::HttpFetch {
                    method: parse_method(&a.method)?,
                    url: a.url,
                    headers: a.headers,
                    body_b64,
                    grant_id: a.grant_id,
                    timeout_ms: a.timeout_ms,
                    cert_chain: a.cert_chain,
                    approval_ticket_id: a.approval_ticket_id,
                }
            }
            "wardline_fs_read" => {
                let a: ReadArgs =
                    serde_json::from_value(args).map_err(|e| format!("invalid params: {e}"))?;
                GuardRequest::BrokerFileRead {
                    path: a.path,
                    max_bytes: a.max_bytes,
                    as_opaque_handle: a.as_opaque_handle,
                    allowed_hosts: a.allowed_hosts,
                    allow_fs_write: a.allow_fs_write,
                    cert_chain: a.cert_chain,
                }
            }
            "wardline_fs_write" => {
                let a: WriteArgs =
                    serde_json::from_value(args).map_err(|e| format!("invalid params: {e}"))?;
                let content_b64 = match (a.content_b64, a.content) {
                    (Some(b64), _) => b64,
                    (None, Some(txt)) => B64.encode(txt.as_bytes()),
                    (None, None) => {
                        return Err("wardline_fs_write requires 'content' or 'content_b64'".into())
                    }
                };
                GuardRequest::BrokerFileWrite {
                    path: a.path,
                    content_b64,
                    append: a.append,
                    cert_chain: a.cert_chain,
                    approval_ticket_id: a.approval_ticket_id,
                }
            }
            "wardline_learn" => GuardRequest::CapabilityLearn,
            "wardline_provenance_status" => GuardRequest::ProvenanceStatus,
            "wardline_session_advance" => {
                let phase = args
                    .get("target_phase")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "missing 'target_phase'".to_string())?;
                let target_phase = match phase.to_ascii_lowercase().as_str() {
                    "setup" => SessionPhase::Setup,
                    "run" => SessionPhase::Run,
                    other => return Err(format!("invalid session phase '{other}'")),
                };
                let cert_chain = args
                    .get("cert_chain")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid cert_chain: {e}"))?;
                GuardRequest::SessionAdvancePhase {
                    target_phase,
                    cert_chain,
                }
            }
            "wardline_opaque_mint" => {
                #[derive(Deserialize)]
                struct MintArgs {
                    content_b64: String,
                    #[serde(default)]
                    allowed_hosts: Vec<String>,
                    #[serde(default = "default_true_val")]
                    allow_fs_write: bool,
                    #[serde(default)]
                    ttl_secs: Option<u64>,
                    #[serde(default)]
                    cert_chain: Option<WardCertChain>,
                }
                fn default_true_val() -> bool {
                    true
                }
                let a: MintArgs =
                    serde_json::from_value(args).map_err(|e| format!("invalid params: {e}"))?;
                GuardRequest::OpaqueMint {
                    content_b64: a.content_b64,
                    allowed_hosts: a.allowed_hosts,
                    allow_fs_write: a.allow_fs_write,
                    ttl_secs: a.ttl_secs,
                    cert_chain: a.cert_chain,
                }
            }
            "wardline_opaque_inspect" => {
                let handle = args
                    .get("handle")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "missing 'handle'".to_string())?
                    .to_string();
                GuardRequest::OpaqueInspect { handle }
            }
            "wardline_escrow_begin" => {
                let label = args
                    .get("label")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
                let cert_chain = args
                    .get("cert_chain")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid cert_chain: {e}"))?;
                GuardRequest::EscrowBegin { label, cert_chain }
            }
            "wardline_escrow_status" => GuardRequest::EscrowStatus,
            "wardline_escrow_commit" => {
                let approval_ticket_id = args
                    .get("approval_ticket_id")
                    .and_then(|v| v.as_str())
                    .map(Uuid::parse_str)
                    .transpose()
                    .map_err(|e| format!("invalid approval_ticket_id: {e}"))?;
                let cert_chain = args
                    .get("cert_chain")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid cert_chain: {e}"))?;
                GuardRequest::EscrowCommit {
                    approval_ticket_id,
                    cert_chain,
                }
            }
            "wardline_escrow_rollback" => {
                let cert_chain = args
                    .get("cert_chain")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid cert_chain: {e}"))?;
                GuardRequest::EscrowRollback { cert_chain }
            }
            "wardline_policy_reload" => {
                let cert_chain = args
                    .get("cert_chain")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid cert_chain: {e}"))?;
                GuardRequest::PolicyReload { cert_chain }
            }
            "wardline_subagent_spawn" => {
                let a: SubagentSpawnArgs =
                    serde_json::from_value(args).map_err(|e| format!("invalid params: {e}"))?;
                if a.label.trim().is_empty() {
                    return Err("wardline_subagent_spawn requires a non-empty 'label'".into());
                }
                let initial_phase = a
                    .initial_phase
                    .as_deref()
                    .map(parse_subagent_phase)
                    .transpose()?;
                GuardRequest::SubagentSpawn {
                    label: a.label,
                    parent_agent_id: a.parent_agent_id,
                    max_actions: a.max_actions,
                    initial_phase,
                    isolated_escrow: a.isolated_escrow,
                    cert_chain: a.cert_chain,
                }
            }
            "wardline_subagent_list" => {
                let cert_chain = args
                    .get("cert_chain")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid cert_chain: {e}"))?;
                GuardRequest::SubagentList { cert_chain }
            }
            "wardline_subagent_revoke" => {
                let a: SubagentRevokeArgs =
                    serde_json::from_value(args).map_err(|e| format!("invalid params: {e}"))?;
                if a.agent_id.trim().is_empty() {
                    return Err("wardline_subagent_revoke requires a non-empty 'agent_id'".into());
                }
                GuardRequest::SubagentRevoke {
                    agent_id: a.agent_id,
                    reason: a.reason,
                    cert_chain: a.cert_chain,
                }
            }
            other => return Err(format!("unknown tool '{other}'")),
        };

        if let Some(agent_id) = scope_agent_id {
            Ok(GuardRequest::Scoped {
                agent_id,
                request: Box::new(inner),
            })
        } else {
            Ok(inner)
        }
    }

    pub(crate) fn prepare_json_line(&mut self, line: &str) -> PreparedJsonRpc<T> {
        if line.len() > MAX_RPC_FRAME_BYTES {
            return PreparedJsonRpc::Immediate(rpc_err(
                Value::Null,
                -32600,
                format!("JSON-RPC frame exceeds {MAX_RPC_FRAME_BYTES} byte limit"),
            ));
        }
        // Parse as generic Value first so we distinguish absent "id" (notification)
        // from explicit `"id": null` (valid JSON-RPC 2.0 request requiring a response).
        let raw_val: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return PreparedJsonRpc::Immediate(rpc_err(
                    Value::Null,
                    -32700,
                    format!("parse error: {e}"),
                ))
            }
        };
        let Some(obj) = raw_val.as_object() else {
            return PreparedJsonRpc::Immediate(rpc_err(
                Value::Null,
                -32600,
                "JSON-RPC payload must be an object",
            ));
        };
        let has_id = obj.contains_key("id");
        let raw_id = obj.get("id").cloned();

        let req: JsonRpcRequest = match serde_json::from_value(raw_val) {
            Ok(r) => r,
            Err(e) => {
                return PreparedJsonRpc::Immediate(rpc_err(
                    raw_id.filter(is_valid_rpc_id).unwrap_or(Value::Null),
                    -32600,
                    format!("invalid request: {e}"),
                ))
            }
        };
        if let Some(ref id_val) = raw_id {
            if !is_valid_rpc_id(id_val) {
                return PreparedJsonRpc::Immediate(rpc_err(
                    Value::Null,
                    -32600,
                    "JSON-RPC id must be null, number, or string <= 256 bytes",
                ));
            }
        }
        if req.jsonrpc != "2.0" {
            let id = raw_id.unwrap_or(Value::Null);
            return PreparedJsonRpc::Immediate(rpc_err(id, -32600, "jsonrpc must be '2.0'"));
        }

        if !has_id {
            return PreparedJsonRpc::Notification;
        }
        let id = raw_id.unwrap_or(Value::Null);

        match req.method.as_str() {
            "initialize" => PreparedJsonRpc::Immediate(rpc_ok(
                id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": server_name(),
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )),
            "ping" => PreparedJsonRpc::Immediate(rpc_ok(id, json!({}))),
            "tools/list" => PreparedJsonRpc::Immediate(rpc_ok(
                id,
                tool_catalog_for(self.operator_cert.is_some()),
            )),
            "tools/call" => {
                let name = match req.params.get("name").and_then(|v| v.as_str()) {
                    Some(n) => n.to_string(),
                    None => {
                        return PreparedJsonRpc::Immediate(rpc_err(
                            id,
                            -32602,
                            "missing tool 'name'",
                        ))
                    }
                };
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if self.operator_cert.is_some()
                    && args
                        .as_object()
                        .is_some_and(|m| m.contains_key("cert_chain"))
                {
                    return PreparedJsonRpc::Immediate(rpc_ok(
                        id,
                        guard_response_to_mcp_tool_result(GuardResponse::denied(
                            "cert_chain is operator-bound for this session and cannot be overridden by the model",
                            None,
                        )),
                    ));
                }
                let guard_req = match self.build_guard_request(&name, args) {
                    Ok(g) => g,
                    Err(msg) => return PreparedJsonRpc::Immediate(rpc_err(id, -32602, msg)),
                };
                let guard_req = match self.attach_operator_cert_and_pop(guard_req) {
                    Ok(g) => g,
                    Err(msg) => {
                        return PreparedJsonRpc::Immediate(rpc_ok(
                            id,
                            guard_response_to_mcp_tool_result(GuardResponse::Error {
                                code: "cert_pop_error".into(),
                                message: msg,
                            }),
                        ))
                    }
                };
                if let Some(ref mut rec) = self.learn {
                    rec.record_guard_request(&guard_req);
                }
                PreparedJsonRpc::GuardCall {
                    id,
                    request: guard_req,
                    transport: Arc::clone(&self.transport),
                }
            }
            other => PreparedJsonRpc::Immediate(rpc_err(
                id,
                -32601,
                format!("method not found: {other}"),
            )),
        }
    }

    pub(crate) fn dispatch_guard_call(
        transport: &RwLock<T>,
        req: GuardRequest,
    ) -> Result<GuardResponse, String> {
        let req = {
            let guard = transport
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.try_send_shared(req) {
                Ok(res) => return res,
                Err(returned_req) => *returned_req,
            }
        };
        let mut guard = transport
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.send(req)
    }

    pub(crate) fn finish_guard_call(id: Value, res: Result<GuardResponse, String>) -> Value {
        let resp = match res {
            Ok(r) => r,
            Err(msg) => GuardResponse::Error {
                code: "guard_transport".into(),
                message: msg,
            },
        };
        rpc_ok(id, guard_response_to_mcp_tool_result(resp))
    }

    pub fn handle_json_line(&mut self, line: &str) -> Option<Value> {
        match self.prepare_json_line(line) {
            PreparedJsonRpc::Notification => None,
            PreparedJsonRpc::Immediate(v) => Some(v),
            PreparedJsonRpc::GuardCall {
                id,
                request,
                transport,
            } => {
                let res = Self::dispatch_guard_call(&transport, request);
                Some(Self::finish_guard_call(id, res))
            }
        }
    }

    pub fn run_stdio_loop<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> std::io::Result<()> {
        loop {
            match read_line_bounded(&mut reader, MAX_RPC_FRAME_BYTES) {
                Ok(None) => break,
                Ok(Some(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(resp) = self.handle_json_line(trimmed) {
                        let raw = serde_json::to_string(&resp)
                            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                        writer.write_all(raw.as_bytes())?;
                        writer.write_all(b"\n")?;
                        writer.flush()?;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    let resp = rpc_err(Value::Null, -32600, e.to_string());
                    let raw = serde_json::to_string(&resp)
                        .map_err(|se| std::io::Error::new(std::io::ErrorKind::InvalidData, se))?;
                    writer.write_all(raw.as_bytes())?;
                    writer.write_all(b"\n")?;
                    writer.flush()?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::{BufReader, Cursor, ErrorKind};

    struct MockTransport {
        seen: Vec<GuardRequest>,
        replies: VecDeque<GuardResponse>,
    }

    impl GuardTransport for MockTransport {
        fn send(&mut self, req: GuardRequest) -> Result<GuardResponse, String> {
            self.seen.push(req);
            Ok(self
                .replies
                .pop_front()
                .unwrap_or_else(|| GuardResponse::Error {
                    code: "empty".into(),
                    message: "no reply queued".into(),
                }))
        }
    }

    #[test]
    fn mcp_stdio_loop_handles_handshake_tools_approval_and_errors() {
        let ticket = Uuid::new_v4();
        let mock = MockTransport {
            seen: Vec::new(),
            replies: VecDeque::from([
                GuardResponse::Ok {
                    payload: json!({"policy_name": "p1"}),
                },
                GuardResponse::ApprovalRequired {
                    ticket_id: ticket,
                    action_digest_hex: "deadbeef".into(),
                    scope_key: "fs_write:out.txt".into(),
                    reason: "write gate".into(),
                },
                GuardResponse::Denied {
                    reason: "LOLBin powershell.exe blocked".into(),
                    remediation: None,
                },
            ]),
        };
        let mut srv = McpServer::new(mock);

        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wardline_learn","arguments":{}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"wardline_fs_write","arguments":{"path":"out.txt","content":"hi"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"wardline_exec","arguments":{"executable":"powershell.exe"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":6,"method":"nonexistent/method"}"#,
            "\n",
        );

        let mut out = Vec::new();
        srv.run_stdio_loop(Cursor::new(input.as_bytes()), &mut out)
            .unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        assert_eq!(lines.len(), 6);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "wardline-mcp");
        assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 17);
        assert_eq!(lines[2]["result"]["isError"], false);
        assert_eq!(lines[3]["result"]["isError"], true);
        assert!(lines[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(&ticket.to_string()));
        assert_eq!(lines[4]["result"]["isError"], true);
        assert!(lines[4]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("LOLBin"));
        assert_eq!(lines[5]["error"]["code"], -32601);
        assert_eq!(srv.transport.read().unwrap().seen.len(), 3);
    }

    #[test]
    fn jsonrpc_rejects_oversized_frames_invalid_ids_and_learns() {
        let mut srv = McpServer::with_learn(MockTransport {
            seen: Vec::new(),
            replies: VecDeque::from([GuardResponse::Ok { payload: json!({}) }]),
        });

        let huge = "x".repeat(MAX_RPC_FRAME_BYTES + 1);
        let huge_resp = srv.handle_json_line(&huge).unwrap();
        assert_eq!(huge_resp["error"]["code"], -32600);
        assert!(huge_resp.get("result").is_none());

        let array_id = r#"{"jsonrpc":"2.0","id":[1,2],"method":"ping"}"#;
        let bad_id_resp = srv.handle_json_line(array_id).unwrap();
        assert_eq!(bad_id_resp["error"]["code"], -32600);

        let long_id = format!(
            r#"{{"jsonrpc":"2.0","id":"{}","method":"ping"}}"#,
            "a".repeat(300)
        );
        assert_eq!(
            srv.handle_json_line(&long_id).unwrap()["error"]["code"],
            -32600
        );

        let notif = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}"#;
        assert!(srv.handle_json_line(notif).is_none());

        // JSON-RPC 2.0 `"id": null` is a valid request and MUST receive a response (not dropped as notification!)
        let null_id = r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#;
        let null_resp = srv
            .handle_json_line(null_id)
            .expect("null id must get reply");
        assert_eq!(null_resp["id"], Value::Null);
        assert!(null_resp.get("result").is_some());

        let learn_call = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"wardline_fs_read","arguments":{"path":"src/main.rs"}}}"#;
        let call_resp = srv.handle_json_line(learn_call).unwrap();
        assert!(call_resp.get("result").is_some());
        assert!(call_resp.get("error").is_none());
        let diff = srv.render_learn_diff_toml(None).unwrap();
        assert!(diff.contains("workspace_read"));
    }

    #[test]
    fn i5_f4_read_line_bounded_caps_oversized_newline_free_stream_with_broken_pipe() {
        // An endless stream of 'a' without any newline must abort with BrokenPipe once
        // discarded drain bytes exceed max_bytes * 4 (never looping forever or overflowing).
        let mut infinite_reader = BufReader::with_capacity(8, std::io::repeat(b'a'));
        let err = read_line_bounded(&mut infinite_reader, 16)
            .expect_err("newline-free infinite stream must abort");
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
        assert!(
            err.to_string().contains("exceeded drain limit"),
            "unexpected error: {err}"
        );

        // No integer overflow when max_bytes == usize::MAX.
        let mut tiny = BufReader::new(Cursor::new(b"hello\n".as_slice()));
        assert_eq!(
            read_line_bounded(&mut tiny, usize::MAX).unwrap(),
            Some("hello".to_string())
        );
    }

    #[test]
    fn i5_f7_inject_operator_cert_handles_deep_scoped_chain_iteratively() {
        let root = CertAuthority::generate();
        let holder = CertAuthority::generate();
        let cert = root
            .issue_root(
                "org/deep",
                holder.public_key_bytes(),
                1,
                u64::MAX / 2,
                wardline_core::IsolationLevel::L1,
                None,
                1,
                vec![],
            )
            .unwrap();
        let mut req = GuardRequest::BrokerFileRead {
            path: "a.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        };
        for i in 0..500 {
            req = GuardRequest::Scoped {
                agent_id: format!("agent-{i}"),
                request: Box::new(req),
            };
        }
        assert!(McpServer::<NamedPipeTransport>::inject_operator_cert(
            &mut req, &cert
        ));
        let mut cursor = &req;
        while let GuardRequest::Scoped { request, .. } = cursor {
            cursor = request.as_ref();
        }
        match cursor {
            GuardRequest::BrokerFileRead { cert_chain, .. } => assert!(cert_chain.is_some()),
            other => panic!("unexpected leaf: {other:?}"),
        }
    }
}
