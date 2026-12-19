#![forbid(unsafe_code)]

use std::io::{Read, Write};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use uuid::Uuid;
use wardline_cert::{CertProof, WardCertChain};
use wardline_core::{NetMethod, ProvenanceLabel};
use wardline_platform::cow::{CommitReport, CowStrategy, WorkspaceDiff};
use wardline_policy::SessionPhase;
use wardline_sandbox::{EngineStatus, HostCapabilitiesRaw};

fn default_true() -> bool {
    true
}

#[cfg(windows)]
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\wardline_guard";
#[cfg(unix)]
pub const DEFAULT_PIPE_NAME: &str = "/tmp/wardline_guard.sock";
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum GuardRequest {
    Health,
    CapabilityLearn,
    RunTool {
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
    },
    HttpFetch {
        method: NetMethod,
        url: String,
        #[serde(default)]
        headers: Vec<(String, String)>,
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
    },
    BrokerFileRead {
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
    },
    BrokerFileWrite {
        path: String,
        content_b64: String,
        #[serde(default)]
        append: bool,
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
        #[serde(default)]
        approval_ticket_id: Option<Uuid>,
    },
    ProvenanceStatus,
    SessionAdvancePhase {
        target_phase: SessionPhase,
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    OpaqueMint {
        content_b64: String,
        #[serde(default)]
        allowed_hosts: Vec<String>,
        #[serde(default = "default_true")]
        allow_fs_write: bool,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    OpaqueInspect {
        handle: String,
    },
    EscrowBegin {
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    EscrowStatus,
    EscrowCommit {
        #[serde(default)]
        approval_ticket_id: Option<Uuid>,
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    EscrowRollback {
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    PolicyReload {
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    ConsoleSnapshot {
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    ApprovalDecide {
        ticket_id: Uuid,
        approve: bool,
        #[serde(default)]
        approver: Option<String>,
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    CertRevokeList {
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    SubagentSpawn {
        label: String,
        #[serde(default)]
        parent_agent_id: Option<String>,
        #[serde(default)]
        max_actions: Option<u64>,
        #[serde(default)]
        initial_phase: Option<SessionPhase>,
        #[serde(default)]
        isolated_escrow: bool,
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    SubagentList {
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    SubagentRevoke {
        agent_id: String,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        cert_chain: Option<WardCertChain>,
    },
    Scoped {
        agent_id: String,
        request: Box<GuardRequest>,
    },
    Authenticated {
        request: Box<GuardRequest>,
        cert_proof: CertProof,
    },
}

const REQUEST_POP_DIGEST_DOMAIN: &[u8] = b"wardline.req.digest.v1\0";

/// Deterministically hashes a `GuardRequest` (CBOR-encoded) under domain
/// `wardline.req.digest.v1\0` for Ed25519 holder Proof-of-Possession binding.
pub fn compute_request_pop_digest(req: &GuardRequest) -> Result<[u8; 32], String> {
    let mut cbor_bytes = Vec::with_capacity(256);
    ciborium::into_writer(req, &mut cbor_bytes)
        .map_err(|e| format!("CBOR request digest encode error: {e}"))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(REQUEST_POP_DIGEST_DOMAIN);
    hasher.update(&cbor_bytes);
    Ok(*hasher.finalize().as_bytes())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum GuardResponse {
    Ok {
        payload: serde_json::Value,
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

impl GuardResponse {
    pub fn denied(reason: impl Into<String>, remediation: Option<String>) -> Self {
        Self::Denied {
            reason: reason.into(),
            remediation,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthPayload {
    pub distro: String,
    pub abi_version: u32,
    pub policy_name: String,
    pub capabilities: HostCapabilitiesRaw,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityLearnPayload {
    pub distro: String,
    pub abi_version: u32,
    pub policy_name: String,
    pub isolation: String,
    pub arch_mode: String,
    pub read_roots: Vec<String>,
    pub write_roots: Vec<String>,
    pub allowed_destinations: Vec<String>,
    pub allowed_grants: Vec<String>,
    pub deny_scripts: bool,
    pub deny_lolbins: bool,
    pub acg_enabled: bool,
    pub cet_enabled: bool,
    pub capabilities: HostCapabilitiesRaw,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunToolPayload {
    pub status: EngineStatus,
    pub win32_error: u32,
    pub exit_code: u32,
    pub timed_out: bool,
    pub oom_killed: bool,
    pub emulation_detected: bool,
    pub acg_applied: bool,
    pub pid: u32,
    pub peak_memory_bytes: u64,
    pub cpu_time_us: u64,
    pub stdout_utf8_lossy: String,
    pub stderr_utf8_lossy: String,
    pub detail: String,
    #[serde(default)]
    pub stdout_truncated: bool,
    #[serde(default)]
    pub stderr_truncated: bool,
    #[serde(default)]
    pub effective_degraded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReadPayload {
    pub canonical_path: String,
    pub content_b64: String,
    pub bytes_read: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_digest_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileWritePayload {
    pub canonical_path: String,
    pub bytes_written: usize,
    pub append: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceStatusPayload {
    pub label: ProvenanceLabel,
    pub provenance_digest_hex: String,
    pub active_handles: usize,
    pub session_phase: SessionPhase,
    pub escrow_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionAdvancePhasePayload {
    pub previous_phase: SessionPhase,
    pub current_phase: SessionPhase,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpaqueMintPayload {
    pub handle: String,
    pub byte_len: usize,
    pub label: ProvenanceLabel,
    pub allowed_hosts: Vec<String>,
    pub allow_fs_write: bool,
    pub expires_at_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpaqueInspectPayload {
    pub handle: String,
    pub byte_len: usize,
    pub label: ProvenanceLabel,
    pub allowed_hosts: Vec<String>,
    pub allow_fs_write: bool,
    pub expires_at_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowBeginPayload {
    pub tx_id: String,
    pub strategy: CowStrategy,
    pub shadow_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowStatusPayload {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<CowStrategy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<WorkspaceDiff>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowCommitPayload {
    pub tx_id: String,
    pub report: CommitReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscrowRollbackPayload {
    pub tx_id: String,
    pub rolled_back: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyReloadPayload {
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApprovalSummary {
    pub ticket_id: Uuid,
    pub action_digest_hex: String,
    pub scope_key: String,
    pub status: String,
    pub created_unix_s: u64,
    pub expires_unix_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubagentSummary {
    pub agent_id: String,
    pub parent_agent_id: String,
    pub label: String,
    pub depth: u32,
    pub active: bool,
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_reason: Option<String>,
    pub created_unix_s: u64,
    pub actions_used: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_actions: Option<u64>,
    pub session_phase: SessionPhase,
    pub provenance: ProvenanceLabel,
    pub provenance_digest_hex: String,
    pub active_handles: usize,
    pub isolated_escrow: bool,
    pub escrow_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubagentSpawnPayload {
    pub subagent: SubagentSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubagentListPayload {
    pub root_session_id: String,
    pub subagents: Vec<SubagentSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubagentRevokePayload {
    pub root_agent_id: String,
    pub revoked_agent_ids: Vec<String>,
    pub rolled_back_escrows: usize,
    pub purged_handles: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleSnapshotPayload {
    pub distro: String,
    pub policy_name: String,
    pub session_phase: SessionPhase,
    pub provenance: ProvenanceLabel,
    pub provenance_digest_hex: String,
    pub active_handles: usize,
    pub escrow_active: bool,
    #[serde(default)]
    pub escrow_tx_id: Option<String>,
    #[serde(default)]
    pub escrow_diff: Option<WorkspaceDiff>,
    pub pending_approvals: Vec<PendingApprovalSummary>,
    pub revoked_cert_count: usize,
    pub revoked_prefix_count: usize,
    pub panic_frozen: bool,
    #[serde(default)]
    pub subagents: Vec<SubagentSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavioral_status: Option<wardline_policy::BehavioralStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalDecidePayload {
    pub ticket_id: Uuid,
    pub decision: String,
    pub approver: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertRevokeListPayload {
    pub revoked_certs: Vec<serde_json::Value>,
    pub revoked_prefixes: Vec<serde_json::Value>,
}

pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(value).map_err(|e| format!("JSON encode error: {e}"))?;
    if body.len() > MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "frame size {} exceeds max {MAX_IPC_FRAME_BYTES}",
            body.len()
        ));
    }
    let len = u32::try_from(body.len()).map_err(|_| "frame overflow".to_string())?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, std::io::Error> {
    let mut hdr = [0u8; 4];
    reader.read_exact(&mut hdr)?;
    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid IPC frame length {len}"),
        ));
    }
    let mut buf = Vec::with_capacity(len.min(64 * 1024));
    reader.by_ref().take(len as u64).read_to_end(&mut buf)?;
    if buf.len() != len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!(
                "truncated IPC frame: expected {len} bytes, got {}",
                buf.len()
            ),
        ));
    }
    serde_json::from_slice(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

pub fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), std::io::Error> {
    let bytes = encode_frame(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    writer.write_all(&bytes)?;
    writer.flush()
}
