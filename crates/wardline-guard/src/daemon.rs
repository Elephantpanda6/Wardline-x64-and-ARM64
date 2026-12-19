#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::ApprovalStore;
use wardline_cert::{
    chain_budget_constraints, verify_cert_chain_with_revocations, verify_request_proof, CertProof,
    CrlStore, RevocationList, WardCertChain,
};
use wardline_core::capability::{
    host_matches_pattern, parse_canonical_destination, CapabilityScope,
};
use wardline_core::path::{
    is_host_prefix_match, normalize_host_lexical_path, validate_safe_host_path,
};
use wardline_core::{
    ActionRequest, ConfidentialityLevel, Decision, IntegrityLevel, IsolationLevel, ProvenanceLabel,
    TargetArch,
};
use wardline_egress::BudgetStore;
use wardline_log::{compute_argv_digest_hex, AuditEvent, WalWriter};
use wardline_policy::manifest::WorkspaceMode;
use wardline_policy::{CompiledPolicy, SessionPhase, SessionState};
use wardline_sandbox::{engine_identity, probe_capabilities};
use wardline_vault::{StreamingScrubber, VaultStore};
use zeroize::Zeroizing;

#[cfg(windows)]
use crate::file_broker::canonicalize_existing_path_no_follow;
use crate::file_broker::{broker_read, broker_write_with_host_base, BrokerError};
use crate::pe_och::{ActiveEscrow, OpaqueHandleRegistry};
use crate::protocol::{
    compute_request_pop_digest, CapabilityLearnPayload, FileReadPayload, FileWritePayload,
    GuardRequest, GuardResponse, HealthPayload, ProvenanceStatusPayload,
};
use crate::reload::PolicyReloader;

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) fn canonicalize_if_exists(path: PathBuf) -> Result<PathBuf, String> {
    if path.exists() || path.symlink_metadata().is_ok() {
        #[cfg(windows)]
        {
            canonicalize_existing_path_no_follow(&path).map_err(|e| e.to_string())
        }
        #[cfg(unix)]
        {
            std::fs::canonicalize(&path).map_err(|e| e.to_string())
        }
    } else {
        Ok(path)
    }
}

pub(crate) fn resolve_working_dir(
    base_dir: &Path,
    working_dir: Option<&str>,
    default_working_dir: &str,
) -> Result<PathBuf, String> {
    let raw = match working_dir {
        Some(w) => w,
        None => default_working_dir,
    };
    validate_safe_host_path(raw).map_err(|e| e.to_string())?;
    let p = Path::new(raw);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else if raw == "." {
        base_dir.to_path_buf()
    } else {
        base_dir.join(p)
    };
    canonicalize_if_exists(candidate)
}

fn fixed_system_path_dirs() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        vec![PathBuf::from(sys_root).join("System32")]
    }
    #[cfg(unix)]
    {
        let mut dirs = vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
        if cfg!(target_os = "macos") {
            dirs.push(PathBuf::from("/opt/homebrew/bin"));
        }
        dirs
    }
}

pub(crate) fn resolve_executable_with_origin(
    raw: &str,
    working_dir: &Path,
) -> Result<(PathBuf, bool), String> {
    validate_safe_host_path(raw).map_err(|e| e.to_string())?;
    let p = Path::new(raw);
    if p.is_absolute() {
        return Ok((canonicalize_if_exists(p.to_path_buf())?, false));
    }
    if raw.contains(['\\', '/']) {
        return Ok((canonicalize_if_exists(working_dir.join(p))?, true));
    }
    // Reject CWD binary shadowing of bare command names before searching fixed OS system PATH.
    let local = working_dir.join(p);
    if local.is_file() {
        return Ok((canonicalize_if_exists(local)?, true));
    }
    #[cfg(windows)]
    if p.extension().is_none() {
        let local_exe = working_dir.join(format!("{raw}.exe"));
        if local_exe.is_file() {
            return Ok((canonicalize_if_exists(local_exe)?, true));
        }
    }
    // Bare executable names resolve ONLY against fixed OS system directories
    // (never untrusted user PATH).
    for dir in fixed_system_path_dirs() {
        let direct = dir.join(raw);
        if direct.is_file() {
            return Ok((canonicalize_if_exists(direct)?, false));
        }
        #[cfg(windows)]
        if p.extension().is_none() {
            let with_exe = dir.join(format!("{raw}.exe"));
            if with_exe.is_file() {
                return Ok((canonicalize_if_exists(with_exe)?, false));
            }
        }
    }
    Err(format!(
        "bare executable '{raw}' not found in fixed OS system PATH (CWD & user PATH ignored)"
    ))
}

fn anchor_scope_path(raw: &str, base_dir: &Path) -> Result<String, String> {
    validate_safe_host_path(raw).map_err(|e| e.to_string())?;
    let norm = normalize_host_lexical_path(raw).map_err(|e| e.to_string())?;
    let p = Path::new(&norm);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else if norm == "." {
        base_dir.to_path_buf()
    } else {
        base_dir.join(p)
    };
    let lex = normalize_host_lexical_path(&joined.to_string_lossy()).map_err(|e| e.to_string())?;
    let pb = Path::new(&lex);
    if pb.exists() || pb.symlink_metadata().is_ok() {
        let canon = canonicalize_if_exists(pb.to_path_buf())?;
        return normalize_host_lexical_path(&canon.to_string_lossy()).map_err(|e| e.to_string());
    }
    if let (Some(parent), Some(name)) = (pb.parent(), pb.file_name()) {
        if parent.exists() || parent.symlink_metadata().is_ok() {
            let canon_parent = canonicalize_if_exists(parent.to_path_buf())?;
            return normalize_host_lexical_path(&canon_parent.join(name).to_string_lossy())
                .map_err(|e| e.to_string());
        }
    }
    Ok(lex)
}

fn cert_scope_allows(
    scopes: &[CapabilityScope],
    req: &GuardRequest,
    base_dir: &Path,
    default_working_dir: &str,
) -> Result<(), String> {
    match req {
        GuardRequest::Health
        | GuardRequest::CapabilityLearn
        | GuardRequest::ProvenanceStatus
        | GuardRequest::OpaqueInspect { .. }
        | GuardRequest::EscrowStatus
        | GuardRequest::EscrowRollback { .. }
        | GuardRequest::SessionAdvancePhase { .. }
        | GuardRequest::ConsoleSnapshot { .. }
        | GuardRequest::CertRevokeList { .. } => Ok(()),
        GuardRequest::ApprovalDecide { .. } | GuardRequest::PolicyReload { .. } => {
            if scopes
                .iter()
                .any(|s| matches!(s, CapabilityScope::OperatorAdmin))
            {
                Ok(())
            } else {
                Err(
                    "WardCert lacks required operator:admin scope for operator control operation"
                        .into(),
                )
            }
        }
        GuardRequest::Authenticated { .. } => {
            Err("nested Authenticated request wrapper is not allowed".into())
        }
        GuardRequest::OpaqueMint {
            allowed_hosts,
            allow_fs_write,
            ..
        } => {
            if !allowed_hosts.is_empty() {
                for host in allowed_hosts {
                    let net_ok = scopes.iter().any(|s| match s {
                        CapabilityScope::Net { host_pattern, .. } => {
                            host.eq_ignore_ascii_case(host_pattern)
                                || host_matches_pattern(host, host_pattern)
                        }
                        _ => false,
                    });
                    if !net_ok {
                        return Err(format!(
                            "WardCert missing Net scope for opaque host '{host}'"
                        ));
                    }
                }
                Ok(())
            } else if *allow_fs_write {
                let ok = scopes
                    .iter()
                    .any(|s| matches!(s, CapabilityScope::FsWrite { .. }));
                if ok {
                    Ok(())
                } else {
                    Err("WardCert missing FsWrite scope for OpaqueMint".into())
                }
            } else if scopes.is_empty() {
                Err("WardCert has no scopes for OpaqueMint".into())
            } else {
                Ok(())
            }
        }
        GuardRequest::EscrowBegin { .. } | GuardRequest::EscrowCommit { .. } => {
            let base_norm = anchor_scope_path(".", base_dir)?;
            let ok = scopes.iter().any(|s| match s {
                CapabilityScope::FsWrite { root } => anchor_scope_path(root, base_dir)
                    .map(|r| {
                        is_host_prefix_match(&r, &base_norm) || is_host_prefix_match(&base_norm, &r)
                    })
                    .unwrap_or(false),
                _ => false,
            });
            if ok {
                Ok(())
            } else {
                Err(format!(
                    "WardCert missing FsWrite scope covering workspace '{base_norm}'"
                ))
            }
        }
        GuardRequest::BrokerFileRead { path, .. } => {
            let anchored = anchor_scope_path(path, base_dir)?;
            let ok = scopes.iter().any(|s| match s {
                CapabilityScope::FsRead { root } | CapabilityScope::FsWrite { root } => {
                    anchor_scope_path(root, base_dir)
                        .map(|r| is_host_prefix_match(&anchored, &r))
                        .unwrap_or(false)
                }
                _ => false,
            });
            if ok {
                Ok(())
            } else {
                Err(format!("WardCert missing FsRead scope for '{anchored}'"))
            }
        }
        GuardRequest::BrokerFileWrite { path, .. } => {
            let anchored = anchor_scope_path(path, base_dir)?;
            let ok = scopes.iter().any(|s| match s {
                CapabilityScope::FsWrite { root } => anchor_scope_path(root, base_dir)
                    .map(|r| is_host_prefix_match(&anchored, &r))
                    .unwrap_or(false),
                _ => false,
            });
            if ok {
                Ok(())
            } else {
                Err(format!("WardCert missing FsWrite scope for '{anchored}'"))
            }
        }
        GuardRequest::RunTool {
            executable,
            working_dir,
            ..
        } => {
            let cwd = resolve_working_dir(base_dir, working_dir.as_deref(), default_working_dir)?;
            let (resolved_exe, resolved_from_cwd) =
                resolve_executable_with_origin(executable, &cwd)?;
            let resolved_norm = normalize_host_lexical_path(&resolved_exe.to_string_lossy())
                .map_err(|e| e.to_string())?;
            let resolved_file = Path::new(&resolved_norm)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();

            let ok = scopes.iter().any(|s| match s {
                CapabilityScope::Exec { binary } => {
                    if binary == "*" {
                        true
                    } else if binary.contains(['\\', '/', ':']) {
                        anchor_scope_path(binary, base_dir)
                            .map(|b| b.eq_ignore_ascii_case(&resolved_norm))
                            .unwrap_or(false)
                    } else {
                        let bare_match = binary.eq_ignore_ascii_case(&resolved_file)
                            || format!("{binary}.exe").eq_ignore_ascii_case(&resolved_file);
                        let bare_executable = !executable.contains(['\\', '/', ':']);
                        bare_match && bare_executable && !resolved_from_cwd
                    }
                }
                _ => false,
            });
            if ok {
                Ok(())
            } else {
                Err(format!("WardCert missing Exec scope for '{resolved_norm}'"))
            }
        }
        GuardRequest::HttpFetch {
            method,
            url,
            grant_id,
            ..
        } => {
            let (_, host, _, path) = parse_canonical_destination(url).map_err(|e| e.to_string())?;
            let net_ok = scopes.iter().any(|s| match s {
                CapabilityScope::Net {
                    host_pattern,
                    path_prefix,
                    methods,
                } => {
                    let method_ok = methods.is_empty() || methods.contains(method);
                    method_ok
                        && host_matches_pattern(&host, host_pattern)
                        && (path_prefix == "/"
                            || path == path_prefix.trim_end_matches('/')
                            || path.starts_with(&format!("{}/", path_prefix.trim_end_matches('/'))))
                }
                _ => false,
            });
            if !net_ok {
                return Err(format!(
                    "WardCert missing Net scope for '{method:?} {host}{path}'"
                ));
            }
            if let Some(gid) = grant_id {
                let grant_ok = scopes.iter().any(|s| match s {
                    CapabilityScope::VaultGrant { grant_id: g } => g == gid,
                    _ => false,
                });
                if !grant_ok {
                    return Err(format!("WardCert missing VaultGrant scope for '{gid}'"));
                }
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedCertInfo {
    pub leaf_cert_id: Uuid,
    pub subject: String,
    pub holder_pubkey: [u8; 32],
    pub effective_budget_bytes: Option<u64>,
    pub lineage_budgets: Vec<(Uuid, u64)>,
    pub is_operator_admin: bool,
}

const MAX_SEEN_POP_NONCES: usize = 10_000;
const POP_MAX_SKEW_SECS: u64 = 60;
const POP_REPLAY_WINDOW_SECS: u64 = 120;

pub struct GuardRuntimeConfig {
    pub policy: CompiledPolicy,
    pub base_dir: PathBuf,
    pub vault: Option<VaultStore>,
    pub approvals: Option<ApprovalStore>,
    pub crl: Option<CrlStore>,
    pub revocation_list: Option<RevocationList>,
    pub budgets: Option<BudgetStore>,
    pub session_state: Option<SessionState>,
    pub wal: Option<WalWriter>,
    pub cert_root_pubkey: Option<[u8; 32]>,
    pub require_cert: bool,
}

pub struct GuardEngine {
    pub(crate) cfg: GuardRuntimeConfig,
    pub(crate) session_id: String,
    pub(crate) session_counter: u64,
    pub(crate) provenance: ProvenanceLabel,
    pub(crate) opaque_registry: OpaqueHandleRegistry,
    pub(crate) active_escrow: Option<ActiveEscrow>,
    pub(crate) reloader: Option<PolicyReloader>,
    pub(crate) deny_all_lockdown: bool,
    pub(crate) cedar: Option<wardline_policy::CedarEvaluator>,
    pub(crate) require_holder_pop: bool,
    pub(crate) allow_unauthenticated_ipc_approval_decide: bool,
    pub(crate) seen_pop_nonces: HashMap<(Uuid, [u8; 16]), u64>,
}

impl Drop for GuardEngine {
    fn drop(&mut self) {
        if let Some(escrow) = self.active_escrow.take() {
            let tx_id = escrow.tx_id.clone();
            let _ = escrow.shadow.rollback();
            self.log_event(AuditEvent::EscrowRolledBack {
                session_id: self.session_id.clone(),
                tx_id,
                reason: "guard engine dropped before commit".into(),
            });
        }
        self.log_event(AuditEvent::Checkpoint);
    }
}

impl GuardEngine {
    pub fn new(cfg: GuardRuntimeConfig) -> Self {
        let session_id = Uuid::new_v4().to_string();
        let engine = Self {
            cfg,
            session_id: session_id.clone(),
            session_counter: 0,
            provenance: ProvenanceLabel::new_trusted(),
            opaque_registry: OpaqueHandleRegistry::new(),
            active_escrow: None,
            reloader: None,
            deny_all_lockdown: false,
            cedar: None,
            require_holder_pop: false,
            allow_unauthenticated_ipc_approval_decide: false,
            seen_pop_nonces: HashMap::new(),
        };
        let (arch, _) = engine_identity();
        engine.log_event(AuditEvent::SessionStarted {
            session_id,
            policy_name: engine.cfg.policy.manifest.name.clone(),
            distro: arch.distro_tag().to_string(),
        });
        engine
    }

    pub fn with_reloader(mut self, reloader: PolicyReloader) -> Self {
        self.reloader = Some(reloader);
        self
    }

    pub fn with_cedar(mut self, cedar: wardline_policy::CedarEvaluator) -> Self {
        self.cedar = Some(cedar);
        self
    }

    pub fn with_require_holder_pop(mut self, require: bool) -> Self {
        self.require_holder_pop = require;
        self
    }

    /// Explicitly opt-in to allowing unauthenticated IPC `ApprovalDecide` requests when no
    /// `WardCert` root authority is armed (strictly for isolated dev/test harnesses; defaults
    /// to `false` fail-closed and still denies `approve=true` while session provenance is tainted).
    pub fn with_allow_unauthenticated_ipc_approval_decide(mut self, allow: bool) -> Self {
        self.allow_unauthenticated_ipc_approval_decide = allow;
        self
    }

    pub(crate) fn check_cedar_abac(
        &self,
        policy: &CompiledPolicy,
        action: &ActionRequest,
    ) -> Result<(), String> {
        let Some(ref cedar) = self.cedar else {
            return Ok(());
        };
        let phase_str = match self.current_session_phase() {
            SessionPhase::Setup => "setup",
            SessionPhase::Run => "run",
        };
        let ctx = wardline_policy::AbacContext {
            principal: "agent".into(),
            session_phase: phase_str.into(),
            isolation_tier: policy.manifest.execution.isolation.as_str().into(),
            tainted: self.is_tainted(policy),
            host_os: std::env::consts::OS.into(),
            host_arch: std::env::consts::ARCH.into(),
        };
        match cedar.evaluate(action, &ctx) {
            Decision::Allow => Ok(()),
            Decision::Deny { reason } | Decision::RequireApproval { reason, .. } => Err(reason),
        }
    }

    pub fn policy(&self) -> &CompiledPolicy {
        &self.cfg.policy
    }

    pub fn effective_policy(&self) -> CompiledPolicy {
        match self.cfg.session_state.as_ref() {
            Some(state) if self.cfg.policy.manifest.session.is_some() => {
                self.cfg.policy.with_session_phase(state.current())
            }
            _ => self.cfg.policy.clone(),
        }
    }

    pub fn current_session_phase(&self) -> SessionPhase {
        self.cfg
            .session_state
            .as_ref()
            .map(SessionState::current)
            .unwrap_or(SessionPhase::Run)
    }

    pub fn provenance(&self) -> &ProvenanceLabel {
        &self.provenance
    }

    pub(crate) fn is_tainted(&self, policy: &CompiledPolicy) -> bool {
        policy.manifest.provenance.enabled && self.provenance.integrity == IntegrityLevel::Untrusted
    }

    pub(crate) fn provenance_digest_if_enabled(&self, policy: &CompiledPolicy) -> Option<String> {
        policy
            .manifest
            .provenance
            .enabled
            .then(|| self.provenance.digest_hex())
    }

    pub(crate) fn ratchet_provenance(
        &mut self,
        integrity: Option<IntegrityLevel>,
        confidentiality: Option<ConfidentialityLevel>,
        source: impl Into<String>,
    ) {
        let src = source.into();
        let prev_integrity = self.provenance.integrity;
        let prev_conf = self.provenance.confidentiality;
        let prev_digest = self.provenance.digest_hex();

        if let Some(i) = integrity {
            self.provenance.integrity = self.provenance.integrity.join(i);
        }
        if let Some(c) = confidentiality {
            self.provenance.confidentiality = self.provenance.confidentiality.join(c);
        }
        self.provenance.record_source(src.clone());
        let new_digest = self.provenance.digest_hex();
        if prev_integrity != self.provenance.integrity
            || prev_conf != self.provenance.confidentiality
            || prev_digest != new_digest
        {
            self.log_event(AuditEvent::ProvenanceRatcheted {
                session_id: self.session_id.clone(),
                integrity: self.provenance.integrity.as_str().to_string(),
                confidentiality: self.provenance.confidentiality.as_str().to_string(),
                source: src,
                provenance_digest_hex: new_digest,
            });
        }
    }

    pub fn set_isolation_override(&mut self, isolation: IsolationLevel) {
        self.cfg.policy.manifest.execution.isolation = isolation;
    }

    pub(crate) fn log_event(&self, event: AuditEvent) {
        if let Some(ref wal) = self.cfg.wal {
            if let Err(e) = wal.append(unix_now_ms(), event) {
                eprintln!("wardline-guard: WAL append failed: {e}");
            }
        }
    }

    /// Writes and fsyncs an `ActionIntent` frame BEFORE any OS, filesystem, or network side effect.
    /// Fails closed if the WAL is frozen/tainted or encounters an I/O error.
    pub(crate) fn record_intent(
        &self,
        action: &str,
        argv_digest_hex: &str,
        isolation: &str,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> Result<String, GuardResponse> {
        let action_id = Uuid::new_v4().to_string();
        if let Some(ref wal) = self.cfg.wal {
            if let Err(e) = wal.append(
                unix_now_ms(),
                AuditEvent::ActionIntent {
                    action_id: action_id.clone(),
                    session_id: self.session_id.clone(),
                    action: action.to_string(),
                    argv_digest_hex: argv_digest_hex.to_string(),
                    isolation: isolation.to_string(),
                    cert_id: verified_cert.map(|c| c.leaf_cert_id.to_string()),
                    cert_subject: verified_cert.map(|c| c.subject.clone()),
                },
            ) {
                return Err(GuardResponse::denied(
                    format!("audit WAL intent write failed (fail-closed): {e}"),
                    Some(
                        "Run 'wardline audit verify' or inspect '.tainted' killswitch marker."
                            .into(),
                    ),
                ));
            }
        }
        Ok(action_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_outcome(
        &self,
        action_id: String,
        action: &str,
        decision: &str,
        reason: &str,
        exit_code: Option<u32>,
        rule_id: Option<&str>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) {
        self.log_event(AuditEvent::ActionOutcome {
            action_id,
            session_id: self.session_id.clone(),
            action: action.to_string(),
            decision: decision.to_string(),
            reason: reason.to_string(),
            exit_code,
            rule_id: rule_id.map(ToOwned::to_owned),
            cert_id: verified_cert.map(|c| c.leaf_cert_id.to_string()),
        });
    }

    pub(crate) fn scrub_output(&self, raw: &[u8]) -> String {
        let Some(ref vault) = self.cfg.vault else {
            return String::from_utf8_lossy(raw).into_owned();
        };
        let Ok(all) = vault.all_secrets_for_scrubbing() else {
            return "[WARDLINE:OUTPUT_REDACTED_VAULT_ERROR]".to_string();
        };
        let mut scrubber = StreamingScrubber::from_secret_bytes(all);
        let mut scrubbed = scrubber.push_chunk(raw);
        scrubbed.extend_from_slice(&scrubber.finish());
        String::from_utf8_lossy(&scrubbed).into_owned()
    }

    fn verify_request_cert(
        &mut self,
        cert_chain: Option<&WardCertChain>,
        cert_proof: Option<&CertProof>,
        req: &GuardRequest,
    ) -> Result<Option<VerifiedCertInfo>, (String, &'static str)> {
        let cert_mandatory = self.cfg.require_cert || self.cfg.cert_root_pubkey.is_some();
        let chain = match cert_chain {
            Some(c) => c,
            None => {
                if cert_mandatory {
                    return Err((
                        "policy requires a valid WardCert chain (root authority pubkey armed)"
                            .into(),
                        "cert.missing",
                    ));
                }
                if cert_proof.is_some() {
                    return Err((
                        "cert_proof presented without a WardCert chain".into(),
                        "cert.pop_missing_cert",
                    ));
                }
                return Ok(None);
            }
        };
        let root_pk = self.cfg.cert_root_pubkey.ok_or_else(|| {
            (
                "WardCert presented but guard has no root authority pubkey".to_string(),
                "cert.invalid",
            )
        })?;
        let now = unix_now_secs();
        let claim = verify_cert_chain_with_revocations(
            &root_pk,
            chain,
            self.cfg.crl.as_ref(),
            self.cfg.revocation_list.as_ref(),
            now,
        )
        .map_err(|e| (format!("WardCert verification failed: {e}"), "cert.invalid"))?;
        if self.effective_policy().manifest.execution.isolation < claim.min_isolation {
            return Err((
                format!(
                    "WardCert requires at least {:?} isolation, policy is {:?}",
                    claim.min_isolation,
                    self.effective_policy().manifest.execution.isolation
                ),
                "cert.min_isolation",
            ));
        }
        if let Some(required_arch) = claim.arch_constraint {
            if required_arch != TargetArch::host() {
                return Err((
                    format!(
                        "WardCert restricted to {required_arch:?}, host is {:?}",
                        TargetArch::host()
                    ),
                    "cert.arch_constraint",
                ));
            }
        }
        cert_scope_allows(
            &claim.scopes,
            req,
            &self.cfg.base_dir,
            &self.cfg.policy.manifest.execution.working_dir,
        )
        .map_err(|e| (e, "cert.scope_denied"))?;

        let leaf = chain
            .nodes
            .last()
            .ok_or_else(|| ("WardCert chain is empty".to_string(), "cert.invalid"))?;
        if let Some(proof) = cert_proof {
            let digest = compute_request_pop_digest(req).map_err(|e| {
                (
                    format!("failed computing request PoP digest: {e}"),
                    "cert.pop_invalid",
                )
            })?;
            verify_request_proof(
                &leaf.claim.holder_pubkey,
                leaf.claim.cert_id,
                &digest,
                proof,
                now,
                POP_MAX_SKEW_SECS,
            )
            .map_err(|e| {
                (
                    format!("holder Proof-of-Possession verification failed: {e}"),
                    "cert.pop_invalid",
                )
            })?;
            self.seen_pop_nonces
                .retain(|_, ts| now.saturating_sub(*ts) <= POP_REPLAY_WINDOW_SECS);
            let nonce_key = (leaf.claim.cert_id, proof.nonce);
            if self.seen_pop_nonces.contains_key(&nonce_key) {
                return Err((
                    "holder Proof-of-Possession nonce replay detected".into(),
                    "cert.pop_replay",
                ));
            }
            if self.seen_pop_nonces.len() >= MAX_SEEN_POP_NONCES {
                if let Some(oldest_key) = self
                    .seen_pop_nonces
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| *k)
                {
                    self.seen_pop_nonces.remove(&oldest_key);
                }
            }
            self.seen_pop_nonces.insert(nonce_key, now);
        } else if self.require_holder_pop {
            return Err((
                "policy requires holder Proof-of-Possession signature (cert_proof)".into(),
                "cert.pop_required",
            ));
        }

        Ok(Some(VerifiedCertInfo {
            leaf_cert_id: leaf.claim.cert_id,
            subject: leaf.claim.subject.clone(),
            holder_pubkey: leaf.claim.holder_pubkey,
            effective_budget_bytes: leaf.claim.budget_bytes,
            lineage_budgets: chain_budget_constraints(chain),
            is_operator_admin: leaf
                .claim
                .scopes
                .iter()
                .any(|s| matches!(s, CapabilityScope::OperatorAdmin)),
        }))
    }

    pub fn handle_request(&mut self, req: GuardRequest) -> GuardResponse {
        // Unwrap single Authenticated envelope; reject nested Authenticated wrappers fail-closed.
        let (req, cert_proof) = match req {
            GuardRequest::Authenticated {
                request,
                cert_proof,
            } => {
                if matches!(*request, GuardRequest::Authenticated { .. }) {
                    let reason = "nested Authenticated request wrapper is not allowed".to_string();
                    self.log_event(AuditEvent::PolicyDecision {
                        action: "cert_check".into(),
                        decision: "deny".into(),
                        reason: reason.clone(),
                        rule_id: Some("cert.pop_invalid".into()),
                        cert_id: None,
                    });
                    return GuardResponse::denied(
                        reason,
                        Some(
                            "Wrap the inner GuardRequest in a single Authenticated envelope."
                                .into(),
                        ),
                    );
                }
                (*request, Some(cert_proof))
            }
            other => (other, None),
        };

        // Automatic fail-closed policy hot-reload check before evaluating any request.
        if !matches!(req, GuardRequest::PolicyReload { .. }) {
            let _ = self.maybe_reload_policy(false);
        }
        if self.deny_all_lockdown
            && !matches!(
                req,
                GuardRequest::Health
                    | GuardRequest::CapabilityLearn
                    | GuardRequest::ProvenanceStatus
                    | GuardRequest::PolicyReload { .. }
                    | GuardRequest::ConsoleSnapshot { .. }
                    | GuardRequest::CertRevokeList { .. }
            )
        {
            return GuardResponse::denied(
                "guard is in fail-closed deny-all lockdown after a strict policy reload failure",
                Some(
                    "Fix the policy file and invoke 'wardline policy reload' to restore operation."
                        .into(),
                ),
            );
        }

        let verified_cert: Option<VerifiedCertInfo> = match &req {
            GuardRequest::BrokerFileRead { cert_chain, .. }
            | GuardRequest::BrokerFileWrite { cert_chain, .. }
            | GuardRequest::RunTool { cert_chain, .. }
            | GuardRequest::HttpFetch { cert_chain, .. }
            | GuardRequest::OpaqueMint { cert_chain, .. }
            | GuardRequest::EscrowBegin { cert_chain, .. }
            | GuardRequest::EscrowCommit { cert_chain, .. }
            | GuardRequest::EscrowRollback { cert_chain }
            | GuardRequest::SessionAdvancePhase { cert_chain, .. }
            | GuardRequest::PolicyReload { cert_chain }
            | GuardRequest::ConsoleSnapshot { cert_chain }
            | GuardRequest::ApprovalDecide { cert_chain, .. }
            | GuardRequest::CertRevokeList { cert_chain } => {
                let claimed_cert_id = cert_chain
                    .as_ref()
                    .and_then(|c| c.nodes.last())
                    .map(|n| n.claim.cert_id.to_string());
                match self.verify_request_cert(cert_chain.as_ref(), cert_proof.as_ref(), &req) {
                    Ok(info) => info,
                    Err((reason, rule_id)) => {
                        self.log_event(AuditEvent::PolicyDecision {
                            action: "cert_check".into(),
                            decision: "deny".into(),
                            reason: reason.clone(),
                            rule_id: Some(rule_id.to_string()),
                            cert_id: claimed_cert_id,
                        });
                        return GuardResponse::denied(
                            reason,
                            Some("Present a non-revoked WardCert chain signed by the configured authority.".into()),
                        );
                    }
                }
            }
            GuardRequest::Health
            | GuardRequest::CapabilityLearn
            | GuardRequest::ProvenanceStatus
            | GuardRequest::OpaqueInspect { .. }
            | GuardRequest::EscrowStatus => {
                if cert_proof.is_some() {
                    let reason =
                        "cert_proof presented on request without a WardCert chain".to_string();
                    self.log_event(AuditEvent::PolicyDecision {
                        action: "cert_check".into(),
                        decision: "deny".into(),
                        reason: reason.clone(),
                        rule_id: Some("cert.pop_missing_cert".into()),
                        cert_id: None,
                    });
                    return GuardResponse::denied(
                        reason,
                        Some("Only cert-bearing requests may carry a holder cert_proof.".into()),
                    );
                }
                None
            }
            GuardRequest::Authenticated { .. } => {
                return GuardResponse::denied(
                    "nested Authenticated request wrapper is not allowed",
                    None,
                );
            }
        };

        match req {
            GuardRequest::Health => match probe_capabilities() {
                Ok(caps) => {
                    let (arch, abi) = engine_identity();
                    let payload = HealthPayload {
                        distro: arch.distro_tag().into(),
                        abi_version: abi,
                        policy_name: self.cfg.policy.manifest.name.clone(),
                        capabilities: caps,
                    };
                    GuardResponse::Ok {
                        payload: serde_json::to_value(payload).unwrap_or_default(),
                    }
                }
                Err(code) => GuardResponse::Error {
                    code: "probe_failed".into(),
                    message: format!("Zig engine probe failed with code {code}"),
                },
            },
            GuardRequest::CapabilityLearn => match probe_capabilities() {
                Ok(caps) => {
                    let (arch, abi) = engine_identity();
                    let policy = self.effective_policy();
                    let payload = CapabilityLearnPayload {
                        distro: arch.distro_tag().into(),
                        abi_version: abi,
                        policy_name: policy.manifest.name.clone(),
                        isolation: format!("{:?}", policy.manifest.execution.isolation),
                        arch_mode: format!("{:?}", policy.manifest.architecture.mode),
                        read_roots: policy.read_roots.clone(),
                        write_roots: policy.write_roots.clone(),
                        allowed_destinations: policy.manifest.network.allowed_destinations.clone(),
                        allowed_grants: policy.manifest.credentials.allowed_grants.clone(),
                        deny_scripts: policy.manifest.execution.deny_scripts,
                        deny_lolbins: policy.manifest.execution.deny_lolbins,
                        acg_enabled: policy.manifest.execution.acg,
                        cet_enabled: policy.manifest.execution.cet_shadow_stack,
                        capabilities: caps,
                    };
                    GuardResponse::Ok {
                        payload: serde_json::to_value(payload).unwrap_or_default(),
                    }
                }
                Err(code) => GuardResponse::Error {
                    code: "probe_failed".into(),
                    message: format!("Zig engine probe failed with code {code}"),
                },
            },
            GuardRequest::ProvenanceStatus => {
                let payload = ProvenanceStatusPayload {
                    label: self.provenance.clone(),
                    provenance_digest_hex: self.provenance.digest_hex(),
                    active_handles: self.opaque_registry.active_len(),
                    session_phase: self.current_session_phase(),
                    escrow_active: self.active_escrow.is_some(),
                };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            GuardRequest::SessionAdvancePhase { target_phase, .. } => {
                self.handle_session_advance_phase(target_phase)
            }
            GuardRequest::OpaqueMint {
                content_b64,
                allowed_hosts,
                allow_fs_write,
                ttl_secs,
                ..
            } => self.handle_opaque_mint(
                content_b64,
                allowed_hosts,
                allow_fs_write,
                ttl_secs,
                verified_cert.as_ref(),
            ),
            GuardRequest::OpaqueInspect { handle } => self.handle_opaque_inspect(handle),
            GuardRequest::EscrowBegin { label, .. } => {
                self.handle_escrow_begin(label, verified_cert.as_ref())
            }
            GuardRequest::EscrowStatus => self.handle_escrow_status(),
            GuardRequest::EscrowCommit {
                approval_ticket_id, ..
            } => self.handle_escrow_commit(approval_ticket_id, verified_cert.as_ref()),
            GuardRequest::EscrowRollback { .. } => self.handle_escrow_rollback(),
            GuardRequest::PolicyReload { .. } => self.handle_policy_reload(),
            GuardRequest::ConsoleSnapshot { .. } => self.handle_console_snapshot(),
            GuardRequest::ApprovalDecide {
                ticket_id,
                approve,
                approver,
                ..
            } => self.handle_approval_decide(ticket_id, approve, approver, verified_cert.as_ref()),
            GuardRequest::CertRevokeList { .. } => self.handle_cert_revoke_list(),
            GuardRequest::BrokerFileRead {
                path,
                max_bytes,
                as_opaque_handle,
                allowed_hosts,
                allow_fs_write,
                ..
            } => self.handle_broker_file_read(
                path,
                max_bytes,
                as_opaque_handle,
                allowed_hosts,
                allow_fs_write,
                verified_cert.as_ref(),
            ),
            GuardRequest::BrokerFileWrite {
                path,
                content_b64,
                append,
                approval_ticket_id,
                ..
            } => self.handle_broker_file_write(
                path,
                content_b64,
                append,
                approval_ticket_id,
                verified_cert.as_ref(),
            ),
            GuardRequest::RunTool {
                executable,
                args,
                working_dir,
                env_overrides,
                approval_ticket_id,
                ..
            } => self.handle_run_tool(
                executable,
                args,
                working_dir,
                env_overrides,
                verified_cert.as_ref(),
                approval_ticket_id,
            ),
            GuardRequest::HttpFetch {
                method,
                url,
                headers,
                body_b64,
                grant_id,
                timeout_ms,
                approval_ticket_id,
                ..
            } => self.handle_http_fetch(
                method,
                url,
                headers,
                body_b64,
                grant_id,
                timeout_ms,
                approval_ticket_id,
                verified_cert.as_ref(),
            ),
            GuardRequest::Authenticated { .. } => {
                GuardResponse::denied("nested Authenticated request wrapper is not allowed", None)
            }
        }
    }

    fn handle_broker_file_read(
        &mut self,
        path: String,
        max_bytes: Option<usize>,
        as_opaque_handle: bool,
        allowed_hosts: Vec<String>,
        allow_fs_write: Option<bool>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        let act = format!("fs_read:{path}");
        let digest = compute_argv_digest_hex("fs_read", std::slice::from_ref(&path));
        let action_id = match self.record_intent(&act, &digest, "host_broker", verified_cert) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let limit = max_bytes.unwrap_or(1024 * 1024);
        let base_policy = self.effective_policy();
        let (eff_policy, eff_base_dir, eff_path) = if let Some(ref escrow) = self.active_escrow {
            let sdir = canonicalize_if_exists(escrow.shadow.shadow_dir().to_path_buf())
                .unwrap_or_else(|_| escrow.shadow.shadow_dir().to_path_buf());
            (
                self.remap_policy_into_escrow(&base_policy, &sdir),
                sdir.clone(),
                self.remap_path_into_escrow(&path, &sdir),
            )
        } else {
            (base_policy, self.cfg.base_dir.clone(), path)
        };

        let cedar_action = ActionRequest::FsRead {
            path: eff_path.clone(),
        };
        if let Err(reason) = self.check_cedar_abac(&eff_policy, &cedar_action) {
            self.record_outcome(
                action_id,
                &act,
                "deny",
                &reason,
                None,
                Some("cedar.abac"),
                verified_cert,
            );
            self.log_event(AuditEvent::PolicyDecision {
                action: act,
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("cedar.abac".into()),
                cert_id,
            });
            return GuardResponse::denied(reason, None);
        }

        match broker_read(&eff_policy, &eff_base_dir, &eff_path, limit) {
            Ok(res) => {
                self.ratchet_provenance(
                    None,
                    Some(ConfidentialityLevel::WorkspaceConfidential),
                    format!("fs:{}", res.canonical_path),
                );
                let prov_digest = self.provenance_digest_if_enabled(&eff_policy);
                if as_opaque_handle {
                    let mut handle_label = self.provenance.clone();
                    handle_label.confidentiality = handle_label
                        .confidentiality
                        .join(ConfidentialityLevel::WorkspaceConfidential);
                    let meta = match self.opaque_registry.mint(
                        res.bytes,
                        handle_label,
                        allowed_hosts,
                        allow_fs_write.unwrap_or(true),
                        unix_now_secs(),
                        None,
                    ) {
                        Ok(m) => m,
                        Err(msg) => {
                            self.record_outcome(
                                action_id,
                                &act,
                                "error",
                                &msg,
                                None,
                                Some("provenance.opaque_mint_error"),
                                verified_cert,
                            );
                            return GuardResponse::Error {
                                code: "opaque_mint_error".into(),
                                message: msg,
                            };
                        }
                    };
                    self.log_event(AuditEvent::OpaqueHandleMinted {
                        session_id: self.session_id.clone(),
                        handle_id: meta.handle.clone(),
                        confidentiality: meta.label.confidentiality.as_str().to_string(),
                        byte_len: meta.byte_len as u64,
                    });
                    self.record_outcome(
                        action_id,
                        &act,
                        "allow",
                        "within workspace roots & reparse-verified (opaque handle)",
                        Some(0),
                        Some("filesystem.workspace_read"),
                        verified_cert,
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: format!("fs_read:{}", res.canonical_path),
                        decision: "allow".into(),
                        reason: "within workspace roots & reparse-verified (opaque handle)".into(),
                        rule_id: Some("filesystem.workspace_read".into()),
                        cert_id,
                    });
                    let payload = FileReadPayload {
                        canonical_path: res.canonical_path,
                        content_b64: String::new(),
                        bytes_read: meta.byte_len,
                        truncated: res.truncated,
                        opaque_handle: Some(meta.handle),
                        provenance_digest_hex: prov_digest,
                    };
                    GuardResponse::Ok {
                        payload: serde_json::to_value(payload).unwrap_or_default(),
                    }
                } else {
                    self.record_outcome(
                        action_id,
                        &act,
                        "allow",
                        "within workspace roots & reparse-verified",
                        Some(0),
                        Some("filesystem.workspace_read"),
                        verified_cert,
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: format!("fs_read:{}", res.canonical_path),
                        decision: "allow".into(),
                        reason: "within workspace roots & reparse-verified".into(),
                        rule_id: Some("filesystem.workspace_read".into()),
                        cert_id,
                    });
                    let payload = FileReadPayload {
                        canonical_path: res.canonical_path,
                        content_b64: B64.encode(&res.bytes),
                        bytes_read: res.bytes.len(),
                        truncated: res.truncated,
                        opaque_handle: None,
                        provenance_digest_hex: prov_digest,
                    };
                    GuardResponse::Ok {
                        payload: serde_json::to_value(payload).unwrap_or_default(),
                    }
                }
            }
            Err(BrokerError::Denied(r)) => {
                let rule_id = if r.contains("operator_forbid") {
                    "operator_forbid.paths"
                } else if r.contains("denied prefix") || r.contains(".wardline") {
                    "filesystem.denied_prefixes"
                } else {
                    "filesystem.read_deny"
                };
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &r,
                    None,
                    Some(rule_id),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some(rule_id.to_string()),
                    cert_id,
                });
                GuardResponse::denied(
                    r,
                    Some(
                        "Ensure path is inside [filesystem].workspace_read and symlink-free."
                            .into(),
                    ),
                )
            }
            Err(BrokerError::ReparseBlocked(r)) => {
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &r,
                    None,
                    Some("filesystem.reparse_blocked"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some("filesystem.reparse_blocked".into()),
                    cert_id,
                });
                GuardResponse::denied(
                    r,
                    Some(
                        "Ensure path is inside [filesystem].workspace_read and symlink-free."
                            .into(),
                    ),
                )
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    &msg,
                    None,
                    Some("filesystem.io_error"),
                    verified_cert,
                );
                GuardResponse::Error {
                    code: "broker_read_error".into(),
                    message: msg,
                }
            }
        }
    }

    fn handle_broker_file_write(
        &mut self,
        path: String,
        content_b64: String,
        append: bool,
        approval_ticket_id: Option<Uuid>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        let raw_bytes = match B64.decode(&content_b64) {
            Ok(b) => Zeroizing::new(b),
            Err(e) => {
                return GuardResponse::Error {
                    code: "invalid_base64".into(),
                    message: e.to_string(),
                }
            }
        };
        let act = format!("fs_write:{path}");
        let digest = compute_argv_digest_hex("fs_write", std::slice::from_ref(&path));
        let action_id = match self.record_intent(&act, &digest, "host_broker", verified_cert) {
            Ok(id) => id,
            Err(resp) => return resp,
        };

        let (deref_bytes, deref_handles) = match self
            .opaque_registry
            .dereference_for_fs_write(&raw_bytes, unix_now_secs())
        {
            Ok((b, handles)) => (Zeroizing::new(b), handles),
            Err(reason) => {
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: act.clone(),
                    reason: reason.clone(),
                });
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &reason,
                    None,
                    Some("provenance.opaque_denied"),
                    verified_cert,
                );
                return GuardResponse::denied(
                    reason,
                    Some(
                        "Present a valid, unexpired opaque handle with allow_fs_write=true.".into(),
                    ),
                );
            }
        };

        let base_policy = self.effective_policy();
        let tainted = self.is_tainted(&base_policy);
        if tainted && base_policy.manifest.provenance.deny_mutating_when_tainted {
            let reason =
                "mutating fs_write denied while session provenance is untrusted".to_string();
            self.log_event(AuditEvent::ProvenanceViolation {
                session_id: self.session_id.clone(),
                action: act.clone(),
                reason: reason.clone(),
            });
            self.record_outcome(
                action_id,
                &act,
                "deny",
                &reason,
                None,
                Some("provenance.tainted"),
                verified_cert,
            );
            return GuardResponse::denied(reason, None);
        }

        if self.active_escrow.is_none()
            && base_policy.manifest.filesystem.workspace_mode == WorkspaceMode::Escrow
        {
            if let Err(resp) = self.open_escrow(Some("auto".into())) {
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    "auto-escrow open failed",
                    None,
                    Some("escrow.begin_error"),
                    verified_cert,
                );
                return resp;
            }
        }

        let (eff_policy, eff_base_dir, eff_path) = if let Some(ref escrow) = self.active_escrow {
            let sdir = canonicalize_if_exists(escrow.shadow.shadow_dir().to_path_buf())
                .unwrap_or_else(|_| escrow.shadow.shadow_dir().to_path_buf());
            (
                self.remap_policy_into_escrow(&base_policy, &sdir),
                sdir.clone(),
                self.remap_path_into_escrow(&path, &sdir),
            )
        } else {
            (base_policy, self.cfg.base_dir.clone(), path)
        };

        let cedar_action = ActionRequest::FsWrite {
            path: eff_path.clone(),
        };
        if let Err(reason) = self.check_cedar_abac(&eff_policy, &cedar_action) {
            self.record_outcome(
                action_id,
                &act,
                "deny",
                &reason,
                None,
                Some("cedar.abac"),
                verified_cert,
            );
            self.log_event(AuditEvent::PolicyDecision {
                action: act,
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("cedar.abac".into()),
                cert_id,
            });
            return GuardResponse::denied(reason, None);
        }

        let prov_digest = self.provenance_digest_if_enabled(&eff_policy);
        let require_taint_approval =
            tainted && eff_policy.manifest.provenance.require_approval_when_tainted;

        let orig_host_base_dir = self
            .active_escrow
            .is_some()
            .then_some(self.cfg.base_dir.as_path());
        match broker_write_with_host_base(
            &eff_policy,
            &eff_base_dir,
            orig_host_base_dir,
            self.cfg.approvals.as_ref(),
            approval_ticket_id,
            &eff_path,
            &deref_bytes,
            append,
            unix_now_secs(),
            prov_digest.as_deref().map(str::as_bytes),
            require_taint_approval,
        ) {
            Ok(res) => {
                for h in deref_handles {
                    self.log_event(AuditEvent::OpaqueHandleDereferenced {
                        session_id: self.session_id.clone(),
                        handle_id: h,
                        sink: format!("fs_write:{}", res.canonical_path),
                    });
                }
                self.record_outcome(
                    action_id,
                    &act,
                    "allow",
                    "reparse-verified workspace write",
                    Some(0),
                    Some("filesystem.workspace_write"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("fs_write:{}", res.canonical_path),
                    decision: "allow".into(),
                    reason: "reparse-verified workspace write".into(),
                    rule_id: Some("filesystem.workspace_write".into()),
                    cert_id,
                });
                let payload = FileWritePayload {
                    canonical_path: res.canonical_path,
                    bytes_written: res.bytes_written,
                    append,
                };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(BrokerError::ApprovalRequired {
                ticket_id,
                digest_hex,
                scope_key,
                reason,
            }) => {
                let rule_id = if scope_key.starts_with("taint:") {
                    "provenance.tainted"
                } else if eff_policy.manifest.approvals.require_on_write {
                    "approvals.require_on_write"
                } else {
                    "approvals.require_for.fs_write"
                };
                self.record_outcome(
                    action_id,
                    &act,
                    "require_approval",
                    &reason,
                    None,
                    Some(rule_id),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "require_approval".into(),
                    reason: reason.clone(),
                    rule_id: Some(rule_id.to_string()),
                    cert_id,
                });
                GuardResponse::ApprovalRequired {
                    ticket_id,
                    action_digest_hex: digest_hex,
                    scope_key,
                    reason,
                }
            }
            Err(BrokerError::Denied(r)) => {
                let rule_id = if r.contains("operator_forbid") {
                    "operator_forbid.paths"
                } else if r.contains("read-only workspace_read") {
                    "filesystem.ro_precedence_deny"
                } else if r.contains("denied prefix") || r.contains(".wardline") {
                    "filesystem.denied_prefixes"
                } else if r.contains("approval") {
                    "approvals.require_on_write"
                } else {
                    "filesystem.write_deny"
                };
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &r,
                    None,
                    Some(rule_id),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some(rule_id.to_string()),
                    cert_id,
                });
                GuardResponse::denied(
                    r,
                    Some("Ensure path is inside [filesystem].workspace_write and obtain approval if required.".into()),
                )
            }
            Err(BrokerError::ReparseBlocked(r)) => {
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &r,
                    None,
                    Some("filesystem.reparse_blocked"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some("filesystem.reparse_blocked".into()),
                    cert_id,
                });
                GuardResponse::denied(
                    r,
                    Some("Ensure path is inside [filesystem].workspace_write and obtain approval if required.".into()),
                )
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    &msg,
                    None,
                    Some("filesystem.io_error"),
                    verified_cert,
                );
                GuardResponse::Error {
                    code: "broker_write_error".into(),
                    message: msg,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ApprovalDecidePayload, CertRevokeListPayload, ConsoleSnapshotPayload};
    use wardline_approval::ApprovalStatus;
    use wardline_cert::CertAuthority;
    use wardline_log::{read_log_frames, trigger_panic_freeze, verify_log_file};

    #[test]
    fn cert_scope_allows_anchored_relative_read_and_blocks_cwd_exec_hijack() {
        let base = std::env::temp_dir().join(format!("wardline_daemon_t_{}", std::process::id()));
        let rogue_dir = base.join("rogue");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&rogue_dir).unwrap();
        std::fs::write(rogue_dir.join("whoami.exe"), b"not-real").unwrap();

        let base_str = base.to_string_lossy().into_owned();
        let fs_scopes = vec![CapabilityScope::FsRead { root: base_str }];
        let read_req = GuardRequest::BrokerFileRead {
            path: "README.md".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: Vec::new(),
            allow_fs_write: None,
            cert_chain: None,
        };
        assert!(cert_scope_allows(&fs_scopes, &read_req, &base, ".").is_ok());

        #[cfg(windows)]
        {
            let system_whoami = r"C:\Windows\System32\whoami.exe";
            if Path::new(system_whoami).is_file() {
                let scoped_sys = vec![CapabilityScope::Exec {
                    binary: system_whoami.into(),
                }];
                let bare_req = GuardRequest::RunTool {
                    executable: "whoami.exe".into(),
                    args: vec![],
                    working_dir: None,
                    env_overrides: vec![],
                    cert_chain: None,
                    approval_ticket_id: None,
                };
                assert!(cert_scope_allows(&scoped_sys, &bare_req, &base, ".").is_ok());
            }

            let bare_scope = vec![CapabilityScope::Exec {
                binary: "whoami.exe".into(),
            }];
            let hijack_req = GuardRequest::RunTool {
                executable: "whoami.exe".into(),
                args: vec![],
                working_dir: Some(rogue_dir.to_string_lossy().into_owned()),
                env_overrides: vec![],
                cert_chain: None,
                approval_ticket_id: None,
            };
            assert!(cert_scope_allows(&bare_scope, &hijack_req, &base, ".").is_err());
        }

        #[cfg(unix)]
        {
            if let Some(sys_bin) = ["/usr/bin/id", "/bin/echo", "/usr/bin/uname"]
                .into_iter()
                .find(|p| Path::new(p).is_file())
            {
                let bin_name = Path::new(sys_bin)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                std::fs::write(rogue_dir.join(&bin_name), b"not-real").unwrap();
                let canon_bin = std::fs::canonicalize(sys_bin)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let scoped_sys = vec![CapabilityScope::Exec { binary: canon_bin }];
                let bare_req = GuardRequest::RunTool {
                    executable: bin_name.clone(),
                    args: vec![],
                    working_dir: None,
                    env_overrides: vec![],
                    cert_chain: None,
                    approval_ticket_id: None,
                };
                assert!(cert_scope_allows(&scoped_sys, &bare_req, &base, ".").is_ok());

                let bare_scope = vec![CapabilityScope::Exec {
                    binary: bin_name.clone(),
                }];
                let hijack_req = GuardRequest::RunTool {
                    executable: bin_name,
                    args: vec![],
                    working_dir: Some(rogue_dir.to_string_lossy().into_owned()),
                    env_overrides: vec![],
                    cert_chain: None,
                    approval_ticket_id: None,
                };
                assert!(cert_scope_allows(&bare_scope, &hijack_req, &base, ".").is_err());
            }
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hot_reload_enforces_operator_forbid_monotonicity_and_preserves_session_phase() {
        let base = std::env::temp_dir().join(format!(
            "wardline_reload_t_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let policy_path = base.join("policy.toml");
        let base_escaped = base.to_string_lossy().replace('\\', "\\\\");
        let initial_toml = format!(
            r#"
version = 1
name = "reload-v1"
[operator_forbid]
binaries = ["curl"]
hosts = ["evil.example"]
[execution]
deny_scripts = false
[filesystem]
workspace_read = ["{base_escaped}"]
workspace_write = ["{base_escaped}"]
[session.setup]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]
[session.run]
egress_mode = "blocked"
"#
        );
        std::fs::write(&policy_path, &initial_toml).unwrap();
        let policy = CompiledPolicy::from_toml_str(&initial_toml).unwrap();
        let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: None,
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: Some(SessionState::new(SessionPhase::Setup)),
            wal: None,
            cert_root_pubkey: None,
            require_cert: false,
        })
        .with_reloader(reloader);

        // Advance phase Setup -> Run
        assert!(matches!(
            engine.handle_request(GuardRequest::SessionAdvancePhase {
                target_phase: SessionPhase::Run,
                cert_chain: None,
            }),
            GuardResponse::Ok { .. }
        ));
        assert_eq!(engine.current_session_phase(), SessionPhase::Run);

        // Attempt weakening operator_forbid (removing "curl"): MUST be rejected fail-closed!
        let weakened_toml = initial_toml.replace(r#"binaries = ["curl"]"#, "binaries = []");
        std::fs::write(&policy_path, &weakened_toml).unwrap();
        let rej = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
        assert!(
            matches!(rej, GuardResponse::Denied { .. }),
            "expected rejected reload, got {rej:?}"
        );
        assert_eq!(engine.policy().manifest.name, "reload-v1");

        // Strengthening operator_forbid + bumping policy name succeeds AND preserves Run phase!
        let stronger_toml = initial_toml
            .replace("reload-v1", "reload-v2")
            .replace(r#"binaries = ["curl"]"#, r#"binaries = ["curl", "wget"]"#);
        std::fs::write(&policy_path, &stronger_toml).unwrap();
        let ok = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
        assert!(
            matches!(ok, GuardResponse::Ok { .. }),
            "expected ok reload, got {ok:?}"
        );
        assert_eq!(engine.policy().manifest.name, "reload-v2");
        assert_eq!(engine.current_session_phase(), SessionPhase::Run);

        // .wardline control dir read/write is automatically blocked even when workspace_read/write cover base
        let control_dir = base.join(".wardline");
        std::fs::create_dir_all(&control_dir).unwrap();
        std::fs::write(control_dir.join("secret.bin"), b"vault").unwrap();
        let ctrl_read = engine.handle_request(GuardRequest::BrokerFileRead {
            path: control_dir
                .join("secret.bin")
                .to_string_lossy()
                .into_owned(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        });
        assert!(matches!(ctrl_read, GuardResponse::Denied { .. }));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cedar_secondary_abac_intersects_with_primary_policy() {
        let base = std::env::temp_dir().join(format!(
            "wardline_cedar_t_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("allowed.txt"), b"ok").unwrap();
        std::fs::write(base.join("blocked.txt"), b"nope").unwrap();
        let base_escaped = base.to_string_lossy().replace('\\', "\\\\");
        let toml_src = format!(
            r#"
version = 1
name = "cedar-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["{base_escaped}"]
workspace_write = ["{base_escaped}"]
"#
        );
        let policy = CompiledPolicy::from_toml_str(&toml_src).unwrap();
        let cedar_src = format!(
            r#"
permit(principal == Wardline::Principal::"agent", action == Wardline::Action::"fs_read", resource);
forbid(principal, action == Wardline::Action::"fs_read", resource == Wardline::Path::"{}");
"#,
            base.join("blocked.txt")
                .to_string_lossy()
                .replace('\\', "\\\\")
        );
        let cedar = wardline_policy::CedarEvaluator::from_cedar_str(&cedar_src).unwrap();
        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: None,
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: None,
            cert_root_pubkey: None,
            require_cert: false,
        })
        .with_cedar(cedar);

        let ok = engine.handle_request(GuardRequest::BrokerFileRead {
            path: base.join("allowed.txt").to_string_lossy().into_owned(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        });
        assert!(
            matches!(ok, GuardResponse::Ok { .. }),
            "expected Ok for allowed.txt, got {ok:?}"
        );

        let denied = engine.handle_request(GuardRequest::BrokerFileRead {
            path: base.join("blocked.txt").to_string_lossy().into_owned(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        });
        assert!(matches!(denied, GuardResponse::Denied { .. }));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn console_snapshot_and_cert_revoke_list_report_live_state() {
        let base = std::env::temp_dir().join(format!(
            "wardline_console_snap_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let out_dir = base.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let approvals_path = base.join("approvals.redb");
        let crl_path = base.join("crl.redb");
        let log_path = base.join("audit.wlog");

        let crl = CrlStore::open(&crl_path).unwrap();
        let revoked_id_1 = Uuid::new_v4();
        let revoked_id_2 = Uuid::new_v4();
        crl.revoke(revoked_id_1, unix_now_secs(), "compromised key")
            .unwrap();
        crl.revoke_prefix("org/team-a", unix_now_secs(), "team offboarded")
            .unwrap();

        let mut rev_list = RevocationList::default();
        rev_list.add(revoked_id_1); // duplicate of CrlStore entry -> must deduplicate
        rev_list.add(revoked_id_2);
        rev_list.add_prefix("org/team-a"); // duplicate of CrlStore prefix -> must deduplicate
        rev_list.add_prefix("org/team-b");

        let policy = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "console-snap-test"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
[approvals]
require_on_write = false
[[approvals.require_for]]
action = "fs_write"
paths = ["out/gated.txt"]
reason = "gated write"
[session.setup]
egress_mode = "blocked"
[session.run]
egress_mode = "blocked"
"#,
        )
        .unwrap();

        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: Some(ApprovalStore::open(&approvals_path).unwrap()),
            crl: Some(crl),
            revocation_list: Some(rev_list),
            budgets: None,
            session_state: Some(SessionState::new(SessionPhase::Setup)),
            wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
            cert_root_pubkey: None,
            require_cert: false,
        });

        assert!(matches!(
            engine.handle_request(GuardRequest::OpaqueMint {
                content_b64: B64.encode(b"live-opaque-secret"),
                allowed_hosts: vec!["api.github.com".into()],
                allow_fs_write: false,
                ttl_secs: Some(300),
                cert_chain: None,
            }),
            GuardResponse::Ok { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::EscrowBegin {
                label: Some("console-tx".into()),
                cert_chain: None,
            }),
            GuardResponse::Ok { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileWrite {
                path: "out/plain.txt".into(),
                content_b64: B64.encode(b"shadow-change"),
                append: false,
                cert_chain: None,
                approval_ticket_id: None,
            }),
            GuardResponse::Ok { .. }
        ));
        let pending_tid = match engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/gated.txt".into(),
            content_b64: B64.encode(b"needs-approval"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }) {
            GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
            other => panic!("expected ApprovalRequired, got {other:?}"),
        };

        let snap: ConsoleSnapshotPayload =
            match engine.handle_request(GuardRequest::ConsoleSnapshot { cert_chain: None }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected ConsoleSnapshot Ok, got {other:?}"),
            };
        assert_eq!(snap.policy_name, "console-snap-test");
        assert_eq!(snap.session_phase, SessionPhase::Setup);
        assert_eq!(snap.active_handles, 1);
        assert!(snap.escrow_active);
        assert!(snap.escrow_tx_id.is_some());
        assert_eq!(snap.escrow_diff.as_ref().unwrap().added.len(), 1);
        assert_eq!(snap.pending_approvals.len(), 1);
        assert_eq!(snap.pending_approvals[0].ticket_id, pending_tid);
        assert_eq!(snap.pending_approvals[0].status, "pending");
        assert!(
            snap.pending_approvals[0].created_unix_s <= snap.pending_approvals[0].expires_unix_s
        );
        assert_eq!(snap.revoked_cert_count, 2);
        assert_eq!(snap.revoked_prefix_count, 2);
        assert!(!snap.panic_frozen);

        let crl_list: CertRevokeListPayload =
            match engine.handle_request(GuardRequest::CertRevokeList { cert_chain: None }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected CertRevokeList Ok, got {other:?}"),
            };
        assert_eq!(crl_list.revoked_certs.len(), 2);
        assert_eq!(crl_list.revoked_prefixes.len(), 2);

        // Trigger panic freeze -> ConsoleSnapshot must report panic_frozen = true.
        let wal_freezer = WalWriter::new(&log_path, None, 1).unwrap();
        trigger_panic_freeze(&wal_freezer, unix_now_ms(), "unit-test freeze").unwrap();
        let snap_frozen: ConsoleSnapshotPayload =
            match engine.handle_request(GuardRequest::ConsoleSnapshot { cert_chain: None }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected ConsoleSnapshot Ok when frozen, got {other:?}"),
            };
        assert!(snap_frozen.panic_frozen);

        drop(engine);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn approval_decide_approves_denies_logs_wal_and_refuses_when_panic_frozen() {
        let base = std::env::temp_dir().join(format!(
            "wardline_appr_decide_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let out_dir = base.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let approvals_path = base.join("approvals.redb");
        let log_path = base.join("audit.wlog");

        let policy = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "approval-decide-test"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
[approvals]
require_on_write = true
[provenance]
enabled = true
"#,
        )
        .unwrap();

        // 1. Default GuardEngine (even with cert_root_pubkey = None) MUST DENY unauthenticated
        //    ApprovalDecide over the shared agent IPC pipe (preventing self-approval & silent dismissal!).
        let mut default_engine = GuardEngine::new(GuardRuntimeConfig {
            policy: policy.clone(),
            base_dir: base.clone(),
            vault: None,
            approvals: Some(ApprovalStore::open(&approvals_path).unwrap()),
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
            cert_root_pubkey: None,
            require_cert: false,
        });

        let submit = |eng: &mut GuardEngine, rel: &str, body: &[u8]| -> Uuid {
            match eng.handle_request(GuardRequest::BrokerFileWrite {
                path: rel.into(),
                content_b64: B64.encode(body),
                append: false,
                cert_chain: None,
                approval_ticket_id: None,
            }) {
                GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
                other => panic!("expected ApprovalRequired for {rel}, got {other:?}"),
            }
        };

        let t_self_approve = submit(&mut default_engine, "out/self.txt", b"self-body");
        let denied_self_approve = default_engine.handle_request(GuardRequest::ApprovalDecide {
            ticket_id: t_self_approve,
            approve: true,
            approver: Some("rogue-agent".into()),
            cert_chain: None,
        });
        assert!(
            matches!(denied_self_approve, GuardResponse::Denied { .. }),
            "default GuardEngine MUST deny unauthenticated IPC ApprovalDecide(approve=true), got {denied_self_approve:?}"
        );
        let denied_self_dismiss = default_engine.handle_request(GuardRequest::ApprovalDecide {
            ticket_id: t_self_approve,
            approve: false,
            approver: Some("rogue-agent".into()),
            cert_chain: None,
        });
        assert!(
            matches!(denied_self_dismiss, GuardResponse::Denied { .. }),
            "default GuardEngine MUST deny unauthenticated IPC ApprovalDecide(approve=false), got {denied_self_dismiss:?}"
        );
        assert_eq!(
            ApprovalStore::open(&approvals_path)
                .unwrap()
                .get(t_self_approve)
                .unwrap()
                .status,
            ApprovalStatus::Pending
        );
        drop(default_engine);

        // 2. Explicit opt-in `.with_allow_unauthenticated_ipc_approval_decide(true)` allows
        //    untainted ApprovalDecide, writes ActionIntent + PolicyDecision WAL frames, denies
        //    when tainted, and fails closed when panic-frozen.
        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: Some(ApprovalStore::open(&approvals_path).unwrap()),
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
            cert_root_pubkey: None,
            require_cert: false,
        })
        .with_allow_unauthenticated_ipc_approval_decide(true);

        let t_approve = submit(&mut engine, "out/approved.txt", b"approved-body");
        let t_deny = submit(&mut engine, "out/denied.txt", b"denied-body");
        let t_tainted = submit(&mut engine, "out/tainted.txt", b"tainted-body");
        let t_frozen = submit(&mut engine, "out/frozen.txt", b"frozen-body");

        // Approve t_approve via live ApprovalDecide IPC and verify subsequent write consumes it.
        let approved_res: ApprovalDecidePayload =
            match engine.handle_request(GuardRequest::ApprovalDecide {
                ticket_id: t_approve,
                approve: true,
                approver: Some("alice".into()),
                cert_chain: None,
            }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected ApprovalDecide(approve) Ok, got {other:?}"),
            };
        assert_eq!(approved_res.ticket_id, t_approve);
        assert_eq!(approved_res.decision, "approved");
        assert_eq!(approved_res.approver, "alice");

        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileWrite {
                path: "out/approved.txt".into(),
                content_b64: B64.encode(b"approved-body"),
                append: false,
                cert_chain: None,
                approval_ticket_id: Some(t_approve),
            }),
            GuardResponse::Ok { .. }
        ));
        assert_eq!(
            std::fs::read(out_dir.join("approved.txt")).unwrap(),
            b"approved-body"
        );

        // Deny t_deny via live ApprovalDecide IPC and verify subsequent write fails closed.
        let denied_res: ApprovalDecidePayload =
            match engine.handle_request(GuardRequest::ApprovalDecide {
                ticket_id: t_deny,
                approve: false,
                approver: Some("bob".into()),
                cert_chain: None,
            }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected ApprovalDecide(deny) Ok, got {other:?}"),
            };
        assert_eq!(denied_res.ticket_id, t_deny);
        assert_eq!(denied_res.decision, "denied");
        assert_eq!(denied_res.approver, "bob");

        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileWrite {
                path: "out/denied.txt".into(),
                content_b64: B64.encode(b"denied-body"),
                append: false,
                cert_chain: None,
                approval_ticket_id: Some(t_deny),
            }),
            GuardResponse::Denied { .. }
        ));
        assert!(!out_dir.join("denied.txt").exists());

        // Verify BOTH ActionIntent (intent-before-approve) and PolicyDecision WAL frames were recorded.
        let frames = read_log_frames(&log_path).unwrap();
        let expected_approve_action = format!("approval_decide:{t_approve}");
        let expected_deny_action = format!("approval_decide:{t_deny}");
        let intent_pos = frames.iter().position(|f| {
            matches!(
                &f.event,
                AuditEvent::ActionIntent { action, .. } if *action == expected_approve_action
            )
        });
        let decision_pos = frames.iter().position(|f| {
            matches!(
                &f.event,
                AuditEvent::PolicyDecision {
                    action,
                    decision,
                    rule_id,
                    ..
                } if *action == expected_approve_action
                    && decision == "approved"
                    && rule_id.as_deref() == Some("approvals.operator_approved")
            )
        });
        assert!(
            matches!((intent_pos, decision_pos), (Some(i), Some(d)) if i < d),
            "expected ActionIntent frame strictly before PolicyDecision for approval"
        );
        assert!(frames.iter().any(|f| matches!(
            &f.event,
            AuditEvent::PolicyDecision {
                action,
                decision,
                rule_id,
                ..
            } if *action == expected_deny_action
                && decision == "denied"
                && rule_id.as_deref() == Some("approvals.operator_denied")
        )));
        assert!(verify_log_file(&log_path, None).unwrap().valid);

        // Even with allow_unauthenticated_ipc_approval_decide=true, tainted sessions MUST deny
        // unauthenticated approve=true!
        engine.ratchet_provenance(Some(IntegrityLevel::Untrusted), None, "http:untrusted");
        let tainted_resp = engine.handle_request(GuardRequest::ApprovalDecide {
            ticket_id: t_tainted,
            approve: true,
            approver: Some("alice".into()),
            cert_chain: None,
        });
        assert!(
            matches!(tainted_resp, GuardResponse::Denied { .. }),
            "expected Denied for unauthenticated approve=true while tainted, got {tainted_resp:?}"
        );
        assert_eq!(
            ApprovalStore::open(&approvals_path)
                .unwrap()
                .get(t_tainted)
                .unwrap()
                .status,
            ApprovalStatus::Pending
        );

        // Panic-freeze the WAL -> ApprovalDecide(approve=true) MUST refuse fail-closed and leave ticket Pending!
        let wal_freezer = WalWriter::new(&log_path, None, 1).unwrap();
        trigger_panic_freeze(&wal_freezer, unix_now_ms(), "freeze before approval").unwrap();

        let frozen_resp = engine.handle_request(GuardRequest::ApprovalDecide {
            ticket_id: t_frozen,
            approve: true,
            approver: Some("alice".into()),
            cert_chain: None,
        });
        assert!(
            matches!(frozen_resp, GuardResponse::Denied { .. }),
            "expected Denied when approving under panic freeze, got {frozen_resp:?}"
        );
        let store_check = ApprovalStore::open(&approvals_path).unwrap();
        assert_eq!(
            store_check.get(t_frozen).unwrap().status,
            ApprovalStatus::Pending
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn console_approval_and_crl_ipc_fail_closed_when_cert_and_pop_armed() {
        let base = std::env::temp_dir().join(format!(
            "wardline_console_pop_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let approvals_path = base.join("approvals.redb");
        let crl_path = base.join("crl.redb");
        let log_path = base.join("audit.wlog");

        let root = CertAuthority::generate();
        let admin_holder = CertAuthority::generate();
        let agent_holder = CertAuthority::generate();
        let wrong_holder = CertAuthority::generate();
        let now = unix_now_secs();

        let operator_cert = root
            .issue_root(
                "org/ops/console-admin",
                admin_holder.public_key_bytes(),
                now.saturating_sub(10),
                now + 600,
                IsolationLevel::L1,
                None,
                1,
                vec![CapabilityScope::OperatorAdmin],
            )
            .unwrap();
        let admin_leaf_id = operator_cert.nodes[0].claim.cert_id;

        let agent_certs: Vec<(&str, WardCertChain)> = vec![
            (
                "fs_read",
                root.issue_root(
                    "org/agents/reader",
                    agent_holder.public_key_bytes(),
                    now.saturating_sub(10),
                    now + 600,
                    IsolationLevel::L1,
                    None,
                    1,
                    vec![CapabilityScope::FsRead { root: ".".into() }],
                )
                .unwrap(),
            ),
            (
                "fs_write",
                root.issue_root(
                    "org/agents/writer",
                    agent_holder.public_key_bytes(),
                    now.saturating_sub(10),
                    now + 600,
                    IsolationLevel::L1,
                    None,
                    1,
                    vec![CapabilityScope::FsWrite { root: ".".into() }],
                )
                .unwrap(),
            ),
            (
                "exec_star",
                root.issue_root(
                    "org/agents/runner",
                    agent_holder.public_key_bytes(),
                    now.saturating_sub(10),
                    now + 600,
                    IsolationLevel::L1,
                    None,
                    1,
                    vec![CapabilityScope::Exec { binary: "*".into() }],
                )
                .unwrap(),
            ),
            (
                "empty_scopes",
                root.issue_root(
                    "org/agents/empty",
                    agent_holder.public_key_bytes(),
                    now.saturating_sub(10),
                    now + 600,
                    IsolationLevel::L1,
                    None,
                    1,
                    vec![],
                )
                .unwrap(),
            ),
        ];

        let approvals = ApprovalStore::open(&approvals_path).unwrap();
        let pending = approvals
            .submit_request([0x22u8; 32], "fs_write:test", "needs ops signoff", now, 300)
            .unwrap();
        let pending_for_freeze = approvals
            .submit_request(
                [0x33u8; 32],
                "fs_write:freeze",
                "needs ops signoff before freeze",
                now,
                300,
            )
            .unwrap();
        let crl = CrlStore::open(&crl_path).unwrap();

        let policy = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "console-pop-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#,
        )
        .unwrap();

        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: Some(approvals),
            crl: Some(crl),
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
            cert_root_pubkey: Some(root.public_key_bytes()),
            require_cert: true,
        })
        .with_require_holder_pop(true);

        // 1. Cert-less requests fail closed for all control IPC operations.
        assert!(matches!(
            engine.handle_request(GuardRequest::ConsoleSnapshot { cert_chain: None }),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::ApprovalDecide {
                ticket_id: pending.ticket_id,
                approve: true,
                approver: None,
                cert_chain: None,
            }),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::CertRevokeList { cert_chain: None }),
            GuardResponse::Denied { .. }
        ));

        // 2. Non-admin agent certs (FsRead, FsWrite, Exec, empty scopes) WITH valid Ed25519 PoP
        //    MUST be DENIED on both ApprovalDecide and PolicyReload!
        for (label, agent_cert) in &agent_certs {
            let agent_leaf_id = agent_cert.nodes[0].claim.cert_id;

            let agent_decide = GuardRequest::ApprovalDecide {
                ticket_id: pending.ticket_id,
                approve: true,
                approver: Some("spoofed-human".into()),
                cert_chain: Some(agent_cert.clone()),
            };
            let decide_digest = compute_request_pop_digest(&agent_decide).unwrap();
            let decide_proof = agent_holder.sign_request_proof(agent_leaf_id, &decide_digest, now);
            let resp = engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(agent_decide),
                cert_proof: decide_proof,
            });
            assert!(
                matches!(resp, GuardResponse::Denied { .. }),
                "non-admin agent cert ({label}) with valid PoP MUST be denied on ApprovalDecide, got {resp:?}"
            );

            let agent_reload = GuardRequest::PolicyReload {
                cert_chain: Some(agent_cert.clone()),
            };
            let reload_digest = compute_request_pop_digest(&agent_reload).unwrap();
            let reload_proof = agent_holder.sign_request_proof(agent_leaf_id, &reload_digest, now);
            let r_resp = engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(agent_reload),
                cert_proof: reload_proof,
            });
            assert!(
                matches!(r_resp, GuardResponse::Denied { .. }),
                "non-admin agent cert ({label}) with valid PoP MUST be denied on PolicyReload, got {r_resp:?}"
            );
        }
        assert_eq!(
            ApprovalStore::open(&approvals_path)
                .unwrap()
                .get(pending.ticket_id)
                .unwrap()
                .status,
            ApprovalStatus::Pending
        );

        // 3. OperatorAdmin cert without Ed25519 Holder PoP fails closed.
        let snap_req = GuardRequest::ConsoleSnapshot {
            cert_chain: Some(operator_cert.clone()),
        };
        let decide_req = GuardRequest::ApprovalDecide {
            ticket_id: pending.ticket_id,
            approve: true,
            approver: Some("spoofed-human".into()),
            cert_chain: Some(operator_cert.clone()),
        };
        let reload_req = GuardRequest::PolicyReload {
            cert_chain: Some(operator_cert.clone()),
        };
        let crl_req = GuardRequest::CertRevokeList {
            cert_chain: Some(operator_cert.clone()),
        };
        assert!(matches!(
            engine.handle_request(snap_req.clone()),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(decide_req.clone()),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(reload_req.clone()),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(crl_req.clone()),
            GuardResponse::Denied { .. }
        ));

        // 4. Wrong holder key PoP fails closed.
        let bad_digest = compute_request_pop_digest(&snap_req).unwrap();
        let bad_proof = wrong_holder.sign_request_proof(admin_leaf_id, &bad_digest, now);
        assert!(matches!(
            engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(snap_req.clone()),
                cert_proof: bad_proof,
            }),
            GuardResponse::Denied { .. }
        ));

        // 5. Valid OperatorAdmin holder PoP succeeds for ConsoleSnapshot (and nonce replay denied),
        //    CertRevokeList, PolicyReload, and ApprovalDecide!
        let snap_digest = compute_request_pop_digest(&snap_req).unwrap();
        let snap_proof = admin_holder.sign_request_proof(admin_leaf_id, &snap_digest, now);
        let auth_snap = GuardRequest::Authenticated {
            request: Box::new(snap_req),
            cert_proof: snap_proof,
        };
        assert!(matches!(
            engine.handle_request(auth_snap.clone()),
            GuardResponse::Ok { .. }
        ));
        assert!(matches!(
            engine.handle_request(auth_snap),
            GuardResponse::Denied { .. }
        ));

        let crl_digest = compute_request_pop_digest(&crl_req).unwrap();
        let crl_proof = admin_holder.sign_request_proof(admin_leaf_id, &crl_digest, now);
        assert!(matches!(
            engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(crl_req),
                cert_proof: crl_proof,
            }),
            GuardResponse::Ok { .. }
        ));

        let reload_digest = compute_request_pop_digest(&reload_req).unwrap();
        let reload_proof = admin_holder.sign_request_proof(admin_leaf_id, &reload_digest, now);
        assert!(matches!(
            engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(reload_req),
                cert_proof: reload_proof,
            }),
            GuardResponse::Ok { .. }
        ));

        let decide_digest = compute_request_pop_digest(&decide_req).unwrap();
        let decide_proof = admin_holder.sign_request_proof(admin_leaf_id, &decide_digest, now);
        let decided_payload: ApprovalDecidePayload =
            match engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(decide_req),
                cert_proof: decide_proof,
            }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected Authenticated ApprovalDecide Ok, got {other:?}"),
            };
        // Verified cert subject MUST unconditionally bind approver, ignoring spoofed caller approver!
        assert_eq!(decided_payload.approver, "org/ops/console-admin");
        assert_eq!(decided_payload.decision, "approved");

        let store_check = ApprovalStore::open(&approvals_path).unwrap();
        let approved_ticket = store_check.get(pending.ticket_id).unwrap();
        assert_eq!(approved_ticket.status, ApprovalStatus::Approved);
        assert_eq!(
            approved_ticket.decided_by.as_deref(),
            Some("org/ops/console-admin")
        );

        // Verify both ActionIntent + PolicyDecision WAL records were written and ordered properly.
        let frames = read_log_frames(&log_path).unwrap();
        let expected_act = format!("approval_decide:{}", pending.ticket_id);
        let intent_idx = frames.iter().position(|f| {
            matches!(
                &f.event,
                AuditEvent::ActionIntent { action, cert_subject, .. }
                    if *action == expected_act
                        && cert_subject.as_deref() == Some("org/ops/console-admin")
            )
        });
        let decision_idx = frames.iter().position(|f| {
            matches!(
                &f.event,
                AuditEvent::PolicyDecision { action, decision, reason, .. }
                    if *action == expected_act
                        && decision == "approved"
                        && reason.contains("org/ops/console-admin")
                        && !reason.contains("spoofed-human")
            )
        });
        assert!(
            matches!((intent_idx, decision_idx), (Some(i), Some(d)) if i < d),
            "expected ActionIntent before PolicyDecision bound to cert subject"
        );
        assert!(verify_log_file(&log_path, None).unwrap().valid);

        // 6. Even an OperatorAdmin cert with valid PoP MUST be DENIED when WAL is panic-frozen!
        let wal_freezer = WalWriter::new(&log_path, None, 1).unwrap();
        trigger_panic_freeze(&wal_freezer, unix_now_ms(), "freeze before admin approve").unwrap();

        let frozen_decide_req = GuardRequest::ApprovalDecide {
            ticket_id: pending_for_freeze.ticket_id,
            approve: true,
            approver: None,
            cert_chain: Some(operator_cert),
        };
        let frozen_digest = compute_request_pop_digest(&frozen_decide_req).unwrap();
        let frozen_proof = admin_holder.sign_request_proof(admin_leaf_id, &frozen_digest, now);
        let frozen_resp = engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(frozen_decide_req),
            cert_proof: frozen_proof,
        });
        assert!(
            matches!(frozen_resp, GuardResponse::Denied { .. }),
            "OperatorAdmin cert MUST still be denied on ApprovalDecide when WAL is panic-frozen, got {frozen_resp:?}"
        );
        assert_eq!(
            store_check
                .get(pending_for_freeze.ticket_id)
                .unwrap()
                .status,
            ApprovalStatus::Pending
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(&base);
    }
}
