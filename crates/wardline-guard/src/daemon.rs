#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::{compute_bound_action_digest, ApprovalStore};
use wardline_cert::{
    chain_budget_constraints, verify_cert_chain_with_revocations, verify_request_proof, CertProof,
    CrlStore, RevocationList, WardCertChain,
};
use wardline_core::binary::{inspect_binary_file, BinaryFormat};
use wardline_core::capability::{
    host_matches_pattern, parse_canonical_destination, CapabilityScope,
};
use wardline_core::path::{
    is_host_prefix_match, normalize_host_lexical_path, validate_safe_host_path,
};
use wardline_core::{
    extract_opaque_handles, ActionRequest, ArchExecutionMode, ConfidentialityLevel, Decision,
    IntegrityLevel, IsolationLevel, NetMethod, ProvenanceLabel, TargetArch, TargetOs,
};
use wardline_egress::{execute_egress_with_cert_budgets, BudgetStore, EgressError, EgressRequest};
use wardline_log::{compute_argv_digest_hex, AuditEvent, WalWriter};
use wardline_platform::cow::ShadowWorkspace;
use wardline_platform::fs_safe::verify_no_reparse_from_root;
use wardline_platform::PlatformError;
use wardline_policy::manifest::WorkspaceMode;
use wardline_policy::{
    evaluate_action_explained, CompiledPolicy, ExecContext, SessionPhase, SessionState,
};
use wardline_sandbox::{
    engine_identity, probe_capabilities, select_backend_for_tier_configured, EngineStatus,
    L2RuntimeConfig, SandboxInitError, SpawnConfig,
};
use wardline_vault::{SecretBytes, StreamingScrubber, VaultStore};
use zeroize::{Zeroize, Zeroizing};

#[cfg(windows)]
use crate::file_broker::canonicalize_existing_path_no_follow;
use crate::file_broker::{
    broker_read, broker_write_with_provenance, check_denied_prefixes,
    is_path_within_policy_or_base, BrokerError,
};
use crate::pe_och::{ActiveEscrow, OpaqueHandleRegistry};
use crate::protocol::{
    compute_request_pop_digest, CapabilityLearnPayload, EscrowBeginPayload, EscrowCommitPayload,
    EscrowRollbackPayload, EscrowStatusPayload, FileReadPayload, FileWritePayload, GuardRequest,
    GuardResponse, HealthPayload, OpaqueInspectPayload, OpaqueMintPayload, PolicyReloadPayload,
    ProvenanceStatusPayload, RunToolPayload, SessionAdvancePhasePayload,
};
use crate::reload::{PolicyReloader, ReloadOutcome};

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn quote_win32_cmdline(exe: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_win32_arg(exe));
    for arg in args {
        parts.push(quote_win32_arg(arg));
    }
    parts.join(" ")
}

fn canonicalize_if_exists(path: PathBuf) -> Result<PathBuf, String> {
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

fn resolve_working_dir(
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

fn resolve_executable_with_origin(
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

struct SessionWorkspaceCopy {
    dir: PathBuf,
}

impl SessionWorkspaceCopy {
    fn create_from(src: &Path) -> std::io::Result<Self> {
        let dst = std::env::temp_dir().join(format!(
            "wardline_sess_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dst)?;
        if src.is_dir() {
            copy_dir_no_symlinks(src, &dst)?;
        }
        Ok(Self { dir: dst })
    }
}

impl Drop for SessionWorkspaceCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn copy_dir_no_symlinks(src: &Path, dst: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".wardline" || name == ".git" || name == "target" {
            continue;
        }
        let s_path = entry.path();
        let meta = std::fs::symlink_metadata(&s_path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let d_path = dst.join(name);
        if meta.is_dir() {
            std::fs::create_dir_all(&d_path)?;
            copy_dir_no_symlinks(&s_path, &d_path)?;
        } else if meta.is_file() {
            std::fs::copy(&s_path, &d_path)?;
        }
    }
    Ok(())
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

fn is_trusted_system_exec_path(candidate: &str) -> bool {
    #[cfg(windows)]
    let roots: Vec<String> = {
        let mut r = vec![std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string())];
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Ok(val) = std::env::var(var) {
                if !val.trim().is_empty() {
                    r.push(val);
                }
            }
        }
        r
    };
    #[cfg(unix)]
    let roots: Vec<String> = {
        let mut r = vec![
            "/usr/bin".to_string(),
            "/bin".to_string(),
            "/usr/sbin".to_string(),
            "/sbin".to_string(),
            "/usr/lib".to_string(),
            "/usr/libexec".to_string(),
            "/usr/local/bin".to_string(),
            "/usr/local/libexec".to_string(),
        ];
        if cfg!(target_os = "macos") {
            r.push("/opt/homebrew/bin".to_string());
            r.push("/opt/homebrew/Cellar".to_string());
        }
        r
    };

    for raw in roots {
        let pb = PathBuf::from(&raw);
        let norm = normalize_host_lexical_path(&raw).ok();
        let canon = canonicalize_if_exists(pb)
            .ok()
            .and_then(|p| normalize_host_lexical_path(&p.to_string_lossy()).ok());
        if norm
            .as_deref()
            .is_some_and(|r| is_host_prefix_match(candidate, r))
            || canon
                .as_deref()
                .is_some_and(|r| is_host_prefix_match(candidate, r))
        {
            return true;
        }
    }
    false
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
        | GuardRequest::PolicyReload { .. } => Ok(()),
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
    cfg: GuardRuntimeConfig,
    session_id: String,
    session_counter: u64,
    provenance: ProvenanceLabel,
    opaque_registry: OpaqueHandleRegistry,
    active_escrow: Option<ActiveEscrow>,
    reloader: Option<PolicyReloader>,
    deny_all_lockdown: bool,
    cedar: Option<wardline_policy::CedarEvaluator>,
    require_holder_pop: bool,
    seen_pop_nonces: HashMap<(Uuid, [u8; 16]), u64>,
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

    /// Checks the configured policy file for changes and applies a fail-closed reload.
    /// Monotonic session phase (`SessionState`) is NEVER reset backwards across reload.
    pub fn maybe_reload_policy(&mut self, force: bool) -> PolicyReloadPayload {
        let (outcome, current_digest) = match self.reloader.as_mut() {
            Some(reloader) => {
                let outcome = reloader.check_and_reload(force);
                let digest = reloader.current_digest_hex();
                (outcome, digest)
            }
            None => {
                return PolicyReloadPayload {
                    outcome: "no_reloader".into(),
                    old_digest_hex: None,
                    new_digest_hex: None,
                    policy_name: Some(self.cfg.policy.manifest.name.clone()),
                    detail: Some("policy hot-reload is not attached to this guard instance".into()),
                };
            }
        };
        match outcome {
            ReloadOutcome::Unchanged => PolicyReloadPayload {
                outcome: "unchanged".into(),
                old_digest_hex: Some(current_digest.clone()),
                new_digest_hex: Some(current_digest),
                policy_name: Some(self.cfg.policy.manifest.name.clone()),
                detail: None,
            },
            ReloadOutcome::Reloaded {
                old_digest_hex,
                new_digest_hex,
                policy,
            } => {
                let policy_name = policy.manifest.name.clone();
                self.cfg.policy = *policy;
                self.deny_all_lockdown = false;
                self.log_event(AuditEvent::PolicyReloaded {
                    old_digest_hex: old_digest_hex.clone(),
                    new_digest_hex: new_digest_hex.clone(),
                });
                PolicyReloadPayload {
                    outcome: "reloaded".into(),
                    old_digest_hex: Some(old_digest_hex),
                    new_digest_hex: Some(new_digest_hex),
                    policy_name: Some(policy_name),
                    detail: None,
                }
            }
            ReloadOutcome::Rejected { reason } => {
                self.log_event(AuditEvent::PolicyReloadRejected {
                    reason: reason.clone(),
                });
                PolicyReloadPayload {
                    outcome: "rejected".into(),
                    old_digest_hex: Some(current_digest),
                    new_digest_hex: None,
                    policy_name: Some(self.cfg.policy.manifest.name.clone()),
                    detail: Some(reason),
                }
            }
            ReloadOutcome::Failed {
                reason,
                enter_deny_all,
            } => {
                if enter_deny_all {
                    self.deny_all_lockdown = true;
                }
                self.log_event(AuditEvent::PolicyReloadFailed {
                    reason: reason.clone(),
                });
                PolicyReloadPayload {
                    outcome: "failed".into(),
                    old_digest_hex: Some(current_digest),
                    new_digest_hex: None,
                    policy_name: Some(self.cfg.policy.manifest.name.clone()),
                    detail: Some(reason),
                }
            }
        }
    }

    fn check_cedar_abac(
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

    fn is_tainted(&self, policy: &CompiledPolicy) -> bool {
        policy.manifest.provenance.enabled && self.provenance.integrity == IntegrityLevel::Untrusted
    }

    fn provenance_digest_if_enabled(&self, policy: &CompiledPolicy) -> Option<String> {
        policy
            .manifest
            .provenance
            .enabled
            .then(|| self.provenance.digest_hex())
    }

    fn ratchet_provenance(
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

    fn remap_path_into_escrow(&self, raw_path: &str, shadow_dir: &Path) -> String {
        let p = Path::new(raw_path);
        if !p.is_absolute() {
            return raw_path.to_string();
        }
        let Ok(raw_norm) = normalize_host_lexical_path(raw_path) else {
            return raw_path.to_string();
        };
        let mut bases = Vec::new();
        if let Ok(b) = normalize_host_lexical_path(&self.cfg.base_dir.to_string_lossy()) {
            bases.push(b);
        }
        if let Ok(cb) = canonicalize_if_exists(self.cfg.base_dir.clone()) {
            if let Ok(cb_norm) = normalize_host_lexical_path(&cb.to_string_lossy()) {
                if !bases.contains(&cb_norm) {
                    bases.push(cb_norm);
                }
            }
        }
        for base in bases {
            if is_host_prefix_match(&raw_norm, &base) {
                let base_trimmed = base.trim_end_matches(['\\', '/']);
                let suffix = raw_norm
                    .get(base_trimmed.len()..)
                    .unwrap_or("")
                    .trim_start_matches(['\\', '/']);
                let remapped = if suffix.is_empty() {
                    shadow_dir.to_path_buf()
                } else {
                    shadow_dir.join(suffix)
                };
                return normalize_host_lexical_path(&remapped.to_string_lossy())
                    .unwrap_or_else(|_| remapped.to_string_lossy().into_owned());
            }
        }
        raw_path.to_string()
    }

    fn remap_policy_into_escrow(
        &self,
        policy: &CompiledPolicy,
        shadow_dir: &Path,
    ) -> CompiledPolicy {
        let mut out = policy.clone();
        let shadow_norm = normalize_host_lexical_path(&shadow_dir.to_string_lossy())
            .unwrap_or_else(|_| shadow_dir.to_string_lossy().into_owned());
        for root in &mut out.read_roots {
            *root = self.remap_path_into_escrow(root, shadow_dir);
        }
        out.write_roots = out
            .write_roots
            .into_iter()
            .filter_map(|root| {
                let remapped = self.remap_path_into_escrow(&root, shadow_dir);
                let p = Path::new(&remapped);
                if !p.is_absolute() || is_host_prefix_match(&remapped, &shadow_norm) {
                    Some(remapped)
                } else {
                    None
                }
            })
            .collect();
        let mut extra_forbid = Vec::new();
        for forbidden in &out.manifest.operator_forbid.paths {
            let remapped = self.remap_path_into_escrow(forbidden, shadow_dir);
            if remapped != *forbidden {
                extra_forbid.push(remapped);
            }
        }
        out.manifest.operator_forbid.paths.extend(extra_forbid);
        let mut extra_denied = Vec::new();
        for denied in &out.denied_prefixes_raw_lc {
            let remapped = self.remap_path_into_escrow(denied, shadow_dir);
            let remapped_lc = remapped.to_ascii_lowercase();
            if remapped_lc != *denied {
                extra_denied.push(remapped_lc);
            }
        }
        out.denied_prefixes_raw_lc.extend(extra_denied);
        out
    }

    fn open_escrow(&mut self, label: Option<String>) -> Result<EscrowBeginPayload, GuardResponse> {
        if self.active_escrow.is_some() {
            return Err(GuardResponse::Error {
                code: "escrow_already_active".into(),
                message: "an escrow transaction is already active; commit or rollback first".into(),
            });
        }
        let shadow = match ShadowWorkspace::create(&self.cfg.base_dir) {
            Ok(s) => s,
            Err(PlatformError::ReparseBlocked(r)) => {
                return Err(GuardResponse::denied(r, None));
            }
            Err(e) => {
                return Err(GuardResponse::Error {
                    code: "escrow_begin_error".into(),
                    message: e.to_string(),
                });
            }
        };
        let tx_id = Uuid::new_v4().to_string();
        let strategy = shadow.strategy();
        let shadow_dir_str = shadow.shadow_dir().to_string_lossy().into_owned();
        self.active_escrow = Some(ActiveEscrow {
            tx_id: tx_id.clone(),
            label: label.clone(),
            shadow,
        });
        self.log_event(AuditEvent::EscrowStarted {
            session_id: self.session_id.clone(),
            tx_id: tx_id.clone(),
            strategy: format!("{strategy:?}"),
        });
        Ok(EscrowBeginPayload {
            tx_id,
            strategy,
            shadow_dir: shadow_dir_str,
            label,
        })
    }

    pub fn set_isolation_override(&mut self, isolation: IsolationLevel) {
        self.cfg.policy.manifest.execution.isolation = isolation;
    }

    fn log_event(&self, event: AuditEvent) {
        if let Some(ref wal) = self.cfg.wal {
            if let Err(e) = wal.append(unix_now_ms(), event) {
                eprintln!("wardline-guard: WAL append failed: {e}");
            }
        }
    }

    /// Writes and fsyncs an `ActionIntent` frame BEFORE any OS, filesystem, or network side effect.
    /// Fails closed if the WAL is frozen/tainted or encounters an I/O error.
    fn record_intent(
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
    fn record_outcome(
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

    fn scrub_output(&self, raw: &[u8]) -> String {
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
        }))
    }

    fn build_child_env(&self, overrides: &[(String, String)]) -> Vec<(String, String)> {
        let exec = &self.cfg.policy.manifest.execution;
        let mut pairs = Vec::new();
        for key in &exec.allowed_env {
            if let Some((_, val)) = overrides.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
                pairs.push((key.clone(), val.clone()));
            } else if let Ok(host_val) = std::env::var(key) {
                pairs.push((key.clone(), host_val));
            }
        }
        if exec.inherit_env {
            for (k, v) in std::env::vars() {
                if !pairs.iter().any(|(ek, _)| ek.eq_ignore_ascii_case(&k)) {
                    pairs.push((k, v));
                }
            }
        }
        pairs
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
            | GuardRequest::PolicyReload { cert_chain } => {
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
            GuardRequest::OpaqueInspect { handle } => {
                match self.opaque_registry.inspect(&handle, unix_now_secs()) {
                    Ok(meta) => {
                        let payload = OpaqueInspectPayload {
                            handle: meta.handle,
                            byte_len: meta.byte_len,
                            label: meta.label,
                            allowed_hosts: meta.allowed_hosts,
                            allow_fs_write: meta.allow_fs_write,
                            expires_at_secs: meta.expires_at_secs,
                        };
                        GuardResponse::Ok {
                            payload: serde_json::to_value(payload).unwrap_or_default(),
                        }
                    }
                    Err(reason) => {
                        self.log_event(AuditEvent::ProvenanceViolation {
                            session_id: self.session_id.clone(),
                            action: format!("opaque_inspect:{handle}"),
                            reason: reason.clone(),
                        });
                        GuardResponse::denied(reason, None)
                    }
                }
            }
            GuardRequest::EscrowBegin { label, .. } => {
                self.handle_escrow_begin(label, verified_cert.as_ref())
            }
            GuardRequest::EscrowStatus => self.handle_escrow_status(),
            GuardRequest::EscrowCommit {
                approval_ticket_id, ..
            } => self.handle_escrow_commit(approval_ticket_id, verified_cert.as_ref()),
            GuardRequest::EscrowRollback { .. } => self.handle_escrow_rollback(),
            GuardRequest::PolicyReload { .. } => {
                let payload = self.maybe_reload_policy(true);
                if payload.outcome == "rejected" || payload.outcome == "failed" {
                    GuardResponse::denied(
                        payload
                            .detail
                            .clone()
                            .unwrap_or_else(|| format!("policy reload {}", payload.outcome)),
                        Some("Check TOML syntax and ensure [operator_forbid] entries are not weakened.".into()),
                    )
                } else {
                    GuardResponse::Ok {
                        payload: serde_json::to_value(payload).unwrap_or_default(),
                    }
                }
            }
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

    fn handle_session_advance_phase(&mut self, target_phase: SessionPhase) -> GuardResponse {
        let prev = self.current_session_phase();
        if let Some(ref mut state) = self.cfg.session_state {
            if let Err(err) = state.transition(target_phase) {
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: "session_advance_phase".into(),
                    reason: err.clone(),
                });
                return GuardResponse::denied(
                    err,
                    Some("Session phase transitions are strictly one-way (setup -> run).".into()),
                );
            }
        } else if target_phase == SessionPhase::Setup {
            let err = "cannot transition session backwards from Run to Setup phase".to_string();
            self.log_event(AuditEvent::ProvenanceViolation {
                session_id: self.session_id.clone(),
                action: "session_advance_phase".into(),
                reason: err.clone(),
            });
            return GuardResponse::denied(
                err,
                Some("Session phase transitions are strictly one-way (setup -> run).".into()),
            );
        }

        if prev != target_phase {
            let from_phase = match prev {
                SessionPhase::Setup => "setup",
                SessionPhase::Run => "run",
            };
            let to_phase = match target_phase {
                SessionPhase::Setup => "setup",
                SessionPhase::Run => "run",
            };
            self.log_event(AuditEvent::SessionPhaseChanged {
                session_id: self.session_id.clone(),
                from_phase: from_phase.into(),
                to_phase: to_phase.into(),
            });
        }
        let payload = SessionAdvancePhasePayload {
            previous_phase: prev,
            current_phase: target_phase,
        };
        GuardResponse::Ok {
            payload: serde_json::to_value(payload).unwrap_or_default(),
        }
    }

    fn handle_opaque_mint(
        &mut self,
        content_b64: String,
        allowed_hosts: Vec<String>,
        allow_fs_write: bool,
        ttl_secs: Option<u64>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let bytes = match B64.decode(&content_b64) {
            Ok(b) => b,
            Err(e) => {
                return GuardResponse::Error {
                    code: "invalid_base64".into(),
                    message: e.to_string(),
                }
            }
        };
        let digest = compute_argv_digest_hex("opaque_mint", &allowed_hosts);
        let action_id =
            match self.record_intent("opaque_mint", &digest, "host_broker", verified_cert) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
        let mut label = ProvenanceLabel::new_trusted();
        label.integrity = self.provenance.integrity;
        label.confidentiality = ConfidentialityLevel::VaultSecret;
        label.record_source("opaque_mint");

        match self.opaque_registry.mint(
            bytes,
            label,
            allowed_hosts,
            allow_fs_write,
            unix_now_secs(),
            ttl_secs,
        ) {
            Ok(meta) => {
                self.log_event(AuditEvent::OpaqueHandleMinted {
                    session_id: self.session_id.clone(),
                    handle_id: meta.handle.clone(),
                    confidentiality: meta.label.confidentiality.as_str().to_string(),
                    byte_len: meta.byte_len as u64,
                });
                self.record_outcome(
                    action_id,
                    "opaque_mint",
                    "allow",
                    "opaque handle minted",
                    Some(0),
                    Some("provenance.opaque_mint"),
                    verified_cert,
                );
                let payload = OpaqueMintPayload {
                    handle: meta.handle,
                    byte_len: meta.byte_len,
                    label: meta.label,
                    allowed_hosts: meta.allowed_hosts,
                    allow_fs_write: meta.allow_fs_write,
                    expires_at_secs: meta.expires_at_secs,
                };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(msg) => {
                self.record_outcome(
                    action_id,
                    "opaque_mint",
                    "error",
                    &msg,
                    None,
                    Some("provenance.opaque_mint_error"),
                    verified_cert,
                );
                GuardResponse::Error {
                    code: "opaque_mint_error".into(),
                    message: msg,
                }
            }
        }
    }

    fn handle_escrow_begin(
        &mut self,
        label: Option<String>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let label_arg = label.clone().unwrap_or_default();
        let digest = compute_argv_digest_hex("escrow_begin", std::slice::from_ref(&label_arg));
        let action_id =
            match self.record_intent("escrow_begin", &digest, "cow_escrow", verified_cert) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
        match self.open_escrow(label) {
            Ok(payload) => {
                self.record_outcome(
                    action_id,
                    "escrow_begin",
                    "allow",
                    "escrow shadow workspace opened",
                    Some(0),
                    Some("escrow.begin_allow"),
                    verified_cert,
                );
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(resp) => {
                match &resp {
                    GuardResponse::Denied { reason, .. } => self.record_outcome(
                        action_id,
                        "escrow_begin",
                        "deny",
                        reason,
                        None,
                        Some("filesystem.reparse_blocked"),
                        verified_cert,
                    ),
                    GuardResponse::Error { message, .. } => self.record_outcome(
                        action_id,
                        "escrow_begin",
                        "error",
                        message,
                        None,
                        Some("escrow.begin_error"),
                        verified_cert,
                    ),
                    _ => {}
                }
                resp
            }
        }
    }

    fn handle_escrow_status(&self) -> GuardResponse {
        let Some(ref escrow) = self.active_escrow else {
            let payload = EscrowStatusPayload {
                active: false,
                tx_id: None,
                strategy: None,
                label: None,
                diff: None,
            };
            return GuardResponse::Ok {
                payload: serde_json::to_value(payload).unwrap_or_default(),
            };
        };
        match escrow.shadow.diff() {
            Ok(diff) => {
                let payload = EscrowStatusPayload {
                    active: true,
                    tx_id: Some(escrow.tx_id.clone()),
                    strategy: Some(escrow.shadow.strategy()),
                    label: escrow.label.clone(),
                    diff: Some(diff),
                };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(PlatformError::ReparseBlocked(r)) => GuardResponse::denied(r, None),
            Err(e) => GuardResponse::Error {
                code: "escrow_diff_error".into(),
                message: e.to_string(),
            },
        }
    }

    fn handle_escrow_rollback(&mut self) -> GuardResponse {
        let Some(escrow) = self.active_escrow.take() else {
            return GuardResponse::Error {
                code: "no_active_escrow".into(),
                message: "no active escrow transaction to roll back".into(),
            };
        };
        let tx_id = escrow.tx_id.clone();
        match escrow.shadow.rollback() {
            Ok(()) => {
                self.log_event(AuditEvent::EscrowRolledBack {
                    session_id: self.session_id.clone(),
                    tx_id: tx_id.clone(),
                    reason: "explicit rollback".into(),
                });
                let payload = EscrowRollbackPayload {
                    tx_id,
                    rolled_back: true,
                };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(e) => GuardResponse::Error {
                code: "escrow_rollback_error".into(),
                message: e.to_string(),
            },
        }
    }

    fn handle_escrow_commit(
        &mut self,
        approval_ticket_id: Option<Uuid>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let Some(ref escrow_ref) = self.active_escrow else {
            return GuardResponse::Error {
                code: "no_active_escrow".into(),
                message: "no active escrow transaction to commit".into(),
            };
        };
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        let tx_id = escrow_ref.tx_id.clone();
        let act = format!("escrow_commit:{tx_id}");
        let digest = compute_argv_digest_hex("escrow_commit", std::slice::from_ref(&tx_id));
        let action_id = match self.record_intent(&act, &digest, "cow_escrow", verified_cert) {
            Ok(id) => id,
            Err(resp) => return resp,
        };

        let policy = self.effective_policy();
        if self.is_tainted(&policy) && policy.manifest.provenance.deny_mutating_when_tainted {
            let reason = "escrow_commit denied while session provenance is untrusted".to_string();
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

        let diff = match self
            .active_escrow
            .as_ref()
            .expect("escrow present")
            .shadow
            .diff()
        {
            Ok(d) => d,
            Err(PlatformError::ReparseBlocked(r)) => {
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: act.clone(),
                    reason: r.clone(),
                });
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &r,
                    None,
                    Some("filesystem.reparse_blocked"),
                    verified_cert,
                );
                return GuardResponse::denied(r, None);
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    &msg,
                    None,
                    Some("escrow.diff_error"),
                    verified_cert,
                );
                return GuardResponse::Error {
                    code: "escrow_diff_error".into(),
                    message: msg,
                };
            }
        };

        // Re-validate every diff path against host policy, denied prefixes, operator_forbid, and reparse points.
        let write_roots: Vec<String> = policy
            .write_roots
            .iter()
            .flat_map(|raw| {
                let p = Path::new(raw);
                let joined = if p.is_absolute() {
                    p.to_path_buf()
                } else if raw == "." {
                    self.cfg.base_dir.clone()
                } else {
                    self.cfg.base_dir.join(p)
                };
                let mut out = Vec::new();
                if let Ok(lex) = normalize_host_lexical_path(&joined.to_string_lossy()) {
                    out.push(lex);
                }
                if let Ok(canon) = canonicalize_if_exists(joined) {
                    if let Ok(cn) = normalize_host_lexical_path(&canon.to_string_lossy()) {
                        if !out.contains(&cn) {
                            out.push(cn);
                        }
                    }
                }
                out
            })
            .collect();

        let shadow_root = self
            .active_escrow
            .as_ref()
            .expect("escrow present")
            .shadow
            .shadow_dir()
            .to_path_buf();

        for entry in diff
            .added
            .iter()
            .chain(diff.modified.iter())
            .chain(diff.deleted.iter())
        {
            if let Err(e) = validate_safe_host_path(&entry.rel_path) {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &msg,
                    None,
                    Some("filesystem.write_deny"),
                    verified_cert,
                );
                return GuardResponse::denied(msg, None);
            }
            let host_path = self.cfg.base_dir.join(&entry.rel_path);
            let host_norm = match normalize_host_lexical_path(&host_path.to_string_lossy()) {
                Ok(n) => n,
                Err(e) => {
                    let msg = e.to_string();
                    self.record_outcome(
                        action_id,
                        &act,
                        "deny",
                        &msg,
                        None,
                        Some("filesystem.write_deny"),
                        verified_cert,
                    );
                    return GuardResponse::denied(msg, None);
                }
            };
            for forbidden in &policy.manifest.operator_forbid.paths {
                let f_norm =
                    normalize_host_lexical_path(forbidden).unwrap_or_else(|_| forbidden.clone());
                if is_host_prefix_match(&host_norm, &f_norm) {
                    let msg = format!(
                        "escrow commit blocked by operator_forbid path '{forbidden}' on '{}'",
                        entry.rel_path
                    );
                    self.record_outcome(
                        action_id,
                        &act,
                        "deny",
                        &msg,
                        None,
                        Some("operator_forbid.paths"),
                        verified_cert,
                    );
                    return GuardResponse::denied(msg, None);
                }
            }
            if let Err(e) = check_denied_prefixes(&policy, &self.cfg.base_dir, &host_norm) {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &msg,
                    None,
                    Some("filesystem.denied_prefixes"),
                    verified_cert,
                );
                return GuardResponse::denied(msg, None);
            }
            if !write_roots
                .iter()
                .any(|root| is_host_prefix_match(&host_norm, root))
            {
                let msg = format!(
                    "escrow diff entry '{}' falls outside authorized [filesystem].workspace_write",
                    entry.rel_path
                );
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &msg,
                    None,
                    Some("filesystem.write_deny"),
                    verified_cert,
                );
                return GuardResponse::denied(msg, None);
            }
            let shadow_entry = shadow_root.join(&entry.rel_path);
            if let Err(e) = verify_no_reparse_from_root(&shadow_root, &shadow_entry) {
                let msg = e.to_string();
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: act.clone(),
                    reason: msg.clone(),
                });
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &msg,
                    None,
                    Some("filesystem.reparse_blocked"),
                    verified_cert,
                );
                return GuardResponse::denied(msg, None);
            }
            if let Err(e) = verify_no_reparse_from_root(&self.cfg.base_dir, &host_path) {
                let msg = e.to_string();
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: act.clone(),
                    reason: msg.clone(),
                });
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &msg,
                    None,
                    Some("filesystem.reparse_blocked"),
                    verified_cert,
                );
                return GuardResponse::denied(msg, None);
            }
        }

        let tainted_approval =
            self.is_tainted(&policy) && policy.manifest.provenance.require_approval_when_tainted;
        let commit_approval = policy.manifest.provenance.require_approval_on_escrow_commit;
        if tainted_approval || commit_approval {
            let approval_rule = if tainted_approval {
                "provenance.tainted"
            } else {
                "approvals.escrow_commit"
            };
            let Some(ref store) = self.cfg.approvals else {
                let msg =
                    "escrow_commit requires approval without active ApprovalStore".to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &msg,
                    None,
                    Some(approval_rule),
                    verified_cert,
                );
                return GuardResponse::denied(msg, None);
            };
            let scope_key = if tainted_approval {
                format!("taint:escrow_commit:{tx_id}")
            } else {
                format!("escrow_commit:{tx_id}")
            };
            let reason = if tainted_approval {
                "session tainted by untrusted provenance; explicit approval required to commit escrow".to_string()
            } else {
                "policy requires explicit approval on escrow commit".to_string()
            };
            let synthetic_action = ActionRequest::FsWrite {
                path: format!("escrow://{tx_id}"),
            };
            let mut binding = Vec::with_capacity(128);
            binding.extend_from_slice(diff.diff_digest_hex.as_bytes());
            if let Some(ref prov) = self.provenance_digest_if_enabled(&policy) {
                binding.push(0);
                binding.extend_from_slice(prov.as_bytes());
            }
            let approval_digest = match compute_bound_action_digest(
                &synthetic_action,
                &policy.manifest.name,
                &scope_key,
                &binding,
            ) {
                Ok(d) => d,
                Err(e) => {
                    return GuardResponse::Error {
                        code: "digest_error".into(),
                        message: e.to_string(),
                    }
                }
            };
            if let Some(tid) = approval_ticket_id {
                if let Err(e) = store.consume(tid, approval_digest, unix_now_secs()) {
                    let msg = format!("approval verification failed: {e}");
                    self.record_outcome(
                        action_id,
                        &act,
                        "deny",
                        &msg,
                        None,
                        Some("approvals.invalid_ticket"),
                        verified_cert,
                    );
                    return GuardResponse::denied(msg, None);
                }
            } else {
                match store.submit_request(
                    approval_digest,
                    &scope_key,
                    &reason,
                    unix_now_secs(),
                    policy.manifest.approvals.default_ttl_secs,
                ) {
                    Ok(ticket) => {
                        self.record_outcome(
                            action_id,
                            &act,
                            "require_approval",
                            &reason,
                            None,
                            Some(approval_rule),
                            verified_cert,
                        );
                        self.log_event(AuditEvent::PolicyDecision {
                            action: act,
                            decision: "require_approval".into(),
                            reason: reason.clone(),
                            rule_id: Some(approval_rule.to_string()),
                            cert_id,
                        });
                        return GuardResponse::ApprovalRequired {
                            ticket_id: ticket.ticket_id,
                            action_digest_hex: ticket.action_digest_hex,
                            scope_key,
                            reason,
                        };
                    }
                    Err(e) => {
                        return GuardResponse::Error {
                            code: "approval_store_error".into(),
                            message: e.to_string(),
                        }
                    }
                }
            }
        }

        let escrow = self.active_escrow.take().expect("escrow present");
        match escrow.shadow.commit() {
            Ok(report) => {
                let files_changed = (report.files_written + report.files_deleted) as u64;
                self.log_event(AuditEvent::EscrowCommitted {
                    session_id: self.session_id.clone(),
                    tx_id: tx_id.clone(),
                    files_changed,
                    diff_digest_hex: report.diff_digest_hex.clone(),
                });
                self.record_outcome(
                    action_id,
                    &act,
                    "allow",
                    "escrow committed atomically",
                    Some(0),
                    Some("escrow.commit_allow"),
                    verified_cert,
                );
                let payload = EscrowCommitPayload { tx_id, report };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(PlatformError::ReparseBlocked(r)) => {
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: act.clone(),
                    reason: r.clone(),
                });
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &r,
                    None,
                    Some("filesystem.reparse_blocked"),
                    verified_cert,
                );
                GuardResponse::denied(r, None)
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    &msg,
                    None,
                    Some("escrow.commit_error"),
                    verified_cert,
                );
                GuardResponse::Error {
                    code: "escrow_commit_error".into(),
                    message: msg,
                }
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

        match broker_write_with_provenance(
            &eff_policy,
            &eff_base_dir,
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

    fn deny_exec(
        &self,
        executable: &str,
        reason: String,
        rule_id: Option<&str>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> (GuardResponse, Option<String>) {
        self.log_event(AuditEvent::PolicyDecision {
            action: format!("exec:{executable}"),
            decision: "deny".into(),
            reason: reason.clone(),
            rule_id: rule_id.map(ToOwned::to_owned),
            cert_id: verified_cert.map(|c| c.leaf_cert_id.to_string()),
        });
        (
            GuardResponse::denied(
                reason,
                Some(format!(
                    "Inspect policy via 'wardline policy show' or allow '{executable}' only if explicitly trusted."
                )),
            ),
            rule_id.map(ToOwned::to_owned),
        )
    }

    fn handle_run_tool(
        &mut self,
        executable: String,
        args: Vec<String>,
        working_dir: Option<String>,
        env_overrides: Vec<(String, String)>,
        verified_cert: Option<&VerifiedCertInfo>,
        approval_ticket_id: Option<Uuid>,
    ) -> GuardResponse {
        let intent_act = format!("exec:{executable}");
        let argv_digest = compute_argv_digest_hex(&executable, &args);
        let eff_iso = self
            .effective_policy()
            .manifest
            .execution
            .isolation
            .as_str();
        let action_id = match self.record_intent(&intent_act, &argv_digest, eff_iso, verified_cert)
        {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let (resp, matched_rule) = self.handle_run_tool_inner(
            executable,
            args,
            working_dir,
            env_overrides,
            verified_cert,
            approval_ticket_id,
        );
        match &resp {
            GuardResponse::Ok { payload } => {
                let code = payload
                    .get("exit_code")
                    .and_then(|v| v.as_u64())
                    .and_then(|c| u32::try_from(c).ok());
                self.record_outcome(
                    action_id,
                    &intent_act,
                    "allow",
                    "sandbox execution finished",
                    code,
                    matched_rule.as_deref(),
                    verified_cert,
                );
            }
            GuardResponse::Denied { reason, .. } => {
                self.record_outcome(
                    action_id,
                    &intent_act,
                    "deny",
                    reason,
                    None,
                    matched_rule.as_deref(),
                    verified_cert,
                );
            }
            GuardResponse::ApprovalRequired { reason, .. } => {
                self.record_outcome(
                    action_id,
                    &intent_act,
                    "require_approval",
                    reason,
                    None,
                    matched_rule.as_deref(),
                    verified_cert,
                );
            }
            GuardResponse::Error { code, message } => {
                self.record_outcome(
                    action_id,
                    &intent_act,
                    "error",
                    &format!("{code}: {message}"),
                    None,
                    matched_rule.as_deref(),
                    verified_cert,
                );
            }
        }
        resp
    }

    fn handle_run_tool_inner(
        &mut self,
        executable: String,
        args: Vec<String>,
        working_dir: Option<String>,
        env_overrides: Vec<(String, String)>,
        verified_cert: Option<&VerifiedCertInfo>,
        approval_ticket_id: Option<Uuid>,
    ) -> (GuardResponse, Option<String>) {
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        if executable.contains(['\0', '\r', '\n'])
            || args.iter().any(|a| a.contains(['\0', '\r', '\n']))
        {
            return self.deny_exec(
                &executable,
                "control characters rejected in executable or args".into(),
                Some("execution.control_chars"),
                verified_cert,
            );
        }
        if env_overrides.iter().any(|(k, v)| {
            k.is_empty()
                || k.contains(['\0', '=', '\r', '\n'])
                || v.contains(['\0', '\r', '\n'])
                || k.eq_ignore_ascii_case("PATH")
                || k.eq_ignore_ascii_case("SystemRoot")
                || k.eq_ignore_ascii_case("WINDIR")
                || k.eq_ignore_ascii_case("LD_PRELOAD")
                || k.eq_ignore_ascii_case("LD_LIBRARY_PATH")
                || k.eq_ignore_ascii_case("LD_AUDIT")
                || k.eq_ignore_ascii_case("DYLD_INSERT_LIBRARIES")
                || k.eq_ignore_ascii_case("DYLD_LIBRARY_PATH")
                || k.eq_ignore_ascii_case("DYLD_FRAMEWORK_PATH")
                || k.eq_ignore_ascii_case("IFS")
                || k.eq_ignore_ascii_case("BASH_ENV")
                || k.eq_ignore_ascii_case("ENV")
        }) {
            return self.deny_exec(
                &executable,
                "invalid or protected system key in env_overrides".into(),
                Some("execution.env_override"),
                verified_cert,
            );
        }

        let raw_policy = self.effective_policy();
        let (eff_policy, eff_base_dir, eff_working_dir) =
            if let Some(ref escrow) = self.active_escrow {
                let sdir = canonicalize_if_exists(escrow.shadow.shadow_dir().to_path_buf())
                    .unwrap_or_else(|_| escrow.shadow.shadow_dir().to_path_buf());
                let remapped_wd = working_dir
                    .as_deref()
                    .map(|w| self.remap_path_into_escrow(w, &sdir));
                (
                    self.remap_policy_into_escrow(&raw_policy, &sdir),
                    sdir,
                    remapped_wd,
                )
            } else {
                (raw_policy, self.cfg.base_dir.clone(), working_dir)
            };

        let cwd = match resolve_working_dir(
            &eff_base_dir,
            eff_working_dir.as_deref(),
            &eff_policy.manifest.execution.working_dir,
        ) {
            Ok(p) => p,
            Err(reason) => {
                return self.deny_exec(
                    &executable,
                    reason,
                    Some("execution.working_dir"),
                    verified_cert,
                )
            }
        };
        if !cwd.is_dir() {
            return self.deny_exec(
                &executable,
                format!(
                    "working_dir '{}' is not an existing directory",
                    cwd.display()
                ),
                Some("execution.working_dir"),
                verified_cert,
            );
        }
        let cwd_str = match normalize_host_lexical_path(&cwd.to_string_lossy()) {
            Ok(s) => s,
            Err(e) => {
                return self.deny_exec(
                    &executable,
                    e.to_string(),
                    Some("execution.working_dir"),
                    verified_cert,
                )
            }
        };
        if let Err(e) = check_denied_prefixes(&eff_policy, &eff_base_dir, &cwd_str) {
            return self.deny_exec(
                &executable,
                e.to_string(),
                Some("filesystem.denied_prefixes"),
                verified_cert,
            );
        }
        if !is_path_within_policy_or_base(&eff_policy, &eff_base_dir, &cwd_str, true) {
            return self.deny_exec(
                &executable,
                format!("working_dir '{cwd_str}' outside authorized workspace roots"),
                Some("execution.working_dir"),
                verified_cert,
            );
        }

        let (resolved_exe, resolved_from_cwd) =
            match resolve_executable_with_origin(&executable, &cwd) {
                Ok(p) => p,
                Err(r) => {
                    return self.deny_exec(
                        &executable,
                        r,
                        Some("execution.allow_binaries"),
                        verified_cert,
                    )
                }
            };

        if !executable.contains(['\\', '/', ':'])
            && resolved_from_cwd
            && (resolved_exe.exists() || resolved_exe.symlink_metadata().is_ok())
        {
            return self.deny_exec(
                &executable,
                "bare executable resolved from working_dir is denied (use explicit path or PATH)"
                    .into(),
                Some("execution.workspace_binary"),
                verified_cert,
            );
        }

        let exe_str = match normalize_host_lexical_path(&resolved_exe.to_string_lossy()) {
            Ok(s) => s,
            Err(e) => {
                return self.deny_exec(
                    &executable,
                    e.to_string(),
                    Some("execution.allow_binaries"),
                    verified_cert,
                )
            }
        };
        if let Err(e) = check_denied_prefixes(&eff_policy, &eff_base_dir, &exe_str) {
            return self.deny_exec(
                &exe_str,
                e.to_string(),
                Some("filesystem.denied_prefixes"),
                verified_cert,
            );
        }
        if !eff_policy.manifest.execution.allow_workspace_binaries
            && !is_trusted_system_exec_path(&exe_str)
        {
            return self.deny_exec(
                &exe_str,
                format!(
                    "workspace-planted executable '{exe_str}' denied by default ([execution].allow_workspace_binaries = false)"
                ),
                Some("execution.workspace_binary"),
                verified_cert,
            );
        }
        if !is_path_within_policy_or_base(&eff_policy, &eff_base_dir, &exe_str, false)
            && !is_trusted_system_exec_path(&exe_str)
        {
            return self.deny_exec(
                &exe_str,
                format!(
                    "executable '{exe_str}' outside authorized workspace roots or system directories"
                ),
                Some("execution.workspace_binary"),
                verified_cert,
            );
        }

        let binary_info = inspect_binary_file(&resolved_exe).ok();
        let pe_class = binary_info
            .as_ref()
            .map(|b| b.to_pe_class())
            .unwrap_or(wardline_core::PeClass::NotPe);
        if binary_info
            .as_ref()
            .is_some_and(|b| b.format == BinaryFormat::ScriptOrRaw)
            && eff_policy.manifest.execution.deny_scripts
        {
            return self.deny_exec(
                &exe_str,
                "non-executable script or raw file execution denied".into(),
                Some("execution.deny_scripts"),
                verified_cert,
            );
        }

        let action = ActionRequest::ProcessExec {
            executable: exe_str.clone(),
            args: args.clone(),
        };
        let explained = evaluate_action_explained(
            &eff_policy,
            &action,
            Some(ExecContext {
                host_os: TargetOs::host(),
                host_arch: TargetArch::host(),
                pe_class,
                binary_info,
            }),
        );

        let mut matched_rule = explained.matched_rule;
        let mut decision = explained.decision;
        if matches!(decision, Decision::Allow | Decision::RequireApproval { .. }) {
            if let Err(reason) = self.check_cedar_abac(&eff_policy, &action) {
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("exec:{exe_str}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("cedar.abac".into()),
                    cert_id,
                });
                return (
                    GuardResponse::denied(reason, None),
                    Some("cedar.abac".to_string()),
                );
            }
        }
        if matches!(decision, Decision::Deny { .. }) {
            if let Decision::Deny { reason } = decision {
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("exec:{exe_str}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some(matched_rule.clone()),
                    cert_id,
                });
                return (
                    GuardResponse::denied(reason, explained.remediation),
                    Some(matched_rule),
                );
            }
        }

        if self.is_tainted(&eff_policy) {
            if eff_policy.manifest.provenance.deny_mutating_when_tainted {
                let reason = "mutating tool execution denied while session provenance is untrusted"
                    .to_string();
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: format!("exec:{exe_str}"),
                    reason: reason.clone(),
                });
                return self.deny_exec(&exe_str, reason, Some("provenance.tainted"), verified_cert);
            } else if eff_policy.manifest.provenance.require_approval_when_tainted
                && matches!(decision, Decision::Allow)
            {
                matched_rule = "provenance.tainted".to_string();
                decision = Decision::RequireApproval {
                    reason: "session tainted by untrusted provenance; explicit approval required for tool execution".into(),
                    scope_key: format!("taint:exec:{exe_str}"),
                };
            }
        }

        match decision {
            Decision::Allow => {}
            Decision::Deny { reason } => {
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("exec:{exe_str}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some(matched_rule.clone()),
                    cert_id,
                });
                return (
                    GuardResponse::denied(reason, explained.remediation),
                    Some(matched_rule),
                );
            }
            Decision::RequireApproval { reason, scope_key } => {
                let Some(ref store) = self.cfg.approvals else {
                    return self.deny_exec(
                        &exe_str,
                        "tool execution requires approval without active ApprovalStore".into(),
                        Some(&matched_rule),
                        verified_cert,
                    );
                };
                let prov_binding = self.provenance_digest_if_enabled(&eff_policy);
                let digest = match compute_bound_action_digest(
                    &action,
                    &eff_policy.manifest.name,
                    &scope_key,
                    prov_binding.as_deref().map(str::as_bytes).unwrap_or(b""),
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        return (
                            GuardResponse::Error {
                                code: "digest_error".into(),
                                message: e.to_string(),
                            },
                            Some(matched_rule),
                        )
                    }
                };
                if let Some(tid) = approval_ticket_id {
                    if let Err(e) = store.consume(tid, digest, unix_now_secs()) {
                        return self.deny_exec(
                            &exe_str,
                            format!("approval verification failed: {e}"),
                            Some("approvals.invalid_ticket"),
                            verified_cert,
                        );
                    }
                } else {
                    match store.submit_request(
                        digest,
                        &scope_key,
                        &reason,
                        unix_now_secs(),
                        eff_policy.manifest.approvals.default_ttl_secs,
                    ) {
                        Ok(ticket) => {
                            self.log_event(AuditEvent::PolicyDecision {
                                action: format!("exec:{exe_str}"),
                                decision: "require_approval".into(),
                                reason: reason.clone(),
                                rule_id: Some(matched_rule.clone()),
                                cert_id,
                            });
                            return (
                                GuardResponse::ApprovalRequired {
                                    ticket_id: ticket.ticket_id,
                                    action_digest_hex: ticket.action_digest_hex,
                                    scope_key,
                                    reason,
                                },
                                Some(matched_rule),
                            );
                        }
                        Err(e) => {
                            return (
                                GuardResponse::Error {
                                    code: "approval_store_error".into(),
                                    message: e.to_string(),
                                },
                                Some(matched_rule),
                            )
                        }
                    }
                }
            }
        }

        if !resolved_exe.is_file() {
            return (
                GuardResponse::Error {
                    code: "executable_not_found".into(),
                    message: format!("executable '{}' not found on disk", resolved_exe.display()),
                },
                Some(matched_rule),
            );
        }

        // Auto-open escrow if WorkspaceMode::Escrow is active and no explicit escrow is open yet.
        let mut active_policy = eff_policy;
        let mut active_base_dir = eff_base_dir;
        let mut active_cwd_str = cwd_str;
        if self.active_escrow.is_none()
            && active_policy.manifest.filesystem.workspace_mode == WorkspaceMode::Escrow
        {
            if let Err(resp) = self.open_escrow(Some("auto".into())) {
                return (resp, Some("escrow.begin_error".to_string()));
            }
            if let Some(ref escrow) = self.active_escrow {
                let sdir = canonicalize_if_exists(escrow.shadow.shadow_dir().to_path_buf())
                    .unwrap_or_else(|_| escrow.shadow.shadow_dir().to_path_buf());
                active_policy = self.remap_policy_into_escrow(&active_policy, &sdir);
                active_cwd_str = self.remap_path_into_escrow(&active_cwd_str, &sdir);
                active_base_dir = sdir;
            }
        }

        self.session_counter = self.session_counter.wrapping_add(1);
        let exec_cfg = &active_policy.manifest.execution;
        let arch_mode = active_policy.manifest.architecture.mode;

        let anchor = |raw: &str| -> String {
            let p = Path::new(raw);
            let joined = if p.is_absolute() {
                p.to_path_buf()
            } else if raw == "." {
                active_base_dir.clone()
            } else {
                active_base_dir.join(p)
            };
            normalize_host_lexical_path(&joined.to_string_lossy())
                .unwrap_or_else(|_| joined.to_string_lossy().into_owned())
        };

        let prefix_clean: String = active_policy
            .manifest
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .take(28)
            .collect();
        let container_name: String = format!(
            "wardline.{}.{}.{}",
            if prefix_clean.is_empty() {
                "policy"
            } else {
                prefix_clean.as_str()
            },
            std::process::id(),
            self.session_counter
        )
        .chars()
        .take(63)
        .collect();

        let mut full_argv = Vec::with_capacity(1 + args.len());
        full_argv.push(exe_str.clone());
        full_argv.extend(args.iter().cloned());

        #[cfg(windows)]
        let cmdline = quote_win32_cmdline(&exe_str, &args);
        #[cfg(unix)]
        let cmdline = {
            let _ = quote_win32_cmdline;
            full_argv.join("\0")
        };

        let _session_copy = if self.active_escrow.is_none()
            && active_policy.manifest.filesystem.workspace_mode == WorkspaceMode::SessionCopy
        {
            match SessionWorkspaceCopy::create_from(&self.cfg.base_dir) {
                Ok(sc) => Some(sc),
                Err(e) => {
                    return (
                        GuardResponse::Error {
                            code: "session_copy_error".into(),
                            message: format!("failed creating session-copy workspace: {e}"),
                        },
                        Some(matched_rule),
                    );
                }
            }
        } else {
            None
        };
        let effective_cwd = match &_session_copy {
            Some(sc) => normalize_host_lexical_path(&sc.dir.to_string_lossy())
                .unwrap_or_else(|_| sc.dir.to_string_lossy().into_owned()),
            None => active_cwd_str,
        };
        let rw_paths = match &_session_copy {
            Some(_) => vec![effective_cwd.clone()],
            None => active_policy
                .write_roots
                .iter()
                .map(|r| anchor(r))
                .collect(),
        };

        let spawn_cfg = SpawnConfig {
            executable: exe_str.clone(),
            cmdline,
            argv: Some(full_argv),
            working_dir: effective_cwd,
            env_pairs: self.build_child_env(&env_overrides),
            container_name,
            rw_paths,
            ro_paths: active_policy.read_roots.iter().map(|r| anchor(r)).collect(),
            isolation: exec_cfg.isolation,
            timeout_ms: exec_cfg.timeout_ms,
            max_memory_bytes: exec_cfg.max_memory_mb.saturating_mul(1024 * 1024),
            max_processes: exec_cfg.max_processes,
            cpu_rate_percent: exec_cfg.cpu_rate_percent,
            allow_prism_x64: arch_mode == ArchExecutionMode::AllowPrismX64,
            allow_arm64ec: matches!(
                arch_mode,
                ArchExecutionMode::AllowArm64Ec | ArchExecutionMode::AllowPrismX64
            ),
            enable_acg: exec_cfg.acg,
            enable_cet: exec_cfg.cet_shadow_stack,
            single_process_mode: exec_cfg.isolation >= IsolationLevel::L1_5,
            max_output_bytes: exec_cfg.max_output_bytes.max(1024),
            require_userns: !exec_cfg.allow_degraded_linux_l1_without_userns,
            ..SpawnConfig::default()
        };

        let caps = match probe_capabilities() {
            Ok(c) => c,
            Err(rc) => {
                return self.deny_exec(
                    &exe_str,
                    format!("sandbox capability probe failed cleanly (status={rc})"),
                    Some("sandbox.probe_failed"),
                    verified_cert,
                );
            }
        };
        let l2_cfg = if exec_cfg.l2_image_dir.is_some()
            || exec_cfg.l2_image_pubkey_hex.is_some()
            || exec_cfg.l2_vsock_port.is_some()
        {
            let image_pubkey = match exec_cfg.l2_image_pubkey_hex.as_deref() {
                Some(hex_str) => match crate::decode_hex_32(hex_str, "l2_image_pubkey_hex") {
                    Ok(pk) => Some(pk),
                    Err(e) => {
                        return self.deny_exec(
                            &exe_str,
                            format!("invalid [execution].l2_image_pubkey_hex: {e}"),
                            Some("sandbox.l2_config"),
                            verified_cert,
                        );
                    }
                },
                None => None,
            };
            Some(L2RuntimeConfig {
                image_dir: exec_cfg.l2_image_dir.as_deref().map(|raw| {
                    let p = Path::new(raw);
                    if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        self.cfg.base_dir.join(p)
                    }
                }),
                image_pubkey,
                vsock_port: exec_cfg.l2_vsock_port,
            })
        } else {
            None
        };
        let mut backend = match select_backend_for_tier_configured(
            exec_cfg.isolation,
            &caps,
            l2_cfg.as_ref(),
            exec_cfg.allow_degraded_linux_l1_without_userns,
        ) {
            Ok(b) => b,
            Err(e) => {
                return self.deny_exec(
                    &exe_str,
                    e.to_string(),
                    Some("sandbox.unavailable"),
                    verified_cert,
                )
            }
        };
        let out = match backend.execute(&spawn_cfg) {
            Ok(o) => {
                backend.teardown();
                o
            }
            Err(
                SandboxInitError::IsolationUnavailable { reason, .. }
                | SandboxInitError::ImageVerificationFailed(reason),
            ) => {
                backend.teardown();
                return self.deny_exec(
                    &exe_str,
                    reason,
                    Some("sandbox.unavailable"),
                    verified_cert,
                );
            }
            Err(e) => {
                backend.teardown();
                return self.deny_exec(
                    &exe_str,
                    e.to_string(),
                    Some("sandbox.unavailable"),
                    verified_cert,
                );
            }
        };
        let payload = RunToolPayload {
            status: out.status,
            win32_error: out.win32_error,
            exit_code: out.exit_code,
            timed_out: out.timed_out,
            oom_killed: out.oom_killed,
            emulation_detected: out.emulation_detected,
            acg_applied: out.acg_applied,
            pid: out.pid,
            peak_memory_bytes: out.peak_memory_bytes,
            cpu_time_us: out.cpu_time_us,
            stdout_utf8_lossy: self.scrub_output(&out.stdout),
            stderr_utf8_lossy: self.scrub_output(&out.stderr),
            detail: out.detail,
            stdout_truncated: out.stdout_truncated,
            stderr_truncated: out.stderr_truncated,
            effective_degraded: out.effective_degraded,
        };

        if matches!(
            out.status,
            EngineStatus::PeDisallowedArch
                | EngineStatus::PrismBlocked
                | EngineStatus::IsolationUnavailable
        ) {
            let deny_rule = if out.status == EngineStatus::IsolationUnavailable {
                "sandbox.isolation_unavailable"
            } else {
                "execution.arch_or_script_deny"
            };
            return self.deny_exec(&exe_str, payload.detail, Some(deny_rule), verified_cert);
        }
        if !matches!(
            out.status,
            EngineStatus::Ok | EngineStatus::TimeoutKilled | EngineStatus::MemoryLimit
        ) {
            return (
                GuardResponse::Error {
                    code: format!("sandbox_{:?}", out.status).to_ascii_lowercase(),
                    message: format!("{} (win32_error={})", payload.detail, payload.win32_error),
                },
                Some(matched_rule),
            );
        }

        let effective_isolation = if payload.effective_degraded {
            Some("L1_degraded(no_userns)".to_string())
        } else {
            Some(format!("{:?}", exec_cfg.isolation))
        };
        self.log_event(AuditEvent::PolicyDecision {
            action: format!("exec:{exe_str}"),
            decision: "allow".into(),
            reason: "policy allowed sandboxed execution".into(),
            rule_id: Some(matched_rule.clone()),
            cert_id,
        });
        self.log_event(AuditEvent::SandboxSpawned {
            pid: payload.pid,
            isolation: format!("{:?}", exec_cfg.isolation),
            executable: exe_str,
            emulation_prism: payload.emulation_detected,
            acg_applied: payload.acg_applied,
            effective_isolation,
        });
        self.log_event(AuditEvent::SandboxExited {
            pid: payload.pid,
            exit_code: payload.exit_code,
            timed_out: payload.timed_out,
            oom_killed: payload.oom_killed,
            peak_memory_bytes: payload.peak_memory_bytes,
            stdout_truncated: payload.stdout_truncated,
            stderr_truncated: payload.stderr_truncated,
        });

        (
            GuardResponse::Ok {
                payload: serde_json::to_value(payload).unwrap_or_default(),
            },
            Some(matched_rule),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_http_fetch(
        &mut self,
        method: NetMethod,
        url: String,
        headers: Vec<(String, String)>,
        body_b64: Option<String>,
        grant_id: Option<String>,
        timeout_ms: Option<u64>,
        approval_ticket_id: Option<Uuid>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        let cert_budget_bytes = verified_cert.and_then(|c| c.effective_budget_bytes);
        let cert_budgets: Vec<(String, u64)> = verified_cert
            .map(|c| {
                c.lineage_budgets
                    .iter()
                    .map(|(cid, cap)| (format!("__cert__:{cid}"), *cap))
                    .collect()
            })
            .unwrap_or_default();
        let net_act = format!("net:{url}");
        let net_digest =
            compute_argv_digest_hex(&format!("{method:?}"), std::slice::from_ref(&url));
        let action_id =
            match self.record_intent(&net_act, &net_digest, "egress_proxy", verified_cert) {
                Ok(id) => id,
                Err(resp) => return resp,
            };
        let raw_body = match body_b64 {
            Some(ref b64) => match B64.decode(b64) {
                Ok(v) => Zeroizing::new(v),
                Err(e) => {
                    return GuardResponse::Error {
                        code: "invalid_base64".into(),
                        message: e.to_string(),
                    }
                }
            },
            None => Zeroizing::new(Vec::new()),
        };

        if !extract_opaque_handles(url.as_bytes()).is_empty() {
            let reason = "opaque handles cannot be embedded in HTTP URLs".to_string();
            self.log_event(AuditEvent::ProvenanceViolation {
                session_id: self.session_id.clone(),
                action: net_act.clone(),
                reason: reason.clone(),
            });
            self.record_outcome(
                action_id,
                &net_act,
                "deny",
                &reason,
                None,
                Some("provenance.opaque_denied"),
                verified_cert,
            );
            return GuardResponse::denied(reason, None);
        }

        let now_secs = unix_now_secs();
        let mut deref_headers: Vec<(String, String)> = Vec::with_capacity(headers.len());
        let mut deref_body = Zeroizing::new(raw_body.to_vec());
        let mut extra_scrub_secrets: Vec<(String, SecretBytes)> = Vec::new();
        let mut deref_handles: Vec<String> = Vec::new();
        let mut parsed_host: Option<String> = None;

        if let Ok((_, host, _, _)) = parse_canonical_destination(&url) {
            parsed_host = Some(host.clone());
            for (k, v) in headers {
                match self
                    .opaque_registry
                    .dereference_for_http_host(v.as_bytes(), &host, now_secs)
                {
                    Ok((val_bytes, secrets, handles)) => {
                        let val_bytes = Zeroizing::new(val_bytes);
                        let val_str = match String::from_utf8(val_bytes.to_vec()) {
                            Ok(s) if !s.contains(['\0', '\r', '\n']) => s,
                            _ => {
                                let reason =
                                    "dereferenced opaque header value must be valid UTF-8 without control characters"
                                        .to_string();
                                self.log_event(AuditEvent::ProvenanceViolation {
                                    session_id: self.session_id.clone(),
                                    action: net_act.clone(),
                                    reason: reason.clone(),
                                });
                                self.record_outcome(
                                    action_id,
                                    &net_act,
                                    "deny",
                                    &reason,
                                    None,
                                    Some("provenance.opaque_denied"),
                                    verified_cert,
                                );
                                return GuardResponse::denied(reason, None);
                            }
                        };
                        deref_headers.push((k, val_str));
                        extra_scrub_secrets.extend(secrets);
                        for h in handles {
                            if !deref_handles.contains(&h) {
                                deref_handles.push(h);
                            }
                        }
                    }
                    Err(reason) => {
                        self.log_event(AuditEvent::ProvenanceViolation {
                            session_id: self.session_id.clone(),
                            action: net_act.clone(),
                            reason: reason.clone(),
                        });
                        self.record_outcome(
                            action_id,
                            &net_act,
                            "deny",
                            &reason,
                            None,
                            Some("provenance.opaque_denied"),
                            verified_cert,
                        );
                        return GuardResponse::denied(reason, None);
                    }
                }
            }
            match self
                .opaque_registry
                .dereference_for_http_host(&raw_body, &host, now_secs)
            {
                Ok((body_bytes, secrets, handles)) => {
                    *deref_body = body_bytes;
                    extra_scrub_secrets.extend(secrets);
                    for h in handles {
                        if !deref_handles.contains(&h) {
                            deref_handles.push(h);
                        }
                    }
                }
                Err(reason) => {
                    self.log_event(AuditEvent::ProvenanceViolation {
                        session_id: self.session_id.clone(),
                        action: net_act.clone(),
                        reason: reason.clone(),
                    });
                    self.record_outcome(
                        action_id,
                        &net_act,
                        "deny",
                        &reason,
                        None,
                        Some("provenance.opaque_denied"),
                        verified_cert,
                    );
                    return GuardResponse::denied(reason, None);
                }
            }
        } else {
            deref_headers = headers;
        }

        let policy = self.effective_policy();
        let action = ActionRequest::NetworkRequest {
            method,
            url: url.clone(),
            grant_id: grant_id.clone(),
        };
        let mut approval_granted = false;
        let explained = evaluate_action_explained(&policy, &action, None);
        let mut matched_rule = explained.matched_rule;
        let mut decision = explained.decision;
        if !matches!(decision, Decision::Deny { .. }) {
            if let Err(reason) = self.check_cedar_abac(&policy, &action) {
                for (_, mut v) in deref_headers {
                    v.zeroize();
                }
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some("cedar.abac"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("net:{url}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("cedar.abac".into()),
                    cert_id,
                });
                return GuardResponse::denied(reason, None);
            }
        }
        if let Decision::Deny { reason } = decision {
            for (_, mut v) in deref_headers {
                v.zeroize();
            }
            self.record_outcome(
                action_id,
                &net_act,
                "deny",
                &reason,
                None,
                Some(matched_rule.as_str()),
                verified_cert,
            );
            self.log_event(AuditEvent::PolicyDecision {
                action: format!("net:{url}"),
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some(matched_rule),
                cert_id,
            });
            return GuardResponse::denied(
                reason,
                explained.remediation.or_else(|| {
                    Some("Check allowed destinations via 'wardline check-net'.".into())
                }),
            );
        }

        if method.is_mutating() && self.is_tainted(&policy) {
            if policy.manifest.provenance.deny_mutating_when_tainted {
                for (_, mut v) in deref_headers {
                    v.zeroize();
                }
                let reason = "mutating HTTP request denied while session provenance is untrusted"
                    .to_string();
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: net_act.clone(),
                    reason: reason.clone(),
                });
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some("provenance.tainted"),
                    verified_cert,
                );
                return GuardResponse::denied(reason, None);
            } else if policy.manifest.provenance.require_approval_when_tainted
                && matches!(decision, Decision::Allow)
            {
                matched_rule = "provenance.tainted".to_string();
                decision = Decision::RequireApproval {
                    reason: "session tainted by untrusted provenance; explicit approval required for mutating HTTP request".into(),
                    scope_key: format!("taint:{net_act}"),
                };
            }
        }

        match decision {
            Decision::Allow => {}
            Decision::Deny { reason } => {
                for (_, mut v) in deref_headers {
                    v.zeroize();
                }
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some(matched_rule.as_str()),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("net:{url}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some(matched_rule),
                    cert_id,
                });
                return GuardResponse::denied(
                    reason,
                    explained.remediation.or_else(|| {
                        Some("Check allowed destinations via 'wardline check-net'.".into())
                    }),
                );
            }
            Decision::RequireApproval { reason, scope_key } => {
                let Some(ref store) = self.cfg.approvals else {
                    for (_, mut v) in deref_headers {
                        v.zeroize();
                    }
                    let msg =
                        "network action requires approval without active ApprovalStore".to_string();
                    self.record_outcome(
                        action_id,
                        &net_act,
                        "deny",
                        &msg,
                        None,
                        Some(matched_rule.as_str()),
                        verified_cert,
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: format!("net:{url}"),
                        decision: "deny".into(),
                        reason: msg.clone(),
                        rule_id: Some(matched_rule),
                        cert_id,
                    });
                    return GuardResponse::denied(msg, None);
                };
                let mut binding = Zeroizing::new(
                    serde_json::to_vec(&(&deref_headers, deref_body.as_slice()))
                        .unwrap_or_default(),
                );
                if let Some(ref prov) = self.provenance_digest_if_enabled(&policy) {
                    binding.push(0);
                    binding.extend_from_slice(prov.as_bytes());
                }
                let digest = match compute_bound_action_digest(
                    &action,
                    &policy.manifest.name,
                    &scope_key,
                    &binding,
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        for (_, mut v) in deref_headers {
                            v.zeroize();
                        }
                        return GuardResponse::Error {
                            code: "digest_error".into(),
                            message: e.to_string(),
                        };
                    }
                };
                if let Some(tid) = approval_ticket_id {
                    if let Err(e) = store.consume(tid, digest, unix_now_secs()) {
                        for (_, mut v) in deref_headers {
                            v.zeroize();
                        }
                        let msg = format!("approval verification failed: {e}");
                        self.record_outcome(
                            action_id,
                            &net_act,
                            "deny",
                            &msg,
                            None,
                            Some("approvals.invalid_ticket"),
                            verified_cert,
                        );
                        self.log_event(AuditEvent::PolicyDecision {
                            action: format!("net:{url}"),
                            decision: "deny".into(),
                            reason: msg.clone(),
                            rule_id: Some("approvals.invalid_ticket".into()),
                            cert_id,
                        });
                        return GuardResponse::denied(msg, None);
                    }
                    approval_granted = true;
                } else {
                    for (_, mut v) in deref_headers {
                        v.zeroize();
                    }
                    match store.submit_request(
                        digest,
                        &scope_key,
                        &reason,
                        unix_now_secs(),
                        policy.manifest.approvals.default_ttl_secs,
                    ) {
                        Ok(ticket) => {
                            self.record_outcome(
                                action_id,
                                &net_act,
                                "require_approval",
                                &reason,
                                None,
                                Some(matched_rule.as_str()),
                                verified_cert,
                            );
                            self.log_event(AuditEvent::PolicyDecision {
                                action: format!("net:{url}"),
                                decision: "require_approval".into(),
                                reason: reason.clone(),
                                rule_id: Some(matched_rule),
                                cert_id,
                            });
                            return GuardResponse::ApprovalRequired {
                                ticket_id: ticket.ticket_id,
                                action_digest_hex: ticket.action_digest_hex,
                                scope_key,
                                reason,
                            };
                        }
                        Err(e) => {
                            return GuardResponse::Error {
                                code: "approval_store_error".into(),
                                message: e.to_string(),
                            }
                        }
                    }
                }
            }
        }

        let sink_host = parsed_host.as_deref().unwrap_or(url.as_str());
        for h in deref_handles {
            self.log_event(AuditEvent::OpaqueHandleDereferenced {
                session_id: self.session_id.clone(),
                handle_id: h,
                sink: format!("http:{sink_host}"),
            });
        }

        let mut egress_req = EgressRequest {
            method,
            url: url.clone(),
            headers: deref_headers,
            body: std::mem::take(&mut *deref_body),
            grant_id: grant_id.clone(),
            timeout_ms: timeout_ms.unwrap_or(u64::from(policy.manifest.execution.timeout_ms)),
        };

        let egress_res = execute_egress_with_cert_budgets(
            &policy,
            self.cfg.vault.as_ref(),
            self.cfg.budgets.as_ref(),
            &egress_req,
            approval_granted,
            extra_scrub_secrets,
            cert_budget_bytes,
            &cert_budgets,
        );
        egress_req.body.zeroize();
        for (_, mut v) in egress_req.headers {
            v.zeroize();
        }

        match egress_res {
            Ok(resp) => {
                if policy.manifest.provenance.enabled
                    && policy.manifest.provenance.taint_external_http
                    && !policy.is_trusted_http_source(&url)
                {
                    let src_host = parsed_host.as_deref().unwrap_or(url.as_str());
                    self.ratchet_provenance(
                        Some(IntegrityLevel::Untrusted),
                        None,
                        format!("http:{src_host}"),
                    );
                }
                if let Some(ref gid) = grant_id {
                    self.log_event(AuditEvent::VaultAccess {
                        grant_id: gid.clone(),
                        destination: url.clone(),
                        cert_id: cert_id.clone(),
                    });
                }
                self.record_outcome(
                    action_id,
                    &net_act,
                    "allow",
                    "egress completed",
                    Some(u32::from(resp.status_code)),
                    Some(matched_rule.as_str()),
                    verified_cert,
                );
                self.log_event(AuditEvent::EgressRequest {
                    method: format!("{method:?}"),
                    destination: url,
                    status: resp.status_code,
                    bytes_transferred: resp.bytes_received,
                    rule_id: Some(matched_rule),
                    cert_id,
                });
                GuardResponse::Ok {
                    payload: serde_json::to_value(resp).unwrap_or_default(),
                }
            }
            Err(EgressError::PolicyDenied(r)) => {
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &r,
                    None,
                    Some(matched_rule.as_str()),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("net:{url}"),
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some(matched_rule),
                    cert_id,
                });
                GuardResponse::denied(r, None)
            }
            Err(EgressError::BlockedDestination(r)) => {
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &r,
                    None,
                    Some("network.ssrf_blocked"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("net:{url}"),
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some("network.ssrf_blocked".into()),
                    cert_id,
                });
                GuardResponse::denied(r, None)
            }
            Err(EgressError::CredentialError(r)) => {
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &r,
                    None,
                    Some("credentials.grant_error"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("net:{url}"),
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some("credentials.grant_error".into()),
                    cert_id,
                });
                GuardResponse::denied(r, None)
            }
            Err(EgressError::ByteBudgetExceeded(cap)) => {
                let reason = format!("egress byte budget exceeded (cap={cap} bytes)");
                let rule_id = if cert_budget_bytes.is_some() || !cert_budgets.is_empty() {
                    "cert.budget_exceeded"
                } else {
                    "network.budget_exceeded"
                };
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some(rule_id),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("net:{url}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some(rule_id.to_string()),
                    cert_id,
                });
                GuardResponse::denied(
                    reason,
                    Some(
                        "Request exceeded cumulative certificate or destination byte budget."
                            .into(),
                    ),
                )
            }
            Err(EgressError::ApprovalRequired { reason, .. }) => {
                self.record_outcome(
                    action_id,
                    &net_act,
                    "deny",
                    &reason,
                    None,
                    Some(matched_rule.as_str()),
                    verified_cert,
                );
                GuardResponse::denied(reason, None)
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &net_act,
                    "error",
                    &msg,
                    None,
                    Some("network.transport_error"),
                    verified_cert,
                );
                GuardResponse::Error {
                    code: "egress_error".into(),
                    message: msg,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
