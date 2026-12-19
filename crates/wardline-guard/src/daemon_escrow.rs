#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::{compute_bound_action_digest, ApprovalError, ApprovalStatus};
use wardline_core::capability::CapabilityScope;
use wardline_core::path::{
    is_host_prefix_match, normalize_host_lexical_path, validate_safe_host_path,
};
use wardline_core::{ActionRequest, ConfidentialityLevel, ProvenanceLabel};
use wardline_log::{
    check_not_frozen, compute_argv_digest_hex, is_tainted_marker_present, read_log_frames,
    AuditEvent,
};
use wardline_platform::cow::ShadowWorkspace;
use wardline_platform::fs_safe::verify_no_reparse_from_root;
use wardline_platform::PlatformError;
use wardline_policy::{CompiledPolicy, SessionPhase};
use wardline_sandbox::engine_identity;

use crate::daemon::{
    anchor_scope_path, canonicalize_if_exists, unix_now_ms, unix_now_secs, CedarPathOp,
    GuardEngine, VerifiedCertInfo,
};
use crate::file_broker::{check_denied_prefixes, find_matching_fs_approval_rule};
use crate::pe_och::{ActiveEscrow, MAX_OPAQUE_TOTAL_BYTES};

pub(crate) const MAX_CONCURRENT_ESCROWS: usize = 4;
use crate::protocol::{
    ApprovalDecidePayload, CertRevokeListPayload, ConsoleSnapshotPayload, EscrowBeginPayload,
    EscrowCommitPayload, EscrowRollbackPayload, EscrowStatusPayload, GuardResponse,
    OpaqueInspectPayload, OpaqueMintPayload, PendingApprovalSummary, PolicyReloadPayload,
    SessionAdvancePhasePayload,
};
use crate::reload::ReloadOutcome;

fn approval_status_str(status: ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "pending",
        ApprovalStatus::Approved => "approved",
        ApprovalStatus::Denied => "denied",
        ApprovalStatus::Consumed => "consumed",
        ApprovalStatus::Expired => "expired",
    }
}

fn is_filesystem_approval_action(action: &str) -> bool {
    let a = action.trim();
    a == "*"
        || a.eq_ignore_ascii_case("fs_write")
        || a.eq_ignore_ascii_case("fs.write")
        || a.eq_ignore_ascii_case("fs_read")
        || a.eq_ignore_ascii_case("fs.read")
        || a.eq_ignore_ascii_case("fs_delete")
        || a.eq_ignore_ascii_case("fs.delete")
}

fn resolve_host_root_pair(raw: &str, base_dir: &Path) -> Option<(String, String)> {
    let p = Path::new(raw);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else if raw == "." {
        base_dir.to_path_buf()
    } else {
        base_dir.join(p)
    };
    let lex = normalize_host_lexical_path(&joined.to_string_lossy()).ok()?;
    let canon_pb = canonicalize_path_or_ancestor(&joined)
        .or_else(|| canonicalize_if_exists(joined).ok())
        .unwrap_or_else(|| PathBuf::from(&lex));
    let canon =
        normalize_host_lexical_path(&canon_pb.to_string_lossy()).unwrap_or_else(|_| lex.clone());
    Some((lex, canon))
}

pub(crate) fn canonicalize_path_or_ancestor(path: &Path) -> Option<PathBuf> {
    let mut suffix = Vec::new();
    let mut cur = path;
    loop {
        let has_glob = cur
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|s| s.contains(['*', '?']));
        if !has_glob && (cur.exists() || cur.symlink_metadata().is_ok()) {
            let mut base = canonicalize_if_exists(cur.to_path_buf()).ok()?;
            for comp in suffix.into_iter().rev() {
                base.push(comp);
            }
            return Some(base);
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                suffix.push(name.to_os_string());
                cur = parent;
            }
            _ => return None,
        }
    }
}

pub(crate) fn remap_path_into_dir(base_dir: &Path, raw_path: &str, shadow_dir: &Path) -> String {
    let p = Path::new(raw_path);
    if !p.is_absolute() {
        return raw_path.to_string();
    }
    let Ok(raw_norm) = normalize_host_lexical_path(raw_path) else {
        return raw_path.to_string();
    };
    let mut bases = Vec::new();
    if let Ok(b) = normalize_host_lexical_path(&base_dir.to_string_lossy()) {
        bases.push(b);
    }
    if let Ok(cb) = canonicalize_if_exists(base_dir.to_path_buf()) {
        if let Ok(cb_norm) = normalize_host_lexical_path(&cb.to_string_lossy()) {
            if !bases.contains(&cb_norm) {
                bases.push(cb_norm);
            }
        }
    }
    let mut candidates = vec![raw_norm];
    if let Some(canon_p) = canonicalize_path_or_ancestor(p) {
        if let Ok(canon_norm) = normalize_host_lexical_path(&canon_p.to_string_lossy()) {
            if !candidates.contains(&canon_norm) {
                candidates.push(canon_norm);
            }
        }
    }
    for cand in &candidates {
        for base in &bases {
            if is_host_prefix_match(cand, base) {
                let base_trimmed = base.trim_end_matches(['\\', '/']);
                let suffix = cand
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
    }
    raw_path.to_string()
}

pub(crate) fn remap_policy_into_dir(
    base_dir: &Path,
    policy: &CompiledPolicy,
    shadow_dir: &Path,
) -> CompiledPolicy {
    let mut out = policy.clone();
    let shadow_norm = normalize_host_lexical_path(&shadow_dir.to_string_lossy())
        .unwrap_or_else(|_| shadow_dir.to_string_lossy().into_owned());
    for root in &mut out.read_roots {
        *root = remap_path_into_dir(base_dir, root, shadow_dir);
    }
    out.write_roots = out
        .write_roots
        .into_iter()
        .filter_map(|root| {
            let remapped = remap_path_into_dir(base_dir, &root, shadow_dir);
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
        let remapped = remap_path_into_dir(base_dir, forbidden, shadow_dir);
        if remapped != *forbidden {
            extra_forbid.push(remapped);
        }
    }
    out.manifest.operator_forbid.paths.extend(extra_forbid);
    let mut extra_denied_manifest = Vec::new();
    for denied in &out.manifest.filesystem.denied_prefixes {
        let remapped = remap_path_into_dir(base_dir, denied, shadow_dir);
        if remapped != *denied
            && !out.manifest.filesystem.denied_prefixes.contains(&remapped)
            && !extra_denied_manifest.contains(&remapped)
        {
            extra_denied_manifest.push(remapped);
        }
    }
    out.manifest
        .filesystem
        .denied_prefixes
        .extend(extra_denied_manifest);
    let mut extra_denied = Vec::new();
    for denied in &out.denied_prefixes_raw_lc {
        let remapped = remap_path_into_dir(base_dir, denied, shadow_dir);
        let remapped_lc = remapped.to_ascii_lowercase();
        if remapped_lc != *denied
            && !out.denied_prefixes_raw_lc.contains(&remapped_lc)
            && !extra_denied.contains(&remapped_lc)
        {
            extra_denied.push(remapped_lc);
        }
    }
    out.denied_prefixes_raw_lc.extend(extra_denied);
    // Remap absolute `[approvals.require_for]` paths under `base_dir` into `shadow_dir`
    // strictly for filesystem actions (never remap HTTP/exec rule paths) while keeping
    // relative paths intact (they resolve relative to `shadow_dir`).
    for rule in &mut out.manifest.approvals.require_for {
        if !is_filesystem_approval_action(&rule.action) {
            continue;
        }
        let mut extra_paths = Vec::new();
        for path in &rule.paths {
            let remapped = remap_path_into_dir(base_dir, path, shadow_dir);
            if remapped != *path
                && !rule.paths.contains(&remapped)
                && !extra_paths.contains(&remapped)
            {
                extra_paths.push(remapped);
            }
        }
        rule.paths.extend(extra_paths);
    }
    out
}

impl GuardEngine {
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
            ReloadOutcome::Unchanged => {
                if force {
                    self.deny_all_lockdown = false;
                }
                PolicyReloadPayload {
                    outcome: "unchanged".into(),
                    old_digest_hex: Some(current_digest.clone()),
                    new_digest_hex: Some(current_digest),
                    policy_name: Some(self.cfg.policy.manifest.name.clone()),
                    detail: None,
                }
            }
            ReloadOutcome::Reloaded {
                old_digest_hex,
                new_digest_hex,
                policy,
                cedar,
            } => {
                let policy_name = policy.manifest.name.clone();
                self.cfg.policy = *policy;
                if let Some(c) = cedar {
                    self.cedar = Some(*c);
                }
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

    pub(crate) fn handle_policy_reload(
        &mut self,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let payload = self.maybe_reload_policy(true);
        if payload.outcome == "rejected" || payload.outcome == "failed" {
            GuardResponse::denied(
                payload
                    .detail
                    .clone()
                    .unwrap_or_else(|| format!("policy reload {}", payload.outcome)),
                Some(
                    "Check TOML syntax and ensure [operator_forbid] entries are not weakened."
                        .into(),
                ),
            )
        } else {
            let may_reset_behavioral = verified_cert.is_some_and(|c| c.is_operator_admin)
                || (self.cfg.cert_root_pubkey.is_none()
                    && !self.cfg.require_cert
                    && payload.outcome == "reloaded");
            if may_reset_behavioral {
                self.reset_behavioral_guard();
            }
            GuardResponse::Ok {
                payload: serde_json::to_value(payload).unwrap_or_default(),
            }
        }
    }

    pub(crate) fn remap_path_into_escrow(&self, raw_path: &str, shadow_dir: &Path) -> String {
        remap_path_into_dir(&self.cfg.base_dir, raw_path, shadow_dir)
    }

    pub(crate) fn remap_policy_into_escrow(
        &self,
        policy: &CompiledPolicy,
        shadow_dir: &Path,
    ) -> CompiledPolicy {
        remap_policy_into_dir(&self.cfg.base_dir, policy, shadow_dir)
    }

    pub(crate) fn open_escrow(
        &mut self,
        label: Option<String>,
    ) -> Result<EscrowBeginPayload, GuardResponse> {
        if self.escrow_disallowed_in_scope {
            return Err(GuardResponse::denied(
                "subagent was spawned with isolated_escrow=false and cannot open transactional escrow",
                Some("Spawn subagent with isolated_escrow=true to use transactional escrow.".into()),
            ));
        }
        if self.active_escrow.is_some() {
            return Err(GuardResponse::Error {
                code: "escrow_already_active".into(),
                message: "an escrow transaction is already active; commit or rollback first".into(),
            });
        }
        if self.in_flight_host_execs > 0 {
            return Err(GuardResponse::Error {
                code: "escrow_busy".into(),
                message: format!(
                    "cannot open escrow while {} direct-mode tool execution(s) are still in flight against the host workspace",
                    self.in_flight_host_execs
                ),
            });
        }
        if self.total_active_escrow_count() >= MAX_CONCURRENT_ESCROWS {
            return Err(GuardResponse::denied(
                format!(
                    "maximum concurrent active escrows ({MAX_CONCURRENT_ESCROWS}) reached; commit or rollback an active escrow first"
                ),
                Some(
                    "Commit or roll back an active root or subagent escrow before starting another."
                        .into(),
                ),
            ));
        }
        let shadow_res = {
            let _ws_read = self
                .workspace_rwlock
                .read()
                .unwrap_or_else(|e| e.into_inner());
            ShadowWorkspace::create(&self.cfg.base_dir)
        };
        let shadow = match shadow_res {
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
            in_flight_execs: 0,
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

    pub(crate) fn handle_session_advance_phase(
        &mut self,
        target_phase: SessionPhase,
    ) -> GuardResponse {
        let prev = self.current_session_phase();
        if prev == SessionPhase::Setup && target_phase == SessionPhase::Run {
            let busy_count = match self.active_scoped_agent_id.as_deref() {
                Some(aid) => self
                    .in_flight_setup_ops
                    .saturating_add(self.subagents.descendant_in_flight_setup_ops(aid)),
                None => self
                    .in_flight_setup_ops
                    .saturating_add(self.subagents.total_in_flight_setup_ops()),
            };
            if busy_count > 0 {
                return GuardResponse::Error {
                    code: "phase_transition_busy".into(),
                    message: format!(
                        "cannot advance session phase from Setup to Run while {busy_count} Setup-phase operation(s) are still in flight"
                    ),
                };
            }
        }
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

    pub(crate) fn handle_opaque_mint(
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

        let now = unix_now_secs();
        self.opaque_registry.sweep_expired(now);
        let aggregate = self.aggregate_opaque_bytes();
        let remaining = MAX_OPAQUE_TOTAL_BYTES.saturating_sub(aggregate);
        let owner_cert_id = verified_cert.map(|c| c.leaf_cert_id);

        match self.opaque_registry.mint_with_owner(
            bytes,
            label,
            allowed_hosts,
            allow_fs_write,
            now,
            ttl_secs,
            owner_cert_id,
            remaining,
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

    pub(crate) fn handle_opaque_inspect(
        &mut self,
        handle: String,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let caller_cert_id = verified_cert.map(|c| c.leaf_cert_id);
        let is_admin = verified_cert.is_some_and(|c| c.is_operator_admin);
        match self.opaque_registry.inspect_for_caller(
            &handle,
            unix_now_secs(),
            caller_cert_id,
            is_admin,
        ) {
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

    pub(crate) fn handle_escrow_begin(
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

    pub(crate) fn handle_escrow_status(
        &self,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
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
        let redact_details = (self.cfg.require_cert || self.cfg.cert_root_pubkey.is_some())
            && verified_cert.is_none();
        if redact_details {
            let payload = EscrowStatusPayload {
                active: true,
                tx_id: Some(escrow.tx_id.clone()),
                strategy: Some(escrow.shadow.strategy()),
                label: None,
                diff: None,
            };
            return GuardResponse::Ok {
                payload: serde_json::to_value(payload).unwrap_or_default(),
            };
        }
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

    pub(crate) fn handle_escrow_rollback(
        &mut self,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let Some(ref escrow_ref) = self.active_escrow else {
            return GuardResponse::Error {
                code: "no_active_escrow".into(),
                message: "no active escrow transaction to roll back".into(),
            };
        };
        if escrow_ref.in_flight_execs > 0 {
            return GuardResponse::Error {
                code: "escrow_busy".into(),
                message: format!(
                    "cannot roll back escrow '{}' while {} tool execution(s) are still in flight inside it",
                    escrow_ref.tx_id, escrow_ref.in_flight_execs
                ),
            };
        }
        let tx_id = escrow_ref.tx_id.clone();
        let act = format!("escrow_rollback:{tx_id}");
        let digest = compute_argv_digest_hex("escrow_rollback", std::slice::from_ref(&tx_id));
        let action_id = match self.record_intent(&act, &digest, "cow_escrow", verified_cert) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let escrow = self.active_escrow.take().expect("escrow present");
        match escrow.shadow.rollback() {
            Ok(()) => {
                self.log_event(AuditEvent::EscrowRolledBack {
                    session_id: self.session_id.clone(),
                    tx_id: tx_id.clone(),
                    reason: "explicit rollback".into(),
                });
                self.record_outcome(
                    action_id,
                    &act,
                    "allow",
                    "escrow rolled back",
                    Some(0),
                    Some("escrow.rollback_allow"),
                    verified_cert,
                );
                let payload = EscrowRollbackPayload {
                    tx_id,
                    rolled_back: true,
                };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    &msg,
                    None,
                    Some("escrow.rollback_error"),
                    verified_cert,
                );
                GuardResponse::Error {
                    code: "escrow_rollback_error".into(),
                    message: msg,
                }
            }
        }
    }

    pub(crate) fn handle_escrow_commit(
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
        if escrow_ref.in_flight_execs > 0 {
            return GuardResponse::Error {
                code: "escrow_busy".into(),
                message: format!(
                    "cannot commit escrow '{}' while {} tool execution(s) are still in flight inside it",
                    escrow_ref.tx_id, escrow_ref.in_flight_execs
                ),
            };
        }
        if self.in_flight_host_execs > 0 {
            return GuardResponse::Error {
                code: "escrow_busy".into(),
                message: format!(
                    "cannot commit escrow '{}' while {} direct-mode tool execution(s) are still in flight against the host workspace",
                    escrow_ref.tx_id, self.in_flight_host_execs
                ),
            };
        }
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

        // Re-validate every diff path against host policy, denied prefixes, operator_forbid,
        // RO-over-RW specificity precedence, write approval gates, and reparse points.
        let write_root_pairs: Vec<(String, String)> = policy
            .write_roots
            .iter()
            .filter_map(|raw| resolve_host_root_pair(raw, &self.cfg.base_dir))
            .collect();
        let read_root_pairs: Vec<(String, String)> = policy
            .read_roots
            .iter()
            .filter_map(|raw| resolve_host_root_pair(raw, &self.cfg.base_dir))
            .collect();
        let canon_base_dir = canonicalize_if_exists(self.cfg.base_dir.clone()).ok();

        let shadow_root = self
            .active_escrow
            .as_ref()
            .expect("escrow present")
            .shadow
            .shadow_dir()
            .to_path_buf();

        let mut write_approval_trigger: Option<(String, String)> = None;

        for (entry, is_delete) in diff
            .added
            .iter()
            .map(|e| (e, false))
            .chain(diff.modified.iter().map(|e| (e, false)))
            .chain(diff.deleted.iter().map(|e| (e, true)))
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
            let mut host_targets = vec![host_norm.clone()];
            if let Some(ref cb) = canon_base_dir {
                if let Ok(cn) =
                    normalize_host_lexical_path(&cb.join(&entry.rel_path).to_string_lossy())
                {
                    if !host_targets.contains(&cn) {
                        host_targets.push(cn);
                    }
                }
            }
            if let Some(cert) = verified_cert {
                if !cert.is_operator_admin {
                    let scope_ok = cert.scopes.iter().any(|s| match s {
                        CapabilityScope::FsWrite { root } => {
                            anchor_scope_path(root, &self.cfg.base_dir)
                                .map(|r| host_targets.iter().any(|ht| is_host_prefix_match(ht, &r)))
                                .unwrap_or(false)
                        }
                        CapabilityScope::FsDelete { root } if is_delete => {
                            anchor_scope_path(root, &self.cfg.base_dir)
                                .map(|r| host_targets.iter().any(|ht| is_host_prefix_match(ht, &r)))
                                .unwrap_or(false)
                        }
                        _ => false,
                    });
                    if !scope_ok {
                        let kind = if is_delete {
                            "FsWrite/FsDelete"
                        } else {
                            "FsWrite"
                        };
                        let msg = format!(
                            "WardCert missing {kind} scope for escrow diff entry '{}'",
                            entry.rel_path
                        );
                        self.record_outcome(
                            action_id,
                            &act,
                            "deny",
                            &msg,
                            None,
                            Some("cert.scope_denied"),
                            verified_cert,
                        );
                        self.log_event(AuditEvent::PolicyDecision {
                            action: act,
                            decision: "deny".into(),
                            reason: msg.clone(),
                            rule_id: Some("cert.scope_denied".into()),
                            cert_id,
                        });
                        return GuardResponse::denied(
                            msg,
                            Some(format!(
                                "Present a WardCert with {kind} scope covering '{}' (or operator:admin).",
                                entry.rel_path
                            )),
                        );
                    }
                }
            }
            let cedar_op = if is_delete {
                CedarPathOp::Delete
            } else {
                CedarPathOp::Write
            };
            if let Err(reason) = self.check_cedar_host_path(&policy, cedar_op, &entry.rel_path) {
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
            for forbidden in &policy.manifest.operator_forbid.paths {
                let f_norm =
                    normalize_host_lexical_path(forbidden).unwrap_or_else(|_| forbidden.clone());
                if host_targets
                    .iter()
                    .any(|ht| is_host_prefix_match(ht, &f_norm))
                {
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
            for ht in &host_targets {
                if let Err(e) = check_denied_prefixes(&policy, &self.cfg.base_dir, ht) {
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
            }
            let longest_write = write_root_pairs
                .iter()
                .filter(|(lex, canon)| {
                    host_targets
                        .iter()
                        .any(|ht| is_host_prefix_match(ht, canon) || is_host_prefix_match(ht, lex))
                })
                .map(|(_, canon)| canon.trim_end_matches(['\\', '/']).len())
                .max()
                .unwrap_or(0);
            if longest_write == 0 {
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
            // Most-specific RO-over-RW precedence check (matching file_broker.rs).
            let longest_read = read_root_pairs
                .iter()
                .filter(|(lex, canon)| {
                    host_targets
                        .iter()
                        .any(|ht| is_host_prefix_match(ht, canon) || is_host_prefix_match(ht, lex))
                })
                .map(|(_, canon)| canon.trim_end_matches(['\\', '/']).len())
                .max()
                .unwrap_or(0);
            if longest_read > longest_write {
                let msg = format!(
                    "escrow commit denied: modified read-only subtree under workspace_read precedence ('{}')",
                    entry.rel_path
                );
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
                    Some("filesystem.ro_precedence_deny"),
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
            if write_approval_trigger.is_none() {
                if policy.manifest.approvals.require_on_write {
                    write_approval_trigger = Some((
                        format!(
                            "escrow commit modifies '{}' while [approvals].require_on_write is enabled",
                            entry.rel_path
                        ),
                        "approvals.require_on_write".to_string(),
                    ));
                } else if let Some(rule) = find_matching_fs_approval_rule(
                    &policy,
                    &[self.cfg.base_dir.as_path()],
                    &host_targets,
                    is_delete,
                ) {
                    let reason = rule.reason.clone().unwrap_or_else(|| {
                        format!(
                            "escrow commit modifies '{}' matching [approvals.require_for] rule",
                            entry.rel_path
                        )
                    });
                    let rule_id = if is_delete
                        && (rule.action.eq_ignore_ascii_case("fs_delete")
                            || rule.action.eq_ignore_ascii_case("fs.delete"))
                    {
                        "approvals.require_for.fs_delete"
                    } else {
                        "approvals.require_for.fs_write"
                    };
                    write_approval_trigger = Some((reason, rule_id.to_string()));
                }
            }
        }

        let tainted_approval =
            self.is_tainted(&policy) && policy.manifest.provenance.require_approval_when_tainted;
        let commit_approval = policy.manifest.provenance.require_approval_on_escrow_commit;
        if tainted_approval || commit_approval || write_approval_trigger.is_some() {
            let (approval_rule, scope_key, reason) = if tainted_approval {
                (
                    "provenance.tainted".to_string(),
                    format!("taint:escrow_commit:{tx_id}"),
                    "session tainted by untrusted provenance; explicit approval required to commit escrow".to_string(),
                )
            } else if commit_approval {
                (
                    "approvals.escrow_commit".to_string(),
                    format!("escrow_commit:{tx_id}"),
                    "policy requires explicit approval on escrow commit".to_string(),
                )
            } else {
                let (trig_reason, trig_rule) =
                    write_approval_trigger.expect("write_approval_trigger present");
                (trig_rule, format!("escrow_commit:{tx_id}"), trig_reason)
            };
            let Some(ref store) = self.approvals else {
                let msg =
                    "escrow_commit requires approval without active ApprovalStore".to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &msg,
                    None,
                    Some(&approval_rule),
                    verified_cert,
                );
                return GuardResponse::denied(msg, None);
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
                    let msg = e.to_string();
                    self.record_outcome(
                        action_id,
                        &act,
                        "error",
                        &msg,
                        None,
                        Some("approvals.digest_error"),
                        verified_cert,
                    );
                    return GuardResponse::Error {
                        code: "digest_error".into(),
                        message: msg,
                    };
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
                            Some(&approval_rule),
                            verified_cert,
                        );
                        self.log_event(AuditEvent::PolicyDecision {
                            action: act,
                            decision: "require_approval".into(),
                            reason: reason.clone(),
                            rule_id: Some(approval_rule),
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
                        let msg = e.to_string();
                        self.record_outcome(
                            action_id,
                            &act,
                            "error",
                            &msg,
                            None,
                            Some("approvals.store_error"),
                            verified_cert,
                        );
                        return GuardResponse::Error {
                            code: "approval_store_error".into(),
                            message: msg,
                        };
                    }
                }
            }
        }

        let escrow = self.active_escrow.take().expect("escrow present");
        let commit_res = {
            let _ws_write = self
                .workspace_rwlock
                .write()
                .unwrap_or_else(|e| e.into_inner());
            escrow.shadow.commit_expected_digest(&diff.diff_digest_hex)
        };
        match commit_res {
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
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some("filesystem.reparse_blocked".into()),
                    cert_id,
                });
                GuardResponse::denied(r, None)
            }
            Err(PlatformError::Denied(r)) => {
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
                    Some("escrow.digest_mismatch"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some("escrow.digest_mismatch".into()),
                    cert_id,
                });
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

    pub(crate) fn is_panic_frozen(&self) -> bool {
        let Some(ref wal) = self.wal else {
            return false;
        };
        let log_path = wal.path();
        if is_tainted_marker_present(log_path) {
            return true;
        }
        if log_path.exists() {
            match read_log_frames(log_path) {
                Ok(frames) => check_not_frozen(log_path, &frames).is_err(),
                Err(_) => true,
            }
        } else {
            false
        }
    }

    fn collect_revocations(
        &self,
    ) -> Result<(Vec<serde_json::Value>, Vec<serde_json::Value>), String> {
        let mut seen_ids = HashSet::<Uuid>::new();
        let mut revoked_certs = Vec::new();
        if let Some(ref crl) = self.crl {
            for entry in crl.list_revoked().map_err(|e| e.to_string())? {
                seen_ids.insert(entry.cert_id);
                revoked_certs.push(serde_json::json!({
                    "cert_id": entry.cert_id,
                    "revoked_at_unix": entry.revoked_at_unix,
                    "reason": entry.reason,
                    "source": "crl_store",
                }));
            }
        }
        if let Some(ref rev_list) = self.cfg.revocation_list {
            for &id in &rev_list.revoked_ids {
                if seen_ids.insert(id) {
                    revoked_certs.push(serde_json::json!({
                        "cert_id": id,
                        "revoked_at_unix": serde_json::Value::Null,
                        "reason": "static revocation_list",
                        "source": "revocation_list",
                    }));
                }
            }
        }

        let mut seen_prefixes = HashSet::<String>::new();
        let mut revoked_prefixes = Vec::new();
        if let Some(ref crl) = self.crl {
            for entry in crl.list_revoked_prefixes().map_err(|e| e.to_string())? {
                seen_prefixes.insert(entry.prefix.clone());
                revoked_prefixes.push(serde_json::json!({
                    "prefix": entry.prefix,
                    "revoked_at_unix": entry.revoked_at_unix,
                    "reason": entry.reason,
                    "source": "crl_store",
                }));
            }
        }
        if let Some(ref rev_list) = self.cfg.revocation_list {
            for prefix in &rev_list.revoked_prefixes {
                if seen_prefixes.insert(prefix.clone()) {
                    revoked_prefixes.push(serde_json::json!({
                        "prefix": prefix,
                        "revoked_at_unix": serde_json::Value::Null,
                        "reason": "static revocation_list",
                        "source": "revocation_list",
                    }));
                }
            }
        }

        Ok((revoked_certs, revoked_prefixes))
    }

    pub(crate) fn handle_console_snapshot(&mut self) -> GuardResponse {
        let now = unix_now_secs();
        self.opaque_registry.sweep_expired(now);
        let (arch, _) = engine_identity();

        let (escrow_active, escrow_tx_id, escrow_diff) = match self.active_escrow.as_ref() {
            Some(escrow) => {
                let diff = escrow.shadow.diff().ok();
                (true, Some(escrow.tx_id.clone()), diff)
            }
            None => (false, None, None),
        };

        let pending_approvals = match self.approvals.as_ref() {
            Some(store) => match store.list_pending(now) {
                Ok(mut tickets) => {
                    tickets.sort_by_key(|t| (t.created_at_unix, t.ticket_id));
                    tickets
                        .into_iter()
                        .map(|t| PendingApprovalSummary {
                            ticket_id: t.ticket_id,
                            action_digest_hex: t.action_digest_hex,
                            scope_key: t.scope_key,
                            status: approval_status_str(t.status).to_string(),
                            created_unix_s: t.created_at_unix,
                            expires_unix_s: t.expires_at_unix,
                        })
                        .collect()
                }
                Err(e) => {
                    return GuardResponse::Error {
                        code: "approval_store_error".into(),
                        message: e.to_string(),
                    };
                }
            },
            None => Vec::new(),
        };

        let (revoked_certs, revoked_prefixes) = match self.collect_revocations() {
            Ok(pair) => pair,
            Err(msg) => {
                return GuardResponse::Error {
                    code: "crl_store_error".into(),
                    message: msg,
                };
            }
        };

        let root_phase = self.current_session_phase();
        let subagents = self
            .subagents
            .list_summaries(&self.provenance, root_phase, now);
        let behavioral_status = self.behavioral_guard.as_mut().map(|bg| bg.check_state(now));

        let payload = ConsoleSnapshotPayload {
            distro: arch.distro_tag().to_string(),
            policy_name: self.cfg.policy.manifest.name.clone(),
            session_phase: root_phase,
            provenance: self.provenance.clone(),
            provenance_digest_hex: self.provenance.digest_hex(),
            active_handles: self.opaque_registry.active_len(),
            escrow_active,
            escrow_tx_id,
            escrow_diff,
            pending_approvals,
            revoked_cert_count: revoked_certs.len(),
            revoked_prefix_count: revoked_prefixes.len(),
            panic_frozen: self.is_panic_frozen(),
            subagents,
            behavioral_status,
        };
        GuardResponse::Ok {
            payload: serde_json::to_value(payload).unwrap_or_default(),
        }
    }

    pub(crate) fn handle_approval_decide(
        &self,
        ticket_id: Uuid,
        approve: bool,
        approver: Option<String>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let act = format!("approval_decide:{ticket_id}");
        let policy = self.effective_policy();

        let resolved_approver = match verified_cert {
            Some(cert) => {
                if !cert.is_operator_admin {
                    let reason =
                        "WardCert lacks required operator:admin scope for operator control operation";
                    self.log_event(AuditEvent::PolicyDecision {
                        action: act,
                        decision: "deny".into(),
                        reason: reason.to_string(),
                        rule_id: Some("cert.scope_denied".into()),
                        cert_id: Some(cert.leaf_cert_id.to_string()),
                    });
                    return GuardResponse::denied(
                        reason,
                        Some("Present a WardCert carrying the operator:admin scope.".into()),
                    );
                }
                // Unconditionally bind approver identity to the verified OperatorAdmin cert subject;
                // never allow caller-supplied `approver` to spoof another operator identity.
                cert.subject.clone()
            }
            None => {
                if !self.allow_unauthenticated_ipc_approval_decide {
                    let reason = if approve {
                        "approval_decide(approve=true) requires an operator:admin WardCert over IPC (or use `wardline approve` CLI out-of-band)"
                    } else {
                        "approval_decide(approve=false) requires an operator:admin WardCert over IPC (or use `wardline approve` CLI out-of-band)"
                    };
                    self.log_event(AuditEvent::PolicyDecision {
                        action: act,
                        decision: "deny".into(),
                        reason: reason.to_string(),
                        rule_id: Some("approvals.operator_auth_required".into()),
                        cert_id: None,
                    });
                    return GuardResponse::denied(
                        reason,
                        Some(
                            "Authenticate with an operator:admin WardCert or approve out-of-band via `wardline approve`."
                                .into(),
                        ),
                    );
                }
                if approve && self.is_tainted(&policy) {
                    let reason = "unauthenticated IPC approval_decide(approve=true) denied while session provenance is tainted";
                    self.log_event(AuditEvent::ProvenanceViolation {
                        session_id: self.session_id.clone(),
                        action: act.clone(),
                        reason: reason.to_string(),
                    });
                    self.log_event(AuditEvent::PolicyDecision {
                        action: act,
                        decision: "deny".into(),
                        reason: reason.to_string(),
                        rule_id: Some("provenance.tainted".into()),
                        cert_id: None,
                    });
                    return GuardResponse::denied(
                        reason,
                        Some(
                            "Authenticate with an operator:admin WardCert or approve out-of-band via `wardline approve`."
                                .into(),
                        ),
                    );
                }
                approver
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| "operator".to_string())
            }
        };

        if self.is_panic_frozen() {
            let reason = if approve {
                "audit log is panic-frozen; refusing to approve ticket"
            } else {
                "audit log is panic-frozen; refusing to modify approval ticket"
            };
            return GuardResponse::denied(
                reason,
                Some(
                    "Inspect the '.tainted' killswitch marker and run 'wardline audit verify'."
                        .into(),
                ),
            );
        }

        let Some(ref store) = self.approvals else {
            return GuardResponse::Error {
                code: "approval_store_unavailable".into(),
                message: "no ApprovalStore is configured on this guard instance".into(),
            };
        };

        // Intent-before-approve WAL: write & fsync ActionIntent (and verify WAL is not frozen)
        // BEFORE mutating ApprovalStore to eliminate approve-before-WAL TOCTOU.
        let decision_verb = if approve { "approve" } else { "deny" };
        let intent_args = [
            ticket_id.to_string(),
            decision_verb.to_string(),
            resolved_approver.clone(),
        ];
        let intent_digest = compute_argv_digest_hex("approval_decide", &intent_args);
        let action_id =
            match self.record_intent(&act, &intent_digest, "operator_control", verified_cert) {
                Ok(id) => id,
                Err(resp) => return resp,
            };

        let now = unix_now_secs();
        let outcome = if approve {
            store.approve(ticket_id, &resolved_approver, now, None)
        } else {
            store.deny(ticket_id, &resolved_approver, now)
        };

        let ticket = match outcome {
            Ok(t) => t,
            Err(ApprovalError::NotFound(_)) => {
                let msg = format!("approval ticket not found: {ticket_id}");
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    &msg,
                    None,
                    Some("approvals.not_found"),
                    verified_cert,
                );
                return GuardResponse::Error {
                    code: "approval_not_found".into(),
                    message: msg,
                };
            }
            Err(ApprovalError::Expired(_)) => {
                let msg = format!("approval ticket {ticket_id} has expired");
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &msg,
                    None,
                    Some("approvals.expired"),
                    verified_cert,
                );
                return GuardResponse::denied(
                    msg,
                    Some("Request a new approval ticket; this ticket has expired.".into()),
                );
            }
            Err(ApprovalError::InvalidState(_, state)) => {
                let msg = format!("approval ticket {ticket_id} is in invalid state {state:?}");
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &msg,
                    None,
                    Some("approvals.invalid_state"),
                    verified_cert,
                );
                return GuardResponse::denied(msg, None);
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    &msg,
                    None,
                    Some("approvals.store_error"),
                    verified_cert,
                );
                return GuardResponse::Error {
                    code: "approval_store_error".into(),
                    message: msg,
                };
            }
        };

        let decision_str = if approve { "approved" } else { "denied" };
        let rule_id = if approve {
            "approvals.operator_approved"
        } else {
            "approvals.operator_denied"
        };
        let reason = format!(
            "operator '{resolved_approver}' {decision_str} ticket {ticket_id} (scope={})",
            ticket.scope_key
        );
        let wal_event = AuditEvent::PolicyDecision {
            action: act.clone(),
            decision: decision_str.to_string(),
            reason: reason.clone(),
            rule_id: Some(rule_id.to_string()),
            cert_id: verified_cert.map(|c| c.leaf_cert_id.to_string()),
        };

        if approve {
            if let Some(ref wal) = self.wal {
                if let Err(e) = wal.append(unix_now_ms(), wal_event) {
                    let _ = store.deny(ticket_id, "wal_fail_closed", unix_now_secs());
                    return GuardResponse::denied(
                        format!("audit WAL write failed for approval decision (fail-closed): {e}"),
                        Some(
                            "Run 'wardline audit verify' or inspect '.tainted' killswitch marker."
                                .into(),
                        ),
                    );
                }
            }
        } else {
            self.log_event(wal_event);
        }
        self.record_outcome(
            action_id,
            &act,
            decision_str,
            &reason,
            Some(0),
            Some(rule_id),
            verified_cert,
        );

        let payload = ApprovalDecidePayload {
            ticket_id,
            decision: decision_str.to_string(),
            approver: resolved_approver,
        };
        GuardResponse::Ok {
            payload: serde_json::to_value(payload).unwrap_or_default(),
        }
    }

    pub(crate) fn handle_cert_revoke_list(&self) -> GuardResponse {
        match self.collect_revocations() {
            Ok((revoked_certs, revoked_prefixes)) => {
                let payload = CertRevokeListPayload {
                    revoked_certs,
                    revoked_prefixes,
                };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(msg) => GuardResponse::Error {
                code: "crl_store_error".into(),
                message: msg,
            },
        }
    }
}
