#![forbid(unsafe_code)]

//! Hierarchical multi-agent / subagent isolation manager.
//!
//! Each spawned subagent executes with:
//! - An unpredictable CSPRNG identifier (`sa_<24 hex chars>`).
//! - Monotone provenance taint & session-phase inheritance from root and all ancestors
//!   (both at spawn time and ratcheted downward before every scoped request).
//! - Strictly isolated [`OpaqueHandleRegistry`] so handles never leak across siblings or root.
//! - Optional isolated transactional [`ActiveEscrow`] when spawned with `isolated_escrow = true`.
//! - Fail-closed action quota caps that cannot exceed any ancestor's remaining quota.
//! - Cascading kill-switch revocation (`revoke_subtree`) that revokes the target and every
//!   transitive descendant, purges all opaque handles, and rolls back active isolated escrows.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use rand::rngs::OsRng;
use rand::RngCore;
use uuid::Uuid;
use wardline_core::ProvenanceLabel;
use wardline_policy::{SessionPhase, SessionState};

use crate::pe_och::{ActiveEscrow, OpaqueHandleRegistry};
use crate::protocol::SubagentSummary;

pub const MAX_SUBAGENT_DEPTH: u32 = 8;
pub const MAX_ACTIVE_SUBAGENTS: usize = 64;
pub const MAX_RETAINED_REVOKED_SUBAGENTS: usize = 256;
pub const ROOT_AGENT_ID: &str = "root";
pub const MAX_SUBAGENT_LABEL_LEN: usize = 64;

/// Validates a subagent label: non-empty (not whitespace-only), <= 64 ASCII characters,
/// limited to ASCII alphanumeric plus `-`, `_`, `.`, `/`, `:`, and space.
pub fn validate_subagent_label(label: &str) -> Result<(), String> {
    if label.trim().is_empty() {
        return Err("subagent label must not be empty or whitespace-only".into());
    }
    if label.len() > MAX_SUBAGENT_LABEL_LEN {
        return Err(format!(
            "subagent label exceeds maximum length of {MAX_SUBAGENT_LABEL_LEN} characters"
        ));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b' '))
    {
        return Err(
            "subagent label contains forbidden characters (allowed: ASCII alphanumeric, '-', '_', '.', '/', ':', space)"
                .into(),
        );
    }
    Ok(())
}

/// Isolated execution state swapped into `GuardEngine` while handling a `GuardRequest::Scoped`.
pub struct SubagentExecState {
    pub session_state: SessionState,
    pub provenance: ProvenanceLabel,
    pub opaque_registry: OpaqueHandleRegistry,
    pub active_escrow: Option<ActiveEscrow>,
    pub in_flight_setup_ops: usize,
}

/// Result returned by [`SubagentManager::revoke_subtree`].
pub struct RevokeSubtreeOutcome {
    pub revoked_agent_ids: Vec<String>,
    pub rolled_back_escrows: Vec<(String, String)>,
    pub deferred_escrows: Vec<(String, ActiveEscrow)>,
    pub purged_handles: usize,
}

/// Runtime state and isolation boundary for a single spawned subagent.
pub struct SubagentContext {
    pub agent_id: String,
    pub parent_agent_id: String,
    pub label: String,
    pub depth: u32,
    pub active: bool,
    pub revoked: bool,
    pub revoke_reason: Option<String>,
    pub created_unix_s: u64,
    pub actions_used: u64,
    pub max_actions: Option<u64>,
    pub isolated_escrow: bool,
    pub owner_cert_id: Option<Uuid>,
    pub owner_subject: Option<String>,
    exec: Option<SubagentExecState>,
}

impl SubagentContext {
    fn summary(&mut self, now_unix_s: u64) -> SubagentSummary {
        let (session_phase, provenance, provenance_digest_hex, active_handles, escrow_active) =
            if let Some(ref mut exec) = self.exec {
                exec.opaque_registry.sweep_expired(now_unix_s);
                (
                    exec.session_state.current(),
                    exec.provenance.clone(),
                    exec.provenance.digest_hex(),
                    exec.opaque_registry.active_len(),
                    exec.active_escrow.is_some(),
                )
            } else {
                let empty = ProvenanceLabel::new_trusted();
                let digest = empty.digest_hex();
                (SessionPhase::Run, empty, digest, 0, false)
            };
        SubagentSummary {
            agent_id: self.agent_id.clone(),
            parent_agent_id: self.parent_agent_id.clone(),
            label: self.label.clone(),
            depth: self.depth,
            active: self.active,
            revoked: self.revoked,
            revoke_reason: self.revoke_reason.clone(),
            created_unix_s: self.created_unix_s,
            actions_used: self.actions_used,
            max_actions: self.max_actions,
            session_phase,
            provenance,
            provenance_digest_hex,
            active_handles,
            isolated_escrow: self.isolated_escrow,
            escrow_active,
        }
    }
}

/// Manages the hierarchy of spawned subagents attached to a [`crate::GuardEngine`] session.
pub struct SubagentManager {
    agents: HashMap<String, SubagentContext>,
    order: Vec<String>,
}

impl Default for SubagentManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SubagentManager {
    fn drop(&mut self) {
        let _ = self.rollback_all_escrows();
    }
}

impl SubagentManager {
    pub fn new() -> Self {
        Self {
            agents: HashMap::new(),
            order: Vec::new(),
        }
    }

    fn generate_agent_id(&self) -> String {
        loop {
            let mut bytes = [0u8; 12];
            OsRng.fill_bytes(&mut bytes);
            let candidate = format!("sa_{}", hex::encode(bytes));
            if !self.agents.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    pub fn active_count(&self) -> usize {
        self.agents
            .values()
            .filter(|a| a.active && !a.revoked)
            .count()
    }

    pub fn is_isolated_escrow(&self, agent_id: &str) -> Option<bool> {
        self.agents.get(agent_id).map(|a| a.isolated_escrow)
    }

    pub fn has_active_escrow(&self, agent_id: &str) -> bool {
        self.agents
            .get(agent_id)
            .and_then(|a| a.exec.as_ref())
            .is_some_and(|e| e.active_escrow.is_some())
    }

    pub fn active_escrow_shadow_dir(&self, agent_id: &str) -> Option<&Path> {
        self.agents
            .get(agent_id)
            .filter(|a| a.active && !a.revoked && a.isolated_escrow)
            .and_then(|a| a.exec.as_ref())
            .and_then(|e| e.active_escrow.as_ref())
            .map(|esc| esc.shadow.shadow_dir())
    }

    pub fn total_opaque_bytes(&self) -> usize {
        self.agents
            .values()
            .filter(|a| a.active && !a.revoked)
            .filter_map(|a| a.exec.as_ref())
            .fold(0usize, |acc, exec| {
                acc.saturating_add(exec.opaque_registry.total_bytes())
            })
    }

    pub fn active_escrow_count(&self) -> usize {
        self.agents
            .values()
            .filter(|a| a.active && !a.revoked)
            .filter_map(|a| a.exec.as_ref())
            .filter(|exec| exec.active_escrow.is_some())
            .count()
    }

    pub fn is_active_lineage(&self, agent_id: &str) -> bool {
        self.collect_active_lineage(agent_id).is_ok()
    }

    pub fn total_in_flight_setup_ops(&self) -> usize {
        self.agents
            .values()
            .filter(|a| a.active && !a.revoked)
            .filter_map(|a| a.exec.as_ref())
            .fold(0usize, |acc, exec| {
                acc.saturating_add(exec.in_flight_setup_ops)
            })
    }

    pub fn descendant_in_flight_setup_ops(&self, root_agent_id: &str) -> usize {
        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        queue.push_back(root_agent_id.to_string());
        visited.insert(root_agent_id.to_string());
        let mut total = 0usize;
        while let Some(cur) = queue.pop_front() {
            for id in &self.order {
                let Some(agent) = self.agents.get(id) else {
                    continue;
                };
                if agent.parent_agent_id != cur || !visited.insert(id.clone()) {
                    continue;
                }
                if agent.active && !agent.revoked {
                    total = total
                        .saturating_add(agent.exec.as_ref().map_or(0, |e| e.in_flight_setup_ops));
                }
                queue.push_back(id.clone());
            }
        }
        total
    }

    pub fn decrement_escrow_in_flight(&mut self, agent_id: &str, tx_id: &str) {
        if let Some(escrow) = self
            .agents
            .get_mut(agent_id)
            .and_then(|a| a.exec.as_mut())
            .and_then(|e| e.active_escrow.as_mut())
            .filter(|e| e.tx_id == tx_id)
        {
            escrow.in_flight_execs = escrow.in_flight_execs.saturating_sub(1);
        }
    }

    pub fn decrement_in_flight_setup_ops(&mut self, agent_id: &str) {
        if let Some(exec) = self.agents.get_mut(agent_id).and_then(|a| a.exec.as_mut()) {
            exec.in_flight_setup_ops = exec.in_flight_setup_ops.saturating_sub(1);
        }
    }

    /// Returns `(owner_cert_id, owner_subject)` for `agent_id` and every ancestor up to (excluding) `"root"`.
    pub fn ancestor_owners(&self, agent_id: &str) -> Vec<(Option<Uuid>, Option<String>)> {
        if agent_id == ROOT_AGENT_ID {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut cur = agent_id;
        let mut visited = HashSet::new();
        while cur != ROOT_AGENT_ID {
            if !visited.insert(cur) || out.len() > (MAX_SUBAGENT_DEPTH as usize + 1) {
                break;
            }
            let Some(ctx) = self.agents.get(cur) else {
                break;
            };
            out.push((ctx.owner_cert_id, ctx.owner_subject.clone()));
            cur = ctx.parent_agent_id.as_str();
        }
        out
    }

    /// Computes `<tx_id>:<diff_digest_hex>` for a subagent's active isolated escrow, if any.
    pub fn active_escrow_diff_digest_hex(&self, agent_id: &str) -> Result<Option<String>, String> {
        let Some(escrow) = self
            .agents
            .get(agent_id)
            .and_then(|a| a.exec.as_ref())
            .and_then(|e| e.active_escrow.as_ref())
        else {
            return Ok(None);
        };
        let diff = escrow.shadow.diff().map_err(|e| e.to_string())?;
        Ok(Some(format!("{}:{}", escrow.tx_id, diff.diff_digest_hex)))
    }

    /// Collects the lineage chain from `agent_id` up to (excluding) `"root"`.
    /// Fails closed if `agent_id` or any ancestor is unknown or revoked.
    fn collect_active_lineage(&self, agent_id: &str) -> Result<Vec<String>, String> {
        if agent_id == ROOT_AGENT_ID {
            return Err(
                "cannot target 'root' as a scoped subagent; submit root requests directly".into(),
            );
        }
        let mut chain = Vec::new();
        let mut cur = agent_id.to_string();
        let mut visited = HashSet::new();
        while cur != ROOT_AGENT_ID {
            if !visited.insert(cur.clone()) || chain.len() > (MAX_SUBAGENT_DEPTH as usize + 1) {
                return Err(format!(
                    "corrupt subagent lineage detected for '{agent_id}'"
                ));
            }
            let ctx = self
                .agents
                .get(&cur)
                .ok_or_else(|| format!("unknown subagent '{cur}'"))?;
            if ctx.revoked || !ctx.active {
                let detail = ctx
                    .revoke_reason
                    .as_deref()
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default();
                if cur == agent_id {
                    return Err(format!("subagent '{agent_id}' has been revoked{detail}"));
                }
                return Err(format!(
                    "subagent '{agent_id}' blocked because ancestor '{cur}' is revoked{detail}"
                ));
            }
            let parent = ctx.parent_agent_id.clone();
            chain.push(cur);
            cur = parent;
        }
        Ok(chain)
    }

    /// Verifies `agent_id` and every ancestor up to `"root"` is active, then ratchets
    /// provenance labels and session phases monotonically downward from root -> ancestors -> target.
    pub fn sync_lineage(
        &mut self,
        agent_id: &str,
        root_provenance: &ProvenanceLabel,
        root_phase: SessionPhase,
    ) -> Result<(), String> {
        let chain = self.collect_active_lineage(agent_id)?;
        let mut running_prov = root_provenance.clone();
        let mut running_phase = root_phase;
        for id in chain.iter().rev() {
            let ctx = self
                .agents
                .get_mut(id)
                .ok_or_else(|| format!("unknown subagent '{id}'"))?;
            let exec = ctx
                .exec
                .as_mut()
                .ok_or_else(|| format!("subagent '{id}' execution state is currently borrowed"))?;
            exec.provenance.join(&running_prov);
            if running_phase == SessionPhase::Run {
                let _ = exec.session_state.advance_to_run();
            }
            running_prov = exec.provenance.clone();
            running_phase = exec.session_state.current();
        }
        Ok(())
    }

    /// Spawns a new subagent with monotone provenance, phase, escrow, and action quota inheritance.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        &mut self,
        label: String,
        parent_agent_id: Option<String>,
        max_actions: Option<u64>,
        initial_phase: Option<SessionPhase>,
        isolated_escrow: bool,
        root_provenance: &ProvenanceLabel,
        root_phase: SessionPhase,
        now_unix_s: u64,
    ) -> Result<SubagentSummary, String> {
        self.spawn_with_owner(
            label,
            parent_agent_id,
            max_actions,
            initial_phase,
            isolated_escrow,
            root_provenance,
            root_phase,
            now_unix_s,
            None,
            None,
        )
    }

    /// Spawns a new subagent bound to an optional owning WardCert principal, enforcing monotone
    /// provenance, phase, `isolated_escrow`, and action quota inheritance.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_owner(
        &mut self,
        label: String,
        parent_agent_id: Option<String>,
        max_actions: Option<u64>,
        initial_phase: Option<SessionPhase>,
        isolated_escrow: bool,
        root_provenance: &ProvenanceLabel,
        root_phase: SessionPhase,
        now_unix_s: u64,
        owner_cert_id: Option<Uuid>,
        owner_subject: Option<String>,
    ) -> Result<SubagentSummary, String> {
        validate_subagent_label(&label)?;
        if matches!(max_actions, Some(0)) {
            return Err("max_actions must be at least 1 when specified".into());
        }
        if self.active_count() >= MAX_ACTIVE_SUBAGENTS {
            return Err(format!(
                "maximum active subagents ({MAX_ACTIVE_SUBAGENTS}) reached; revoke unused subagents before spawning more"
            ));
        }

        let parent_id = match parent_agent_id.as_deref() {
            None => ROOT_AGENT_ID.to_string(),
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err("parent_agent_id must not be empty or whitespace-only".into());
                }
                trimmed.to_string()
            }
        };

        let (depth, parent_prov, parent_phase, min_ancestor_remaining) = if parent_id
            == ROOT_AGENT_ID
        {
            (1u32, root_provenance.clone(), root_phase, None)
        } else {
            self.sync_lineage(&parent_id, root_provenance, root_phase)?;
            let lineage = self.collect_active_lineage(&parent_id)?;
            let mut min_rem: Option<u64> = None;
            for anc_id in &lineage {
                if let Some(rem) = self.agents.get(anc_id).and_then(|anc| {
                    anc.max_actions
                        .map(|cap| cap.saturating_sub(anc.actions_used))
                }) {
                    min_rem = Some(min_rem.map_or(rem, |cur| cur.min(rem)));
                }
            }
            let parent = self
                .agents
                .get(&parent_id)
                .ok_or_else(|| format!("unknown parent subagent '{parent_id}'"))?;
            if isolated_escrow && !parent.isolated_escrow {
                return Err(
                    "child subagent cannot enable isolated_escrow=true when parent has isolated_escrow=false"
                        .into(),
                );
            }
            let next_depth = parent.depth.saturating_add(1);
            if next_depth > MAX_SUBAGENT_DEPTH {
                return Err(format!(
                        "subagent depth {next_depth} exceeds maximum nesting depth ({MAX_SUBAGENT_DEPTH})"
                    ));
            }
            let p_exec = parent
                .exec
                .as_ref()
                .ok_or_else(|| format!("parent subagent '{parent_id}' execution state is busy"))?;
            (
                next_depth,
                p_exec.provenance.clone(),
                p_exec.session_state.current(),
                min_rem,
            )
        };

        let effective_phase = match initial_phase {
            Some(SessionPhase::Setup) if parent_phase == SessionPhase::Run => {
                return Err(
                    "subagent cannot start in earlier 'setup' phase when parent is already in 'run' phase"
                        .into(),
                );
            }
            Some(phase) => phase,
            None => parent_phase,
        };

        let effective_max_actions = match (min_ancestor_remaining, max_actions) {
            (Some(0), _) => {
                return Err(format!(
                    "parent subagent '{parent_id}' has exhausted its action quota and cannot spawn children"
                ));
            }
            (Some(rem), Some(req)) if req > rem => {
                return Err(format!(
                    "requested max_actions ({req}) exceeds parent subagent '{parent_id}' remaining quota ({rem})"
                ));
            }
            (Some(_), Some(req)) => Some(req),
            (Some(rem), None) => Some(rem),
            (None, req) => req,
        };

        let mut child_prov = ProvenanceLabel::new_trusted();
        child_prov.join(&parent_prov);

        let agent_id = self.generate_agent_id();
        let mut ctx = SubagentContext {
            agent_id: agent_id.clone(),
            parent_agent_id: parent_id,
            label,
            depth,
            active: true,
            revoked: false,
            revoke_reason: None,
            created_unix_s: now_unix_s,
            actions_used: 0,
            max_actions: effective_max_actions,
            isolated_escrow,
            owner_cert_id,
            owner_subject,
            exec: Some(SubagentExecState {
                session_state: SessionState::new(effective_phase),
                provenance: child_prov,
                opaque_registry: OpaqueHandleRegistry::new(),
                active_escrow: None,
                in_flight_setup_ops: 0,
            }),
        };
        let summary = ctx.summary(now_unix_s);
        self.agents.insert(agent_id.clone(), ctx);
        self.order.push(agent_id);
        Ok(summary)
    }

    /// Checks action quotas across `agent_id` and any capped ancestors, then increments
    /// `actions_used` on `agent_id` and every capped ancestor on attempt.
    pub fn check_and_charge_action(&mut self, agent_id: &str) -> Result<(), String> {
        let lineage = self.collect_active_lineage(agent_id)?;
        for id in &lineage {
            let ctx = self
                .agents
                .get(id)
                .ok_or_else(|| format!("unknown subagent '{id}'"))?;
            if let Some(limit) = ctx.max_actions {
                if ctx.actions_used >= limit {
                    if id == agent_id {
                        return Err(format!(
                            "subagent '{agent_id}' action quota exhausted ({}/{limit})",
                            ctx.actions_used
                        ));
                    }
                    return Err(format!(
                        "subagent '{agent_id}' blocked: ancestor '{id}' action quota exhausted ({}/{limit})",
                        ctx.actions_used
                    ));
                }
            }
        }
        for (idx, id) in lineage.iter().enumerate() {
            if let Some(ctx) = self.agents.get_mut(id) {
                if idx == 0 || ctx.max_actions.is_some() {
                    ctx.actions_used = ctx.actions_used.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    /// Takes the isolated execution state of `agent_id` for the duration of a `Scoped` call.
    pub fn take_exec_state(&mut self, agent_id: &str) -> Result<SubagentExecState, String> {
        let ctx = self
            .agents
            .get_mut(agent_id)
            .ok_or_else(|| format!("unknown subagent '{agent_id}'"))?;
        ctx.exec
            .take()
            .ok_or_else(|| format!("subagent '{agent_id}' execution state is currently borrowed"))
    }

    /// Restores the isolated execution state of `agent_id` immediately after a `Scoped` call.
    pub fn restore_exec_state(&mut self, agent_id: &str, state: SubagentExecState) {
        if let Some(ctx) = self.agents.get_mut(agent_id) {
            ctx.exec = Some(state);
        } else if let Some(escrow) = state.active_escrow {
            let _ = escrow.shadow.rollback();
        }
    }

    /// Cascading kill-switch: revokes `root_agent_id` and every transitive descendant,
    /// purging all opaque handles and rolling back every active isolated escrow.
    /// Idempotent when called again on an already-revoked subagent.
    pub fn revoke_subtree(
        &mut self,
        root_agent_id: &str,
        reason: &str,
    ) -> Result<RevokeSubtreeOutcome, String> {
        if root_agent_id == ROOT_AGENT_ID {
            return Err(
                "cannot revoke the root session agent; use panic freeze or shutdown instead".into(),
            );
        }
        if !self.agents.contains_key(root_agent_id) {
            return Err(format!("unknown subagent '{root_agent_id}'"));
        }

        let mut queue = VecDeque::new();
        let mut subtree = Vec::new();
        let mut visited = HashSet::new();
        queue.push_back(root_agent_id.to_string());
        visited.insert(root_agent_id.to_string());

        while let Some(cur) = queue.pop_front() {
            subtree.push(cur.clone());
            for id in &self.order {
                if self
                    .agents
                    .get(id)
                    .is_some_and(|a| a.parent_agent_id == cur)
                    && visited.insert(id.clone())
                {
                    queue.push_back(id.clone());
                }
            }
        }

        let mut revoked_agent_ids = Vec::new();
        let mut rolled_back_escrows = Vec::new();
        let mut deferred_escrows = Vec::new();
        let mut purged_handles = 0usize;

        for id in subtree {
            if let Some(agent) = self.agents.get_mut(&id) {
                let newly_revoked = !agent.revoked || agent.active;
                agent.active = false;
                agent.revoked = true;
                if newly_revoked {
                    agent.revoke_reason = Some(reason.to_string());
                }
                if let Some(mut exec) = agent.exec.take() {
                    let count = exec.opaque_registry.active_len();
                    if count > 0 {
                        purged_handles = purged_handles.saturating_add(count);
                    }
                    if let Some(escrow) = exec.active_escrow.take() {
                        if escrow.in_flight_execs > 0 {
                            deferred_escrows.push((id.clone(), escrow));
                        } else {
                            let tx_id = escrow.tx_id.clone();
                            let _ = escrow.shadow.rollback();
                            rolled_back_escrows.push((id.clone(), tx_id));
                        }
                    }
                }
                if newly_revoked {
                    revoked_agent_ids.push(id);
                }
            }
        }

        // Bound retained revoked tombstones to MAX_RETAINED_REVOKED_SUBAGENTS by pruning oldest first.
        let revoked_total = self.agents.values().filter(|a| a.revoked).count();
        if revoked_total > MAX_RETAINED_REVOKED_SUBAGENTS {
            let mut to_prune = revoked_total - MAX_RETAINED_REVOKED_SUBAGENTS;
            let mut pruned_ids = HashSet::with_capacity(to_prune);
            for id in &self.order {
                if to_prune == 0 {
                    break;
                }
                if self.agents.get(id).is_some_and(|a| a.revoked) {
                    pruned_ids.insert(id.clone());
                    to_prune -= 1;
                }
            }
            if !pruned_ids.is_empty() {
                self.order.retain(|id| !pruned_ids.contains(id));
                for id in pruned_ids {
                    self.agents.remove(&id);
                }
            }
        }

        Ok(RevokeSubtreeOutcome {
            revoked_agent_ids,
            rolled_back_escrows,
            deferred_escrows,
            purged_handles,
        })
    }

    /// Returns creation-ordered summaries of all tracked subagents, syncing active lineages first.
    pub fn list_summaries(
        &mut self,
        root_provenance: &ProvenanceLabel,
        root_phase: SessionPhase,
        now_unix_s: u64,
    ) -> Vec<SubagentSummary> {
        self.list_summaries_for_caller(root_provenance, root_phase, now_unix_s, None, true)
    }

    /// Returns creation-ordered summaries visible to the caller, syncing active lineages first.
    /// Administrators (`is_admin == true`) and unauthenticated callers (`caller_cert_id.is_none()`)
    /// see all subagents; non-admin cert callers see only subagents matching `caller_cert_id`.
    pub fn list_summaries_for_caller(
        &mut self,
        root_provenance: &ProvenanceLabel,
        root_phase: SessionPhase,
        now_unix_s: u64,
        caller_cert_id: Option<Uuid>,
        is_admin: bool,
    ) -> Vec<SubagentSummary> {
        let ids = self.order.clone();
        for id in &ids {
            let is_active = self
                .agents
                .get(id)
                .is_some_and(|a| a.active && !a.revoked && a.exec.is_some());
            if is_active {
                let _ = self.sync_lineage(id, root_provenance, root_phase);
            }
        }
        let mut out = Vec::with_capacity(ids.len());
        for id in &ids {
            if let Some(agent) = self.agents.get_mut(id) {
                let visible =
                    is_admin || caller_cert_id.is_none() || agent.owner_cert_id == caller_cert_id;
                if visible {
                    out.push(agent.summary(now_unix_s));
                }
            }
        }
        out
    }

    /// Rolls back all remaining active subagent escrows (called during `GuardEngine::drop`).
    pub fn rollback_all_escrows(&mut self) -> Vec<(String, String)> {
        let mut rolled_back = Vec::new();
        for id in &self.order {
            if let Some(escrow) = self
                .agents
                .get_mut(id)
                .and_then(|a| a.exec.as_mut())
                .and_then(|e| e.active_escrow.take())
            {
                let tx_id = escrow.tx_id.clone();
                let _ = escrow.shadow.rollback();
                rolled_back.push((id.clone(), tx_id));
            }
        }
        rolled_back
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardline_core::IntegrityLevel;

    #[test]
    fn label_validation_rejects_empty_long_and_control_chars() {
        assert!(validate_subagent_label("worker-1_a.b/c:d ok").is_ok());
        assert!(validate_subagent_label("").is_err());
        assert!(validate_subagent_label("   ").is_err());
        assert!(validate_subagent_label("bad\nline").is_err());
        assert!(validate_subagent_label("bad\0nul").is_err());
        assert!(validate_subagent_label("bad\ttab").is_err());
        assert!(validate_subagent_label(&"a".repeat(MAX_SUBAGENT_LABEL_LEN)).is_ok());
        assert!(validate_subagent_label(&"a".repeat(MAX_SUBAGENT_LABEL_LEN + 1)).is_err());
    }

    #[test]
    fn enforces_max_depth_and_monotone_taint_inheritance() {
        let mut mgr = SubagentManager::new();
        let mut root_prov = ProvenanceLabel::new_trusted();
        let mut parent: Option<String> = None;
        for d in 1..=MAX_SUBAGENT_DEPTH {
            let s = mgr
                .spawn(
                    format!("lvl-{d}"),
                    parent.clone(),
                    None,
                    None,
                    false,
                    &root_prov,
                    SessionPhase::Setup,
                    1000,
                )
                .unwrap();
            assert_eq!(s.depth, d);
            assert_eq!(s.provenance.integrity, IntegrityLevel::Trusted);
            parent = Some(s.agent_id);
        }
        // Depth 9 fails closed.
        assert!(mgr
            .spawn(
                "lvl-9".into(),
                parent.clone(),
                None,
                None,
                false,
                &root_prov,
                SessionPhase::Setup,
                1000,
            )
            .is_err());

        // Root gets tainted -> syncing deepest descendant ratchets entire chain.
        root_prov.integrity = IntegrityLevel::Untrusted;
        root_prov.record_source("http:untrusted");
        let leaf = parent.unwrap();
        mgr.sync_lineage(&leaf, &root_prov, SessionPhase::Run)
            .unwrap();
        let summaries = mgr.list_summaries(&root_prov, SessionPhase::Run, 1001);
        assert!(summaries
            .iter()
            .all(|s| s.provenance.integrity == IntegrityLevel::Untrusted
                && s.session_phase == SessionPhase::Run));
    }

    #[test]
    fn s4c_h9_m1_m5_monotone_isolated_escrow_owners_and_aggregate_helpers() {
        let mut mgr = SubagentManager::new();
        let root_prov = ProvenanceLabel::new_trusted();
        let owner_a = Uuid::new_v4();
        let owner_b = Uuid::new_v4();

        // Parent with isolated_escrow = false cannot spawn child with isolated_escrow = true.
        let parent_no_escrow = mgr
            .spawn_with_owner(
                "no-escrow-parent".into(),
                None,
                None,
                None,
                false,
                &root_prov,
                SessionPhase::Run,
                1000,
                Some(owner_a),
                Some("org/team-a/worker".into()),
            )
            .unwrap();
        let err = mgr
            .spawn_with_owner(
                "escalate-escrow-child".into(),
                Some(parent_no_escrow.agent_id.clone()),
                None,
                None,
                true,
                &root_prov,
                SessionPhase::Run,
                1001,
                Some(owner_a),
                Some("org/team-a/worker".into()),
            )
            .unwrap_err();
        assert!(err.contains("isolated_escrow"));

        // Child with isolated_escrow = false under parent with isolated_escrow = false succeeds.
        let child_no_escrow = mgr
            .spawn_with_owner(
                "ok-child".into(),
                Some(parent_no_escrow.agent_id.clone()),
                None,
                None,
                false,
                &root_prov,
                SessionPhase::Run,
                1002,
                Some(owner_b),
                Some("org/team-b/sub".into()),
            )
            .unwrap();

        // Parent with isolated_escrow = true CAN spawn child with isolated_escrow = true or false.
        let parent_escrow = mgr
            .spawn_with_owner(
                "escrow-parent".into(),
                None,
                None,
                None,
                true,
                &root_prov,
                SessionPhase::Run,
                1003,
                Some(owner_b),
                Some("org/team-b/lead".into()),
            )
            .unwrap();
        assert!(mgr
            .spawn_with_owner(
                "escrow-child".into(),
                Some(parent_escrow.agent_id.clone()),
                None,
                None,
                true,
                &root_prov,
                SessionPhase::Run,
                1004,
                Some(owner_b),
                Some("org/team-b/sub2".into()),
            )
            .is_ok());

        // ancestor_owners walks child -> parent up to root.
        let owners = mgr.ancestor_owners(&child_no_escrow.agent_id);
        assert_eq!(
            owners,
            vec![
                (Some(owner_b), Some("org/team-b/sub".into())),
                (Some(owner_a), Some("org/team-a/worker".into())),
            ]
        );
        assert!(mgr.ancestor_owners(ROOT_AGENT_ID).is_empty());

        // list_summaries_for_caller filters non-admin cert callers to their own subagents.
        let visible_a = mgr.list_summaries_for_caller(
            &root_prov,
            SessionPhase::Run,
            1005,
            Some(owner_a),
            false,
        );
        assert_eq!(visible_a.len(), 1);
        assert_eq!(visible_a[0].agent_id, parent_no_escrow.agent_id);

        let visible_b = mgr.list_summaries_for_caller(
            &root_prov,
            SessionPhase::Run,
            1005,
            Some(owner_b),
            false,
        );
        assert_eq!(visible_b.len(), 3);

        let visible_admin =
            mgr.list_summaries_for_caller(&root_prov, SessionPhase::Run, 1005, Some(owner_a), true);
        assert_eq!(visible_admin.len(), 4);

        // total_opaque_bytes aggregates across all active subagents.
        assert_eq!(mgr.total_opaque_bytes(), 0);
        assert_eq!(mgr.active_escrow_count(), 0);
        let mut st = mgr.take_exec_state(&parent_no_escrow.agent_id).unwrap();
        let _ = st
            .opaque_registry
            .mint(
                vec![b'K'; 128],
                ProvenanceLabel::new_trusted(),
                vec![],
                true,
                1005,
                Some(60),
            )
            .unwrap();
        mgr.restore_exec_state(&parent_no_escrow.agent_id, st);
        assert_eq!(mgr.total_opaque_bytes(), 128);
    }
}
