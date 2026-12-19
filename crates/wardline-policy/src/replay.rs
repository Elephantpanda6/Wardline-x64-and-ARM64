#![forbid(unsafe_code)]

//! Semantic policy diffing and audit-record policy replay simulator.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use wardline_core::binary::{BinaryArch, BinaryFormat, BinaryInfo};
use wardline_core::path::{is_host_prefix_match, normalize_host_lexical_path};
use wardline_core::pe::PeClass;
use wardline_core::{ActionRequest, ArchExecutionMode, Decision, NetMethod, TargetArch, TargetOs};

use crate::eval::{evaluate_action_explained, ExecContext};
use crate::manifest::{
    CompiledPolicy, DestinationAlias, DestinationRule, EgressMode, WorkspaceMode,
};
use crate::sessions::SessionPhase;

/// Security posture classification for a single policy change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Tightened,
    Loosened,
    Modified,
}

impl ChangeKind {
    fn tag(self) -> &'static str {
        match self {
            Self::Tightened => "TIGHTENED",
            Self::Loosened => "LOOSENED",
            Self::Modified => "MODIFIED",
        }
    }
}

/// A single semantic difference between two compiled Wardline policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyChange {
    pub section: String,
    pub field: String,
    pub kind: ChangeKind,
    pub old_value: String,
    pub new_value: String,
    pub summary: String,
}

/// Full semantic diff comparing security posture across two compiled Wardline policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiff {
    pub old_policy: String,
    pub new_policy: String,
    pub tightened_count: usize,
    pub loosened_count: usize,
    pub modified_count: usize,
    pub changes: Vec<PolicyChange>,
}

impl PolicyDiff {
    /// Returns `true` if any change weakened or broadened permissions relative to `old_policy`.
    pub fn has_loosened(&self) -> bool {
        self.loosened_count > 0
    }

    /// Renders a human-readable summary of all policy changes grouped by posture impact.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Semantic Policy Diff: '{}' -> '{}'",
            self.old_policy, self.new_policy
        );
        let _ = writeln!(
            out,
            "  summary: {} tightened, {} loosened, {} modified (total: {})",
            self.tightened_count,
            self.loosened_count,
            self.modified_count,
            self.changes.len()
        );
        if self.changes.is_empty() {
            out.push_str("  (no semantic changes)\n");
        } else {
            for change in &self.changes {
                let _ = writeln!(
                    out,
                    "  [{}] {}.{}: {} -> {} ({})",
                    change.kind.tag(),
                    change.section,
                    change.field,
                    change.old_value,
                    change.new_value,
                    change.summary
                );
            }
        }
        out
    }
}

struct DiffBuilder {
    changes: Vec<PolicyChange>,
}

impl DiffBuilder {
    fn new() -> Self {
        Self {
            changes: Vec::new(),
        }
    }

    fn add(&mut self, change: PolicyChange) {
        self.changes.push(change);
    }

    fn compare_bool_stricter_when_true(
        &mut self,
        section: &str,
        field: &str,
        old: bool,
        new: bool,
    ) {
        if old == new {
            return;
        }
        let (kind, summary) = if new {
            (
                ChangeKind::Tightened,
                format!("enabled protective guard {section}.{field}"),
            )
        } else {
            (
                ChangeKind::Loosened,
                format!("disabled protective guard {section}.{field}"),
            )
        };
        self.add(PolicyChange {
            section: section.to_string(),
            field: field.to_string(),
            kind,
            old_value: old.to_string(),
            new_value: new.to_string(),
            summary,
        });
    }

    fn compare_bool_looser_when_true(&mut self, section: &str, field: &str, old: bool, new: bool) {
        if old == new {
            return;
        }
        let (kind, summary) = if new {
            (
                ChangeKind::Loosened,
                format!("enabled permissive option {section}.{field}"),
            )
        } else {
            (
                ChangeKind::Tightened,
                format!("disabled permissive option {section}.{field}"),
            )
        };
        self.add(PolicyChange {
            section: section.to_string(),
            field: field.to_string(),
            kind,
            old_value: old.to_string(),
            new_value: new.to_string(),
            summary,
        });
    }

    fn compare_limit_u64(&mut self, section: &str, field: &str, old: u64, new: u64) {
        if old == new {
            return;
        }
        let (kind, summary) = if new < old {
            (
                ChangeKind::Tightened,
                format!("reduced resource limit {section}.{field} from {old} to {new}"),
            )
        } else {
            (
                ChangeKind::Loosened,
                format!("increased resource limit {section}.{field} from {old} to {new}"),
            )
        };
        self.add(PolicyChange {
            section: section.to_string(),
            field: field.to_string(),
            kind,
            old_value: old.to_string(),
            new_value: new.to_string(),
            summary,
        });
    }

    fn compare_optional_limit_u64(
        &mut self,
        section: &str,
        field: &str,
        old: Option<u64>,
        new: Option<u64>,
    ) {
        if old == new {
            return;
        }
        let fmt_opt = |v: Option<u64>| match v {
            Some(n) => n.to_string(),
            None => "unlimited".to_string(),
        };
        let (kind, summary) = match (old, new) {
            (None, Some(n)) => (
                ChangeKind::Tightened,
                format!("capped {section}.{field} at {n}"),
            ),
            (Some(o), None) => (
                ChangeKind::Loosened,
                format!("removed cap on {section}.{field} (was {o})"),
            ),
            (Some(o), Some(n)) if n < o => (
                ChangeKind::Tightened,
                format!("reduced cap on {section}.{field} from {o} to {n}"),
            ),
            (Some(o), Some(n)) => (
                ChangeKind::Loosened,
                format!("increased cap on {section}.{field} from {o} to {n}"),
            ),
            (None, None) => return,
        };
        self.add(PolicyChange {
            section: section.to_string(),
            field: field.to_string(),
            kind,
            old_value: fmt_opt(old),
            new_value: fmt_opt(new),
            summary,
        });
    }

    fn compare_allow_set(&mut self, section: &str, field: &str, old: &[String], new: &[String]) {
        let old_set: BTreeSet<&str> = old.iter().map(String::as_str).collect();
        let new_set: BTreeSet<&str> = new.iter().map(String::as_str).collect();
        for added in new_set.difference(&old_set) {
            self.add(PolicyChange {
                section: section.to_string(),
                field: field.to_string(),
                kind: ChangeKind::Loosened,
                old_value: "<absent>".to_string(),
                new_value: (*added).to_string(),
                summary: format!("added '{added}' to {section}.{field}"),
            });
        }
        for removed in old_set.difference(&new_set) {
            self.add(PolicyChange {
                section: section.to_string(),
                field: field.to_string(),
                kind: ChangeKind::Tightened,
                old_value: (*removed).to_string(),
                new_value: "<absent>".to_string(),
                summary: format!("removed '{removed}' from {section}.{field}"),
            });
        }
    }

    fn compare_allowlist_where_empty_means_any(
        &mut self,
        section: &str,
        field: &str,
        old: &[String],
        new: &[String],
    ) {
        match (old.is_empty(), new.is_empty()) {
            (true, true) => {}
            (true, false) => {
                self.add(PolicyChange {
                    section: section.to_string(),
                    field: field.to_string(),
                    kind: ChangeKind::Tightened,
                    old_value: "<unrestricted>".to_string(),
                    new_value: format!("{new:?}"),
                    summary: format!("introduced strict allowlist for {section}.{field}"),
                });
            }
            (false, true) => {
                self.add(PolicyChange {
                    section: section.to_string(),
                    field: field.to_string(),
                    kind: ChangeKind::Loosened,
                    old_value: format!("{old:?}"),
                    new_value: "<unrestricted>".to_string(),
                    summary: format!("cleared allowlist for {section}.{field} (now unrestricted)"),
                });
            }
            (false, false) => self.compare_allow_set(section, field, old, new),
        }
    }

    fn compare_deny_set(
        &mut self,
        section: &str,
        field: &str,
        old: &[String],
        new: &[String],
        case_insensitive: bool,
    ) {
        let mut old_map: BTreeMap<String, &str> = BTreeMap::new();
        for item in old {
            let key = if case_insensitive {
                item.to_ascii_lowercase()
            } else {
                item.clone()
            };
            old_map.entry(key).or_insert(item.as_str());
        }
        let mut new_map: BTreeMap<String, &str> = BTreeMap::new();
        for item in new {
            let key = if case_insensitive {
                item.to_ascii_lowercase()
            } else {
                item.clone()
            };
            new_map.entry(key).or_insert(item.as_str());
        }

        for (k, &added) in &new_map {
            if !old_map.contains_key(k) {
                self.add(PolicyChange {
                    section: section.to_string(),
                    field: field.to_string(),
                    kind: ChangeKind::Tightened,
                    old_value: "<absent>".to_string(),
                    new_value: added.to_string(),
                    summary: format!("added denial entry '{added}' to {section}.{field}"),
                });
            }
        }
        for (k, &removed) in &old_map {
            if !new_map.contains_key(k) {
                self.add(PolicyChange {
                    section: section.to_string(),
                    field: field.to_string(),
                    kind: ChangeKind::Loosened,
                    old_value: removed.to_string(),
                    new_value: "<absent>".to_string(),
                    summary: format!("removed denial entry '{removed}' from {section}.{field}"),
                });
            }
        }
    }

    fn compare_deny_paths(&mut self, section: &str, field: &str, old: &[String], new: &[String]) {
        let mut old_map: BTreeMap<String, &str> = BTreeMap::new();
        for item in old {
            let key = operator_forbid_path_key(item);
            old_map.entry(key).or_insert(item.as_str());
        }
        let mut new_map: BTreeMap<String, &str> = BTreeMap::new();
        for item in new {
            let key = operator_forbid_path_key(item);
            new_map.entry(key).or_insert(item.as_str());
        }

        for (k, &added) in &new_map {
            if !old_map.contains_key(k) {
                self.add(PolicyChange {
                    section: section.to_string(),
                    field: field.to_string(),
                    kind: ChangeKind::Tightened,
                    old_value: "<absent>".to_string(),
                    new_value: added.to_string(),
                    summary: format!("added denial entry '{added}' to {section}.{field}"),
                });
            }
        }
        for (k, &removed) in &old_map {
            if !new_map.contains_key(k) {
                self.add(PolicyChange {
                    section: section.to_string(),
                    field: field.to_string(),
                    kind: ChangeKind::Loosened,
                    old_value: removed.to_string(),
                    new_value: "<absent>".to_string(),
                    summary: format!("removed denial entry '{removed}' from {section}.{field}"),
                });
            }
        }
    }

    fn finish(self, old_policy: String, new_policy: String) -> PolicyDiff {
        let mut tightened_count = 0usize;
        let mut loosened_count = 0usize;
        let mut modified_count = 0usize;
        for c in &self.changes {
            match c.kind {
                ChangeKind::Tightened => tightened_count += 1,
                ChangeKind::Loosened => loosened_count += 1,
                ChangeKind::Modified => modified_count += 1,
            }
        }
        PolicyDiff {
            old_policy,
            new_policy,
            tightened_count,
            loosened_count,
            modified_count,
            changes: self.changes,
        }
    }
}

fn arch_mode_rank(mode: ArchExecutionMode) -> u8 {
    match mode {
        ArchExecutionMode::AllowPrismX64 => 0,
        ArchExecutionMode::AllowArm64Ec => 1,
        ArchExecutionMode::StrictNative => 2,
    }
}

fn egress_mode_rank(mode: EgressMode) -> u8 {
    match mode {
        EgressMode::DirectAllowed => 0,
        EgressMode::ProxyOnly => 1,
        EgressMode::Blocked => 2,
    }
}

fn egress_mode_str(mode: EgressMode) -> &'static str {
    match mode {
        EgressMode::Blocked => "blocked",
        EgressMode::ProxyOnly => "proxy_only",
        EgressMode::DirectAllowed => "direct_allowed",
    }
}

fn workspace_mode_rank(mode: WorkspaceMode) -> u8 {
    match mode {
        WorkspaceMode::InPlace => 0,
        WorkspaceMode::SessionCopy => 1,
        WorkspaceMode::Escrow => 2,
    }
}

fn compare_destination_aliases(
    builder: &mut DiffBuilder,
    old_aliases: &[DestinationAlias],
    new_aliases: &[DestinationAlias],
) {
    compare_destination_aliases_in_section(
        builder,
        "network.destinations",
        old_aliases,
        new_aliases,
    );
}

fn operator_forbid_path_key(raw: &str) -> String {
    let norm = normalize_host_lexical_path(raw).unwrap_or_else(|_| raw.to_string());
    if crate::diff::path_is_case_insensitive(raw) {
        norm.to_ascii_lowercase()
    } else {
        norm
    }
}

fn format_destination_alias_entry(alias: &DestinationAlias) -> String {
    serde_json::to_string(alias).unwrap_or_else(|_| format!("{alias:?}"))
}

fn compare_destination_aliases_in_section(
    builder: &mut DiffBuilder,
    base_section: &str,
    old_aliases: &[DestinationAlias],
    new_aliases: &[DestinationAlias],
) {
    let mut old_map: BTreeMap<String, Vec<&DestinationAlias>> = BTreeMap::new();
    for a in old_aliases {
        old_map
            .entry(a.alias.to_ascii_lowercase())
            .or_default()
            .push(a);
    }
    let mut new_map: BTreeMap<String, Vec<&DestinationAlias>> = BTreeMap::new();
    for a in new_aliases {
        new_map
            .entry(a.alias.to_ascii_lowercase())
            .or_default()
            .push(a);
    }

    for (key, new_entries) in &new_map {
        if !old_map.contains_key(key) {
            for &new_a in new_entries {
                builder.add(PolicyChange {
                    section: base_section.to_string(),
                    field: new_a.alias.clone(),
                    kind: ChangeKind::Loosened,
                    old_value: "<absent>".to_string(),
                    new_value: new_a.host.clone(),
                    summary: format!("added destination alias '{}' ({})", new_a.alias, new_a.host),
                });
            }
        }
    }
    for (key, old_entries) in &old_map {
        if !new_map.contains_key(key) {
            for &old_a in old_entries {
                builder.add(PolicyChange {
                    section: base_section.to_string(),
                    field: old_a.alias.clone(),
                    kind: ChangeKind::Tightened,
                    old_value: old_a.host.clone(),
                    new_value: "<absent>".to_string(),
                    summary: format!(
                        "removed destination alias '{}' ({})",
                        old_a.alias, old_a.host
                    ),
                });
            }
        }
    }

    for (key, old_entries) in &old_map {
        let Some(new_entries) = new_map.get(key) else {
            continue;
        };
        if old_entries.len() == 1 && new_entries.len() == 1 {
            let old_a = old_entries[0];
            let new_a = new_entries[0];
            if old_a == new_a {
                continue;
            }
            let sec = format!("{base_section}.{}", new_a.alias);
            if old_a.host != new_a.host {
                builder.add(PolicyChange {
                    section: sec.clone(),
                    field: "host".to_string(),
                    kind: ChangeKind::Loosened,
                    old_value: old_a.host.clone(),
                    new_value: new_a.host.clone(),
                    summary: format!(
                        "changed destination alias '{}' host (conservative fail-closed review required)",
                        new_a.alias
                    ),
                });
            }
            builder.compare_allowlist_where_empty_means_any(
                &sec,
                "methods",
                &old_a.methods,
                &new_a.methods,
            );
            builder.compare_allowlist_where_empty_means_any(
                &sec,
                "paths",
                &old_a.paths,
                &new_a.paths,
            );
            if old_a.bind_grant != new_a.bind_grant {
                let kind = match (&old_a.bind_grant, &new_a.bind_grant) {
                    (None, Some(_)) => ChangeKind::Tightened,
                    _ => ChangeKind::Loosened,
                };
                builder.add(PolicyChange {
                    section: sec.clone(),
                    field: "bind_grant".to_string(),
                    kind,
                    old_value: format!("{:?}", old_a.bind_grant),
                    new_value: format!("{:?}", new_a.bind_grant),
                    summary: format!("updated bind_grant on destination alias '{}'", new_a.alias),
                });
            }
            builder.compare_optional_limit_u64(
                &sec,
                "max_bytes_total",
                old_a.max_bytes_total,
                new_a.max_bytes_total,
            );
            builder.compare_optional_limit_u64(
                &sec,
                "max_requests",
                old_a.max_requests,
                new_a.max_requests,
            );
            builder.compare_bool_looser_when_true(
                &sec,
                "trusted_source",
                old_a.trusted_source,
                new_a.trusted_source,
            );
            builder.compare_bool_looser_when_true(
                &sec,
                "allow_confidential_egress",
                old_a.allow_confidential_egress,
                new_a.allow_confidential_egress,
            );
        } else {
            let mut old_counts: BTreeMap<String, (usize, &DestinationAlias)> = BTreeMap::new();
            for &old_a in old_entries {
                let sig = format_destination_alias_entry(old_a);
                let entry = old_counts.entry(sig).or_insert((0, old_a));
                entry.0 += 1;
            }
            let mut new_counts: BTreeMap<String, (usize, &DestinationAlias)> = BTreeMap::new();
            for &new_a in new_entries {
                let sig = format_destination_alias_entry(new_a);
                let entry = new_counts.entry(sig).or_insert((0, new_a));
                entry.0 += 1;
            }

            for (sig, &(new_cnt, new_a)) in &new_counts {
                let old_cnt = old_counts.get(sig).map_or(0, |(c, _)| *c);
                for _ in old_cnt..new_cnt {
                    builder.add(PolicyChange {
                        section: base_section.to_string(),
                        field: new_a.alias.clone(),
                        kind: ChangeKind::Loosened,
                        old_value: "<absent>".to_string(),
                        new_value: sig.clone(),
                        summary: format!(
                            "added duplicate destination alias entry '{}' ({})",
                            new_a.alias, new_a.host
                        ),
                    });
                }
            }
            for (sig, &(old_cnt, old_a)) in &old_counts {
                let new_cnt = new_counts.get(sig).map_or(0, |(c, _)| *c);
                for _ in new_cnt..old_cnt {
                    builder.add(PolicyChange {
                        section: base_section.to_string(),
                        field: old_a.alias.clone(),
                        kind: ChangeKind::Tightened,
                        old_value: sig.clone(),
                        new_value: "<absent>".to_string(),
                        summary: format!(
                            "removed duplicate destination alias entry '{}' ({})",
                            old_a.alias, old_a.host
                        ),
                    });
                }
            }
        }
    }
}

fn canonical_destination_rule_key(rule: &DestinationRule) -> String {
    let path = if rule.allow_subpaths {
        if rule.path_prefix == "/" {
            "/**".to_string()
        } else {
            format!("{}/**", rule.path_prefix)
        }
    } else {
        rule.path_prefix.clone()
    };
    format!(
        "{}://{}:{}{}",
        rule.scheme, rule.host_pattern, rule.port, path
    )
}

fn canonical_non_alias_rules(policy: &CompiledPolicy) -> Vec<String> {
    policy
        .destination_rules
        .iter()
        .filter(|r| r.alias.is_none())
        .map(canonical_destination_rule_key)
        .collect()
}

fn active_effective_aliases(policy: &CompiledPolicy) -> Vec<DestinationAlias> {
    let active_names: BTreeSet<String> = policy
        .destination_rules
        .iter()
        .filter_map(|r| r.alias.as_ref().map(|a| a.to_ascii_lowercase()))
        .collect();
    policy
        .manifest
        .network
        .destinations
        .iter()
        .filter(|d| active_names.contains(&d.alias.to_ascii_lowercase()))
        .cloned()
        .collect()
}

fn fs_root_specificity(root: &str) -> usize {
    let trimmed = root.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() || trimmed == "." {
        0
    } else {
        trimmed.len()
    }
}

fn compare_workspace_read_roots(
    builder: &mut DiffBuilder,
    old_read_roots: &[String],
    new_read_roots: &[String],
    new_write_roots: &[String],
) {
    let old_set: BTreeSet<&str> = old_read_roots.iter().map(String::as_str).collect();
    let new_set: BTreeSet<&str> = new_read_roots.iter().map(String::as_str).collect();

    for added in new_set.difference(&old_set) {
        builder.add(PolicyChange {
            section: "filesystem".to_string(),
            field: "workspace_read".to_string(),
            kind: ChangeKind::Loosened,
            old_value: "<absent>".to_string(),
            new_value: (*added).to_string(),
            summary: format!("added '{added}' to filesystem.workspace_read"),
        });
    }
    for removed in old_set.difference(&new_set) {
        let removed_len = fs_root_specificity(removed);
        let unblocks_write = new_write_roots.iter().any(|w| {
            let write_len = fs_root_specificity(w);
            is_host_prefix_match(removed, w) && removed_len > write_len
        });
        let (kind, summary) = if unblocks_write {
            (
                ChangeKind::Loosened,
                format!(
                    "removed more-specific read-only override '{removed}' from filesystem.workspace_read (unblocks writes under broader workspace_write)"
                ),
            )
        } else {
            (
                ChangeKind::Tightened,
                format!("removed '{removed}' from filesystem.workspace_read"),
            )
        };
        builder.add(PolicyChange {
            section: "filesystem".to_string(),
            field: "workspace_read".to_string(),
            kind,
            old_value: (*removed).to_string(),
            new_value: "<absent>".to_string(),
            summary,
        });
    }
}

fn compare_session_phase(
    builder: &mut DiffBuilder,
    phase: SessionPhase,
    old: &CompiledPolicy,
    new: &CompiledPolicy,
) {
    let phase_name = match phase {
        SessionPhase::Setup => "setup",
        SessionPhase::Run => "run",
    };
    let old_phase = match phase {
        SessionPhase::Setup => old.manifest.session.as_ref().and_then(|s| s.setup.as_ref()),
        SessionPhase::Run => old.manifest.session.as_ref().and_then(|s| s.run.as_ref()),
    };
    let new_phase = match phase {
        SessionPhase::Setup => new.manifest.session.as_ref().and_then(|s| s.setup.as_ref()),
        SessionPhase::Run => new.manifest.session.as_ref().and_then(|s| s.run.as_ref()),
    };
    if old_phase.is_none() && new_phase.is_none() {
        return;
    }

    let old_eff = old.with_session_phase(phase);
    let new_eff = new.with_session_phase(phase);
    let sec = format!("session.{phase_name}");
    let mut phase_b = DiffBuilder::new();

    // 1. Effective egress_mode
    let old_mode = old_eff.manifest.network.egress_mode;
    let new_mode = new_eff.manifest.network.egress_mode;
    if old_mode != new_mode {
        let kind = if egress_mode_rank(new_mode) > egress_mode_rank(old_mode) {
            ChangeKind::Tightened
        } else {
            ChangeKind::Loosened
        };
        phase_b.add(PolicyChange {
            section: sec.clone(),
            field: "egress_mode".to_string(),
            kind,
            old_value: egress_mode_str(old_mode).to_string(),
            new_value: egress_mode_str(new_mode).to_string(),
            summary: format!(
                "changed effective {sec}.egress_mode {} -> {}",
                egress_mode_str(old_mode),
                egress_mode_str(new_mode)
            ),
        });
    }

    // 2. Effective allowed_destinations & destination_rules
    let old_dest_rules = canonical_non_alias_rules(&old_eff);
    let new_dest_rules = canonical_non_alias_rules(&new_eff);
    phase_b.compare_allow_set(
        &sec,
        "allowed_destinations",
        &old_dest_rules,
        &new_dest_rules,
    );

    let old_eff_aliases = active_effective_aliases(&old_eff);
    let new_eff_aliases = active_effective_aliases(&new_eff);
    compare_destination_aliases_in_section(
        &mut phase_b,
        &format!("{sec}.destinations"),
        &old_eff_aliases,
        &new_eff_aliases,
    );

    // 3. Effective allow_binaries (empty phase allow_binaries inherits top-level allow_binaries)
    phase_b.compare_allowlist_where_empty_means_any(
        &sec,
        "allow_binaries",
        &old_eff.manifest.execution.allow_binaries,
        &new_eff.manifest.execution.allow_binaries,
    );

    let any_loosened = phase_b
        .changes
        .iter()
        .any(|c| c.kind == ChangeKind::Loosened);
    let any_tightened = phase_b
        .changes
        .iter()
        .any(|c| c.kind == ChangeKind::Tightened);
    let summary_kind = if any_loosened {
        ChangeKind::Loosened
    } else if any_tightened {
        ChangeKind::Tightened
    } else {
        ChangeKind::Modified
    };

    match (old_phase, new_phase) {
        (None, Some(np)) => {
            builder.add(PolicyChange {
                section: "session".to_string(),
                field: phase_name.to_string(),
                kind: summary_kind,
                old_value: "<absent>".to_string(),
                new_value: format!("{np:?}"),
                summary: format!("added [session.{phase_name}] phase override"),
            });
        }
        (Some(op), None) => {
            builder.add(PolicyChange {
                section: "session".to_string(),
                field: phase_name.to_string(),
                kind: summary_kind,
                old_value: format!("{op:?}"),
                new_value: "<absent>".to_string(),
                summary: format!("removed [session.{phase_name}] phase override"),
            });
        }
        (Some(_), Some(_)) | (None, None) => {}
    }

    for change in phase_b.changes {
        builder.add(change);
    }
}

fn normalize_cedar_statements(src: &str) -> BTreeSet<String> {
    let mut statements = BTreeSet::new();
    let mut current = String::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut in_line_comment = false;
    let mut pending_space = false;

    let mut chars = src.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_line_comment {
            if ch == '\n' {
                in_line_comment = false;
                if !current.is_empty() {
                    pending_space = true;
                }
            }
            continue;
        }

        if in_string {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }

        if ch == '/' && chars.peek() == Some(&'/') {
            let _ = chars.next();
            in_line_comment = true;
            continue;
        }

        if ch == ';' {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                statements.insert(trimmed.to_string());
            }
            current.clear();
            pending_space = false;
            continue;
        }

        if ch == '"' {
            if pending_space && !current.is_empty() {
                current.push(' ');
            }
            pending_space = false;
            in_string = true;
            escaped = false;
            current.push(ch);
            continue;
        }

        if ch.is_whitespace() {
            if !current.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space && !current.is_empty() {
                current.push(' ');
            }
            pending_space = false;
            current.push(ch);
        }
    }

    let trailing = current.trim();
    if !trailing.is_empty() {
        statements.insert(trailing.to_string());
    }
    statements
}

fn append_cedar_diff(builder: &mut DiffBuilder, old_cedar: Option<&str>, new_cedar: Option<&str>) {
    match (old_cedar, new_cedar) {
        (None, None) => {}
        (None, Some(new_src)) => {
            let count = normalize_cedar_statements(new_src).len();
            builder.add(PolicyChange {
                section: "cedar".to_string(),
                field: "policies".to_string(),
                kind: ChangeKind::Tightened,
                old_value: "<absent>".to_string(),
                new_value: format!("{count} rules"),
                summary: "enabled secondary Cedar ABAC policy intersection".to_string(),
            });
        }
        (Some(old_src), None) => {
            let count = normalize_cedar_statements(old_src).len();
            builder.add(PolicyChange {
                section: "cedar".to_string(),
                field: "policies".to_string(),
                kind: ChangeKind::Loosened,
                old_value: format!("{count} rules"),
                new_value: "<absent>".to_string(),
                summary: "removed secondary Cedar ABAC policy intersection".to_string(),
            });
        }
        (Some(old_src), Some(new_src)) => {
            let old_stmts = normalize_cedar_statements(old_src);
            let new_stmts = normalize_cedar_statements(new_src);
            for added in new_stmts.difference(&old_stmts) {
                let kind = if added.starts_with("forbid") {
                    ChangeKind::Tightened
                } else if added.starts_with("permit") {
                    ChangeKind::Loosened
                } else {
                    ChangeKind::Modified
                };
                builder.add(PolicyChange {
                    section: "cedar".to_string(),
                    field: "rule".to_string(),
                    kind,
                    old_value: "<absent>".to_string(),
                    new_value: added.clone(),
                    summary: "added Cedar policy rule".to_string(),
                });
            }
            for removed in old_stmts.difference(&new_stmts) {
                let kind = if removed.starts_with("forbid") {
                    ChangeKind::Loosened
                } else if removed.starts_with("permit") {
                    ChangeKind::Tightened
                } else {
                    ChangeKind::Modified
                };
                builder.add(PolicyChange {
                    section: "cedar".to_string(),
                    field: "rule".to_string(),
                    kind,
                    old_value: removed.clone(),
                    new_value: "<absent>".to_string(),
                    summary: "removed Cedar policy rule".to_string(),
                });
            }
        }
    }
}

/// Computes a comprehensive semantic security-posture diff between two compiled policies.
pub fn diff_policies(old: &CompiledPolicy, new: &CompiledPolicy) -> PolicyDiff {
    diff_policies_with_cedar(old, new, None, None)
}

/// Alias for [`diff_policies`] exposed at the crate root without colliding with `diff::diff_policies`.
pub fn semantic_diff_policies(old: &CompiledPolicy, new: &CompiledPolicy) -> PolicyDiff {
    diff_policies(old, new)
}

/// Computes a semantic security-posture diff including optional secondary Cedar ABAC policy files.
pub fn diff_policies_with_cedar(
    old: &CompiledPolicy,
    new: &CompiledPolicy,
    old_cedar: Option<&str>,
    new_cedar: Option<&str>,
) -> PolicyDiff {
    let mut b = DiffBuilder::new();
    let om = &old.manifest;
    let nm = &new.manifest;

    // 1. Architecture
    if om.architecture.mode != nm.architecture.mode {
        let kind = if arch_mode_rank(nm.architecture.mode) > arch_mode_rank(om.architecture.mode) {
            ChangeKind::Tightened
        } else {
            ChangeKind::Loosened
        };
        b.add(PolicyChange {
            section: "architecture".to_string(),
            field: "mode".to_string(),
            kind,
            old_value: format!("{:?}", om.architecture.mode),
            new_value: format!("{:?}", nm.architecture.mode),
            summary: "changed binary architecture execution policy".to_string(),
        });
    }

    // 2. Execution
    if om.execution.isolation != nm.execution.isolation {
        let kind = if nm.execution.isolation > om.execution.isolation {
            ChangeKind::Tightened
        } else {
            ChangeKind::Loosened
        };
        b.add(PolicyChange {
            section: "execution".to_string(),
            field: "isolation".to_string(),
            kind,
            old_value: om.execution.isolation.as_str().to_string(),
            new_value: nm.execution.isolation.as_str().to_string(),
            summary: format!(
                "changed sandbox isolation tier {} -> {}",
                om.execution.isolation.as_str(),
                nm.execution.isolation.as_str()
            ),
        });
    }
    if om.execution.working_dir != nm.execution.working_dir {
        b.add(PolicyChange {
            section: "execution".to_string(),
            field: "working_dir".to_string(),
            kind: ChangeKind::Modified,
            old_value: om.execution.working_dir.clone(),
            new_value: nm.execution.working_dir.clone(),
            summary: "changed default execution working_dir".to_string(),
        });
    }
    b.compare_bool_looser_when_true(
        "execution",
        "inherit_env",
        om.execution.inherit_env,
        nm.execution.inherit_env,
    );
    b.compare_allow_set(
        "execution",
        "allowed_env",
        &om.execution.allowed_env,
        &nm.execution.allowed_env,
    );
    b.compare_allowlist_where_empty_means_any(
        "execution",
        "allow_binaries",
        &om.execution.allow_binaries,
        &nm.execution.allow_binaries,
    );
    b.compare_bool_stricter_when_true(
        "execution",
        "deny_scripts",
        om.execution.deny_scripts,
        nm.execution.deny_scripts,
    );
    b.compare_bool_stricter_when_true(
        "execution",
        "deny_lolbins",
        om.execution.deny_lolbins,
        nm.execution.deny_lolbins,
    );
    b.compare_bool_looser_when_true(
        "execution",
        "allow_workspace_binaries",
        om.execution.allow_workspace_binaries,
        nm.execution.allow_workspace_binaries,
    );
    b.compare_bool_looser_when_true(
        "execution",
        "allow_inline_shell",
        om.execution.allow_inline_shell,
        nm.execution.allow_inline_shell,
    );
    b.compare_bool_looser_when_true(
        "execution",
        "allow_degraded_linux_l1_without_userns",
        om.execution.allow_degraded_linux_l1_without_userns,
        nm.execution.allow_degraded_linux_l1_without_userns,
    );
    b.compare_limit_u64(
        "execution",
        "max_memory_mb",
        om.execution.max_memory_mb,
        nm.execution.max_memory_mb,
    );
    b.compare_limit_u64(
        "execution",
        "timeout_ms",
        u64::from(om.execution.timeout_ms),
        u64::from(nm.execution.timeout_ms),
    );
    b.compare_limit_u64(
        "execution",
        "max_processes",
        u64::from(om.execution.max_processes),
        u64::from(nm.execution.max_processes),
    );
    b.compare_limit_u64(
        "execution",
        "cpu_rate_percent",
        u64::from(om.execution.cpu_rate_percent),
        u64::from(nm.execution.cpu_rate_percent),
    );
    b.compare_limit_u64(
        "execution",
        "max_output_bytes",
        om.execution.max_output_bytes as u64,
        nm.execution.max_output_bytes as u64,
    );
    b.compare_bool_stricter_when_true("execution", "acg", om.execution.acg, nm.execution.acg);
    b.compare_bool_stricter_when_true(
        "execution",
        "cet_shadow_stack",
        om.execution.cet_shadow_stack,
        nm.execution.cet_shadow_stack,
    );
    if om.execution.l2_image_pubkey_hex != nm.execution.l2_image_pubkey_hex {
        let (kind, summary) = match (
            om.execution.l2_image_pubkey_hex.as_deref(),
            nm.execution.l2_image_pubkey_hex.as_deref(),
        ) {
            (None, Some(new_pk)) if !new_pk.trim().is_empty() => (
                ChangeKind::Tightened,
                "pinned L2 microVM image signing public key trust anchor".to_string(),
            ),
            (Some(_), None) => (
                ChangeKind::Loosened,
                "removed L2 microVM image signing public key trust anchor".to_string(),
            ),
            (Some(old_pk), Some(new_pk)) if !old_pk.eq_ignore_ascii_case(new_pk) => (
                ChangeKind::Loosened,
                "changed L2 microVM image signing public key trust anchor".to_string(),
            ),
            _ => (
                ChangeKind::Modified,
                "updated execution.l2_image_pubkey_hex".to_string(),
            ),
        };
        b.add(PolicyChange {
            section: "execution".to_string(),
            field: "l2_image_pubkey_hex".to_string(),
            kind,
            old_value: om
                .execution
                .l2_image_pubkey_hex
                .clone()
                .unwrap_or_else(|| "<none>".to_string()),
            new_value: nm
                .execution
                .l2_image_pubkey_hex
                .clone()
                .unwrap_or_else(|| "<none>".to_string()),
            summary,
        });
    }
    if om.execution.l2_image_dir != nm.execution.l2_image_dir {
        b.add(PolicyChange {
            section: "execution".to_string(),
            field: "l2_image_dir".to_string(),
            kind: ChangeKind::Modified,
            old_value: om
                .execution
                .l2_image_dir
                .clone()
                .unwrap_or_else(|| "<none>".to_string()),
            new_value: nm
                .execution
                .l2_image_dir
                .clone()
                .unwrap_or_else(|| "<none>".to_string()),
            summary: "changed L2 microVM image directory".to_string(),
        });
    }
    if om.execution.l2_vsock_port != nm.execution.l2_vsock_port {
        b.add(PolicyChange {
            section: "execution".to_string(),
            field: "l2_vsock_port".to_string(),
            kind: ChangeKind::Modified,
            old_value: om
                .execution
                .l2_vsock_port
                .map_or_else(|| "<none>".to_string(), |p| p.to_string()),
            new_value: nm
                .execution
                .l2_vsock_port
                .map_or_else(|| "<none>".to_string(), |p| p.to_string()),
            summary: "changed L2 microVM vsock port".to_string(),
        });
    }

    // 3. Filesystem
    compare_workspace_read_roots(&mut b, &old.read_roots, &new.read_roots, &new.write_roots);
    b.compare_allow_set(
        "filesystem",
        "workspace_write",
        &old.write_roots,
        &new.write_roots,
    );
    b.compare_deny_set(
        "filesystem",
        "denied_prefixes",
        &old.denied_prefixes_raw_lc,
        &new.denied_prefixes_raw_lc,
        true,
    );
    if om.filesystem.workspace_mode != nm.filesystem.workspace_mode {
        let kind = if workspace_mode_rank(nm.filesystem.workspace_mode)
            > workspace_mode_rank(om.filesystem.workspace_mode)
        {
            ChangeKind::Tightened
        } else {
            ChangeKind::Loosened
        };
        b.add(PolicyChange {
            section: "filesystem".to_string(),
            field: "workspace_mode".to_string(),
            kind,
            old_value: format!("{:?}", om.filesystem.workspace_mode),
            new_value: format!("{:?}", nm.filesystem.workspace_mode),
            summary: "changed workspace isolation mode".to_string(),
        });
    }

    // 4. Network
    if om.network.egress_mode != nm.network.egress_mode {
        let kind = if egress_mode_rank(nm.network.egress_mode)
            > egress_mode_rank(om.network.egress_mode)
        {
            ChangeKind::Tightened
        } else {
            ChangeKind::Loosened
        };
        b.add(PolicyChange {
            section: "network".to_string(),
            field: "egress_mode".to_string(),
            kind,
            old_value: egress_mode_str(om.network.egress_mode).to_string(),
            new_value: egress_mode_str(nm.network.egress_mode).to_string(),
            summary: format!(
                "changed network egress_mode {} -> {}",
                egress_mode_str(om.network.egress_mode),
                egress_mode_str(nm.network.egress_mode)
            ),
        });
    }
    b.compare_allow_set(
        "network",
        "allowed_destinations",
        &om.network.allowed_destinations,
        &nm.network.allowed_destinations,
    );
    compare_destination_aliases(&mut b, &om.network.destinations, &nm.network.destinations);
    b.compare_bool_looser_when_true(
        "network",
        "allow_private_ips",
        om.network.allow_private_ips,
        nm.network.allow_private_ips,
    );
    b.compare_bool_looser_when_true(
        "network",
        "allow_metadata_ips",
        om.network.allow_metadata_ips,
        nm.network.allow_metadata_ips,
    );
    b.compare_bool_looser_when_true(
        "network",
        "allow_ipv6",
        om.network.allow_ipv6,
        nm.network.allow_ipv6,
    );
    b.compare_optional_limit_u64(
        "network",
        "max_bytes_total",
        om.network.max_bytes_total,
        nm.network.max_bytes_total,
    );
    b.compare_optional_limit_u64(
        "network",
        "max_requests",
        om.network.max_requests,
        nm.network.max_requests,
    );
    b.compare_limit_u64(
        "network",
        "connect_timeout_ms",
        om.network.connect_timeout_ms,
        nm.network.connect_timeout_ms,
    );
    b.compare_limit_u64(
        "network",
        "max_timeout_ms",
        om.network.max_timeout_ms,
        nm.network.max_timeout_ms,
    );

    // 5. Credentials
    b.compare_allow_set(
        "credentials",
        "allowed_grants",
        &om.credentials.allowed_grants,
        &nm.credentials.allowed_grants,
    );
    b.compare_limit_u64(
        "credentials",
        "max_bytes_per_request",
        om.credentials.max_bytes_per_request,
        nm.credentials.max_bytes_per_request,
    );

    // 6. Operator Forbid (monotonic safety boundary)
    b.compare_deny_set(
        "operator_forbid",
        "binaries",
        &om.operator_forbid.binaries,
        &nm.operator_forbid.binaries,
        true,
    );
    b.compare_deny_set(
        "operator_forbid",
        "hosts",
        &om.operator_forbid.hosts,
        &nm.operator_forbid.hosts,
        true,
    );
    b.compare_deny_paths(
        "operator_forbid",
        "paths",
        &om.operator_forbid.paths,
        &nm.operator_forbid.paths,
    );

    // 7. Approvals
    b.compare_bool_stricter_when_true(
        "approvals",
        "require_on_write",
        om.approvals.require_on_write,
        nm.approvals.require_on_write,
    );
    b.compare_bool_stricter_when_true(
        "approvals",
        "require_on_network_post",
        om.approvals.require_on_network_post,
        nm.approvals.require_on_network_post,
    );
    b.compare_limit_u64(
        "approvals",
        "default_ttl_secs",
        om.approvals.default_ttl_secs,
        nm.approvals.default_ttl_secs,
    );
    let old_approval_rules: Vec<String> = om
        .approvals
        .require_for
        .iter()
        .map(|r| serde_json::to_string(r).unwrap_or_else(|_| format!("{r:?}")))
        .collect();
    let new_approval_rules: Vec<String> = nm
        .approvals
        .require_for
        .iter()
        .map(|r| serde_json::to_string(r).unwrap_or_else(|_| format!("{r:?}")))
        .collect();
    b.compare_deny_set(
        "approvals",
        "require_for",
        &old_approval_rules,
        &new_approval_rules,
        false,
    );

    // 8. Provenance
    b.compare_bool_stricter_when_true(
        "provenance",
        "enabled",
        om.provenance.enabled,
        nm.provenance.enabled,
    );
    b.compare_bool_stricter_when_true(
        "provenance",
        "taint_external_http",
        om.provenance.taint_external_http,
        nm.provenance.taint_external_http,
    );
    b.compare_bool_stricter_when_true(
        "provenance",
        "require_approval_when_tainted",
        om.provenance.require_approval_when_tainted,
        nm.provenance.require_approval_when_tainted,
    );
    b.compare_bool_stricter_when_true(
        "provenance",
        "deny_mutating_when_tainted",
        om.provenance.deny_mutating_when_tainted,
        nm.provenance.deny_mutating_when_tainted,
    );
    b.compare_bool_stricter_when_true(
        "provenance",
        "require_approval_on_escrow_commit",
        om.provenance.require_approval_on_escrow_commit,
        nm.provenance.require_approval_on_escrow_commit,
    );

    // 9. Session Phases
    compare_session_phase(&mut b, SessionPhase::Setup, old, new);
    compare_session_phase(&mut b, SessionPhase::Run, old, new);

    // 10. Audit
    b.compare_limit_u64(
        "audit",
        "seal_interval_events",
        om.audit.seal_interval_events,
        nm.audit.seal_interval_events,
    );
    if om.audit.log_path != nm.audit.log_path {
        b.add(PolicyChange {
            section: "audit".to_string(),
            field: "log_path".to_string(),
            kind: ChangeKind::Loosened,
            old_value: om.audit.log_path.clone(),
            new_value: nm.audit.log_path.clone(),
            summary: "changed audit.log_path (redirecting audit logs weakens auditability)"
                .to_string(),
        });
    }
    if om.audit.lock_mode != nm.audit.lock_mode {
        let old_strict = om
            .audit
            .lock_mode
            .trim()
            .eq_ignore_ascii_case("exclusive_blocking");
        let new_strict = nm
            .audit
            .lock_mode
            .trim()
            .eq_ignore_ascii_case("exclusive_blocking");
        let (kind, summary) = match (old_strict, new_strict) {
            (true, false) => (
                ChangeKind::Loosened,
                "weakened audit.lock_mode away from exclusive_blocking".to_string(),
            ),
            (false, true) => (
                ChangeKind::Tightened,
                "strengthened audit.lock_mode to exclusive_blocking".to_string(),
            ),
            _ => (ChangeKind::Modified, "changed audit.lock_mode".to_string()),
        };
        b.add(PolicyChange {
            section: "audit".to_string(),
            field: "lock_mode".to_string(),
            kind,
            old_value: om.audit.lock_mode.clone(),
            new_value: nm.audit.lock_mode.clone(),
            summary,
        });
    }

    // 11. Optional Cedar ABAC policies
    append_cedar_diff(&mut b, old_cedar, new_cedar);

    b.finish(om.name.clone(), nm.name.clone())
}

// =========================================================================
// Policy-vs-Audit Replay Simulator
// =========================================================================

/// Action captured from an audit trail for counterfactual replay against a candidate policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReplayAction {
    Exec {
        executable: String,
        #[serde(default)]
        args: Vec<String>,
    },
    FsRead {
        path: String,
    },
    FsWrite {
        path: String,
    },
    Http {
        method: NetMethod,
        url: String,
    },
}

impl ReplayAction {
    fn summary(&self) -> String {
        match self {
            Self::Exec { executable, args } => {
                if args.is_empty() {
                    format!("exec {executable}")
                } else {
                    format!("exec {executable} {}", args.join(" "))
                }
            }
            Self::FsRead { path } => format!("fs_read {path}"),
            Self::FsWrite { path } => format!("fs_write {path}"),
            Self::Http { method, url } => format!("http {method:?} {url}"),
        }
    }

    fn to_action_request(&self) -> ActionRequest {
        match self {
            Self::Exec { executable, args } => ActionRequest::ProcessExec {
                executable: executable.clone(),
                args: args.clone(),
            },
            Self::FsRead { path } => ActionRequest::FsRead { path: path.clone() },
            Self::FsWrite { path } => ActionRequest::FsWrite { path: path.clone() },
            Self::Http { method, url } => ActionRequest::NetworkRequest {
                method: *method,
                url: url.clone(),
                grant_id: None,
            },
        }
    }
}

/// Historical audit record to replay against a candidate policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayRecord {
    pub seq: u64,
    pub timestamp_unix_ms: u64,
    pub action: ReplayAction,
    pub original_decision: String,
}

/// Classification of how a candidate policy decision compares to the recorded historical decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayOutcomeKind {
    UnchangedAllow,
    UnchangedDeny,
    NewlyDenied,
    NewlyAllowed,
    NewlyApprovalRequired,
}

/// Detailed record of a decision change discovered during policy replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayDelta {
    pub seq: u64,
    pub action_summary: String,
    pub original_decision: String,
    pub candidate_decision: String,
    pub outcome: ReplayOutcomeKind,
    pub reason: String,
    pub rule_id: Option<String>,
}

/// Aggregate report produced by [`replay_records`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    pub candidate_policy: String,
    pub total_replayed: usize,
    pub unchanged_allow: usize,
    pub unchanged_deny: usize,
    pub newly_denied: usize,
    pub newly_allowed: usize,
    pub newly_approval_required: usize,
    pub deltas: Vec<ReplayDelta>,
}

impl ReplayReport {
    /// Renders a human-readable summary of replay statistics and every decision delta.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Policy Replay Report: '{}'", self.candidate_policy);
        let _ = writeln!(
            out,
            "  replayed={} unchanged_allow={} unchanged_deny={} newly_denied={} newly_allowed={} newly_approval_required={}",
            self.total_replayed,
            self.unchanged_allow,
            self.unchanged_deny,
            self.newly_denied,
            self.newly_allowed,
            self.newly_approval_required
        );
        if self.deltas.is_empty() {
            out.push_str("  (no decision changes)\n");
        } else {
            for delta in &self.deltas {
                let rule = delta.rule_id.as_deref().unwrap_or("none");
                let _ = writeln!(
                    out,
                    "  seq={} [{:?}] {} -> {} | {} | rule={} | {}",
                    delta.seq,
                    delta.outcome,
                    delta.original_decision,
                    delta.candidate_decision,
                    delta.action_summary,
                    rule,
                    delta.reason
                );
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NormDecision {
    Allow,
    Deny,
    RequireApproval,
}

fn parse_original_decision(raw: &str) -> NormDecision {
    let lc = raw.trim().to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "allow" | "allowed" | "ok" | "permit" | "permitted"
    ) {
        NormDecision::Allow
    } else if matches!(
        lc.as_str(),
        "require_approval"
            | "approval_required"
            | "requires_approval"
            | "pending_approval"
            | "approval"
    ) {
        NormDecision::RequireApproval
    } else {
        NormDecision::Deny
    }
}

fn replay_exec_context() -> ExecContext {
    let host_os = TargetOs::host();
    let host_arch = TargetArch::host();
    let (format, pe_class) = match host_os {
        TargetOs::Windows => {
            let pe = match host_arch {
                TargetArch::Arm64 => PeClass::Arm64,
                TargetArch::X64 => PeClass::Amd64,
            };
            (BinaryFormat::Pe, pe)
        }
        TargetOs::MacOs => (BinaryFormat::MachO, PeClass::NotPe),
        TargetOs::Linux | TargetOs::FreeBsd | TargetOs::Other => {
            (BinaryFormat::Elf, PeClass::NotPe)
        }
    };
    let bin_arch = match host_arch {
        TargetArch::Arm64 => BinaryArch::Arm64,
        TargetArch::X64 => BinaryArch::X64,
    };
    ExecContext {
        host_os,
        host_arch,
        pe_class,
        binary_info: Some(BinaryInfo {
            format,
            arches: vec![bin_arch],
            is_64bit: true,
            has_pie_or_aslr: true,
            has_nx_stack: true,
            has_cfg_or_relro: true,
            has_bti: false,
            has_pac: false,
            has_cet_ibt: false,
            has_cet_shstk: false,
        }),
    }
}

/// Evaluates historical audit records against `candidate` using the full Wardline policy engine
/// and reports every decision change (`NewlyDenied`, `NewlyAllowed`, `NewlyApprovalRequired`).
pub fn replay_records(candidate: &CompiledPolicy, records: &[ReplayRecord]) -> ReplayReport {
    let mut unchanged_allow = 0usize;
    let mut unchanged_deny = 0usize;
    let mut newly_denied = 0usize;
    let mut newly_allowed = 0usize;
    let mut newly_approval_required = 0usize;
    let mut deltas = Vec::new();
    let exec_ctx = replay_exec_context();

    for rec in records {
        let req = rec.action.to_action_request();
        let ctx_opt = matches!(rec.action, ReplayAction::Exec { .. }).then(|| exec_ctx.clone());
        let explanation = evaluate_action_explained(candidate, &req, ctx_opt);

        let (cand_norm, cand_str, reason) = match &explanation.decision {
            Decision::Allow => (
                NormDecision::Allow,
                "allow".to_string(),
                format!("allowed by rule {}", explanation.matched_rule),
            ),
            Decision::Deny { reason } => (NormDecision::Deny, "deny".to_string(), reason.clone()),
            Decision::RequireApproval { reason, .. } => (
                NormDecision::RequireApproval,
                "require_approval".to_string(),
                reason.clone(),
            ),
        };

        let orig_norm = parse_original_decision(&rec.original_decision);
        let outcome = match (orig_norm, cand_norm) {
            (NormDecision::Allow, NormDecision::Allow) => {
                unchanged_allow += 1;
                ReplayOutcomeKind::UnchangedAllow
            }
            (NormDecision::Deny, NormDecision::Deny)
            | (NormDecision::RequireApproval, NormDecision::RequireApproval) => {
                unchanged_deny += 1;
                ReplayOutcomeKind::UnchangedDeny
            }
            (NormDecision::Allow | NormDecision::RequireApproval, NormDecision::Deny) => {
                newly_denied += 1;
                ReplayOutcomeKind::NewlyDenied
            }
            (NormDecision::Deny | NormDecision::RequireApproval, NormDecision::Allow) => {
                newly_allowed += 1;
                ReplayOutcomeKind::NewlyAllowed
            }
            (NormDecision::Allow | NormDecision::Deny, NormDecision::RequireApproval) => {
                newly_approval_required += 1;
                ReplayOutcomeKind::NewlyApprovalRequired
            }
        };

        if !matches!(
            outcome,
            ReplayOutcomeKind::UnchangedAllow | ReplayOutcomeKind::UnchangedDeny
        ) {
            deltas.push(ReplayDelta {
                seq: rec.seq,
                action_summary: rec.action.summary(),
                original_decision: rec.original_decision.clone(),
                candidate_decision: cand_str,
                outcome,
                reason,
                rule_id: Some(explanation.matched_rule),
            });
        }
    }

    ReplayReport {
        candidate_policy: candidate.manifest.name.clone(),
        total_replayed: records.len(),
        unchanged_allow,
        unchanged_deny,
        newly_denied,
        newly_allowed,
        newly_approval_required,
        deltas,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r1_m2_removing_one_char_ro_override_under_dot_write_root_is_loosened() {
        let old = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "r1-m2-old"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["a"]
workspace_write = ["."]

[approvals]
require_on_write = false
"#,
        )
        .unwrap();
        let new = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "r1-m2-new"

[execution]
isolation = "L1"

[filesystem]
workspace_read = []
workspace_write = ["."]

[approvals]
require_on_write = false
"#,
        )
        .unwrap();

        // Confirm runtime evaluator parity: removing 1-char RO override "a" unblocks writes under ".".
        let write_req = ActionRequest::FsWrite {
            path: "a/file.txt".into(),
        };
        assert!(matches!(
            evaluate_action_explained(&old, &write_req, None).decision,
            Decision::Deny { .. }
        ));
        assert_eq!(
            evaluate_action_explained(&new, &write_req, None).decision,
            Decision::Allow
        );

        let diff = diff_policies(&old, &new);
        assert!(diff.has_loosened());
        assert_eq!(diff.loosened_count, 1);
        assert_eq!(diff.tightened_count, 0);
        let ro_change = diff
            .changes
            .iter()
            .find(|c| c.section == "filesystem" && c.field == "workspace_read")
            .expect("expected filesystem.workspace_read diff entry");
        assert_eq!(ro_change.kind, ChangeKind::Loosened);
        assert_eq!(ro_change.old_value, "a");

        // Removing "." itself from workspace_read under workspace_write = ["."] is not a RO override.
        let old_dot_ro = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "r1-m2-dot-ro"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["."]
workspace_write = ["."]

[approvals]
require_on_write = false
"#,
        )
        .unwrap();
        let dot_diff = diff_policies(&old_dot_ro, &new);
        assert!(!dot_diff.has_loosened());
        assert_eq!(dot_diff.tightened_count, 1);
    }
}
