#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::manifest::CompiledPolicy;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiff {
    pub old_name: String,
    pub new_name: String,
    pub isolation_changed: Option<(String, String)>,
    pub isolation_downgraded: bool,
    #[serde(default)]
    pub degraded_l1_enabled: bool,
    pub operator_forbid_weakened: Vec<String>,
    pub allow_binaries_added: Vec<String>,
    pub allow_binaries_removed: Vec<String>,
    pub workspace_read_added: Vec<String>,
    pub workspace_read_removed: Vec<String>,
    pub workspace_write_added: Vec<String>,
    pub workspace_write_removed: Vec<String>,
    pub destinations_added: Vec<String>,
    pub destinations_removed: Vec<String>,
    pub grants_added: Vec<String>,
    pub grants_removed: Vec<String>,
}

impl PolicyDiff {
    pub fn is_monotonic_safe(&self) -> bool {
        self.operator_forbid_weakened.is_empty()
            && !self.isolation_downgraded
            && !self.degraded_l1_enabled
    }

    pub fn render_text(&self) -> String {
        let mut out = format!("Policy Diff: '{}' -> '{}'\n", self.old_name, self.new_name);
        if let Some((ref old_i, ref new_i)) = self.isolation_changed {
            out.push_str(&format!(
                "  isolation: {old_i} -> {new_i}{}\n",
                if self.isolation_downgraded {
                    " [DOWNGRADE WARNING]"
                } else {
                    ""
                }
            ));
        }
        if self.degraded_l1_enabled {
            out.push_str(
                "  [WEAKENING WARNING] execution.allow_degraded_linux_l1_without_userns: false -> true\n",
            );
        }
        if !self.operator_forbid_weakened.is_empty() {
            out.push_str("  [VIOLATION] operator_forbid entries removed:\n");
            for w in &self.operator_forbid_weakened {
                out.push_str(&format!("    - {w}\n"));
            }
        }
        for (label, added, removed) in [
            (
                "allow_binaries",
                &self.allow_binaries_added,
                &self.allow_binaries_removed,
            ),
            (
                "workspace_read",
                &self.workspace_read_added,
                &self.workspace_read_removed,
            ),
            (
                "workspace_write",
                &self.workspace_write_added,
                &self.workspace_write_removed,
            ),
            (
                "destinations",
                &self.destinations_added,
                &self.destinations_removed,
            ),
            ("grants", &self.grants_added, &self.grants_removed),
        ] {
            if !added.is_empty() || !removed.is_empty() {
                out.push_str(&format!("  {label}:\n"));
                for a in added {
                    out.push_str(&format!("    + {a}\n"));
                }
                for r in removed {
                    out.push_str(&format!("    - {r}\n"));
                }
            }
        }
        if self.is_monotonic_safe() {
            out.push_str("  monotonic_status: OK\n");
        } else {
            out.push_str("  monotonic_status: WEAKENED\n");
        }
        out
    }
}

fn set_diff(old: &[String], new: &[String]) -> (Vec<String>, Vec<String>) {
    let old_set: BTreeSet<&str> = old.iter().map(String::as_str).collect();
    let new_set: BTreeSet<&str> = new.iter().map(String::as_str).collect();
    let added = new_set
        .difference(&old_set)
        .map(|s| (*s).to_string())
        .collect();
    let removed = old_set
        .difference(&new_set)
        .map(|s| (*s).to_string())
        .collect();
    (added, removed)
}

pub fn check_operator_forbid_monotonic(
    baseline: &crate::manifest::OperatorForbidConfig,
    candidate: &crate::manifest::OperatorForbidConfig,
) -> Vec<String> {
    let mut weakened = Vec::new();
    for b in &baseline.binaries {
        if !candidate.binaries.iter().any(|c| c.eq_ignore_ascii_case(b)) {
            weakened.push(format!("operator_forbid.binaries:{b}"));
        }
    }
    for h in &baseline.hosts {
        if !candidate.hosts.iter().any(|c| c.eq_ignore_ascii_case(h)) {
            weakened.push(format!("operator_forbid.hosts:{h}"));
        }
    }
    for p in &baseline.paths {
        if !candidate.paths.iter().any(|c| c.eq_ignore_ascii_case(p)) {
            weakened.push(format!("operator_forbid.paths:{p}"));
        }
    }
    weakened
}

pub fn diff_policies(old: &CompiledPolicy, new: &CompiledPolicy) -> PolicyDiff {
    let old_iso = old.manifest.execution.isolation;
    let new_iso = new.manifest.execution.isolation;
    let isolation_changed = if old_iso != new_iso {
        Some((old_iso.as_str().to_string(), new_iso.as_str().to_string()))
    } else {
        None
    };
    let isolation_downgraded = new_iso < old_iso;
    let degraded_l1_enabled = !old
        .manifest
        .execution
        .allow_degraded_linux_l1_without_userns
        && new
            .manifest
            .execution
            .allow_degraded_linux_l1_without_userns;
    let operator_forbid_weakened = check_operator_forbid_monotonic(
        &old.manifest.operator_forbid,
        &new.manifest.operator_forbid,
    );

    let (allow_binaries_added, allow_binaries_removed) = set_diff(
        &old.manifest.execution.allow_binaries,
        &new.manifest.execution.allow_binaries,
    );
    let (workspace_read_added, workspace_read_removed) = set_diff(&old.read_roots, &new.read_roots);
    let (workspace_write_added, workspace_write_removed) =
        set_diff(&old.write_roots, &new.write_roots);
    let (destinations_added, destinations_removed) = set_diff(
        &old.manifest.network.allowed_destinations,
        &new.manifest.network.allowed_destinations,
    );
    let (grants_added, grants_removed) = set_diff(
        &old.manifest.credentials.allowed_grants,
        &new.manifest.credentials.allowed_grants,
    );

    PolicyDiff {
        old_name: old.manifest.name.clone(),
        new_name: new.manifest.name.clone(),
        isolation_changed,
        isolation_downgraded,
        degraded_l1_enabled,
        operator_forbid_weakened,
        allow_binaries_added,
        allow_binaries_removed,
        workspace_read_added,
        workspace_read_removed,
        workspace_write_added,
        workspace_write_removed,
        destinations_added,
        destinations_removed,
        grants_added,
        grants_removed,
    }
}
