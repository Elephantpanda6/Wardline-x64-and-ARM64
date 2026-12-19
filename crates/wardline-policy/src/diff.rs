#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use wardline_core::path::{is_host_prefix_match, normalize_host_lexical_path};

use crate::manifest::CompiledPolicy;

fn looks_like_windows_path(p: &str) -> bool {
    p.contains('\\')
        || (p.len() >= 2 && p.as_bytes()[0].is_ascii_alphabetic() && p.as_bytes()[1] == b':')
}

pub(crate) fn path_is_case_insensitive(p: &str) -> bool {
    cfg!(any(windows, target_os = "macos")) || looks_like_windows_path(p)
}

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
        let covered = match normalize_host_lexical_path(p) {
            Ok(b_norm) => candidate.paths.iter().any(|c| {
                normalize_host_lexical_path(c)
                    .is_ok_and(|c_norm| is_host_prefix_match(&b_norm, &c_norm))
            }),
            Err(_) => candidate.paths.iter().any(|c| {
                if path_is_case_insensitive(p) {
                    c.eq_ignore_ascii_case(p)
                } else {
                    c == p
                }
            }),
        };
        if !covered {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::OperatorForbidConfig;

    #[test]
    fn s2c_h3_operator_forbid_paths_host_accurate_case_and_prefix_coverage() {
        // Windows-style paths are always case-insensitive across all hosts.
        assert!(path_is_case_insensitive(r"C:\Work\.wardline"));
        assert!(path_is_case_insensitive(r"sub\.wardline"));

        let win_base = OperatorForbidConfig {
            paths: vec![r"C:\Work\.wardline".to_string()],
            ..OperatorForbidConfig::default()
        };
        let win_case = OperatorForbidConfig {
            paths: vec![r"c:\work\.WARDLINE".to_string()],
            ..OperatorForbidConfig::default()
        };
        assert!(check_operator_forbid_monotonic(&win_base, &win_case).is_empty());

        // Broader candidate prefix covers narrower baseline forbid; narrower candidate weakens it.
        let win_broader = OperatorForbidConfig {
            paths: vec![r"C:\Work".to_string()],
            ..OperatorForbidConfig::default()
        };
        assert!(check_operator_forbid_monotonic(&win_base, &win_broader).is_empty());
        assert_eq!(
            check_operator_forbid_monotonic(&win_broader, &win_base),
            vec![r"operator_forbid.paths:C:\Work".to_string()]
        );

        // Lexical equivalence: `./.wardline` == `.wardline`.
        let dot_base = OperatorForbidConfig {
            paths: vec!["./.wardline".to_string()],
            ..OperatorForbidConfig::default()
        };
        let plain_cand = OperatorForbidConfig {
            paths: vec![".wardline".to_string()],
            ..OperatorForbidConfig::default()
        };
        assert!(check_operator_forbid_monotonic(&dot_base, &plain_cand).is_empty());

        // Host-accurate case sensitivity for non-Windows paths (`.wardline` -> `.WARDLINE`).
        let upper_cand = OperatorForbidConfig {
            paths: vec![".WARDLINE".to_string()],
            ..OperatorForbidConfig::default()
        };
        let violations = check_operator_forbid_monotonic(&plain_cand, &upper_cand);
        if cfg!(any(windows, target_os = "macos")) {
            assert!(
                violations.is_empty(),
                "case-insensitive host should allow .wardline -> .WARDLINE"
            );
        } else {
            assert_eq!(
                violations,
                vec!["operator_forbid.paths:.wardline".to_string()],
                "case-sensitive Linux host must reject .wardline -> .WARDLINE as weakening"
            );
        }
    }
}
