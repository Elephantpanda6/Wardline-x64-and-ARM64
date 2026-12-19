#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use wardline_core::Decision;

use crate::manifest::CompiledPolicy;

/// Exhaustive registry of every `matched_rule` identifier emitted by `evaluate_action_explained`.
pub const KNOWN_RULE_IDS: &[&str] = &[
    "operator_forbid.paths",
    "operator_forbid.binaries",
    "operator_forbid.hosts",
    "filesystem.workspace_read",
    "filesystem.read_deny",
    "filesystem.workspace_write",
    "filesystem.write_deny",
    "filesystem.ro_precedence_deny",
    "filesystem.denied_prefixes",
    "approvals.require_on_write",
    "approvals.require_for.fs_write",
    "approvals.require_for.exec",
    "approvals.require_for.http",
    "approvals.require_on_network_post",
    "argv_shield.wrapper",
    "argv_shield.inspect",
    "execution.allow",
    "execution.allow_binaries",
    "execution.deny_lolbins",
    "execution.deny_scripts",
    "execution.arch_or_script_deny",
    "network.egress_mode",
    "network.url_parse",
    "network.rfc9110_target",
    "credentials.allowed_grants",
    "network.destinations.methods",
    "network.destinations.bind_grant",
    "network.allowed_destinations",
    "network.allow",
];

/// Returns an actionable, accurate CLI remediation hint for any policy rule ID.
pub fn remediation_for_rule(rule_id: &str) -> Option<String> {
    let msg = match rule_id {
        "operator_forbid.paths" => {
            "Operator-forbidden paths are immutable and cannot be overridden by policy allowlists or certs."
        }
        "operator_forbid.binaries" => {
            "Operator-forbidden binaries are immutable and cannot be allowlisted or overridden."
        }
        "operator_forbid.hosts" => {
            "Operator-forbidden hosts are immutable and cannot be overridden by policy allowlists."
        }
        "filesystem.read_deny" => {
            "Add the directory to [filesystem].workspace_read if read access is intended, and inspect with 'wardline policy show'."
        }
        "filesystem.write_deny" => {
            "Ensure the write path is inside [filesystem].workspace_write and not covered by denied_prefixes."
        }
        "filesystem.ro_precedence_deny" => {
            "A more-specific [filesystem].workspace_read rule overlaps [filesystem].workspace_write; narrow workspace_read or write outside the read-only subpath."
        }
        "filesystem.denied_prefixes" => {
            "Path hits [filesystem].denied_prefixes; move the file inside an authorized workspace root."
        }
        "argv_shield.wrapper" => {
            "Invoke the approved binary directly without wrapper flags such as 'env -S' or 'sudo -s'."
        }
        "argv_shield.inspect" => {
            "Pass an audited script file or fixed allowlisted binary instead of inline shell/interpreter evaluation."
        }
        "execution.allow_binaries" => {
            "Add the trusted binary name to [execution].allow_binaries and verify with 'wardline policy eval-exec'."
        }
        "execution.deny_lolbins" => {
            "Use a bounded purpose-built binary instead of a living-off-the-land (LOLBin) utility."
        }
        "execution.deny_scripts" => {
            "Use a compiled native executable or explicitly review [execution].deny_scripts in the policy."
        }
        "execution.arch_or_script_deny" => {
            "Check [architecture].mode and binary architecture via 'wardline policy eval-exec'."
        }
        "network.egress_mode" => {
            "Set [network].egress_mode = \"proxy_only\" and declare explicit [[network.destinations]] aliases to permit network access."
        }
        "network.url_parse" => {
            "Provide a canonical http:// or https:// URL without userinfo, fragments, or malformed host syntax."
        }
        "network.rfc9110_target" => {
            "Remove traversal segments (., ..), control characters, backslashes, or encoded delimiters from the HTTP request target."
        }
        "credentials.allowed_grants" => {
            "Authorize the credential grant in [credentials].allowed_grants and bind it to the target destination."
        }
        "network.destinations.methods" => {
            "Add the HTTP method to the matching [[network.destinations]].methods list if authorized."
        }
        "network.destinations.bind_grant" => {
            "Use the credential grant bound to this [[network.destinations]] alias via bind_grant."
        }
        "network.allowed_destinations" => {
            "Add the destination pattern to [network].allowed_destinations or define a [[network.destinations]] alias, then verify via 'wardline check-net'."
        }
        "approvals.require_on_write"
        | "approvals.require_for.fs_write"
        | "approvals.require_for.exec"
        | "approvals.require_for.http"
        | "approvals.require_on_network_post" => {
            "Inspect pending tickets with 'wardline approve list' and approve the exact digest with 'wardline approve grant --ticket <ticket-id>'."
        }
        "filesystem.workspace_read"
        | "filesystem.workspace_write"
        | "execution.allow"
        | "network.allow" => return None,
        _ => return None,
    };
    Some(msg.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyExplanation {
    pub decision: Decision,
    pub matched_rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unwrapped_executable: Option<String>,
}

pub fn render_policy_summary(policy: &CompiledPolicy) -> String {
    let m = &policy.manifest;
    let mut out = String::new();
    out.push_str(&format!(
        "Policy: {} (version={}, isolation={}, arch={:?})\n",
        m.name,
        m.version,
        m.execution.isolation.as_str(),
        m.architecture.mode
    ));
    out.push_str(&format!(
        "Execution: allow_binaries={:?}, allow_workspace_binaries={}, deny_lolbins={}, deny_scripts={}, allow_inline_shell={}, max_output_bytes={}, workspace_mode={:?}\n",
        m.execution.allow_binaries,
        m.execution.allow_workspace_binaries,
        m.execution.deny_lolbins,
        m.execution.deny_scripts,
        m.execution.allow_inline_shell,
        m.execution.max_output_bytes,
        m.filesystem.workspace_mode
    ));
    out.push_str(&format!(
        "OperatorForbid: binaries={:?}, hosts={:?}, paths={:?}\n",
        m.operator_forbid.binaries, m.operator_forbid.hosts, m.operator_forbid.paths
    ));
    out.push_str(&format!(
        "Filesystem: read={:?}, write={:?}, denied={:?}\n",
        policy.read_roots, policy.write_roots, policy.denied_prefixes_raw_lc
    ));
    out.push_str(&format!(
        "Network: mode={:?}, destinations={}, aliases={}\n",
        m.network.egress_mode,
        m.network.allowed_destinations.len(),
        m.network.destinations.len()
    ));
    for d in &m.network.destinations {
        out.push_str(&format!(
            "  - alias='{}' host='{}' methods={:?} bind_grant={:?} max_bytes={:?} max_reqs={:?}\n",
            d.alias, d.host, d.methods, d.bind_grant, d.max_bytes_total, d.max_requests
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_non_allow_rule_id_has_accurate_remediation() {
        for &rule in KNOWN_RULE_IDS {
            let is_allow = matches!(
                rule,
                "filesystem.workspace_read"
                    | "filesystem.workspace_write"
                    | "execution.allow"
                    | "network.allow"
            );
            let rem = remediation_for_rule(rule);
            if is_allow {
                assert!(
                    rem.is_none(),
                    "allow rule {rule} should not emit remediation"
                );
            } else {
                let text = rem.unwrap_or_else(|| panic!("missing remediation for rule {rule}"));
                assert!(!text.is_empty(), "empty remediation for rule {rule}");
                assert!(
                    !text.contains("wardline inspect"),
                    "stale CLI reference in remediation for {rule}"
                );
                if rule.starts_with("approvals.") {
                    assert!(
                        text.contains("wardline approve list")
                            && text.contains("wardline approve grant --ticket <ticket-id>"),
                        "approval remediation for {rule} must match actual 'wardline approve' CLI subcommands: {text}"
                    );
                    assert!(
                        !text.contains("wardline approval "),
                        "stale 'wardline approval' reference in remediation for {rule}: {text}"
                    );
                }
            }
        }
    }
}
