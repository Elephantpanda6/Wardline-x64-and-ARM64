#![forbid(unsafe_code)]

use wardline_core::binary::{validate_binary_policy, BinaryFormat, BinaryInfo};
use wardline_core::capability::{host_matches_pattern, parse_canonical_destination};
use wardline_core::lolbin::{classify_executable_for_os, ExecutableRisk};
use wardline_core::path::{
    is_host_prefix_match, normalize_host_lexical_path, path_matches_glob, validate_safe_host_path,
};
use wardline_core::pe::{validate_architecture_policy, PeClass};
use wardline_core::{ActionRequest, Decision, TargetArch, TargetOs};

use crate::argv_shield::{bin_matches, inspect_argv, request_target_is_clean, unwrap_command};
use crate::explain::{remediation_for_rule, PolicyExplanation};
use crate::manifest::{extract_host_from_spec, CompiledPolicy, DestinationRule, EgressMode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecContext {
    pub host_os: TargetOs,
    pub host_arch: TargetArch,
    pub pe_class: PeClass,
    pub binary_info: Option<BinaryInfo>,
}

impl Default for ExecContext {
    fn default() -> Self {
        Self {
            host_os: TargetOs::host(),
            host_arch: TargetArch::host(),
            pe_class: PeClass::NotPe,
            binary_info: None,
        }
    }
}

pub fn evaluate_action(
    policy: &CompiledPolicy,
    action: &ActionRequest,
    exec_ctx: Option<ExecContext>,
) -> Decision {
    evaluate_action_explained(policy, action, exec_ctx).decision
}

pub fn evaluate_action_explained(
    policy: &CompiledPolicy,
    action: &ActionRequest,
    exec_ctx: Option<ExecContext>,
) -> PolicyExplanation {
    match action {
        ActionRequest::FsRead { path } => {
            if let Some(deny) = check_operator_forbid_path(policy, path) {
                return deny;
            }
            let d = eval_fs_read(policy, path);
            let matched_rule = match d {
                Decision::Allow => "filesystem.workspace_read",
                _ => "filesystem.read_deny",
            };
            PolicyExplanation {
                matched_rule: matched_rule.into(),
                remediation: remediation_for_rule(matched_rule),
                decision: d,
                unwrapped_executable: None,
            }
        }
        ActionRequest::FsWrite { path } => eval_fs_write_explained(policy, path, "fs_write"),
        ActionRequest::FsDelete { path } => eval_fs_write_explained(policy, path, "fs_delete"),
        ActionRequest::ProcessExec { executable, args } => {
            eval_process_exec_explained(policy, executable, args, exec_ctx.unwrap_or_default())
        }
        ActionRequest::NetworkRequest {
            method,
            url,
            grant_id,
        } => eval_network_explained(policy, *method, url, grant_id.as_deref()),
    }
}

fn check_operator_forbid_path(
    policy: &CompiledPolicy,
    raw_path: &str,
) -> Option<PolicyExplanation> {
    if policy.manifest.operator_forbid.paths.is_empty() {
        return None;
    }
    let norm = normalize_host_lexical_path(raw_path).unwrap_or_else(|_| raw_path.to_string());
    for forbidden in &policy.manifest.operator_forbid.paths {
        let f_norm = normalize_host_lexical_path(forbidden).unwrap_or_else(|_| forbidden.clone());
        if is_host_prefix_match(&norm, &f_norm) {
            return Some(PolicyExplanation {
                decision: Decision::Deny {
                    reason: format!(
                        "path '{norm}' blocked by immutable operator_forbid policy ('{forbidden}')"
                    ),
                },
                matched_rule: "operator_forbid.paths".into(),
                remediation: Some(
                    "Operator-forbidden paths cannot be overridden by policy allowlists or certs."
                        .into(),
                ),
                unwrapped_executable: None,
            });
        }
    }
    None
}

fn eval_fs_write_explained(policy: &CompiledPolicy, raw_path: &str, op: &str) -> PolicyExplanation {
    if let Some(deny) = check_operator_forbid_path(policy, raw_path) {
        return deny;
    }
    let (d, matched_rule) = eval_fs_write(policy, raw_path, op);
    if matches!(d, Decision::Allow) {
        if let Ok(norm) = normalize_host_lexical_path(raw_path) {
            for rule in &policy.manifest.approvals.require_for {
                let act = rule.action.trim();
                let action_matches = act.eq_ignore_ascii_case("fs_write")
                    || act.eq_ignore_ascii_case("fs.write")
                    || (op == "fs_delete"
                        && (act.eq_ignore_ascii_case("fs_delete")
                            || act.eq_ignore_ascii_case("fs.delete")));
                if action_matches
                    && (rule.paths.is_empty()
                        || rule.paths.iter().any(|p| path_matches_glob(&norm, p)))
                {
                    let reason = rule
                        .reason
                        .clone()
                        .unwrap_or_else(|| format!("{op} on '{norm}' matched approval rule"));
                    return PolicyExplanation {
                        decision: Decision::RequireApproval {
                            reason,
                            scope_key: format!("{op}:{}", norm.to_ascii_lowercase()),
                        },
                        matched_rule: "approvals.require_for.fs_write".into(),
                        remediation: remediation_for_rule("approvals.require_for.fs_write"),
                        unwrapped_executable: None,
                    };
                }
            }
        }
    }
    PolicyExplanation {
        matched_rule: matched_rule.into(),
        remediation: remediation_for_rule(matched_rule),
        decision: d,
        unwrapped_executable: None,
    }
}

fn check_denied_fs_prefixes(policy: &CompiledPolicy, raw_path: &str) -> Result<String, Decision> {
    if let Err(err) = validate_safe_host_path(raw_path) {
        return Err(Decision::Deny {
            reason: err.to_string(),
        });
    }
    let norm = match normalize_host_lexical_path(raw_path) {
        Ok(p) => p,
        Err(err) => {
            return Err(Decision::Deny {
                reason: err.to_string(),
            })
        }
    };
    let lc = norm.to_ascii_lowercase();
    for denied in &policy.denied_prefixes_raw_lc {
        let hit = if denied.ends_with('/') || denied.ends_with('\\') {
            lc.starts_with(denied)
        } else {
            let d = denied.trim_end_matches(['/', '\\']);
            !d.is_empty()
                && (lc == d
                    || lc
                        .strip_prefix(d)
                        .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('\\')))
        };
        if hit {
            return Err(Decision::Deny {
                reason: format!("path hits denied prefix '{denied}'"),
            });
        }
    }
    Ok(norm)
}

fn eval_fs_read(policy: &CompiledPolicy, raw_path: &str) -> Decision {
    let norm = match check_denied_fs_prefixes(policy, raw_path) {
        Ok(n) => n,
        Err(d) => return d,
    };
    let in_read = policy
        .read_roots
        .iter()
        .any(|root| is_host_prefix_match(&norm, root));
    let in_write = policy
        .write_roots
        .iter()
        .any(|root| is_host_prefix_match(&norm, root));
    if in_read || in_write {
        Decision::Allow
    } else {
        Decision::Deny {
            reason: format!("read path '{norm}' outside authorized workspace_read/workspace_write"),
        }
    }
}

fn fs_root_specificity(root: &str) -> usize {
    let trimmed = root.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() || trimmed == "." {
        0
    } else {
        trimmed.len()
    }
}

fn eval_fs_write(policy: &CompiledPolicy, raw_path: &str, op: &str) -> (Decision, &'static str) {
    let norm = match check_denied_fs_prefixes(policy, raw_path) {
        Ok(n) => n,
        Err(d) => return (d, "filesystem.denied_prefixes"),
    };
    let longest_write = policy
        .write_roots
        .iter()
        .filter(|root| is_host_prefix_match(&norm, root))
        .map(|root| fs_root_specificity(root))
        .max();
    let Some(write_spec) = longest_write else {
        return (
            Decision::Deny {
                reason: format!("{op} path '{norm}' outside workspace_write"),
            },
            "filesystem.write_deny",
        );
    };
    // Most-specific / most-restrictive precedence: if a more-specific read-only root matches
    // (strictly longer than the longest matching write root), RO overrides RW fail-closed.
    let longest_read = policy
        .read_roots
        .iter()
        .filter(|root| is_host_prefix_match(&norm, root))
        .map(|root| fs_root_specificity(root))
        .max();
    if let Some(read_spec) = longest_read {
        if read_spec > write_spec {
            return (
                Decision::Deny {
                    reason: format!(
                        "{op} path '{norm}' blocked by more-specific read-only workspace_read rule"
                    ),
                },
                "filesystem.ro_precedence_deny",
            );
        }
    }
    if policy.manifest.approvals.require_on_write {
        return (
            Decision::RequireApproval {
                reason: format!("{op} requires explicit user approval"),
                scope_key: format!("{op}:{}", norm.to_ascii_lowercase()),
            },
            "approvals.require_on_write",
        );
    }
    (Decision::Allow, "filesystem.workspace_write")
}

fn eval_process_exec_explained(
    policy: &CompiledPolicy,
    executable: &str,
    args: &[String],
    ctx: ExecContext,
) -> PolicyExplanation {
    if executable.trim().is_empty() {
        return PolicyExplanation {
            decision: Decision::Deny {
                reason: "empty executable target rejected fail-closed".into(),
            },
            matched_rule: "execution.allow_binaries".into(),
            remediation: remediation_for_rule("execution.allow_binaries"),
            unwrapped_executable: None,
        };
    }
    if let Some(deny) = check_operator_forbid_path(policy, executable) {
        return deny;
    }
    let unwrapped = match unwrap_command(executable, args) {
        Ok(u) => u,
        Err(reason) => {
            return PolicyExplanation {
                decision: Decision::Deny { reason },
                matched_rule: "argv_shield.wrapper".into(),
                remediation: Some("Invoke the approved binary directly without wrapper flags like 'env -S' or 'sudo -s'.".into()),
                unwrapped_executable: None,
            };
        }
    };
    let target_exe = unwrapped.executable.as_str();
    let mut all_bins: Vec<&str> = Vec::with_capacity(unwrapped.wrapper_chain.len() + 2);
    all_bins.push(executable);
    for w in &unwrapped.wrapper_chain {
        all_bins.push(w.as_str());
    }
    all_bins.push(target_exe);

    for path_cand in unwrapped
        .wrapper_paths
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(target_exe))
    {
        if let Some(deny) = check_operator_forbid_path(policy, path_cand) {
            return PolicyExplanation {
                unwrapped_executable: Some(target_exe.to_string()),
                ..deny
            };
        }
    }
    if let Some(&blocked_bin) = all_bins.iter().find(|&&cand| {
        policy
            .manifest
            .operator_forbid
            .binaries
            .iter()
            .any(|b| bin_matches(cand, b))
    }) {
        return PolicyExplanation {
            decision: Decision::Deny {
                reason: format!(
                    "binary '{blocked_bin}' blocked by immutable operator_forbid policy"
                ),
            },
            matched_rule: "operator_forbid.binaries".into(),
            remediation: Some(
                "Operator-forbidden binaries cannot be allowlisted or overridden.".into(),
            ),
            unwrapped_executable: Some(target_exe.to_string()),
        };
    }

    if let Err((reason, remediation)) =
        inspect_argv(&unwrapped, policy.manifest.execution.allow_inline_shell)
    {
        return PolicyExplanation {
            decision: Decision::Deny { reason },
            matched_rule: "argv_shield.inspect".into(),
            remediation: Some(remediation),
            unwrapped_executable: Some(target_exe.to_string()),
        };
    }

    if !policy.manifest.execution.allow_binaries.is_empty() {
        if let Some(&disallowed_bin) = all_bins.iter().find(|&&cand| {
            !policy
                .manifest
                .execution
                .allow_binaries
                .iter()
                .any(|b| bin_matches(cand, b))
        }) {
            return PolicyExplanation {
                decision: Decision::Deny {
                    reason: format!(
                        "executable '{disallowed_bin}' is not in strict [execution].allow_binaries allowlist"
                    ),
                },
                matched_rule: "execution.allow_binaries".into(),
                remediation: Some(format!(
                    "Add \"{}\" to [execution].allow_binaries in policy TOML if this binary is trusted.",
                    disallowed_bin
                )),
                unwrapped_executable: Some(target_exe.to_string()),
            };
        }
    }

    for path_cand in std::iter::once(executable)
        .chain(unwrapped.wrapper_paths.iter().map(String::as_str))
        .chain(std::iter::once(target_exe))
    {
        if let Err(deny) = check_denied_fs_prefixes(policy, path_cand) {
            return PolicyExplanation {
                decision: deny,
                matched_rule: "filesystem.denied_prefixes".into(),
                remediation: remediation_for_rule("filesystem.denied_prefixes"),
                unwrapped_executable: Some(target_exe.to_string()),
            };
        }
    }
    for bin_cand in all_bins
        .iter()
        .copied()
        .chain(unwrapped.wrapper_paths.iter().map(String::as_str))
    {
        match classify_executable_for_os(bin_cand, ctx.host_os) {
            ExecutableRisk::LolBin(bin) if policy.manifest.execution.deny_lolbins => {
                return PolicyExplanation {
                    decision: Decision::Deny {
                        reason: format!("LOLBin '{bin}' blocked by execution policy"),
                    },
                    matched_rule: "execution.deny_lolbins".into(),
                    remediation: Some(format!(
                        "Use a bounded purpose-built binary instead of '{bin}'."
                    )),
                    unwrapped_executable: Some(target_exe.to_string()),
                };
            }
            ExecutableRisk::ScriptExtension(ext) if policy.manifest.execution.deny_scripts => {
                return PolicyExplanation {
                    decision: Decision::Deny {
                        reason: format!("script extension '.{ext}' blocked by execution policy"),
                    },
                    matched_rule: "execution.deny_scripts".into(),
                    remediation: Some(
                        "Use a compiled native executable or review [execution].deny_scripts."
                            .into(),
                    ),
                    unwrapped_executable: Some(target_exe.to_string()),
                };
            }
            _ => {}
        }
    }

    let binary_decision = if let Some(ref info) = ctx.binary_info {
        if info.format == BinaryFormat::ScriptOrRaw {
            if policy.manifest.execution.deny_scripts {
                Decision::Deny {
                    reason: "non-executable script or raw file execution denied".to_string(),
                }
            } else {
                Decision::Allow
            }
        } else {
            let arch_eval = validate_binary_policy(
                info,
                ctx.host_os,
                ctx.host_arch,
                policy.manifest.architecture.mode,
            );
            if arch_eval.allowed {
                Decision::Allow
            } else {
                Decision::Deny {
                    reason: arch_eval.reason,
                }
            }
        }
    } else if ctx.pe_class == PeClass::NotPe {
        if policy.manifest.execution.deny_scripts {
            Decision::Deny {
                reason: "non-PE script or batch execution denied".to_string(),
            }
        } else {
            Decision::Allow
        }
    } else {
        let arch_eval = validate_architecture_policy(
            ctx.pe_class,
            ctx.host_arch,
            policy.manifest.architecture.mode,
        );
        if arch_eval.allowed {
            Decision::Allow
        } else {
            Decision::Deny {
                reason: arch_eval.reason,
            }
        }
    };

    if matches!(binary_decision, Decision::Allow) {
        for rule in &policy.manifest.approvals.require_for {
            if rule.action.trim().eq_ignore_ascii_case("exec")
                && (rule.binaries.is_empty()
                    || all_bins
                        .iter()
                        .any(|cand| rule.binaries.iter().any(|b| bin_matches(cand, b))))
            {
                let reason = rule.reason.clone().unwrap_or_else(|| {
                    format!("execution of '{target_exe}' requires operator approval")
                });
                return PolicyExplanation {
                    decision: Decision::RequireApproval {
                        reason,
                        scope_key: format!("exec:{target_exe}"),
                    },
                    matched_rule: "approvals.require_for.exec".into(),
                    remediation: remediation_for_rule("approvals.require_for.exec"),
                    unwrapped_executable: Some(target_exe.to_string()),
                };
            }
        }
    }

    let matched_rule = match binary_decision {
        Decision::Allow => "execution.allow",
        _ => "execution.arch_or_script_deny",
    };
    PolicyExplanation {
        matched_rule: matched_rule.into(),
        remediation: remediation_for_rule(matched_rule),
        decision: binary_decision,
        unwrapped_executable: Some(target_exe.to_string()),
    }
}

fn eval_network_explained(
    policy: &CompiledPolicy,
    method: wardline_core::NetMethod,
    raw_url: &str,
    grant_id: Option<&str>,
) -> PolicyExplanation {
    if policy.manifest.network.egress_mode == EgressMode::Blocked {
        return PolicyExplanation {
            decision: Decision::Deny {
                reason: "network egress is disabled by policy".to_string(),
            },
            matched_rule: "network.egress_mode".into(),
            remediation: Some("Set [network].egress_mode = \"proxy_only\" and add destinations to permit network access.".into()),
            unwrapped_executable: None,
        };
    }
    let (scheme, host, port, path) = match parse_canonical_destination(raw_url) {
        Ok(parts) => parts,
        Err(e) => {
            return PolicyExplanation {
                decision: Decision::Deny {
                    reason: e.to_string(),
                },
                matched_rule: "network.url_parse".into(),
                remediation: remediation_for_rule("network.url_parse"),
                unwrapped_executable: None,
            }
        }
    };
    if !request_target_is_clean(&path) {
        return PolicyExplanation {
            decision: Decision::Deny {
                reason: format!("request target '{path}' failed RFC 9110 cleanliness check"),
            },
            matched_rule: "network.rfc9110_target".into(),
            remediation: remediation_for_rule("network.rfc9110_target"),
            unwrapped_executable: None,
        };
    }
    let host_trimmed = host.trim_end_matches('.');
    if policy.manifest.operator_forbid.hosts.iter().any(|h| {
        let h_trimmed = h.trim();
        h_trimmed == "*" || host_matches_pattern(host_trimmed, h_trimmed.trim_end_matches('.'))
    }) {
        return PolicyExplanation {
            decision: Decision::Deny {
                reason: format!("host '{host}' blocked by immutable operator_forbid policy"),
            },
            matched_rule: "operator_forbid.hosts".into(),
            remediation: Some(
                "Operator-forbidden hosts cannot be overridden by policy allowlists.".into(),
            ),
            unwrapped_executable: None,
        };
    }

    if let Some(gid) = grant_id {
        if !policy
            .manifest
            .credentials
            .allowed_grants
            .iter()
            .any(|allowed| allowed == gid)
        {
            return PolicyExplanation {
                decision: Decision::Deny {
                    reason: format!("credential grant '{gid}' not allowed by manifest"),
                },
                matched_rule: "credentials.allowed_grants".into(),
                remediation: Some(format!(
                    "Add \"{gid}\" to [credentials].allowed_grants if authorized."
                )),
                unwrapped_executable: None,
            };
        }
    }

    let path_matched = policy.most_specific_destination_rules(&scheme, &host, port, &path);
    if path_matched.is_empty() {
        return PolicyExplanation {
            decision: Decision::Deny {
                reason: format!("destination '{scheme}://{host}:{port}{path}' not allowlisted"),
            },
            matched_rule: "network.allowed_destinations".into(),
            remediation: Some(format!("Add \"{scheme}://{host}/**\" to [network].allowed_destinations or define a [[network.destinations]] alias.")),
            unwrapped_executable: None,
        };
    }

    let method_upper = format!("{method:?}").to_ascii_uppercase();
    let method_matched: Vec<&DestinationRule> = path_matched
        .iter()
        .copied()
        .filter(|r| r.allows_method(method))
        .collect();
    if method_matched.is_empty() {
        let first = path_matched[0];
        let alias_label = first.alias.as_deref().unwrap_or(&first.host_pattern);
        return PolicyExplanation {
            decision: Decision::Deny {
                reason: format!(
                    "method {method_upper} denied by destination alias '{alias_label}' (allowed: {:?})",
                    first.methods
                ),
            },
            matched_rule: "network.destinations.methods".into(),
            remediation: remediation_for_rule("network.destinations.methods"),
            unwrapped_executable: None,
        };
    }

    if !method_matched.iter().any(|r| r.allows_grant(grant_id)) {
        let first = method_matched[0];
        let alias_label = first.alias.as_deref().unwrap_or(&first.host_pattern);
        let expected_grant = first.bind_grant.as_deref().unwrap_or("<none>");
        let gid = grant_id.unwrap_or("<none>");
        return PolicyExplanation {
            decision: Decision::Deny {
                reason: format!(
                    "destination alias '{alias_label}' binds grant '{expected_grant}', refused '{gid}'"
                ),
            },
            matched_rule: "network.destinations.bind_grant".into(),
            remediation: remediation_for_rule("network.destinations.bind_grant"),
            unwrapped_executable: None,
        };
    }

    for rule in &policy.manifest.approvals.require_for {
        if rule.action.trim().eq_ignore_ascii_case("http") {
            let m_ok = rule.methods.is_empty()
                || rule
                    .methods
                    .iter()
                    .any(|m| m.trim().eq_ignore_ascii_case(&method_upper));
            let h_ok = rule.hosts.is_empty()
                || rule.hosts.iter().any(|h| {
                    let h_resolved = policy
                        .resolve_exact_alias_host(h)
                        .unwrap_or_else(|| extract_host_from_spec(h));
                    let h_pat = h_resolved.trim_end_matches('.');
                    h_pat == "*" || host_matches_pattern(host_trimmed, h_pat)
                });
            let p_ok =
                rule.paths.is_empty() || rule.paths.iter().any(|p| path_matches_glob(&path, p));
            if m_ok && h_ok && p_ok {
                let reason = rule.reason.clone().unwrap_or_else(|| {
                    format!("HTTP {method_upper} on {host}{path} matched approval rule")
                });
                return PolicyExplanation {
                    decision: Decision::RequireApproval {
                        reason,
                        scope_key: format!("net:{method:?}:{scheme}://{host}:{port}{path}"),
                    },
                    matched_rule: "approvals.require_for.http".into(),
                    remediation: remediation_for_rule("approvals.require_for.http"),
                    unwrapped_executable: None,
                };
            }
        }
    }

    if method.is_mutating() && policy.manifest.approvals.require_on_network_post {
        return PolicyExplanation {
            decision: Decision::RequireApproval {
                reason: format!("HTTP {:?} requires approval", method),
                scope_key: format!("net:{method:?}:{scheme}://{host}:{port}{path}"),
            },
            matched_rule: "approvals.require_on_network_post".into(),
            remediation: remediation_for_rule("approvals.require_on_network_post"),
            unwrapped_executable: None,
        };
    }

    PolicyExplanation {
        decision: Decision::Allow,
        matched_rule: "network.allow".into(),
        remediation: None,
        unwrapped_executable: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardline_core::{ArchExecutionMode, NetMethod};

    fn sample_policy(arch_mode: &str) -> CompiledPolicy {
        let toml_src = format!(
            r#"
version = 1
name = "unit-test"

[architecture]
mode = "{arch_mode}"

[execution]
isolation = "L1"
deny_scripts = true
deny_lolbins = true
timeout_ms = 5000
max_memory_mb = 256
max_processes = 4
cpu_rate_percent = 50

[filesystem]
workspace_read = ["C:\\work\\repo"]
workspace_write = ["C:\\work\\repo\\out"]
denied_prefixes = ["C:\\Windows\\System32\\config"]

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/repos/**"]

[credentials]
allowed_grants = ["github_ro"]

[approvals]
require_on_write = true
require_on_network_post = true
"#
        );
        CompiledPolicy::from_toml_str(&toml_src).unwrap()
    }

    #[test]
    fn enforces_schema_and_fail_closed_fs() {
        let policy = sample_policy("strict_native");
        assert_eq!(
            evaluate_action(
                &policy,
                &ActionRequest::FsRead {
                    path: r"C:\work\repo\README.md".into()
                },
                None
            ),
            Decision::Allow
        );
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::FsWrite {
                    path: r"C:\work\repo\out\artifact.txt".into()
                },
                None
            ),
            Decision::RequireApproval { .. }
        ));
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::FsRead {
                    path: r"C:\work\repo2\secret.txt".into()
                },
                None
            ),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::FsRead {
                    path: r"C:\work\repo\file.txt:ads".into()
                },
                None
            ),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn enforces_arm64_prism_and_lolbin_policies() {
        let strict_arm = sample_policy("strict_native");
        let x64_on_arm = ExecContext {
            host_os: TargetOs::Windows,
            host_arch: TargetArch::Arm64,
            pe_class: PeClass::Amd64,
            binary_info: None,
        };
        assert!(matches!(
            evaluate_action(
                &strict_arm,
                &ActionRequest::ProcessExec {
                    executable: r"C:\Tools\tool.exe".into(),
                    args: vec![]
                },
                Some(x64_on_arm.clone())
            ),
            Decision::Deny { .. }
        ));

        let prism_arm = sample_policy("allow_prism_x64");
        assert_eq!(
            evaluate_action(
                &prism_arm,
                &ActionRequest::ProcessExec {
                    executable: r"C:\Tools\tool.exe".into(),
                    args: vec![]
                },
                Some(x64_on_arm)
            ),
            Decision::Allow
        );
        assert_eq!(
            prism_arm.manifest.architecture.mode,
            ArchExecutionMode::AllowPrismX64
        );

        assert!(matches!(
            evaluate_action(
                &prism_arm,
                &ActionRequest::ProcessExec {
                    executable: r"C:\Windows\System32\powershell.exe.".into(),
                    args: vec![]
                },
                Some(ExecContext {
                    host_os: TargetOs::Windows,
                    host_arch: TargetArch::Arm64,
                    pe_class: PeClass::Arm64,
                    binary_info: None,
                })
            ),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn enforces_network_grants_and_mutating_approvals() {
        let policy = sample_policy("strict_native");
        assert_eq!(
            evaluate_action(
                &policy,
                &ActionRequest::NetworkRequest {
                    method: NetMethod::Get,
                    url: "https://api.github.com/repos/org/proj".into(),
                    grant_id: Some("github_ro".into()),
                },
                None
            ),
            Decision::Allow
        );
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::NetworkRequest {
                    method: NetMethod::Post,
                    url: "https://api.github.com/repos/org/proj/issues".into(),
                    grant_id: Some("github_ro".into()),
                },
                None
            ),
            Decision::RequireApproval { .. }
        ));
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::NetworkRequest {
                    method: NetMethod::Get,
                    url: "https://api.github.com/repos/org/proj".into(),
                    grant_id: Some("admin_token".into()),
                },
                None
            ),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn enforces_operator_forbid_wrappers_argv_shield_and_allow_binaries() {
        let toml_src = r#"
version = 1
name = "shield-v2"

[operator_forbid]
binaries = ["curl"]
hosts = ["evil.example"]

[execution]
allow_binaries = ["git", "python3"]
deny_scripts = false

[[network.destinations]]
alias = "github"
host = "api.github.com"
methods = ["GET"]
paths = ["/repos/**"]
bind_grant = "gh_ro"
"#;
        let policy = CompiledPolicy::from_toml_str(toml_src).unwrap();

        // Wrapper + inline python -uc blocked even though python3 is allowlisted
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::ProcessExec {
                    executable: "/usr/bin/env".into(),
                    args: vec!["python3.12".into(), "-uc".into(), "import os".into()],
                },
                None
            ),
            Decision::Deny { .. }
        ));

        // Unwrapped pythonista rejected despite prefix similarity to python3
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::ProcessExec {
                    executable: "pythonista".into(),
                    args: vec![],
                },
                None
            ),
            Decision::Deny { .. }
        ));

        // operator_forbid wins unconditionally
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::NetworkRequest {
                    method: NetMethod::Get,
                    url: "https://evil.example/a".into(),
                    grant_id: None,
                },
                None
            ),
            Decision::Deny { .. }
        ));

        // Alias allows GET with bound grant
        assert_eq!(
            evaluate_action(
                &policy,
                &ActionRequest::NetworkRequest {
                    method: NetMethod::Get,
                    url: "https://api.github.com/repos/a/b".into(),
                    grant_id: None,
                },
                None
            ),
            Decision::Allow
        );
    }

    #[test]
    fn escrow_provenance_defaults_and_session_phase_compilation() {
        use crate::{ProvenancePolicyConfig, SessionPhase, WorkspaceMode};

        let toml_src = r#"
version = 1
name = "pe-och-phase"

[operator_forbid]
binaries = ["curl"]
hosts = ["evil.example"]

[execution]
isolation = "L1"
deny_scripts = false
allow_binaries = ["cargo"]

[filesystem]
workspace_mode = "escrow"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]

[[network.destinations]]
alias = "trusted_api"
host = "trusted.example"
trusted_source = true
allow_confidential_egress = true

[session.setup]
egress_mode = "proxy_only"
allowed_destinations = ["https://registry.npmjs.org/**", "https://evil.example/**"]
allow_binaries = ["npm", "curl"]

[session.run]
egress_mode = "blocked"
allowed_destinations = ["https://api.github.com/**"]
allow_binaries = ["cargo"]
"#;
        let compiled = CompiledPolicy::from_toml_str(toml_src).unwrap();
        assert_eq!(
            compiled.manifest.filesystem.workspace_mode,
            WorkspaceMode::Escrow
        );
        assert_eq!(
            compiled.manifest.provenance,
            ProvenancePolicyConfig::default()
        );
        let alias = compiled.resolve_destination_alias("trusted_api").unwrap();
        assert!(alias.trusted_source);
        assert!(alias.allow_confidential_egress);

        // Setup phase recompiles destination_rules and allow_binaries, while preserving operator_forbid.
        let setup = compiled.with_session_phase(SessionPhase::Setup);
        assert_eq!(
            evaluate_action(
                &setup,
                &ActionRequest::NetworkRequest {
                    method: NetMethod::Get,
                    url: "https://registry.npmjs.org/pkg".into(),
                    grant_id: None,
                },
                None,
            ),
            Decision::Allow
        );
        // operator_forbid.hosts & binaries are NEVER relaxed in Setup!
        assert!(matches!(
            evaluate_action(
                &setup,
                &ActionRequest::NetworkRequest {
                    method: NetMethod::Get,
                    url: "https://evil.example/loot".into(),
                    grant_id: None,
                },
                None,
            ),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            evaluate_action(
                &setup,
                &ActionRequest::ProcessExec {
                    executable: "curl".into(),
                    args: vec![],
                },
                None,
            ),
            Decision::Deny { .. }
        ));

        // Run phase blocks egress and removes npm from allow_binaries.
        let run = compiled.with_session_phase(SessionPhase::Run);
        assert!(matches!(
            evaluate_action(
                &run,
                &ActionRequest::NetworkRequest {
                    method: NetMethod::Get,
                    url: "https://registry.npmjs.org/pkg".into(),
                    grant_id: None,
                },
                None,
            ),
            Decision::Deny { .. }
        ));
        assert!(matches!(
            evaluate_action(
                &run,
                &ActionRequest::ProcessExec {
                    executable: "npm".into(),
                    args: vec![],
                },
                None,
            ),
            Decision::Deny { .. }
        ));
    }

    #[test]
    fn enforces_ro_over_rw_specificity_and_path_globs_and_wildcards() {
        #[cfg(windows)]
        let (root_toml, locked_toml, deploy_glob, locked_file, src_file, deploy_file, exe_path) = (
            "C:\\\\work\\\\repo",
            "C:\\\\work\\\\repo\\\\locked",
            "C:/work/repo/deploy/**",
            r"C:\work\repo\locked\config.toml",
            r"C:\work\repo\src\lib.rs",
            r"C:\work\repo\deploy\prod\release.yaml",
            r"C:\Tools\git.exe",
        );
        #[cfg(unix)]
        let (root_toml, locked_toml, deploy_glob, locked_file, src_file, deploy_file, exe_path) = (
            "/work/repo",
            "/work/repo/locked",
            "/work/repo/deploy/**",
            "/work/repo/locked/config.toml",
            "/work/repo/src/lib.rs",
            "/work/repo/deploy/prod/release.yaml",
            "/usr/bin/git",
        );
        let toml_src = format!(
            r#"
version = 1
name = "precedence-globs"

[execution]
deny_scripts = false

[filesystem]
workspace_write = ["{root_toml}"]
workspace_read = ["{locked_toml}"]

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.example.com/**"]

[approvals]
require_on_write = false
require_on_network_post = false

[[approvals.require_for]]
action = "fs_write"
paths = ["{deploy_glob}"]
reason = "deploy writes need approval"

[[approvals.require_for]]
action = "http"
hosts = ["api.example.com"]
paths = ["/v1/admin/**"]
reason = "admin api needs approval"

[[approvals.require_for]]
action = "exec"
reason = "all exec needs approval when binaries empty"
"#
        );
        let policy = CompiledPolicy::from_toml_str(&toml_src).unwrap();

        // More-specific RO overrides broader RW
        let locked = evaluate_action_explained(
            &policy,
            &ActionRequest::FsWrite {
                path: locked_file.into(),
            },
            None,
        );
        assert!(matches!(locked.decision, Decision::Deny { .. }));
        assert_eq!(locked.matched_rule, "filesystem.ro_precedence_deny");
        assert!(locked.remediation.is_some());

        // Normal RW path allowed
        assert_eq!(
            evaluate_action(
                &policy,
                &ActionRequest::FsWrite {
                    path: src_file.into(),
                },
                None,
            ),
            Decision::Allow
        );

        // Glob approval rule matches nested path (using path_matches_glob, NOT DNS matcher!)
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::FsWrite {
                    path: deploy_file.into(),
                },
                None,
            ),
            Decision::RequireApproval { .. }
        ));

        // HTTP path glob matches
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::NetworkRequest {
                    method: NetMethod::Get,
                    url: "https://api.example.com/v1/admin/users/42".into(),
                    grant_id: None,
                },
                None,
            ),
            Decision::RequireApproval { .. }
        ));

        // Empty binaries in require_for(action="exec") acts as wildcard
        assert!(matches!(
            evaluate_action(
                &policy,
                &ActionRequest::ProcessExec {
                    executable: exe_path.into(),
                    args: vec!["status".into()],
                },
                None,
            ),
            Decision::RequireApproval { .. }
        ));
    }
}
