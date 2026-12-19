#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wardline_core::capability::parse_canonical_destination;
use wardline_core::path::{is_host_prefix_match, normalize_host_lexical_path};
use wardline_guard::GuardRequest;
use wardline_policy::argv_shield::{normalize_bin_stem, unwrap_command};
use wardline_policy::{CompiledPolicy, PolicyManifest};

use crate::fs_safe::{is_symlink_or_reparse, reject_existing_non_regular_target};

const MAX_LEARN_SIBLING_ARGS: usize = 1_024;
const MAX_LEARN_EXEC_KEYS: usize = 16;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnDiff {
    pub new_binaries: Vec<String>,
    pub new_read_roots: Vec<String>,
    pub new_write_roots: Vec<String>,
    pub new_destinations: Vec<String>,
    pub observed_mcp_tools: Vec<String>,
}

/// Records minimum capabilities observed during `--learn` runs without ever touching secrets.
#[derive(Debug, Clone, Default)]
pub struct LearnRecorder {
    pub observed_binaries: BTreeSet<String>,
    pub observed_read_roots: BTreeSet<String>,
    pub observed_write_roots: BTreeSet<String>,
    pub observed_destinations: BTreeSet<String>,
    pub observed_mcp_tools: BTreeSet<String>,
}

impl LearnRecorder {
    pub fn record_executable(&mut self, executable: &str, args: &[String]) {
        if let Ok(unwrapped) = unwrap_command(executable, args) {
            let stem = normalize_bin_stem(&unwrapped.executable);
            if !stem.is_empty() {
                self.observed_binaries.insert(stem);
            }
        } else {
            let stem = normalize_bin_stem(executable);
            if !stem.is_empty() {
                self.observed_binaries.insert(stem);
            }
        }
    }

    pub fn record_read_path(&mut self, path: &str) {
        if let Some(root) = parent_or_norm(path) {
            self.observed_read_roots.insert(root);
        }
    }

    pub fn record_write_path(&mut self, path: &str) {
        if let Some(root) = parent_or_norm(path) {
            self.observed_write_roots.insert(root);
        }
    }

    pub fn record_url(&mut self, url: &str) {
        if let Ok((scheme, host, port, path)) = parse_canonical_destination(url) {
            let default_port = if scheme == "https" { 443 } else { 80 };
            let port_part = if port == default_port {
                String::new()
            } else {
                format!(":{port}")
            };
            let host_part = if host.contains(':') {
                format!("[{host}]")
            } else {
                host
            };
            let pat = if path == "/" {
                format!("{scheme}://{host_part}{port_part}/**")
            } else {
                format!("{scheme}://{host_part}{port_part}{path}")
            };
            self.observed_destinations.insert(pat);
        }
    }

    pub fn record_guard_request(&mut self, mut req: &GuardRequest) {
        while let GuardRequest::Authenticated { request, .. }
        | GuardRequest::Scoped { request, .. } = req
        {
            req = request.as_ref();
        }
        match req {
            GuardRequest::RunTool {
                executable, args, ..
            } => self.record_executable(executable, args),
            GuardRequest::BrokerFileRead { path, .. } => self.record_read_path(path),
            GuardRequest::BrokerFileWrite { path, .. } => self.record_write_path(path),
            GuardRequest::HttpFetch { url, .. } => self.record_url(url),
            GuardRequest::Authenticated { .. }
            | GuardRequest::Scoped { .. }
            | GuardRequest::Health
            | GuardRequest::CapabilityLearn
            | GuardRequest::ProvenanceStatus
            | GuardRequest::SessionAdvancePhase { .. }
            | GuardRequest::OpaqueMint { .. }
            | GuardRequest::OpaqueInspect { .. }
            | GuardRequest::EscrowBegin { .. }
            | GuardRequest::EscrowStatus
            | GuardRequest::EscrowCommit { .. }
            | GuardRequest::EscrowRollback { .. }
            | GuardRequest::PolicyReload { .. }
            | GuardRequest::ConsoleSnapshot { .. }
            | GuardRequest::ApprovalDecide { .. }
            | GuardRequest::CertRevokeList { .. }
            | GuardRequest::SubagentSpawn { .. }
            | GuardRequest::SubagentList { .. }
            | GuardRequest::SubagentRevoke { .. } => {}
        }
    }

    pub fn record_mcp_tool_call(&mut self, tool_name: &str, arguments: &Value) {
        self.observed_mcp_tools.insert(tool_name.to_string());
        let Some(map) = arguments.as_object() else {
            return;
        };

        let mut merged_args: Vec<String> = Vec::new();
        for (k, v) in map {
            if merged_args.len() >= MAX_LEARN_SIBLING_ARGS {
                break;
            }
            let kl = k.to_ascii_lowercase();
            if matches!(kl.as_str(), "args" | "argv" | "arguments") {
                if let Some(arr) = v.as_array() {
                    let remaining = MAX_LEARN_SIBLING_ARGS.saturating_sub(merged_args.len());
                    merged_args.extend(
                        arr.iter()
                            .filter_map(|i| i.as_str().map(ToOwned::to_owned))
                            .take(remaining),
                    );
                }
            }
        }

        let tl = tool_name.to_ascii_lowercase();
        let is_write_tool = [
            "write", "edit", "delete", "rm", "put", "create", "save", "append", "modify",
            "replace", "patch", "update", "truncate", "unlink", "deploy",
        ]
        .iter()
        .any(|kw| tl.contains(kw));

        let mut exec_recorded: usize = 0;
        for (k, v) in map {
            let kl = k.to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "executable" | "command" | "cmd" | "binary" | "program"
            ) {
                if exec_recorded >= MAX_LEARN_EXEC_KEYS {
                    continue;
                }
                if let Some(exe) = v.as_str() {
                    exec_recorded += 1;
                    self.record_executable(exe, &merged_args);
                } else if let Some(arr) = v.as_array() {
                    if let Some(exe) = arr.first().and_then(Value::as_str) {
                        exec_recorded += 1;
                        let mut cmd_args: Vec<String> = arr[1..]
                            .iter()
                            .filter_map(|i| i.as_str().map(ToOwned::to_owned))
                            .take(MAX_LEARN_SIBLING_ARGS)
                            .collect();
                        let remaining = MAX_LEARN_SIBLING_ARGS.saturating_sub(cmd_args.len());
                        cmd_args.extend(merged_args.iter().take(remaining).cloned());
                        self.record_executable(exe, &cmd_args);
                    }
                }
            } else if matches!(
                kl.as_str(),
                "path" | "file" | "file_path" | "filepath" | "target_path" | "targetpath"
            ) {
                if let Some(p) = v.as_str() {
                    if is_write_tool {
                        self.record_write_path(p);
                    } else {
                        self.record_read_path(p);
                    }
                } else if let Some(arr) = v.as_array() {
                    for p in arr
                        .iter()
                        .filter_map(Value::as_str)
                        .take(MAX_LEARN_SIBLING_ARGS)
                    {
                        if is_write_tool {
                            self.record_write_path(p);
                        } else {
                            self.record_read_path(p);
                        }
                    }
                }
            } else if matches!(
                kl.as_str(),
                "url" | "uri" | "endpoint" | "href" | "target_url" | "targeturl"
            ) {
                if let Some(u) = v.as_str() {
                    self.record_url(u);
                } else if let Some(arr) = v.as_array() {
                    for u in arr
                        .iter()
                        .filter_map(Value::as_str)
                        .take(MAX_LEARN_SIBLING_ARGS)
                    {
                        self.record_url(u);
                    }
                }
            }
        }
    }

    pub fn diff_against_policy(&self, baseline: &PolicyManifest) -> LearnDiff {
        let existing_bins: BTreeSet<String> = baseline
            .execution
            .allow_binaries
            .iter()
            .map(|b| normalize_bin_stem(b))
            .collect();
        let existing_read: BTreeSet<String> = baseline
            .filesystem
            .workspace_read
            .iter()
            .filter_map(|p| normalize_host_lexical_path(p).ok())
            .collect();
        let existing_write: BTreeSet<String> = baseline
            .filesystem
            .workspace_write
            .iter()
            .filter_map(|p| normalize_host_lexical_path(p).ok())
            .collect();
        let existing_dest: BTreeSet<String> = baseline
            .network
            .allowed_destinations
            .iter()
            .cloned()
            .collect();

        let forbidden_bins: BTreeSet<String> = baseline
            .operator_forbid
            .binaries
            .iter()
            .map(|b| normalize_bin_stem(b))
            .collect();
        let forbidden_paths: Vec<String> = baseline
            .operator_forbid
            .paths
            .iter()
            .filter_map(|p| normalize_host_lexical_path(p).ok())
            .collect();
        let forbidden_hosts: Vec<String> = baseline
            .operator_forbid
            .hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();

        let is_forbidden_path = |candidate: &str| -> bool {
            forbidden_paths.iter().any(|fp| {
                wardline_core::path::is_host_prefix_match(candidate, fp)
                    || wardline_core::path::path_matches_glob(candidate, fp)
            })
        };
        let is_forbidden_dest = |dest_url: &str| -> bool {
            if let Ok((_, host, _, _)) = parse_canonical_destination(dest_url) {
                forbidden_hosts.iter().any(|fh| {
                    let trimmed = fh.trim();
                    if trimmed == "*" {
                        return true;
                    }
                    let fh_clean = trimmed
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(trimmed);
                    wardline_core::capability::host_matches_pattern(&host, fh_clean)
                })
            } else {
                true
            }
        };

        LearnDiff {
            new_binaries: self
                .observed_binaries
                .iter()
                .filter(|b| !existing_bins.contains(*b) && !forbidden_bins.contains(*b))
                .cloned()
                .collect(),
            new_read_roots: self
                .observed_read_roots
                .iter()
                .filter(|r| !existing_read.contains(*r) && !is_forbidden_path(r))
                .cloned()
                .collect(),
            new_write_roots: self
                .observed_write_roots
                .iter()
                .filter(|w| !existing_write.contains(*w) && !is_forbidden_path(w))
                .cloned()
                .collect(),
            new_destinations: self
                .observed_destinations
                .iter()
                .filter(|d| !existing_dest.contains(*d) && !is_forbidden_dest(d))
                .cloned()
                .collect(),
            observed_mcp_tools: self.observed_mcp_tools.iter().cloned().collect(),
        }
    }

    pub fn render_toml_diff(&self, baseline: Option<&PolicyManifest>) -> String {
        let diff = match baseline {
            Some(b) => self.diff_against_policy(b),
            None => LearnDiff {
                new_binaries: self.observed_binaries.iter().cloned().collect(),
                new_read_roots: self.observed_read_roots.iter().cloned().collect(),
                new_write_roots: self.observed_write_roots.iter().cloned().collect(),
                new_destinations: self.observed_destinations.iter().cloned().collect(),
                observed_mcp_tools: self.observed_mcp_tools.iter().cloned().collect(),
            },
        };

        let mut out = String::from(
            "# Wardline --learn minimal least-privilege capability diff (secrets excluded)\n",
        );
        if !diff.observed_mcp_tools.is_empty() {
            let sanitized_tools: Vec<String> = diff
                .observed_mcp_tools
                .iter()
                .map(|t| sanitize_toml_comment_token(t))
                .collect();
            out.push_str(&format!(
                "# Observed MCP tools: {}\n",
                sanitized_tools.join(", ")
            ));
        }
        if !diff.new_binaries.is_empty() {
            out.push_str("\n[execution]\n");
            out.push_str(&format!(
                "allow_binaries = {}\n",
                encode_toml_string_array(&diff.new_binaries)
            ));
        }
        if !diff.new_read_roots.is_empty() || !diff.new_write_roots.is_empty() {
            out.push_str("\n[filesystem]\n");
            if !diff.new_read_roots.is_empty() {
                out.push_str(&format!(
                    "workspace_read = {}\n",
                    encode_toml_string_array(&diff.new_read_roots)
                ));
            }
            if !diff.new_write_roots.is_empty() {
                out.push_str(&format!(
                    "workspace_write = {}\n",
                    encode_toml_string_array(&diff.new_write_roots)
                ));
            }
        }
        if !diff.new_destinations.is_empty() {
            out.push_str("\n[network]\n");
            out.push_str(&format!(
                "allowed_destinations = {}\n",
                encode_toml_string_array(&diff.new_destinations)
            ));
        }
        out
    }
}

fn sanitize_toml_comment_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if (c as u32) < 0x20
                || c == '\x7F'
                || matches!(c, '\u{0080}'..='\u{009F}' | '\u{2028}' | '\u{2029}')
            {
                '_'
            } else {
                c
            }
        })
        .collect()
}

fn encode_toml_string_array(items: &[String]) -> String {
    let encoded = serde_json::to_string(items).unwrap_or_else(|_| "[]".into());
    encoded.replace('\x7F', "\\u007F")
}

fn clean_canonical(p: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    #[cfg(windows)]
    {
        let s = canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if !rest.starts_with("UNC\\") {
                return PathBuf::from(rest);
            }
        }
    }
    canon
}

fn canonicalize_existing_ancestor(joined: &Path) -> PathBuf {
    let mut suffix = Vec::new();
    let mut cursor = joined;
    loop {
        if cursor.exists() || cursor.symlink_metadata().is_ok() {
            let mut base = clean_canonical(cursor);
            for comp in suffix.into_iter().rev() {
                base.push(comp);
            }
            return base;
        }
        match (cursor.parent(), cursor.file_name()) {
            (Some(parent), Some(name)) => {
                suffix.push(name.to_os_string());
                cursor = parent;
            }
            _ => return joined.to_path_buf(),
        }
    }
}

fn make_absolute_path(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| format!("failed resolving current working directory: {e}"))?;
        Ok(clean_canonical(&cwd).join(path))
    }
}

fn resolve_control_file_path(path: &Path) -> Result<String, String> {
    let abs = if path.exists() || path.symlink_metadata().is_ok() {
        clean_canonical(path)
    } else {
        let joined = make_absolute_path(path)?;
        canonicalize_existing_ancestor(&joined)
    };
    normalize_host_lexical_path(&abs.to_string_lossy()).map_err(|e| e.to_string())
}

fn resolve_unresolved_control_path(path: &Path) -> Result<String, String> {
    let joined = make_absolute_path(path)?;
    let unresolved = match (joined.parent(), joined.file_name()) {
        (Some(parent), Some(name)) => canonicalize_existing_ancestor(parent).join(name),
        _ => joined,
    };
    normalize_host_lexical_path(&unresolved.to_string_lossy()).map_err(|e| e.to_string())
}

fn anchor_write_root(root: &str, base: &Path) -> Result<String, String> {
    let norm = normalize_host_lexical_path(root).map_err(|e| e.to_string())?;
    let p = Path::new(&norm);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else if norm == "." {
        base.to_path_buf()
    } else {
        base.join(p)
    };
    let resolved = if candidate.exists() || candidate.symlink_metadata().is_ok() {
        clean_canonical(&candidate)
    } else {
        canonicalize_existing_ancestor(&candidate)
    };
    normalize_host_lexical_path(&resolved.to_string_lossy()).map_err(|e| e.to_string())
}

/// Control-file firewall rejecting `--policy`, `--learn-out`, or other control files that are
/// symlinks/reparse points or reside inside `compiled.write_roots` (checking both the unresolved
/// parent-canonicalized path and the canonical target path).
pub fn reject_control_path_in_workspace(
    label: &str,
    target_path: &Path,
    base_dir: Option<&Path>,
    compiled: &CompiledPolicy,
) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(target_path) {
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "refusing symlink or reparse point for {label} '{}'; provide a non-symlink path",
                target_path.display()
            ));
        }
    }
    if compiled.write_roots.is_empty() {
        return Ok(());
    }
    let base = match base_dir {
        Some(b) => clean_canonical(b),
        None => {
            let cwd = std::env::current_dir()
                .map_err(|e| format!("failed resolving current working directory: {e}"))?;
            clean_canonical(&cwd)
        }
    };
    let canonical_target = resolve_control_file_path(target_path)?;
    let unresolved_target = resolve_unresolved_control_path(target_path)?;
    for root in &compiled.write_roots {
        let root_norm = anchor_write_root(root, &base)?;
        if is_host_prefix_match(&canonical_target, &root_norm)
            || is_host_prefix_match(&unresolved_target, &root_norm)
        {
            return Err(format!(
                "refusing {label} '{unresolved_target}' (canonical '{canonical_target}') located inside writable workspace root '{root_norm}'; move {label} outside workspace_write or pass --allow-workspace-control-files"
            ));
        }
    }
    Ok(())
}

/// Atomically writes `--learn-out` TOML output with owner-only permissions after rejecting any
/// existing symlink, reparse point, directory, or non-regular file at `path`.
pub fn write_learn_output_safe(path: &Path, diff_toml: &str) -> Result<(), String> {
    reject_existing_non_regular_target(path, "learn-out")?;
    wardline_vault::write_secret_file_owner_only(path, diff_toml.as_bytes()).map_err(|e| {
        format!(
            "failed atomically writing --learn-out '{}': {e}",
            path.display()
        )
    })
}

fn parent_or_norm(raw: &str) -> Option<String> {
    let p = Path::new(raw);
    let candidate = p
        .parent()
        .filter(|par| !par.as_os_str().is_empty())
        .unwrap_or(p);
    normalize_host_lexical_path(&candidate.to_string_lossy()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn learn_recorder_emits_least_privilege_toml_diff() {
        let mut rec = LearnRecorder::default();
        rec.record_guard_request(&GuardRequest::RunTool {
            executable: "/usr/bin/env".into(),
            args: vec!["cargo".into(), "test".into()],
            working_dir: None,
            env_overrides: vec![("API_KEY".into(), "SECRET_NEVER_LOGGED".into())],
            cert_chain: None,
            approval_ticket_id: None,
        });
        rec.record_guard_request(&GuardRequest::HttpFetch {
            method: wardline_core::NetMethod::Get,
            url: "https://api.github.com/repos/foo/bar".into(),
            headers: vec![],
            body_b64: None,
            grant_id: Some("gh_token".into()),
            timeout_ms: None,
            cert_chain: None,
            approval_ticket_id: None,
        });

        let baseline = CompiledPolicy::from_toml_str(
            "name = \"strict\"\nversion = 1\n[execution]\n[filesystem]\n[network]\n",
        )
        .unwrap()
        .manifest;
        let toml_out = rec.render_toml_diff(Some(&baseline));
        assert!(toml_out.contains("allow_binaries = [\"cargo\"]"));
        assert!(toml_out.contains("https://api.github.com/repos/foo/bar"));
        assert!(!toml_out.contains("SECRET_NEVER_LOGGED"));
    }

    #[test]
    fn learn_recorder_never_recommends_operator_forbid_entries() {
        let mut rec = LearnRecorder::default();
        rec.record_executable("nc", &[]);
        rec.record_executable("cargo", &[]);
        rec.record_url("http://169.254.169.254/latest/meta-data/");
        rec.record_url("https://api.github.com/user");

        let baseline = CompiledPolicy::from_toml_str(
            r#"
name = "strict"
version = 1
[operator_forbid]
binaries = ["nc"]
hosts = ["169.254.169.254"]
[execution]
[filesystem]
[network]
"#,
        )
        .unwrap()
        .manifest;
        let diff = rec.diff_against_policy(&baseline);
        assert!(diff.new_binaries.contains(&"cargo".to_string()));
        assert!(!diff.new_binaries.contains(&"nc".to_string()));
        assert!(diff
            .new_destinations
            .iter()
            .any(|d| d.contains("api.github.com")));
        assert!(!diff
            .new_destinations
            .iter()
            .any(|d| d.contains("169.254.169.254")));
    }

    #[test]
    fn s5a_h1_sanitizes_toml_comment_injection_escapes_del_and_enforces_firewall() {
        let mut rec = LearnRecorder::default();
        rec.observed_mcp_tools.insert(
            "good_tool\n[execution]\nallow_binaries = [\"powershell\"]\r\x7F\u{2028}tail".into(),
        );
        rec.observed_binaries.insert("bin\x7Fname".into());

        let rendered = rec.render_toml_diff(None);
        // Comment must stay strictly on one comment line with zero injected TOML sections.
        let comment_lines: Vec<&str> = rendered
            .lines()
            .filter(|l| l.starts_with("# Observed MCP tools:"))
            .collect();
        assert_eq!(comment_lines.len(), 1);
        assert!(!rendered.contains("\nallow_binaries = [\"powershell\"]"));
        assert!(!rendered.contains('\x7F'));
        assert!(rendered.contains("\\u007F"));

        // Control-file firewall blocks policy/learn-out inside write_roots and accepts outside.
        let dir = std::env::temp_dir().join(format!(
            "wardline_mcp_fw_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let ws_write = dir.join("workspace_out");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&ws_write).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let toml = format!(
            "version = 1\nname = \"fw\"\n[execution]\n[filesystem]\nworkspace_write = [{}]\n",
            serde_json::to_string(ws_write.to_string_lossy().as_ref()).unwrap()
        );
        let compiled = CompiledPolicy::from_toml_str(&toml).unwrap();

        let inside_policy = ws_write.join("policy.toml");
        let inside_learn = ws_write.join("nested").join("learn.toml");
        assert!(
            reject_control_path_in_workspace("policy", &inside_policy, Some(&dir), &compiled)
                .is_err()
        );
        assert!(reject_control_path_in_workspace(
            "learn-out",
            &inside_learn,
            Some(&dir),
            &compiled
        )
        .is_err());

        let outside_learn = outside.join("learn.toml");
        assert!(reject_control_path_in_workspace(
            "learn-out",
            &outside_learn,
            Some(&dir),
            &compiled
        )
        .is_ok());
        write_learn_output_safe(&outside_learn, &rendered).unwrap();
        assert_eq!(std::fs::read_to_string(&outside_learn).unwrap(), rendered);
        // Directory rejected as learn-out target.
        assert!(write_learn_output_safe(&outside, &rendered).is_err());

        #[cfg(unix)]
        {
            let link = outside.join("link.toml");
            std::os::unix::fs::symlink(&outside_learn, &link).unwrap();
            assert!(write_learn_output_safe(&link, &rendered).is_err());
            assert!(
                reject_control_path_in_workspace("learn-out", &link, Some(&dir), &compiled)
                    .is_err()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s5a_h3_m4_null_executable_fallback_ipv6_bracketing_and_wildcard_forbid() {
        // S5A-H3: `"executable": null, "command": "cargo"` must not short-circuit.
        let mut rec = LearnRecorder::default();
        rec.record_mcp_tool_call(
            "run_cmd",
            &serde_json::json!({
                "executable": null,
                "command": "env",
                "argv": ["cargo", "test"]
            }),
        );
        assert!(rec.observed_binaries.contains("cargo"));

        // S5A-M4: IPv6 URLs are bracketed cleanly and forbidden via operator_forbid.
        rec.record_url("https://[2001:db8::1]:8443/api");
        rec.record_url("https://[2001:db8::2]/");
        assert!(rec
            .observed_destinations
            .contains("https://[2001:db8::1]:8443/api"));
        assert!(rec
            .observed_destinations
            .contains("https://[2001:db8::2]/**"));
        // Also insert a deliberately unparseable destination -> must fail closed in diff_against_policy!
        rec.observed_destinations
            .insert("not-a-valid-url".to_string());

        let forbid_v6 = CompiledPolicy::from_toml_str(
            r#"
name = "v6"
version = 1
[operator_forbid]
hosts = ["2001:db8::1"]
[execution]
[filesystem]
[network]
"#,
        )
        .unwrap()
        .manifest;
        let diff_v6 = rec.diff_against_policy(&forbid_v6);
        assert!(!diff_v6
            .new_destinations
            .iter()
            .any(|d| d.contains("2001:db8::1")));
        assert!(diff_v6
            .new_destinations
            .iter()
            .any(|d| d.contains("2001:db8::2")));
        assert!(!diff_v6
            .new_destinations
            .iter()
            .any(|d| d == "not-a-valid-url"));

        // Wildcard "*" in operator_forbid.hosts forbids ALL destinations!
        let forbid_all = CompiledPolicy::from_toml_str(
            r#"
name = "all"
version = 1
[operator_forbid]
hosts = ["*"]
[execution]
[filesystem]
[network]
"#,
        )
        .unwrap()
        .manifest;
        let diff_all = rec.diff_against_policy(&forbid_all);
        assert!(diff_all.new_destinations.is_empty());
    }

    #[test]
    fn i5_f2_and_f7_learn_caps_case_variant_exec_keys_and_walks_deep_requests_iteratively() {
        // 1. I5-F2: Many case-variants of exec + args keys are capped in O(1) bounded work.
        let mut obj = serde_json::Map::new();
        let big_args: Vec<Value> = (0..2_000)
            .map(|i| Value::String(format!("arg{i}")))
            .collect();
        obj.insert("args".into(), Value::Array(big_args.clone()));
        obj.insert("ARGS".into(), Value::Array(big_args));
        for mask in 0usize..64 {
            let mut key = String::with_capacity(7);
            for (bit, ch) in "command".chars().enumerate() {
                if (mask & (1 << bit)) != 0 {
                    key.push(ch.to_ascii_uppercase());
                } else {
                    key.push(ch);
                }
            }
            obj.insert(key, Value::String(format!("toolbin_{mask}")));
        }
        let start = std::time::Instant::now();
        let mut rec = LearnRecorder::default();
        rec.record_mcp_tool_call("run", &Value::Object(obj));
        let budget = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(1)
        } else {
            std::time::Duration::from_millis(100)
        };
        assert!(
            start.elapsed() < budget,
            "record_mcp_tool_call took too long: {:?}",
            start.elapsed()
        );
        assert!(
            rec.observed_binaries.len() <= MAX_LEARN_EXEC_KEYS,
            "expected <= {MAX_LEARN_EXEC_KEYS} binaries, got {}",
            rec.observed_binaries.len()
        );

        // 2. I5-F7: Deeply nested Scoped request walked iteratively without stack recursion.
        let mut deep_req = GuardRequest::RunTool {
            executable: "cargo".into(),
            args: vec!["test".into()],
            working_dir: None,
            env_overrides: vec![],
            cert_chain: None,
            approval_ticket_id: None,
        };
        for i in 0..500 {
            deep_req = GuardRequest::Scoped {
                agent_id: format!("a{i}"),
                request: Box::new(deep_req),
            };
        }
        rec.record_guard_request(&deep_req);
        assert!(rec.observed_binaries.contains("cargo"));
    }
}
