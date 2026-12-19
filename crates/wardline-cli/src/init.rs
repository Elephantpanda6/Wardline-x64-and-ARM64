#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Args, ValueEnum};
use serde::Serialize;
use wardline_core::path::{is_host_prefix_match, normalize_host_lexical_path};
use wardline_core::{detect_host_platform_profile, HostPlatformProfile, IsolationLevel};
use wardline_policy::{validate_toml_against_schema, CompiledPolicy};
use wardline_sandbox::{probe_capabilities, HostCapabilitiesRaw};

/// Policy security profile preset for `wardline init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InitProfile {
    Strict,
    Balanced,
    Ci,
}

impl InitProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Balanced => "balanced",
            Self::Ci => "ci",
        }
    }
}

/// CLI arguments for `wardline init`.
#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// Workspace directory to profile (read-only top-level scan).
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Output path for the generated wardline.v1.toml manifest.
    /// Defaults to a sibling path outside the workspace write root.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Security posture profile preset (strict, balanced, or ci).
    #[arg(long, value_enum, default_value_t = InitProfile::Balanced)]
    pub profile: InitProfile,
    /// Explicitly allow writing the policy inside a writable workspace root (overrides control-file firewall).
    #[arg(long, default_value_t = false)]
    pub allow_workspace_policy: bool,
    /// Overwrite an existing policy file at --out.
    #[arg(long, default_value_t = false)]
    pub force: bool,
    /// Preview the generated policy and scan results without writing any files.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    /// Emit structured JSON output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WorkspaceScan {
    pub detected_ecosystems: Vec<String>,
    pub detected_manifests: Vec<String>,
    pub detected_mcp_configs: Vec<String>,
    pub allow_binaries: Vec<String>,
    pub ecosystem_destinations: Vec<String>,
    pub ci_write_roots: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct HostProbeSummary {
    os: String,
    arch: String,
    distro: String,
    device_class: String,
    silicon_family: String,
    l1_mechanism: String,
    l1_supported: bool,
    l2_hypervisor: String,
    l2_available: bool,
}

#[derive(Debug, Clone, Serialize)]
struct InitReport {
    workspace: PathBuf,
    out_path: PathBuf,
    written: bool,
    dry_run: bool,
    profile: InitProfile,
    policy_name: String,
    isolation: String,
    isolation_note: Option<String>,
    arch_mode: String,
    host: HostProbeSummary,
    detected_ecosystems: Vec<String>,
    detected_manifests: Vec<String>,
    detected_mcp_configs: Vec<String>,
    allow_binaries: Vec<String>,
    allowed_destinations: Vec<String>,
    warnings: Vec<String>,
    next_commands: Vec<String>,
    policy_toml: String,
}

fn clean_canonical(path: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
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

#[cfg(windows)]
pub(crate) fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT_U32: u32 = 0x0400;
    meta.file_type().is_symlink()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT_U32) != 0
}

#[cfg(not(windows))]
pub(crate) fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(unix)]
pub(crate) const fn unix_open_nofollow_cloexec_flags() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        // O_NOFOLLOW (0o100000) | O_CLOEXEC (0o2000000)
        0o100000 | 0o2000000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        // O_NOFOLLOW (0o400000) | O_CLOEXEC (0o2000000)
        0o400000 | 0o2000000
    }
    #[cfg(target_os = "macos")]
    {
        // O_NOFOLLOW (0x0100) | O_CLOEXEC (0x1000000)
        0x0100 | 0x1000000
    }
    #[cfg(target_os = "freebsd")]
    {
        // O_NOFOLLOW (0x0100) | O_CLOEXEC (0x100000)
        0x0100 | 0x100000
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        0
    }
}

#[cfg(target_os = "macos")]
fn is_macos_system_root_symlink(p: &Path) -> bool {
    matches!(p.to_str(), Some("/tmp" | "/var" | "/etc"))
}

#[cfg(not(target_os = "macos"))]
fn is_macos_system_root_symlink(_p: &Path) -> bool {
    false
}

fn scan_path_ancestors_no_symlinks(path: &Path) -> Result<()> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if matches!(
            comp,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) && !is_macos_system_root_symlink(&cur) {
                    bail!(
                        "refusing to traverse or write through symlink/reparse point '{}'",
                        cur.display()
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("inspecting ancestor metadata for '{}'", cur.display())
                });
            }
        }
    }
    Ok(())
}

pub(crate) fn check_no_symlink_ancestors(path: &Path) -> Result<()> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        clean_canonical(&std::env::current_dir()?).join(path)
    };
    scan_path_ancestors_no_symlinks(&abs)?;
    if let Ok(norm) = normalize_host_lexical_path(&abs.to_string_lossy()) {
        let norm_path = PathBuf::from(norm);
        if norm_path != abs {
            scan_path_ancestors_no_symlinks(&norm_path)?;
        }
    }
    Ok(())
}

fn resolve_path_for_firewall(path: &Path) -> Result<String> {
    let abs_input = if path.is_absolute() {
        path.to_path_buf()
    } else {
        clean_canonical(&std::env::current_dir()?).join(path)
    };
    check_no_symlink_ancestors(&abs_input)?;

    let mut existing = abs_input.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() && existing.symlink_metadata().is_err() {
        match existing.components().next_back() {
            Some(std::path::Component::Normal(seg)) => tail.push(seg.to_os_string()),
            Some(std::path::Component::ParentDir) => tail.push(std::ffi::OsString::from("..")),
            Some(std::path::Component::CurDir) => {}
            _ => break,
        }
        match existing.parent() {
            Some(parent) if parent != existing => existing = parent,
            _ => break,
        }
    }

    let mut resolved = if existing.exists() || existing.symlink_metadata().is_ok() {
        clean_canonical(existing)
    } else {
        abs_input
    };
    for comp in tail.into_iter().rev() {
        resolved.push(comp);
    }
    normalize_host_lexical_path(&resolved.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))
}

fn anchor_root(root: &str, base: &Path) -> Result<String> {
    let norm = normalize_host_lexical_path(root).map_err(|e| anyhow::anyhow!(e))?;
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
        candidate
    };
    normalize_host_lexical_path(&resolved.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))
}

fn sanitize_slug(raw: &str) -> String {
    let mut slug = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "workspace".to_string()
    } else {
        trimmed.to_string()
    }
}

fn default_external_policy_path(ws_canon: &Path, workspace_slug: &str) -> Result<PathBuf> {
    let file_name = format!("{workspace_slug}.wardline.v1.toml");
    if let Some(parent) = ws_canon.parent() {
        if !parent.as_os_str().is_empty() && parent != ws_canon {
            return Ok(parent.join(file_name));
        }
    }
    bail!(
        "cannot infer an external policy path for workspace '{}' with no parent directory; pass --out <path> explicitly",
        ws_canon.display()
    );
}

fn toml_string(raw: &str) -> String {
    serde_json::to_string(raw).unwrap_or_else(|_| "\"\"".to_string())
}

fn toml_string_array(items: &[String]) -> String {
    let inner = items
        .iter()
        .map(|s| toml_string(s))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{inner}]")
}

/// Scans a workspace directory (read-only, non-recursive top-level manifests and MCP configs)
/// to infer minimal toolchain binaries and registry egress destinations.
pub fn scan_workspace(workspace: &Path) -> Result<WorkspaceScan> {
    if !workspace.is_dir() {
        bail!(
            "workspace '{}' does not exist or is not a directory",
            workspace.display()
        );
    }

    let mut ecosystems: Vec<String> = Vec::new();
    let mut manifests: Vec<String> = Vec::new();
    let mut mcp_configs: Vec<String> = Vec::new();
    let mut binaries: BTreeSet<String> = BTreeSet::new();
    let mut destinations: BTreeSet<String> = BTreeSet::new();
    let mut ci_write_roots: BTreeSet<String> = BTreeSet::new();
    ci_write_roots.insert("./out".to_string());

    // Rust
    if workspace.join("Cargo.toml").is_file() {
        ecosystems.push("rust".to_string());
        manifests.push("Cargo.toml".to_string());
        for bin in ["cargo", "rustc", "rustfmt"] {
            binaries.insert(bin.to_string());
        }
        for dest in [
            "https://crates.io/**",
            "https://index.crates.io/**",
            "https://static.crates.io/**",
        ] {
            destinations.insert(dest.to_string());
        }
        ci_write_roots.insert("./target".to_string());
    }

    // Node / TypeScript
    if workspace.join("package.json").is_file() {
        ecosystems.push("node".to_string());
        manifests.push("package.json".to_string());
        for bin in ["node", "npm", "npx"] {
            binaries.insert(bin.to_string());
        }
        if workspace.join("pnpm-lock.yaml").is_file() {
            manifests.push("pnpm-lock.yaml".to_string());
            binaries.insert("pnpm".to_string());
        }
        if workspace.join("yarn.lock").is_file() {
            manifests.push("yarn.lock".to_string());
            binaries.insert("yarn".to_string());
        }
        if workspace.join("tsconfig.json").is_file() {
            manifests.push("tsconfig.json".to_string());
            binaries.insert("tsc".to_string());
        }
        destinations.insert("https://registry.npmjs.org/**".to_string());
        ci_write_roots.insert("./dist".to_string());
    }

    // Python
    let mut has_python = false;
    for marker in ["pyproject.toml", "requirements.txt", "setup.py"] {
        if workspace.join(marker).is_file() {
            has_python = true;
            manifests.push(marker.to_string());
        }
    }
    if has_python {
        ecosystems.push("python".to_string());
        // Use LOLBin-clean Python toolchain wrappers (keeps deny_lolbins = true intact on Unix & Windows).
        for bin in ["pip", "pytest", "ruff", "uv"] {
            binaries.insert(bin.to_string());
        }
        for dest in ["https://pypi.org/**", "https://files.pythonhosted.org/**"] {
            destinations.insert(dest.to_string());
        }
        ci_write_roots.insert("./.pytest_cache".to_string());
    }

    // Go
    if workspace.join("go.mod").is_file() {
        ecosystems.push("go".to_string());
        manifests.push("go.mod".to_string());
        for bin in ["go", "gofmt"] {
            binaries.insert(bin.to_string());
        }
        for dest in ["https://proxy.golang.org/**", "https://sum.golang.org/**"] {
            destinations.insert(dest.to_string());
        }
    }

    // Zig
    if workspace.join("build.zig").is_file() {
        ecosystems.push("zig".to_string());
        manifests.push("build.zig".to_string());
        binaries.insert("zig".to_string());
        ci_write_roots.insert("./zig-out".to_string());
    }

    // Git (may be a directory or a worktree/submodule .git file)
    if workspace.join(".git").exists() {
        ecosystems.push("git".to_string());
        manifests.push(".git".to_string());
        binaries.insert("git".to_string());
        destinations.insert("https://api.github.com/**".to_string());
    }

    // Existing MCP configuration files
    for rel in [".cursor/mcp.json", ".vscode/mcp.json", ".mcp.json"] {
        if workspace.join(rel).is_file() {
            mcp_configs.push(rel.to_string());
        }
    }

    // Never emit an empty allow_binaries list (empty means unrestricted in Wardline policy).
    if binaries.is_empty() {
        binaries.insert("git".to_string());
    }

    Ok(WorkspaceScan {
        detected_ecosystems: ecosystems,
        detected_manifests: manifests,
        detected_mcp_configs: mcp_configs,
        allow_binaries: binaries.into_iter().collect(),
        ecosystem_destinations: destinations.into_iter().collect(),
        ci_write_roots: ci_write_roots.into_iter().collect(),
    })
}

fn select_isolation(
    caps: &HostCapabilitiesRaw,
    host_profile: &HostPlatformProfile,
) -> (IsolationLevel, Option<String>) {
    if caps.supports_tier(IsolationLevel::L1) {
        (IsolationLevel::L1, None)
    } else {
        (
            IsolationLevel::L0,
            Some(format!(
                "native L1 isolation ({}) is unavailable on this host; fell back to L0",
                host_profile.l1_mechanism
            )),
        )
    }
}

struct ProfileParams {
    allowed_env: Vec<String>,
    timeout_ms: u32,
    max_memory_mb: u64,
    max_processes: u32,
    cpu_rate_percent: u32,
    max_output_bytes: usize,
    workspace_write: Vec<String>,
    workspace_mode: &'static str,
    egress_mode: &'static str,
    top_destinations: Vec<String>,
    require_on_write: bool,
    require_on_network_post: bool,
    deny_mutating_when_tainted: bool,
    require_approval_on_escrow_commit: bool,
}

fn profile_params(profile: InitProfile, scan: &WorkspaceScan) -> ProfileParams {
    match profile {
        InitProfile::Strict => ProfileParams {
            allowed_env: Vec::new(),
            timeout_ms: 30_000,
            max_memory_mb: 512,
            max_processes: 16,
            cpu_rate_percent: 50,
            max_output_bytes: 1_048_576,
            workspace_write: vec!["./out".to_string()],
            workspace_mode: "escrow",
            egress_mode: "blocked",
            top_destinations: Vec::new(),
            require_on_write: true,
            require_on_network_post: true,
            deny_mutating_when_tainted: true,
            require_approval_on_escrow_commit: true,
        },
        InitProfile::Balanced => ProfileParams {
            allowed_env: vec!["LANG".to_string(), "TERM".to_string()],
            timeout_ms: 60_000,
            max_memory_mb: 1024,
            max_processes: 32,
            cpu_rate_percent: 75,
            max_output_bytes: 2_097_152,
            workspace_write: vec![".".to_string()],
            workspace_mode: "escrow",
            egress_mode: "proxy_only",
            top_destinations: scan.ecosystem_destinations.clone(),
            require_on_write: false,
            require_on_network_post: true,
            deny_mutating_when_tainted: false,
            require_approval_on_escrow_commit: false,
        },
        InitProfile::Ci => ProfileParams {
            allowed_env: vec!["CI".to_string()],
            timeout_ms: 120_000,
            max_memory_mb: 2048,
            max_processes: 64,
            cpu_rate_percent: 80,
            max_output_bytes: 4_194_304,
            workspace_write: scan.ci_write_roots.clone(),
            workspace_mode: "in_place",
            egress_mode: "blocked",
            top_destinations: Vec::new(),
            require_on_write: false,
            require_on_network_post: true,
            deny_mutating_when_tainted: true,
            require_approval_on_escrow_commit: true,
        },
    }
}

fn render_init_policy_toml(
    policy_name: &str,
    profile: InitProfile,
    isolation: IsolationLevel,
    scan: &WorkspaceScan,
) -> (String, Vec<String>) {
    let mut forbid_bins: Vec<String> = ["nc", "ncat", "socat", "curl", "wget"]
        .into_iter()
        .map(String::from)
        .collect();
    if profile == InitProfile::Strict {
        forbid_bins.push("ssh".to_string());
        forbid_bins.push("scp".to_string());
    }
    let forbid_hosts: Vec<String> = ["169.254.169.254", "metadata.google.internal"]
        .into_iter()
        .map(String::from)
        .collect();
    let forbid_paths: Vec<String> = ["/etc/shadow", r"C:\Windows\System32\config"]
        .into_iter()
        .map(String::from)
        .collect();
    let denied_prefixes: Vec<String> = [
        ".wardline",
        ".git/hooks",
        ".git/config",
        ".git/info",
        ".gitmodules",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".mcp.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
        "/etc/shadow",
        r"C:\Windows\System32\config",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    let params = profile_params(profile, scan);
    let read_roots = vec![".".to_string()];
    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# Generated by `wardline init --profile {}`",
        profile.as_str()
    );
    let _ = writeln!(out, "version = 1");
    let _ = writeln!(out, "name = {}", toml_string(policy_name));
    let _ = writeln!(out);

    let _ = writeln!(out, "[architecture]");
    let _ = writeln!(out, "mode = \"strict_native\"");
    let _ = writeln!(out);

    let _ = writeln!(out, "[operator_forbid]");
    let _ = writeln!(out, "binaries = {}", toml_string_array(&forbid_bins));
    let _ = writeln!(out, "hosts = {}", toml_string_array(&forbid_hosts));
    let _ = writeln!(out, "paths = {}", toml_string_array(&forbid_paths));
    let _ = writeln!(out);

    let _ = writeln!(out, "[execution]");
    let _ = writeln!(out, "isolation = {}", toml_string(isolation.as_str()));
    let _ = writeln!(out, "working_dir = \".\"");
    let _ = writeln!(out, "inherit_env = false");
    let _ = writeln!(
        out,
        "allowed_env = {}",
        toml_string_array(&params.allowed_env)
    );
    let _ = writeln!(out, "deny_scripts = true");
    let _ = writeln!(out, "deny_lolbins = true");
    let _ = writeln!(
        out,
        "allow_binaries = {}",
        toml_string_array(&scan.allow_binaries)
    );
    let _ = writeln!(out, "allow_workspace_binaries = false");
    let _ = writeln!(out, "allow_inline_shell = false");
    let _ = writeln!(out, "timeout_ms = {}", params.timeout_ms);
    let _ = writeln!(out, "max_memory_mb = {}", params.max_memory_mb);
    let _ = writeln!(out, "max_processes = {}", params.max_processes);
    let _ = writeln!(out, "cpu_rate_percent = {}", params.cpu_rate_percent);
    let _ = writeln!(out, "max_output_bytes = {}", params.max_output_bytes);
    let _ = writeln!(out, "acg = true");
    let _ = writeln!(out, "cet_shadow_stack = true");
    let _ = writeln!(out);

    let _ = writeln!(out, "[filesystem]");
    let _ = writeln!(out, "workspace_read = {}", toml_string_array(&read_roots));
    let _ = writeln!(
        out,
        "workspace_write = {}",
        toml_string_array(&params.workspace_write)
    );
    let _ = writeln!(
        out,
        "denied_prefixes = {}",
        toml_string_array(&denied_prefixes)
    );
    let _ = writeln!(
        out,
        "workspace_mode = {}",
        toml_string(params.workspace_mode)
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "[network]");
    let _ = writeln!(out, "egress_mode = {}", toml_string(params.egress_mode));
    let _ = writeln!(out, "allow_ipv6 = false");
    let _ = writeln!(out, "allow_private_ips = false");
    let _ = writeln!(out, "allow_metadata_ips = false");
    let _ = writeln!(
        out,
        "allowed_destinations = {}",
        toml_string_array(&params.top_destinations)
    );
    if profile == InitProfile::Balanced {
        let _ = writeln!(out, "max_bytes_total = 10485760");
        let _ = writeln!(out, "max_requests = 100");
    }
    let _ = writeln!(out);

    if profile == InitProfile::Ci {
        let _ = writeln!(out, "[session.setup]");
        let _ = writeln!(out, "egress_mode = \"proxy_only\"");
        let _ = writeln!(
            out,
            "allowed_destinations = {}",
            toml_string_array(&scan.ecosystem_destinations)
        );
        let _ = writeln!(
            out,
            "allow_binaries = {}",
            toml_string_array(&scan.allow_binaries)
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "[session.run]");
        let _ = writeln!(out, "egress_mode = \"blocked\"");
        let _ = writeln!(out, "allowed_destinations = []");
        let _ = writeln!(
            out,
            "allow_binaries = {}",
            toml_string_array(&scan.allow_binaries)
        );
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "[approvals]");
    let _ = writeln!(out, "require_on_write = {}", params.require_on_write);
    let _ = writeln!(
        out,
        "require_on_network_post = {}",
        params.require_on_network_post
    );
    let _ = writeln!(out, "default_ttl_secs = 300");
    let _ = writeln!(out);

    let _ = writeln!(out, "[provenance]");
    let _ = writeln!(out, "enabled = true");
    let _ = writeln!(out, "taint_external_http = true");
    let _ = writeln!(out, "require_approval_when_tainted = true");
    let _ = writeln!(
        out,
        "deny_mutating_when_tainted = {}",
        params.deny_mutating_when_tainted
    );
    let _ = writeln!(
        out,
        "require_approval_on_escrow_commit = {}",
        params.require_approval_on_escrow_commit
    );

    let effective_destinations = match profile {
        InitProfile::Ci => scan.ecosystem_destinations.clone(),
        _ => params.top_destinations,
    };
    (out, effective_destinations)
}

fn check_out_path_firewall(
    out_path: &Path,
    ws_canon: &Path,
    compiled: &CompiledPolicy,
    allow_workspace_policy: bool,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let out_norm = resolve_path_for_firewall(out_path)?;
    let ws_norm =
        normalize_host_lexical_path(&ws_canon.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))?;

    for root in &compiled.write_roots {
        let root_norm = anchor_root(root, ws_canon)?;
        if is_host_prefix_match(&out_norm, &root_norm) {
            if !allow_workspace_policy {
                bail!(
                    "refusing to write policy '{out_norm}' inside writable workspace root '{root_norm}' (control-file firewall); choose an --out path outside the workspace or pass --allow-workspace-policy"
                );
            }
            warnings.push(format!(
                "control-file firewall overridden via --allow-workspace-policy: '{out_norm}' is inside writable root '{root_norm}'"
            ));
            return Ok(());
        }
    }

    if is_host_prefix_match(&out_norm, &ws_norm) {
        warnings.push(format!(
            "policy path '{out_norm}' is inside workspace '{ws_norm}'; storing policy manifests outside the workspace directory is recommended"
        ));
    }

    Ok(())
}

fn shell_quote(raw: &str) -> String {
    if !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'@' | b'=' | b'+')
        })
    {
        return raw.to_string();
    }
    format!("'{}'", raw.replace('\'', r"'\''"))
}

fn write_policy_file_safely(path: &Path, content: &str, force: bool) -> Result<()> {
    check_no_symlink_ancestors(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) {
                bail!(
                    "refusing to write policy to symlink or reparse point '{}'",
                    path.display()
                );
            }
            if meta.is_dir() {
                bail!("policy output path '{}' is a directory", path.display());
            }
            if !meta.is_file() {
                bail!(
                    "policy output path '{}' is not a regular file",
                    path.display()
                );
            }
            if !force {
                bail!(
                    "policy file '{}' already exists; pass --force to overwrite",
                    path.display()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e)
                .with_context(|| format!("inspecting policy output path '{}'", path.display()));
        }
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating parent directory '{}'", parent.display()))?;
        }
    }
    check_no_symlink_ancestors(path)?;

    if force {
        wardline_vault::write_secret_file_owner_only(path, content.as_bytes())
            .with_context(|| format!("atomically writing policy manifest '{}'", path.display()))?;
        return Ok(());
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(unix_open_nofollow_cloexec_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!(
                "policy file '{}' already exists; pass --force to overwrite",
                path.display()
            );
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("creating policy manifest '{}'", path.display()));
        }
    };
    if let Err(e) =
        std::io::Write::write_all(&mut file, content.as_bytes()).and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e).with_context(|| format!("writing policy manifest '{}'", path.display()));
    }
    drop(file);
    wardline_vault::protect_path_owner_only(path)
        .with_context(|| format!("protecting policy manifest '{}'", path.display()))?;
    Ok(())
}

fn build_next_commands(out_path: &Path, scan: &WorkspaceScan) -> Vec<String> {
    let pol_raw = out_path.to_string_lossy();
    let pol_q = shell_quote(&pol_raw);
    let suggested_agent = if scan
        .detected_mcp_configs
        .iter()
        .any(|p| p == ".cursor/mcp.json")
    {
        "cursor"
    } else if scan
        .detected_mcp_configs
        .iter()
        .any(|p| p == ".vscode/mcp.json")
    {
        "vscode"
    } else {
        "claude-code"
    };
    vec![
        "wardline doctor".to_string(),
        "wardline demo".to_string(),
        format!("wardline integrate {suggested_agent} --policy {pol_q}"),
        format!("wardline guard-serve --policy {pol_q}"),
        "wardline console".to_string(),
    ]
}

/// Runs `wardline init`: profiles the workspace and host, generates and self-validates a
/// least-privilege `wardline.v1.toml` policy, enforces the control-file firewall, and reports next steps.
pub fn run_init(args: InitArgs) -> Result<()> {
    let ws_canon = clean_canonical(&args.workspace);
    let scan = scan_workspace(&ws_canon)?;

    let caps = probe_capabilities()
        .map_err(|rc| anyhow::anyhow!("host capability probe failed with status {rc}"))?;
    let host_profile = detect_host_platform_profile(caps.page_size, caps.is_wow64_emulated != 0);
    let (isolation, isolation_note) = select_isolation(&caps, &host_profile);

    let ws_name = ws_canon
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("workspace");
    let ws_slug = sanitize_slug(ws_name);
    let policy_name = format!("{ws_slug}-{}", args.profile.as_str());

    let (policy_toml, allowed_destinations) =
        render_init_policy_toml(&policy_name, args.profile, isolation, &scan);

    // Self-validate generated TOML against both policy compiler and strict v1 JSON schema.
    let compiled = CompiledPolicy::from_toml_str(&policy_toml)
        .context("internal self-validation failed compiling generated policy")?;
    let _ = validate_toml_against_schema(&policy_toml)
        .context("internal self-validation failed strict v1 schema check")?;

    let out_path = match args.out {
        Some(p) => p,
        None => default_external_policy_path(&ws_canon, &ws_slug)?,
    };

    let mut warnings = Vec::new();
    if let Some(ref note) = isolation_note {
        warnings.push(note.clone());
    }
    check_out_path_firewall(
        &out_path,
        &ws_canon,
        &compiled,
        args.allow_workspace_policy,
        &mut warnings,
    )?;

    let written = if args.dry_run {
        false
    } else {
        write_policy_file_safely(&out_path, &policy_toml, args.force)?;
        true
    };

    let next_commands = build_next_commands(&out_path, &scan);
    let report = InitReport {
        workspace: ws_canon,
        out_path,
        written,
        dry_run: args.dry_run,
        profile: args.profile,
        policy_name,
        isolation: isolation.as_str().to_string(),
        isolation_note,
        arch_mode: "strict_native".to_string(),
        host: HostProbeSummary {
            os: host_profile.os.as_str().to_string(),
            arch: format!("{:?}", host_profile.arch).to_ascii_lowercase(),
            distro: host_profile.distro_tag,
            device_class: format!("{:?}", host_profile.device_class).to_ascii_lowercase(),
            silicon_family: format!("{:?}", host_profile.silicon_family).to_ascii_lowercase(),
            l1_mechanism: host_profile.l1_mechanism,
            l1_supported: caps.supports_tier(IsolationLevel::L1),
            l2_hypervisor: host_profile.l2_hypervisor,
            l2_available: caps.supports_tier(IsolationLevel::L2),
        },
        detected_ecosystems: scan.detected_ecosystems,
        detected_manifests: scan.detected_manifests,
        detected_mcp_configs: scan.detected_mcp_configs,
        allow_binaries: scan.allow_binaries,
        allowed_destinations,
        warnings,
        next_commands,
        policy_toml,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let status_verb = if report.written {
            "Generated and validated policy"
        } else {
            "Dry-run preview (not written)"
        };
        println!("{status_verb}: {}", report.out_path.display());
        println!(
            "  profile={} isolation={} arch_mode={} host={}",
            report.profile.as_str(),
            report.isolation,
            report.arch_mode,
            report.host.distro
        );
        println!(
            "  ecosystems={} mcp_configs={}",
            if report.detected_ecosystems.is_empty() {
                "none".to_string()
            } else {
                report.detected_ecosystems.join(", ")
            },
            if report.detected_mcp_configs.is_empty() {
                "none".to_string()
            } else {
                report.detected_mcp_configs.join(", ")
            }
        );
        println!("  allow_binaries={}", report.allow_binaries.join(", "));
        for w in &report.warnings {
            eprintln!("warning: {w}");
        }
        if report.dry_run {
            println!("\n{}", report.policy_toml);
        }
        println!("Next commands:");
        for cmd in &report.next_commands {
            println!("  {cmd}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn scan_workspace_detects_ecosystems_and_mcp_configs() {
        let root = std::env::temp_dir().join(format!("wardline_init_scan_{}", Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".cursor")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        std::fs::write(root.join("package.json"), "{}").unwrap();
        std::fs::write(root.join("pyproject.toml"), "[project]\nname = \"x\"\n").unwrap();
        std::fs::write(root.join("go.mod"), "module example.com/x\n").unwrap();
        std::fs::write(root.join("build.zig"), "// zig\n").unwrap();
        std::fs::write(root.join(".cursor/mcp.json"), "{}").unwrap();

        let scan = scan_workspace(&root).unwrap();
        for eco in ["rust", "node", "python", "go", "zig", "git"] {
            assert!(
                scan.detected_ecosystems.iter().any(|e| e == eco),
                "missing ecosystem {eco}"
            );
        }
        assert!(scan
            .detected_mcp_configs
            .iter()
            .any(|p| p == ".cursor/mcp.json"));
        assert!(scan.allow_binaries.iter().any(|b| b == "cargo"));
        assert!(scan.allow_binaries.iter().any(|b| b == "node"));
        assert!(scan.allow_binaries.iter().any(|b| b == "uv"));
        assert!(scan.allow_binaries.iter().any(|b| b == "go"));
        assert!(scan.allow_binaries.iter().any(|b| b == "zig"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn generated_policies_pass_strict_schema_across_all_profiles() {
        let scan = WorkspaceScan {
            detected_ecosystems: vec!["rust".into(), "node".into(), "git".into()],
            detected_manifests: vec!["Cargo.toml".into(), "package.json".into()],
            detected_mcp_configs: vec![".vscode/mcp.json".into()],
            allow_binaries: vec!["cargo".into(), "git".into(), "node".into(), "rustc".into()],
            ecosystem_destinations: vec![
                "https://api.github.com/**".into(),
                "https://crates.io/**".into(),
            ],
            ci_write_roots: vec!["./dist".into(), "./out".into(), "./target".into()],
        };

        for profile in [InitProfile::Strict, InitProfile::Balanced, InitProfile::Ci] {
            let (toml_src, _) =
                render_init_policy_toml("demo-proj", profile, IsolationLevel::L1, &scan);
            let compiled = validate_toml_against_schema(&toml_src)
                .unwrap_or_else(|e| panic!("profile {:?} failed schema check: {e}", profile));
            assert!(compiled.manifest.execution.deny_scripts);
            assert!(compiled.manifest.execution.deny_lolbins);
            assert!(!compiled.manifest.execution.allow_workspace_binaries);
            assert!(!compiled.manifest.network.allow_private_ips);
            assert!(!compiled.manifest.operator_forbid.binaries.is_empty());
            assert!(!compiled.manifest.operator_forbid.hosts.is_empty());
        }
    }

    #[test]
    fn firewall_refuses_policy_inside_workspace_write_root_by_default() {
        let root = std::env::temp_dir().join(format!("wardline_init_fw_{}", Uuid::new_v4()));
        let ws = root.join("project");
        std::fs::create_dir_all(&ws).unwrap();
        let scan = WorkspaceScan {
            allow_binaries: vec!["git".into()],
            ci_write_roots: vec!["./out".into()],
            ..WorkspaceScan::default()
        };
        let (toml_src, _) = render_init_policy_toml(
            "proj-balanced",
            InitProfile::Balanced,
            IsolationLevel::L1,
            &scan,
        );
        let compiled = CompiledPolicy::from_toml_str(&toml_src).unwrap();

        let inside = ws.join("wardline.toml");
        let outside = root.join("wardline.toml");
        let ws_canon = clean_canonical(&ws);

        let mut warnings = Vec::new();
        assert!(
            check_out_path_firewall(&outside, &ws_canon, &compiled, false, &mut warnings).is_ok()
        );
        assert!(warnings.is_empty());

        let err = check_out_path_firewall(&inside, &ws_canon, &compiled, false, &mut warnings)
            .unwrap_err();
        assert!(err.to_string().contains("--allow-workspace-policy"));

        assert!(
            check_out_path_firewall(&inside, &ws_canon, &compiled, true, &mut warnings).is_ok()
        );
        assert!(!warnings.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    fn create_dir_link(target: &Path, link: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }

    #[cfg(windows)]
    fn create_dir_link(target: &Path, link: &Path) -> bool {
        if std::os::windows::fs::symlink_dir(target, link).is_ok() {
            return true;
        }
        std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[test]
    fn f8_firewall_and_writer_handle_multilevel_nonexistent_subdirs_and_reject_symlink_ancestors() {
        let root = std::env::temp_dir().join(format!("wardline_init_f8_{}", Uuid::new_v4()));
        let ws = root.join("project");
        std::fs::create_dir_all(&ws).unwrap();
        let scan = WorkspaceScan {
            allow_binaries: vec!["git".into()],
            ci_write_roots: vec!["./out".into()],
            ..WorkspaceScan::default()
        };
        let (toml_src, _) = render_init_policy_toml(
            "proj-balanced",
            InitProfile::Balanced,
            IsolationLevel::L1,
            &scan,
        );
        let compiled = CompiledPolicy::from_toml_str(&toml_src).unwrap();
        let ws_canon = clean_canonical(&ws);

        // Multi-level nonexistent subdirectories inside workspace must still hit the firewall.
        let deep_inside = ws.join("a").join("b").join("c").join("wardline.toml");
        let mut warnings = Vec::new();
        let err_inside =
            check_out_path_firewall(&deep_inside, &ws_canon, &compiled, false, &mut warnings)
                .unwrap_err();
        assert!(
            err_inside.to_string().contains("--allow-workspace-policy"),
            "unexpected error: {err_inside}"
        );

        // Multi-level nonexistent subdirectories outside workspace pass firewall.
        let deep_outside = root.join("ext").join("nested").join("wardline.toml");
        assert!(
            check_out_path_firewall(&deep_outside, &ws_canon, &compiled, false, &mut warnings)
                .is_ok()
        );

        // Multi-level nonexistent subdirectories under a symlink/junction ancestor must be rejected.
        let link_dir = root.join("link_to_ws");
        assert!(
            create_dir_link(&ws, &link_dir),
            "expected symlink/junction creation to succeed"
        );
        let through_link = link_dir.join("sub1").join("sub2").join("wardline.toml");

        let res_err = resolve_path_for_firewall(&through_link).unwrap_err();
        assert!(
            res_err.to_string().contains("symlink/reparse"),
            "expected symlink/reparse rejection, got: {res_err}"
        );
        assert!(
            check_out_path_firewall(&through_link, &ws_canon, &compiled, true, &mut warnings)
                .is_err()
        );
        let write_err = write_policy_file_safely(&through_link, &toml_src, true).unwrap_err();
        assert!(
            write_err.to_string().contains("symlink/reparse"),
            "expected writer symlink/reparse rejection, got: {write_err}"
        );
        assert!(
            !ws.join("sub1").exists(),
            "create_dir_all must not have created directories through symlink/junction"
        );

        #[cfg(unix)]
        let _ = std::fs::remove_file(&link_dir);
        #[cfg(windows)]
        let _ = std::fs::remove_dir(&link_dir);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn f10_build_next_commands_uses_posix_single_quoting() {
        let scan = WorkspaceScan::default();
        let cmds = build_next_commands(Path::new("/tmp/$(id)/it's/wardline.toml"), &scan);
        let expected_flag = r"--policy '/tmp/$(id)/it'\''s/wardline.toml'";
        let integrate_cmd = cmds
            .iter()
            .find(|c| c.starts_with("wardline integrate "))
            .expect("integrate command");
        let guard_cmd = cmds
            .iter()
            .find(|c| c.starts_with("wardline guard-serve "))
            .expect("guard-serve command");

        assert!(
            integrate_cmd.contains(expected_flag),
            "integrate command must POSIX single-quote policy: {integrate_cmd}"
        );
        assert!(
            !integrate_cmd.contains("--policy \""),
            "integrate command must not double-quote policy: {integrate_cmd}"
        );
        assert!(
            guard_cmd.contains(expected_flag),
            "guard-serve command must POSIX single-quote policy: {guard_cmd}"
        );
        assert!(
            !guard_cmd.contains("--policy \""),
            "guard-serve command must not double-quote policy: {guard_cmd}"
        );

        let clean_cmds = build_next_commands(Path::new("policies/wardline.toml"), &scan);
        assert!(clean_cmds
            .iter()
            .any(|c| c == "wardline guard-serve --policy policies/wardline.toml"));
    }

    #[test]
    fn s5b_m3_write_policy_safely_is_atomic_owner_only_and_rejects_tmp_root_fallback() {
        let root = std::env::temp_dir().join(format!("wardline_init_s5b_m3_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let policy_path = root.join("nested").join("policy.v1.toml");

        write_policy_file_safely(&policy_path, "version = 1\nname = \"v1\"\n", false).unwrap();
        assert_eq!(
            std::fs::read_to_string(&policy_path).unwrap(),
            "version = 1\nname = \"v1\"\n"
        );
        wardline_vault::verify_owner_only_file(&policy_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&policy_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Refuses overwrite when force == false.
        let err = write_policy_file_safely(&policy_path, "version = 1\nname = \"v2\"\n", false)
            .unwrap_err();
        assert!(err.to_string().contains("--force"));
        assert_eq!(
            std::fs::read_to_string(&policy_path).unwrap(),
            "version = 1\nname = \"v1\"\n"
        );

        // Atomic overwrite when force == true preserves owner-only permissions and leaves no temp files.
        write_policy_file_safely(&policy_path, "version = 1\nname = \"v2\"\n", true).unwrap();
        assert_eq!(
            std::fs::read_to_string(&policy_path).unwrap(),
            "version = 1\nname = \"v2\"\n"
        );
        wardline_vault::verify_owner_only_file(&policy_path).unwrap();
        let entries: Vec<_> = std::fs::read_dir(policy_path.parent().unwrap())
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1);

        // Leaf directory fails closed even with force == true.
        let dir_target = root.join("is_a_dir");
        std::fs::create_dir_all(&dir_target).unwrap();
        assert!(write_policy_file_safely(&dir_target, "x", true).is_err());

        // Leaf symlink fails closed even with force == true.
        #[cfg(unix)]
        {
            let victim = root.join("victim.toml");
            std::fs::write(&victim, "original").unwrap();
            let link = root.join("link.toml");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(write_policy_file_safely(&link, "clobbered", true).is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "original");
        }

        // Root workspace with no parent must bail asking for --out instead of using shared /tmp.
        #[cfg(unix)]
        let root_ws = Path::new("/");
        #[cfg(windows)]
        let root_ws = Path::new(r"C:\");
        let root_err = default_external_policy_path(root_ws, "root").unwrap_err();
        assert!(
            root_err.to_string().contains("--out"),
            "expected --out guidance on root workspace, got: {root_err}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn s5b_m4_default_denied_prefixes_protect_git_and_agent_configs_across_profiles() {
        let scan = WorkspaceScan {
            allow_binaries: vec!["git".into()],
            ci_write_roots: vec!["./out".into()],
            ..WorkspaceScan::default()
        };
        let expected_denied = [
            ".wardline",
            ".git/hooks",
            ".git/config",
            ".git/info",
            ".gitmodules",
            ".cursor/mcp.json",
            ".vscode/mcp.json",
            ".mcp.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
            "/etc/shadow",
            r"C:\Windows\System32\config",
        ];

        for profile in [InitProfile::Strict, InitProfile::Balanced, InitProfile::Ci] {
            let (toml_src, _) =
                render_init_policy_toml("hardened-proj", profile, IsolationLevel::L1, &scan);
            let compiled = validate_toml_against_schema(&toml_src)
                .unwrap_or_else(|e| panic!("profile {:?} failed schema check: {e}", profile));
            for prefix in expected_denied {
                assert!(
                    compiled
                        .manifest
                        .filesystem
                        .denied_prefixes
                        .iter()
                        .any(|p| p == prefix),
                    "profile {:?} missing denied_prefix '{prefix}'",
                    profile
                );
            }
        }
    }
}
