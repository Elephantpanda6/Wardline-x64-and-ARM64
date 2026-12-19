#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Args, ValueEnum};
use serde::Serialize;
use serde_json::{json, Value};
use wardline_guard::DEFAULT_PIPE_NAME;

/// Supported AI coding agent / IDE integration targets for `wardline integrate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrateTarget {
    #[value(name = "claude-code", alias = "claude")]
    ClaudeCode,
    Cursor,
    Codex,
    #[value(name = "vscode", alias = "vs-code")]
    Vscode,
    Windsurf,
}

impl IntegrateTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::Vscode => "vscode",
            Self::Windsurf => "windsurf",
        }
    }

    pub const fn recommended_path(self) -> &'static str {
        match self {
            Self::ClaudeCode => ".claude/settings.json",
            Self::Cursor => ".cursor/mcp.json",
            Self::Codex => "~/.codex/config.json",
            Self::Vscode => ".vscode/mcp.json",
            Self::Windsurf => "~/.codeium/windsurf/mcp_config.json",
        }
    }
}

/// CLI arguments for `wardline integrate`.
#[derive(Debug, Clone, Args)]
pub struct IntegrateArgs {
    /// Target agent or IDE (claude-code, cursor, codex, vscode, windsurf).
    #[arg(
        value_enum,
        required_unless_present = "agent",
        conflicts_with = "agent"
    )]
    pub target: Option<IntegrateTarget>,
    /// Target agent or IDE (flag form of the positional target).
    #[arg(
        long,
        value_enum,
        required_unless_present = "target",
        conflicts_with = "target"
    )]
    pub agent: Option<IntegrateTarget>,
    /// Path to the Wardline policy manifest used by the generated configuration.
    #[arg(long, default_value = "schemas/wardline.v1.toml")]
    pub policy: PathBuf,
    /// Guard daemon IPC pipe or Unix domain socket name.
    #[arg(long, default_value = DEFAULT_PIPE_NAME)]
    pub pipe: String,
    /// Path or executable name of the wardline CLI binary.
    #[arg(long, default_value = "wardline")]
    pub wardline_bin: String,
    /// Optional path to write the generated JSON configuration (defaults to stdout preview without mutating host configs).
    #[arg(long)]
    pub write: Option<PathBuf>,
    /// Overwrite an existing configuration file at --write (mutually exclusive with --merge).
    #[arg(long, default_value_t = false, conflicts_with = "merge")]
    pub force: bool,
    /// Deep-merge Wardline entries into an existing JSON config at --write without clobbering unrelated settings.
    #[arg(long, default_value_t = false, conflicts_with = "force")]
    pub merge: bool,
    /// Emit structured JSON output including metadata, setup commands, and validated config JSON.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntegrationBundle {
    pub target: IntegrateTarget,
    pub recommended_path: String,
    pub policy: String,
    pub policy_exists: bool,
    pub pipe: String,
    pub wardline_bin: String,
    pub written_path: Option<PathBuf>,
    pub config: Value,
    pub setup_commands: Vec<String>,
    pub notes: Vec<String>,
}

const MAX_MERGE_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

fn validate_clean_field(label: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        bail!("{label} must not be empty");
    }
    if value.contains(['\0', '\r', '\n']) {
        bail!("{label} must not contain control characters or newlines");
    }
    Ok(())
}

fn is_windows_style_path(raw: &str) -> bool {
    raw.contains('\\')
        || (raw.len() >= 2 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':')
}

fn shell_quote_windows(raw: &str) -> Result<String> {
    if raw.contains(['\0', '\r', '\n']) {
        bail!("Windows shell argument must not contain NUL or newline characters");
    }
    if let Some(bad) = raw
        .chars()
        .find(|c| matches!(c, '&' | '|' | '<' | '>' | '^' | '%' | '!' | '"' | '$' | '`'))
    {
        bail!("refusing to quote Windows shell argument containing unsafe metacharacter '{bad}'");
    }
    if raw.ends_with('\\') {
        bail!("refusing to double-quote Windows shell argument ending with a trailing backslash");
    }
    if raw.is_empty() {
        return Ok("\"\"".to_string());
    }
    Ok(format!("\"{raw}\""))
}

#[cfg(any(not(windows), test))]
fn shell_quote_posix(raw: &str) -> Result<String> {
    if raw.contains(['\0', '\r', '\n']) {
        bail!("POSIX shell argument must not contain NUL or newline characters");
    }
    if !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'@' | b'=' | b'+')
        })
    {
        return Ok(raw.to_string());
    }
    Ok(format!("'{}'", raw.replace('\'', r"'\''")))
}

fn shell_quote(raw: &str) -> Result<String> {
    if raw.contains(['\0', '\r', '\n']) {
        bail!("shell argument must not contain NUL or newline characters");
    }
    if !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'@' | b'=' | b'+')
        })
    {
        return Ok(raw.to_string());
    }
    if is_windows_style_path(raw) {
        return shell_quote_windows(raw);
    }
    #[cfg(windows)]
    {
        shell_quote_windows(raw)
    }
    #[cfg(not(windows))]
    {
        shell_quote_posix(raw)
    }
}

/// Constructs and validates the drop-in JSON integration payload for `target`.
pub fn build_integration_bundle(
    target: IntegrateTarget,
    policy: &Path,
    pipe: &str,
    wardline_bin: &str,
) -> Result<(IntegrationBundle, String)> {
    let policy_str = policy.to_string_lossy().into_owned();
    validate_clean_field("policy", &policy_str)?;
    validate_clean_field("pipe", pipe)?;
    validate_clean_field("wardline_bin", wardline_bin)?;

    let bin_q = shell_quote(wardline_bin)?;
    let pol_q = shell_quote(&policy_str)?;
    let pipe_q = shell_quote(pipe)?;

    let (raw_config, setup_commands, notes) = match target {
        IntegrateTarget::ClaudeCode => {
            let bash_hook = format!("{bin_q} hook pre-tool-use --policy {pol_q} --tool bash");
            let write_hook = format!("{bin_q} hook pre-tool-use --policy {pol_q} --tool write");
            let net_hook = format!("{bin_q} hook pre-tool-use --policy {pol_q} --tool webfetch");
            let cfg = json!({
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": bash_hook
                                }
                            ]
                        },
                        {
                            "matcher": "Write|Edit",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": write_hook
                                }
                            ]
                        },
                        {
                            "matcher": "WebFetch",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": net_hook
                                }
                            ]
                        }
                    ]
                },
                "mcpServers": {
                    "wardline": {
                        "command": wardline_bin,
                        "args": ["mcp", "serve", "--pipe", pipe, "--policy", &policy_str]
                    }
                }
            });
            let cmds = vec![
                format!("{bin_q} guard-serve --policy {pol_q} --pipe {pipe_q}"),
                format!("{bin_q} console --pipe {pipe_q}"),
            ];
            let notes = vec![
                "PreToolUse hooks invoke `wardline hook pre-tool-use` directly without shell variable interpolation; Wardline reads `CLAUDE_TOOL_INPUT_*` in Rust and exits with code 2 on policy denial.".to_string(),
                "Enforces Bash (`--tool bash`), Write/Edit (`--tool write`), and WebFetch (`--tool webfetch`) actions before execution.".to_string(),
                "Use `--merge` when writing to an existing `.claude/settings.json` so unrelated settings and custom hooks are preserved.".to_string(),
            ];
            (cfg, cmds, notes)
        }
        IntegrateTarget::Cursor => {
            let cfg = json!({
                "mcpServers": {
                    "wardline": {
                        "command": wardline_bin,
                        "args": ["mcp", "serve", "--pipe", pipe, "--policy", &policy_str]
                    },
                    "wrapped-filesystem": {
                        "command": wardline_bin,
                        "args": [
                            "mcp",
                            "wrap",
                            "--name",
                            "wrapped-filesystem",
                            "--policy",
                            &policy_str,
                            "--isolation",
                            "l1",
                            "--",
                            "npx",
                            "-y",
                            "@modelcontextprotocol/server-filesystem",
                            "."
                        ]
                    }
                }
            });
            let cmds = vec![
                format!("{bin_q} guard-serve --policy {pol_q} --pipe {pipe_q}"),
                format!("{bin_q} integrate cursor --policy {pol_q} --write .cursor/mcp.json"),
            ];
            let notes = vec![
                "Routes native Wardline tools through `wardline mcp serve` and confines third-party stdio MCP servers via `wardline mcp wrap`.".to_string(),
                "Start `wardline guard-serve` before opening Cursor so the named pipe / socket is ready.".to_string(),
            ];
            (cfg, cmds, notes)
        }
        IntegrateTarget::Vscode => {
            let cfg = json!({
                "servers": {
                    "wardline": {
                        "type": "stdio",
                        "command": wardline_bin,
                        "args": ["mcp", "serve", "--pipe", pipe, "--policy", &policy_str]
                    },
                    "wrapped-filesystem": {
                        "type": "stdio",
                        "command": wardline_bin,
                        "args": [
                            "mcp",
                            "wrap",
                            "--name",
                            "wrapped-filesystem",
                            "--policy",
                            &policy_str,
                            "--isolation",
                            "l1",
                            "--",
                            "npx",
                            "-y",
                            "@modelcontextprotocol/server-filesystem",
                            "."
                        ]
                    }
                }
            });
            let cmds = vec![
                format!("{bin_q} guard-serve --policy {pol_q} --pipe {pipe_q}"),
                format!("{bin_q} integrate vscode --policy {pol_q} --write .vscode/mcp.json"),
            ];
            let notes = vec![
                "Uses VS Code's `.vscode/mcp.json` `servers` schema with `type: \"stdio\"`.".to_string(),
                "Third-party servers wrapped with `wardline mcp wrap` execute inside L1 sandbox containment.".to_string(),
            ];
            (cfg, cmds, notes)
        }
        IntegrateTarget::Windsurf => {
            let cfg = json!({
                "mcpServers": {
                    "wardline": {
                        "command": wardline_bin,
                        "args": ["mcp", "serve", "--pipe", pipe, "--policy", &policy_str]
                    }
                }
            });
            let cmds = vec![
                format!("{bin_q} guard-serve --policy {pol_q} --pipe {pipe_q}"),
                format!("{bin_q} console --pipe {pipe_q}"),
            ];
            let notes = vec![
                "Add the `wardline` entry under `mcpServers` in Windsurf's `mcp_config.json`.".to_string(),
                "All credentials remain sealed in the host Wardline vault and are never exposed to the MCP client.".to_string(),
            ];
            (cfg, cmds, notes)
        }
        IntegrateTarget::Codex => {
            let cfg = json!({
                "mcpServers": {
                    "wardline": {
                        "command": wardline_bin,
                        "args": ["mcp", "serve", "--pipe", pipe, "--policy", &policy_str]
                    }
                },
                "proxy": {
                    "command": wardline_bin,
                    "args": [
                        "proxy",
                        "--policy",
                        &policy_str,
                        "--bind",
                        "127.0.0.1:8787",
                        "--token-env",
                        "WARDLINE_PROXY_TOKEN"
                    ],
                    "env": {
                        "HTTP_PROXY": "http://wardline:${WARDLINE_PROXY_TOKEN}@127.0.0.1:8787",
                        "HTTPS_PROXY": "http://wardline:${WARDLINE_PROXY_TOKEN}@127.0.0.1:8787",
                        "NO_PROXY": "localhost,127.0.0.1"
                    }
                }
            });
            let cmds = vec![
                format!("{bin_q} guard-serve --policy {pol_q} --pipe {pipe_q}"),
                format!(
                    "{bin_q} proxy --policy {pol_q} --bind 127.0.0.1:8787 --token-env WARDLINE_PROXY_TOKEN"
                ),
            ];
            let notes = vec![
                "Pairs the zero-secret Wardline MCP bridge with the authenticated `wardline proxy` for SSRF-pinned HTTPS egress and secret scrubbing.".to_string(),
                "Export a high-entropy `WARDLINE_PROXY_TOKEN` environment variable before starting `wardline proxy --token-env WARDLINE_PROXY_TOKEN` and Codex so proxy requests authenticate instead of failing with HTTP 407.".to_string(),
            ];
            (cfg, cmds, notes)
        }
    };

    // Round-trip validate generated JSON config before printing or writing.
    let pretty_config = serde_json::to_string_pretty(&raw_config)
        .context("serializing generated integration JSON")?;
    let validated: Value = serde_json::from_str(&pretty_config)
        .context("round-trip validating generated integration JSON")?;
    if !validated.is_object() {
        bail!("generated integration config must be a JSON object");
    }

    let bundle = IntegrationBundle {
        target,
        recommended_path: target.recommended_path().to_string(),
        policy: policy_str,
        policy_exists: policy.is_file(),
        pipe: pipe.to_string(),
        wardline_bin: wardline_bin.to_string(),
        written_path: None,
        config: validated,
        setup_commands,
        notes,
    };

    Ok((bundle, pretty_config))
}

fn read_existing_json_file_no_follow(path: &Path) -> Result<Value> {
    use std::io::Read as _;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::init::unix_open_nofollow_cloexec_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts
        .open(path)
        .with_context(|| format!("opening existing integration config '{}'", path.display()))?;
    let meta = file.metadata().with_context(|| {
        format!(
            "inspecting existing integration config '{}'",
            path.display()
        )
    })?;
    if crate::init::is_reparse_or_symlink(&meta) {
        bail!(
            "refusing to read integration config from symlink or reparse point '{}'",
            path.display()
        );
    }
    if !meta.is_file() {
        bail!(
            "integration config target '{}' is not a regular file",
            path.display()
        );
    }
    if meta.len() > MAX_MERGE_CONFIG_BYTES {
        bail!(
            "existing integration config '{}' exceeds maximum supported size ({} bytes)",
            path.display(),
            MAX_MERGE_CONFIG_BYTES
        );
    }
    let mut raw = String::new();
    file.take(MAX_MERGE_CONFIG_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("reading existing integration config '{}'", path.display()))?;
    if raw.len() as u64 > MAX_MERGE_CONFIG_BYTES {
        bail!(
            "existing integration config '{}' exceeds maximum supported size ({} bytes)",
            path.display(),
            MAX_MERGE_CONFIG_BYTES
        );
    }
    let parsed: Value = serde_json::from_str(&raw).with_context(|| {
        format!(
            "existing integration config '{}' contains malformed JSON (refusing to overwrite; fix JSON or pass --force)",
            path.display()
        )
    })?;
    if !parsed.is_object() {
        bail!(
            "existing integration config '{}' root must be a JSON object (refusing to merge)",
            path.display()
        );
    }
    Ok(parsed)
}

fn is_wardline_pre_tool_use_entry(entry: &Value) -> bool {
    let Some(hooks) = entry.get("hooks").and_then(Value::as_array) else {
        return false;
    };
    !hooks.is_empty()
        && hooks.iter().all(|h| {
            h.get("type").and_then(Value::as_str) == Some("command")
                && h.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|cmd| cmd.contains(" hook pre-tool-use "))
        })
}

fn merge_named_server_entry(
    root: &mut serde_json::Map<String, Value>,
    section_key: &str,
    entry_key: &str,
    generated: &Value,
) -> Result<()> {
    let Some(gen_entry) = generated
        .get(section_key)
        .and_then(Value::as_object)
        .and_then(|m| m.get(entry_key))
    else {
        bail!("internal error: generated config missing '{section_key}.{entry_key}'");
    };
    let section = root
        .entry(section_key.to_string())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    let Some(section_obj) = section.as_object_mut() else {
        bail!("existing config field '{section_key}' must be a JSON object");
    };
    section_obj.insert(entry_key.to_string(), gen_entry.clone());
    Ok(())
}

fn merge_integration_config(
    target: IntegrateTarget,
    existing: Value,
    generated: &Value,
) -> Result<Value> {
    let mut root = match existing {
        Value::Object(map) => map,
        _ => bail!("existing integration config root must be a JSON object"),
    };

    match target {
        IntegrateTarget::ClaudeCode => {
            let gen_pre_tool_use = generated
                .get("hooks")
                .and_then(|h| h.get("PreToolUse"))
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "internal error: generated Claude Code config missing hooks.PreToolUse"
                    )
                })?;

            let hooks_val = root
                .entry("hooks".to_string())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            let Some(hooks_obj) = hooks_val.as_object_mut() else {
                bail!("existing config field 'hooks' must be a JSON object");
            };
            let pre_val = hooks_obj
                .entry("PreToolUse".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            let Some(pre_arr) = pre_val.as_array_mut() else {
                bail!("existing config field 'hooks.PreToolUse' must be a JSON array");
            };
            pre_arr.retain(|entry| !is_wardline_pre_tool_use_entry(entry));
            pre_arr.extend(gen_pre_tool_use.iter().cloned());

            merge_named_server_entry(&mut root, "mcpServers", "wardline", generated)?;
        }
        IntegrateTarget::Cursor | IntegrateTarget::Windsurf => {
            merge_named_server_entry(&mut root, "mcpServers", "wardline", generated)?;
        }
        IntegrateTarget::Vscode => {
            merge_named_server_entry(&mut root, "servers", "wardline", generated)?;
        }
        IntegrateTarget::Codex => {
            merge_named_server_entry(&mut root, "mcpServers", "wardline", generated)?;
            if let Some(gen_proxy) = generated.get("proxy") {
                root.insert("proxy".to_string(), gen_proxy.clone());
            }
        }
    }

    Ok(Value::Object(root))
}

fn write_config_safely(
    path: &Path,
    target: IntegrateTarget,
    generated: &Value,
    pretty_generated: &str,
    force: bool,
    merge: bool,
) -> Result<(Value, String)> {
    if force && merge {
        bail!("--force and --merge are mutually exclusive");
    }

    crate::init::check_no_symlink_ancestors(path)?;

    let existing = match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if crate::init::is_reparse_or_symlink(&meta) {
                bail!(
                    "refusing to write integration config to symlink or reparse point '{}'",
                    path.display()
                );
            }
            if meta.is_dir() {
                bail!(
                    "integration config target '{}' is a directory",
                    path.display()
                );
            }
            if !meta.is_file() {
                bail!(
                    "integration config target '{}' is not a regular file",
                    path.display()
                );
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(e).with_context(|| {
                format!("inspecting integration config target '{}'", path.display())
            });
        }
    };

    if existing && !force && !merge {
        bail!(
            "integration config '{}' already exists; pass --merge to merge Wardline entries or --force to overwrite",
            path.display()
        );
    }

    let (final_val, final_pretty) = if existing && merge {
        let existing_val = read_existing_json_file_no_follow(path)?;
        let merged = merge_integration_config(target, existing_val, generated)?;
        let merged_pretty =
            serde_json::to_string_pretty(&merged).context("serializing merged integration JSON")?;
        (merged, merged_pretty)
    } else {
        (generated.clone(), pretty_generated.to_string())
    };

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating parent directory '{}'", parent.display()))?;
        }
    }
    crate::init::check_no_symlink_ancestors(path)?;

    let payload = format!("{final_pretty}\n");
    wardline_vault::write_secret_file_owner_only(path, payload.as_bytes())
        .with_context(|| format!("atomically writing integration config '{}'", path.display()))?;
    Ok((final_val, final_pretty))
}

/// Runs `wardline integrate`: generates, validates, and prints (or optionally writes) a drop-in
/// agent/IDE configuration wired to Wardline.
pub fn run_integrate(args: IntegrateArgs) -> Result<()> {
    let target = args
        .target
        .or(args.agent)
        .ok_or_else(|| anyhow::anyhow!("must specify an integration target (e.g. claude-code, cursor, vscode, windsurf, codex)"))?;

    let (mut bundle, mut pretty_config) =
        build_integration_bundle(target, &args.policy, &args.pipe, &args.wardline_bin)?;

    if let Some(dest) = args.write {
        let (saved_val, saved_pretty) = write_config_safely(
            &dest,
            target,
            &bundle.config,
            &pretty_config,
            args.force,
            args.merge,
        )?;
        bundle.config = saved_val;
        pretty_config = saved_pretty;
        bundle.written_path = Some(dest);
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&bundle)?);
    } else {
        println!(
            "Wardline integration for '{}' (recommended path: {})",
            bundle.target.as_str(),
            bundle.recommended_path
        );
        if let Some(ref written) = bundle.written_path {
            println!("  wrote config -> {}", written.display());
        } else {
            println!("  preview only (host files unchanged; pass --write <path> to save)");
        }
        println!("\n{pretty_config}\n");
        println!("Setup commands:");
        for cmd in &bundle.setup_commands {
            println!("  {cmd}");
        }
        if !bundle.notes.is_empty() {
            println!("Notes:");
            for note in &bundle.notes {
                println!("  - {note}");
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_targets_generate_valid_json_referencing_wardline() {
        let policy = Path::new("schemas/wardline.v1.toml");
        for target in [
            IntegrateTarget::ClaudeCode,
            IntegrateTarget::Cursor,
            IntegrateTarget::Codex,
            IntegrateTarget::Vscode,
            IntegrateTarget::Windsurf,
        ] {
            let (bundle, raw) =
                build_integration_bundle(target, policy, DEFAULT_PIPE_NAME, "wardline").unwrap();
            let parsed: Value = serde_json::from_str(&raw).unwrap();
            assert!(parsed.is_object());
            assert_eq!(bundle.config, parsed);
            assert!(
                raw.contains("wardline"),
                "target {:?} output missing wardline reference",
                target
            );
        }
    }

    #[test]
    fn claude_code_integration_uses_hardened_pre_tool_use_hooks_without_shell_interpolation() {
        let (bundle, raw) = build_integration_bundle(
            IntegrateTarget::ClaudeCode,
            Path::new("C:\\policies\\prod.toml"),
            DEFAULT_PIPE_NAME,
            "wardline",
        )
        .unwrap();
        let hooks = bundle.config["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(hooks.len(), 3);

        let bash_cmd = hooks[0]["hooks"][0]["command"].as_str().unwrap();
        let write_cmd = hooks[1]["hooks"][0]["command"].as_str().unwrap();
        let net_cmd = hooks[2]["hooks"][0]["command"].as_str().unwrap();

        assert_eq!(hooks[0]["matcher"], "Bash");
        assert_eq!(hooks[1]["matcher"], "Write|Edit");
        assert_eq!(hooks[2]["matcher"], "WebFetch");

        assert_eq!(
            bash_cmd,
            r#"wardline hook pre-tool-use --policy "C:\policies\prod.toml" --tool bash"#
        );
        assert_eq!(
            write_cmd,
            r#"wardline hook pre-tool-use --policy "C:\policies\prod.toml" --tool write"#
        );
        assert_eq!(
            net_cmd,
            r#"wardline hook pre-tool-use --policy "C:\policies\prod.toml" --tool webfetch"#
        );
        assert!(!raw.contains("CLAUDE_TOOL_INPUT"));
        assert!(!raw.contains("--dry-run"));
        assert!(!raw.contains("check-net"));
        assert_eq!(
            bundle.config["mcpServers"]["wardline"]["command"],
            "wardline"
        );
    }

    #[test]
    fn vscode_and_codex_include_expected_structure() {
        let (vs, _) = build_integration_bundle(
            IntegrateTarget::Vscode,
            Path::new("policy.toml"),
            DEFAULT_PIPE_NAME,
            "wardline",
        )
        .unwrap();
        assert_eq!(vs.config["servers"]["wardline"]["type"], "stdio");

        let (codex, _) = build_integration_bundle(
            IntegrateTarget::Codex,
            Path::new("policy.toml"),
            DEFAULT_PIPE_NAME,
            "wardline",
        )
        .unwrap();
        assert_eq!(
            codex.config["proxy"]["env"]["HTTP_PROXY"],
            "http://wardline:${WARDLINE_PROXY_TOKEN}@127.0.0.1:8787"
        );
        assert_eq!(
            codex.config["proxy"]["env"]["HTTPS_PROXY"],
            "http://wardline:${WARDLINE_PROXY_TOKEN}@127.0.0.1:8787"
        );
        let proxy_args = codex.config["proxy"]["args"].as_array().unwrap();
        assert!(proxy_args.iter().any(|a| a == "--token-env"));
        assert!(proxy_args.iter().any(|a| a == "WARDLINE_PROXY_TOKEN"));
        assert!(codex
            .setup_commands
            .iter()
            .any(|c| c.contains("--token-env WARDLINE_PROXY_TOKEN")));
        assert_eq!(
            codex.config["mcpServers"]["wardline"]["command"],
            "wardline"
        );
    }

    #[test]
    fn s5b_h5_shell_quote_is_cross_os_safe_and_rejects_cmd_metachars() {
        assert_eq!(
            shell_quote("schemas/wardline.v1.toml").unwrap(),
            "schemas/wardline.v1.toml"
        );
        assert_eq!(
            shell_quote("user@host:8080/a+b=1_2-3.toml").unwrap(),
            "user@host:8080/a+b=1_2-3.toml"
        );

        // Windows / backslash paths use double quotes instead of literal POSIX single quotes.
        assert_eq!(
            shell_quote(r"C:\policies\prod.toml").unwrap(),
            r#""C:\policies\prod.toml""#
        );
        assert_eq!(
            shell_quote(r"C:\Program Files\Wardline\wardline.exe").unwrap(),
            r#""C:\Program Files\Wardline\wardline.exe""#
        );
        assert_eq!(
            shell_quote_windows(r"\\.\pipe\wardline_guard").unwrap(),
            r#""\\.\pipe\wardline_guard""#
        );

        // Windows cmd.exe metacharacters, control chars, and trailing backslash are rejected.
        for bad in [
            "a\nb",
            "a\rb",
            "a\0b",
            r"C:\policies\a&calc.toml",
            r"C:\policies\a|b.toml",
            r"C:\policies\a<b.toml",
            r"C:\policies\a>b.toml",
            r"C:\policies\a^b.toml",
            r"C:\policies\%TEMP%\p.toml",
            r"C:\policies\!VAR!\p.toml",
            r#"C:\policies\a"b.toml"#,
            r"C:\policies\trailing\",
        ] {
            assert!(
                shell_quote_windows(bad).is_err(),
                "shell_quote_windows must reject {bad:?}"
            );
            assert!(
                shell_quote(bad).is_err(),
                "shell_quote must reject unsafe Windows/control path {bad:?}"
            );
        }

        // POSIX single-quoting safely neutralizes shell expansions and single quotes.
        assert_eq!(shell_quote_posix("").unwrap(), "''");
        assert_eq!(
            shell_quote_posix("/tmp/$(id)/p.toml").unwrap(),
            "'/tmp/$(id)/p.toml'"
        );
        assert_eq!(
            shell_quote_posix("/tmp/`whoami`/p.toml").unwrap(),
            "'/tmp/`whoami`/p.toml'"
        );
        assert_eq!(
            shell_quote_posix("/tmp/it's/p.toml").unwrap(),
            r"'/tmp/it'\''s/p.toml'"
        );
        assert!(shell_quote_posix("/tmp/bad\nline").is_err());

        // On Unix hosts, build_integration_bundle single-quotes POSIX paths with metachars.
        #[cfg(not(windows))]
        {
            let (bundle, _) = build_integration_bundle(
                IntegrateTarget::ClaudeCode,
                Path::new("/tmp/$(id)/p.toml"),
                DEFAULT_PIPE_NAME,
                "wardline",
            )
            .unwrap();
            let hooks = bundle.config["hooks"]["PreToolUse"].as_array().unwrap();
            let bash_cmd = hooks[0]["hooks"][0]["command"].as_str().unwrap();
            assert_eq!(
                bash_cmd,
                "wardline hook pre-tool-use --policy '/tmp/$(id)/p.toml' --tool bash"
            );
        }
    }

    #[cfg(unix)]
    fn create_test_dir_link(target: &Path, link: &Path) -> bool {
        std::os::unix::fs::symlink(target, link).is_ok()
    }

    #[cfg(windows)]
    fn create_test_dir_link(target: &Path, link: &Path) -> bool {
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
    fn s5b_h3_write_config_safely_blocks_symlink_ancestors_and_writes_atomically() {
        let root = std::env::temp_dir().join(format!(
            "wardline_integrate_s5b_h3_{}",
            uuid::Uuid::new_v4()
        ));
        let real_dir = root.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();

        let (bundle, pretty) = build_integration_bundle(
            IntegrateTarget::Cursor,
            Path::new("policy.toml"),
            DEFAULT_PIPE_NAME,
            "wardline",
        )
        .unwrap();

        // Symlink/junction ancestor must be rejected before creating any child directories.
        let link_dir = root.join("link_dir");
        assert!(create_test_dir_link(&real_dir, &link_dir));
        let through_link = link_dir.join("sub").join("mcp.json");
        let err = write_config_safely(
            &through_link,
            IntegrateTarget::Cursor,
            &bundle.config,
            &pretty,
            true,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("symlink/reparse"));
        assert!(!real_dir.join("sub").exists());

        // Leaf directory fails closed even with --force.
        let dir_target = real_dir.join("dir_target");
        std::fs::create_dir_all(&dir_target).unwrap();
        assert!(write_config_safely(
            &dir_target,
            IntegrateTarget::Cursor,
            &bundle.config,
            &pretty,
            true,
            false,
        )
        .is_err());

        // Leaf symlink fails closed even with --force or --merge on Unix.
        #[cfg(unix)]
        {
            let victim = real_dir.join("victim.json");
            std::fs::write(&victim, "{\"keep\":true}\n").unwrap();
            let link = real_dir.join("leaf_link.json");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(write_config_safely(
                &link,
                IntegrateTarget::Cursor,
                &bundle.config,
                &pretty,
                true,
                false,
            )
            .is_err());
            assert!(write_config_safely(
                &link,
                IntegrateTarget::Cursor,
                &bundle.config,
                &pretty,
                false,
                true,
            )
            .is_err());
            assert_eq!(
                std::fs::read_to_string(&victim).unwrap(),
                "{\"keep\":true}\n"
            );
        }

        // Fresh atomic write succeeds, leaves no sibling temp files, and sets owner-only perms.
        let dest = real_dir.join("fresh").join("mcp.json");
        write_config_safely(
            &dest,
            IntegrateTarget::Cursor,
            &bundle.config,
            &pretty,
            false,
            false,
        )
        .unwrap();
        wardline_vault::verify_owner_only_file(&dest).unwrap();
        let entries: Vec<_> = std::fs::read_dir(dest.parent().unwrap())
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1);

        #[cfg(unix)]
        let _ = std::fs::remove_file(&link_dir);
        #[cfg(windows)]
        let _ = std::fs::remove_dir(&link_dir);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn s5b_h4_write_protects_existing_files_and_merge_preserves_unrelated_config() {
        let root = std::env::temp_dir().join(format!(
            "wardline_integrate_s5b_h4_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();

        // 1. Existing file rejected by default without --force or --merge.
        let cursor_path = root.join("cursor_mcp.json");
        let orig_cursor = r#"{
  "theme": "dark",
  "mcpServers": {
    "github": { "command": "gh-mcp", "args": [] }
  }
}
"#;
        std::fs::write(&cursor_path, orig_cursor).unwrap();
        let (cursor_bundle, cursor_pretty) = build_integration_bundle(
            IntegrateTarget::Cursor,
            Path::new("policy.toml"),
            DEFAULT_PIPE_NAME,
            "wardline",
        )
        .unwrap();
        let err = write_config_safely(
            &cursor_path,
            IntegrateTarget::Cursor,
            &cursor_bundle.config,
            &cursor_pretty,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--merge"));
        assert!(err.to_string().contains("--force"));
        assert_eq!(std::fs::read_to_string(&cursor_path).unwrap(), orig_cursor);

        // Mutually exclusive --force + --merge rejected.
        assert!(write_config_safely(
            &cursor_path,
            IntegrateTarget::Cursor,
            &cursor_bundle.config,
            &cursor_pretty,
            true,
            true,
        )
        .is_err());

        // 2. --merge preserves unrelated keys and existing mcpServers while adding wardline.
        let (merged_cursor, _) = write_config_safely(
            &cursor_path,
            IntegrateTarget::Cursor,
            &cursor_bundle.config,
            &cursor_pretty,
            false,
            true,
        )
        .unwrap();
        assert_eq!(merged_cursor["theme"], "dark");
        assert_eq!(merged_cursor["mcpServers"]["github"]["command"], "gh-mcp");
        assert_eq!(
            merged_cursor["mcpServers"]["wardline"]["command"],
            "wardline"
        );

        // 3. --merge on malformed JSON fails closed without touching disk.
        let broken_path = root.join("broken.json");
        std::fs::write(&broken_path, "{ not valid json").unwrap();
        assert!(write_config_safely(
            &broken_path,
            IntegrateTarget::Cursor,
            &cursor_bundle.config,
            &cursor_pretty,
            false,
            true,
        )
        .is_err());
        assert_eq!(
            std::fs::read_to_string(&broken_path).unwrap(),
            "{ not valid json"
        );

        // 4. --merge on VS Code preserves servers.existing and adds servers.wardline.
        let vscode_path = root.join("vscode_mcp.json");
        std::fs::write(
            &vscode_path,
            r#"{"servers":{"existing":{"type":"stdio","command":"tool"}}}"#,
        )
        .unwrap();
        let (vs_bundle, vs_pretty) = build_integration_bundle(
            IntegrateTarget::Vscode,
            Path::new("policy.toml"),
            DEFAULT_PIPE_NAME,
            "wardline",
        )
        .unwrap();
        let (merged_vs, _) = write_config_safely(
            &vscode_path,
            IntegrateTarget::Vscode,
            &vs_bundle.config,
            &vs_pretty,
            false,
            true,
        )
        .unwrap();
        assert_eq!(merged_vs["servers"]["existing"]["command"], "tool");
        assert_eq!(merged_vs["servers"]["wardline"]["type"], "stdio");

        // 5. --merge on Claude Code preserves permissions, PostToolUse, custom PreToolUse, and
        // is idempotent when invoked twice.
        let claude_path = root.join("claude_settings.json");
        std::fs::write(
            &claude_path,
            r#"{
  "permissions": { "allow": ["Read"] },
  "hooks": {
    "PostToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "audit-post" }] }],
    "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "custom-lint" }] }]
  },
  "mcpServers": {
    "custom": { "command": "custom-mcp", "args": [] }
  }
}"#,
        )
        .unwrap();
        let (cc_bundle, cc_pretty) = build_integration_bundle(
            IntegrateTarget::ClaudeCode,
            Path::new("policy.toml"),
            DEFAULT_PIPE_NAME,
            "wardline",
        )
        .unwrap();
        let (merged_cc_1, _) = write_config_safely(
            &claude_path,
            IntegrateTarget::ClaudeCode,
            &cc_bundle.config,
            &cc_pretty,
            false,
            true,
        )
        .unwrap();
        let (merged_cc_2, _) = write_config_safely(
            &claude_path,
            IntegrateTarget::ClaudeCode,
            &cc_bundle.config,
            &cc_pretty,
            false,
            true,
        )
        .unwrap();
        assert_eq!(merged_cc_1, merged_cc_2, "--merge must be idempotent");
        assert_eq!(merged_cc_2["permissions"]["allow"][0], "Read");
        assert_eq!(
            merged_cc_2["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
            "audit-post"
        );
        let pre = merged_cc_2["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 4, "1 custom hook + 3 Wardline hooks");
        assert_eq!(pre[0]["hooks"][0]["command"], "custom-lint");
        assert_eq!(merged_cc_2["mcpServers"]["custom"]["command"], "custom-mcp");
        assert_eq!(merged_cc_2["mcpServers"]["wardline"]["command"], "wardline");

        // 6. --force replaces existing file cleanly.
        write_config_safely(
            &cursor_path,
            IntegrateTarget::Cursor,
            &cursor_bundle.config,
            &cursor_pretty,
            true,
            false,
        )
        .unwrap();
        let overwritten: Value =
            serde_json::from_str(&std::fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert!(overwritten.get("theme").is_none());
        assert_eq!(overwritten["mcpServers"]["wardline"]["command"], "wardline");

        let _ = std::fs::remove_dir_all(&root);
    }
}
