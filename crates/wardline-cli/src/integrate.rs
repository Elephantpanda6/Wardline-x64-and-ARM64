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

fn validate_clean_field(label: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() {
        bail!("{label} must not be empty");
    }
    if value.contains(['\0', '\r', '\n']) {
        bail!("{label} must not contain control characters or newlines");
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

    let bin_q = shell_quote(wardline_bin);
    let pol_q = shell_quote(&policy_str);
    let pipe_q = shell_quote(pipe);

    let (raw_config, setup_commands, notes) = match target {
        IntegrateTarget::ClaudeCode => {
            let bash_hook = format!(
                "{bin_q} run --policy {pol_q} --dry-run -- \"$CLAUDE_TOOL_INPUT_COMMAND\" || exit 2"
            );
            let net_hook = format!(
                "{bin_q} check-net --policy {pol_q} -- \"$CLAUDE_TOOL_INPUT_URL\" || exit 2"
            );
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
                "PreToolUse hooks fail closed with exit code 2 whenever Wardline denies an executable or destination URL.".to_string(),
                "When Wardline returns exit code 3 (approval required), grant the ticket via `wardline approve grant --ticket <uuid>`.".to_string(),
                "Merge `hooks` into `.claude/settings.json` and `mcpServers` into `.mcp.json` or Claude Code settings.".to_string(),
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
                    "args": ["proxy", "--policy", &policy_str, "--bind", "127.0.0.1:8787"],
                    "env": {
                        "HTTP_PROXY": "http://127.0.0.1:8787",
                        "HTTPS_PROXY": "http://127.0.0.1:8787",
                        "NO_PROXY": "localhost,127.0.0.1"
                    }
                }
            });
            let cmds = vec![
                format!("{bin_q} guard-serve --policy {pol_q} --pipe {pipe_q}"),
                format!("{bin_q} proxy --policy {pol_q} --bind 127.0.0.1:8787"),
            ];
            let notes = vec![
                "Pairs the zero-secret Wardline MCP bridge with the transparent `wardline proxy` for SSRF-pinned HTTPS egress and secret scrubbing.".to_string(),
                "Export the bearer-authenticated `HTTP_PROXY` and `HTTPS_PROXY` URLs printed by `wardline proxy` in the Codex CLI shell.".to_string(),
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

fn write_config_safely(path: &Path, json_text: &str) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to write integration config to symlink '{}'",
                path.display()
            );
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT_U32: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT_U32) != 0 {
                bail!(
                    "refusing to write integration config to reparse point '{}'",
                    path.display()
                );
            }
        }
        if meta.is_dir() {
            bail!(
                "integration config target '{}' is a directory",
                path.display()
            );
        }
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating parent directory '{}'", parent.display()))?;
        }
    }
    std::fs::write(path, format!("{json_text}\n"))
        .with_context(|| format!("writing integration config '{}'", path.display()))?;
    Ok(())
}

/// Runs `wardline integrate`: generates, validates, and prints (or optionally writes) a drop-in
/// agent/IDE configuration wired to Wardline.
pub fn run_integrate(args: IntegrateArgs) -> Result<()> {
    let target = args
        .target
        .or(args.agent)
        .ok_or_else(|| anyhow::anyhow!("must specify an integration target (e.g. claude-code, cursor, vscode, windsurf, codex)"))?;

    let (mut bundle, pretty_config) =
        build_integration_bundle(target, &args.policy, &args.pipe, &args.wardline_bin)?;

    if let Some(dest) = args.write {
        write_config_safely(&dest, &pretty_config)?;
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
    fn claude_code_integration_contains_pre_tool_use_fail_closed_exit_2() {
        let (bundle, raw) = build_integration_bundle(
            IntegrateTarget::ClaudeCode,
            Path::new("C:\\policies\\prod.toml"),
            DEFAULT_PIPE_NAME,
            "wardline",
        )
        .unwrap();
        let hooks = bundle.config["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(hooks.len(), 2);
        assert!(raw.contains("exit 2"));
        assert!(raw.contains("--dry-run"));
        assert!(raw.contains("check-net"));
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
            "http://127.0.0.1:8787"
        );
        assert_eq!(
            codex.config["mcpServers"]["wardline"]["command"],
            "wardline"
        );
    }

    #[test]
    fn f1_shell_quote_uses_posix_single_quotes_and_excludes_backslash() {
        assert_eq!(
            shell_quote("schemas/wardline.v1.toml"),
            "schemas/wardline.v1.toml"
        );
        assert_eq!(
            shell_quote("user@host:8080/a+b=1_2-3.toml"),
            "user@host:8080/a+b=1_2-3.toml"
        );
        assert_eq!(shell_quote(""), "''");
        assert_eq!(
            shell_quote(r"C:\policies\prod.toml"),
            r"'C:\policies\prod.toml'"
        );
        assert_eq!(shell_quote("/tmp/$(id)/p.toml"), "'/tmp/$(id)/p.toml'");
        assert_eq!(
            shell_quote("/tmp/`whoami`/p.toml"),
            "'/tmp/`whoami`/p.toml'"
        );
        assert_eq!(shell_quote("/tmp/it's/p.toml"), r"'/tmp/it'\''s/p.toml'");
        assert_eq!(
            shell_quote("/tmp/$HOME/my \"policy\" *.toml"),
            "'/tmp/$HOME/my \"policy\" *.toml'"
        );
    }

    #[test]
    fn f1_claude_code_hooks_single_quote_policy_and_separate_url_with_double_dash() {
        let (bundle, _) = build_integration_bundle(
            IntegrateTarget::ClaudeCode,
            Path::new("/tmp/$(id)/p.toml"),
            DEFAULT_PIPE_NAME,
            "wardline",
        )
        .unwrap();

        let hooks = bundle.config["hooks"]["PreToolUse"].as_array().unwrap();
        let bash_cmd = hooks[0]["hooks"][0]["command"].as_str().unwrap();
        let net_cmd = hooks[1]["hooks"][0]["command"].as_str().unwrap();

        assert!(
            bash_cmd.contains("--policy '/tmp/$(id)/p.toml'"),
            "bash hook must single-quote policy path: {bash_cmd}"
        );
        assert!(
            !bash_cmd.contains("--policy \"/tmp/$(id)/p.toml\""),
            "bash hook must not double-quote policy path: {bash_cmd}"
        );

        assert!(
            net_cmd.contains("--policy '/tmp/$(id)/p.toml' -- \"$CLAUDE_TOOL_INPUT_URL\""),
            "net hook must single-quote policy path and include `--` before URL: {net_cmd}"
        );
        assert!(
            !net_cmd.contains("--policy \"/tmp/$(id)/p.toml\""),
            "net hook must not double-quote policy path: {net_cmd}"
        );
    }
}
