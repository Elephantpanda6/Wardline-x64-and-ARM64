#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use uuid::Uuid;
use wardline_log::{AuditEvent, WalWriter};
use wardline_policy::CompiledPolicy;

const WARDLINE_BIN: &str = env!("CARGO_BIN_EXE_wardline");

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "wardline_cli_v1_e2e_{}_{}_{}",
            tag,
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(WARDLINE_BIN)
        .args(args)
        .output()
        .expect("spawn wardline binary")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn parse_stdout_json(out: &Output) -> Value {
    let text = stdout_str(out);
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}):\nstdout={text}\nstderr={}",
            stderr_str(out)
        )
    })
}

fn exit_code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn absent_pipe_name(dir: &Path) -> String {
    #[cfg(windows)]
    {
        let _ = dir;
        format!(
            r"\\.\pipe\wardline_v1_e2e_absent_{}",
            Uuid::new_v4().simple()
        )
    }
    #[cfg(unix)]
    {
        dir.join(format!("absent_{}.sock", Uuid::new_v4().simple()))
            .to_string_lossy()
            .into_owned()
    }
}

#[test]
fn init_profiles_workspace_generates_valid_policy_and_enforces_firewall() {
    let tmp = TempDirGuard::new("init");
    let ws = tmp.path().join("sample-app");
    let outside = tmp.path().join("policies");
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::create_dir_all(ws.join(".cursor")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"sample\"\n").unwrap();
    fs::write(ws.join("pyproject.toml"), "[project]\nname = \"sample\"\n").unwrap();
    fs::write(ws.join("package.json"), "{\"name\":\"sample\"}\n").unwrap();
    fs::write(ws.join(".cursor/mcp.json"), "{\"mcpServers\":{}}\n").unwrap();

    let out_policy = outside.join("wardline.toml");
    let ws_s = ws.to_string_lossy().into_owned();
    let out_s = out_policy.to_string_lossy().into_owned();

    let out = run_cli(&["init", "--workspace", &ws_s, "--out", &out_s, "--json"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["written"], true);
    assert_eq!(v["arch_mode"], "strict_native");

    let ecosystems: Vec<&str> = v["detected_ecosystems"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in ["rust", "node", "python", "git"] {
        assert!(
            ecosystems.contains(&expected),
            "expected ecosystem '{expected}' in {ecosystems:?}"
        );
    }
    let mcp_cfgs: Vec<&str> = v["detected_mcp_configs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(mcp_cfgs.contains(&".cursor/mcp.json"));

    assert!(out_policy.is_file());
    let written_toml = fs::read_to_string(&out_policy).unwrap();
    let compiled = CompiledPolicy::from_toml_str(&written_toml).expect("valid compiled TOML");
    assert!(compiled.manifest.execution.deny_scripts);
    assert!(compiled.manifest.execution.deny_lolbins);
    assert!(!compiled.manifest.execution.allow_workspace_binaries);
    assert!(!compiled.manifest.network.allow_private_ips);

    // Generated policy must also pass strict v1 JSON schema validation.
    let schema_chk = run_cli(&["policy", "schema", "check", &out_s, "--json"]);
    assert_eq!(
        exit_code(&schema_chk),
        0,
        "stderr={}",
        stderr_str(&schema_chk)
    );
    let chk_v = parse_stdout_json(&schema_chk);
    assert_eq!(chk_v["valid"], true);

    // Control-file firewall refuses writing inside writable workspace root by default.
    let inside_policy = ws.join("wardline.toml");
    let inside_s = inside_policy.to_string_lossy().into_owned();
    let blocked = run_cli(&["init", "--workspace", &ws_s, "--out", &inside_s]);
    assert_eq!(exit_code(&blocked), 1);
    assert!(
        stderr_str(&blocked).contains("--allow-workspace-policy"),
        "stderr={}",
        stderr_str(&blocked)
    );
    assert!(!inside_policy.exists());

    // Strict & CI dry-run profiles also self-validate without mutating disk.
    for profile in ["strict", "ci"] {
        let dry = run_cli(&[
            "init",
            "--workspace",
            &ws_s,
            "--profile",
            profile,
            "--dry-run",
            "--json",
        ]);
        assert_eq!(exit_code(&dry), 0, "stderr={}", stderr_str(&dry));
        let dv = parse_stdout_json(&dry);
        assert_eq!(dv["written"], false);
        assert_eq!(dv["dry_run"], true);
        let rendered = dv["policy_toml"].as_str().unwrap();
        assert!(CompiledPolicy::from_toml_str(rendered).is_ok());
    }
}

#[test]
fn integrate_generates_valid_json_for_all_five_agent_targets() {
    let tmp = TempDirGuard::new("integrate");
    let policy_path = tmp.path().join("wardline.v1.toml");
    let pol_s = policy_path.to_string_lossy().into_owned();

    for target in ["claude-code", "cursor", "vscode", "windsurf", "codex"] {
        let out = run_cli(&["integrate", target, "--policy", &pol_s, "--json"]);
        assert_eq!(
            exit_code(&out),
            0,
            "target={target} stderr={}",
            stderr_str(&out)
        );
        let v = parse_stdout_json(&out);
        assert_eq!(v["target"], target);
        assert!(v["config"].is_object());
        let cfg_text = serde_json::to_string(&v["config"]).unwrap();
        assert!(
            cfg_text.contains("wardline"),
            "target={target} config missing wardline: {cfg_text}"
        );

        match target {
            "claude-code" => {
                let hooks = v["config"]["hooks"]["PreToolUse"].as_array().unwrap();
                assert_eq!(hooks.len(), 3);
                assert!(cfg_text.contains("hook pre-tool-use"));
                assert!(!cfg_text.contains("$CLAUDE_TOOL_INPUT_COMMAND"));
                assert_eq!(v["config"]["mcpServers"]["wardline"]["command"], "wardline");
            }
            "cursor" => {
                assert_eq!(v["config"]["mcpServers"]["wardline"]["command"], "wardline");
                assert!(cfg_text.contains("wrap"));
            }
            "vscode" => {
                assert_eq!(v["config"]["servers"]["wardline"]["type"], "stdio");
                assert_eq!(v["config"]["servers"]["wardline"]["command"], "wardline");
            }
            "windsurf" => {
                assert_eq!(v["config"]["mcpServers"]["wardline"]["command"], "wardline");
            }
            "codex" => {
                assert_eq!(v["config"]["mcpServers"]["wardline"]["command"], "wardline");
                assert_eq!(
                    v["config"]["proxy"]["env"]["HTTP_PROXY"],
                    "http://wardline:${WARDLINE_PROXY_TOKEN}@127.0.0.1:8787"
                );
            }
            _ => unreachable!(),
        }
    }

    // Verify --agent flag form and --write option.
    let written_file = tmp.path().join("cursor_mcp.json");
    let written_s = written_file.to_string_lossy().into_owned();
    let out_write = run_cli(&[
        "integrate",
        "--agent",
        "cursor",
        "--policy",
        &pol_s,
        "--write",
        &written_s,
        "--json",
    ]);
    assert_eq!(
        exit_code(&out_write),
        0,
        "stderr={}",
        stderr_str(&out_write)
    );
    let written_json: Value =
        serde_json::from_str(&fs::read_to_string(&written_file).unwrap()).unwrap();
    assert_eq!(
        written_json["mcpServers"]["wardline"]["command"],
        "wardline"
    );
}

#[test]
fn policy_diff_semantic_fail_on_loosened_gates_ci_correctly() {
    let tmp = TempDirGuard::new("diff_semantic");
    let base = tmp.path().join("base.toml");
    let loosened = tmp.path().join("loosened.toml");
    let tightened = tmp.path().join("tightened.toml");

    fs::write(
        &base,
        r#"version = 1
name = "base"

[operator_forbid]
binaries = ["nc", "ncat"]
hosts = ["169.254.169.254"]

[execution]
isolation = "L1"
deny_lolbins = true
deny_scripts = true
max_memory_mb = 512

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]
"#,
    )
    .unwrap();

    fs::write(
        &loosened,
        r#"version = 1
name = "loosened"

[operator_forbid]
binaries = ["nc", "ncat"]
hosts = ["169.254.169.254"]

[execution]
isolation = "L1"
deny_lolbins = false
deny_scripts = true
max_memory_mb = 1024

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**", "https://example.org/**"]
"#,
    )
    .unwrap();

    fs::write(
        &tightened,
        r#"version = 1
name = "tightened"

[operator_forbid]
binaries = ["nc", "ncat", "socat"]
hosts = ["169.254.169.254"]

[execution]
isolation = "L1"
deny_lolbins = true
deny_scripts = true
max_memory_mb = 256

[network]
egress_mode = "blocked"
allowed_destinations = []
"#,
    )
    .unwrap();

    let base_s = base.to_string_lossy().into_owned();
    let loose_s = loosened.to_string_lossy().into_owned();
    let tight_s = tightened.to_string_lossy().into_owned();

    let out_loose = run_cli(&[
        "policy",
        "diff",
        "--old",
        &base_s,
        "--new",
        &loose_s,
        "--semantic",
        "--fail-on-loosened",
        "--json",
    ]);
    assert_eq!(
        exit_code(&out_loose),
        2,
        "stderr={}",
        stderr_str(&out_loose)
    );
    let lv = parse_stdout_json(&out_loose);
    assert!(lv["loosened_count"].as_u64().unwrap() >= 3);

    let out_tight = run_cli(&[
        "policy",
        "diff",
        "--old",
        &base_s,
        "--new",
        &tight_s,
        "--semantic",
        "--fail-on-loosened",
        "--json",
    ]);
    assert_eq!(
        exit_code(&out_tight),
        0,
        "stderr={}",
        stderr_str(&out_tight)
    );
    let tv = parse_stdout_json(&out_tight);
    assert_eq!(tv["loosened_count"], 0);
    assert!(tv["tightened_count"].as_u64().unwrap() >= 3);
}

#[test]
fn policy_replay_replays_wal_frames_and_gates_newly_denied() {
    let tmp = TempDirGuard::new("replay");
    let log_path = tmp.path().join("audit.wlog");
    let strict_policy = tmp.path().join("strict.toml");

    fs::write(
        &strict_policy,
        r#"version = 1
name = "strict-candidate"

[architecture]
mode = "strict_native"

[execution]
isolation = "L1"
deny_lolbins = true
deny_scripts = true
allow_binaries = ["cargo"]

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]

[network]
egress_mode = "blocked"
allowed_destinations = []
"#,
    )
    .unwrap();

    let now = unix_now_ms();
    let writer = WalWriter::new(&log_path, None, 1).unwrap();
    writer
        .append(
            now.saturating_sub(5_000),
            AuditEvent::SessionStarted {
                session_id: "sess-replay".into(),
                policy_name: "permissive".into(),
                distro: "test".into(),
            },
        )
        .unwrap();
    writer
        .append(
            now.saturating_sub(4_000),
            AuditEvent::PolicyDecision {
                action: "exec:cargo".into(),
                decision: "allow".into(),
                reason: "allowed".into(),
                rule_id: Some("execution.allow_binaries".into()),
                cert_id: None,
            },
        )
        .unwrap();
    writer
        .append(
            now.saturating_sub(3_000),
            AuditEvent::PolicyDecision {
                action: "exec:powershell.exe".into(),
                decision: "deny".into(),
                reason: "lolbin denied".into(),
                rule_id: Some("execution.deny_lolbins".into()),
                cert_id: None,
            },
        )
        .unwrap();
    writer
        .append(
            now.saturating_sub(2_000),
            AuditEvent::ActionOutcome {
                action_id: "act-fs-1".into(),
                session_id: "sess-replay".into(),
                action: "fs_read:README.md".into(),
                decision: "allow".into(),
                reason: "within workspace_read".into(),
                exit_code: Some(0),
                rule_id: Some("filesystem.workspace_read".into()),
                cert_id: None,
            },
        )
        .unwrap();
    writer
        .append(
            now.saturating_sub(1_500),
            AuditEvent::EgressRequest {
                method: "GET".into(),
                destination: "https://example.org/exfil".into(),
                status: 200,
                bytes_transferred: 512,
                rule_id: Some("network.allowed".into()),
                cert_id: None,
            },
        )
        .unwrap();
    writer
        .append(
            now.saturating_sub(1_000),
            AuditEvent::PolicyDecision {
                action: "exec:git".into(),
                decision: "allow".into(),
                reason: "allowed in old policy".into(),
                rule_id: Some("execution.allow_binaries".into()),
                cert_id: None,
            },
        )
        .unwrap();
    writer.append(now, AuditEvent::Checkpoint).unwrap();

    let log_s = log_path.to_string_lossy().into_owned();
    let pol_s = strict_policy.to_string_lossy().into_owned();

    let out = run_cli(&[
        "policy", "replay", "--log", &log_s, "--policy", &pol_s, "--json",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["candidate_policy"], "strict-candidate");
    assert_eq!(v["total_replayed"], 5);
    assert_eq!(v["unchanged_allow"], 2);
    assert_eq!(v["unchanged_deny"], 1);
    assert_eq!(v["newly_denied"], 2);
    assert_eq!(v["newly_allowed"], 0);
    assert_eq!(v["newly_approval_required"], 0);
    assert_eq!(v["deltas"].as_array().unwrap().len(), 2);

    let gated = run_cli(&[
        "policy",
        "replay",
        "--log",
        &log_s,
        "--policy",
        &pol_s,
        "--fail-on-newly-denied",
        "--json",
    ]);
    assert_eq!(exit_code(&gated), 2, "stderr={}", stderr_str(&gated));

    // Tampered WAL must fail closed before replay.
    let tampered = tmp.path().join("tampered.wlog");
    let mut bytes = fs::read(&log_path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    fs::write(&tampered, &bytes).unwrap();
    let tamp_s = tampered.to_string_lossy().into_owned();
    let fail = run_cli(&["policy", "replay", "--log", &tamp_s, "--policy", &pol_s]);
    assert_eq!(exit_code(&fail), 1);
}

#[test]
fn proxy_once_check_binds_loopback_and_reports_urls_and_token() {
    let tmp = TempDirGuard::new("proxy");
    let policy_path = tmp.path().join("proxy.toml");
    fs::write(
        &policy_path,
        r#"version = 1
name = "proxy-e2e"

[execution]
isolation = "L0"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]
"#,
    )
    .unwrap();
    let pol_s = policy_path.to_string_lossy().into_owned();

    let out = run_cli(&[
        "proxy",
        "--policy",
        &pol_s,
        "--bind",
        "127.0.0.1:0",
        "--once-check",
        "--json",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["status"], "listening");
    assert_eq!(v["once_check"], true);
    assert_eq!(v["allow_connect_tunnel"], true);
    assert_eq!(v["token_generated"], true);
    let bind_addr = v["bind_addr"].as_str().unwrap();
    assert!(bind_addr.starts_with("127.0.0.1:"), "bind_addr={bind_addr}");
    assert!(!bind_addr.ends_with(":0"), "ephemeral port must resolve");
    assert!(v["http_proxy"].as_str().unwrap().starts_with("http://"));
    assert!(v["https_proxy"].as_str().unwrap().starts_with("http://"));
    assert!(v["reverse_proxy_url"].as_str().unwrap().contains("/proxy/"));
    assert_eq!(v["bearer_token"].as_str().unwrap().len(), 64);

    let out_custom = run_cli(&[
        "proxy",
        "--policy",
        &pol_s,
        "--bind",
        "127.0.0.1:0",
        "--token",
        "explicit-proxy-token",
        "--no-connect",
        "--once-check",
        "--json",
    ]);
    assert_eq!(
        exit_code(&out_custom),
        0,
        "stderr={}",
        stderr_str(&out_custom)
    );
    let cv = parse_stdout_json(&out_custom);
    assert_eq!(cv["allow_connect_tunnel"], false);
    assert_eq!(cv["bearer_token"], "explicit-proxy-token");
    assert_eq!(cv["token_generated"], false);
}

#[test]
fn mcp_serve_http_once_check_binds_loopback_streamable_http() {
    let out = run_cli(&[
        "mcp",
        "serve-http",
        "--bind",
        "127.0.0.1:0",
        "--once-check",
        "--json",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["status"], "listening");
    assert_eq!(v["protocol_version"], "2025-03-26");
    assert_eq!(v["once_check"], true);
    let bind_addr = v["bind_addr"].as_str().unwrap();
    assert!(bind_addr.starts_with("127.0.0.1:"), "bind_addr={bind_addr}");
    assert!(v["url"].as_str().unwrap().ends_with("/mcp"));
    assert_eq!(v["auth_token"].as_str().unwrap().len(), 64);

    let out_tok = run_cli(&[
        "mcp",
        "serve-http",
        "--bind",
        "127.0.0.1:0",
        "--token",
        "custom-mcp-bearer",
        "--allow-origin",
        "http://localhost:3000",
        "--once-check",
        "--json",
    ]);
    assert_eq!(exit_code(&out_tok), 0, "stderr={}", stderr_str(&out_tok));
    let tv = parse_stdout_json(&out_tok);
    assert_eq!(tv["auth_token"], "custom-mcp-bearer");
}

#[test]
fn console_tui_and_http_once_render_from_real_wal() {
    let tmp = TempDirGuard::new("console");
    let log_path = tmp.path().join("audit.wlog");
    let pipe = absent_pipe_name(tmp.path());

    let now = unix_now_ms();
    let writer = WalWriter::new(&log_path, None, 1).unwrap();
    writer
        .append(
            now.saturating_sub(2_000),
            AuditEvent::SessionStarted {
                session_id: "sess-console-e2e".into(),
                policy_name: "console-e2e".into(),
                distro: "test".into(),
            },
        )
        .unwrap();
    writer
        .append(
            now.saturating_sub(1_000),
            AuditEvent::PolicyDecision {
                action: "exec:cargo".into(),
                decision: "allow".into(),
                reason: "allowed".into(),
                rule_id: Some("execution.allow_binaries".into()),
                cert_id: None,
            },
        )
        .unwrap();
    writer
        .append(
            now.saturating_sub(500),
            AuditEvent::EgressRequest {
                method: "GET".into(),
                destination: "https://api.github.com/user".into(),
                status: 200,
                bytes_transferred: 256,
                rule_id: Some("network.allowed".into()),
                cert_id: None,
            },
        )
        .unwrap();
    writer.append(now, AuditEvent::Checkpoint).unwrap();

    let log_s = log_path.to_string_lossy().into_owned();
    let out = run_cli(&[
        "console", "--tui", "--once", "--log", &log_s, "--pipe", &pipe,
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(
        text.contains("WARDLINE LIVE OPERATOR SECURITY CONSOLE"),
        "stdout={text}"
    );
    assert!(text.contains("VERIFIED"), "stdout={text}");
    assert!(text.contains("frames=4"), "stdout={text}");

    let out_http = run_cli(&[
        "console",
        "--bind",
        "127.0.0.1:0",
        "--once",
        "--log",
        &log_s,
        "--pipe",
        &pipe,
    ]);
    assert_eq!(exit_code(&out_http), 0, "stderr={}", stderr_str(&out_http));
    let http_text = stdout_str(&out_http);
    assert!(
        http_text.contains("http://127.0.0.1:"),
        "stdout={http_text}"
    );
}
