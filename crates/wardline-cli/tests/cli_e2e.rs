#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use uuid::Uuid;
use wardline_approval::ApprovalStore;
use wardline_log::{default_checkpoint_path, AuditEvent, WalWriter};
use wardline_sandbox::WARDLINE_ABI_VERSION;
use wardline_vault::protect_path_owner_only;

const WARDLINE_BIN: &str = env!("CARGO_BIN_EXE_wardline");

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "wardline_cli_e2e_{}_{}_{}",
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

fn run_cli_with_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(WARDLINE_BIN);
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn wardline binary with env")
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

fn write_policy(dir: &Path, filename: &str, content: &str) -> PathBuf {
    let p = dir.join(filename);
    fs::write(&p, content).expect("write policy file");
    p
}

fn minimal_eval_policy_toml() -> &'static str {
    r#"version = 1
name = "cli-e2e-eval"

[architecture]
mode = "strict_native"

[operator_forbid]
binaries = ["nc", "ncat"]
hosts = ["169.254.169.254"]
paths = ["/etc/shadow"]

[execution]
isolation = "L0"
deny_scripts = true
deny_lolbins = true
timeout_ms = 5000
max_memory_mb = 256
max_processes = 8
cpu_rate_percent = 50

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
denied_prefixes = [".wardline"]

[network]
egress_mode = "proxy_only"
allow_ipv6 = false
allow_private_ips = false
allow_metadata_ips = false
allowed_destinations = ["https://api.github.com/**"]

[approvals]
require_on_write = true
require_on_network_post = true
default_ttl_secs = 300
"#
}

fn seed_sample_wal(log_path: &Path, seal_seed: Option<[u8; 32]>) {
    let now = unix_now_ms();
    let writer = WalWriter::new(log_path, seal_seed, 1).expect("open WalWriter");
    writer
        .append(
            now.saturating_sub(2_000),
            AuditEvent::SessionStarted {
                session_id: "sess-e2e".into(),
                policy_name: "cli-e2e".into(),
                distro: "test".into(),
            },
        )
        .expect("append session_started");
    writer
        .append(
            now.saturating_sub(1_000),
            AuditEvent::PolicyDecision {
                action: "exec:powershell.exe".into(),
                decision: "deny".into(),
                reason: "lolbin denied".into(),
                rule_id: Some("execution.deny_lolbins".into()),
                cert_id: None,
            },
        )
        .expect("append policy_decision");
    writer
        .append(
            now.saturating_sub(500),
            AuditEvent::ActionOutcome {
                action_id: "act-1".into(),
                session_id: "sess-e2e".into(),
                action: "fs_read".into(),
                decision: "allow".into(),
                reason: "ok".into(),
                exit_code: Some(0),
                rule_id: Some("filesystem.workspace_read".into()),
                cert_id: Some("00000000-0000-0000-0000-000000000001".into()),
            },
        )
        .expect("append action_outcome");
    writer
        .append(now, AuditEvent::Checkpoint)
        .expect("append checkpoint");
}

#[test]
fn doctor_json_reports_abi_v4_and_host_capabilities() {
    let out = run_cli(&["doctor", "--json"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["abi"], WARDLINE_ABI_VERSION);
    assert_eq!(v["l0_supported"], true);
    assert!(v["distro"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(v["capabilities"]["struct_size"], 48);
    assert_eq!(v["capabilities"]["abi_version"], WARDLINE_ABI_VERSION);
}

#[test]
fn doctor_text_output_succeeds_and_shows_abi() {
    let out = run_cli(&["doctor"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(text.contains("wardline distro="), "stdout={text}");
    assert!(
        text.contains(&format!("abi={WARDLINE_ABI_VERSION}")),
        "stdout={text}"
    );
}

#[test]
fn demo_json_verifies_all_security_pillars() {
    let out = run_cli(&["demo", "--json"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["abi_version"], WARDLINE_ABI_VERSION);
    assert_eq!(v["sandbox_spawn_ok"], true);
    assert_eq!(v["tamper_detected"], true);
    assert_eq!(v["merkle_inclusion_verified"], true);
    assert_eq!(v["lolbin_denied"], true);
    assert_eq!(v["ssrf_denied"], true);
    assert_eq!(v["argv_shield_denied"], true);
    assert_eq!(v["cert_subtree_revoked"], true);
}

#[test]
fn demo_text_output_succeeds() {
    let out = run_cli(&["demo"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(text.contains("Wardline Demo OK"), "stdout={text}");
    assert!(text.contains("sandbox_spawn_ok=true"), "stdout={text}");
    assert!(text.contains("tamper_detected=true"), "stdout={text}");
}

#[test]
fn completion_bash_emits_non_empty_script() {
    let out = run_cli(&["completion", "bash"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(!text.trim().is_empty());
    assert!(text.contains("wardline"));
}

#[test]
fn completion_zsh_emits_non_empty_script() {
    let out = run_cli(&["completion", "zsh"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(!text.trim().is_empty());
    assert!(text.contains("wardline"));
}

#[test]
fn completion_fish_emits_non_empty_script() {
    let out = run_cli(&["completion", "fish"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(!text.trim().is_empty());
    assert!(text.contains("wardline"));
}

#[test]
fn completion_powershell_emits_non_empty_script() {
    let out = run_cli(&["completion", "powershell"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(!text.trim().is_empty());
    assert!(text.contains("wardline"));
}

#[test]
fn completion_elvish_emits_non_empty_script() {
    let out = run_cli(&["completion", "elvish"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(!text.trim().is_empty());
    assert!(text.contains("wardline"));
}

#[test]
fn policy_validate_valid_manifest_json_and_text() {
    let tmp = TempDirGuard::new("pol_val");
    let pol = write_policy(tmp.path(), "valid.toml", minimal_eval_policy_toml());
    let pol_s = pol.to_string_lossy();

    let out_json = run_cli(&["policy", "validate", &pol_s, "--json"]);
    assert_eq!(exit_code(&out_json), 0, "stderr={}", stderr_str(&out_json));
    let v = parse_stdout_json(&out_json);
    assert_eq!(v["valid"], true);
    assert_eq!(v["name"], "cli-e2e-eval");
    assert_eq!(v["version"], 1);

    let out_txt = run_cli(&["policy", "validate", &pol_s]);
    assert_eq!(exit_code(&out_txt), 0, "stderr={}", stderr_str(&out_txt));
    assert!(stdout_str(&out_txt).contains("valid"));
}

#[test]
fn policy_validate_malformed_toml_exits_1() {
    let tmp = TempDirGuard::new("pol_bad");
    let pol = write_policy(tmp.path(), "bad.toml", "version = 99\nname = \"bad\"\n");
    let out = run_cli(&["policy", "validate", &pol.to_string_lossy()]);
    assert_eq!(exit_code(&out), 1);
}

#[test]
fn policy_show_json_and_text_render_manifest() {
    let tmp = TempDirGuard::new("pol_show");
    let pol = write_policy(tmp.path(), "show.toml", minimal_eval_policy_toml());
    let pol_s = pol.to_string_lossy();

    let out_json = run_cli(&["policy", "show", "--policy", &pol_s, "--json"]);
    assert_eq!(exit_code(&out_json), 0, "stderr={}", stderr_str(&out_json));
    let v = parse_stdout_json(&out_json);
    assert_eq!(v["name"], "cli-e2e-eval");
    assert_eq!(v["execution"]["deny_lolbins"], true);

    let out_txt = run_cli(&["policy", "show", "--policy", &pol_s]);
    assert_eq!(exit_code(&out_txt), 0, "stderr={}", stderr_str(&out_txt));
    assert!(stdout_str(&out_txt).contains("cli-e2e-eval"));
}

#[test]
fn policy_schema_bare_and_generate_emit_draft_2020_12() {
    let out_bare = run_cli(&["policy", "schema"]);
    assert_eq!(exit_code(&out_bare), 0, "stderr={}", stderr_str(&out_bare));
    let v1 = parse_stdout_json(&out_bare);
    assert_eq!(
        v1["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert!(v1["properties"]["execution"].is_object());

    let out_gen = run_cli(&["policy", "schema", "generate"]);
    assert_eq!(exit_code(&out_gen), 0, "stderr={}", stderr_str(&out_gen));
    let v2 = parse_stdout_json(&out_gen);
    assert_eq!(v1, v2);
}

#[test]
fn policy_schema_check_accepts_valid_manifest() {
    let tmp = TempDirGuard::new("schema_ok");
    let pol = write_policy(tmp.path(), "ok.toml", minimal_eval_policy_toml());
    let out = run_cli(&[
        "policy",
        "schema",
        "check",
        &pol.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["valid"], true);
    assert_eq!(v["name"], "cli-e2e-eval");
}

#[test]
fn policy_schema_check_rejects_typo_unknown_key_with_exit_1() {
    let tmp = TempDirGuard::new("schema_typo");
    let bad_toml = r#"version = 1
name = "typo-policy"

[execution]
isolation = "L1"
deny_lolbin = true
"#;
    let pol = write_policy(tmp.path(), "typo.toml", bad_toml);
    let out = run_cli(&[
        "policy",
        "schema",
        "check",
        &pol.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&out), 1);
    let v = parse_stdout_json(&out);
    assert_eq!(v["valid"], false);
    assert!(
        v["error"]
            .as_str()
            .is_some_and(|e| e.contains("deny_lolbin")),
        "unexpected error: {v}"
    );
}

#[test]
fn policy_schema_check_rejects_unknown_top_level_key_with_exit_1() {
    let tmp = TempDirGuard::new("schema_top");
    let bad_toml = r#"version = 1
name = "bad-top"
rogue_section = true

[execution]
isolation = "L1"
"#;
    let pol = write_policy(tmp.path(), "bad_top.toml", bad_toml);
    let out = run_cli(&["policy", "schema", "check", &pol.to_string_lossy()]);
    assert_eq!(exit_code(&out), 1);
    assert!(stderr_str(&out).contains("rogue_section"));
}

#[test]
fn policy_generate_strict_passes_schema_check() {
    let tmp = TempDirGuard::new("gen_strict");
    let out_path = tmp.path().join("strict.toml");
    let gen = run_cli(&[
        "policy",
        "generate",
        "--profile",
        "strict",
        "--out",
        &out_path.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&gen), 0, "stderr={}", stderr_str(&gen));

    let chk = run_cli(&[
        "policy",
        "schema",
        "check",
        &out_path.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&chk), 0, "stderr={}", stderr_str(&chk));
    let v = parse_stdout_json(&chk);
    assert_eq!(v["valid"], true);
    assert_eq!(v["name"], "wardline-strict");
}

#[test]
fn policy_generate_dev_passes_schema_check() {
    let tmp = TempDirGuard::new("gen_dev");
    let out_path = tmp.path().join("dev.toml");
    let gen = run_cli(&[
        "policy",
        "generate",
        "--profile",
        "dev",
        "--out",
        &out_path.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&gen), 0, "stderr={}", stderr_str(&gen));

    let chk = run_cli(&[
        "policy",
        "schema",
        "check",
        &out_path.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&chk), 0, "stderr={}", stderr_str(&chk));
    let v = parse_stdout_json(&chk);
    assert_eq!(v["valid"], true);
    assert_eq!(v["name"], "wardline-dev");
}

#[test]
fn policy_generate_ci_passes_schema_check() {
    let tmp = TempDirGuard::new("gen_ci");
    let out_path = tmp.path().join("ci.toml");
    let gen = run_cli(&[
        "policy",
        "generate",
        "--profile",
        "ci",
        "--out",
        &out_path.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&gen), 0, "stderr={}", stderr_str(&gen));

    let chk = run_cli(&[
        "policy",
        "schema",
        "check",
        &out_path.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&chk), 0, "stderr={}", stderr_str(&chk));
    let v = parse_stdout_json(&chk);
    assert_eq!(v["valid"], true);
    assert_eq!(v["name"], "wardline-ci");
}

#[test]
fn policy_generate_airgapped_passes_schema_check() {
    let tmp = TempDirGuard::new("gen_air");
    let out_path = tmp.path().join("airgapped.toml");
    let gen = run_cli(&[
        "policy",
        "generate",
        "--profile",
        "airgapped",
        "--out",
        &out_path.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&gen), 0, "stderr={}", stderr_str(&gen));

    let chk = run_cli(&[
        "policy",
        "schema",
        "check",
        &out_path.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&chk), 0, "stderr={}", stderr_str(&chk));
    let v = parse_stdout_json(&chk);
    assert_eq!(v["valid"], true);
    assert_eq!(v["name"], "wardline-airgapped");
}

#[test]
fn policy_generate_invalid_profile_exits_1() {
    let out = run_cli(&["policy", "generate", "--profile", "nonexistent-profile"]);
    assert_eq!(exit_code(&out), 1);
}

#[test]
fn policy_diff_monotonic_safe_exits_0() {
    let tmp = TempDirGuard::new("diff_ok");
    let old = write_policy(
        tmp.path(),
        "old.toml",
        r#"version = 1
name = "base"
[operator_forbid]
binaries = ["nc"]
[execution]
isolation = "L0"
"#,
    );
    let new = write_policy(
        tmp.path(),
        "new.toml",
        r#"version = 1
name = "hardened"
[operator_forbid]
binaries = ["nc", "socat"]
[execution]
isolation = "L1"
"#,
    );
    let out = run_cli(&[
        "policy",
        "diff",
        &old.to_string_lossy(),
        &new.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["isolation_downgraded"], false);
    assert!(v["operator_forbid_weakened"].as_array().unwrap().is_empty());
}

#[test]
fn policy_diff_weakened_operator_forbid_exits_2() {
    let tmp = TempDirGuard::new("diff_forbid");
    let old = write_policy(
        tmp.path(),
        "old.toml",
        r#"version = 1
name = "base"
[operator_forbid]
binaries = ["nc", "curl"]
[execution]
isolation = "L1"
"#,
    );
    let new = write_policy(
        tmp.path(),
        "new.toml",
        r#"version = 1
name = "weakened"
[operator_forbid]
binaries = ["nc"]
[execution]
isolation = "L1"
"#,
    );
    let out = run_cli(&[
        "policy",
        "diff",
        &old.to_string_lossy(),
        &new.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&out), 2);
    let v = parse_stdout_json(&out);
    let weakened = v["operator_forbid_weakened"].as_array().unwrap();
    assert!(!weakened.is_empty());
}

#[test]
fn policy_diff_downgraded_isolation_exits_2() {
    let tmp = TempDirGuard::new("diff_iso");
    let old = write_policy(
        tmp.path(),
        "old.toml",
        "version = 1\nname = \"l1\"\n[execution]\nisolation = \"L1\"\n",
    );
    let new = write_policy(
        tmp.path(),
        "new.toml",
        "version = 1\nname = \"l0\"\n[execution]\nisolation = \"L0\"\n",
    );
    let out = run_cli(&[
        "policy",
        "diff",
        &old.to_string_lossy(),
        &new.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&out), 2);
    assert!(stdout_str(&out).contains("WEAKENED"));
}

#[test]
fn policy_eval_fs_allows_workspace_read_and_denies_outside_path() {
    let tmp = TempDirGuard::new("eval_fs");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let pol = write_policy(tmp.path(), "p.toml", minimal_eval_policy_toml());

    let allow_out = run_cli(&[
        "policy",
        "eval-fs",
        "--policy",
        &pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "README.md",
    ]);
    assert_eq!(
        exit_code(&allow_out),
        0,
        "stderr={}",
        stderr_str(&allow_out)
    );
    let allow_v = parse_stdout_json(&allow_out);
    assert_eq!(allow_v["decision"], "allow");

    let deny_target = if cfg!(windows) {
        r"C:\Windows\System32\drivers\etc\hosts"
    } else {
        "/etc/passwd"
    };
    let deny_out = run_cli(&[
        "policy",
        "eval-fs",
        "--policy",
        &pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        deny_target,
    ]);
    assert_eq!(exit_code(&deny_out), 0, "stderr={}", stderr_str(&deny_out));
    let deny_v = parse_stdout_json(&deny_out);
    assert_eq!(deny_v["decision"], "deny");
}

#[test]
fn policy_eval_fs_write_respects_require_on_write_and_denied_prefixes() {
    let tmp = TempDirGuard::new("eval_fs_w");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("out")).unwrap();
    let pol = write_policy(tmp.path(), "p.toml", minimal_eval_policy_toml());

    let out_req = run_cli(&[
        "policy",
        "eval-fs",
        "--policy",
        &pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--write",
        "out/result.txt",
    ]);
    assert_eq!(exit_code(&out_req), 0, "stderr={}", stderr_str(&out_req));
    let v_req = parse_stdout_json(&out_req);
    assert_eq!(v_req["decision"], "require_approval");

    let out_deny = run_cli(&[
        "policy",
        "eval-fs",
        "--policy",
        &pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--write",
        "readonly.txt",
    ]);
    assert_eq!(exit_code(&out_deny), 0, "stderr={}", stderr_str(&out_deny));
    let v_deny = parse_stdout_json(&out_deny);
    assert_eq!(v_deny["decision"], "deny");
}

#[test]
fn policy_eval_exec_denies_lolbin_and_allows_native_binary() {
    let tmp = TempDirGuard::new("eval_exec");
    let pol = write_policy(tmp.path(), "p.toml", minimal_eval_policy_toml());

    let deny_out = run_cli(&[
        "policy",
        "eval-exec",
        "--policy",
        &pol.to_string_lossy(),
        "powershell.exe",
    ]);
    assert_eq!(exit_code(&deny_out), 0, "stderr={}", stderr_str(&deny_out));
    let deny_v = parse_stdout_json(&deny_out);
    assert_eq!(deny_v["decision"], "deny");

    let allow_out = run_cli(&[
        "policy",
        "eval-exec",
        "--policy",
        &pol.to_string_lossy(),
        WARDLINE_BIN,
    ]);
    assert_eq!(
        exit_code(&allow_out),
        0,
        "stderr={}",
        stderr_str(&allow_out)
    );
    let allow_v = parse_stdout_json(&allow_out);
    assert_eq!(allow_v["decision"], "allow");
}

#[test]
fn policy_eval_net_allows_whitelisted_and_denies_ssrf() {
    let tmp = TempDirGuard::new("eval_net");
    let pol = write_policy(tmp.path(), "p.toml", minimal_eval_policy_toml());

    let ok_out = run_cli(&[
        "policy",
        "eval-net",
        "--policy",
        &pol.to_string_lossy(),
        "https://api.github.com/repos/org/repo",
    ]);
    assert_eq!(exit_code(&ok_out), 0, "stderr={}", stderr_str(&ok_out));
    let ok_v = parse_stdout_json(&ok_out);
    assert_eq!(ok_v["decision"], "allow");

    let ssrf_out = run_cli(&[
        "policy",
        "eval-net",
        "--policy",
        &pol.to_string_lossy(),
        "http://169.254.169.254/latest/meta-data/",
    ]);
    assert_eq!(exit_code(&ssrf_out), 0, "stderr={}", stderr_str(&ssrf_out));
    let ssrf_v = parse_stdout_json(&ssrf_out);
    assert_eq!(ssrf_v["decision"], "deny");
}

#[test]
fn check_net_allowed_exits_0_and_ssrf_denied_exits_2() {
    let tmp = TempDirGuard::new("check_net");
    let pol = write_policy(tmp.path(), "p.toml", minimal_eval_policy_toml());

    let allow = run_cli(&[
        "check-net",
        "--policy",
        &pol.to_string_lossy(),
        "--json",
        "https://api.github.com/user",
    ]);
    assert_eq!(exit_code(&allow), 0, "stderr={}", stderr_str(&allow));
    let allow_v = parse_stdout_json(&allow);
    assert_eq!(allow_v["explanation"]["decision"]["decision"], "allow");

    let deny = run_cli(&[
        "check-net",
        "--policy",
        &pol.to_string_lossy(),
        "--json",
        "http://169.254.169.254/latest/meta-data/",
    ]);
    assert_eq!(exit_code(&deny), 2);
    let deny_v = parse_stdout_json(&deny);
    assert_eq!(deny_v["explanation"]["decision"]["decision"], "deny");
}

#[test]
fn cert_keygen_saves_seed_file_and_prints_pubkey() {
    let tmp = TempDirGuard::new("cert_kg");
    let seed_path = tmp.path().join("root.seed");
    let out = run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &seed_path.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    let pk = v["public_key_hex"].as_str().unwrap();
    assert_eq!(pk.len(), 64);
    assert!(seed_path.is_file());
    let seed_txt = fs::read_to_string(&seed_path).unwrap();
    assert_eq!(seed_txt.trim().len(), 64);
}

#[test]
fn cert_issue_inspect_and_verify_roundtrip() {
    let tmp = TempDirGuard::new("cert_round");
    let root_seed = tmp.path().join("root.seed");
    let holder_seed = tmp.path().join("holder.seed");
    let cert_path = tmp.path().join("root.cert.json");
    let state_dir = tmp.path().join("state");

    let kg_root = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &root_seed.to_string_lossy(),
        "--json",
    ]));
    let kg_holder = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &holder_seed.to_string_lossy(),
        "--json",
    ]));
    let root_pk = kg_root["public_key_hex"].as_str().unwrap();
    let holder_pk = kg_holder["public_key_hex"].as_str().unwrap();

    let issue = run_cli(&[
        "cert",
        "issue",
        "--seed-file",
        &root_seed.to_string_lossy(),
        "--holder-pubkey",
        holder_pk,
        "--subject",
        "agent-alpha",
        "--ttl-secs",
        "3600",
        "--isolation",
        "l1",
        "--depth",
        "2",
        "--scope",
        "fs-read:.",
        "--out",
        &cert_path.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&issue), 0, "stderr={}", stderr_str(&issue));

    let inspect = run_cli(&[
        "cert",
        "inspect",
        "--cert",
        &cert_path.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&inspect), 0, "stderr={}", stderr_str(&inspect));
    let insp_v = parse_stdout_json(&inspect);
    assert_eq!(insp_v["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(insp_v["nodes"][0]["claim"]["subject"], "agent-alpha");

    let verify = run_cli(&[
        "cert",
        "verify",
        "--root-pubkey",
        root_pk,
        "--cert",
        &cert_path.to_string_lossy(),
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&verify), 0, "stderr={}", stderr_str(&verify));
    let ver_v = parse_stdout_json(&verify);
    assert_eq!(ver_v["subject"], "agent-alpha");
}

#[test]
fn cert_delegate_attenuated_chain_verifies_successfully() {
    let tmp = TempDirGuard::new("cert_del");
    let root_seed = tmp.path().join("root.seed");
    let mid_seed = tmp.path().join("mid.seed");
    let leaf_seed = tmp.path().join("leaf.seed");
    let parent_cert = tmp.path().join("parent.json");
    let child_cert = tmp.path().join("child.json");

    let root_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &root_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let mid_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &mid_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let leaf_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &leaf_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();

    let issue = run_cli(&[
        "cert",
        "issue",
        "--seed-file",
        &root_seed.to_string_lossy(),
        "--holder-pubkey",
        &mid_pk,
        "--subject",
        "orchestrator",
        "--ttl-secs",
        "3600",
        "--isolation",
        "l1",
        "--depth",
        "2",
        "--scope",
        "fs-read:.",
        "--out",
        &parent_cert.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&issue), 0, "stderr={}", stderr_str(&issue));

    let deleg = run_cli(&[
        "cert",
        "delegate",
        "--seed-file",
        &mid_seed.to_string_lossy(),
        "--parent",
        &parent_cert.to_string_lossy(),
        "--holder-pubkey",
        &leaf_pk,
        "--subject",
        "sub-worker",
        "--ttl-secs",
        "1200",
        "--isolation",
        "l1",
        "--scope",
        "fs-read:.",
        "--out",
        &child_cert.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&deleg), 0, "stderr={}", stderr_str(&deleg));

    let verify = run_cli(&[
        "cert",
        "verify",
        "--root-pubkey",
        &root_pk,
        "--cert",
        &child_cert.to_string_lossy(),
        "--state-dir",
        &tmp.path().join("state").to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&verify), 0, "stderr={}", stderr_str(&verify));
    let ver_v = parse_stdout_json(&verify);
    assert_eq!(ver_v["subject"], "sub-worker");
}

#[test]
fn cert_revoke_appears_in_list_json_and_fails_verify_with_exit_1() {
    let tmp = TempDirGuard::new("cert_rev");
    let root_seed = tmp.path().join("root.seed");
    let holder_seed = tmp.path().join("holder.seed");
    let cert_path = tmp.path().join("cert.json");
    let state_dir = tmp.path().join("state");

    let root_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &root_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let holder_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &holder_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        exit_code(&run_cli(&[
            "cert",
            "issue",
            "--seed-file",
            &root_seed.to_string_lossy(),
            "--holder-pubkey",
            &holder_pk,
            "--subject",
            "revocable",
            "--scope",
            "fs-read:.",
            "--out",
            &cert_path.to_string_lossy(),
        ])),
        0
    );

    let insp = parse_stdout_json(&run_cli(&[
        "cert",
        "inspect",
        "--cert",
        &cert_path.to_string_lossy(),
        "--json",
    ]));
    let cert_id = insp["nodes"][0]["claim"]["cert_id"]
        .as_str()
        .unwrap()
        .to_string();

    let rev = run_cli(&[
        "cert",
        "revoke",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--cert-id",
        &cert_id,
        "--reason",
        "compromised-drill",
    ]);
    assert_eq!(exit_code(&rev), 0, "stderr={}", stderr_str(&rev));

    let list_out = run_cli(&[
        "cert",
        "list",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&list_out), 0, "stderr={}", stderr_str(&list_out));
    let list_v = parse_stdout_json(&list_out);
    let entries = list_v["revoked_entries"].as_array().unwrap();
    assert!(
        entries.iter().any(|e| e["cert_id"] == cert_id),
        "revoked_entries missing {cert_id}: {list_v}"
    );

    let verify_after = run_cli(&[
        "cert",
        "verify",
        "--root-pubkey",
        &root_pk,
        "--cert",
        &cert_path.to_string_lossy(),
        "--state-dir",
        &state_dir.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&verify_after), 1);
}

#[test]
fn cert_revoke_with_json_revocation_file_blocks_verify() {
    let tmp = TempDirGuard::new("cert_rev_file");
    let root_seed = tmp.path().join("root.seed");
    let holder_seed = tmp.path().join("holder.seed");
    let cert_path = tmp.path().join("cert.json");
    let state_dir = tmp.path().join("state");
    let rev_file = tmp.path().join("revocations.json");

    let root_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &root_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let holder_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &holder_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        exit_code(&run_cli(&[
            "cert",
            "issue",
            "--seed-file",
            &root_seed.to_string_lossy(),
            "--holder-pubkey",
            &holder_pk,
            "--subject",
            "revocable-file",
            "--scope",
            "fs-read:.",
            "--out",
            &cert_path.to_string_lossy(),
        ])),
        0
    );
    let insp = parse_stdout_json(&run_cli(&[
        "cert",
        "inspect",
        "--cert",
        &cert_path.to_string_lossy(),
        "--json",
    ]));
    let cert_id = insp["nodes"][0]["claim"]["cert_id"]
        .as_str()
        .unwrap()
        .to_string();

    let rev = run_cli(&[
        "cert",
        "revoke",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--revocation-file",
        &rev_file.to_string_lossy(),
        "--cert-id",
        &cert_id,
    ]);
    assert_eq!(exit_code(&rev), 0, "stderr={}", stderr_str(&rev));
    assert!(rev_file.is_file());

    let verify_other_state = run_cli(&[
        "cert",
        "verify",
        "--root-pubkey",
        &root_pk,
        "--cert",
        &cert_path.to_string_lossy(),
        "--state-dir",
        &tmp.path().join("fresh_state").to_string_lossy(),
        "--revocation-file",
        &rev_file.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&verify_other_state), 1);
}

#[test]
fn vault_set_value_file_list_and_revoke_roundtrip() {
    let tmp = TempDirGuard::new("vault_file");
    let state_dir = tmp.path().join("state");
    let secret_file = tmp.path().join("token.secret");
    fs::write(&secret_file, "ghp_super_secret_token_value\n").unwrap();
    protect_path_owner_only(&secret_file).expect("protect secret file owner-only");

    let set = run_cli(&[
        "vault",
        "set",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--grant-id",
        "github_api",
        "--host",
        "api.github.com",
        "--path-prefix",
        "/repos/",
        "--value-file",
        &secret_file.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&set), 0, "stderr={}", stderr_str(&set));

    let list = run_cli(&[
        "vault",
        "list",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&list), 0, "stderr={}", stderr_str(&list));
    let grants = parse_stdout_json(&list);
    assert_eq!(grants.as_array().unwrap().len(), 1);
    assert_eq!(grants[0]["grant_id"], "github_api");
    assert_eq!(grants[0]["host_pattern"], "api.github.com");
    assert!(!stdout_str(&list).contains("ghp_super_secret_token_value"));

    let revoke = run_cli(&[
        "vault",
        "revoke",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--grant-id",
        "github_api",
        "--json",
    ]);
    assert_eq!(exit_code(&revoke), 0, "stderr={}", stderr_str(&revoke));
    let rev_v = parse_stdout_json(&revoke);
    assert_eq!(rev_v["revoked"], true);

    let list_after = parse_stdout_json(&run_cli(&[
        "vault",
        "list",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--json",
    ]));
    assert!(list_after.as_array().unwrap().is_empty());
}

#[test]
fn vault_set_secret_env_roundtrip() {
    let tmp = TempDirGuard::new("vault_env");
    let state_dir = tmp.path().join("state");

    let set = run_cli_with_env(
        &[
            "vault",
            "set",
            "--state-dir",
            &state_dir.to_string_lossy(),
            "--grant-id",
            "openai_key",
            "--host",
            "api.openai.com",
            "--secret-env",
            "WARDLINE_TEST_SECRET_VAR",
        ],
        &[("WARDLINE_TEST_SECRET_VAR", "sk-test-env-secret-12345")],
    );
    assert_eq!(exit_code(&set), 0, "stderr={}", stderr_str(&set));

    let list = parse_stdout_json(&run_cli(&[
        "vault",
        "list",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--json",
    ]));
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["grant_id"], "openai_key");
}

#[test]
fn vault_set_raw_secret_rejected_without_unsafe_flag_exit_1() {
    let tmp = TempDirGuard::new("vault_no_unsafe");
    let state_dir = tmp.path().join("state");

    let out = run_cli(&[
        "vault",
        "set",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--grant-id",
        "leaky",
        "--host",
        "api.github.com",
        "--secret",
        "plaintext_cli_secret",
    ]);
    assert_eq!(exit_code(&out), 1);
    assert!(stderr_str(&out).contains("--unsafe-allow-cli-value"));
}

#[test]
fn vault_set_raw_secret_succeeds_with_unsafe_flag_and_rotates() {
    let tmp = TempDirGuard::new("vault_rot");
    let state_dir = tmp.path().join("state");

    let set = run_cli(&[
        "vault",
        "set",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--grant-id",
        "rot_grant",
        "--host",
        "api.github.com",
        "--secret",
        "rotate_me_secret_99",
        "--unsafe-allow-cli-value",
    ]);
    assert_eq!(exit_code(&set), 0, "stderr={}", stderr_str(&set));

    let rot = run_cli(&[
        "vault",
        "rotate",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&rot), 0, "stderr={}", stderr_str(&rot));
    let rot_v = parse_stdout_json(&rot);
    assert_eq!(rot_v["rotated_entries"], 1);
}

#[test]
fn audit_keygen_json_and_seed_file() {
    let tmp = TempDirGuard::new("audit_kg");
    let seed_file = tmp.path().join("seal.seed");
    let out = run_cli(&[
        "audit",
        "keygen",
        "--out-seed",
        &seed_file.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["public_key_hex"].as_str().unwrap().len(), 64);
    assert!(seed_file.is_file());

    let out_inline = run_cli(&["audit", "keygen", "--json"]);
    assert_eq!(exit_code(&out_inline), 0);
    let vi = parse_stdout_json(&out_inline);
    assert_eq!(vi["public_key_hex"].as_str().unwrap().len(), 64);
    assert_eq!(vi["seed_hex"].as_str().unwrap().len(), 64);
}

#[test]
fn audit_checkpoint_and_verify_json_with_seal_and_checkpoint_pubkey() {
    let tmp = TempDirGuard::new("audit_cp");
    let log_path = tmp.path().join("audit.wlog");

    let kg = parse_stdout_json(&run_cli(&["audit", "keygen", "--json"]));
    let seed_hex = kg["seed_hex"].as_str().unwrap().to_string();
    let pub_hex = kg["public_key_hex"].as_str().unwrap().to_string();

    let cp = run_cli(&[
        "audit",
        "checkpoint",
        "--log",
        &log_path.to_string_lossy(),
        "--seal-key",
        &seed_hex,
    ]);
    assert_eq!(exit_code(&cp), 0, "stderr={}", stderr_str(&cp));
    let cp_file = default_checkpoint_path(&log_path, 0);
    assert!(
        cp_file.is_file(),
        "expected checkpoint at {}",
        cp_file.display()
    );

    let ver = run_cli(&[
        "audit",
        "verify",
        "--log",
        &log_path.to_string_lossy(),
        "--seal-pubkey",
        &pub_hex,
        "--checkpoint",
        &cp_file.to_string_lossy(),
        "--checkpoint-pubkey",
        &pub_hex,
        "--json",
    ]);
    assert_eq!(exit_code(&ver), 0, "stderr={}", stderr_str(&ver));
    let v = parse_stdout_json(&ver);
    assert_eq!(v["valid"], true);
    assert_eq!(v["total_frames"], 1);
    assert_eq!(v["verified_seals"], 1);
    assert_eq!(v["frozen"], false);
}

#[test]
fn audit_inspect_json_and_text() {
    let tmp = TempDirGuard::new("audit_insp");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let out_json = run_cli(&[
        "audit",
        "inspect",
        "--log",
        &log_path.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&out_json), 0, "stderr={}", stderr_str(&out_json));
    let frames = parse_stdout_json(&out_json);
    assert_eq!(frames.as_array().unwrap().len(), 4);

    let out_txt = run_cli(&["audit", "inspect", "--log", &log_path.to_string_lossy()]);
    assert_eq!(exit_code(&out_txt), 0, "stderr={}", stderr_str(&out_txt));
    assert!(stdout_str(&out_txt).contains("seq=0"));
}

#[test]
fn audit_events_since_1h_and_filters() {
    let tmp = TempDirGuard::new("audit_ev");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let out = run_cli(&[
        "audit",
        "events",
        "--log",
        &log_path.to_string_lossy(),
        "--since",
        "1h",
        "--json",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let frames = parse_stdout_json(&out);
    assert_eq!(frames.as_array().unwrap().len(), 4);

    let out_deny = run_cli(&[
        "audit",
        "events",
        "--log",
        &log_path.to_string_lossy(),
        "--decision",
        "deny",
        "--json",
    ]);
    assert_eq!(exit_code(&out_deny), 0, "stderr={}", stderr_str(&out_deny));
    let deny_frames = parse_stdout_json(&out_deny);
    assert_eq!(deny_frames.as_array().unwrap().len(), 1);
}

#[test]
fn audit_stats_json_reports_counts_and_merkle_root() {
    let tmp = TempDirGuard::new("audit_stats");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let out = run_cli(&[
        "audit",
        "stats",
        "--log",
        &log_path.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["total_frames"], 4);
    assert_eq!(v["frozen"], false);
    assert_eq!(v["merkle_root_hex"].as_str().unwrap().len(), 64);
}

#[test]
fn audit_export_json_jsonl_and_csv_with_event_filter() {
    let tmp = TempDirGuard::new("audit_exp");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let out_json = run_cli(&[
        "audit",
        "export",
        "--log",
        &log_path.to_string_lossy(),
        "--format",
        "json",
        "--event",
        "exec",
    ]);
    assert_eq!(exit_code(&out_json), 0, "stderr={}", stderr_str(&out_json));
    let arr = parse_stdout_json(&out_json);
    assert_eq!(arr.as_array().unwrap().len(), 1);

    let out_jsonl = run_cli(&[
        "audit",
        "export",
        "--log",
        &log_path.to_string_lossy(),
        "--format",
        "jsonl",
    ]);
    assert_eq!(
        exit_code(&out_jsonl),
        0,
        "stderr={}",
        stderr_str(&out_jsonl)
    );
    let jsonl_text = stdout_str(&out_jsonl);
    let lines: Vec<&str> = jsonl_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), 4);

    let out_csv = run_cli(&[
        "audit",
        "export",
        "--log",
        &log_path.to_string_lossy(),
        "--format",
        "csv",
        "--event",
        "fs_read",
    ]);
    assert_eq!(exit_code(&out_csv), 0, "stderr={}", stderr_str(&out_csv));
    let csv_text = stdout_str(&out_csv);
    assert!(csv_text.contains("fs_read"), "csv={csv_text}");
    assert!(csv_text.lines().count() >= 2);
}

#[test]
fn audit_proof_index_0_verifies_and_oob_fails() {
    let tmp = TempDirGuard::new("audit_proof");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let ok = run_cli(&[
        "audit",
        "proof",
        "--log",
        &log_path.to_string_lossy(),
        "--index",
        "0",
        "--json",
    ]);
    assert_eq!(exit_code(&ok), 0, "stderr={}", stderr_str(&ok));
    let v = parse_stdout_json(&ok);
    assert_eq!(v["leaf_index"], 0);
    assert_eq!(v["tree_size"], 4);

    let oob = run_cli(&[
        "audit",
        "proof",
        "--log",
        &log_path.to_string_lossy(),
        "--index",
        "99",
    ]);
    assert_eq!(exit_code(&oob), 1);
}

#[test]
fn audit_tail_lines_since_no_color() {
    let tmp = TempDirGuard::new("audit_tail");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let out = run_cli(&[
        "audit",
        "tail",
        "--log",
        &log_path.to_string_lossy(),
        "--lines",
        "5",
        "--since",
        "1h",
        "--no-color",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let text = stdout_str(&out);
    assert!(!text.trim().is_empty());
    assert!(!text.contains("\x1b["));
}

#[test]
fn panic_freeze_marks_log_frozen_in_audit_verify_json() {
    let tmp = TempDirGuard::new("panic_drill");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let panic_out = run_cli(&[
        "panic",
        "--log",
        &log_path.to_string_lossy(),
        "--reason",
        "drill",
        "--json",
    ]);
    assert_eq!(
        exit_code(&panic_out),
        0,
        "stderr={}",
        stderr_str(&panic_out)
    );
    let pv = parse_stdout_json(&panic_out);
    assert_eq!(pv["frozen"], true);
    assert_eq!(pv["reason"], "drill");

    let verify_out = run_cli(&[
        "audit",
        "verify",
        "--log",
        &log_path.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(
        exit_code(&verify_out),
        0,
        "stderr={}",
        stderr_str(&verify_out)
    );
    let vv = parse_stdout_json(&verify_out);
    assert_eq!(vv["valid"], true);
    assert_eq!(vv["frozen"], true);
}

#[test]
fn control_file_firewall_rejects_policy_inside_workspace_write_exit_1() {
    let tmp = TempDirGuard::new("cf_reject");
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    let inside_policy = write_policy(
        &ws,
        "wardline.toml",
        r#"version = 1
name = "inside-ws"
[execution]
isolation = "L0"
deny_lolbins = true
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#,
    );

    let out = run_cli(&[
        "run",
        "--policy",
        &inside_policy.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--dry-run",
        WARDLINE_BIN,
    ]);
    assert_eq!(exit_code(&out), 1);
    assert!(stderr_str(&out).contains("--allow-workspace-control-files"));
}

#[test]
fn control_file_firewall_allows_override_flag_on_dry_run() {
    let tmp = TempDirGuard::new("cf_override");
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    let inside_policy = write_policy(
        &ws,
        "wardline.toml",
        r#"version = 1
name = "inside-ws-override"
[execution]
isolation = "L0"
deny_lolbins = true
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#,
    );

    let out = run_cli(&[
        "run",
        "--policy",
        &inside_policy.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--allow-workspace-control-files",
        "--dry-run",
        WARDLINE_BIN,
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
}

#[test]
fn run_dry_run_denies_lolbin_with_exit_2_and_allows_native_binary_with_exit_0() {
    let tmp = TempDirGuard::new("run_dry");
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    let pol = write_policy(tmp.path(), "outside.toml", minimal_eval_policy_toml());

    let deny_out = run_cli(&[
        "run",
        "--policy",
        &pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--dry-run",
        "--json",
        "powershell.exe",
    ]);
    assert_eq!(exit_code(&deny_out), 2);
    let deny_v = parse_stdout_json(&deny_out);
    assert_eq!(deny_v["decision"]["decision"], "deny");

    let allow_out = run_cli(&[
        "run",
        "--policy",
        &pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--dry-run",
        "--json",
        WARDLINE_BIN,
    ]);
    assert_eq!(
        exit_code(&allow_out),
        0,
        "stderr={}",
        stderr_str(&allow_out)
    );
    let allow_v = parse_stdout_json(&allow_out);
    assert_eq!(allow_v["decision"]["decision"], "allow");
}

#[test]
fn run_unisolated_without_unsafe_flag_exits_1() {
    let tmp = TempDirGuard::new("run_uniso");
    let pol = write_policy(tmp.path(), "outside.toml", minimal_eval_policy_toml());

    let out = run_cli(&[
        "run",
        "--policy",
        &pol.to_string_lossy(),
        "--isolation",
        "unisolated",
        "--dry-run",
        WARDLINE_BIN,
    ]);
    assert_eq!(exit_code(&out), 1);
    assert!(stderr_str(&out).contains("--unsafe-no-isolation"));
}

#[test]
fn approve_list_sweep_watch_and_snapshot_roundtrip() {
    let tmp = TempDirGuard::new("approve_rt");
    let state_dir = tmp.path().join("state");
    let snap_path = tmp.path().join("approvals_snapshot.json");

    let list_out = run_cli(&[
        "approve",
        "list",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&list_out), 0, "stderr={}", stderr_str(&list_out));
    assert!(parse_stdout_json(&list_out).as_array().unwrap().is_empty());

    let sweep_out = run_cli(&[
        "approve",
        "sweep",
        "--state-dir",
        &state_dir.to_string_lossy(),
    ]);
    assert_eq!(
        exit_code(&sweep_out),
        0,
        "stderr={}",
        stderr_str(&sweep_out)
    );

    let watch_out = run_cli(&[
        "approve",
        "watch",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--max-polls",
        "1",
        "--interval-ms",
        "50",
        "--json",
    ]);
    assert_eq!(
        exit_code(&watch_out),
        0,
        "stderr={}",
        stderr_str(&watch_out)
    );

    let snap_out = run_cli(&[
        "approve",
        "snapshot",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--out",
        &snap_path.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&snap_out), 0, "stderr={}", stderr_str(&snap_out));
    assert!(snap_path.is_file());
    let snap_val: Value = serde_json::from_str(&fs::read_to_string(&snap_path).unwrap()).unwrap();
    assert!(snap_val.is_array() || snap_val.is_object());
}

#[test]
fn approve_grant_and_deny_pending_tickets_via_cli() {
    let tmp = TempDirGuard::new("approve_gd");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let db_path = state_dir.join("approvals.redb");

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_750_000_000);
    let (t1_id, t2_id) = {
        let store = ApprovalStore::open(&db_path).expect("open ApprovalStore");
        let t1 = store
            .submit_request([0x11u8; 32], "fs_write:a.txt", "write a", now, 600)
            .expect("ticket 1");
        let t2 = store
            .submit_request([0x22u8; 32], "fs_write:b.txt", "write b", now, 600)
            .expect("ticket 2");
        (t1.ticket_id, t2.ticket_id)
    };

    let grant = run_cli(&[
        "approve",
        "grant",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--ticket",
        &t1_id.to_string(),
        "--approver",
        "qa-operator",
    ]);
    assert_eq!(exit_code(&grant), 0, "stderr={}", stderr_str(&grant));
    assert!(stdout_str(&grant).contains("approved ticket="));

    let deny = run_cli(&[
        "approve",
        "deny",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--ticket",
        &t2_id.to_string(),
        "--approver",
        "qa-operator",
    ]);
    assert_eq!(exit_code(&deny), 0, "stderr={}", stderr_str(&deny));
    assert!(stdout_str(&deny).contains("denied ticket="));
}

#[test]
fn mcp_servers_register_list_and_check_allow_and_deny() {
    let tmp = TempDirGuard::new("mcp_srv");
    let reg_path = tmp.path().join("servers.json");
    let pol = write_policy(tmp.path(), "mcp.toml", minimal_eval_policy_toml());

    let reg_ok = run_cli(&[
        "mcp",
        "servers",
        "register",
        "--name",
        "safe-local",
        "--registry",
        &reg_path.to_string_lossy(),
        "--isolation",
        "l0",
        "--allow-tool",
        "wardline_fs_read",
        "--",
        WARDLINE_BIN,
    ]);
    assert_eq!(exit_code(&reg_ok), 0, "stderr={}", stderr_str(&reg_ok));

    let reg_bad = run_cli(&[
        "mcp",
        "servers",
        "register",
        "--name",
        "bad-lolbin",
        "--registry",
        &reg_path.to_string_lossy(),
        "--isolation",
        "l0",
        "--",
        "powershell.exe",
        "-Command",
        "whoami",
    ]);
    assert_eq!(exit_code(&reg_bad), 0, "stderr={}", stderr_str(&reg_bad));

    let list_out = run_cli(&[
        "mcp",
        "servers",
        "list",
        "--registry",
        &reg_path.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&list_out), 0, "stderr={}", stderr_str(&list_out));
    let list_v = parse_stdout_json(&list_out);
    assert!(list_v["servers"]["safe-local"].is_object());
    assert!(list_v["servers"]["bad-lolbin"].is_object());

    let chk_ok = run_cli(&[
        "mcp",
        "servers",
        "check",
        "--name",
        "safe-local",
        "--registry",
        &reg_path.to_string_lossy(),
        "--policy",
        &pol.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&chk_ok), 0, "stderr={}", stderr_str(&chk_ok));
    let chk_ok_v = parse_stdout_json(&chk_ok);
    assert_eq!(chk_ok_v[0]["ok"], true);

    let chk_bad = run_cli(&[
        "mcp",
        "servers",
        "check",
        "--name",
        "bad-lolbin",
        "--registry",
        &reg_path.to_string_lossy(),
        "--policy",
        &pol.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&chk_bad), 2);
    let chk_bad_v = parse_stdout_json(&chk_bad);
    assert_eq!(chk_bad_v[0]["ok"], false);
    assert_eq!(chk_bad_v[0]["policy_allowed"], false);
}

#[test]
fn image_sign_and_verify_cli_roundtrip_and_tamper_detection() {
    let tmp = TempDirGuard::new("img_cli");
    let img_dir = tmp.path().join("golden");
    fs::create_dir_all(&img_dir).unwrap();
    fs::write(img_dir.join("vmlinux"), b"kernel-image-v2").unwrap();
    fs::write(img_dir.join("rootfs.img"), b"rootfs-image-v2").unwrap();

    let seed_file = tmp.path().join("img.seed");
    let kg = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &seed_file.to_string_lossy(),
        "--json",
    ]));
    let pk = kg["public_key_hex"].as_str().unwrap();

    let sign = run_cli(&[
        "image",
        "sign",
        "--dir",
        &img_dir.to_string_lossy(),
        "--arch",
        "x64",
        "--kernel",
        "vmlinux",
        "--rootfs",
        "rootfs.img",
        "--seed-file",
        &seed_file.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&sign), 0, "stderr={}", stderr_str(&sign));

    let verify = run_cli(&[
        "image",
        "verify",
        "--dir",
        &img_dir.to_string_lossy(),
        "--pubkey",
        pk,
        "--json",
    ]);
    assert_eq!(exit_code(&verify), 0, "stderr={}", stderr_str(&verify));

    fs::write(img_dir.join("rootfs.img"), b"rootfs-tampered").unwrap();
    let verify_bad = run_cli(&[
        "image",
        "verify",
        "--dir",
        &img_dir.to_string_lossy(),
        "--pubkey",
        pk,
    ]);
    assert_eq!(exit_code(&verify_bad), 1);
}

#[test]
fn run_learn_mode_writes_policy_diff_on_dry_run() {
    let tmp = TempDirGuard::new("run_learn");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let pol = write_policy(tmp.path(), "outside.toml", minimal_eval_policy_toml());
    let learn_out = tmp.path().join("learned.toml");

    let out = run_cli(&[
        "run",
        "--policy",
        &pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--dry-run",
        "--learn",
        "--learn-out",
        &learn_out.to_string_lossy(),
        WARDLINE_BIN,
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    assert!(learn_out.is_file());
    let text = fs::read_to_string(&learn_out).unwrap();
    assert!(!text.trim().is_empty());
}

#[test]
fn policy_generate_stdout_without_out_flag_emits_valid_toml() {
    let out = run_cli(&["policy", "generate", "--profile", "strict"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let txt = stdout_str(&out);
    assert!(txt.contains("version = 1"));
    assert!(txt.contains("name = \"wardline-strict\""));
}

#[test]
fn audit_export_invalid_format_exits_1() {
    let tmp = TempDirGuard::new("audit_badfmt");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let out = run_cli(&[
        "audit",
        "export",
        "--log",
        &log_path.to_string_lossy(),
        "--format",
        "xml",
    ]);
    assert_eq!(exit_code(&out), 1);
}

#[test]
fn audit_verify_tampered_log_exits_1() {
    let tmp = TempDirGuard::new("audit_tamp");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let mut raw = fs::read(&log_path).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0xFF;
    fs::write(&log_path, &raw).unwrap();

    let out = run_cli(&["audit", "verify", "--log", &log_path.to_string_lossy()]);
    assert_eq!(exit_code(&out), 1);
}

#[test]
fn policy_eval_exec_rejects_argv_wrapper_env_s() {
    let tmp = TempDirGuard::new("eval_wrap");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let pol = write_policy(tmp.path(), "outside.toml", minimal_eval_policy_toml());

    let out = run_cli(&[
        "run",
        "--policy",
        &pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--dry-run",
        "--json",
        "env",
        "-S",
        "id",
    ]);
    assert_eq!(exit_code(&out), 2);
    let v = parse_stdout_json(&out);
    assert_eq!(v["decision"]["decision"], "deny");
    assert_eq!(v["matched_rule"], "argv_shield.wrapper");
}

#[test]
fn check_net_text_mode_prints_remediation_on_deny() {
    let tmp = TempDirGuard::new("check_net_txt");
    let pol = write_policy(tmp.path(), "p.toml", minimal_eval_policy_toml());

    let out = run_cli(&[
        "check-net",
        "--policy",
        &pol.to_string_lossy(),
        "https://evil.example.com/exfil",
    ]);
    assert_eq!(exit_code(&out), 2);
    let text = stdout_str(&out);
    assert!(text.contains("decision=Deny"), "stdout={text}");
}

#[test]
fn vault_list_text_mode_handles_empty_and_populated_store() {
    let tmp = TempDirGuard::new("vault_txt");
    let state_dir = tmp.path().join("state");

    let empty = run_cli(&["vault", "list", "--state-dir", &state_dir.to_string_lossy()]);
    assert_eq!(exit_code(&empty), 0, "stderr={}", stderr_str(&empty));
    assert!(stdout_str(&empty).contains("no vault grants stored"));

    let set = run_cli_with_env(
        &[
            "vault",
            "set",
            "--state-dir",
            &state_dir.to_string_lossy(),
            "--grant-id",
            "stripe_api",
            "--host",
            "api.stripe.com",
            "--secret-env",
            "WARDLINE_STRIPE_TEST",
        ],
        &[("WARDLINE_STRIPE_TEST", "rk_test_0001")],
    );
    assert_eq!(exit_code(&set), 0, "stderr={}", stderr_str(&set));

    let pop = run_cli(&["vault", "list", "--state-dir", &state_dir.to_string_lossy()]);
    assert_eq!(exit_code(&pop), 0, "stderr={}", stderr_str(&pop));
    assert!(stdout_str(&pop).contains("stripe_api"));
}

#[test]
fn audit_export_to_output_file_writes_csv() {
    let tmp = TempDirGuard::new("audit_exp_file");
    let log_path = tmp.path().join("audit.wlog");
    let out_csv = tmp.path().join("export.csv");
    seed_sample_wal(&log_path, None);

    let out = run_cli(&[
        "audit",
        "export",
        "--log",
        &log_path.to_string_lossy(),
        "--format",
        "csv",
        "--out",
        &out_csv.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    assert!(out_csv.is_file());
    let contents = fs::read_to_string(&out_csv).unwrap();
    assert!(contents.lines().count() >= 5);
}

#[test]
fn control_file_firewall_rejects_cert_inside_workspace_write_exit_1() {
    let tmp = TempDirGuard::new("cf_cert");
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    let pol = write_policy(
        tmp.path(),
        "outside.toml",
        r#"version = 1
name = "cert-fw"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#,
    );
    let inside_cert = ws.join("cert.json");
    fs::write(&inside_cert, "{}").unwrap();

    let out = run_cli(&[
        "run",
        "--policy",
        &pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--cert",
        &inside_cert.to_string_lossy(),
        "--dry-run",
        WARDLINE_BIN,
    ]);
    assert_eq!(exit_code(&out), 1);
    assert!(stderr_str(&out).contains("refusing to load cert"));
}

#[test]
fn exit_codes_aligned_denied_2_approval_3_and_error_1() {
    let tmp = TempDirGuard::new("exit_align");
    let pol = write_policy(tmp.path(), "p.toml", minimal_eval_policy_toml());

    let denied = run_cli(&[
        "check-net",
        "--policy",
        &pol.to_string_lossy(),
        "--json",
        "http://169.254.169.254/latest/meta-data/",
    ]);
    assert_eq!(exit_code(&denied), 2);

    let approval = run_cli(&[
        "check-net",
        "--policy",
        &pol.to_string_lossy(),
        "--method",
        "post",
        "--json",
        "https://api.github.com/repos/org/r",
    ]);
    assert_eq!(exit_code(&approval), 3);
    let approval_v = parse_stdout_json(&approval);
    assert_eq!(
        approval_v["explanation"]["decision"]["decision"],
        "require_approval"
    );

    let bad_cfg = write_policy(tmp.path(), "invalid.toml", "version = 999\n");
    let err_out = run_cli(&["policy", "validate", &bad_cfg.to_string_lossy()]);
    assert_eq!(exit_code(&err_out), 1);
}

#[test]
fn run_propagates_nonzero_child_exit_code_and_timeout_nonzero() {
    let tmp = TempDirGuard::new("run_m6");
    let ws = tmp.path().join("ws");
    let state_dir = tmp.path().join("state");
    let child_state = tmp.path().join("child_state");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&child_state).unwrap();

    let bin_dir = Path::new(WARDLINE_BIN)
        .parent()
        .expect("WARDLINE_BIN parent")
        .to_string_lossy()
        .replace('\\', "\\\\");
    let run_pol = write_policy(
        tmp.path(),
        "run_l0.toml",
        &format!(
            r#"version = 1
name = "run-m6-eval"
[architecture]
mode = "strict_native"
[execution]
isolation = "L0"
deny_scripts = true
deny_lolbins = true
allow_workspace_binaries = true
acg = false
cet_shadow_stack = false
timeout_ms = 5000
max_memory_mb = 512
max_processes = 16
cpu_rate_percent = 80
[filesystem]
workspace_read = [".", "{bin_dir}"]
workspace_write = ["./out"]
[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]
[approvals]
require_on_network_post = true
"#
        ),
    );

    // Child exits 0 -> wardline run exits 0
    let ok_out = run_cli(&[
        "run",
        "--policy",
        &run_pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--isolation",
        "l0",
        "--json",
        WARDLINE_BIN,
        "--version",
    ]);
    assert_eq!(exit_code(&ok_out), 0, "stderr={}", stderr_str(&ok_out));
    let ok_v = parse_stdout_json(&ok_out);
    assert_eq!(ok_v["exit_code"], 0);
    assert_eq!(ok_v["timed_out"], false);

    // Child exits 2 (clap invalid flag, zero FS dependency across all OSes) -> wardline run propagates 2
    let nz_out = run_cli(&[
        "run",
        "--policy",
        &run_pol.to_string_lossy(),
        "--base-dir",
        &ws.to_string_lossy(),
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--isolation",
        "l0",
        "--json",
        WARDLINE_BIN,
        "--definitely-not-a-valid-flag",
    ]);
    assert_eq!(
        exit_code(&nz_out),
        2,
        "stdout={} stderr={}",
        stdout_str(&nz_out),
        stderr_str(&nz_out)
    );
    let nz_v = parse_stdout_json(&nz_out);
    assert_eq!(nz_v["exit_code"], 2);

    // Child exceeds timeout_ms -> wardline run reports timed_out=true and exits non-zero
    let timeout_pol = write_policy(
        tmp.path(),
        "timeout_l0.toml",
        &format!(
            r#"version = 1
name = "run-m6-timeout"
[architecture]
mode = "strict_native"
[execution]
isolation = "L0"
deny_scripts = true
deny_lolbins = true
allow_workspace_binaries = true
acg = false
cet_shadow_stack = false
timeout_ms = 1000
max_memory_mb = 512
max_processes = 16
cpu_rate_percent = 80
[filesystem]
workspace_read = [".", "{bin_dir}"]
workspace_write = ["./out"]
"#
        ),
    );
    #[cfg(windows)]
    let (sleep_bin, sleep_args): (String, Vec<&str>) = (
        r"C:\Windows\System32\waitfor.exe".into(),
        vec!["/T", "10", "wardlineNeverSignal99"],
    );
    #[cfg(not(windows))]
    let (sleep_bin, sleep_args): (String, Vec<&str>) = (
        if Path::new("/bin/sleep").exists() {
            "/bin/sleep".into()
        } else {
            "/usr/bin/sleep".into()
        },
        vec!["10"],
    );
    let mut to_cmd_args: Vec<String> = vec![
        "run".into(),
        "--policy".into(),
        timeout_pol.to_string_lossy().into_owned(),
        "--base-dir".into(),
        ws.to_string_lossy().into_owned(),
        "--state-dir".into(),
        state_dir.to_string_lossy().into_owned(),
        "--isolation".into(),
        "l0".into(),
        "--json".into(),
        sleep_bin,
    ];
    for a in sleep_args {
        to_cmd_args.push(a.into());
    }
    let to_arg_refs: Vec<&str> = to_cmd_args.iter().map(String::as_str).collect();
    let to_out = run_cli(&to_arg_refs);
    let to_code = exit_code(&to_out);
    assert_eq!(
        to_code,
        124,
        "timed-out child must exit 124; stdout={} stderr={}",
        stdout_str(&to_out),
        stderr_str(&to_out)
    );
    let to_v = parse_stdout_json(&to_out);
    assert_eq!(to_v["timed_out"], true, "payload={to_v}");
}

#[test]
fn cert_budget_methods_and_inline_net_scope_roundtrip() {
    let tmp = TempDirGuard::new("cert_bm");
    let root_seed = tmp.path().join("root.seed");
    let mid_seed = tmp.path().join("mid.seed");
    let leaf_seed = tmp.path().join("leaf.seed");
    let parent_cert = tmp.path().join("parent.json");
    let child_cert = tmp.path().join("child.json");
    let bad_budget_cert = tmp.path().join("bad_budget.json");
    let bad_method_cert = tmp.path().join("bad_method.json");

    let root_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &root_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let mid_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &mid_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let leaf_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &leaf_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();

    let issue = run_cli(&[
        "cert",
        "issue",
        "--seed-file",
        &root_seed.to_string_lossy(),
        "--holder-pubkey",
        &mid_pk,
        "--subject",
        "org/team-a",
        "--budget",
        "4096",
        "--methods",
        "GET",
        "--scope",
        "net:https://api.github.com/**",
        "--scope",
        "net:GET,HEAD:https://api.github.com/repos/**",
        "--out",
        &parent_cert.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&issue), 0, "stderr={}", stderr_str(&issue));

    let parent_insp = parse_stdout_json(&run_cli(&[
        "cert",
        "inspect",
        "--cert",
        &parent_cert.to_string_lossy(),
        "--json",
    ]));
    assert_eq!(parent_insp["nodes"][0]["claim"]["budget_bytes"], 4096);
    assert_eq!(
        parent_insp["nodes"][0]["claim"]["scopes"][0]["host_pattern"],
        "api.github.com"
    );
    assert_eq!(
        parent_insp["nodes"][0]["claim"]["scopes"][0]["path_prefix"],
        "/"
    );
    assert_eq!(
        parent_insp["nodes"][0]["claim"]["scopes"][0]["methods"],
        serde_json::json!(["GET"])
    );
    assert_eq!(
        parent_insp["nodes"][0]["claim"]["scopes"][1]["path_prefix"],
        "/repos"
    );
    assert_eq!(
        parent_insp["nodes"][0]["claim"]["scopes"][1]["methods"],
        serde_json::json!(["GET", "HEAD"])
    );

    let deleg = run_cli(&[
        "cert",
        "delegate",
        "--seed-file",
        &mid_seed.to_string_lossy(),
        "--parent",
        &parent_cert.to_string_lossy(),
        "--holder-pubkey",
        &leaf_pk,
        "--subject",
        "org/team-a/worker-1",
        "--budget",
        "2048",
        "--scope",
        "net:GET,HEAD:https://api.github.com/repos/**",
        "--out",
        &child_cert.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&deleg), 0, "stderr={}", stderr_str(&deleg));

    let ver = run_cli(&[
        "cert",
        "verify",
        "--root-pubkey",
        &root_pk,
        "--cert",
        &child_cert.to_string_lossy(),
        "--state-dir",
        &tmp.path().join("state").to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&ver), 0, "stderr={}", stderr_str(&ver));
    let ver_v = parse_stdout_json(&ver);
    assert_eq!(ver_v["budget_bytes"], 2048);

    // Budget widening must fail attenuation
    let bad_budget = run_cli(&[
        "cert",
        "delegate",
        "--seed-file",
        &mid_seed.to_string_lossy(),
        "--parent",
        &parent_cert.to_string_lossy(),
        "--holder-pubkey",
        &leaf_pk,
        "--subject",
        "org/team-a/greedy",
        "--budget",
        "8192",
        "--scope",
        "net:GET:https://api.github.com/repos/**",
        "--out",
        &bad_budget_cert.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&bad_budget), 1);

    // Method widening (POST not in parent GET/HEAD) must fail attenuation
    let bad_method = run_cli(&[
        "cert",
        "delegate",
        "--seed-file",
        &mid_seed.to_string_lossy(),
        "--parent",
        &parent_cert.to_string_lossy(),
        "--holder-pubkey",
        &leaf_pk,
        "--subject",
        "org/team-a/poster",
        "--budget",
        "1024",
        "--scope",
        "net:POST:https://api.github.com/repos/**",
        "--out",
        &bad_method_cert.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&bad_method), 1);
}

#[test]
fn cert_revoke_prefix_lists_in_json_and_blocks_matching_subjects_only() {
    let tmp = TempDirGuard::new("cert_rev_prefix");
    let root_seed = tmp.path().join("root.seed");
    let holder_seed = tmp.path().join("holder.seed");
    let team_a_cert = tmp.path().join("team_a.json");
    let team_a2_cert = tmp.path().join("team_a2.json");
    let state_dir = tmp.path().join("state");
    let rev_file = tmp.path().join("revocations.json");

    let root_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &root_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let holder_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &holder_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        exit_code(&run_cli(&[
            "cert",
            "issue",
            "--seed-file",
            &root_seed.to_string_lossy(),
            "--holder-pubkey",
            &holder_pk,
            "--subject",
            "org/team-a/worker-1",
            "--scope",
            "fs-read:.",
            "--out",
            &team_a_cert.to_string_lossy(),
        ])),
        0
    );
    assert_eq!(
        exit_code(&run_cli(&[
            "cert",
            "issue",
            "--seed-file",
            &root_seed.to_string_lossy(),
            "--holder-pubkey",
            &holder_pk,
            "--subject",
            "org/team-a2/worker-1",
            "--scope",
            "fs-read:.",
            "--out",
            &team_a2_cert.to_string_lossy(),
        ])),
        0
    );

    // Revoking with neither --cert-id nor --prefix fails cleanly with exit 1
    let missing = run_cli(&[
        "cert",
        "revoke",
        "--state-dir",
        &state_dir.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&missing), 1);

    let rev = run_cli(&[
        "cert",
        "revoke",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--revocation-file",
        &rev_file.to_string_lossy(),
        "--prefix",
        "org/team-a",
        "--reason",
        "team-a offboarded",
    ]);
    assert_eq!(exit_code(&rev), 0, "stderr={}", stderr_str(&rev));

    let list_out = run_cli(&[
        "cert",
        "list",
        "--state-dir",
        &state_dir.to_string_lossy(),
        "--revocation-file",
        &rev_file.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&list_out), 0, "stderr={}", stderr_str(&list_out));
    let list_v = parse_stdout_json(&list_out);
    let prefixes = list_v["revoked_prefixes"].as_array().unwrap();
    assert!(
        prefixes
            .iter()
            .any(|p| p["prefix"] == "org/team-a" && p["reason"] == "team-a offboarded"),
        "revoked_prefixes missing org/team-a: {list_v}"
    );
    assert!(
        list_v["revocation_list"]["revoked_prefixes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "org/team-a"),
        "revocation_list missing org/team-a: {list_v}"
    );

    let ver_revoked = run_cli(&[
        "cert",
        "verify",
        "--root-pubkey",
        &root_pk,
        "--cert",
        &team_a_cert.to_string_lossy(),
        "--state-dir",
        &state_dir.to_string_lossy(),
    ]);
    assert_eq!(exit_code(&ver_revoked), 1);

    let ver_sibling = run_cli(&[
        "cert",
        "verify",
        "--root-pubkey",
        &root_pk,
        "--cert",
        &team_a2_cert.to_string_lossy(),
        "--state-dir",
        &state_dir.to_string_lossy(),
    ]);
    assert_eq!(
        exit_code(&ver_sibling),
        0,
        "stderr={}",
        stderr_str(&ver_sibling)
    );
}

#[test]
fn audit_events_and_export_filter_by_rule_and_cert() {
    let tmp = TempDirGuard::new("audit_rc");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let by_rule = run_cli(&[
        "audit",
        "events",
        "--log",
        &log_path.to_string_lossy(),
        "--rule",
        "execution.deny_lolbins",
        "--json",
    ]);
    assert_eq!(exit_code(&by_rule), 0, "stderr={}", stderr_str(&by_rule));
    let rule_frames = parse_stdout_json(&by_rule);
    assert_eq!(rule_frames.as_array().unwrap().len(), 1);

    let by_cert = run_cli(&[
        "audit",
        "events",
        "--log",
        &log_path.to_string_lossy(),
        "--cert",
        "00000000-0000-0000-0000-000000000001",
        "--json",
    ]);
    assert_eq!(exit_code(&by_cert), 0, "stderr={}", stderr_str(&by_cert));
    let cert_frames = parse_stdout_json(&by_cert);
    assert_eq!(cert_frames.as_array().unwrap().len(), 1);

    let exp = run_cli(&[
        "audit",
        "export",
        "--log",
        &log_path.to_string_lossy(),
        "--format",
        "csv",
        "--rule",
        "filesystem.workspace_read",
        "--cert",
        "00000000-0000-0000-0000-000000000001",
    ]);
    assert_eq!(exit_code(&exp), 0, "stderr={}", stderr_str(&exp));
    let csv_text = stdout_str(&exp);
    assert_eq!(csv_text.lines().count(), 2, "csv={csv_text}");
    assert!(csv_text.contains("filesystem.workspace_read"));
    assert!(csv_text.contains("00000000-0000-0000-0000-000000000001"));
}

#[test]
fn doctor_json_includes_extended_sandbox_probes() {
    let out = run_cli(&["doctor", "--json"]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert!(v.get("l2_available").is_some_and(Value::is_boolean), "{v}");
    assert!(v.get("kvm_available").is_some_and(Value::is_boolean), "{v}");
    assert!(v.get("runsc_path").is_some(), "{v}");
    assert!(v.get("runsc_version").is_some(), "{v}");
    assert!(v.get("firecracker_path").is_some(), "{v}");
    assert!(v.get("firecracker_version").is_some(), "{v}");
    assert!(v.get("seccomp_bpf").is_some_and(Value::is_boolean), "{v}");
    assert!(v.get("userns_pidns").is_some_and(Value::is_boolean), "{v}");
    assert!(v.get("landlock_abi").is_some_and(Value::is_u64), "{v}");
    assert!(v.get("cgroup_v2").is_some_and(Value::is_boolean), "{v}");
    assert!(v.get("hcs_available").is_some_and(Value::is_boolean), "{v}");
    assert!(v.get("macos_vz").is_some_and(Value::is_boolean), "{v}");
    assert!(v.get("freebsd_bhyve").is_some_and(Value::is_boolean), "{v}");

    let txt_out = run_cli(&["doctor"]);
    assert_eq!(exit_code(&txt_out), 0, "stderr={}", stderr_str(&txt_out));
    let txt = stdout_str(&txt_out);
    assert!(txt.contains("sandbox_probes"), "stdout={txt}");
    assert!(txt.contains("firecracker_version="), "stdout={txt}");
    assert!(txt.contains("seccomp_bpf="), "stdout={txt}");
    assert!(txt.contains("userns_pidns="), "stdout={txt}");
}

#[cfg(unix)]
#[test]
fn keygen_seed_files_are_created_with_0600_mode() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDirGuard::new("keygen_0600");
    let cert_seed = tmp.path().join("cert.seed");
    let mid_seed = tmp.path().join("mid.seed");
    let leaf_seed = tmp.path().join("leaf.seed");
    let audit_seed = tmp.path().join("audit.seed");
    let parent_cert = tmp.path().join("parent.cert.json");
    let child_cert = tmp.path().join("child.cert.json");

    let cert_out = run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &cert_seed.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&cert_out), 0, "stderr={}", stderr_str(&cert_out));
    let cert_mode = fs::symlink_metadata(&cert_seed)
        .expect("cert seed metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(cert_mode, 0o600, "cert seed mode must be 0600");

    let mid_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &mid_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let leaf_pk = parse_stdout_json(&run_cli(&[
        "cert",
        "keygen",
        "--out-seed",
        &leaf_seed.to_string_lossy(),
        "--json",
    ]))["public_key_hex"]
        .as_str()
        .unwrap()
        .to_string();

    let issue_out = run_cli(&[
        "cert",
        "issue",
        "--seed-file",
        &cert_seed.to_string_lossy(),
        "--holder-pubkey",
        &mid_pk,
        "--subject",
        "root-agent",
        "--depth",
        "2",
        "--scope",
        "fs-read:.",
        "--out",
        &parent_cert.to_string_lossy(),
    ]);
    assert_eq!(
        exit_code(&issue_out),
        0,
        "stderr={}",
        stderr_str(&issue_out)
    );
    let issued_mode = fs::symlink_metadata(&parent_cert)
        .expect("issued cert metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(issued_mode, 0o600, "issued cert mode must be 0600");

    let deleg_out = run_cli(&[
        "cert",
        "delegate",
        "--seed-file",
        &mid_seed.to_string_lossy(),
        "--parent",
        &parent_cert.to_string_lossy(),
        "--holder-pubkey",
        &leaf_pk,
        "--subject",
        "child-agent",
        "--scope",
        "fs-read:.",
        "--out",
        &child_cert.to_string_lossy(),
    ]);
    assert_eq!(
        exit_code(&deleg_out),
        0,
        "stderr={}",
        stderr_str(&deleg_out)
    );
    let delegated_mode = fs::symlink_metadata(&child_cert)
        .expect("delegated cert metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(delegated_mode, 0o600, "delegated cert mode must be 0600");

    let audit_out = run_cli(&[
        "audit",
        "keygen",
        "--out-seed",
        &audit_seed.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(
        exit_code(&audit_out),
        0,
        "stderr={}",
        stderr_str(&audit_out)
    );
    let audit_mode = fs::symlink_metadata(&audit_seed)
        .expect("audit seed metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(audit_mode, 0o600, "audit seed mode must be 0600");
}

#[test]
fn audit_verify_checkpoint_pubkey_fails_closed_without_sibling_and_passes_with_sibling() {
    let tmp = TempDirGuard::new("audit_cp_disc");
    let log_path = tmp.path().join("audit.wlog");

    let kg = parse_stdout_json(&run_cli(&["audit", "keygen", "--json"]));
    let seed_hex = kg["seed_hex"].as_str().unwrap().to_string();
    let pub_hex = kg["public_key_hex"].as_str().unwrap().to_string();

    seed_sample_wal(&log_path, None);

    // Without any sibling checkpoint file, --checkpoint-pubkey MUST fail closed (exit 1).
    let fail_missing = run_cli(&[
        "audit",
        "verify",
        "--log",
        &log_path.to_string_lossy(),
        "--checkpoint-pubkey",
        &pub_hex,
    ]);
    assert_eq!(
        exit_code(&fail_missing),
        1,
        "expected fail-closed exit 1 without sibling checkpoint; stdout={} stderr={}",
        stdout_str(&fail_missing),
        stderr_str(&fail_missing)
    );
    assert!(
        stderr_str(&fail_missing).contains("checkpoint"),
        "stderr={}",
        stderr_str(&fail_missing)
    );

    // Create a signed sibling checkpoint with --json output.
    let cp_out = run_cli(&[
        "audit",
        "checkpoint",
        "--log",
        &log_path.to_string_lossy(),
        "--seal-key",
        &seed_hex,
        "--json",
    ]);
    assert_eq!(exit_code(&cp_out), 0, "stderr={}", stderr_str(&cp_out));
    let cp_v = parse_stdout_json(&cp_out);
    assert_eq!(cp_v["signed"], true);
    assert!(cp_v["checkpoint_file"]
        .as_str()
        .is_some_and(|p| Path::new(p).is_file()));

    // With a valid sibling checkpoint present, --checkpoint-pubkey (without --checkpoint) PASSES.
    let ok_discovered = run_cli(&[
        "audit",
        "verify",
        "--log",
        &log_path.to_string_lossy(),
        "--checkpoint-pubkey",
        &pub_hex,
        "--json",
    ]);
    assert_eq!(
        exit_code(&ok_discovered),
        0,
        "stderr={}",
        stderr_str(&ok_discovered)
    );
    let ok_v = parse_stdout_json(&ok_discovered);
    assert_eq!(ok_v["valid"], true);

    // Wrong checkpoint pubkey MUST fail closed (exit 1).
    let wrong_pk = "00".repeat(32);
    let fail_wrong = run_cli(&[
        "audit",
        "verify",
        "--log",
        &log_path.to_string_lossy(),
        "--checkpoint-pubkey",
        &wrong_pk,
    ]);
    assert_eq!(exit_code(&fail_wrong), 1);
}

#[test]
fn audit_checkpoint_json_emits_structured_output_without_seal_key() {
    let tmp = TempDirGuard::new("audit_cp_json");
    let log_path = tmp.path().join("audit.wlog");
    seed_sample_wal(&log_path, None);

    let out = run_cli(&[
        "audit",
        "checkpoint",
        "--log",
        &log_path.to_string_lossy(),
        "--out-dir",
        &tmp.path().to_string_lossy(),
        "--json",
    ]);
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let v = parse_stdout_json(&out);
    assert_eq!(v["signed"], false);
    assert_eq!(v["seq"], 4);
    assert_eq!(v["merkle_root_hex"].as_str().unwrap().len(), 64);
}

#[test]
fn check_net_dual_same_host_aliases_reports_exact_matching_alias() {
    let tmp = TempDirGuard::new("check_net_dual");
    let pol = write_policy(
        tmp.path(),
        "dual_alias.toml",
        r#"version = 1
name = "dual-alias"

[execution]
isolation = "L0"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "github_read"
host = "api.github.com"
methods = ["GET"]
paths = ["/repos/**"]

[[network.destinations]]
alias = "github_write"
host = "api.github.com"
methods = ["POST"]
paths = ["/issues/**"]

[approvals]
require_on_network_post = false
"#,
    );

    let read_out = run_cli(&[
        "check-net",
        "--policy",
        &pol.to_string_lossy(),
        "--method",
        "get",
        "--json",
        "https://api.github.com/repos/org/r",
    ]);
    assert_eq!(exit_code(&read_out), 0, "stderr={}", stderr_str(&read_out));
    let read_v = parse_stdout_json(&read_out);
    assert_eq!(read_v["matched_alias"], "github_read");

    let write_out = run_cli(&[
        "check-net",
        "--policy",
        &pol.to_string_lossy(),
        "--method",
        "post",
        "--json",
        "https://api.github.com/issues/42",
    ]);
    assert_eq!(
        exit_code(&write_out),
        0,
        "stderr={}",
        stderr_str(&write_out)
    );
    let write_v = parse_stdout_json(&write_out);
    assert_eq!(write_v["matched_alias"], "github_write");
}
