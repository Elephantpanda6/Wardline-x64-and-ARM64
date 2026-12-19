#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use uuid::Uuid;
use wardline_cert::CertAuthority;
use wardline_log::{verify_and_read_log_frames, AuditEvent, WalWriter, WAL_MAGIC};
use wardline_mcp::ToolPinStore;

const WARDLINE_BIN: &str = env!("CARGO_BIN_EXE_wardline");

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "wardline_cli_v11_e2e_{}_{}_{}",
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

fn synthetic_github_token() -> String {
    let mut tok = String::from("gh");
    tok.push_str("p_");
    let body = b"aB3cD4eF5gH6jK7mN8pQ9rS2tU4vW6xY8zA1";
    tok.push_str(std::str::from_utf8(body).expect("ascii"));
    tok
}

fn synthetic_aws_access_key() -> String {
    let mut key = String::from("AK");
    key.push_str("IA");
    key.push_str("7Q2W4E6R8T9Y3U5I");
    key
}

fn sample_strict_policy_toml() -> &'static str {
    r#"version = 1
name = "cli-v11-strict"

[execution]
isolation = "L1"
deny_lolbins = true
deny_scripts = true
allow_binaries = ["cargo"]

[filesystem]
workspace_read = ["."]
workspace_write = ["out"]

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/repos/**"]
"#
}

#[test]
fn scan_detects_synthetic_secrets_redacts_output_and_exits_2_on_fail_flag() {
    let tmp = TempDirGuard::new("scan");
    let dirty_ws = tmp.path().join("dirty");
    let clean_ws = tmp.path().join("clean");
    fs::create_dir_all(dirty_ws.join("src")).unwrap();
    fs::create_dir_all(clean_ws.join("src")).unwrap();

    let gh_tok = synthetic_github_token();
    let aws_key = synthetic_aws_access_key();

    fs::write(
        dirty_ws.join("src/lib.rs"),
        "pub fn greet() -> &'static str { \"hello wardline\" }\n",
    )
    .unwrap();
    fs::write(
        dirty_ws.join("config.env"),
        format!("GITHUB_TOKEN={gh_tok}\nAWS_ACCESS_KEY_ID={aws_key}\n"),
    )
    .unwrap();
    fs::write(
        clean_ws.join("src/main.rs"),
        "fn main() { println!(\"clean workspace\"); }\n",
    )
    .unwrap();

    let dirty_s = dirty_ws.to_string_lossy().into_owned();
    let clean_s = clean_ws.to_string_lossy().into_owned();

    // JSON mode without --fail-on-findings exits 0 and reports both findings with zero raw secret leakage.
    let json_out = run_cli(&["scan", &dirty_s, "--json"]);
    assert_eq!(exit_code(&json_out), 0, "stderr={}", stderr_str(&json_out));
    let raw_json_stdout = stdout_str(&json_out);
    let raw_json_stderr = stderr_str(&json_out);
    assert!(
        !raw_json_stdout.contains(&gh_tok) && !raw_json_stderr.contains(&gh_tok),
        "raw synthetic GitHub token must never appear in scan JSON output"
    );
    assert!(
        !raw_json_stdout.contains(&aws_key) && !raw_json_stderr.contains(&aws_key),
        "raw synthetic AWS key must never appear in scan JSON output"
    );

    let report = parse_stdout_json(&json_out);
    let findings = report["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 2, "findings={findings:?}");
    let kinds: Vec<&str> = findings
        .iter()
        .filter_map(|f| f["finding"]["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"github_token"), "kinds={kinds:?}");
    assert!(kinds.contains(&"aws_access_key_id"), "kinds={kinds:?}");

    // Human-readable mode with --fail-on-findings exits with code 2 and never prints raw secrets.
    let fail_out = run_cli(&["scan", &dirty_s, "--fail-on-findings"]);
    assert_eq!(exit_code(&fail_out), 2, "stderr={}", stderr_str(&fail_out));
    let text_stdout = stdout_str(&fail_out);
    let text_stderr = stderr_str(&fail_out);
    assert!(text_stdout.contains("config.env"));
    assert!(text_stdout.contains("github_token"));
    assert!(!text_stdout.contains(&gh_tok) && !text_stderr.contains(&gh_tok));
    assert!(!text_stdout.contains(&aws_key) && !text_stderr.contains(&aws_key));

    // Clean directory exits 0 even with --fail-on-findings.
    let clean_out = run_cli(&["scan", &clean_s, "--fail-on-findings", "--json"]);
    assert_eq!(
        exit_code(&clean_out),
        0,
        "stderr={}",
        stderr_str(&clean_out)
    );
    let clean_report = parse_stdout_json(&clean_out);
    assert_eq!(
        clean_report["findings"]
            .as_array()
            .expect("clean findings")
            .len(),
        0
    );
}

#[test]
fn policy_test_passes_and_fails_in_text_and_json_modes() {
    let tmp = TempDirGuard::new("policy_test");
    let policy_path = tmp.path().join("policy.toml");
    let pass_suite = tmp.path().join("pass_suite.toml");
    let fail_suite = tmp.path().join("fail_suite.toml");

    fs::write(&policy_path, sample_strict_policy_toml()).unwrap();
    fs::write(
        &pass_suite,
        r#"name = "strict-pass-suite"

[[case]]
name = "allow-github-repos-get"
kind = "http"
method = "GET"
url = "https://api.github.com/repos/org/project"
expected = "allow"

[[case]]
name = "deny-lolbin-powershell"
kind = "exec"
executable = "powershell.exe"
args = ["-Command", "whoami"]
expected = "deny"

[[case]]
name = "deny-ssrf-metadata"
kind = "http"
method = "GET"
url = "http://169.254.169.254/latest/meta-data/"
expected = "deny"
"#,
    )
    .unwrap();

    fs::write(
        &fail_suite,
        r#"name = "strict-fail-suite"

[[case]]
name = "wrong-expectation-powershell-allow"
kind = "exec"
executable = "powershell.exe"
expected = "allow"
"#,
    )
    .unwrap();

    let pol_s = policy_path.to_string_lossy().into_owned();
    let pass_s = pass_suite.to_string_lossy().into_owned();
    let fail_s = fail_suite.to_string_lossy().into_owned();

    // Pass case (text mode)
    let pass_txt = run_cli(&["policy", "test", "--policy", &pol_s, "--suite", &pass_s]);
    assert_eq!(exit_code(&pass_txt), 0, "stderr={}", stderr_str(&pass_txt));
    assert!(stdout_str(&pass_txt).contains("result=PASS"));

    // Pass case (JSON mode)
    let pass_json = run_cli(&[
        "policy", "test", "--policy", &pol_s, "--suite", &pass_s, "--json",
    ]);
    assert_eq!(
        exit_code(&pass_json),
        0,
        "stderr={}",
        stderr_str(&pass_json)
    );
    let pass_val = parse_stdout_json(&pass_json);
    assert_eq!(pass_val["total"], 3);
    assert_eq!(pass_val["passed"], 3);
    assert_eq!(pass_val["failed"], 0);

    // Fail case (text mode -> non-zero)
    let fail_txt = run_cli(&["policy", "test", "--policy", &pol_s, "--suite", &fail_s]);
    assert_ne!(exit_code(&fail_txt), 0);
    assert!(stdout_str(&fail_txt).contains("result=FAIL"));

    // Fail case (JSON mode -> non-zero)
    let fail_json = run_cli(&[
        "policy", "test", "--policy", &pol_s, "--suite", &fail_s, "--json",
    ]);
    assert_ne!(exit_code(&fail_json), 0);
    let fail_val = parse_stdout_json(&fail_json);
    assert_eq!(fail_val["total"], 1);
    assert_eq!(fail_val["passed"], 0);
    assert_eq!(fail_val["failed"], 1);
}

#[test]
fn policy_sign_verify_sig_roundtrip_tamper_rejection_and_run_policy_pubkey_gate() {
    let tmp = TempDirGuard::new("policy_sig");
    let policy_dir = tmp.path().join("policies");
    let workspace_dir = tmp.path().join("workspace");
    fs::create_dir_all(&policy_dir).unwrap();
    fs::create_dir_all(&workspace_dir).unwrap();

    let policy_path = policy_dir.join("wardline.toml");
    let unsigned_policy_path = policy_dir.join("unsigned.toml");
    fs::write(&policy_path, sample_strict_policy_toml()).unwrap();
    fs::write(&unsigned_policy_path, sample_strict_policy_toml()).unwrap();

    let seed = [0x42u8; 32];
    let authority = CertAuthority::from_seed(seed);
    let pubkey_hex = hex::encode(authority.public_key_bytes());
    let seed_file = tmp.path().join("policy_signer.seed");
    fs::write(&seed_file, format!("{}\n", hex::encode(seed))).unwrap();

    let pol_s = policy_path.to_string_lossy().into_owned();
    let unsigned_s = unsigned_policy_path.to_string_lossy().into_owned();
    let seed_s = seed_file.to_string_lossy().into_owned();
    let ws_s = workspace_dir.to_string_lossy().into_owned();

    // Sign policy via --signing-key-file (default sidecar <policy>.sig.json).
    let sign_out = run_cli(&[
        "policy",
        "sign",
        "--policy",
        &pol_s,
        "--signing-key-file",
        &seed_s,
        "--subject",
        "sec-ops",
        "--ttl-secs",
        "3600",
        "--json",
    ]);
    assert_eq!(exit_code(&sign_out), 0, "stderr={}", stderr_str(&sign_out));
    let sign_val = parse_stdout_json(&sign_out);
    assert_eq!(sign_val["envelope"]["signer_subject"], "sec-ops");
    assert_eq!(sign_val["envelope"]["signer_pubkey_hex"], pubkey_hex);

    // Verify valid signature round-trip.
    let verify_out = run_cli(&[
        "policy",
        "verify-sig",
        "--policy",
        &pol_s,
        "--pubkey-hex",
        &pubkey_hex,
        "--json",
    ]);
    assert_eq!(
        exit_code(&verify_out),
        0,
        "stderr={}",
        stderr_str(&verify_out)
    );
    let verify_val = parse_stdout_json(&verify_out);
    assert_eq!(verify_val["valid"], true);
    assert_eq!(verify_val["signer_subject"], "sec-ops");

    // `wardline run --policy-pubkey` accepts the validly signed policy and proceeds to dry-run evaluation.
    let run_signed = run_cli(&[
        "run",
        "--policy",
        &pol_s,
        "--base-dir",
        &ws_s,
        "--policy-pubkey",
        &pubkey_hex,
        "--dry-run",
        "--json",
        "powershell.exe",
    ]);
    // Policy denies powershell.exe with exit code 2 (proving signature check passed and reached evaluator).
    assert_eq!(
        exit_code(&run_signed),
        2,
        "stdout={} stderr={}",
        stdout_str(&run_signed),
        stderr_str(&run_signed)
    );
    let run_val = parse_stdout_json(&run_signed);
    assert!(run_val["decision"].is_object());

    // `wardline run --policy-pubkey` fails closed (exit 1) when signature envelope is missing.
    let run_unsigned = run_cli(&[
        "run",
        "--policy",
        &unsigned_s,
        "--base-dir",
        &ws_s,
        "--policy-pubkey",
        &pubkey_hex,
        "--dry-run",
        "powershell.exe",
    ]);
    assert_eq!(exit_code(&run_unsigned), 1);
    assert!(
        stderr_str(&run_unsigned).contains("policy signature"),
        "stderr={}",
        stderr_str(&run_unsigned)
    );

    // Tamper with signed policy file -> both `policy verify-sig` and `run --policy-pubkey` reject fail-closed!
    let mut tampered = fs::read_to_string(&policy_path).unwrap();
    tampered.push_str("\n# tampered byte\n");
    fs::write(&policy_path, tampered).unwrap();

    let verify_tampered_json = run_cli(&[
        "policy",
        "verify-sig",
        "--policy",
        &pol_s,
        "--pubkey-hex",
        &pubkey_hex,
        "--json",
    ]);
    assert_ne!(exit_code(&verify_tampered_json), 0);
    let tampered_val = parse_stdout_json(&verify_tampered_json);
    assert_eq!(tampered_val["valid"], false);

    let run_tampered = run_cli(&[
        "run",
        "--policy",
        &pol_s,
        "--base-dir",
        &ws_s,
        "--policy-pubkey",
        &pubkey_hex,
        "--dry-run",
        "powershell.exe",
    ]);
    assert_eq!(exit_code(&run_tampered), 1);
    assert!(
        stderr_str(&run_tampered).contains("policy signature verification failed"),
        "stderr={}",
        stderr_str(&run_tampered)
    );
}

#[test]
fn audit_export_supports_cef_ocsf_otlp_and_syslog_formats() {
    let tmp = TempDirGuard::new("audit_siem");
    let log_path = tmp.path().join("siem.wlog");
    let writer = WalWriter::new(&log_path, None, 16).expect("create wal");
    let now = unix_now_ms();
    writer
        .append(
            now,
            AuditEvent::SessionStarted {
                session_id: "sess-v11".into(),
                policy_name: "cli-v11-strict".into(),
                distro: "windows-x64".into(),
            },
        )
        .unwrap();
    writer
        .append(
            now + 1,
            AuditEvent::PolicyDecision {
                action: "exec:powershell.exe".into(),
                decision: "deny".into(),
                reason: "LOLBin blocked".into(),
                rule_id: Some("execution.deny_lolbins".into()),
                cert_id: None,
            },
        )
        .unwrap();

    let log_s = log_path.to_string_lossy().into_owned();

    // CEF
    let cef_out = run_cli(&["audit", "export", "--log", &log_s, "--format", "cef"]);
    assert_eq!(exit_code(&cef_out), 0, "stderr={}", stderr_str(&cef_out));
    let cef_text = stdout_str(&cef_out);
    let cef_lines: Vec<&str> = cef_text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(cef_lines.len(), 2);
    for line in cef_lines {
        assert!(
            line.starts_with("CEF:0|Wardline|WardlineGuard|1.0|"),
            "unexpected CEF line: {line}"
        );
    }

    // OCSF (JSONL)
    let ocsf_out = run_cli(&["audit", "export", "--log", &log_s, "--format", "ocsf"]);
    assert_eq!(exit_code(&ocsf_out), 0, "stderr={}", stderr_str(&ocsf_out));
    let ocsf_text = stdout_str(&ocsf_out);
    let ocsf_lines: Vec<&str> = ocsf_text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(ocsf_lines.len(), 2);
    for line in ocsf_lines {
        let obj: Value = serde_json::from_str(line).expect("valid OCSF JSON line");
        assert_eq!(obj["metadata"]["version"], "1.3.0");
        assert_eq!(obj["metadata"]["product"]["name"], "Wardline");
    }

    // OTLP (JSON)
    let otlp_out = run_cli(&["audit", "export", "--log", &log_s, "--format", "otlp"]);
    assert_eq!(exit_code(&otlp_out), 0, "stderr={}", stderr_str(&otlp_out));
    let otlp_val = parse_stdout_json(&otlp_out);
    assert!(
        otlp_val["resourceLogs"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "otlp={otlp_val:?}"
    );

    // Syslog (RFC 5424)
    let syslog_out = run_cli(&["audit", "export", "--log", &log_s, "--format", "syslog"]);
    assert_eq!(
        exit_code(&syslog_out),
        0,
        "stderr={}",
        stderr_str(&syslog_out)
    );
    let syslog_text = stdout_str(&syslog_out);
    let syslog_lines: Vec<&str> = syslog_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(syslog_lines.len(), 2);
    for line in syslog_lines {
        assert!(line.contains("wardline-guard"), "line={line}");
        assert!(line.contains("wardline@32473"), "line={line}");
    }
}

#[test]
fn audit_bundle_create_verify_roundtrip_and_tamper_rejection() {
    let tmp = TempDirGuard::new("audit_bundle");
    let log_path = tmp.path().join("incident.wlog");
    let policy_path = tmp.path().join("policy.toml");
    let bundle_path = tmp.path().join("incident_bundle.json");
    let seed_path = tmp.path().join("bundle_signer.seed");

    fs::write(&policy_path, sample_strict_policy_toml()).unwrap();

    let seed = [0x55u8; 32];
    let authority = CertAuthority::from_seed(seed);
    let pubkey_hex = hex::encode(authority.public_key_bytes());
    fs::write(&seed_path, format!("{}\n", hex::encode(seed))).unwrap();

    let writer = WalWriter::new(&log_path, None, 16).expect("create wal");
    let now = unix_now_ms();
    writer
        .append(
            now,
            AuditEvent::SessionStarted {
                session_id: "sess-incident".into(),
                policy_name: "cli-v11-strict".into(),
                distro: "windows-x64".into(),
            },
        )
        .unwrap();
    writer
        .append(
            now + 1,
            AuditEvent::PolicyDecision {
                action: "exec:powershell.exe".into(),
                decision: "deny".into(),
                reason: "LOLBin blocked".into(),
                rule_id: Some("execution.deny_lolbins".into()),
                cert_id: None,
            },
        )
        .unwrap();

    let log_s = log_path.to_string_lossy().into_owned();
    let pol_s = policy_path.to_string_lossy().into_owned();
    let bundle_s = bundle_path.to_string_lossy().into_owned();
    let seed_s = seed_path.to_string_lossy().into_owned();

    // Create signed bundle
    let create_out = run_cli(&[
        "audit",
        "bundle",
        "create",
        "--log",
        &log_s,
        "--out",
        &bundle_s,
        "--signing-key-file",
        &seed_s,
        "--policy",
        &pol_s,
        "--json",
    ]);
    assert_eq!(
        exit_code(&create_out),
        0,
        "stderr={}",
        stderr_str(&create_out)
    );
    let created = parse_stdout_json(&create_out);
    assert_eq!(created["total_frames"], 2);
    assert_eq!(created["incident_proofs"], 1);
    assert_eq!(created["signer_pubkey_hex"], pubkey_hex);

    // Verify signed bundle with pinned pubkey
    let verify_out = run_cli(&[
        "audit",
        "bundle",
        "verify",
        "--bundle",
        &bundle_s,
        "--pubkey-hex",
        &pubkey_hex,
        "--json",
    ]);
    assert_eq!(
        exit_code(&verify_out),
        0,
        "stderr={}",
        stderr_str(&verify_out)
    );
    let verified = parse_stdout_json(&verify_out);
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["total_frames"], 2);
    assert_eq!(verified["incident_proofs_verified"], 1);

    // Reject wrong signer pubkey
    let wrong_pk = "11".repeat(32);
    let wrong_pk_out = run_cli(&[
        "audit",
        "bundle",
        "verify",
        "--bundle",
        &bundle_s,
        "--pubkey-hex",
        &wrong_pk,
    ]);
    assert_ne!(exit_code(&wrong_pk_out), 0);

    // Tamper with bundle JSON -> fail-closed rejection (non-zero exit + valid=false in JSON)
    let mut bundle_val: Value =
        serde_json::from_str(&fs::read_to_string(&bundle_path).unwrap()).unwrap();
    bundle_val["payload"]["distro"] = Value::String("tampered-distro".into());
    fs::write(
        &bundle_path,
        serde_json::to_vec_pretty(&bundle_val).unwrap(),
    )
    .unwrap();

    let tampered_out = run_cli(&[
        "audit",
        "bundle",
        "verify",
        "--bundle",
        &bundle_s,
        "--pubkey-hex",
        &pubkey_hex,
        "--json",
    ]);
    assert_ne!(exit_code(&tampered_out), 0);
    let tampered_val = parse_stdout_json(&tampered_out);
    assert_eq!(tampered_val["valid"], false);
}

#[test]
fn mcp_pins_list_and_clear_roundtrip() {
    let tmp = TempDirGuard::new("mcp_pins");
    let pins_path = tmp.path().join("pins.json");

    let mut store = ToolPinStore::load(&pins_path, false).expect("create pin store");
    store
        .verify_or_pin(
            "docs",
            &json!({
                "name": "search_docs",
                "description": "Search local documentation",
                "inputSchema": { "type": "object" }
            }),
            1_750_000_000,
        )
        .expect("pin docs tool");
    store
        .verify_or_pin(
            "git",
            &json!({
                "name": "git_status",
                "description": "Show git working tree status",
                "inputSchema": { "type": "object" }
            }),
            1_750_000_001,
        )
        .expect("pin git tool");
    store.save().expect("save pins");

    let pins_s = pins_path.to_string_lossy().into_owned();

    // List all pins
    let list_all = run_cli(&["mcp", "pins", "list", "--file", &pins_s, "--json"]);
    assert_eq!(exit_code(&list_all), 0, "stderr={}", stderr_str(&list_all));
    let all_arr = parse_stdout_json(&list_all);
    assert_eq!(all_arr.as_array().expect("pins array").len(), 2);

    // Filter by --server docs
    let list_docs = run_cli(&[
        "mcp", "pins", "list", "--file", &pins_s, "--server", "docs", "--json",
    ]);
    assert_eq!(
        exit_code(&list_docs),
        0,
        "stderr={}",
        stderr_str(&list_docs)
    );
    let docs_arr = parse_stdout_json(&list_docs);
    let docs_items = docs_arr.as_array().expect("docs pins array");
    assert_eq!(docs_items.len(), 1);
    assert_eq!(docs_items[0]["server_name"], "docs");
    assert_eq!(docs_items[0]["tool_name"], "search_docs");

    // Clear only --server docs
    let clear_docs = run_cli(&[
        "mcp", "pins", "clear", "--file", &pins_s, "--server", "docs", "--json",
    ]);
    assert_eq!(
        exit_code(&clear_docs),
        0,
        "stderr={}",
        stderr_str(&clear_docs)
    );
    let cleared = parse_stdout_json(&clear_docs);
    assert_eq!(cleared["removed"], 1);
    assert_eq!(cleared["remaining"], 1);

    // Confirm only git remains
    let list_after = run_cli(&["mcp", "pins", "list", "--file", &pins_s, "--json"]);
    assert_eq!(exit_code(&list_after), 0);
    let after_arr = parse_stdout_json(&list_after);
    let after_items = after_arr.as_array().expect("remaining pins");
    assert_eq!(after_items.len(), 1);
    assert_eq!(after_items[0]["server_name"], "git");

    // Clear all remaining pins
    let clear_all = run_cli(&["mcp", "pins", "clear", "--file", &pins_s]);
    assert_eq!(
        exit_code(&clear_all),
        0,
        "stderr={}",
        stderr_str(&clear_all)
    );

    let list_empty = run_cli(&["mcp", "pins", "list", "--file", &pins_s, "--json"]);
    assert_eq!(exit_code(&list_empty), 0);
    assert_eq!(
        parse_stdout_json(&list_empty)
            .as_array()
            .expect("empty pins")
            .len(),
        0
    );
}

#[test]
fn mcp_gateway_serves_initialize_and_tools_list_over_stdio() {
    let tmp = TempDirGuard::new("mcp_gateway");
    let policy_path = tmp.path().join("policy.toml");
    let pins_path = tmp.path().join("pins.json");
    fs::write(&policy_path, sample_strict_policy_toml()).unwrap();

    let pol_s = policy_path.to_string_lossy().into_owned();
    let pins_s = pins_path.to_string_lossy().into_owned();

    let mut child = Command::new(WARDLINE_BIN)
        .args(["mcp", "gateway", "--policy", &pol_s, "--pins", &pins_s])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wardline mcp gateway");

    {
        let mut stdin = child.stdin.take().expect("gateway stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26"}}}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
    }

    let out = child.wait_with_output().expect("wait gateway");
    assert_eq!(exit_code(&out), 0, "stderr={}", stderr_str(&out));
    let lines: Vec<Value> = stdout_str(&out)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(
        lines[0]["result"]["serverInfo"]["name"],
        "wardline-mcp-gateway"
    );
    assert_eq!(lines[1]["id"], 2);
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 0);
}

#[test]
fn run_cedar_enforces_forbid_in_dry_run_and_fails_closed_on_missing_or_malformed() {
    let tmp = TempDirGuard::new("run_cedar_dry_run");
    let policy_dir = tmp.path().join("policies");
    let workspace_dir = tmp.path().join("workspace");
    fs::create_dir_all(&policy_dir).unwrap();
    fs::create_dir_all(&workspace_dir).unwrap();

    let policy_path = policy_dir.join("allow_wardline.toml");
    fs::write(
        &policy_path,
        r#"version = 1
name = "cli-v11-cedar-dry-run"

[execution]
isolation = "L1"
deny_lolbins = true
deny_scripts = true
allow_binaries = ["wardline"]

[filesystem]
workspace_read = ["."]
workspace_write = ["out"]

[network]
egress_mode = "blocked"
"#,
    )
    .unwrap();

    let forbid_cedar = policy_dir.join("forbid_wardline.cedar");
    fs::write(
        &forbid_cedar,
        r#"permit(principal, action, resource);
forbid(
    principal,
    action == Wardline::Action::"proc_exec",
    resource
) when {
    resource like "*wardline*"
};
"#,
    )
    .unwrap();

    let permit_cedar = policy_dir.join("permit_all.cedar");
    fs::write(&permit_cedar, "permit(principal, action, resource);\n").unwrap();

    let malformed_cedar = policy_dir.join("malformed.cedar");
    fs::write(
        &malformed_cedar,
        "permit(principal, action, resource) when { context.nonexistent_attr };\n",
    )
    .unwrap();

    let missing_cedar = policy_dir.join("does_not_exist.cedar");

    let pol_s = policy_path.to_string_lossy().into_owned();
    let ws_s = workspace_dir.to_string_lossy().into_owned();
    let forbid_s = forbid_cedar.to_string_lossy().into_owned();
    let permit_s = permit_cedar.to_string_lossy().into_owned();
    let malformed_s = malformed_cedar.to_string_lossy().into_owned();
    let missing_s = missing_cedar.to_string_lossy().into_owned();

    // Baseline: TOML policy allows WARDLINE_BIN in dry-run (exit 0).
    let baseline = run_cli(&[
        "run",
        "--policy",
        &pol_s,
        "--base-dir",
        &ws_s,
        "--dry-run",
        "--json",
        WARDLINE_BIN,
    ]);
    assert_eq!(
        exit_code(&baseline),
        0,
        "stdout={} stderr={}",
        stdout_str(&baseline),
        stderr_str(&baseline)
    );

    // Cedar forbid rule overrides TOML Allow in dry-run -> exit 2 with cedar.abac rule.
    let denied = run_cli(&[
        "run",
        "--policy",
        &pol_s,
        "--base-dir",
        &ws_s,
        "--cedar",
        &forbid_s,
        "--dry-run",
        "--json",
        WARDLINE_BIN,
    ]);
    assert_eq!(
        exit_code(&denied),
        2,
        "stdout={} stderr={}",
        stdout_str(&denied),
        stderr_str(&denied)
    );
    let denied_val = parse_stdout_json(&denied);
    assert_eq!(denied_val["matched_rule"], "cedar.abac");
    assert_eq!(denied_val["decision"]["decision"], "deny");
    assert!(
        denied_val["decision"]["reason"]
            .as_str()
            .is_some_and(|r| r.contains("Cedar")),
        "unexpected Cedar deny payload: {denied_val}"
    );

    // Permissive Cedar file permits TOML-allowed binary -> exit 0.
    let allowed = run_cli(&[
        "run",
        "--policy",
        &pol_s,
        "--base-dir",
        &ws_s,
        "--cedar",
        &permit_s,
        "--dry-run",
        "--json",
        WARDLINE_BIN,
    ]);
    assert_eq!(
        exit_code(&allowed),
        0,
        "stdout={} stderr={}",
        stdout_str(&allowed),
        stderr_str(&allowed)
    );

    // Missing --cedar file MUST fail closed (exit 1) even without --policy-pubkey.
    let missing_out = run_cli(&[
        "run",
        "--policy",
        &pol_s,
        "--base-dir",
        &ws_s,
        "--cedar",
        &missing_s,
        "--dry-run",
        WARDLINE_BIN,
    ]);
    assert_eq!(
        exit_code(&missing_out),
        1,
        "stdout={} stderr={}",
        stdout_str(&missing_out),
        stderr_str(&missing_out)
    );

    // Malformed --cedar file MUST fail closed (exit 1) even without --policy-pubkey.
    let malformed_out = run_cli(&[
        "run",
        "--policy",
        &pol_s,
        "--base-dir",
        &ws_s,
        "--cedar",
        &malformed_s,
        "--dry-run",
        WARDLINE_BIN,
    ]);
    assert_eq!(
        exit_code(&malformed_out),
        1,
        "stdout={} stderr={}",
        stdout_str(&malformed_out),
        stderr_str(&malformed_out)
    );
}

#[test]
fn audit_export_cef_fails_closed_on_tampered_wal() {
    let tmp = TempDirGuard::new("audit_export_tampered");
    let log_path = tmp.path().join("tampered.wlog");
    let writer = WalWriter::new(&log_path, None, 16).expect("create wal");
    let now = unix_now_ms();
    writer
        .append(
            now,
            AuditEvent::SessionStarted {
                session_id: "sess-tamper".into(),
                policy_name: "cli-v11-strict".into(),
                distro: "windows-x64".into(),
            },
        )
        .unwrap();
    writer
        .append(
            now + 1,
            AuditEvent::PolicyDecision {
                action: "exec:powershell.exe".into(),
                decision: "deny".into(),
                reason: "LOLBin blocked".into(),
                rule_id: Some("execution.deny_lolbins".into()),
                cert_id: None,
            },
        )
        .unwrap();

    let log_s = log_path.to_string_lossy().into_owned();

    // Valid WAL exports cleanly.
    let ok_out = run_cli(&["audit", "export", "--log", &log_s, "--format", "cef"]);
    assert_eq!(exit_code(&ok_out), 0, "stderr={}", stderr_str(&ok_out));

    // Tamper with frame 1's event payload while preserving seq/prev_hash/record_hash in valid CBOR.
    let (_report, mut frames) =
        verify_and_read_log_frames(&log_path, None).expect("read verified WAL");
    assert_eq!(frames.len(), 2);
    frames[1].event = AuditEvent::PolicyDecision {
        action: "exec:powershell.exe".into(),
        decision: "allow".into(),
        reason: "forged allow".into(),
        rule_id: Some("execution.allow".into()),
        cert_id: None,
    };
    let mut wire = Vec::new();
    for frame in &frames {
        let mut cbor = Vec::new();
        ciborium::into_writer(frame, &mut cbor).expect("encode canonical CBOR");
        let len_u32 = u32::try_from(cbor.len()).expect("frame len");
        wire.extend_from_slice(&WAL_MAGIC);
        wire.extend_from_slice(&len_u32.to_le_bytes());
        wire.extend_from_slice(&cbor);
    }
    fs::write(&log_path, &wire).unwrap();

    let tampered_payload_out = run_cli(&["audit", "export", "--log", &log_s, "--format", "cef"]);
    assert_ne!(
        exit_code(&tampered_payload_out),
        0,
        "audit export must fail closed on payload-mutated WAL; stdout={}",
        stdout_str(&tampered_payload_out)
    );

    // Raw byte corruption must also fail closed.
    let mut raw = fs::read(&log_path).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0xFF;
    fs::write(&log_path, &raw).unwrap();

    let corrupt_out = run_cli(&["audit", "export", "--log", &log_s, "--format", "cef"]);
    assert_ne!(
        exit_code(&corrupt_out),
        0,
        "audit export must fail closed on corrupted WAL; stdout={}",
        stdout_str(&corrupt_out)
    );
}

#[test]
fn mcp_gateway_rejects_require_approval_and_unresolved_upstream_commands() {
    let tmp = TempDirGuard::new("mcp_gw_approval");
    let pins_path = tmp.path().join("pins.json");

    let approval_policy_path = tmp.path().join("approval_policy.toml");
    fs::write(
        &approval_policy_path,
        r#"version = 1
name = "mcp-gateway-require-approval"

[execution]
isolation = "L1"
deny_lolbins = true
deny_scripts = true
allow_binaries = ["wardline"]

[[approvals.require_for]]
action = "exec"
binaries = ["wardline"]
reason = "manual approval required for upstream MCP binary"

[filesystem]
workspace_read = ["."]
workspace_write = ["out"]

[network]
egress_mode = "blocked"
"#,
    )
    .unwrap();

    let approval_cfg_path = tmp.path().join("gateway_approval.json");
    fs::write(
        &approval_cfg_path,
        serde_json::to_vec_pretty(&json!({
            "servers": [
                {
                    "name": "gated",
                    "command": WARDLINE_BIN,
                    "args": ["--version"]
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let approval_pol_s = approval_policy_path.to_string_lossy().into_owned();
    let pins_s = pins_path.to_string_lossy().into_owned();
    let approval_cfg_s = approval_cfg_path.to_string_lossy().into_owned();

    // Upstream server command hitting Decision::RequireApproval MUST be rejected (non-zero exit).
    let out = run_cli(&[
        "mcp",
        "gateway",
        "--policy",
        &approval_pol_s,
        "--pins",
        &pins_s,
        "--config",
        &approval_cfg_s,
    ]);
    assert_ne!(
        exit_code(&out),
        0,
        "mcp gateway must reject RequireApproval upstream command; stdout={} stderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );
    let err = stderr_str(&out);
    assert!(
        err.contains("approval"),
        "expected approval rejection message in stderr, got: {err}"
    );

    // Unresolved bare command (not an existing file) MUST also be rejected fail-closed.
    let unresolved_policy_path = tmp.path().join("unresolved_policy.toml");
    fs::write(
        &unresolved_policy_path,
        r#"version = 1
name = "mcp-gateway-unresolved"

[execution]
isolation = "L1"
deny_lolbins = true
deny_scripts = false
allow_binaries = ["nonexistent_wardline_mcp_bin_xyz"]

[filesystem]
workspace_read = ["."]
workspace_write = ["out"]

[network]
egress_mode = "blocked"
"#,
    )
    .unwrap();

    let unresolved_cfg_path = tmp.path().join("gateway_unresolved.json");
    fs::write(
        &unresolved_cfg_path,
        serde_json::to_vec_pretty(&json!({
            "servers": [
                {
                    "name": "ghost",
                    "command": "nonexistent_wardline_mcp_bin_xyz",
                    "args": []
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let unresolved_pol_s = unresolved_policy_path.to_string_lossy().into_owned();
    let unresolved_cfg_s = unresolved_cfg_path.to_string_lossy().into_owned();

    let unresolved_out = run_cli(&[
        "mcp",
        "gateway",
        "--policy",
        &unresolved_pol_s,
        "--pins",
        &pins_s,
        "--config",
        &unresolved_cfg_s,
    ]);
    assert_ne!(
        exit_code(&unresolved_out),
        0,
        "mcp gateway must reject unresolved bare upstream command; stdout={} stderr={}",
        stdout_str(&unresolved_out),
        stderr_str(&unresolved_out)
    );
    assert!(
        stderr_str(&unresolved_out).contains("existing executable file"),
        "unexpected stderr: {}",
        stderr_str(&unresolved_out)
    );
}
