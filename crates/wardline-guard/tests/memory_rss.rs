#![forbid(unsafe_code)]

use std::hint::black_box;
use std::path::PathBuf;

use uuid::Uuid;
use wardline_approval::ApprovalStore;
use wardline_cert::CrlStore;
use wardline_egress::BudgetStore;
use wardline_guard::daemon::{GuardEngine, GuardRuntimeConfig};
use wardline_guard::protocol::{GuardRequest, GuardResponse};
use wardline_guard::reload::PolicyReloader;
use wardline_log::WalWriter;
use wardline_policy::{CompiledPolicy, SessionPhase, SessionState};
use wardline_vault::{SecretGrant, VaultStore};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wardline_rss_{tag}_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp rss dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(target_os = "linux")]
fn measure_current_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib_token = rest.split_whitespace().next()?;
            return kib_token.parse::<u64>().ok();
        }
    }
    None
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn measure_current_rss_kib() -> Option<u64> {
    let pid = std::process::id().to_string();
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim().parse::<u64>().ok()
}

#[cfg(target_os = "windows")]
fn measure_current_rss_kib() -> Option<u64> {
    let pid = std::process::id();
    if let Ok(out) = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .output()
    {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if !trimmed.starts_with('"') {
                    continue;
                }
                if let Some(last_col) = trimmed.rsplit("\",\"").next() {
                    let digits: String = last_col.chars().filter(|c| c.is_ascii_digit()).collect();
                    if let Ok(kib) = digits.parse::<u64>() {
                        if kib > 0 {
                            return Some(kib);
                        }
                    }
                }
            }
        }
    }

    if let Ok(out) = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("(Get-Process -Id {pid}).WorkingSet64"),
        ])
        .output()
    {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Ok(bytes) = stdout.trim().parse::<u64>() {
                if bytes > 0 {
                    return Some(bytes / 1024);
                }
            }
        }
    }

    None
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "windows"
)))]
fn measure_current_rss_kib() -> Option<u64> {
    None
}

#[test]
fn idle_guard_engine_rss_measurement() {
    let tmp = TempDirGuard::new("guard");
    let state_dir = tmp.0.join(".wardline");
    std::fs::create_dir_all(&state_dir).expect("create state dir");
    std::fs::write(tmp.0.join("sample.txt"), b"wardline rss warmup sample").expect("write sample");

    let policy_toml = r#"
version = 1
name = "rss-bench-v1"

[operator_forbid]
binaries = ["curl", "wget", "nc", "socat"]
hosts = ["169.254.169.254", "metadata.google.internal"]
paths = ["/etc/shadow", "C:\\Windows\\System32\\config"]

[execution]
isolation = "L1"
allow_binaries = ["cargo", "rustc", "git"]
deny_scripts = true
deny_lolbins = true
allow_inline_shell = false

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]

[network]
egress_mode = "proxy_only"
allow_ipv6 = false
allow_private_ips = false
allow_metadata_ips = false
connect_timeout_ms = 5000
max_timeout_ms = 15000

[[network.destinations]]
alias = "github_ro"
host = "api.github.com"
methods = ["GET"]
paths = ["/repos/**"]
bind_grant = "gh_ro"
max_bytes_total = 1048576
max_requests = 100
trusted_source = true

[credentials]
allowed_grants = ["gh_ro"]

[approvals]
require_on_write = true
require_on_network_post = true

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = true

[session.setup]
egress_mode = "proxy_only"

[session.run]
egress_mode = "proxy_only"
"#;

    let policy_path = tmp.0.join("wardline.v1.toml");
    std::fs::write(&policy_path, policy_toml).expect("write policy");
    let policy = CompiledPolicy::from_toml_str(policy_toml).expect("compile policy");
    let reloader = PolicyReloader::new(&policy_path, &policy, false).expect("init reloader");

    let vault = VaultStore::open(&state_dir.join("vault")).expect("open vault");
    vault
        .store_secret(
            SecretGrant {
                grant_id: "gh_ro".into(),
                host_pattern: "api.github.com".into(),
                path_prefix: "/repos".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: None,
            },
            b"ghp_bench_placeholder_secret_value_0001",
        )
        .expect("store vault grant");

    let approvals = ApprovalStore::open(&state_dir.join("approvals.redb")).expect("open approvals");
    let crl = CrlStore::open(&state_dir.join("crl.redb")).expect("open crl");
    let budgets = BudgetStore::open(state_dir.join("budgets.redb")).expect("open budgets");
    let wal =
        WalWriter::new(state_dir.join("audit.wlog"), Some([0x24u8; 32]), 64).expect("open wal");

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: tmp.0.clone(),
        vault: Some(vault),
        approvals: Some(approvals),
        crl: Some(crl),
        revocation_list: None,
        budgets: Some(budgets),
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(wal),
        cert_root_pubkey: None,
        require_cert: false,
    })
    .with_reloader(reloader);

    // Warm up guard paths before taking idle RSS snapshot.
    assert!(matches!(
        engine.handle_request(GuardRequest::Health),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::CapabilityLearn),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::ProvenanceStatus),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "sample.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));

    let measured_kib = measure_current_rss_kib();
    black_box(&engine);

    let rss_kib = measured_kib.unwrap_or(0);
    let report = serde_json::json!({
        "bench": "guard_rss",
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "pid": std::process::id(),
        "rss_kib": rss_kib,
        "rss_mib": (rss_kib as f64) / 1024.0,
        "measured": measured_kib.is_some(),
    });
    println!("{report}");

    if let Some(kib) = measured_kib {
        assert!(kib > 0, "expected positive RSS measurement");
        assert!(
            kib < 100 * 1024,
            "idle guard RSS unexpectedly exceeded 100 MiB ({kib} KiB)"
        );
    }
}
