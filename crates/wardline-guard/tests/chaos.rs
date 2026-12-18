use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::{
    compute_bound_action_digest, ApprovalError, ApprovalStatus, ApprovalStore,
};
use wardline_core::{ActionRequest, Decision, NetMethod};
use wardline_guard::daemon::{GuardEngine, GuardRuntimeConfig};
use wardline_guard::protocol::{
    EscrowBeginPayload, EscrowCommitPayload, EscrowRollbackPayload, EscrowStatusPayload,
    GuardRequest, GuardResponse, PolicyReloadPayload, SessionAdvancePhasePayload,
};
use wardline_guard::reload::PolicyReloader;
use wardline_log::{
    check_not_frozen, is_tainted_marker_present, read_log_frames, tainted_marker_path,
    trigger_panic_freeze, AuditEvent, LogError, WalWriter,
};
use wardline_policy::{AbacContext, CedarEvaluator, CompiledPolicy, SessionPhase, SessionState};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wardline_chaos_{tag}_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

fn base_reload_toml(name: &str, extra_forbid_bin: Option<&str>) -> String {
    let bins = match extra_forbid_bin {
        Some(b) => format!(r#"["nc", "curl", "{b}"]"#),
        None => r#"["nc", "curl"]"#.to_string(),
    };
    format!(
        r#"
version = 1
name = "{name}"

[operator_forbid]
binaries = {bins}
hosts = ["evil.example", "exfil.bad"]
paths = ["/etc/shadow", "C:\\Windows\\System32\\config"]

[execution]
isolation = "L1"
allow_binaries = ["cargo"]

[filesystem]
workspace_read = ["."]
workspace_write = ["."]

[approvals]
require_on_write = false
require_on_network_post = false

[session.setup]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]

[session.run]
egress_mode = "blocked"
"#
    )
}

fn make_engine(
    policy: CompiledPolicy,
    base_dir: &Path,
    approvals: Option<ApprovalStore>,
    session_phase: Option<SessionPhase>,
    wal: Option<WalWriter>,
) -> GuardEngine {
    GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: base_dir.to_path_buf(),
        vault: None,
        approvals,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: session_phase.map(SessionState::new),
        wal,
        cert_root_pubkey: None,
        require_cert: false,
    })
}

fn spawn_single_http_200(body: &'static [u8]) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut req_buf = Vec::new();
        let mut buf = [0u8; 2048];
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&buf[..n]);
            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    });
    (port, handle)
}

// ============================================================================
// Section 1: Atomic Policy Hot-Reload & Operator-Forbid Monotonicity (11 tests)
// ============================================================================

#[test]
fn chaos_hot_reload_valid_change_updates_policy_and_logs_reloaded() {
    let tmp = TempDirGuard::new("reload_ok");
    let policy_path = tmp.path().join("policy.toml");
    let wal_path = tmp.path().join("audit.wlog");
    let v1 = base_reload_toml("policy-v1", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal))
        .with_reloader(reloader);

    let v2 = base_reload_toml("policy-v2", None);
    std::fs::write(&policy_path, &v2).unwrap();

    let resp = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
    let payload: PolicyReloadPayload = match resp {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok PolicyReload, got {other:?}"),
    };
    assert_eq!(payload.outcome, "reloaded");
    assert_eq!(payload.policy_name.as_deref(), Some("policy-v2"));
    assert_ne!(payload.old_digest_hex, payload.new_digest_hex);
    assert_eq!(engine.policy().manifest.name, "policy-v2");
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::PolicyReloaded { .. })));
}

#[test]
fn chaos_hot_reload_unchanged_file_returns_unchanged_without_audit_churn() {
    let tmp = TempDirGuard::new("reload_unchanged");
    let policy_path = tmp.path().join("policy.toml");
    let wal_path = tmp.path().join("audit.wlog");
    let v1 = base_reload_toml("policy-stable", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal))
        .with_reloader(reloader);

    let resp = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
    let payload: PolicyReloadPayload = match resp {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok unchanged reload, got {other:?}"),
    };
    assert_eq!(payload.outcome, "unchanged");
    assert_eq!(payload.old_digest_hex, payload.new_digest_hex);
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(!frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::PolicyReloaded { .. })));
}

#[test]
fn chaos_hot_reload_invalid_toml_preserves_previous_policy_and_logs_failed() {
    let tmp = TempDirGuard::new("reload_bad_toml");
    let policy_path = tmp.path().join("policy.toml");
    let wal_path = tmp.path().join("audit.wlog");
    std::fs::write(tmp.path().join("ok.txt"), b"hello").unwrap();
    let v1 = base_reload_toml("policy-intact", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal))
        .with_reloader(reloader);

    std::fs::write(&policy_path, "this is [not valid === toml").unwrap();
    let resp = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
    assert!(matches!(resp, GuardResponse::Denied { .. }));
    assert_eq!(engine.policy().manifest.name, "policy-intact");

    // Previous policy remains active in non-strict mode.
    let read = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "ok.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    assert!(matches!(read, GuardResponse::Ok { .. }));
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::PolicyReloadFailed { .. })));
}

#[test]
fn chaos_hot_reload_invalid_semantics_version_or_timeout_fails_closed() {
    let tmp = TempDirGuard::new("reload_bad_sem");
    let policy_path = tmp.path().join("policy.toml");
    let wal_path = tmp.path().join("audit.wlog");
    let v1 = base_reload_toml("policy-sem-v1", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal))
        .with_reloader(reloader);

    std::fs::write(&policy_path, v1.replace("version = 1", "version = 99")).unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));
    assert_eq!(engine.policy().manifest.name, "policy-sem-v1");
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::PolicyReloadFailed { .. })));
}

#[test]
fn chaos_hot_reload_invalid_utf8_fails_closed() {
    let tmp = TempDirGuard::new("reload_bad_utf8");
    let policy_path = tmp.path().join("policy.toml");
    let wal_path = tmp.path().join("audit.wlog");
    let v1 = base_reload_toml("policy-utf8", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal))
        .with_reloader(reloader);

    std::fs::write(&policy_path, [0xFFu8, 0xFE, 0x00, 0xC3, 0x28]).unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));
    assert_eq!(engine.policy().manifest.name, "policy-utf8");
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::PolicyReloadFailed { .. })));
}

#[test]
fn chaos_hot_reload_weakening_operator_forbid_binary_rejected_and_logged() {
    let tmp = TempDirGuard::new("reload_weak_bin");
    let policy_path = tmp.path().join("policy.toml");
    let wal_path = tmp.path().join("audit.wlog");
    let v1 = base_reload_toml("forbid-bin-v1", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal))
        .with_reloader(reloader);

    let weakened = v1
        .replace("forbid-bin-v1", "forbid-bin-weak")
        .replace(r#"binaries = ["nc", "curl"]"#, r#"binaries = ["nc"]"#);
    std::fs::write(&policy_path, &weakened).unwrap();

    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));
    assert_eq!(engine.policy().manifest.name, "forbid-bin-v1");
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::PolicyReloadRejected { .. })));
}

#[test]
fn chaos_hot_reload_weakening_operator_forbid_host_rejected_and_logged() {
    let tmp = TempDirGuard::new("reload_weak_host");
    let policy_path = tmp.path().join("policy.toml");
    let wal_path = tmp.path().join("audit.wlog");
    let v1 = base_reload_toml("forbid-host-v1", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal))
        .with_reloader(reloader);

    let weakened = v1.replace("forbid-host-v1", "forbid-host-weak").replace(
        r#"hosts = ["evil.example", "exfil.bad"]"#,
        r#"hosts = ["evil.example"]"#,
    );
    std::fs::write(&policy_path, &weakened).unwrap();

    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));
    assert_eq!(engine.policy().manifest.name, "forbid-host-v1");
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::PolicyReloadRejected { .. })));
}

#[test]
fn chaos_hot_reload_weakening_operator_forbid_path_rejected_and_logged() {
    let tmp = TempDirGuard::new("reload_weak_path");
    let policy_path = tmp.path().join("policy.toml");
    let wal_path = tmp.path().join("audit.wlog");
    let v1 = base_reload_toml("forbid-path-v1", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal))
        .with_reloader(reloader);

    let weakened = v1.replace("forbid-path-v1", "forbid-path-weak").replace(
        r#"paths = ["/etc/shadow", "C:\\Windows\\System32\\config"]"#,
        r#"paths = ["/etc/shadow"]"#,
    );
    std::fs::write(&policy_path, &weakened).unwrap();

    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));
    assert_eq!(engine.policy().manifest.name, "forbid-path-v1");
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::PolicyReloadRejected { .. })));
}

#[test]
fn chaos_hot_reload_strengthening_operator_forbid_succeeds() {
    let tmp = TempDirGuard::new("reload_stronger");
    let policy_path = tmp.path().join("policy.toml");
    let v1 = base_reload_toml("forbid-v1", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), None)
        .with_reloader(reloader);

    let v2 = base_reload_toml("forbid-v2-stronger", Some("wget"));
    std::fs::write(&policy_path, &v2).unwrap();

    let resp = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
    assert!(matches!(resp, GuardResponse::Ok { .. }));
    assert_eq!(engine.policy().manifest.name, "forbid-v2-stronger");
    assert!(engine
        .policy()
        .manifest
        .operator_forbid
        .binaries
        .iter()
        .any(|b| b == "wget"));
}

#[test]
fn chaos_strict_reload_enters_deny_all_lockdown_and_recovers_after_fix() {
    let tmp = TempDirGuard::new("reload_strict");
    let policy_path = tmp.path().join("policy.toml");
    std::fs::write(tmp.path().join("data.txt"), b"payload").unwrap();
    let v1 = base_reload_toml("strict-v1", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, true).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), None)
        .with_reloader(reloader);

    // Corrupt policy -> enters fail-closed deny_all_lockdown.
    std::fs::write(&policy_path, "corrupt = [").unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));

    // Data-plane actions are denied while lockdown is active, while Health still answers.
    let locked_read = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "data.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    match locked_read {
        GuardResponse::Denied { reason, .. } => assert!(reason.contains("lockdown")),
        other => panic!("expected lockdown Denied, got {other:?}"),
    }
    assert!(matches!(
        engine.handle_request(GuardRequest::Health),
        GuardResponse::Ok { .. }
    ));

    // Fixing policy file and invoking PolicyReload clears lockdown cleanly.
    let v2 = base_reload_toml("strict-v2-recovered", None);
    std::fs::write(&policy_path, &v2).unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Ok { .. }
    ));
    let recovered_read = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "data.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    assert!(matches!(recovered_read, GuardResponse::Ok { .. }));
}

#[test]
fn chaos_reload_without_attached_reloader_reports_no_reloader() {
    let tmp = TempDirGuard::new("reload_none");
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("no-rel", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), None);

    let resp = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
    let payload: PolicyReloadPayload = match resp {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok no_reloader, got {other:?}"),
    };
    assert_eq!(payload.outcome, "no_reloader");
}

// ============================================================================
// Section 2: Monotonic SessionPhase (`Setup -> Run`) (6 tests)
// ============================================================================

#[test]
fn chaos_session_phase_setup_to_run_advances_and_tightens_effective_policy() {
    let tmp = TempDirGuard::new("phase_adv");
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("phase-test", None)).unwrap();
    let mut engine = make_engine(
        policy,
        tmp.path(),
        None,
        Some(SessionPhase::Setup),
        Some(wal),
    );

    assert_eq!(engine.current_session_phase(), SessionPhase::Setup);
    assert_eq!(
        engine.effective_policy().manifest.network.egress_mode,
        wardline_policy::EgressMode::ProxyOnly
    );

    let resp = engine.handle_request(GuardRequest::SessionAdvancePhase {
        target_phase: SessionPhase::Run,
        cert_chain: None,
    });
    let payload: SessionAdvancePhasePayload = match resp {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok phase advance, got {other:?}"),
    };
    assert_eq!(payload.previous_phase, SessionPhase::Setup);
    assert_eq!(payload.current_phase, SessionPhase::Run);
    assert_eq!(engine.current_session_phase(), SessionPhase::Run);
    assert_eq!(
        engine.effective_policy().manifest.network.egress_mode,
        wardline_policy::EgressMode::Blocked
    );
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames.iter().any(|f| matches!(
        &f.event,
        AuditEvent::SessionPhaseChanged { from_phase, to_phase, .. }
            if from_phase == "setup" && to_phase == "run"
    )));
}

#[test]
fn chaos_session_phase_run_to_setup_always_denied_and_logged() {
    let tmp = TempDirGuard::new("phase_back");
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("phase-back", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal));

    let resp = engine.handle_request(GuardRequest::SessionAdvancePhase {
        target_phase: SessionPhase::Setup,
        cert_chain: None,
    });
    assert!(matches!(resp, GuardResponse::Denied { .. }));
    assert_eq!(engine.current_session_phase(), SessionPhase::Run);
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::ProvenanceViolation { .. })));
}

#[test]
fn chaos_session_phase_run_to_run_is_idempotent() {
    let tmp = TempDirGuard::new("phase_idem");
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("phase-idem", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal));

    let resp = engine.handle_request(GuardRequest::SessionAdvancePhase {
        target_phase: SessionPhase::Run,
        cert_chain: None,
    });
    assert!(matches!(resp, GuardResponse::Ok { .. }));
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(!frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::SessionPhaseChanged { .. })));
}

#[test]
fn chaos_session_phase_run_survives_valid_policy_hot_reload() {
    let tmp = TempDirGuard::new("phase_survive_ok");
    let policy_path = tmp.path().join("policy.toml");
    let v1 = base_reload_toml("phase-rel-v1", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Setup), None)
        .with_reloader(reloader);

    assert!(matches!(
        engine.handle_request(GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Run,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));

    let v2 = base_reload_toml("phase-rel-v2", Some("wget"));
    std::fs::write(&policy_path, &v2).unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Ok { .. }
    ));

    // Phase stays Run even though reloaded manifest declares [session.setup].
    assert_eq!(engine.current_session_phase(), SessionPhase::Run);
    assert_eq!(
        engine.effective_policy().manifest.network.egress_mode,
        wardline_policy::EgressMode::Blocked
    );
}

#[test]
fn chaos_session_phase_run_survives_rejected_and_failed_reloads() {
    let tmp = TempDirGuard::new("phase_survive_err");
    let policy_path = tmp.path().join("policy.toml");
    let v1 = base_reload_toml("phase-err-v1", None);
    std::fs::write(&policy_path, &v1).unwrap();

    let policy = CompiledPolicy::from_toml_str(&v1).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Setup), None)
        .with_reloader(reloader);

    assert!(matches!(
        engine.handle_request(GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Run,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));

    // Rejected weakening + failed syntax error both leave Run phase untouched.
    std::fs::write(
        &policy_path,
        v1.replace(r#"binaries = ["nc", "curl"]"#, "binaries = []"),
    )
    .unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));
    assert_eq!(engine.current_session_phase(), SessionPhase::Run);

    std::fs::write(&policy_path, "broken [[[").unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));
    assert_eq!(engine.current_session_phase(), SessionPhase::Run);
}

#[test]
fn chaos_session_state_none_defaults_to_run_and_rejects_setup() {
    let tmp = TempDirGuard::new("phase_none");
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("phase-none", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    assert_eq!(engine.current_session_phase(), SessionPhase::Run);
    assert!(matches!(
        engine.handle_request(GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Setup,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));
}

// ============================================================================
// Section 3: Panic Freeze Killswitch (`.tainted` + `trigger_panic_freeze`) (4 tests)
// ============================================================================

#[test]
fn chaos_trigger_panic_freeze_creates_tainted_marker_and_terminal_frame() {
    let tmp = TempDirGuard::new("freeze_frame");
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 1).unwrap();

    let frame = trigger_panic_freeze(&wal, now_unix_ms(), "integrity anomaly").unwrap();
    assert!(matches!(
        frame.event,
        AuditEvent::PanicFreeze { ref reason } if reason == "integrity anomaly"
    ));
    assert!(is_tainted_marker_present(&wal_path));

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(matches!(
        check_not_frozen(&wal_path, &frames),
        Err(LogError::PanicFrozen(_))
    ));
}

#[test]
fn chaos_panic_freeze_locks_down_all_subsequent_guard_actions() {
    let tmp = TempDirGuard::new("freeze_engine");
    std::fs::write(tmp.path().join("allowed.txt"), b"safe").unwrap();
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 1).unwrap();
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("freeze-guard", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal));

    // Before freeze, read succeeds.
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "allowed.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));

    // Trigger panic freeze on the same WAL path via external writer handle.
    let ext_wal = WalWriter::new(&wal_path, None, 1).unwrap();
    trigger_panic_freeze(&ext_wal, now_unix_ms(), "killswitch tripped").unwrap();

    // Every action requiring intent recording fails closed immediately!
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "allowed.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "after_freeze.txt".into(),
            content_b64: B64.encode(b"blocked"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::RunTool {
            executable: "cargo".into(),
            args: vec![],
            working_dir: None,
            env_overrides: vec![],
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::HttpFetch {
            method: NetMethod::Get,
            url: "https://api.github.com/repos/a/b".into(),
            headers: vec![],
            body_b64: None,
            grant_id: None,
            timeout_ms: None,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(!tmp.path().join("after_freeze.txt").exists());
}

#[test]
fn chaos_preexisting_tainted_marker_blocks_wal_reopen() {
    let tmp = TempDirGuard::new("freeze_reopen");
    let wal_path = tmp.path().join("audit.wlog");
    let marker = tainted_marker_path(&wal_path);
    std::fs::write(&marker, b"seq=0 reason=operator_freeze\n").unwrap();

    assert!(matches!(
        WalWriter::new(&wal_path, None, 1),
        Err(LogError::PanicFrozen(_))
    ));
}

#[test]
fn chaos_dynamic_tainted_marker_freezes_live_guard_engine() {
    let tmp = TempDirGuard::new("freeze_dynamic");
    std::fs::write(tmp.path().join("file.txt"), b"data").unwrap();
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 1).unwrap();
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("freeze-dyn", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal));

    // Drop .tainted marker directly while engine is live.
    let marker = tainted_marker_path(&wal_path);
    std::fs::write(&marker, b"seq=live reason=external_killswitch\n").unwrap();

    let denied = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "file.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    match denied {
        GuardResponse::Denied { reason, .. } => assert!(reason.contains("fail-closed")),
        other => panic!("expected fail-closed Denied after .tainted marker, got {other:?}"),
    }
}

// ============================================================================
// Section 4: Transactional CoW Escrow Lifecycle (9 tests)
// ============================================================================

#[test]
fn chaos_escrow_staged_writes_leave_host_workspace_untouched_until_commit() {
    let tmp = TempDirGuard::new("escrow_stage");
    std::fs::write(tmp.path().join("existing.txt"), b"original-v1").unwrap();
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("escrow-stage", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), None);

    let begin: EscrowBeginPayload = match engine.handle_request(GuardRequest::EscrowBegin {
        label: Some("stage-tx".into()),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok EscrowBegin, got {other:?}"),
    };
    assert!(!begin.tx_id.is_empty());

    // Modify existing file and create two new files inside escrow.
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "existing.txt".into(),
            content_b64: B64.encode(b"modified-in-shadow"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "new_a.txt".into(),
            content_b64: B64.encode(b"alpha"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "new_b.txt".into(),
            content_b64: B64.encode(b"beta"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));

    // Host workspace MUST still be 100% untouched before commit!
    assert_eq!(
        std::fs::read(tmp.path().join("existing.txt")).unwrap(),
        b"original-v1"
    );
    assert!(!tmp.path().join("new_a.txt").exists());
    assert!(!tmp.path().join("new_b.txt").exists());

    // EscrowStatus reports active diff with 2 added + 1 modified.
    let status: EscrowStatusPayload = match engine.handle_request(GuardRequest::EscrowStatus) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok EscrowStatus, got {other:?}"),
    };
    assert!(status.active);
    let diff = status.diff.expect("diff present while active");
    assert_eq!(diff.added.len(), 2);
    assert_eq!(diff.modified.len(), 1);
}

#[test]
fn chaos_escrow_rollback_discards_multiple_writes_and_logs_audit() {
    let tmp = TempDirGuard::new("escrow_rb");
    std::fs::write(tmp.path().join("keep.txt"), b"keep-me").unwrap();
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("escrow-rb", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal));

    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("rollback-tx".into()),
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    for idx in 0..3 {
        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileWrite {
                path: format!("discard_{idx}.txt"),
                content_b64: B64.encode(b"ephemeral"),
                append: false,
                cert_chain: None,
                approval_ticket_id: None,
            }),
            GuardResponse::Ok { .. }
        ));
    }
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "keep.txt".into(),
            content_b64: B64.encode(b"corrupted"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));

    let rb: EscrowRollbackPayload =
        match engine.handle_request(GuardRequest::EscrowRollback { cert_chain: None }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected Ok EscrowRollback, got {other:?}"),
        };
    assert!(rb.rolled_back);

    let status: EscrowStatusPayload = match engine.handle_request(GuardRequest::EscrowStatus) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok EscrowStatus, got {other:?}"),
    };
    assert!(!status.active);

    assert_eq!(
        std::fs::read(tmp.path().join("keep.txt")).unwrap(),
        b"keep-me"
    );
    for idx in 0..3 {
        assert!(!tmp.path().join(format!("discard_{idx}.txt")).exists());
    }
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::EscrowRolledBack { .. })));
}

#[test]
fn chaos_escrow_commit_atomically_materializes_writes_and_logs_audit() {
    let tmp = TempDirGuard::new("escrow_commit");
    std::fs::write(tmp.path().join("base.txt"), b"v1").unwrap();
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("escrow-commit", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal));

    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("commit-tx".into()),
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "base.txt".into(),
            content_b64: B64.encode(b"v2-committed"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "created.txt".into(),
            content_b64: B64.encode(b"fresh-file"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));

    let commit: EscrowCommitPayload = match engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok EscrowCommit, got {other:?}"),
    };
    assert_eq!(commit.report.files_written, 2);
    assert_eq!(
        std::fs::read(tmp.path().join("base.txt")).unwrap(),
        b"v2-committed"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("created.txt")).unwrap(),
        b"fresh-file"
    );
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::EscrowCommitted { .. })));
}

#[test]
fn chaos_escrow_auto_rolls_back_on_engine_drop_before_commit() {
    let tmp = TempDirGuard::new("escrow_drop");
    std::fs::write(tmp.path().join("host.txt"), b"unmodified").unwrap();
    let wal_path = tmp.path().join("audit.wlog");
    {
        let wal = WalWriter::new(&wal_path, None, 2).unwrap();
        let policy = CompiledPolicy::from_toml_str(&base_reload_toml("escrow-drop", None)).unwrap();
        let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal));

        assert!(matches!(
            engine.handle_request(GuardRequest::EscrowBegin {
                label: None,
                cert_chain: None,
            }),
            GuardResponse::Ok { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileWrite {
                path: "host.txt".into(),
                content_b64: B64.encode(b"uncommitted"),
                append: false,
                cert_chain: None,
                approval_ticket_id: None,
            }),
            GuardResponse::Ok { .. }
        ));
    }

    assert_eq!(
        std::fs::read(tmp.path().join("host.txt")).unwrap(),
        b"unmodified"
    );
    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::EscrowRolledBack { .. })));
}

#[test]
fn chaos_escrow_double_begin_fails_cleanly_preserving_first_tx() {
    let tmp = TempDirGuard::new("escrow_double");
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("escrow-dbl", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), None);

    let first: EscrowBeginPayload = match engine.handle_request(GuardRequest::EscrowBegin {
        label: Some("tx1".into()),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok first begin, got {other:?}"),
    };

    let second = engine.handle_request(GuardRequest::EscrowBegin {
        label: Some("tx2".into()),
        cert_chain: None,
    });
    assert!(matches!(
        second,
        GuardResponse::Error { ref code, .. } if code == "escrow_already_active"
    ));

    let status: EscrowStatusPayload = match engine.handle_request(GuardRequest::EscrowStatus) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok EscrowStatus, got {other:?}"),
    };
    assert_eq!(status.tx_id.as_deref(), Some(first.tx_id.as_str()));
}

#[test]
fn chaos_escrow_commit_without_begin_fails_cleanly() {
    let tmp = TempDirGuard::new("escrow_no_begin_c");
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("escrow-nc", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), None);

    let resp = engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: None,
    });
    assert!(matches!(
        resp,
        GuardResponse::Error { ref code, .. } if code == "no_active_escrow"
    ));
}

#[test]
fn chaos_escrow_rollback_without_begin_fails_cleanly() {
    let tmp = TempDirGuard::new("escrow_no_begin_r");
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("escrow-nr", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), None);

    let resp = engine.handle_request(GuardRequest::EscrowRollback { cert_chain: None });
    assert!(matches!(
        resp,
        GuardResponse::Error { ref code, .. } if code == "no_active_escrow"
    ));
}

#[test]
fn chaos_escrow_status_when_inactive_reports_inactive() {
    let tmp = TempDirGuard::new("escrow_idle");
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("escrow-idle", None)).unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), None);

    let status: EscrowStatusPayload = match engine.handle_request(GuardRequest::EscrowStatus) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok EscrowStatus, got {other:?}"),
    };
    assert!(!status.active);
    assert!(status.tx_id.is_none());
    assert!(status.diff.is_none());
}

#[test]
fn chaos_escrow_commit_approval_binds_diff_digest_against_post_approval_mutation() {
    let tmp = TempDirGuard::new("escrow_appr_bind");
    let approvals_path = tmp.path().join("approvals.redb");
    let engine_approvals = ApprovalStore::open(&approvals_path).unwrap();
    let op_approvals = ApprovalStore::open(&approvals_path).unwrap();

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "escrow-appr"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["."]
workspace_write = ["."]

[approvals]
require_on_write = false

[provenance]
enabled = true
require_approval_on_escrow_commit = true
"#,
    )
    .unwrap();
    let mut engine = make_engine(
        policy,
        tmp.path(),
        Some(engine_approvals),
        Some(SessionPhase::Run),
        None,
    );

    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("reviewed".into()),
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "a.txt".into(),
            content_b64: B64.encode(b"approved-v1"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));

    let ticket1 = match engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: None,
    }) {
        GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
        other => panic!("expected ApprovalRequired for EscrowCommit, got {other:?}"),
    };
    op_approvals
        .approve(ticket1, "operator", now_unix_secs(), None)
        .unwrap();

    // Sneak an extra write into escrow AFTER approval -> diff_digest changes -> commit fails closed!
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "sneaky.txt".into(),
            content_b64: B64.encode(b"backdoor"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowCommit {
            approval_ticket_id: Some(ticket1),
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(!tmp.path().join("sneaky.txt").exists());
}

// ============================================================================
// Section 5: Single-Use Approval Ticket Lifecycle & Binding (6 tests)
// ============================================================================

fn write_approval_policy() -> CompiledPolicy {
    CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "approval-strict"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["."]
workspace_write = ["."]

[approvals]
require_on_write = true
require_on_network_post = true
default_ttl_secs = 300
"#,
    )
    .unwrap()
}

#[test]
fn chaos_approval_approve_execute_then_replay_fails_closed() {
    let tmp = TempDirGuard::new("appr_replay");
    let db = tmp.path().join("approvals.redb");
    let eng_store = ApprovalStore::open(&db).unwrap();
    let op_store = ApprovalStore::open(&db).unwrap();
    let mut engine = make_engine(
        write_approval_policy(),
        tmp.path(),
        Some(eng_store),
        Some(SessionPhase::Run),
        None,
    );

    let first = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "target.txt".into(),
        content_b64: B64.encode(b"single-use-content"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    let ticket_id = match first {
        GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    op_store
        .approve(ticket_id, "admin", now_unix_secs(), None)
        .unwrap();

    // First consumption succeeds.
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "target.txt".into(),
            content_b64: B64.encode(b"single-use-content"),
            append: false,
            cert_chain: None,
            approval_ticket_id: Some(ticket_id),
        }),
        GuardResponse::Ok { .. }
    ));
    assert_eq!(
        std::fs::read(tmp.path().join("target.txt")).unwrap(),
        b"single-use-content"
    );

    // Replaying the exact same ticket fails closed.
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "target.txt".into(),
            content_b64: B64.encode(b"single-use-content"),
            append: false,
            cert_chain: None,
            approval_ticket_id: Some(ticket_id),
        }),
        GuardResponse::Denied { .. }
    ));
}

#[test]
fn chaos_approval_deny_blocks_execution_and_leaves_file_unwritten() {
    let tmp = TempDirGuard::new("appr_deny");
    let db = tmp.path().join("approvals.redb");
    let eng_store = ApprovalStore::open(&db).unwrap();
    let op_store = ApprovalStore::open(&db).unwrap();
    let mut engine = make_engine(
        write_approval_policy(),
        tmp.path(),
        Some(eng_store),
        Some(SessionPhase::Run),
        None,
    );

    let ticket_id = match engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "denied.txt".into(),
        content_b64: B64.encode(b"nope"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    }) {
        GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };

    let denied_ticket = op_store.deny(ticket_id, "admin", now_unix_secs()).unwrap();
    assert_eq!(denied_ticket.status, ApprovalStatus::Denied);

    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "denied.txt".into(),
            content_b64: B64.encode(b"nope"),
            append: false,
            cert_chain: None,
            approval_ticket_id: Some(ticket_id),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(!tmp.path().join("denied.txt").exists());
}

#[test]
fn chaos_approval_expired_ticket_fails_closed() {
    let tmp = TempDirGuard::new("appr_exp");
    let store = ApprovalStore::open(&tmp.path().join("approvals.redb")).unwrap();
    let action = ActionRequest::FsWrite {
        path: "out.txt".into(),
    };
    let digest = compute_bound_action_digest(&action, "p1", "fs_write:out", b"v1").unwrap();

    let ticket = store
        .submit_request(digest, "fs_write:out", "review", 1_750_000_000, 30)
        .unwrap();
    store
        .approve(ticket.ticket_id, "admin", 1_750_000_010, None)
        .unwrap();

    // Consuming after expires_at_unix (1_750_000_030) fails with Expired.
    let err = store
        .consume(ticket.ticket_id, digest, 1_750_000_031)
        .unwrap_err();
    assert!(matches!(err, ApprovalError::Expired(id) if id == ticket.ticket_id));
    assert_eq!(
        store.get(ticket.ticket_id).unwrap().status,
        ApprovalStatus::Expired
    );
}

#[test]
fn chaos_approval_swapping_target_path_fails_digest_binding() {
    let tmp = TempDirGuard::new("appr_swap_path");
    let db = tmp.path().join("approvals.redb");
    let eng_store = ApprovalStore::open(&db).unwrap();
    let op_store = ApprovalStore::open(&db).unwrap();
    let mut engine = make_engine(
        write_approval_policy(),
        tmp.path(),
        Some(eng_store),
        Some(SessionPhase::Run),
        None,
    );

    let ticket_id = match engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "benign.txt".into(),
        content_b64: B64.encode(b"payload"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    }) {
        GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    op_store
        .approve(ticket_id, "admin", now_unix_secs(), None)
        .unwrap();

    // Reuse approved ticket on a DIFFERENT target path -> MUST fail closed!
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "critical.txt".into(),
            content_b64: B64.encode(b"payload"),
            append: false,
            cert_chain: None,
            approval_ticket_id: Some(ticket_id),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(!tmp.path().join("critical.txt").exists());
}

#[test]
fn chaos_approval_swapping_content_or_append_flag_fails_digest_binding() {
    let tmp = TempDirGuard::new("appr_swap_body");
    let db = tmp.path().join("approvals.redb");
    let eng_store = ApprovalStore::open(&db).unwrap();
    let op_store = ApprovalStore::open(&db).unwrap();
    let mut engine = make_engine(
        write_approval_policy(),
        tmp.path(),
        Some(eng_store),
        Some(SessionPhase::Run),
        None,
    );

    let ticket_id = match engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "report.txt".into(),
        content_b64: B64.encode(b"approved-body"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    }) {
        GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    op_store
        .approve(ticket_id, "admin", now_unix_secs(), None)
        .unwrap();

    // Swapping payload content fails closed.
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "report.txt".into(),
            content_b64: B64.encode(b"malicious-body"),
            append: false,
            cert_chain: None,
            approval_ticket_id: Some(ticket_id),
        }),
        GuardResponse::Denied { .. }
    ));
    // Swapping append=false -> append=true fails closed.
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "report.txt".into(),
            content_b64: B64.encode(b"approved-body"),
            append: true,
            cert_chain: None,
            approval_ticket_id: Some(ticket_id),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(!tmp.path().join("report.txt").exists());
}

#[test]
fn chaos_approval_swapping_url_or_binary_on_approved_ticket_fails_digest_binding() {
    let tmp = TempDirGuard::new("appr_swap_net_exec");
    let store = ApprovalStore::open(&tmp.path().join("approvals.redb")).unwrap();

    // Network URL swap
    let net_orig = ActionRequest::NetworkRequest {
        method: NetMethod::Post,
        url: "https://api.github.com/repos/org/good".into(),
        grant_id: None,
    };
    let net_swapped = ActionRequest::NetworkRequest {
        method: NetMethod::Post,
        url: "https://api.github.com/repos/org/evil".into(),
        grant_id: None,
    };
    let d_net_orig = compute_bound_action_digest(&net_orig, "p1", "net:post", b"{}").unwrap();
    let d_net_swap = compute_bound_action_digest(&net_swapped, "p1", "net:post", b"{}").unwrap();
    let t_net = store
        .submit_request(d_net_orig, "net:post", "http post", 1000, 60)
        .unwrap();
    store.approve(t_net.ticket_id, "op", 1005, None).unwrap();
    assert!(matches!(
        store.consume(t_net.ticket_id, d_net_swap, 1010),
        Err(ApprovalError::DigestMismatch(_))
    ));

    // ProcessExec binary swap
    let exec_orig = ActionRequest::ProcessExec {
        executable: "cargo".into(),
        args: vec!["test".into()],
    };
    let exec_swapped = ActionRequest::ProcessExec {
        executable: "git".into(),
        args: vec!["push".into()],
    };
    let d_exec_orig = compute_bound_action_digest(&exec_orig, "p1", "exec", b"").unwrap();
    let d_exec_swap = compute_bound_action_digest(&exec_swapped, "p1", "exec", b"").unwrap();
    let t_exec = store
        .submit_request(d_exec_orig, "exec", "run tool", 1000, 60)
        .unwrap();
    store.approve(t_exec.ticket_id, "op", 1005, None).unwrap();
    assert!(matches!(
        store.consume(t_exec.ticket_id, d_exec_swap, 1010),
        Err(ApprovalError::DigestMismatch(_))
    ));
}

// ============================================================================
// Section 6: Secondary Cedar ABAC Policy Intersection (4 tests)
// ============================================================================

#[test]
fn chaos_cedar_forbid_overrides_toml_allow_on_read_and_write() {
    let tmp = TempDirGuard::new("cedar_forbid");
    std::fs::write(tmp.path().join("public.txt"), b"ok").unwrap();
    std::fs::write(tmp.path().join("restricted.txt"), b"secret").unwrap();
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 2).unwrap();

    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("cedar-base", None)).unwrap();
    let cedar = CedarEvaluator::from_cedar_str(
        r#"
permit(principal == Wardline::Principal::"agent", action == Wardline::Action::"fs_read", resource);
permit(principal == Wardline::Principal::"agent", action == Wardline::Action::"fs_write", resource);
forbid(principal, action == Wardline::Action::"fs_read", resource == Wardline::Path::"restricted.txt");
forbid(principal, action == Wardline::Action::"fs_write", resource == Wardline::Path::"restricted.txt");
"#,
    )
    .unwrap();
    let mut engine =
        make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), Some(wal)).with_cedar(cedar);

    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "public.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "restricted.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "restricted.txt".into(),
            content_b64: B64.encode(b"overwrite"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert_eq!(
        std::fs::read(tmp.path().join("restricted.txt")).unwrap(),
        b"secret"
    );
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames.iter().any(|f| matches!(
        &f.event,
        AuditEvent::PolicyDecision { decision, reason, .. }
            if decision == "deny" && reason.contains("Cedar ABAC")
    )));
}

#[test]
fn chaos_cedar_default_deny_blocks_unpermitted_actions() {
    let tmp = TempDirGuard::new("cedar_def_deny");
    std::fs::write(tmp.path().join("doc.txt"), b"hello").unwrap();
    let policy = CompiledPolicy::from_toml_str(&base_reload_toml("cedar-dd", None)).unwrap();
    // Only permits fs_read; fs_write has no permit rule -> default-deny!
    let cedar = CedarEvaluator::from_cedar_str(
        r#"
permit(principal == Wardline::Principal::"agent", action == Wardline::Action::"fs_read", resource);
"#,
    )
    .unwrap();
    let mut engine =
        make_engine(policy, tmp.path(), None, Some(SessionPhase::Run), None).with_cedar(cedar);

    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "doc.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "blocked_write.txt".into(),
            content_b64: B64.encode(b"nope"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(!tmp.path().join("blocked_write.txt").exists());
}

#[test]
fn chaos_cedar_when_and_unless_enforce_phase_taint_and_isolation_live() {
    let tmp = TempDirGuard::new("cedar_ctx");
    std::fs::write(tmp.path().join("doc.txt"), b"hello").unwrap();
    let (port, handle) = spawn_single_http_200(b"untrusted");

    let policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "cedar-ctx"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["."]
workspace_write = ["."]

[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{port}/**"]

[approvals]
require_on_write = false
require_on_network_post = false

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = false
deny_mutating_when_tainted = false
"#
    ))
    .unwrap();

    // Permit fs_read ONLY in Run phase with isolation L1 and untainted; permit net_fetch always.
    let cedar = CedarEvaluator::from_cedar_str(
        r#"
permit(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"fs_read",
    resource
) when {
    context.session_phase == "run" && context.isolation_tier == "L1"
} unless {
    context.tainted
};
permit(
    principal == Wardline::Principal::"agent",
    action == Wardline::Action::"net_fetch",
    resource
);
"#,
    )
    .unwrap();

    let mut engine =
        make_engine(policy, tmp.path(), None, Some(SessionPhase::Setup), None).with_cedar(cedar);

    // 1) In Setup phase -> Cedar denies fs_read.
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "doc.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));

    // 2) Advance to Run phase -> untainted + L1 + Run -> Cedar allows fs_read.
    assert!(matches!(
        engine.handle_request(GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Run,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "doc.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));

    // 3) Fetch untrusted HTTP -> session becomes tainted -> `unless { context.tainted }` blocks fs_read!
    let fetch = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/taint"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(3000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    handle.join().unwrap();
    assert!(matches!(fetch, GuardResponse::Ok { .. }));

    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "doc.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));
}

#[test]
fn chaos_cedar_fails_closed_on_invalid_syntax_unknown_attr_depth_and_non_bool() {
    // Syntax error
    assert!(CedarEvaluator::from_cedar_str("permit(principal, action").is_err());
    // Unknown context attribute
    assert!(CedarEvaluator::from_cedar_str(
        r#"permit(principal, action, resource) when { context.nonexistent == "x" };"#
    )
    .is_err());
    // Excessive expression nesting depth (> MAX_EXPR_DEPTH)
    let deep = format!(
        "permit(principal, action, resource) when {{ {}true{} }};",
        "(".repeat(40),
        ")".repeat(40)
    );
    assert!(CedarEvaluator::from_cedar_str(&deep).is_err());

    // Non-boolean condition fails closed at evaluation time with Decision::Deny
    let non_bool = CedarEvaluator::from_cedar_str(
        r#"permit(principal, action, resource) when { "not_a_bool" };"#,
    )
    .unwrap();
    let dec = non_bool.evaluate(
        &ActionRequest::FsRead {
            path: "doc.txt".into(),
        },
        &AbacContext::default(),
    );
    assert!(matches!(dec, Decision::Deny { .. }));
}
