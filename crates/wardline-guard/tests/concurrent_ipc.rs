#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::ApprovalStore;
use wardline_guard::protocol::{
    EscrowBeginPayload, EscrowStatusPayload, ProvenanceStatusPayload, RunToolPayload,
};
use wardline_guard::{
    handle_request_shared, send_pipe_request_with_timeout, serve_hardened_pipe_concurrent,
    ConsoleSnapshotPayload, GuardEngine, GuardRequest, GuardResponse, GuardRuntimeConfig,
    PipeClient, PolicyReloader, SubagentListPayload, SubagentRevokePayload, SubagentSpawnPayload,
};
use wardline_log::{read_log_frames, verify_log_file, AuditEvent, WalWriter};
use wardline_policy::{CompiledPolicy, SessionPhase, SessionState};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wardline_conc_{tag}_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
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

struct TestEndpoint {
    pipe_name: String,
    #[cfg(unix)]
    sock_dir: PathBuf,
}

impl TestEndpoint {
    fn new(tag: &str) -> Self {
        let short_id = (Uuid::new_v4().as_u128() & 0xffff_ffff) as u32;
        #[cfg(windows)]
        {
            Self {
                pipe_name: format!(
                    r"\\.\pipe\wardline_conc_{tag}_{}_{:08x}",
                    std::process::id(),
                    short_id
                ),
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let sock_dir = PathBuf::from("/tmp").join(format!(
                "wl_c_{tag}_{}_{:08x}",
                std::process::id(),
                short_id
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&sock_dir)
                .unwrap();
            let pipe_name = sock_dir.join("g.sock").to_string_lossy().into_owned();
            Self {
                pipe_name,
                sock_dir,
            }
        }
    }

    fn name(&self) -> &str {
        &self.pipe_name
    }
}

impl Drop for TestEndpoint {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = std::fs::remove_dir_all(&self.sock_dir);
        }
    }
}

struct RunningServer {
    endpoint: TestEndpoint,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RunningServer {
    fn start(tag: &str, engine: GuardEngine) -> Self {
        let endpoint = TestEndpoint::new(tag);
        let pipe_srv = endpoint.name().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel();
        let shared = Arc::new(Mutex::new(engine));
        let srv_engine = Arc::clone(&shared);
        let handle = thread::spawn(move || {
            serve_hardened_pipe_concurrent(&pipe_srv, &srv_engine, stop_srv, None, Some(tx))
                .expect("concurrent pipe server should run cleanly");
        });
        rx.recv_timeout(Duration::from_secs(5))
            .expect("concurrent pipe server did not signal ready");
        Self {
            endpoint,
            stop,
            handle: Some(handle),
        }
    }

    fn pipe_name(&self) -> &str {
        self.endpoint.name()
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            h.join().expect("server thread panicked");
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn slow_sleep_cmd(tag: &str) -> (String, Vec<String>, String) {
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let ping = PathBuf::from(sys_root)
            .join("System32")
            .join("ping.exe")
            .to_string_lossy()
            .into_owned();
        let payload_len = if tag == "worker-b" { "48" } else { "40" };
        let expected_marker = format!("with {payload_len} bytes of data");
        (
            ping,
            vec![
                "-n".into(),
                "3".into(),
                "-l".into(),
                payload_len.into(),
                "127.0.0.1".into(),
            ],
            expected_marker,
        )
    }
    #[cfg(unix)]
    {
        let marker = format!("wardline-marker-{tag}");
        let script = format!("sleep 2; echo {marker}");
        ("/bin/sh".into(), vec!["-c".into(), script], marker)
    }
}

fn fast_tool_cmd() -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let whoami = PathBuf::from(sys_root)
            .join("System32")
            .join("whoami.exe")
            .to_string_lossy()
            .into_owned();
        (whoami, Vec::new())
    }
    #[cfg(unix)]
    {
        let bin = ["/bin/echo", "/usr/bin/echo", "/usr/bin/id"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .unwrap_or("/bin/sh");
        if bin.ends_with("echo") {
            (bin.to_string(), vec!["ok".into()])
        } else {
            (bin.to_string(), Vec::new())
        }
    }
}

fn l0_policy_toml(workspace_mode: &str, with_session_phases: bool) -> String {
    let session_block = if with_session_phases {
        r#"
[session.setup]
egress_mode = "blocked"

[session.run]
egress_mode = "blocked"
"#
    } else {
        ""
    };
    format!(
        r#"
version = 1
name = "concurrent-ipc-test"

[execution]
isolation = "L0"
deny_lolbins = false
deny_scripts = false
allow_inline_shell = true
timeout_ms = 15000

[filesystem]
workspace_mode = "{workspace_mode}"
workspace_read = ["."]
workspace_write = ["./out"]

[network]
egress_mode = "blocked"

[approvals]
require_on_write = false
require_on_network_post = false

[provenance]
enabled = true
taint_external_http = true
deny_mutating_when_tainted = false
require_approval_when_tainted = false
{session_block}
"#
    )
}

#[test]
fn test_1_slow_run_tool_does_not_block_control_plane_requests() {
    let tmp = TempDirGuard::new("t1");
    let ws = tmp.path().join("ws");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(ws.join("out")).unwrap();
    std::fs::create_dir_all(&state).unwrap();

    let policy_toml = l0_policy_toml("in_place", false);
    let policy_path = state.join("wardline.v1.toml");
    std::fs::write(&policy_path, &policy_toml).unwrap();
    let policy = CompiledPolicy::from_toml_str(&policy_toml).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let approvals = ApprovalStore::open(&state.join("approvals.redb")).unwrap();
    let wal = WalWriter::new(state.join("audit.wlog"), None, 0).unwrap();

    let engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: ws,
        vault: None,
        approvals: Some(approvals),
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(wal),
        cert_root_pubkey: None,
        require_cert: false,
    })
    .with_reloader(reloader);

    let srv = RunningServer::start("t1", engine);
    let pipe = srv.pipe_name().to_string();

    let (exe, args, expected_marker) = slow_sleep_cmd("t1");
    let client1_done = Arc::new(AtomicBool::new(false));
    let client1_done_bg = Arc::clone(&client1_done);
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let pipe_c1 = pipe.clone();

    let c1 = thread::spawn(move || {
        let mut client = PipeClient::connect(&pipe_c1).unwrap();
        let _ = started_tx.send(());
        let resp = client
            .request(&GuardRequest::RunTool {
                executable: exe,
                args,
                working_dir: None,
                env_overrides: vec![],
                cert_chain: None,
                approval_ticket_id: None,
            })
            .unwrap();
        client1_done_bg.store(true, Ordering::Release);
        resp
    });

    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    // Give Client 1 time to enter Phase 2 (`backend.execute`).
    thread::sleep(Duration::from_millis(350));

    let mut c2 = PipeClient::connect(&pipe).unwrap();
    let t0 = Instant::now();

    let snap = c2
        .request(&GuardRequest::ConsoleSnapshot { cert_chain: None })
        .unwrap();
    match snap {
        GuardResponse::Ok { payload } => {
            let parsed: ConsoleSnapshotPayload = serde_json::from_value(payload).unwrap();
            assert_eq!(parsed.policy_name, "concurrent-ipc-test");
        }
        other => panic!("expected ConsoleSnapshot Ok, got {other:?}"),
    }

    let reload = c2
        .request(&GuardRequest::PolicyReload { cert_chain: None })
        .unwrap();
    assert!(
        matches!(reload, GuardResponse::Ok { .. }),
        "expected PolicyReload Ok, got {reload:?}"
    );

    let subs = c2
        .request(&GuardRequest::SubagentList { cert_chain: None })
        .unwrap();
    match subs {
        GuardResponse::Ok { payload } => {
            let parsed: SubagentListPayload = serde_json::from_value(payload).unwrap();
            assert!(parsed.subagents.is_empty());
        }
        other => panic!("expected SubagentList Ok, got {other:?}"),
    }

    let health = c2.request(&GuardRequest::Health).unwrap();
    assert!(matches!(health, GuardResponse::Ok { .. }));

    let c2_elapsed = t0.elapsed();
    assert!(
        !client1_done.load(Ordering::Acquire),
        "Client 2 control-plane requests must complete while Client 1's slow RunTool is still in flight (c2_elapsed={c2_elapsed:?})"
    );
    let c2_budget = if cfg!(debug_assertions) {
        Duration::from_millis(1_200)
    } else {
        Duration::from_millis(400)
    };
    assert!(
        c2_elapsed < c2_budget,
        "Client 2 control-plane batch took too long while RunTool was in flight: {c2_elapsed:?}"
    );

    drop(c2);
    let c1_resp = c1.join().unwrap();
    match c1_resp {
        GuardResponse::Ok { payload } => {
            let out: RunToolPayload = serde_json::from_value(payload).unwrap();
            assert!(
                out.stdout_utf8_lossy.contains(&expected_marker),
                "expected marker '{expected_marker}' in stdout: {:?} (status={:?}, exit={}, stderr={:?}, detail={:?})",
                out.stdout_utf8_lossy,
                out.status,
                out.exit_code,
                out.stderr_utf8_lossy,
                out.detail
            );
        }
        other => panic!("expected Client 1 RunTool Ok, got {other:?}"),
    }

    srv.shutdown();
}

#[test]
fn test_2_two_concurrent_run_tools_execute_in_parallel_with_isolated_outputs() {
    let tmp = TempDirGuard::new("t2");
    let ws = tmp.path().join("ws");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(ws.join("out")).unwrap();
    std::fs::create_dir_all(&state).unwrap();

    let wal_path = state.join("audit.wlog");
    let wal = WalWriter::new(wal_path.clone(), None, 0).unwrap();
    let policy = CompiledPolicy::from_toml_str(&l0_policy_toml("in_place", false)).unwrap();

    let engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: ws,
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(wal),
        cert_root_pubkey: None,
        require_cert: false,
    });

    let srv = RunningServer::start("t2", engine);
    let pipe = srv.pipe_name().to_string();

    let (exe_a, args_a, marker_a) = slow_sleep_cmd("worker-a");
    let (exe_b, args_b, marker_b) = slow_sleep_cmd("worker-b");
    let barrier = Arc::new(Barrier::new(3));

    let b1 = Arc::clone(&barrier);
    let p1 = pipe.clone();
    let t1 = thread::spawn(move || {
        let mut client = PipeClient::connect(&p1).unwrap();
        b1.wait();
        let start = Instant::now();
        let resp = client
            .request(&GuardRequest::RunTool {
                executable: exe_a,
                args: args_a,
                working_dir: None,
                env_overrides: vec![],
                cert_chain: None,
                approval_ticket_id: None,
            })
            .unwrap();
        (resp, start.elapsed())
    });

    let b2 = Arc::clone(&barrier);
    let p2 = pipe.clone();
    let t2 = thread::spawn(move || {
        let mut client = PipeClient::connect(&p2).unwrap();
        b2.wait();
        let start = Instant::now();
        let resp = client
            .request(&GuardRequest::RunTool {
                executable: exe_b,
                args: args_b,
                working_dir: None,
                env_overrides: vec![],
                cert_chain: None,
                approval_ticket_id: None,
            })
            .unwrap();
        (resp, start.elapsed())
    });

    barrier.wait();
    let wall_start = Instant::now();
    let (resp_a, dur_a) = t1.join().unwrap();
    let (resp_b, dur_b) = t2.join().unwrap();
    let wall_total = wall_start.elapsed();

    let out_a: RunToolPayload = match resp_a {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("worker A failed: {other:?}"),
    };
    let out_b: RunToolPayload = match resp_b {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("worker B failed: {other:?}"),
    };

    assert!(
        out_a.stdout_utf8_lossy.contains(&marker_a) && !out_a.stdout_utf8_lossy.contains(&marker_b),
        "worker A output was not isolated: {:?} (status={:?}, exit={}, stderr={:?}, detail={:?})",
        out_a.stdout_utf8_lossy,
        out_a.status,
        out_a.exit_code,
        out_a.stderr_utf8_lossy,
        out_a.detail
    );
    assert!(
        out_b.stdout_utf8_lossy.contains(&marker_b) && !out_b.stdout_utf8_lossy.contains(&marker_a),
        "worker B output was not isolated: {:?} (status={:?}, exit={}, stderr={:?}, detail={:?})",
        out_b.stdout_utf8_lossy,
        out_b.status,
        out_b.exit_code,
        out_b.stderr_utf8_lossy,
        out_b.detail
    );

    let sum_individual = dur_a + dur_b;
    assert!(
        wall_total < sum_individual.mul_f64(0.85),
        "expected parallel execution (wall_total={wall_total:?} < 85% of dur_a+dur_b={sum_individual:?}; dur_a={dur_a:?}, dur_b={dur_b:?})"
    );

    srv.shutdown();

    verify_log_file(&wal_path, None).expect("WAL must verify cleanly after concurrent tools");
    let frames = read_log_frames(&wal_path).unwrap();
    let spawned_count = frames
        .iter()
        .filter(|f| matches!(f.event, AuditEvent::SandboxSpawned { .. }))
        .count();
    let exited_count = frames
        .iter()
        .filter(|f| matches!(f.event, AuditEvent::SandboxExited { .. }))
        .count();
    assert_eq!(spawned_count, 2);
    assert_eq!(exited_count, 2);
}

#[test]
fn test_3_escrow_commit_rollback_and_begin_return_escrow_busy_while_in_flight() {
    let tmp = TempDirGuard::new("t3");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(ws.join("out")).unwrap();

    let policy = CompiledPolicy::from_toml_str(&l0_policy_toml("in_place", false)).unwrap();
    let engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: ws.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    });

    let srv = RunningServer::start("t3", engine);
    let pipe = srv.pipe_name().to_string();

    // Part A (R1): Active escrow with in-flight RunTool blocks EscrowCommit & EscrowRollback.
    let mut c_ctrl = PipeClient::connect(&pipe).unwrap();
    let begin = c_ctrl
        .request(&GuardRequest::EscrowBegin {
            label: Some("busy-test".into()),
            cert_chain: None,
        })
        .unwrap();
    assert!(matches!(begin, GuardResponse::Ok { .. }));

    let staged_write = c_ctrl
        .request(&GuardRequest::BrokerFileWrite {
            path: "out/staged.txt".into(),
            content_b64: B64.encode(b"staged-content-ok"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        })
        .unwrap();
    assert!(matches!(staged_write, GuardResponse::Ok { .. }));

    let (exe, args, _) = slow_sleep_cmd("t3-escrow");
    let (s1_tx, s1_rx) = std::sync::mpsc::channel();
    let pipe_c1 = pipe.clone();
    let c1 = thread::spawn(move || {
        let mut client = PipeClient::connect(&pipe_c1).unwrap();
        let _ = s1_tx.send(());
        client
            .request(&GuardRequest::RunTool {
                executable: exe,
                args,
                working_dir: None,
                env_overrides: vec![],
                cert_chain: None,
                approval_ticket_id: None,
            })
            .unwrap()
    });

    s1_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    thread::sleep(Duration::from_millis(350));

    let commit_busy = c_ctrl
        .request(&GuardRequest::EscrowCommit {
            approval_ticket_id: None,
            cert_chain: None,
        })
        .unwrap();
    match commit_busy {
        GuardResponse::Error { code, .. } => assert_eq!(code, "escrow_busy"),
        other => panic!("expected escrow_busy on EscrowCommit, got {other:?}"),
    }

    let rollback_busy = c_ctrl
        .request(&GuardRequest::EscrowRollback { cert_chain: None })
        .unwrap();
    match rollback_busy {
        GuardResponse::Error { code, .. } => assert_eq!(code, "escrow_busy"),
        other => panic!("expected escrow_busy on EscrowRollback, got {other:?}"),
    }

    let status = c_ctrl.request(&GuardRequest::EscrowStatus).unwrap();
    match status {
        GuardResponse::Ok { payload } => {
            let parsed: EscrowStatusPayload = serde_json::from_value(payload).unwrap();
            assert!(parsed.active, "escrow must remain active after escrow_busy");
        }
        other => panic!("expected EscrowStatus Ok, got {other:?}"),
    }

    let c1_resp = c1.join().unwrap();
    assert!(
        matches!(c1_resp, GuardResponse::Ok { .. }),
        "expected escrow RunTool Ok, got {c1_resp:?}"
    );

    // Once RunTool finishes, EscrowCommit succeeds cleanly.
    let commit_ok = c_ctrl
        .request(&GuardRequest::EscrowCommit {
            approval_ticket_id: None,
            cert_chain: None,
        })
        .unwrap();
    assert!(
        matches!(commit_ok, GuardResponse::Ok { .. }),
        "expected EscrowCommit Ok after tool finished, got {commit_ok:?}"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("out").join("staged.txt")).unwrap(),
        "staged-content-ok"
    );

    // Part B (R2): Direct-mode host RunTool blocks EscrowBegin with escrow_busy.
    let (exe2, args2, _) = slow_sleep_cmd("t3-direct");
    let (s2_tx, s2_rx) = std::sync::mpsc::channel();
    let pipe_c2 = pipe.clone();
    let c2 = thread::spawn(move || {
        let mut client = PipeClient::connect(&pipe_c2).unwrap();
        let _ = s2_tx.send(());
        client
            .request(&GuardRequest::RunTool {
                executable: exe2,
                args: args2,
                working_dir: None,
                env_overrides: vec![],
                cert_chain: None,
                approval_ticket_id: None,
            })
            .unwrap()
    });

    s2_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    thread::sleep(Duration::from_millis(350));

    let begin_busy = c_ctrl
        .request(&GuardRequest::EscrowBegin {
            label: Some("blocked-by-direct".into()),
            cert_chain: None,
        })
        .unwrap();
    match begin_busy {
        GuardResponse::Error { code, .. } => assert_eq!(code, "escrow_busy"),
        other => panic!("expected escrow_busy on EscrowBegin during direct RunTool, got {other:?}"),
    }

    let c2_resp = c2.join().unwrap();
    assert!(matches!(c2_resp, GuardResponse::Ok { .. }));

    let begin_ok = c_ctrl
        .request(&GuardRequest::EscrowBegin {
            label: Some("after-direct".into()),
            cert_chain: None,
        })
        .unwrap();
    assert!(matches!(begin_ok, GuardResponse::Ok { .. }));
    let rb_ok = c_ctrl
        .request(&GuardRequest::EscrowRollback { cert_chain: None })
        .unwrap();
    assert!(matches!(rb_ok, GuardResponse::Ok { .. }));

    drop(c_ctrl);
    srv.shutdown();
}

#[test]
fn test_4_subagent_revoke_succeeds_immediately_and_defers_escrow_rollback() {
    let tmp = TempDirGuard::new("t4");
    let ws = tmp.path().join("ws");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(ws.join("out")).unwrap();
    std::fs::create_dir_all(&state).unwrap();

    let wal_path = state.join("audit.wlog");
    let wal = WalWriter::new(wal_path.clone(), None, 0).unwrap();
    let policy = CompiledPolicy::from_toml_str(&l0_policy_toml("in_place", false)).unwrap();

    let engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: ws,
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(wal),
        cert_root_pubkey: None,
        require_cert: false,
    });

    let srv = RunningServer::start("t4", engine);
    let pipe = srv.pipe_name().to_string();

    let mut c_ctrl = PipeClient::connect(&pipe).unwrap();
    let spawn_resp = c_ctrl
        .request(&GuardRequest::SubagentSpawn {
            label: "worker-escrow".into(),
            parent_agent_id: None,
            max_actions: Some(10),
            initial_phase: None,
            isolated_escrow: true,
            cert_chain: None,
        })
        .unwrap();
    let sub_id = match spawn_resp {
        GuardResponse::Ok { payload } => {
            let parsed: SubagentSpawnPayload = serde_json::from_value(payload).unwrap();
            parsed.subagent.agent_id
        }
        other => panic!("expected SubagentSpawn Ok, got {other:?}"),
    };

    let begin_resp = c_ctrl
        .request(&GuardRequest::Scoped {
            agent_id: sub_id.clone(),
            request: Box::new(GuardRequest::EscrowBegin {
                label: Some("sub-tx".into()),
                cert_chain: None,
            }),
        })
        .unwrap();
    let shadow_dir = match begin_resp {
        GuardResponse::Ok { payload } => {
            let parsed: EscrowBeginPayload = serde_json::from_value(payload).unwrap();
            PathBuf::from(parsed.shadow_dir)
        }
        other => panic!("expected scoped EscrowBegin Ok, got {other:?}"),
    };
    assert!(shadow_dir.is_dir(), "shadow_dir must exist after begin");

    let (exe, args, _) = slow_sleep_cmd("t4-sub");
    let tool_done = Arc::new(AtomicBool::new(false));
    let tool_done_bg = Arc::clone(&tool_done);
    let (s4_tx, s4_rx) = std::sync::mpsc::channel();
    let pipe_c1 = pipe.clone();
    let sub_id_c1 = sub_id.clone();

    let c1 = thread::spawn(move || {
        let mut client = PipeClient::connect(&pipe_c1).unwrap();
        let _ = s4_tx.send(());
        let resp = client
            .request(&GuardRequest::Scoped {
                agent_id: sub_id_c1,
                request: Box::new(GuardRequest::RunTool {
                    executable: exe,
                    args,
                    working_dir: None,
                    env_overrides: vec![],
                    cert_chain: None,
                    approval_ticket_id: None,
                }),
            })
            .unwrap();
        tool_done_bg.store(true, Ordering::Release);
        resp
    });

    s4_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    thread::sleep(Duration::from_millis(350));

    let revoke_resp = c_ctrl
        .request(&GuardRequest::SubagentRevoke {
            agent_id: sub_id.clone(),
            reason: Some("emergency killswitch".into()),
            cert_chain: None,
        })
        .unwrap();
    assert!(
        !tool_done.load(Ordering::Acquire),
        "SubagentRevoke must return immediately while in-flight RunTool is still executing"
    );
    match revoke_resp {
        GuardResponse::Ok { payload } => {
            let parsed: SubagentRevokePayload = serde_json::from_value(payload).unwrap();
            assert!(parsed.revoked_agent_ids.contains(&sub_id));
        }
        other => panic!("expected SubagentRevoke Ok, got {other:?}"),
    }
    assert!(
        shadow_dir.is_dir(),
        "deferred rollback must keep shadow_dir alive until in-flight RunTool exits"
    );

    let tool_resp = c1.join().unwrap();
    match tool_resp {
        GuardResponse::Denied { reason, .. } => {
            assert!(
                reason.contains("revoked while operation was in flight"),
                "expected mid-flight revocation denial, got: {reason}"
            );
        }
        other => panic!("expected Phase 3 output withholding (Denied), got {other:?}"),
    }

    assert!(
        !shadow_dir.exists(),
        "deferred rollback must remove shadow_dir once the in-flight tool finishes"
    );

    drop(c_ctrl);
    srv.shutdown();

    verify_log_file(&wal_path, None).expect("WAL must verify cleanly");
    let frames = read_log_frames(&wal_path).unwrap();
    assert!(
        frames
            .iter()
            .any(|f| matches!(f.event, AuditEvent::SubagentRevoked { .. })),
        "WAL must record SubagentRevoked"
    );
    assert!(
        frames
            .iter()
            .any(|f| matches!(f.event, AuditEvent::EscrowRolledBack { .. })),
        "WAL must record deferred EscrowRolledBack"
    );
    assert!(
        frames
            .iter()
            .any(|f| matches!(f.event, AuditEvent::SandboxExited { .. })),
        "WAL must still record SandboxExited for revoked in-flight execution"
    );
}

#[test]
fn test_5_session_advance_phase_returns_phase_transition_busy_during_setup_op() {
    let tmp = TempDirGuard::new("t5");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(ws.join("out")).unwrap();

    let policy = CompiledPolicy::from_toml_str(&l0_policy_toml("in_place", true)).unwrap();
    let engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: ws,
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Setup)),
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    });

    let srv = RunningServer::start("t5", engine);
    let pipe = srv.pipe_name().to_string();

    let (exe, args, _) = slow_sleep_cmd("t5-setup");
    let (s5_tx, s5_rx) = std::sync::mpsc::channel();
    let pipe_c1 = pipe.clone();
    let c1 = thread::spawn(move || {
        let mut client = PipeClient::connect(&pipe_c1).unwrap();
        let _ = s5_tx.send(());
        client
            .request(&GuardRequest::RunTool {
                executable: exe,
                args,
                working_dir: None,
                env_overrides: vec![],
                cert_chain: None,
                approval_ticket_id: None,
            })
            .unwrap()
    });

    s5_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    thread::sleep(Duration::from_millis(350));

    let mut c2 = PipeClient::connect(&pipe).unwrap();
    let busy = c2
        .request(&GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Run,
            cert_chain: None,
        })
        .unwrap();
    match busy {
        GuardResponse::Error { code, .. } => assert_eq!(code, "phase_transition_busy"),
        other => panic!("expected phase_transition_busy Error, got {other:?}"),
    }

    let status_before = c2.request(&GuardRequest::ProvenanceStatus).unwrap();
    match status_before {
        GuardResponse::Ok { payload } => {
            let parsed: ProvenanceStatusPayload = serde_json::from_value(payload).unwrap();
            assert_eq!(parsed.session_phase, SessionPhase::Setup);
        }
        other => panic!("expected ProvenanceStatus Ok, got {other:?}"),
    }

    let c1_resp = c1.join().unwrap();
    assert!(matches!(c1_resp, GuardResponse::Ok { .. }));

    let ok_adv = c2
        .request(&GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Run,
            cert_chain: None,
        })
        .unwrap();
    assert!(
        matches!(ok_adv, GuardResponse::Ok { .. }),
        "expected SessionAdvancePhase Ok after setup op completed, got {ok_adv:?}"
    );

    let status_after = c2.request(&GuardRequest::ProvenanceStatus).unwrap();
    match status_after {
        GuardResponse::Ok { payload } => {
            let parsed: ProvenanceStatusPayload = serde_json::from_value(payload).unwrap();
            assert_eq!(parsed.session_phase, SessionPhase::Run);
        }
        other => panic!("expected ProvenanceStatus Ok, got {other:?}"),
    }

    drop(c2);
    srv.shutdown();
}

#[test]
fn test_6_concurrent_broker_file_write_and_session_copy_run_tool_no_sharing_violation() {
    let tmp = TempDirGuard::new("t6");
    let ws = tmp.path().join("ws");
    let out_dir = ws.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    for i in 0..6 {
        std::fs::write(out_dir.join(format!("shared_{i}.txt")), vec![b'A'; 4096]).unwrap();
    }

    let policy = CompiledPolicy::from_toml_str(&l0_policy_toml("session_copy", false)).unwrap();
    let engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: ws,
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    });

    let srv = RunningServer::start("t6", engine);
    let pipe = srv.pipe_name().to_string();
    let barrier = Arc::new(Barrier::new(2));

    let b_writer = Arc::clone(&barrier);
    let pipe_w = pipe.clone();
    let writer = thread::spawn(move || {
        let mut client = PipeClient::connect(&pipe_w).unwrap();
        b_writer.wait();
        for iter in 0..12usize {
            let target = format!("out/shared_{}.txt", iter % 6);
            let data = format!("write-iteration-{iter}-{}", "X".repeat(2048));
            let resp = client
                .request(&GuardRequest::BrokerFileWrite {
                    path: target,
                    content_b64: B64.encode(data.as_bytes()),
                    append: false,
                    cert_chain: None,
                    approval_ticket_id: None,
                })
                .unwrap();
            assert!(
                matches!(resp, GuardResponse::Ok { .. }),
                "concurrent BrokerFileWrite #{iter} failed: {resp:?}"
            );
        }
    });

    let b_runner = Arc::clone(&barrier);
    let pipe_r = pipe.clone();
    let (fast_exe, fast_args) = fast_tool_cmd();
    let runner = thread::spawn(move || {
        let mut client = PipeClient::connect(&pipe_r).unwrap();
        b_runner.wait();
        for iter in 0..6usize {
            let resp = client
                .request(&GuardRequest::RunTool {
                    executable: fast_exe.clone(),
                    args: fast_args.clone(),
                    working_dir: None,
                    env_overrides: vec![],
                    cert_chain: None,
                    approval_ticket_id: None,
                })
                .unwrap();
            assert!(
                matches!(resp, GuardResponse::Ok { .. }),
                "concurrent SessionCopy RunTool #{iter} failed (possible sharing violation): {resp:?}"
            );
        }
    });

    writer.join().unwrap();
    runner.join().unwrap();
    srv.shutdown();
}

#[test]
fn test_7_poisoned_mutex_fails_closed_and_timeout_client_roundtrips() {
    let tmp = TempDirGuard::new("t7");
    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(ws.join("out")).unwrap();

    let policy = CompiledPolicy::from_toml_str(&l0_policy_toml("in_place", false)).unwrap();
    let poisoned_engine = Arc::new(Mutex::new(GuardEngine::new(GuardRuntimeConfig {
        policy: policy.clone(),
        base_dir: ws.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    })));
    let poison_ref = Arc::clone(&poisoned_engine);
    let _ = thread::spawn(move || {
        let _guard = poison_ref.lock().unwrap();
        panic!("intentional poison for fail-closed test");
    })
    .join();

    let resp = handle_request_shared(&poisoned_engine, GuardRequest::Health);
    match resp {
        GuardResponse::Error { code, .. } => assert_eq!(code, "internal_lock_poisoned"),
        other => panic!("expected internal_lock_poisoned, got {other:?}"),
    }

    // Verify send_pipe_request_with_timeout against a live concurrent server.
    let live_engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: ws,
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    });
    let srv = RunningServer::start("t7", live_engine);
    let health = send_pipe_request_with_timeout(
        srv.pipe_name(),
        &GuardRequest::Health,
        Duration::from_secs(3),
        Duration::from_secs(3),
    )
    .expect("send_pipe_request_with_timeout should succeed");
    assert!(matches!(health, GuardResponse::Ok { .. }));
    srv.shutdown();
}
