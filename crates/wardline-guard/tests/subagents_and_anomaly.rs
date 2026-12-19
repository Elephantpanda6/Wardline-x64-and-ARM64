#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::ApprovalStore;
use wardline_cert::CertAuthority;
use wardline_core::capability::CapabilityScope;
use wardline_core::{IntegrityLevel, IsolationLevel, NetMethod};
use wardline_egress::EgressResponse;
use wardline_guard::protocol::{
    EscrowStatusPayload, FileReadPayload, OpaqueMintPayload, ProvenanceStatusPayload,
};
use wardline_guard::{
    compute_request_pop_digest, ConsoleSnapshotPayload, GuardEngine, GuardRequest, GuardResponse,
    GuardRuntimeConfig, SubagentListPayload, SubagentRevokePayload, SubagentSpawnPayload,
    MAX_ACTIVE_SUBAGENTS, MAX_SUBAGENT_DEPTH, ROOT_AGENT_ID,
};
use wardline_log::{
    format_frames_as_cef, format_frames_as_ocsf, format_frames_as_otlp_json,
    format_frames_as_syslog, query_events, read_log_frames, verify_log_file, AuditEvent,
    EventFilter, WalWriter,
};
use wardline_policy::{
    AnomalyAction, AnomalyTripReason, BehavioralConfig, CompiledPolicy, SessionPhase, SessionState,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wardline_v11_{tag}_{}_{}",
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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn build_synthetic_test_token(seed: u8) -> String {
    let mut s = String::from("gh");
    s.push('p');
    s.push('_');
    let alphabet = b"aBcDeFgHjKmNpQrStUvWxYz23456789";
    for i in 0..36u8 {
        let idx = usize::from(i.wrapping_mul(7).wrapping_add(seed)) % alphabet.len();
        s.push(alphabet[idx] as char);
    }
    s
}

fn spawn_loopback_http(
    expected_requests: usize,
    body_fn: impl Fn(usize) -> String + Send + 'static,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for idx in 0..expected_requests {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let body = body_fn(idx);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (port, handle)
}

fn basic_policy(port: Option<u16>) -> CompiledPolicy {
    let net_block = match port {
        Some(p) => format!(
            r#"
[network]
egress_mode = "proxy_only"
allow_private_ips = true
allow_ipv6 = false
allow_metadata_ips = false

[[network.destinations]]
alias = "loopback"
host = "http://127.0.0.1:{p}"
methods = ["GET", "POST"]
paths = ["/**"]
trusted_source = false
"#
        ),
        None => r#"
[network]
egress_mode = "blocked"
"#
        .to_string(),
    };

    CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "v11-subagent-test"

[execution]
isolation = "L0"

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]

{net_block}

[approvals]
require_on_write = false
require_on_network_post = false

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = false
deny_mutating_when_tainted = true
"#
    ))
    .unwrap()
}

fn make_engine(
    policy: CompiledPolicy,
    base_dir: &Path,
    wal: Option<WalWriter>,
    approvals: Option<ApprovalStore>,
    session_phase: SessionPhase,
) -> GuardEngine {
    GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: base_dir.to_path_buf(),
        vault: None,
        approvals,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(session_phase)),
        wal,
        cert_root_pubkey: None,
        require_cert: false,
    })
}

fn spawn_subagent_ok(
    engine: &mut GuardEngine,
    label: &str,
    parent_agent_id: Option<String>,
    max_actions: Option<u64>,
    initial_phase: Option<SessionPhase>,
    isolated_escrow: bool,
) -> SubagentSpawnPayload {
    match engine.handle_request(GuardRequest::SubagentSpawn {
        label: label.to_string(),
        parent_agent_id,
        max_actions,
        initial_phase,
        isolated_escrow,
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected SubagentSpawn Ok for '{label}', got {other:?}"),
    }
}

#[test]
fn subagent_spawn_hierarchy_limits_and_label_validation() {
    let tmp = TempDirGuard::new("hierarchy");
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();
    let mut engine = make_engine(
        basic_policy(None),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    );

    // Invalid labels fail closed.
    for bad_label in [
        "",
        "   ",
        "bad\nnewline",
        "bad\0nul",
        "bad\ttab",
        "bad$char",
    ] {
        let resp = engine.handle_request(GuardRequest::SubagentSpawn {
            label: bad_label.to_string(),
            parent_agent_id: None,
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: None,
        });
        assert!(
            matches!(resp, GuardResponse::Denied { .. }),
            "expected Denied for invalid label {bad_label:?}, got {resp:?}"
        );
    }
    let too_long = "a".repeat(65);
    assert!(matches!(
        engine.handle_request(GuardRequest::SubagentSpawn {
            label: too_long,
            parent_agent_id: None,
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));

    // Monotone phase check: root is in Run, so spawning in Setup MUST fail closed.
    assert!(matches!(
        engine.handle_request(GuardRequest::SubagentSpawn {
            label: "downgrade-phase".into(),
            parent_agent_id: None,
            max_actions: None,
            initial_phase: Some(SessionPhase::Setup),
            isolated_escrow: false,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));

    // Build maximum nesting depth chain (1..=8), verify depth 9 is rejected.
    let mut parent: Option<String> = None;
    let mut chain_ids = Vec::new();
    for depth in 1..=MAX_SUBAGENT_DEPTH {
        let spawned = spawn_subagent_ok(
            &mut engine,
            &format!("worker/level:{depth}"),
            parent.clone(),
            None,
            None,
            false,
        );
        assert_eq!(spawned.subagent.depth, depth);
        assert!(spawned.subagent.agent_id.starts_with("sa_"));
        assert_eq!(
            spawned.subagent.parent_agent_id,
            parent.as_deref().unwrap_or(ROOT_AGENT_ID)
        );
        assert!(spawned.subagent.active);
        assert!(!spawned.subagent.revoked);
        chain_ids.push(spawned.subagent.agent_id.clone());
        parent = Some(spawned.subagent.agent_id);
    }

    // Depth 9 fails closed.
    let too_deep = engine.handle_request(GuardRequest::SubagentSpawn {
        label: "level-9".into(),
        parent_agent_id: parent,
        max_actions: None,
        initial_phase: None,
        isolated_escrow: false,
        cert_chain: None,
    });
    assert!(
        matches!(too_deep, GuardResponse::Denied { .. }),
        "expected Denied for depth > {MAX_SUBAGENT_DEPTH}, got {too_deep:?}"
    );

    // Fill up remaining active slots up to MAX_ACTIVE_SUBAGENTS (64).
    for idx in chain_ids.len()..MAX_ACTIVE_SUBAGENTS {
        let _ = spawn_subagent_ok(&mut engine, &format!("pool-{idx}"), None, None, None, false);
    }

    // 65th active subagent fails closed.
    let over_cap = engine.handle_request(GuardRequest::SubagentSpawn {
        label: "overflow".into(),
        parent_agent_id: None,
        max_actions: None,
        initial_phase: None,
        isolated_escrow: false,
        cert_chain: None,
    });
    assert!(
        matches!(over_cap, GuardResponse::Denied { .. }),
        "expected Denied once active count reaches {MAX_ACTIVE_SUBAGENTS}, got {over_cap:?}"
    );

    // Verify SubagentList reports all 64 active subagents.
    let list: SubagentListPayload =
        match engine.handle_request(GuardRequest::SubagentList { cert_chain: None }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected SubagentList Ok, got {other:?}"),
        };
    assert_eq!(list.subagents.len(), MAX_ACTIVE_SUBAGENTS);
    assert!(list.subagents.iter().all(|s| s.active && !s.revoked));
}

#[test]
fn monotone_taint_inheritance_and_sibling_isolation() {
    let tmp = TempDirGuard::new("taint");
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();

    // 2 HTTP requests: 1 by sibling A (taints A only), 1 by root (taints root and propagates downward).
    let (port, srv) = spawn_loopback_http(2, |_| "untrusted external payload".to_string());
    let mut engine = make_engine(
        basic_policy(Some(port)),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    );

    let child_a = spawn_subagent_ok(&mut engine, "sibling-a", None, None, None, false).subagent;
    let child_b = spawn_subagent_ok(&mut engine, "sibling-b", None, None, None, false).subagent;

    // 1. Sibling A fetches untrusted HTTP -> A becomes Untrusted, while Sibling B and root stay Trusted!
    let fetch_a = engine.handle_request(GuardRequest::Scoped {
        agent_id: child_a.agent_id.clone(),
        request: Box::new(GuardRequest::HttpFetch {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/a"),
            headers: vec![],
            body_b64: None,
            grant_id: None,
            timeout_ms: Some(2000),
            cert_chain: None,
            approval_ticket_id: None,
        }),
    });
    assert!(matches!(fetch_a, GuardResponse::Ok { .. }));

    // A is now tainted -> mutating BrokerFileWrite under A MUST be denied!
    let write_a = engine.handle_request(GuardRequest::Scoped {
        agent_id: child_a.agent_id.clone(),
        request: Box::new(GuardRequest::BrokerFileWrite {
            path: "out/from_a.txt".into(),
            content_b64: B64.encode(b"should fail"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
    });
    assert!(
        matches!(write_a, GuardResponse::Denied { .. }),
        "tainted child A must be denied mutating write, got {write_a:?}"
    );

    // Sibling B is NOT tainted (sibling isolation!) -> mutating BrokerFileWrite under B SUCCEEDS!
    let prov_b: ProvenanceStatusPayload = match engine.handle_request(GuardRequest::Scoped {
        agent_id: child_b.agent_id.clone(),
        request: Box::new(GuardRequest::ProvenanceStatus),
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected ProvenanceStatus Ok for B, got {other:?}"),
    };
    assert_eq!(prov_b.label.integrity, IntegrityLevel::Trusted);
    let write_b = engine.handle_request(GuardRequest::Scoped {
        agent_id: child_b.agent_id.clone(),
        request: Box::new(GuardRequest::BrokerFileWrite {
            path: "out/from_b.txt".into(),
            content_b64: B64.encode(b"clean sibling b"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
    });
    assert!(
        matches!(write_b, GuardResponse::Ok { .. }),
        "untainted sibling B should succeed, got {write_b:?}"
    );

    // 2. Now ROOT fetches untrusted HTTP -> root becomes Untrusted!
    let fetch_root = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/root"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(2000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(fetch_root, GuardResponse::Ok { .. }));
    assert_eq!(engine.provenance().integrity, IntegrityLevel::Untrusted);

    // Pre-existing sibling B MUST inherit root's taint downward on its next Scoped call!
    let write_b_after_root_taint = engine.handle_request(GuardRequest::Scoped {
        agent_id: child_b.agent_id.clone(),
        request: Box::new(GuardRequest::BrokerFileWrite {
            path: "out/from_b_after.txt".into(),
            content_b64: B64.encode(b"must fail after root taint"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
    });
    assert!(
        matches!(write_b_after_root_taint, GuardResponse::Denied { .. }),
        "child B must inherit root taint downward, got {write_b_after_root_taint:?}"
    );

    // Newly spawned child C from tainted root MUST start Untrusted immediately!
    let child_c = spawn_subagent_ok(&mut engine, "post-taint-c", None, None, None, false).subagent;
    assert_eq!(child_c.provenance.integrity, IntegrityLevel::Untrusted);

    srv.join().unwrap();
}

#[test]
fn per_subagent_quota_and_anti_quota_laundering() {
    let tmp = TempDirGuard::new("quota");
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();
    std::fs::write(tmp.path().join("readme.txt"), b"hello").unwrap();
    let mut engine = make_engine(
        basic_policy(None),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    );

    // Parent has max_actions = Some(2).
    let parent =
        spawn_subagent_ok(&mut engine, "capped-parent", None, Some(2), None, false).subagent;

    // 1st billable action on parent succeeds (1/2 used, 1 remaining).
    let read1 = engine.handle_request(GuardRequest::Scoped {
        agent_id: parent.agent_id.clone(),
        request: Box::new(GuardRequest::BrokerFileRead {
            path: "readme.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
    });
    assert!(matches!(read1, GuardResponse::Ok { .. }));

    // Spawning a child requesting max_actions = Some(5) (> remaining 1) MUST be denied!
    let over_quota_child = engine.handle_request(GuardRequest::SubagentSpawn {
        label: "greedy-child".into(),
        parent_agent_id: Some(parent.agent_id.clone()),
        max_actions: Some(5),
        initial_phase: None,
        isolated_escrow: false,
        cert_chain: None,
    });
    assert!(
        matches!(over_quota_child, GuardResponse::Denied { .. }),
        "child requesting more than parent remaining quota must be denied, got {over_quota_child:?}"
    );

    // Spawning a child with max_actions = None MUST inherit parent's remaining cap (1)!
    let inherited_child = spawn_subagent_ok(
        &mut engine,
        "inherited-child",
        Some(parent.agent_id.clone()),
        None,
        None,
        false,
    )
    .subagent;
    assert_eq!(inherited_child.max_actions, Some(1));

    // Child uses its 1 allowed action -> succeeds (also charges capped parent to 2/2).
    let child_read1 = engine.handle_request(GuardRequest::Scoped {
        agent_id: inherited_child.agent_id.clone(),
        request: Box::new(GuardRequest::BrokerFileRead {
            path: "readme.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
    });
    assert!(matches!(child_read1, GuardResponse::Ok { .. }));

    // Child's 2nd action MUST be denied (quota exhausted)!
    let child_read2 = engine.handle_request(GuardRequest::Scoped {
        agent_id: inherited_child.agent_id.clone(),
        request: Box::new(GuardRequest::BrokerFileRead {
            path: "readme.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
    });
    assert!(matches!(child_read2, GuardResponse::Denied { .. }));

    // Parent's next action MUST also be denied (2/2 exhausted via child)!
    let parent_read2 = engine.handle_request(GuardRequest::Scoped {
        agent_id: parent.agent_id.clone(),
        request: Box::new(GuardRequest::BrokerFileRead {
            path: "readme.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
    });
    assert!(matches!(parent_read2, GuardResponse::Denied { .. }));

    // Standalone cap test: max_actions = Some(2) allows 2 actions, blocks 3rd.
    let solo = spawn_subagent_ok(&mut engine, "solo-2", None, Some(2), None, false).subagent;
    for _ in 0..2 {
        assert!(matches!(
            engine.handle_request(GuardRequest::Scoped {
                agent_id: solo.agent_id.clone(),
                request: Box::new(GuardRequest::BrokerFileRead {
                    path: "readme.txt".into(),
                    max_bytes: None,
                    as_opaque_handle: false,
                    allowed_hosts: vec![],
                    allow_fs_write: None,
                    cert_chain: None,
                }),
            }),
            GuardResponse::Ok { .. }
        ));
    }
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: solo.agent_id.clone(),
            request: Box::new(GuardRequest::BrokerFileRead {
                path: "readme.txt".into(),
                max_bytes: None,
                as_opaque_handle: false,
                allowed_hosts: vec![],
                allow_fs_write: None,
                cert_chain: None,
            }),
        }),
        GuardResponse::Denied { .. }
    ));
}

#[test]
fn cross_subagent_opaque_handle_isolation() {
    let tmp = TempDirGuard::new("handles");
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();
    let mut engine = make_engine(
        basic_policy(None),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    );

    let agent_a = spawn_subagent_ok(&mut engine, "agent-a", None, None, None, false).subagent;
    let agent_b = spawn_subagent_ok(&mut engine, "agent-b", None, None, None, false).subagent;

    // Mint handle inside agent A.
    let mint_a: OpaqueMintPayload = match engine.handle_request(GuardRequest::Scoped {
        agent_id: agent_a.agent_id.clone(),
        request: Box::new(GuardRequest::OpaqueMint {
            content_b64: B64.encode(b"secret-belonging-only-to-a"),
            allowed_hosts: vec![],
            allow_fs_write: true,
            ttl_secs: Some(300),
            cert_chain: None,
        }),
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected OpaqueMint Ok in agent A, got {other:?}"),
    };

    // Agent A can inspect its own handle.
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: agent_a.agent_id.clone(),
            request: Box::new(GuardRequest::OpaqueInspect {
                handle: mint_a.handle.clone(),
            }),
        }),
        GuardResponse::Ok { .. }
    ));

    // Agent B CANNOT inspect or dereference Agent A's handle!
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: agent_b.agent_id.clone(),
            request: Box::new(GuardRequest::OpaqueInspect {
                handle: mint_a.handle.clone(),
            }),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: agent_b.agent_id.clone(),
            request: Box::new(GuardRequest::BrokerFileWrite {
                path: "out/stolen_by_b.txt".into(),
                content_b64: B64.encode(mint_a.handle.as_bytes()),
                append: false,
                cert_chain: None,
                approval_ticket_id: None,
            }),
        }),
        GuardResponse::Denied { .. }
    ));

    // Root CANNOT inspect or dereference Agent A's handle!
    assert!(matches!(
        engine.handle_request(GuardRequest::OpaqueInspect {
            handle: mint_a.handle.clone(),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/stolen_by_root.txt".into(),
            content_b64: B64.encode(mint_a.handle.as_bytes()),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(!tmp.path().join("out/stolen_by_b.txt").exists());
    assert!(!tmp.path().join("out/stolen_by_root.txt").exists());

    // Conversely, handle minted in root CANNOT be inspected by Agent A.
    let mint_root: OpaqueMintPayload = match engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(b"root-only-secret"),
        allowed_hosts: vec![],
        allow_fs_write: true,
        ttl_secs: Some(300),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected root OpaqueMint Ok, got {other:?}"),
    };
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: agent_a.agent_id.clone(),
            request: Box::new(GuardRequest::OpaqueInspect {
                handle: mint_root.handle,
            }),
        }),
        GuardResponse::Denied { .. }
    ));
}

#[test]
fn isolated_escrow_and_cascading_kill_switch_revocation_audit() {
    let tmp = TempDirGuard::new("escrow_revoke");
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();
    let log_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&log_path, None, 1).unwrap();
    let mut engine = make_engine(
        basic_policy(None),
        tmp.path(),
        Some(wal),
        None,
        SessionPhase::Run,
    );

    // 1. Subagent with isolated_escrow = false MUST be denied EscrowBegin.
    let no_escrow = spawn_subagent_ok(&mut engine, "no-escrow", None, None, None, false).subagent;
    let denied_escrow = engine.handle_request(GuardRequest::Scoped {
        agent_id: no_escrow.agent_id.clone(),
        request: Box::new(GuardRequest::EscrowBegin {
            label: Some("disallowed".into()),
            cert_chain: None,
        }),
    });
    assert!(matches!(denied_escrow, GuardResponse::Denied { .. }));

    // 2. Parent -> Child -> Grandchild all with isolated_escrow = true.
    let parent = spawn_subagent_ok(&mut engine, "tree-parent", None, None, None, true).subagent;
    let child = spawn_subagent_ok(
        &mut engine,
        "tree-child",
        Some(parent.agent_id.clone()),
        None,
        None,
        true,
    )
    .subagent;
    let grandchild = spawn_subagent_ok(
        &mut engine,
        "tree-grandchild",
        Some(child.agent_id.clone()),
        None,
        None,
        true,
    )
    .subagent;

    // Mint handles & open isolated escrows on parent and grandchild, writing shadow files.
    for (aid, fname) in [
        (&parent.agent_id, "out/parent_shadow.txt"),
        (&grandchild.agent_id, "out/grandchild_shadow.txt"),
    ] {
        assert!(matches!(
            engine.handle_request(GuardRequest::Scoped {
                agent_id: aid.clone(),
                request: Box::new(GuardRequest::OpaqueMint {
                    content_b64: B64.encode(b"ephemeral-subagent-secret"),
                    allowed_hosts: vec![],
                    allow_fs_write: true,
                    ttl_secs: Some(300),
                    cert_chain: None,
                }),
            }),
            GuardResponse::Ok { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::Scoped {
                agent_id: aid.clone(),
                request: Box::new(GuardRequest::EscrowBegin {
                    label: Some("isolated-tx".into()),
                    cert_chain: None,
                }),
            }),
            GuardResponse::Ok { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::Scoped {
                agent_id: aid.clone(),
                request: Box::new(GuardRequest::BrokerFileWrite {
                    path: fname.into(),
                    content_b64: B64.encode(b"shadow-only-bytes"),
                    append: false,
                    cert_chain: None,
                    approval_ticket_id: None,
                }),
            }),
            GuardResponse::Ok { .. }
        ));
    }

    // Host workspace must remain untouched while isolated escrows are uncommitted,
    // and root EscrowStatus must report active = false.
    assert!(!tmp.path().join("out/parent_shadow.txt").exists());
    assert!(!tmp.path().join("out/grandchild_shadow.txt").exists());
    let root_escrow: EscrowStatusPayload = match engine.handle_request(GuardRequest::EscrowStatus) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected root EscrowStatus Ok, got {other:?}"),
    };
    assert!(!root_escrow.active);

    // Revoking "root" or unknown subagent fails closed.
    assert!(matches!(
        engine.handle_request(GuardRequest::SubagentRevoke {
            agent_id: ROOT_AGENT_ID.into(),
            reason: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::SubagentRevoke {
            agent_id: "sa_000000000000000000000000".into(),
            reason: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));

    // 3. Revoke parent -> cascades to child & grandchild, rolls back 2 escrows, purges 2 handles!
    let revoked: SubagentRevokePayload = match engine.handle_request(GuardRequest::SubagentRevoke {
        agent_id: parent.agent_id.clone(),
        reason: Some("suspected runaway subtree".into()),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected SubagentRevoke Ok, got {other:?}"),
    };
    assert_eq!(revoked.root_agent_id, parent.agent_id);
    assert_eq!(revoked.revoked_agent_ids.len(), 3);
    assert!(revoked.revoked_agent_ids.contains(&parent.agent_id));
    assert!(revoked.revoked_agent_ids.contains(&child.agent_id));
    assert!(revoked.revoked_agent_ids.contains(&grandchild.agent_id));
    assert_eq!(revoked.rolled_back_escrows, 2);
    assert_eq!(revoked.purged_handles, 2);
    assert_eq!(revoked.reason, "suspected runaway subtree");

    // Idempotent double-revoke succeeds with 0 newly revoked agents.
    let revoked_again: SubagentRevokePayload =
        match engine.handle_request(GuardRequest::SubagentRevoke {
            agent_id: parent.agent_id.clone(),
            reason: Some("double click".into()),
            cert_chain: None,
        }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected idempotent SubagentRevoke Ok, got {other:?}"),
        };
    assert!(revoked_again.revoked_agent_ids.is_empty());
    assert_eq!(revoked_again.rolled_back_escrows, 0);
    assert_eq!(revoked_again.purged_handles, 0);

    // Further Scoped calls to parent, child, or grandchild MUST all be DENIED!
    for dead_id in [&parent.agent_id, &child.agent_id, &grandchild.agent_id] {
        assert!(matches!(
            engine.handle_request(GuardRequest::Scoped {
                agent_id: dead_id.clone(),
                request: Box::new(GuardRequest::ProvenanceStatus),
            }),
            GuardResponse::Denied { .. }
        ));
    }

    // Sibling `no_escrow` outside the revoked subtree remains active!
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: no_escrow.agent_id.clone(),
            request: Box::new(GuardRequest::ProvenanceStatus),
        }),
        GuardResponse::Ok { .. }
    ));

    // ConsoleSnapshot includes all subagent summaries.
    let snap: ConsoleSnapshotPayload =
        match engine.handle_request(GuardRequest::ConsoleSnapshot { cert_chain: None }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected ConsoleSnapshot Ok, got {other:?}"),
        };
    assert_eq!(snap.subagents.len(), 4);
    assert_eq!(snap.subagents.iter().filter(|s| s.revoked).count(), 3);

    drop(engine);

    // Verify WAL integrity, query metadata, and SIEM export formats for SubagentSpawned/SubagentRevoked!
    assert!(verify_log_file(&log_path, None).unwrap().valid);
    let frames = read_log_frames(&log_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::SubagentSpawned { .. })));
    assert!(frames.iter().any(|f| matches!(
        &f.event,
        AuditEvent::SubagentRevoked {
            root_agent_id,
            revoked_agent_ids,
            ..
        } if *root_agent_id == parent.agent_id && revoked_agent_ids.len() == 3
    )));

    let revoked_queried = query_events(
        &log_path,
        &EventFilter {
            decision: Some("revoke".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert_eq!(revoked_queried.len(), 1);

    let cef = format_frames_as_cef(&frames);
    assert!(cef.contains("subagent_spawned"));
    assert!(cef.contains("subagent_revoked"));
    let ocsf = format_frames_as_ocsf(&frames).unwrap();
    assert!(ocsf.contains("subagent_revoked"));
    let otlp = format_frames_as_otlp_json(&frames).unwrap();
    assert!(otlp.contains("subagent_revoked"));
    let syslog = format_frames_as_syslog(&frames);
    assert!(syslog.contains("subagent_revoked"));
}

#[test]
fn subagent_revoke_requires_operator_admin_and_scoped_pop_binds_agent_id() {
    let tmp = TempDirGuard::new("authz_pop");
    std::fs::write(tmp.path().join("note.txt"), b"hello-scoped-pop").unwrap();

    let root_ca = CertAuthority::generate();
    let admin_holder = CertAuthority::generate();
    let agent_holder = CertAuthority::generate();
    let now = now_secs();

    let admin_cert = root_ca
        .issue_root(
            "org/ops/admin",
            admin_holder.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::OperatorAdmin],
        )
        .unwrap();
    let admin_leaf_id = admin_cert.nodes[0].claim.cert_id;

    let agent_cert = root_ca
        .issue_root(
            "org/agents/worker",
            agent_holder.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let agent_leaf_id = agent_cert.nodes[0].claim.cert_id;

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: basic_policy(None),
        base_dir: tmp.path().to_path_buf(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: Some(root_ca.public_key_bytes()),
        require_cert: true,
    })
    .with_require_holder_pop(true);

    // Spawn two subagents using valid agent cert + PoP.
    let mut spawn_with_cert = |label: &str| -> String {
        let req = GuardRequest::SubagentSpawn {
            label: label.into(),
            parent_agent_id: None,
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: Some(agent_cert.clone()),
        };
        let digest = compute_request_pop_digest(&req).unwrap();
        let proof = agent_holder.sign_request_proof(agent_leaf_id, &digest, now);
        match engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(req),
            cert_proof: proof,
        }) {
            GuardResponse::Ok { payload } => {
                serde_json::from_value::<SubagentSpawnPayload>(payload)
                    .unwrap()
                    .subagent
                    .agent_id
            }
            other => panic!("expected Authenticated SubagentSpawn Ok, got {other:?}"),
        }
    };
    let sa_1 = spawn_with_cert("pop-1");
    let sa_2 = spawn_with_cert("pop-2");

    // 1. Valid Authenticated Scoped BrokerFileRead for sa_1 succeeds!
    let scoped_read = GuardRequest::Scoped {
        agent_id: sa_1.clone(),
        request: Box::new(GuardRequest::BrokerFileRead {
            path: "note.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: Some(agent_cert.clone()),
        }),
    };
    let scoped_digest = compute_request_pop_digest(&scoped_read).unwrap();
    let scoped_proof = agent_holder.sign_request_proof(agent_leaf_id, &scoped_digest, now);
    match engine.handle_request(GuardRequest::Authenticated {
        request: Box::new(scoped_read.clone()),
        cert_proof: scoped_proof,
    }) {
        GuardResponse::Ok { payload } => {
            let r: FileReadPayload = serde_json::from_value(payload).unwrap();
            assert_eq!(r.bytes_read, b"hello-scoped-pop".len());
        }
        other => panic!("expected Authenticated Scoped BrokerFileRead Ok, got {other:?}"),
    }

    // 2. Tampering `agent_id` from sa_1 to sa_2 while keeping proof signed over sa_1 MUST FAIL PoP!
    let fresh_proof_for_sa1 = agent_holder.sign_request_proof(agent_leaf_id, &scoped_digest, now);
    let tampered_scoped = GuardRequest::Scoped {
        agent_id: sa_2.clone(),
        request: Box::new(GuardRequest::BrokerFileRead {
            path: "note.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: Some(agent_cert.clone()),
        }),
    };
    let tampered_resp = engine.handle_request(GuardRequest::Authenticated {
        request: Box::new(tampered_scoped),
        cert_proof: fresh_proof_for_sa1,
    });
    assert!(
        matches!(tampered_resp, GuardResponse::Denied { .. }),
        "tampering Scoped.agent_id must fail holder PoP verification, got {tampered_resp:?}"
    );

    // 3. Non-admin agent cert with valid PoP MUST be DENIED on SubagentRevoke!
    let agent_revoke = GuardRequest::SubagentRevoke {
        agent_id: sa_2.clone(),
        reason: Some("unauthorized kill attempt".into()),
        cert_chain: Some(agent_cert.clone()),
    };
    let agent_revoke_digest = compute_request_pop_digest(&agent_revoke).unwrap();
    let agent_revoke_proof =
        agent_holder.sign_request_proof(agent_leaf_id, &agent_revoke_digest, now);
    let denied_revoke = engine.handle_request(GuardRequest::Authenticated {
        request: Box::new(agent_revoke),
        cert_proof: agent_revoke_proof,
    });
    assert!(
        matches!(denied_revoke, GuardResponse::Denied { .. }),
        "non-admin agent cert must be denied SubagentRevoke, got {denied_revoke:?}"
    );

    // 4. SubagentRevoke wrapped inside Scoped MUST be DENIED even with OperatorAdmin cert!
    let nested_revoke = GuardRequest::Scoped {
        agent_id: sa_1.clone(),
        request: Box::new(GuardRequest::SubagentRevoke {
            agent_id: sa_2.clone(),
            reason: None,
            cert_chain: Some(admin_cert.clone()),
        }),
    };
    let nested_digest = compute_request_pop_digest(&nested_revoke).unwrap();
    let nested_proof = admin_holder.sign_request_proof(admin_leaf_id, &nested_digest, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(nested_revoke),
            cert_proof: nested_proof,
        }),
        GuardResponse::Denied { .. }
    ));

    // 5. Direct OperatorAdmin cert with valid PoP succeeds on SubagentRevoke!
    let admin_revoke = GuardRequest::SubagentRevoke {
        agent_id: sa_2.clone(),
        reason: Some("authorized operator revoke".into()),
        cert_chain: Some(admin_cert),
    };
    let admin_digest = compute_request_pop_digest(&admin_revoke).unwrap();
    let admin_proof = admin_holder.sign_request_proof(admin_leaf_id, &admin_digest, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(admin_revoke),
            cert_proof: admin_proof,
        }),
        GuardResponse::Ok { .. }
    ));
}

#[test]
fn behavioral_guard_trips_on_deny_loop_secret_leak_burst_and_escalates() {
    // Part A: Identical deny loop -> Lockdown -> AnomalyTripped WAL -> ConsoleSnapshot -> Reset recovery
    let tmp = TempDirGuard::new("anomaly_loop");
    std::fs::write(tmp.path().join("allowed.txt"), b"ok").unwrap();
    let log_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&log_path, None, 1).unwrap();

    let mut engine = make_engine(
        basic_policy(None),
        tmp.path(),
        Some(wal),
        None,
        SessionPhase::Run,
    )
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 10,
        max_identical_denies_in_window: 3,
        max_distinct_denied_hosts_in_window: 5,
        max_secret_scrub_hits_in_window: 3,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    // Trigger 3 identical denied reads outside workspace (.wardline is always denied).
    for _ in 0..3 {
        let resp = engine.handle_request(GuardRequest::BrokerFileRead {
            path: ".wardline/secret.bin".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        });
        assert!(matches!(resp, GuardResponse::Denied { .. }));
    }

    // ConsoleSnapshot must expose tripped behavioral_status with IdenticalDenyLoop!
    let snap: ConsoleSnapshotPayload =
        match engine.handle_request(GuardRequest::ConsoleSnapshot { cert_chain: None }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected ConsoleSnapshot Ok, got {other:?}"),
        };
    let status = snap
        .behavioral_status
        .expect("behavioral_status must be present when armed");
    assert!(status.tripped);
    assert_eq!(status.action, Some(AnomalyAction::Lockdown));
    assert!(matches!(
        status.reason,
        Some(AnomalyTripReason::IdenticalDenyLoop {
            count: 3,
            limit: 3,
            ..
        })
    ));

    // Even an otherwise-allowed read is now blocked during Lockdown cooldown!
    let blocked_valid = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "allowed.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    assert!(
        matches!(blocked_valid, GuardResponse::Denied { ref reason, .. } if reason.contains("lockdown")),
        "expected behavioral lockdown denial, got {blocked_valid:?}"
    );

    // Operator reset clears the tripped breaker and restores valid reads!
    engine.reset_behavioral_guard();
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

    drop(engine);
    assert!(verify_log_file(&log_path, None).unwrap().valid);
    let frames = read_log_frames(&log_path).unwrap();
    assert!(frames.iter().any(|f| matches!(
        &f.event,
        AuditEvent::AnomalyTripped { action, .. } if action == "lockdown"
    )));
    let cef = format_frames_as_cef(&frames);
    assert!(cef.contains("anomaly_tripped"));
    let ocsf = format_frames_as_ocsf(&frames).unwrap();
    assert!(ocsf.contains("anomaly_tripped"));

    // Part B: Unregistered secret redaction + SecretLeakBurst -> EscalateToApproval!
    let tmp_b = TempDirGuard::new("anomaly_secret");
    std::fs::create_dir_all(tmp_b.path().join("out")).unwrap();
    let approvals_path = tmp_b.path().join("approvals.redb");
    let log_path_b = tmp_b.path().join("audit_b.wlog");

    let tok_1 = build_synthetic_test_token(11);
    let tok_2 = build_synthetic_test_token(29);
    let tok_1_srv = tok_1.clone();
    let tok_2_srv = tok_2.clone();
    let (port, srv) = spawn_loopback_http(2, move |idx| {
        if idx == 0 {
            format!("leaked_one={tok_1_srv}")
        } else {
            format!("leaked_two={tok_2_srv}")
        }
    });

    let mut engine_b = make_engine(
        basic_policy(Some(port)),
        tmp_b.path(),
        Some(WalWriter::new(&log_path_b, None, 1).unwrap()),
        Some(ApprovalStore::open(&approvals_path).unwrap()),
        SessionPhase::Run,
    )
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 10,
        max_identical_denies_in_window: 10,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 2,
        cooldown_secs: 120,
        trip_action: AnomalyAction::EscalateToApproval,
    });

    // Two HTTP GETs returning unregistered synthetic tokens: both MUST be pattern-redacted
    // even with vault=None, and the 2nd hit trips SecretLeakBurst!
    for (idx, raw_tok) in [(0, &tok_1), (1, &tok_2)] {
        let resp = engine_b.handle_request(GuardRequest::HttpFetch {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/leak/{idx}"),
            headers: vec![],
            body_b64: None,
            grant_id: None,
            timeout_ms: Some(2000),
            cert_chain: None,
            approval_ticket_id: None,
        });
        match resp {
            GuardResponse::Ok { payload } => {
                let eg: EgressResponse = serde_json::from_value(payload).unwrap();
                assert!(
                    !eg.body_utf8_lossy.contains(raw_tok.as_str()),
                    "unregistered secret must be redacted from HTTP response"
                );
                assert!(eg
                    .body_utf8_lossy
                    .contains("[WARDLINE_PATTERN_REDACTED:github_token]"));
            }
            other => panic!("expected Ok HttpFetch on leak {idx}, got {other:?}"),
        }
    }
    srv.join().unwrap();

    let status_b = engine_b.behavioral_status().unwrap();
    assert!(status_b.tripped);
    assert_eq!(status_b.action, Some(AnomalyAction::EscalateToApproval));
    assert!(matches!(
        status_b.reason,
        Some(AnomalyTripReason::SecretLeakBurst { hits: 2, limit: 2 })
    ));

    // Next action under EscalateToApproval returns GuardResponse::ApprovalRequired!
    let esc_ticket = match engine_b.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/escalated.txt".into(),
        content_b64: B64.encode(b"post-anomaly"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    }) {
        GuardResponse::ApprovalRequired {
            ticket_id,
            scope_key,
            ..
        } => {
            assert!(scope_key.starts_with("anomaly:"));
            ticket_id
        }
        other => panic!("expected ApprovalRequired under EscalateToApproval, got {other:?}"),
    };

    // Approving that ticket lets the request pass the behavioral gate (then hits normal policy/taint checks).
    ApprovalStore::open(&approvals_path)
        .unwrap()
        .approve(esc_ticket, "ops-lead", now_secs(), None)
        .unwrap();
    let post_approve = engine_b.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/escalated.txt".into(),
        content_b64: B64.encode(b"post-anomaly"),
        append: false,
        cert_chain: None,
        approval_ticket_id: Some(esc_ticket),
    });
    // Because basic_policy sets deny_mutating_when_tainted = true and HttpFetch tainted the session,
    // passing the behavioral gate reaches the provenance taint check (proving the anomaly ticket was accepted!).
    assert!(
        matches!(post_approve, GuardResponse::Denied { ref reason, .. } if reason.contains("untrusted")),
        "expected request to pass anomaly gate and reach provenance check, got {post_approve:?}"
    );

    drop(engine_b);
    let frames_b = read_log_frames(&log_path_b).unwrap();
    assert!(frames_b.iter().any(|f| matches!(
        &f.event,
        AuditEvent::AnomalyTripped { action, .. } if action == "escalate_to_approval"
    )));
}

#[test]
fn behavioral_guard_trips_on_deny_burst_and_host_spray() {
    // 1. Distinct denied hosts spray -> trips HostSpray
    let tmp = TempDirGuard::new("anomaly_spray");
    let log_spray = tmp.path().join("spray.wlog");
    let mut engine_spray = make_engine(
        basic_policy(None),
        tmp.path(),
        Some(WalWriter::new(&log_spray, None, 1).unwrap()),
        None,
        SessionPhase::Run,
    )
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 20,
        max_identical_denies_in_window: 10,
        max_distinct_denied_hosts_in_window: 3,
        max_secret_scrub_hits_in_window: 10,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    for host in ["a.evil.example", "b.evil.example", "c.evil.example"] {
        let resp = engine_spray.handle_request(GuardRequest::HttpFetch {
            method: NetMethod::Get,
            url: format!("https://{host}/exfil"),
            headers: vec![],
            body_b64: None,
            grant_id: None,
            timeout_ms: Some(1000),
            cert_chain: None,
            approval_ticket_id: None,
        });
        assert!(matches!(resp, GuardResponse::Denied { .. }));
    }
    let st_spray = engine_spray.behavioral_status().unwrap();
    assert!(st_spray.tripped);
    assert!(matches!(
        st_spray.reason,
        Some(AnomalyTripReason::HostSpray {
            distinct_hosts: 3,
            limit: 3
        })
    ));
    drop(engine_spray);
    let spray_frames = read_log_frames(&log_spray).unwrap();
    assert!(spray_frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::AnomalyTripped { .. })));

    // 2. Mixed distinct denials -> trips DenyBurst
    let tmp_burst = TempDirGuard::new("anomaly_burst");
    let log_burst = tmp_burst.path().join("burst.wlog");
    let mut engine_burst = make_engine(
        basic_policy(None),
        tmp_burst.path(),
        Some(WalWriter::new(&log_burst, None, 1).unwrap()),
        None,
        SessionPhase::Run,
    )
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 3,
        max_identical_denies_in_window: 10,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 10,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    for idx in 0..3 {
        let resp = engine_burst.handle_request(GuardRequest::BrokerFileRead {
            path: format!(".wardline/file_{idx}.bin"),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        });
        assert!(matches!(resp, GuardResponse::Denied { .. }));
    }
    let st_burst = engine_burst.behavioral_status().unwrap();
    assert!(st_burst.tripped);
    assert!(matches!(
        st_burst.reason,
        Some(AnomalyTripReason::DenyBurst { count: 3, limit: 3 })
    ));
    drop(engine_burst);
    let burst_frames = read_log_frames(&log_burst).unwrap();
    assert!(burst_frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::AnomalyTripped { .. })));
}
