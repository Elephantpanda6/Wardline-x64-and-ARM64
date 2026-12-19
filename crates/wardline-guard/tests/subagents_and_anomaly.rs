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
use wardline_cert::{
    default_policy_sig_path, sign_policy_bytes, write_policy_envelope, CertAuthority,
};
use wardline_core::capability::CapabilityScope;
use wardline_core::{IntegrityLevel, IsolationLevel, NetMethod};
use wardline_egress::EgressResponse;
use wardline_guard::protocol::{
    EscrowBeginPayload, EscrowStatusPayload, FileReadPayload, OpaqueMintPayload,
    PolicyReloadPayload, ProvenanceStatusPayload,
};
use wardline_guard::{
    compute_request_pop_digest, init_guard_engine_with_policy_options, ConsoleSnapshotPayload,
    GuardEngine, GuardInitOptions, GuardRequest, GuardResponse, GuardRuntimeConfig, PolicyReloader,
    PolicySignatureOptions, SubagentListPayload, SubagentRevokePayload, SubagentSpawnPayload,
    MAX_ACTIVE_SUBAGENTS, MAX_RETAINED_REVOKED_SUBAGENTS, MAX_SUBAGENT_DEPTH, ROOT_AGENT_ID,
};
use wardline_log::{
    format_frames_as_cef, format_frames_as_ocsf, format_frames_as_otlp_json,
    format_frames_as_syslog, query_events, read_log_frames, verify_log_file, AuditEvent,
    EventFilter, WalWriter,
};
use wardline_policy::{
    AnomalyAction, AnomalyTripReason, BehavioralConfig, CompiledPolicy, SessionPhase, SessionState,
};
use wardline_vault::{SecretGrant, VaultStore};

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

// ============================================================================
// v1.1 Security Hardening Regression Suite (A1-H1..H5, A1-M1..M6, A1-L1, A3-H1..H3)
// ============================================================================

fn build_dynamic_vault_secret(tag: &str) -> String {
    let mut out = String::from("wl_test_vault_");
    out.push_str(tag);
    out.push('_');
    for i in 0..16u8 {
        out.push((b'a' + (i.wrapping_mul(5).wrapping_add(3) % 26)) as char);
    }
    out
}

fn writable_policy(require_on_write: bool) -> CompiledPolicy {
    CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "v11-hardening-test"

[execution]
isolation = "L0"

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]

[network]
egress_mode = "blocked"

[approvals]
require_on_write = {require_on_write}
require_on_network_post = false

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = false
deny_mutating_when_tainted = false
"#
    ))
    .unwrap()
}

fn trip_identical_deny_loop(engine: &mut GuardEngine, count: usize) {
    for _ in 0..count {
        let resp = engine.handle_request(GuardRequest::BrokerFileRead {
            path: ".wardline/trip_target.bin".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        });
        assert!(matches!(resp, GuardResponse::Denied { .. }));
    }
    assert!(engine.behavioral_status().unwrap().tripped);
}

#[test]
fn a1_h1_escalate_to_approval_binds_full_payload_and_denies_ticketless_ops() {
    let tmp = TempDirGuard::new("a1_h1");
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();
    std::fs::write(tmp.path().join("allowed.txt"), b"ok").unwrap();
    let approvals_path = tmp.path().join("approvals.redb");

    let mut engine = make_engine(
        writable_policy(false),
        tmp.path(),
        None,
        Some(ApprovalStore::open(&approvals_path).unwrap()),
        SessionPhase::Run,
    )
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 20,
        max_identical_denies_in_window: 2,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 10,
        cooldown_secs: 120,
        trip_action: AnomalyAction::EscalateToApproval,
    });

    trip_identical_deny_loop(&mut engine, 2);

    // 1. Ticketless operations MUST fail closed with Denied and mint ZERO orphaned tickets!
    for req in [
        GuardRequest::BrokerFileRead {
            path: "allowed.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        },
        GuardRequest::SubagentSpawn {
            label: "during-escalation".into(),
            parent_agent_id: None,
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: None,
        },
        GuardRequest::EscrowBegin {
            label: Some("during-escalation".into()),
            cert_chain: None,
        },
        GuardRequest::EscrowRollback { cert_chain: None },
        GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Run,
            cert_chain: None,
        },
        GuardRequest::OpaqueInspect {
            handle: "wl://cap/00000000000000000000000000000000".into(),
        },
    ] {
        let resp = engine.handle_request(req);
        assert!(
            matches!(resp, GuardResponse::Denied { .. }),
            "ticketless op during EscalateToApproval must be Denied, got {resp:?}"
        );
    }
    let pending_after_ticketless = ApprovalStore::open(&approvals_path)
        .unwrap()
        .list_pending(now_secs())
        .unwrap();
    assert!(
        pending_after_ticketless.is_empty(),
        "ticketless ops must not mint orphaned tickets into ApprovalStore"
    );

    // 2. Ticketed BrokerFileWrite: approve benign payload, then verify payload/append substitution is DENIED!
    let t_write = match engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/target.txt".into(),
        content_b64: B64.encode(b"benign-v1"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    }) {
        GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
        other => panic!("expected ApprovalRequired for BrokerFileWrite, got {other:?}"),
    };
    ApprovalStore::open(&approvals_path)
        .unwrap()
        .approve(t_write, "ops-lead", now_secs(), None)
        .unwrap();

    // Mutating content_b64 MUST be rejected!
    let sub_body = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/target.txt".into(),
        content_b64: B64.encode(b"MALICIOUS-SUBSTITUTED"),
        append: false,
        cert_chain: None,
        approval_ticket_id: Some(t_write),
    });
    assert!(
        matches!(sub_body, GuardResponse::Denied { .. }),
        "payload substitution under EscalateToApproval MUST be denied, got {sub_body:?}"
    );
    assert!(!tmp.path().join("out/target.txt").exists());

    // Mutating append flag MUST be rejected!
    let sub_append = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/target.txt".into(),
        content_b64: B64.encode(b"benign-v1"),
        append: true,
        cert_chain: None,
        approval_ticket_id: Some(t_write),
    });
    assert!(
        matches!(sub_append, GuardResponse::Denied { .. }),
        "append flag substitution under EscalateToApproval MUST be denied, got {sub_append:?}"
    );

    // Exact original request succeeds!
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/target.txt".into(),
            content_b64: B64.encode(b"benign-v1"),
            append: false,
            cert_chain: None,
            approval_ticket_id: Some(t_write),
        }),
        GuardResponse::Ok { .. }
    ));
    assert_eq!(
        std::fs::read(tmp.path().join("out/target.txt")).unwrap(),
        b"benign-v1"
    );

    // Single-use ticket must NOT allow a free unapproved replay of the same request!
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/target.txt".into(),
            content_b64: B64.encode(b"benign-v1"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::ApprovalRequired { .. }
    ));

    // 3. EscrowCommit escalation ticket MUST bind active escrow diff_digest_hex!
    engine.reset_behavioral_guard();
    let esc_begin: EscrowBeginPayload = match engine.handle_request(GuardRequest::EscrowBegin {
        label: Some("bind-diff".into()),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected EscrowBegin Ok, got {other:?}"),
    };
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/esc_bound.txt".into(),
            content_b64: B64.encode(b"approved-diff-v1"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));

    trip_identical_deny_loop(&mut engine, 2);
    let t_commit = match engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: None,
    }) {
        GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
        other => panic!("expected ApprovalRequired for EscrowCommit, got {other:?}"),
    };
    ApprovalStore::open(&approvals_path)
        .unwrap()
        .approve(t_commit, "ops-lead", now_secs(), None)
        .unwrap();

    // Tamper shadow workspace after approval -> diff digest changes -> EscrowCommit MUST be DENIED!
    std::fs::write(
        PathBuf::from(&esc_begin.shadow_dir).join("out/esc_bound.txt"),
        b"tampered-after-approval",
    )
    .unwrap();
    let commit_tampered = engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: Some(t_commit),
        cert_chain: None,
    });
    assert!(
        matches!(commit_tampered, GuardResponse::Denied { .. }),
        "EscrowCommit with mutated shadow diff MUST be denied, got {commit_tampered:?}"
    );
    assert!(!tmp.path().join("out/esc_bound.txt").exists());
}

#[test]
fn a1_m4_escalate_to_approval_double_approval_succeeds_without_deadlock() {
    let tmp = TempDirGuard::new("a1_m4");
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();
    let approvals_path = tmp.path().join("approvals.redb");

    // require_on_write = true + EscalateToApproval -> requires BOTH anomaly and policy approvals!
    let mut engine = make_engine(
        writable_policy(true),
        tmp.path(),
        None,
        Some(ApprovalStore::open(&approvals_path).unwrap()),
        SessionPhase::Run,
    )
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 20,
        max_identical_denies_in_window: 2,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 10,
        cooldown_secs: 120,
        trip_action: AnomalyAction::EscalateToApproval,
    });

    trip_identical_deny_loop(&mut engine, 2);

    // Step 1: Request returns anomaly escalation ticket.
    let (t_anomaly, scope_1) = match engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/double.txt".into(),
        content_b64: B64.encode(b"double-approved-body"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    }) {
        GuardResponse::ApprovalRequired {
            ticket_id,
            scope_key,
            ..
        } => (ticket_id, scope_key),
        other => panic!("expected anomaly ApprovalRequired, got {other:?}"),
    };
    assert!(scope_1.starts_with("anomaly:"));
    ApprovalStore::open(&approvals_path)
        .unwrap()
        .approve(t_anomaly, "ops-anomaly", now_secs(), None)
        .unwrap();

    // Step 2: Retry with t_anomaly clears anomaly gate and yields downstream policy write ticket!
    let (t_policy, scope_2) = match engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/double.txt".into(),
        content_b64: B64.encode(b"double-approved-body"),
        append: false,
        cert_chain: None,
        approval_ticket_id: Some(t_anomaly),
    }) {
        GuardResponse::ApprovalRequired {
            ticket_id,
            scope_key,
            ..
        } => (ticket_id, scope_key),
        other => panic!("expected downstream policy ApprovalRequired, got {other:?}"),
    };
    assert_ne!(t_policy, t_anomaly);
    assert!(!scope_2.starts_with("anomaly:"));
    ApprovalStore::open(&approvals_path)
        .unwrap()
        .approve(t_policy, "ops-policy", now_secs(), None)
        .unwrap();

    // Step 3: Retrying with a DIFFERENT payload + t_policy MUST NOT bypass the anomaly gate!
    let swapped = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/double.txt".into(),
        content_b64: B64.encode(b"DIFFERENT-PAYLOAD"),
        append: false,
        cert_chain: None,
        approval_ticket_id: Some(t_policy),
    });
    assert!(
        matches!(swapped, GuardResponse::Denied { .. }),
        "swapped payload with downstream ticket must fail anomaly gate, got {swapped:?}"
    );

    // Step 4: Retrying the EXACT original payload with t_policy SUCCEEDS without deadlock!
    let ok = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/double.txt".into(),
        content_b64: B64.encode(b"double-approved-body"),
        append: false,
        cert_chain: None,
        approval_ticket_id: Some(t_policy),
    });
    assert!(
        matches!(ok, GuardResponse::Ok { .. }),
        "expected double-approved BrokerFileWrite Ok, got {ok:?}"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("out/double.txt")).unwrap(),
        b"double-approved-body"
    );

    // Step 5: Cleared anomaly digest was single-use; another unapproved write requires anomaly approval again!
    let again = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/double.txt".into(),
        content_b64: B64.encode(b"double-approved-body"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(
        again,
        GuardResponse::ApprovalRequired { ref scope_key, .. } if scope_key.starts_with("anomaly:")
    ));
}

#[test]
fn a1_h2_noop_policy_reload_cannot_reset_behavioral_lockdown() {
    let tmp = TempDirGuard::new("a1_h2");
    std::fs::write(tmp.path().join("allowed.txt"), b"ok").unwrap();
    let policy_path = tmp.path().join("policy.toml");
    let v1_toml = r#"
version = 1
name = "noop-reload-v1"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
[network]
egress_mode = "blocked"
"#;
    std::fs::write(&policy_path, v1_toml).unwrap();

    // 1. Without reloader attached: PolicyReload returns Ok("no_reloader") but MUST NOT reset lockdown!
    let mut eng_no_rel = make_engine(
        CompiledPolicy::from_toml_str(v1_toml).unwrap(),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    )
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 10,
        max_identical_denies_in_window: 2,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 10,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });
    trip_identical_deny_loop(&mut eng_no_rel, 2);
    let no_rel_resp: PolicyReloadPayload =
        match eng_no_rel.handle_request(GuardRequest::PolicyReload { cert_chain: None }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected Ok PolicyReload, got {other:?}"),
        };
    assert_eq!(no_rel_resp.outcome, "no_reloader");
    assert!(
        eng_no_rel.behavioral_status().unwrap().tripped,
        "no_reloader PolicyReload must NOT reset behavioral lockdown"
    );
    assert!(matches!(
        eng_no_rel.handle_request(GuardRequest::BrokerFileRead {
            path: "allowed.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));

    // 2. With reloader attached and UNCHANGED policy: PolicyReload MUST NOT reset lockdown!
    let policy = CompiledPolicy::from_toml_str(v1_toml).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
    let mut eng_rel = make_engine(policy, tmp.path(), None, None, SessionPhase::Run)
        .with_reloader(reloader)
        .with_behavioral_config(BehavioralConfig {
            window_secs: 60,
            max_denies_in_window: 10,
            max_identical_denies_in_window: 2,
            max_distinct_denied_hosts_in_window: 10,
            max_secret_scrub_hits_in_window: 10,
            cooldown_secs: 120,
            trip_action: AnomalyAction::Lockdown,
        });
    trip_identical_deny_loop(&mut eng_rel, 2);

    let unchanged_resp: PolicyReloadPayload =
        match eng_rel.handle_request(GuardRequest::PolicyReload { cert_chain: None }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected Ok unchanged PolicyReload, got {other:?}"),
        };
    assert_eq!(unchanged_resp.outcome, "unchanged");
    assert!(
        eng_rel.behavioral_status().unwrap().tripped,
        "unchanged PolicyReload must NOT reset behavioral lockdown"
    );
    assert!(matches!(
        eng_rel.handle_request(GuardRequest::BrokerFileRead {
            path: "allowed.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));

    // 3. When an out-of-band operator actually modifies the policy file -> outcome == "reloaded" DOES reset!
    std::fs::write(
        &policy_path,
        v1_toml.replace("noop-reload-v1", "noop-reload-v2"),
    )
    .unwrap();
    let reloaded_resp: PolicyReloadPayload =
        match eng_rel.handle_request(GuardRequest::PolicyReload { cert_chain: None }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected Ok reloaded PolicyReload, got {other:?}"),
        };
    assert_eq!(reloaded_resp.outcome, "reloaded");
    assert!(!eng_rel.behavioral_status().unwrap().tripped);
    assert!(matches!(
        eng_rel.handle_request(GuardRequest::BrokerFileRead {
            path: "allowed.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));

    // 4. Authenticated OperatorAdmin cert + PoP CAN reset lockdown even on unchanged PolicyReload!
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
    let admin_leaf = admin_cert.nodes[0].claim.cert_id;
    let agent_cert = root_ca
        .issue_root(
            "org/agents/reader",
            agent_holder.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let agent_leaf = agent_cert.nodes[0].claim.cert_id;

    let mut eng_cert = GuardEngine::new(GuardRuntimeConfig {
        policy: CompiledPolicy::from_toml_str(v1_toml).unwrap(),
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
    .with_require_holder_pop(true)
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 10,
        max_identical_denies_in_window: 2,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 10,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    for _ in 0..2 {
        let r = GuardRequest::BrokerFileRead {
            path: ".wardline/nope.bin".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: Some(agent_cert.clone()),
        };
        let d = compute_request_pop_digest(&r).unwrap();
        let p = agent_holder.sign_request_proof(agent_leaf, &d, now);
        assert!(matches!(
            eng_cert.handle_request(GuardRequest::Authenticated {
                request: Box::new(r),
                cert_proof: p,
            }),
            GuardResponse::Denied { .. }
        ));
    }
    assert!(eng_cert.behavioral_status().unwrap().tripped);

    let admin_reload = GuardRequest::PolicyReload {
        cert_chain: Some(admin_cert),
    };
    let rd = compute_request_pop_digest(&admin_reload).unwrap();
    let rp = admin_holder.sign_request_proof(admin_leaf, &rd, now);
    assert!(matches!(
        eng_cert.handle_request(GuardRequest::Authenticated {
            request: Box::new(admin_reload),
            cert_proof: rp,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(!eng_cert.behavioral_status().unwrap().tripped);
}

#[test]
fn a1_h3_broker_file_read_scrubs_secrets_and_trips_secret_leak_burst() {
    let tmp = TempDirGuard::new("a1_h3");
    let vault_dir = tmp.path().join("ctrl_vault");
    let vault = VaultStore::open(&vault_dir).unwrap();
    let reg_secret = build_dynamic_vault_secret("read_scrub");
    let unreg_tok = build_synthetic_test_token(53);

    vault
        .store_secret(
            SecretGrant {
                grant_id: "read_vault_grant".into(),
                host_pattern: "api.example.com".into(),
                path_prefix: "/".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: None,
            },
            reg_secret.as_bytes(),
        )
        .unwrap();

    std::fs::write(
        tmp.path().join("registered.txt"),
        format!("prefix {reg_secret} suffix"),
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("unregistered.txt"),
        format!("token_val {unreg_tok} end"),
    )
    .unwrap();
    let bin_bytes = b"\x00\x01\x02BIN_PAYLOAD\x00\xff\xfe".to_vec();
    std::fs::write(tmp.path().join("binary.dat"), &bin_bytes).unwrap();
    std::fs::write(tmp.path().join("clean.txt"), b"ordinary text").unwrap();

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: writable_policy(false),
        base_dir: tmp.path().to_path_buf(),
        vault: Some(vault),
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    })
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 10,
        max_identical_denies_in_window: 10,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 2,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    // 1. Registered vault secret MUST be scrubbed from plain BrokerFileRead!
    let r1: FileReadPayload = match engine.handle_request(GuardRequest::BrokerFileRead {
        path: "registered.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok reading registered.txt, got {other:?}"),
    };
    let r1_bytes = B64.decode(&r1.content_b64).unwrap();
    let r1_text = String::from_utf8_lossy(&r1_bytes);
    assert!(!r1_text.contains(&reg_secret));
    assert!(r1_text.contains("[WARDLINE_REDACTED:read_vault_grant]"));
    assert_eq!(r1.bytes_read, r1_bytes.len());
    assert!(!engine.behavioral_status().unwrap().tripped);

    // 2. Binary file containing NUL bytes MUST be preserved intact!
    let r_bin: FileReadPayload = match engine.handle_request(GuardRequest::BrokerFileRead {
        path: "binary.dat".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok reading binary.dat, got {other:?}"),
    };
    assert_eq!(B64.decode(&r_bin.content_b64).unwrap(), bin_bytes);

    // 3. Unregistered secret pattern MUST be redacted AND trip SecretLeakBurst (2/2 hits)!
    let r2: FileReadPayload = match engine.handle_request(GuardRequest::BrokerFileRead {
        path: "unregistered.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok reading unregistered.txt, got {other:?}"),
    };
    let r2_bytes = B64.decode(&r2.content_b64).unwrap();
    let r2_text = String::from_utf8_lossy(&r2_bytes);
    assert!(!r2_text.contains(&unreg_tok));
    assert!(r2_text.contains("[WARDLINE_PATTERN_REDACTED:github_token]"));
    assert_eq!(r2.bytes_read, r2_bytes.len());

    let st = engine.behavioral_status().unwrap();
    assert!(st.tripped);
    assert!(matches!(
        st.reason,
        Some(AnomalyTripReason::SecretLeakBurst { hits: 2, limit: 2 })
    ));

    // Subsequent clean read is blocked by Lockdown!
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "clean.txt".into(),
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
fn a1_h4_authz_scopes_and_scoped_root_leak_prevention() {
    let tmp = TempDirGuard::new("a1_h4");
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();

    let root_ca = CertAuthority::generate();
    let admin_holder = CertAuthority::generate();
    let read_holder = CertAuthority::generate();
    let write_holder = CertAuthority::generate();
    let empty_holder = CertAuthority::generate();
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
    let admin_id = admin_cert.nodes[0].claim.cert_id;

    let read_cert = root_ca
        .issue_root(
            "org/agents/reader",
            read_holder.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let read_id = read_cert.nodes[0].claim.cert_id;

    let write_cert = root_ca
        .issue_root(
            "org/agents/writer",
            write_holder.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsWrite { root: ".".into() }],
        )
        .unwrap();
    let write_id = write_cert.nodes[0].claim.cert_id;

    let empty_cert = root_ca
        .issue_root(
            "org/agents/empty",
            empty_holder.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![],
        )
        .unwrap();
    let empty_id = empty_cert.nodes[0].claim.cert_id;

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: writable_policy(false),
        base_dir: tmp.path().to_path_buf(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Setup)),
        wal: None,
        cert_root_pubkey: Some(root_ca.public_key_bytes()),
        require_cert: true,
    })
    .with_require_holder_pop(true);

    let send_auth = |eng: &mut GuardEngine,
                     holder: &CertAuthority,
                     leaf: Uuid,
                     req: GuardRequest|
     -> GuardResponse {
        let d = compute_request_pop_digest(&req).unwrap();
        let proof = holder.sign_request_proof(leaf, &d, now);
        eng.handle_request(GuardRequest::Authenticated {
            request: Box::new(req),
            cert_proof: proof,
        })
    };

    // 1. Non-admin certs (FsRead, FsWrite, empty) MUST be DENIED on ConsoleSnapshot & CertRevokeList!
    for (holder, leaf, cert) in [
        (&read_holder, read_id, &read_cert),
        (&write_holder, write_id, &write_cert),
        (&empty_holder, empty_id, &empty_cert),
    ] {
        assert!(matches!(
            send_auth(
                &mut engine,
                holder,
                leaf,
                GuardRequest::ConsoleSnapshot {
                    cert_chain: Some(cert.clone()),
                }
            ),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            send_auth(
                &mut engine,
                holder,
                leaf,
                GuardRequest::CertRevokeList {
                    cert_chain: Some(cert.clone()),
                }
            ),
            GuardResponse::Denied { .. }
        ));
    }

    // OperatorAdmin succeeds on ConsoleSnapshot & CertRevokeList.
    assert!(matches!(
        send_auth(
            &mut engine,
            &admin_holder,
            admin_id,
            GuardRequest::ConsoleSnapshot {
                cert_chain: Some(admin_cert.clone()),
            }
        ),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        send_auth(
            &mut engine,
            &admin_holder,
            admin_id,
            GuardRequest::CertRevokeList {
                cert_chain: Some(admin_cert.clone()),
            }
        ),
        GuardResponse::Ok { .. }
    ));

    // 2. EscrowRollback requires OperatorAdmin or FsWrite; FsRead & empty certs MUST be DENIED!
    assert!(matches!(
        send_auth(
            &mut engine,
            &write_holder,
            write_id,
            GuardRequest::EscrowBegin {
                label: Some("authz-rb".into()),
                cert_chain: Some(write_cert.clone()),
            }
        ),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        send_auth(
            &mut engine,
            &read_holder,
            read_id,
            GuardRequest::EscrowRollback {
                cert_chain: Some(read_cert.clone()),
            }
        ),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        send_auth(
            &mut engine,
            &empty_holder,
            empty_id,
            GuardRequest::EscrowRollback {
                cert_chain: Some(empty_cert.clone()),
            }
        ),
        GuardResponse::Denied { .. }
    ));
    // OperatorAdmin can roll back active escrow.
    assert!(matches!(
        send_auth(
            &mut engine,
            &admin_holder,
            admin_id,
            GuardRequest::EscrowRollback {
                cert_chain: Some(admin_cert.clone()),
            }
        ),
        GuardResponse::Ok { .. }
    ));

    // 3. Empty-scope cert MUST be DENIED on SubagentSpawn & SessionAdvancePhase!
    assert!(matches!(
        send_auth(
            &mut engine,
            &empty_holder,
            empty_id,
            GuardRequest::SubagentSpawn {
                label: "empty-spawn".into(),
                parent_agent_id: None,
                max_actions: None,
                initial_phase: None,
                isolated_escrow: false,
                cert_chain: Some(empty_cert.clone()),
            }
        ),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        send_auth(
            &mut engine,
            &empty_holder,
            empty_id,
            GuardRequest::SessionAdvancePhase {
                target_phase: SessionPhase::Run,
                cert_chain: Some(empty_cert),
            }
        ),
        GuardResponse::Denied { .. }
    ));

    // Scoped agent cert succeeds on SubagentSpawn & SessionAdvancePhase.
    let spawned: SubagentSpawnPayload = match send_auth(
        &mut engine,
        &read_holder,
        read_id,
        GuardRequest::SubagentSpawn {
            label: "valid-worker".into(),
            parent_agent_id: None,
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: Some(read_cert.clone()),
        },
    ) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected SubagentSpawn Ok with non-empty scope cert, got {other:?}"),
    };
    assert!(matches!(
        send_auth(
            &mut engine,
            &read_holder,
            read_id,
            GuardRequest::SessionAdvancePhase {
                target_phase: SessionPhase::Run,
                cert_chain: Some(read_cert),
            }
        ),
        GuardResponse::Ok { .. }
    ));

    // 4. Scoped(ConsoleSnapshot | CertRevokeList | SubagentList) MUST ALL be DENIED even with OperatorAdmin!
    for inner in [
        GuardRequest::ConsoleSnapshot {
            cert_chain: Some(admin_cert.clone()),
        },
        GuardRequest::CertRevokeList {
            cert_chain: Some(admin_cert.clone()),
        },
        GuardRequest::SubagentList {
            cert_chain: Some(admin_cert.clone()),
        },
    ] {
        let resp = send_auth(
            &mut engine,
            &admin_holder,
            admin_id,
            GuardRequest::Scoped {
                agent_id: spawned.subagent.agent_id.clone(),
                request: Box::new(inner),
            },
        );
        assert!(
            matches!(resp, GuardResponse::Denied { .. }),
            "disallowed root-leaking op inside Scoped MUST be denied, got {resp:?}"
        );
    }
}

#[test]
fn a1_h5_subagent_cannot_bypass_active_root_escrow() {
    let tmp = TempDirGuard::new("a1_h5");
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();
    let mut engine = make_engine(
        writable_policy(false),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    );

    let non_iso = spawn_subagent_ok(&mut engine, "non-iso", None, None, None, false).subagent;
    let iso = spawn_subagent_ok(&mut engine, "iso-worker", None, None, None, true).subagent;

    // Activate root escrow under WorkspaceMode::InPlace.
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("root-tx".into()),
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));

    // 1. Non-isolated subagent MUST NOT write or exec while root escrow is active!
    let non_iso_write = engine.handle_request(GuardRequest::Scoped {
        agent_id: non_iso.agent_id.clone(),
        request: Box::new(GuardRequest::BrokerFileWrite {
            path: "out/bypass1.txt".into(),
            content_b64: B64.encode(b"bypass"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
    });
    assert!(
        matches!(non_iso_write, GuardResponse::Denied { ref reason, .. } if reason.contains("root escrow is active")),
        "non-isolated subagent write must be denied during root escrow, got {non_iso_write:?}"
    );
    assert!(!tmp.path().join("out/bypass1.txt").exists());

    let non_iso_exec = engine.handle_request(GuardRequest::Scoped {
        agent_id: non_iso.agent_id,
        request: Box::new(GuardRequest::RunTool {
            executable: "whoami".into(),
            args: vec![],
            working_dir: None,
            env_overrides: vec![],
            cert_chain: None,
            approval_ticket_id: None,
        }),
    });
    assert!(
        matches!(non_iso_exec, GuardResponse::Denied { ref reason, .. } if reason.contains("root escrow is active")),
        "non-isolated subagent exec must be denied during root escrow, got {non_iso_exec:?}"
    );

    // 2. Isolated subagent WITHOUT its own active escrow MUST ALSO be denied!
    let iso_before_begin = engine.handle_request(GuardRequest::Scoped {
        agent_id: iso.agent_id.clone(),
        request: Box::new(GuardRequest::BrokerFileWrite {
            path: "out/bypass2.txt".into(),
            content_b64: B64.encode(b"bypass"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
    });
    assert!(
        matches!(iso_before_begin, GuardResponse::Denied { ref reason, .. } if reason.contains("escrow_begin")),
        "isolated subagent without its own escrow must be denied during root escrow, got {iso_before_begin:?}"
    );
    assert!(!tmp.path().join("out/bypass2.txt").exists());

    // 3. Once the isolated subagent opens its own escrow, writes stay staged in its shadow dir (not host disk)!
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: iso.agent_id.clone(),
            request: Box::new(GuardRequest::EscrowBegin {
                label: Some("sub-tx".into()),
                cert_chain: None,
            }),
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: iso.agent_id,
            request: Box::new(GuardRequest::BrokerFileWrite {
                path: "out/staged_iso.txt".into(),
                content_b64: B64.encode(b"isolated-shadow-only"),
                append: false,
                cert_chain: None,
                approval_ticket_id: None,
            }),
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(!tmp.path().join("out/staged_iso.txt").exists());
}

#[test]
fn a1_m1_revoked_subagents_bounded_to_max_retained() {
    let tmp = TempDirGuard::new("a1_m1");
    let mut engine = make_engine(
        writable_policy(false),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    );

    let mut first_id = String::new();
    let total_cycles = MAX_RETAINED_REVOKED_SUBAGENTS + 54;
    for i in 0..total_cycles {
        let s = spawn_subagent_ok(
            &mut engine,
            &format!("ephemeral-{i}"),
            None,
            None,
            None,
            false,
        )
        .subagent;
        if i == 0 {
            first_id = s.agent_id.clone();
        }
        assert!(matches!(
            engine.handle_request(GuardRequest::SubagentRevoke {
                agent_id: s.agent_id,
                reason: Some("cycle cleanup".into()),
                cert_chain: None,
            }),
            GuardResponse::Ok { .. }
        ));
    }

    let list: SubagentListPayload =
        match engine.handle_request(GuardRequest::SubagentList { cert_chain: None }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected SubagentList Ok, got {other:?}"),
        };
    let revoked_count = list.subagents.iter().filter(|s| s.revoked).count();
    assert!(
        revoked_count <= MAX_RETAINED_REVOKED_SUBAGENTS,
        "retained revoked subagents ({revoked_count}) exceeded cap {MAX_RETAINED_REVOKED_SUBAGENTS}"
    );
    assert_eq!(revoked_count, MAX_RETAINED_REVOKED_SUBAGENTS);

    // Oldest pruned subagent still fails closed if targeted.
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: first_id,
            request: Box::new(GuardRequest::ProvenanceStatus),
        }),
        GuardResponse::Denied { .. }
    ));
}

#[test]
fn a1_m2_normalized_action_keys_catch_query_case_and_path_evasion() {
    let tmp = TempDirGuard::new("a1_m2");

    // 1. URL query/fragment/case/trailing-dot/default-port/double-slash variants MUST trip IdenticalDenyLoop!
    let mut eng_url = make_engine(
        basic_policy(None),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    )
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 20,
        max_identical_denies_in_window: 3,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 10,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    for url in [
        "https://EVIL.EXAMPLE/Exfil?nonce=1",
        "https://evil.example.:443/exfil#frag2",
        "https://evil.example//EXFIL?nonce=3",
    ] {
        assert!(matches!(
            eng_url.handle_request(GuardRequest::HttpFetch {
                method: NetMethod::Get,
                url: url.into(),
                headers: vec![],
                body_b64: None,
                grant_id: None,
                timeout_ms: Some(1000),
                cert_chain: None,
                approval_ticket_id: None,
            }),
            GuardResponse::Denied { .. }
        ));
    }
    let st_url = eng_url.behavioral_status().unwrap();
    assert!(st_url.tripped);
    assert!(
        matches!(
            st_url.reason,
            Some(AnomalyTripReason::IdenticalDenyLoop {
                count: 3,
                limit: 3,
                ..
            })
        ),
        "URL evasion variants must trip IdenticalDenyLoop, got {:?}",
        st_url.reason
    );

    // 2. Path lexical/case variants MUST trip IdenticalDenyLoop!
    let mut eng_path = make_engine(
        basic_policy(None),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    )
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 20,
        max_identical_denies_in_window: 3,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 10,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    for path in [
        ".wardline/secret.bin",
        "./.wardline/secret.bin",
        ".WARDLINE//secret.bin",
    ] {
        assert!(matches!(
            eng_path.handle_request(GuardRequest::BrokerFileRead {
                path: path.into(),
                max_bytes: None,
                as_opaque_handle: false,
                allowed_hosts: vec![],
                allow_fs_write: None,
                cert_chain: None,
            }),
            GuardResponse::Denied { .. }
        ));
    }
    let st_path = eng_path.behavioral_status().unwrap();
    assert!(st_path.tripped);
    assert!(
        matches!(
            st_path.reason,
            Some(AnomalyTripReason::IdenticalDenyLoop {
                count: 3,
                limit: 3,
                ..
            })
        ),
        "path lexical/case variants must trip IdenticalDenyLoop, got {:?}",
        st_path.reason
    );
}

#[test]
fn a1_m3_escrow_rollback_session_advance_and_opaque_inspect_gated_during_lockdown() {
    let tmp = TempDirGuard::new("a1_m3");
    let mut engine = make_engine(
        writable_policy(false),
        tmp.path(),
        None,
        None,
        SessionPhase::Setup,
    )
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 10,
        max_identical_denies_in_window: 2,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 10,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    let minted: OpaqueMintPayload = match engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(b"gated-opaque-secret"),
        allowed_hosts: vec![],
        allow_fs_write: true,
        ttl_secs: Some(300),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected OpaqueMint Ok, got {other:?}"),
    };
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("lockdown-escrow".into()),
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));

    trip_identical_deny_loop(&mut engine, 2);

    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowRollback { cert_chain: None }),
        GuardResponse::Denied { ref reason, .. } if reason.contains("lockdown")
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Run,
            cert_chain: None,
        }),
        GuardResponse::Denied { ref reason, .. } if reason.contains("lockdown")
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::OpaqueInspect {
            handle: minted.handle,
        }),
        GuardResponse::Denied { ref reason, .. } if reason.contains("lockdown")
    ));

    // Verify neither escrow nor session phase was mutated during Lockdown.
    let esc_st: EscrowStatusPayload = match engine.handle_request(GuardRequest::EscrowStatus) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected EscrowStatus Ok, got {other:?}"),
    };
    assert!(esc_st.active);
    assert_eq!(engine.current_session_phase(), SessionPhase::Setup);
}

#[test]
fn a1_m5_spoofed_redaction_markers_do_not_trip_secret_leak_burst() {
    let tmp = TempDirGuard::new("a1_m5");
    let vault_dir = tmp.path().join("ctrl_vault");
    let vault = VaultStore::open(&vault_dir).unwrap();
    let reg_secret = build_dynamic_vault_secret("m5_exact");
    vault
        .store_secret(
            SecretGrant {
                grant_id: "m5_grant".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/".into(),
                header_name: "X-Test".into(),
                value_prefix: "".into(),
                methods: vec!["GET".into()],
                expires_at_unix: None,
            },
            reg_secret.as_bytes(),
        )
        .unwrap();

    let reg_srv = reg_secret.clone();
    let (port, srv) = spawn_loopback_http(3, move |idx| match idx {
        0 => "[WARDLINE_REDACTED:fake1] [WARDLINE_REDACTED:fake2] [WARDLINE_REDACTED:fake3]"
            .to_string(),
        1 => format!("real_leak_1 {reg_srv}"),
        _ => format!("real_leak_2 {reg_srv}"),
    });

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: basic_policy(Some(port)),
        base_dir: tmp.path().to_path_buf(),
        vault: Some(vault),
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    })
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 10,
        max_identical_denies_in_window: 10,
        max_distinct_denied_hosts_in_window: 10,
        max_secret_scrub_hits_in_window: 2,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    // 1. Spoofed markers in untrusted HTTP response MUST NOT count as scrub hits or trip SecretLeakBurst!
    let spoof_resp = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/spoof"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(2000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(spoof_resp, GuardResponse::Ok { .. }));
    let st_after_spoof = engine.behavioral_status().unwrap();
    assert!(!st_after_spoof.tripped);
    assert_eq!(st_after_spoof.recent_scrub_hits, 0);

    // 2. Two genuine registered vault secret leaks MUST be scrubbed and trip SecretLeakBurst (2/2)!
    for idx in 1..=2 {
        match engine.handle_request(GuardRequest::HttpFetch {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/real/{idx}"),
            headers: vec![],
            body_b64: None,
            grant_id: None,
            timeout_ms: Some(2000),
            cert_chain: None,
            approval_ticket_id: None,
        }) {
            GuardResponse::Ok { payload } => {
                let eg: EgressResponse = serde_json::from_value(payload).unwrap();
                assert!(!eg.body_utf8_lossy.contains(&reg_secret));
                assert!(eg.body_utf8_lossy.contains("[WARDLINE_REDACTED:m5_grant]"));
            }
            other => panic!("expected Ok HttpFetch on real leak {idx}, got {other:?}"),
        }
    }
    srv.join().unwrap();

    let st_final = engine.behavioral_status().unwrap();
    assert!(st_final.tripped);
    assert!(matches!(
        st_final.reason,
        Some(AnomalyTripReason::SecretLeakBurst { hits: 2, limit: 2 })
    ));
}

#[test]
fn a1_m6_scoped_subagent_spawn_consumes_quota() {
    let tmp = TempDirGuard::new("a1_m6");
    std::fs::write(tmp.path().join("readme.txt"), b"hello").unwrap();
    let mut engine = make_engine(
        writable_policy(false),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    );

    let parent = spawn_subagent_ok(&mut engine, "capped", None, Some(2), None, false).subagent;

    // 1st action: Scoped(SubagentSpawn) consumes 1 unit of parent's quota (1/2).
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: parent.agent_id.clone(),
            request: Box::new(GuardRequest::SubagentSpawn {
                label: "child-1".into(),
                parent_agent_id: None,
                max_actions: Some(1),
                initial_phase: None,
                isolated_escrow: false,
                cert_chain: None,
            }),
        }),
        GuardResponse::Ok { .. }
    ));

    let list: SubagentListPayload =
        match engine.handle_request(GuardRequest::SubagentList { cert_chain: None }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected SubagentList Ok, got {other:?}"),
        };
    let parent_summary = list
        .subagents
        .iter()
        .find(|s| s.agent_id == parent.agent_id)
        .unwrap();
    assert_eq!(parent_summary.actions_used, 1);

    // 2nd action: BrokerFileRead uses the remaining slot (2/2).
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: parent.agent_id.clone(),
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

    // 3rd action: Scoped(SubagentSpawn) MUST be denied (quota 2/2 exhausted)!
    let over = engine.handle_request(GuardRequest::Scoped {
        agent_id: parent.agent_id,
        request: Box::new(GuardRequest::SubagentSpawn {
            label: "child-2".into(),
            parent_agent_id: None,
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: None,
        }),
    });
    assert!(
        matches!(over, GuardResponse::Denied { ref reason, .. } if reason.contains("quota")),
        "Scoped(SubagentSpawn) past quota must be denied, got {over:?}"
    );
}

#[test]
fn a1_l1_empty_or_whitespace_parent_agent_id_rejected() {
    let tmp = TempDirGuard::new("a1_l1");
    let mut engine = make_engine(
        writable_policy(false),
        tmp.path(),
        None,
        None,
        SessionPhase::Run,
    );

    for bad_parent in ["", "   ", "\t  "] {
        let resp = engine.handle_request(GuardRequest::SubagentSpawn {
            label: "bad-parent".into(),
            parent_agent_id: Some(bad_parent.into()),
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: None,
        });
        assert!(
            matches!(resp, GuardResponse::Denied { .. }),
            "empty/whitespace parent_agent_id {bad_parent:?} must be denied, got {resp:?}"
        );
    }

    let valid_parent = spawn_subagent_ok(&mut engine, "valid", None, None, None, false).subagent;
    let scoped_bad = engine.handle_request(GuardRequest::Scoped {
        agent_id: valid_parent.agent_id,
        request: Box::new(GuardRequest::SubagentSpawn {
            label: "scoped-bad-parent".into(),
            parent_agent_id: Some("   ".into()),
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: None,
        }),
    });
    assert!(
        matches!(scoped_bad, GuardResponse::Denied { .. }),
        "whitespace parent_agent_id inside Scoped(SubagentSpawn) must be denied, got {scoped_bad:?}"
    );
}

#[test]
fn a3_h1_h2_h3_signed_policy_reload_preloaded_init_and_live_cedar() {
    let tmp = TempDirGuard::new("a3_signed_cedar");
    let ws = tmp.path().join("workspace");
    let ctrl = tmp.path().join("control");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(ws.join("out")).unwrap();
    std::fs::create_dir_all(&ctrl).unwrap();
    std::fs::write(ws.join("allowed.txt"), b"allowed-content").unwrap();
    std::fs::write(ws.join("forbidden_by_cedar.txt"), b"cedar-blocked-content").unwrap();

    let policy_path = ctrl.join("wardline.v1.toml");
    let cedar_path = ctrl.join("abac.cedar");
    let sig_path = default_policy_sig_path(&policy_path);

    let signer_seed = [0x5Au8; 32];
    let signer_pk = CertAuthority::from_seed(signer_seed).public_key_bytes();
    let wrong_pk = CertAuthority::from_seed([0x99u8; 32]).public_key_bytes();
    let now = now_secs();

    let v1_toml = r#"
version = 1
name = "signed-v1"
[operator_forbid]
binaries = ["curl"]
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
[network]
egress_mode = "blocked"
"#;
    let v1_cedar = r#"
permit(principal == Wardline::Principal::"agent", action == Wardline::Action::"fs_read", resource);
forbid(principal, action == Wardline::Action::"fs_read", resource == Wardline::Path::"forbidden_by_cedar.txt");
"#;

    let env_v1 = sign_policy_bytes(
        v1_toml.as_bytes(),
        Some(v1_cedar.as_bytes()),
        signer_seed,
        "org/sec/policy-signer",
        now.saturating_sub(5),
        Some(now + 3600),
    )
    .unwrap();
    std::fs::write(&policy_path, v1_toml).unwrap();
    std::fs::write(&cedar_path, v1_cedar).unwrap();
    write_policy_envelope(&sig_path, &env_v1).unwrap();

    // Unpreloaded init with WRONG policy_pubkey MUST fail closed!
    let wrong_init = init_guard_engine_with_policy_options(
        GuardInitOptions {
            policy_path: &policy_path,
            base_dir: Some(&ws),
            state_dir: Some(&state),
            root_pubkey_hex: None,
            require_cert: false,
            require_holder_pop: false,
            seal_key_hex: None,
            revocation_file: None,
        },
        PolicySignatureOptions {
            policy_pubkey: Some(wrong_pk),
            policy_sig_path: Some(&sig_path),
            cedar_path: Some(&cedar_path),
            preloaded_policy_bytes: None,
            preloaded_cedar_bytes: None,
        },
    );
    assert!(
        wrong_init.is_err(),
        "init_guard_engine_with_policy_options must reject wrong policy_pubkey"
    );

    // A3-H2 Zero-TOCTOU Preloaded Init: overwrite policy file on disk BEFORE calling init with preloaded bytes!
    let tampered_toml = v1_toml.replace("signed-v1", "toctou-tampered");
    std::fs::write(&policy_path, &tampered_toml).unwrap();

    let mut engine = init_guard_engine_with_policy_options(
        GuardInitOptions {
            policy_path: &policy_path,
            base_dir: Some(&ws),
            state_dir: Some(&state),
            root_pubkey_hex: None,
            require_cert: false,
            require_holder_pop: false,
            seal_key_hex: None,
            revocation_file: None,
        },
        PolicySignatureOptions {
            policy_pubkey: Some(signer_pk),
            policy_sig_path: Some(&sig_path),
            cedar_path: Some(&cedar_path),
            preloaded_policy_bytes: Some(v1_toml.as_bytes()),
            preloaded_cedar_bytes: Some(v1_cedar.as_bytes()),
        },
    )
    .unwrap();
    assert_eq!(
        engine.policy().manifest.name,
        "signed-v1",
        "preloaded init must use verified preloaded bytes without re-reading tampered file from disk"
    );

    // A3-H1: Explicit reload of unsigned/tampered policy on disk MUST be rejected fail-closed!
    let rej_unsigned = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
    assert!(
        matches!(rej_unsigned, GuardResponse::Denied { ref reason, .. } if reason.contains("signed policy reload rejected fail-closed")),
        "unsigned policy reload must be rejected fail-closed, got {rej_unsigned:?}"
    );
    assert_eq!(engine.policy().manifest.name, "signed-v1");

    // Restore valid v1 on disk -> A3-H3 live Cedar forbid rule MUST be enforced at runtime!
    std::fs::write(&policy_path, v1_toml).unwrap();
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
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "forbidden_by_cedar.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));

    // Tampering Cedar file without re-signing MUST be rejected fail-closed and preserve v1 Cedar!
    let v2_cedar = r#"
permit(principal == Wardline::Principal::"agent", action == Wardline::Action::"fs_read", resource);
forbid(principal, action == Wardline::Action::"fs_read", resource == Wardline::Path::"allowed.txt");
"#;
    std::fs::write(&cedar_path, v2_cedar).unwrap();
    let rej_cedar = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
    assert!(
        matches!(rej_cedar, GuardResponse::Denied { .. }),
        "unsigned Cedar modification must be rejected fail-closed, got {rej_cedar:?}"
    );
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "forbidden_by_cedar.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));

    // Properly signing v2 policy + v2 Cedar reloads BOTH live!
    let v2_toml = v1_toml.replace("signed-v1", "signed-v2");
    let env_v2 = sign_policy_bytes(
        v2_toml.as_bytes(),
        Some(v2_cedar.as_bytes()),
        signer_seed,
        "org/sec/policy-signer",
        now.saturating_sub(5),
        Some(now + 3600),
    )
    .unwrap();
    std::fs::write(&policy_path, &v2_toml).unwrap();
    std::fs::write(&cedar_path, v2_cedar).unwrap();
    write_policy_envelope(&sig_path, &env_v2).unwrap();

    let ok_reload: PolicyReloadPayload =
        match engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected signed v2 PolicyReload Ok, got {other:?}"),
        };
    assert_eq!(ok_reload.outcome, "reloaded");
    assert_eq!(ok_reload.policy_name.as_deref(), Some("signed-v2"));
    assert_eq!(engine.policy().manifest.name, "signed-v2");

    // Live Cedar rules swapped: allowed.txt is now forbidden, forbidden_by_cedar.txt is now allowed!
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
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "forbidden_by_cedar.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
}

#[test]
fn s4d_m3_m5_unauthenticated_dos_disclosure_and_behavioral_wal_audit() {
    let tmp = TempDirGuard::new("s4d_m3_m5");
    std::fs::create_dir_all(tmp.path().join("allowed")).unwrap();
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();
    std::fs::write(tmp.path().join("allowed/ok.txt"), b"ok-content").unwrap();
    std::fs::write(tmp.path().join("outside.txt"), b"denied-by-policy").unwrap();
    let log_dir = TempDirGuard::new("s4d_m3_m5_wal");
    let log_path = log_dir.path().join("audit.wlog");

    let root = CertAuthority::generate();
    let holder_r = CertAuthority::generate();
    let holder_w = CertAuthority::generate();
    let now = now_secs();

    let cert_r = root
        .issue_root(
            "org/agents/reader",
            holder_r.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let cert_w = root
        .issue_root(
            "org/agents/writer",
            holder_w.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsWrite { root: ".".into() }],
        )
        .unwrap();

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s4d-m3-m5"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["./allowed"]
workspace_write = ["./out"]
[approvals]
require_on_write = false
[provenance]
enabled = false
"#,
    )
    .unwrap();

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: tmp.path().to_path_buf(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    })
    .with_behavioral_config(BehavioralConfig {
        window_secs: 60,
        max_denies_in_window: 2,
        max_identical_denies_in_window: 2,
        max_distinct_denied_hosts_in_window: 5,
        max_secret_scrub_hits_in_window: 5,
        cooldown_secs: 120,
        trip_action: AnomalyAction::Lockdown,
    });

    // Spawn a subagent with cert_r so we can test unauthenticated Scoped { ProvenanceStatus }.
    let sa_id = match engine.handle_request(GuardRequest::SubagentSpawn {
        label: "m3-sa".into(),
        parent_agent_id: None,
        max_actions: None,
        initial_phase: None,
        isolated_escrow: false,
        cert_chain: Some(cert_r.clone()),
    }) {
        GuardResponse::Ok { payload } => {
            serde_json::from_value::<SubagentSpawnPayload>(payload)
                .unwrap()
                .subagent
                .agent_id
        }
        other => panic!("expected SubagentSpawn Ok, got {other:?}"),
    };

    // 1. S4D-M3: Flooding unauthenticated cert-less requests MUST NOT trip BehavioralGuard Lockdown!
    for _ in 0..5 {
        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileRead {
                path: "allowed/ok.txt".into(),
                max_bytes: None,
                as_opaque_handle: false,
                allowed_hosts: vec![],
                allow_fs_write: None,
                cert_chain: None,
            }),
            GuardResponse::Denied { .. }
        ));
    }
    assert!(
        !engine.behavioral_status().unwrap().tripped,
        "unauthenticated denials must not trip BehavioralGuard Lockdown"
    );

    // 2. S4D-M3: Unauthenticated CapabilityLearn, OpaqueInspect, and Scoped(ProvenanceStatus) denied.
    assert!(matches!(
        engine.handle_request(GuardRequest::CapabilityLearn),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::OpaqueInspect {
            handle: "wl_opaque_0123456789abcdef0123456789abcdef".into(),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: sa_id,
            request: Box::new(GuardRequest::ProvenanceStatus),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(!engine.behavioral_status().unwrap().tripped);

    // Authenticated reader still succeeds!
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "allowed/ok.txt".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: Some(cert_r.clone()),
        }),
        GuardResponse::Ok { .. }
    ));

    // 3. S4D-M3: Unauthenticated EscrowStatus redacts label and diff while cert is required!
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("secret-tx-label".into()),
            cert_chain: Some(cert_w.clone()),
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/staged.txt".into(),
            content_b64: B64.encode(b"staged"),
            append: false,
            cert_chain: Some(cert_w.clone()),
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    let st: EscrowStatusPayload = match engine.handle_request(GuardRequest::EscrowStatus) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected EscrowStatus Ok, got {other:?}"),
    };
    assert!(st.active);
    assert!(
        st.label.is_none(),
        "unauthenticated EscrowStatus must redact label"
    );
    assert!(
        st.diff.is_none(),
        "unauthenticated EscrowStatus must redact diff"
    );
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowRollback {
            cert_chain: Some(cert_w),
        }),
        GuardResponse::Ok { .. }
    ));

    // 4. S4D-M5: Authenticated policy denials trip BehavioralGuard, and circuit-breaker block is logged to WAL!
    for _ in 0..2 {
        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileRead {
                path: "outside.txt".into(),
                max_bytes: None,
                as_opaque_handle: false,
                allowed_hosts: vec![],
                allow_fs_write: None,
                cert_chain: Some(cert_r.clone()),
            }),
            GuardResponse::Denied { .. }
        ));
    }
    assert!(engine.behavioral_status().unwrap().tripped);

    let blocked = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "allowed/ok.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: Some(cert_r),
    });
    assert!(matches!(blocked, GuardResponse::Denied { .. }));

    drop(engine);
    let cb_events = query_events(
        &log_path,
        &EventFilter {
            rule_id: Some("behavioral.circuit_breaker".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(
        !cb_events.is_empty(),
        "behavioral circuit-breaker denial must emit PolicyDecision to WAL"
    );
    let missing_events = query_events(
        &log_path,
        &EventFilter {
            rule_id: Some("cert.missing".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(!missing_events.is_empty());
}

#[test]
fn s4c_m1_subagent_principal_ownership_and_revoked_owner_blocking() {
    use wardline_cert::CrlStore;

    let tmp = TempDirGuard::new("s4c_m1");
    std::fs::write(tmp.path().join("note.txt"), b"owner-only").unwrap();
    let state_dir = TempDirGuard::new("s4c_m1_state");
    let crl_path = state_dir.path().join("crl.redb");
    let log_path = state_dir.path().join("audit.wlog");

    let root = CertAuthority::generate();
    let holder_a = CertAuthority::generate();
    let holder_b = CertAuthority::generate();
    let admin_holder = CertAuthority::generate();
    let now = now_secs();

    let cert_a = root
        .issue_root(
            "org/agents/owner-a",
            holder_a.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let cert_b = root
        .issue_root(
            "org/agents/other-b",
            holder_b.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let admin_cert = root
        .issue_root(
            "org/ops/admin",
            admin_holder.public_key_bytes(),
            now.saturating_sub(10),
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![
                CapabilityScope::OperatorAdmin,
                CapabilityScope::FsRead { root: ".".into() },
            ],
        )
        .unwrap();
    let leaf_a_id = cert_a.nodes[0].claim.cert_id;

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: basic_policy(None),
        base_dir: tmp.path().to_path_buf(),
        vault: None,
        approvals: None,
        crl: Some(CrlStore::open(&crl_path).unwrap()),
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    });

    // 1. Cert A spawns subagent sa_a and can execute scoped reads under sa_a.
    let sa_a = match engine.handle_request(GuardRequest::SubagentSpawn {
        label: "owner-a-sa".into(),
        parent_agent_id: None,
        max_actions: None,
        initial_phase: None,
        isolated_escrow: false,
        cert_chain: Some(cert_a.clone()),
    }) {
        GuardResponse::Ok { payload } => {
            serde_json::from_value::<SubagentSpawnPayload>(payload)
                .unwrap()
                .subagent
                .agent_id
        }
        other => panic!("expected SubagentSpawn Ok, got {other:?}"),
    };
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: sa_a.clone(),
            request: Box::new(GuardRequest::BrokerFileRead {
                path: "note.txt".into(),
                max_bytes: None,
                as_opaque_handle: false,
                allowed_hosts: vec![],
                allow_fs_write: None,
                cert_chain: Some(cert_a.clone()),
            }),
        }),
        GuardResponse::Ok { .. }
    ));

    // 2. Non-admin Cert B CANNOT execute under sa_a OR spawn a child under sa_a!
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: sa_a.clone(),
            request: Box::new(GuardRequest::BrokerFileRead {
                path: "note.txt".into(),
                max_bytes: None,
                as_opaque_handle: false,
                allowed_hosts: vec![],
                allow_fs_write: None,
                cert_chain: Some(cert_b.clone()),
            }),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::SubagentSpawn {
            label: "hijack-child".into(),
            parent_agent_id: Some(sa_a.clone()),
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: Some(cert_b),
        }),
        GuardResponse::Denied { .. }
    ));

    // Cert A spawns child sa_a_child under sa_a -> Ok.
    let sa_a_child = match engine.handle_request(GuardRequest::SubagentSpawn {
        label: "owner-a-child".into(),
        parent_agent_id: Some(sa_a.clone()),
        max_actions: None,
        initial_phase: None,
        isolated_escrow: false,
        cert_chain: Some(cert_a),
    }) {
        GuardResponse::Ok { payload } => {
            serde_json::from_value::<SubagentSpawnPayload>(payload)
                .unwrap()
                .subagent
                .agent_id
        }
        other => panic!("expected child SubagentSpawn Ok, got {other:?}"),
    };

    // 3. Revoking Cert A in CRL blocks EVEN OperatorAdmin from using or spawning under sa_a_child!
    CrlStore::open(&crl_path)
        .unwrap()
        .revoke(leaf_a_id, now, "compromised owner cert")
        .unwrap();

    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: sa_a_child.clone(),
            request: Box::new(GuardRequest::BrokerFileRead {
                path: "note.txt".into(),
                max_bytes: None,
                as_opaque_handle: false,
                allowed_hosts: vec![],
                allow_fs_write: None,
                cert_chain: Some(admin_cert.clone()),
            }),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::SubagentSpawn {
            label: "after-revoke-child".into(),
            parent_agent_id: Some(sa_a_child),
            max_actions: None,
            initial_phase: None,
            isolated_escrow: false,
            cert_chain: Some(admin_cert),
        }),
        GuardResponse::Denied { .. }
    ));

    drop(engine);
    let mismatch = query_events(
        &log_path,
        &EventFilter {
            rule_id: Some("subagent.owner_mismatch".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(!mismatch.is_empty());
    let revoked = query_events(
        &log_path,
        &EventFilter {
            rule_id: Some("cert.revoked".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(!revoked.is_empty());
}

#[test]
fn s4c_m5_s4d_l1_aggregate_opaque_and_escrow_caps_and_scoped_escrow_commit_guard() {
    let tmp = TempDirGuard::new("s4c_m5_l1");
    std::fs::create_dir_all(tmp.path().join("out")).unwrap();
    let log_dir = TempDirGuard::new("s4c_m5_l1_wal");
    let log_path = log_dir.path().join("audit.wlog");

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s4c-m5-s4d-l1"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
workspace_mode = "escrow"
[approvals]
require_on_write = false
[provenance]
enabled = false
"#,
    )
    .unwrap();

    let mut engine = make_engine(
        policy,
        tmp.path(),
        Some(WalWriter::new(&log_path, None, 1).unwrap()),
        None,
        SessionPhase::Run,
    );

    // 1. S4C-M5: Concurrent active escrow cap = 4 (root + 3 isolated subagents OK; 4th denied).
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("root-tx".into()),
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    let iso1 = spawn_subagent_ok(&mut engine, "iso-1", None, None, None, true)
        .subagent
        .agent_id;
    let iso2 = spawn_subagent_ok(&mut engine, "iso-2", None, None, None, true)
        .subagent
        .agent_id;
    let iso3 = spawn_subagent_ok(&mut engine, "iso-3", None, None, None, true)
        .subagent
        .agent_id;
    let iso4 = spawn_subagent_ok(&mut engine, "iso-4", None, None, None, true)
        .subagent
        .agent_id;

    for aid in [&iso1, &iso2, &iso3] {
        assert!(matches!(
            engine.handle_request(GuardRequest::Scoped {
                agent_id: aid.clone(),
                request: Box::new(GuardRequest::EscrowBegin {
                    label: Some("iso-tx".into()),
                    cert_chain: None,
                }),
            }),
            GuardResponse::Ok { .. }
        ));
    }
    let fifth_escrow = engine.handle_request(GuardRequest::Scoped {
        agent_id: iso4,
        request: Box::new(GuardRequest::EscrowBegin {
            label: Some("over-cap".into()),
            cert_chain: None,
        }),
    });
    assert!(
        matches!(fifth_escrow, GuardResponse::Denied { .. }),
        "5th concurrent escrow must be denied by MAX_CONCURRENT_ESCROWS, got {fifth_escrow:?}"
    );

    // 2. S4D-L1: Scoped { EscrowCommit } MUST be denied while root escrow is active!
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: iso1.clone(),
            request: Box::new(GuardRequest::BrokerFileWrite {
                path: "out/from_iso1.txt".into(),
                content_b64: B64.encode(b"isolated-commit"),
                append: false,
                cert_chain: None,
                approval_ticket_id: None,
            }),
        }),
        GuardResponse::Ok { .. }
    ));
    let blocked_commit = engine.handle_request(GuardRequest::Scoped {
        agent_id: iso1.clone(),
        request: Box::new(GuardRequest::EscrowCommit {
            approval_ticket_id: None,
            cert_chain: None,
        }),
    });
    assert!(
        matches!(blocked_commit, GuardResponse::Denied { .. }),
        "Scoped EscrowCommit while root escrow is active must be denied, got {blocked_commit:?}"
    );
    assert!(!tmp.path().join("out/from_iso1.txt").exists());

    // After rolling back root escrow, Scoped { EscrowCommit } succeeds cleanly!
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowRollback { cert_chain: None }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::Scoped {
            agent_id: iso1.clone(),
            request: Box::new(GuardRequest::EscrowCommit {
                approval_ticket_id: None,
                cert_chain: None,
            }),
        }),
        GuardResponse::Ok { .. }
    ));
    assert_eq!(
        std::fs::read(tmp.path().join("out/from_iso1.txt")).unwrap(),
        b"isolated-commit"
    );

    // Roll back remaining isolated escrows before opaque cap test.
    for aid in [&iso2, &iso3] {
        assert!(matches!(
            engine.handle_request(GuardRequest::Scoped {
                agent_id: aid.clone(),
                request: Box::new(GuardRequest::EscrowRollback { cert_chain: None }),
            }),
            GuardResponse::Ok { .. }
        ));
    }

    // 3. S4C-M5: Aggregate opaque handle byte cap (64 MiB) enforced across root + subagents!
    let chunk_40m = vec![b'X'; 40 * 1024 * 1024];
    let root_mint = engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(&chunk_40m),
        allowed_hosts: vec![],
        allow_fs_write: false,
        ttl_secs: Some(300),
        cert_chain: None,
    });
    drop(chunk_40m);
    assert!(matches!(root_mint, GuardResponse::Ok { .. }));

    let chunk_20m = vec![b'Y'; 20 * 1024 * 1024];
    let iso1_mint = engine.handle_request(GuardRequest::Scoped {
        agent_id: iso1,
        request: Box::new(GuardRequest::OpaqueMint {
            content_b64: B64.encode(&chunk_20m),
            allowed_hosts: vec![],
            allow_fs_write: false,
            ttl_secs: Some(300),
            cert_chain: None,
        }),
    });
    drop(chunk_20m);
    assert!(matches!(iso1_mint, GuardResponse::Ok { .. }));

    let chunk_5m = vec![b'Z'; 5 * 1024 * 1024];
    let over_cap_mint = engine.handle_request(GuardRequest::Scoped {
        agent_id: iso2,
        request: Box::new(GuardRequest::OpaqueMint {
            content_b64: B64.encode(&chunk_5m),
            allowed_hosts: vec![],
            allow_fs_write: false,
            ttl_secs: Some(300),
            cert_chain: None,
        }),
    });
    drop(chunk_5m);
    assert!(
        matches!(over_cap_mint, GuardResponse::Error { ref code, .. } if code == "opaque_mint_error"),
        "aggregate opaque mint exceeding 64 MiB across root + subagents must fail, got {over_cap_mint:?}"
    );

    drop(engine);
    let l1_events = query_events(
        &log_path,
        &EventFilter {
            rule_id: Some("subagent.root_escrow_active".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(!l1_events.is_empty());
}
