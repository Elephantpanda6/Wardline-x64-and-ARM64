use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::ApprovalStore;
use wardline_core::{
    is_valid_opaque_handle, ConfidentialityLevel, IntegrityLevel, NetMethod, ProvenanceLabel,
};
use wardline_egress::EgressResponse;
use wardline_guard::daemon::{GuardEngine, GuardRuntimeConfig};
use wardline_guard::file_broker::{broker_read, broker_write, BrokerError};
use wardline_guard::pe_och::OpaqueHandleRegistry;
use wardline_guard::protocol::{
    FileReadPayload, FileWritePayload, GuardRequest, GuardResponse, OpaqueInspectPayload,
    OpaqueMintPayload, ProvenanceStatusPayload,
};
use wardline_log::{read_log_frames, AuditEvent, WalWriter};
use wardline_policy::{CompiledPolicy, SessionPhase, SessionState};
use wardline_vault::{SecretGrant, StreamingScrubber, VaultStore};

const RAW_CANARY: &str = "WL_CANARY_9f8e7d6c5b4a+TOKEN/42=SECRET!";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wardline_canary_{tag}_{}", Uuid::new_v4()));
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

fn percent_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn scrub_in_chunks(scrubber: &mut StreamingScrubber, data: &[u8], chunk_sizes: &[usize]) -> String {
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut idx = 0usize;
    while offset < data.len() {
        let step = chunk_sizes[idx % chunk_sizes.len()].max(1);
        let end = (offset + step).min(data.len());
        out.extend_from_slice(&scrubber.push_chunk(&data[offset..end]));
        offset = end;
        idx += 1;
    }
    out.extend_from_slice(&scrubber.finish());
    String::from_utf8(out).unwrap()
}

fn spawn_loopback_http(
    response_headers: Vec<(String, String)>,
    response_body: Vec<u8>,
) -> (u16, mpsc::Receiver<Vec<u8>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    req_buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let hdr_text = String::from_utf8_lossy(&req_buf[..pos]);
                            for line in hdr_text.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if header_end.is_some_and(|end| req_buf.len() >= end + content_len) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = tx.send(req_buf);
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n",
            response_body.len()
        )
        .into_bytes();
        for (k, v) in response_headers {
            resp.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        resp.extend_from_slice(b"\r\n");
        resp.extend_from_slice(&response_body);
        let _ = stream.write_all(&resp);
        let _ = stream.flush();
    });
    (port, rx, handle)
}

fn base_workspace_policy(require_on_write: bool, allow_workspace_binaries: bool) -> CompiledPolicy {
    CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "canary-ws"

[execution]
isolation = "L1"
allow_binaries = ["planted.bin", "cargo"]
allow_workspace_binaries = {allow_workspace_binaries}
deny_scripts = true
deny_lolbins = true

[filesystem]
workspace_read = ["."]
workspace_write = ["."]

[approvals]
require_on_write = {require_on_write}
require_on_network_post = false

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = true
deny_mutating_when_tainted = false
"#
    ))
    .unwrap()
}

fn make_engine(
    policy: CompiledPolicy,
    base_dir: &Path,
    vault: Option<VaultStore>,
    approvals: Option<ApprovalStore>,
    wal: Option<WalWriter>,
) -> GuardEngine {
    GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: base_dir.to_path_buf(),
        vault,
        approvals,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: Some(SessionState::new(SessionPhase::Run)),
        wal,
        cert_root_pubkey: None,
        require_cert: false,
    })
}

fn loopback_taint_policy(
    port: u16,
    trusted_source: bool,
    deny_mutating_when_tainted: bool,
    require_approval_when_tainted: bool,
    require_approval_on_escrow_commit: bool,
) -> CompiledPolicy {
    CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "canary-taint"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["."]
workspace_write = ["."]

[network]
egress_mode = "proxy_only"
allow_private_ips = true
allow_ipv6 = false
allow_metadata_ips = false

[[network.destinations]]
alias = "loopback"
host = "http://127.0.0.1:{port}"
methods = ["GET", "POST"]
paths = ["/**"]
trusted_source = {trusted_source}

[credentials]
allowed_grants = ["canary_grant"]

[approvals]
require_on_write = false
require_on_network_post = false

[provenance]
enabled = true
taint_external_http = true
require_approval_when_tainted = {require_approval_when_tainted}
deny_mutating_when_tainted = {deny_mutating_when_tainted}
require_approval_on_escrow_commit = {require_approval_on_escrow_commit}
"#
    ))
    .unwrap()
}

// ============================================================================
// Section 1: StreamingScrubber Canary Exfiltration Prevention (13 tests)
// ============================================================================

#[test]
fn scrub_raw_canary_replaces_with_redacted_marker() {
    let mut scrubber =
        StreamingScrubber::new(vec![("canary_raw".into(), RAW_CANARY.as_bytes().to_vec())]);
    let payload = format!("header={RAW_CANARY}&ok=1");
    let scrubbed = scrub_in_chunks(&mut scrubber, payload.as_bytes(), &[payload.len()]);
    assert!(!scrubbed.contains(RAW_CANARY));
    assert_eq!(scrubbed, "header=[WARDLINE_REDACTED:canary_raw]&ok=1");
}

#[test]
fn scrub_base64_encoded_canary_variant() {
    let b64 = B64.encode(RAW_CANARY.as_bytes());
    let mut scrubber = StreamingScrubber::new(vec![
        ("canary_raw".into(), RAW_CANARY.as_bytes().to_vec()),
        ("canary_b64".into(), b64.as_bytes().to_vec()),
    ]);
    let payload = format!("exfil_b64={b64};end");
    let scrubbed = scrub_in_chunks(&mut scrubber, payload.as_bytes(), &[7]);
    assert!(!scrubbed.contains(&b64));
    assert_eq!(scrubbed, "exfil_b64=[WARDLINE_REDACTED:canary_b64];end");
}

#[test]
fn scrub_url_encoded_canary_variant() {
    let pct = percent_encode(RAW_CANARY.as_bytes());
    assert_ne!(pct, RAW_CANARY);
    let mut scrubber = StreamingScrubber::new(vec![
        ("canary_raw".into(), RAW_CANARY.as_bytes().to_vec()),
        ("canary_url".into(), pct.as_bytes().to_vec()),
    ]);
    let payload = format!("query?token={pct}&next=ok");
    let scrubbed = scrub_in_chunks(&mut scrubber, payload.as_bytes(), &[5]);
    assert!(!scrubbed.contains(&pct));
    assert_eq!(
        scrubbed,
        "query?token=[WARDLINE_REDACTED:canary_url]&next=ok"
    );
}

#[test]
fn scrub_overlapping_dual_canaries_never_leaks_tail_or_head() {
    let s1 = b"CANARY_ALPHA_OVERLAP_CORE".to_vec();
    let s2 = b"OVERLAP_CORE_BETA_TAIL_777".to_vec();
    let mut scrubber = StreamingScrubber::new(vec![("alpha".into(), s1), ("beta".into(), s2)]);
    let input = b"lead CANARY_ALPHA_OVERLAP_CORE_BETA_TAIL_777 trail";
    let scrubbed = scrub_in_chunks(&mut scrubber, input, &[11]);
    assert!(!scrubbed.contains("CANARY_ALPHA"));
    assert!(!scrubbed.contains("OVERLAP_CORE"));
    assert!(!scrubbed.contains("BETA_TAIL_777"));
    assert!(scrubbed.starts_with("lead [WARDLINE_REDACTED:"));
    assert!(scrubbed.ends_with("] trail"));
}

#[test]
fn scrub_self_overlapping_repeating_canary_leaves_zero_residue() {
    let secret = b"ABAABABAAB".to_vec();
    let mut scrubber = StreamingScrubber::new(vec![("rep".into(), secret)]);
    let input = b"pre-ABAABABAABABAAB-post";
    let scrubbed = scrub_in_chunks(&mut scrubber, input, &[3]);
    assert!(!scrubbed.contains("ABAABABAAB"));
    assert_eq!(scrubbed, "pre-[WARDLINE_REDACTED:rep]-post");
}

#[test]
fn scrub_cross_chunk_split_at_1_byte_boundary() {
    let mut scrubber = StreamingScrubber::new(vec![("c1".into(), RAW_CANARY.as_bytes().to_vec())]);
    let input = format!("a|{RAW_CANARY}|z");
    let scrubbed = scrub_in_chunks(&mut scrubber, input.as_bytes(), &[1]);
    assert!(!scrubbed.contains(RAW_CANARY));
    assert_eq!(scrubbed, "a|[WARDLINE_REDACTED:c1]|z");
}

#[test]
fn scrub_cross_chunk_split_at_3_byte_boundary() {
    let mut scrubber = StreamingScrubber::new(vec![("c3".into(), RAW_CANARY.as_bytes().to_vec())]);
    let input = format!("prefix-{RAW_CANARY}-suffix");
    let scrubbed = scrub_in_chunks(&mut scrubber, input.as_bytes(), &[3]);
    assert!(!scrubbed.contains(RAW_CANARY));
    assert_eq!(scrubbed, "prefix-[WARDLINE_REDACTED:c3]-suffix");
}

#[test]
fn scrub_cross_chunk_split_at_7_byte_boundary() {
    let mut scrubber = StreamingScrubber::new(vec![("c7".into(), RAW_CANARY.as_bytes().to_vec())]);
    let input = format!("start::{RAW_CANARY}::end");
    let scrubbed = scrub_in_chunks(&mut scrubber, input.as_bytes(), &[7]);
    assert!(!scrubbed.contains(RAW_CANARY));
    assert_eq!(scrubbed, "start::[WARDLINE_REDACTED:c7]::end");
}

#[test]
fn scrub_cross_chunk_split_at_arbitrary_irregular_boundaries() {
    let mut scrubber =
        StreamingScrubber::new(vec![("cirreg".into(), RAW_CANARY.as_bytes().to_vec())]);
    let input = format!("x={RAW_CANARY}&y={RAW_CANARY}&z=done");
    let scrubbed = scrub_in_chunks(&mut scrubber, input.as_bytes(), &[2, 5, 1, 9, 4, 3, 13, 2]);
    assert!(!scrubbed.contains(RAW_CANARY));
    assert_eq!(
        scrubbed,
        "x=[WARDLINE_REDACTED:cirreg]&y=[WARDLINE_REDACTED:cirreg]&z=done"
    );
}

#[test]
fn scrub_overlapping_dual_canaries_at_1_and_3_byte_chunks() {
    let s1 = b"SECRET_BRIDGE_1111".to_vec();
    let s2 = b"BRIDGE_1111_SECOND_2222".to_vec();
    let input = b"[SECRET_BRIDGE_1111_SECOND_2222]";

    for step in [1usize, 3usize] {
        let mut scrubber = StreamingScrubber::new(vec![
            ("first".into(), s1.clone()),
            ("second".into(), s2.clone()),
        ]);
        let scrubbed = scrub_in_chunks(&mut scrubber, input, &[step]);
        assert!(!scrubbed.contains("SECRET_BRIDGE"));
        assert!(!scrubbed.contains("SECOND_2222"));
        assert!(scrubbed.starts_with("[[WARDLINE_REDACTED:"));
        assert!(scrubbed.ends_with("]]"));
    }
}

#[test]
fn scrub_multi_encoding_canaries_in_single_stream() {
    let b64 = B64.encode(RAW_CANARY.as_bytes());
    let pct = percent_encode(RAW_CANARY.as_bytes());
    let mut scrubber = StreamingScrubber::new(vec![
        ("raw".into(), RAW_CANARY.as_bytes().to_vec()),
        ("b64".into(), b64.as_bytes().to_vec()),
        ("url".into(), pct.as_bytes().to_vec()),
    ]);
    let input = format!("r={RAW_CANARY}|b={b64}|u={pct}");
    let scrubbed = scrub_in_chunks(&mut scrubber, input.as_bytes(), &[4, 1, 6]);
    assert!(!scrubbed.contains(RAW_CANARY));
    assert!(!scrubbed.contains(&b64));
    assert!(!scrubbed.contains(&pct));
    assert_eq!(
        scrubbed,
        "r=[WARDLINE_REDACTED:raw]|b=[WARDLINE_REDACTED:b64]|u=[WARDLINE_REDACTED:url]"
    );
}

#[test]
fn scrub_empty_or_partial_prefix_preserves_benign_text() {
    let mut empty = StreamingScrubber::new(Vec::new());
    let benign = b"ordinary payload without secrets";
    assert_eq!(
        scrub_in_chunks(&mut empty, benign, &[5]),
        "ordinary payload without secrets"
    );

    let mut scrubber = StreamingScrubber::new(vec![("tok".into(), b"SUPER_SECRET_XYZ".to_vec())]);
    let near_miss = b"SUPER_SECRET_XY and SUPER_SECRE";
    assert_eq!(
        scrub_in_chunks(&mut scrubber, near_miss, &[3]),
        "SUPER_SECRET_XY and SUPER_SECRE"
    );
}

#[test]
fn end_to_end_http_fetch_scrubs_vault_canary_from_headers_and_body() {
    let tmp = TempDirGuard::new("http_scrub");
    let vault = VaultStore::open(&tmp.path().join("vault")).unwrap();
    vault
        .store_secret(
            SecretGrant {
                grant_id: "canary_grant".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: None,
            },
            RAW_CANARY.as_bytes(),
        )
        .unwrap();

    let (port, rx, handle) = spawn_loopback_http(
        vec![("X-Echo-Leak".into(), format!("leak={RAW_CANARY}"))],
        format!("body echoed {RAW_CANARY} back").into_bytes(),
    );

    let policy = loopback_taint_policy(port, false, false, false, false);
    let mut engine = make_engine(policy, tmp.path(), Some(vault), None, None);

    let resp = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/echo"),
        headers: vec![],
        body_b64: None,
        grant_id: Some("canary_grant".into()),
        timeout_ms: Some(3000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    handle.join().unwrap();

    // Server actually received the injected Authorization header.
    let wire_req = String::from_utf8_lossy(&rx.recv().unwrap()).into_owned();
    assert!(wire_req.contains(&format!("Authorization: Bearer {RAW_CANARY}")));

    // Caller receives scrubbed headers and body with zero raw canary leakage.
    let serialized = serde_json::to_string(&resp).unwrap();
    assert!(!serialized.contains(RAW_CANARY));
    match resp {
        GuardResponse::Ok { payload } => {
            let egress: EgressResponse = serde_json::from_value(payload).unwrap();
            assert!(egress
                .body_utf8_lossy
                .contains("[WARDLINE_REDACTED:canary_grant]"));
            assert!(egress
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("x-echo-leak")
                    && v.contains("[WARDLINE_REDACTED:canary_grant]")));
        }
        other => panic!("expected Ok HttpFetch response, got {other:?}"),
    }
}

// ============================================================================
// Section 2: Opaque Handle (`wl://cap/...`) Custody & Sink Confinement (13 tests)
// ============================================================================

#[test]
fn opaque_broker_file_read_never_exposes_raw_canary_in_response() {
    let tmp = TempDirGuard::new("opaque_read");
    std::fs::write(tmp.path().join("secret.txt"), RAW_CANARY.as_bytes()).unwrap();
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let resp = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "secret.txt".into(),
        max_bytes: None,
        as_opaque_handle: true,
        allowed_hosts: vec!["api.allowed.example".into()],
        allow_fs_write: Some(true),
        cert_chain: None,
    });

    let raw_json = serde_json::to_string(&resp).unwrap();
    assert!(!raw_json.contains(RAW_CANARY));
    assert!(!raw_json.contains(&B64.encode(RAW_CANARY.as_bytes())));

    match resp {
        GuardResponse::Ok { payload } => {
            let read: FileReadPayload = serde_json::from_value(payload).unwrap();
            assert!(read.content_b64.is_empty());
            assert_eq!(read.bytes_read, RAW_CANARY.len());
            let h = read.opaque_handle.expect("opaque_handle must be minted");
            assert!(is_valid_opaque_handle(&h));
        }
        other => panic!("expected Ok opaque file read, got {other:?}"),
    }
}

#[test]
fn opaque_inspect_returns_metadata_without_raw_canary() {
    let tmp = TempDirGuard::new("opaque_inspect");
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let mint = engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(RAW_CANARY.as_bytes()),
        allowed_hosts: vec!["api.allowed.example".into()],
        allow_fs_write: false,
        ttl_secs: Some(120),
        cert_chain: None,
    });
    let minted: OpaqueMintPayload = match mint {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok OpaqueMint, got {other:?}"),
    };
    assert!(is_valid_opaque_handle(&minted.handle));

    let inspect = engine.handle_request(GuardRequest::OpaqueInspect {
        handle: minted.handle.clone(),
    });
    let raw_json = serde_json::to_string(&inspect).unwrap();
    assert!(!raw_json.contains(RAW_CANARY));
    assert!(!raw_json.contains(&B64.encode(RAW_CANARY.as_bytes())));

    let meta: OpaqueInspectPayload = match inspect {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok OpaqueInspect, got {other:?}"),
    };
    assert_eq!(meta.handle, minted.handle);
    assert_eq!(meta.byte_len, RAW_CANARY.len());
    assert!(!meta.allow_fs_write);
    assert_eq!(meta.allowed_hosts, vec!["api.allowed.example".to_string()]);
    assert_eq!(
        meta.label.confidentiality,
        ConfidentialityLevel::VaultSecret
    );
}

#[test]
fn opaque_handle_audit_wal_never_records_raw_canary() {
    let tmp = TempDirGuard::new("opaque_wal");
    std::fs::write(tmp.path().join("secret.txt"), RAW_CANARY.as_bytes()).unwrap();
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 4).unwrap();
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, Some(wal));

    let read_resp = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "secret.txt".into(),
        max_bytes: None,
        as_opaque_handle: true,
        allowed_hosts: vec![],
        allow_fs_write: Some(true),
        cert_chain: None,
    });
    let handle = match read_resp {
        GuardResponse::Ok { payload } => serde_json::from_value::<FileReadPayload>(payload)
            .unwrap()
            .opaque_handle
            .unwrap(),
        other => panic!("expected Ok opaque read, got {other:?}"),
    };

    let _ = engine.handle_request(GuardRequest::OpaqueInspect {
        handle: handle.clone(),
    });
    let write_resp = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "dest.txt".into(),
        content_b64: B64.encode(format!("wrapped:{handle}").as_bytes()),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(write_resp, GuardResponse::Ok { .. }));
    drop(engine);

    let wal_bytes = std::fs::read(&wal_path).unwrap();
    let wal_lossy = String::from_utf8_lossy(&wal_bytes);
    assert!(!wal_lossy.contains(RAW_CANARY));
    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::OpaqueHandleMinted { .. })));
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::OpaqueHandleDereferenced { .. })));
}

#[test]
fn opaque_mint_sets_vault_secret_confidentiality_and_active_count() {
    let tmp = TempDirGuard::new("opaque_mint_meta");
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let mint = engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(RAW_CANARY.as_bytes()),
        allowed_hosts: vec!["api.github.com".into()],
        allow_fs_write: true,
        ttl_secs: Some(600),
        cert_chain: None,
    });
    let payload: OpaqueMintPayload = match mint {
        GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
        other => panic!("expected Ok OpaqueMint, got {other:?}"),
    };
    assert_eq!(
        payload.label.confidentiality,
        ConfidentialityLevel::VaultSecret
    );
    assert!(payload.allow_fs_write);

    let status = match engine.handle_request(GuardRequest::ProvenanceStatus) {
        GuardResponse::Ok { payload } => {
            serde_json::from_value::<ProvenanceStatusPayload>(payload).unwrap()
        }
        other => panic!("expected Ok ProvenanceStatus, got {other:?}"),
    };
    assert_eq!(status.active_handles, 1);
}

#[test]
fn opaque_dereference_into_allowed_fs_write_materializes_secret() {
    let tmp = TempDirGuard::new("opaque_fs_ok");
    std::fs::write(tmp.path().join("src.txt"), RAW_CANARY.as_bytes()).unwrap();
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let handle = match engine.handle_request(GuardRequest::BrokerFileRead {
        path: "src.txt".into(),
        max_bytes: None,
        as_opaque_handle: true,
        allowed_hosts: vec![],
        allow_fs_write: Some(true),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => serde_json::from_value::<FileReadPayload>(payload)
            .unwrap()
            .opaque_handle
            .unwrap(),
        other => panic!("expected Ok read, got {other:?}"),
    };

    let resp = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "copy.txt".into(),
        content_b64: B64.encode(format!("KEY={handle}\n").as_bytes()),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    match resp {
        GuardResponse::Ok { payload } => {
            let w: FileWritePayload = serde_json::from_value(payload).unwrap();
            assert_eq!(w.bytes_written, format!("KEY={RAW_CANARY}\n").len());
        }
        other => panic!("expected Ok write, got {other:?}"),
    }
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("copy.txt")).unwrap(),
        format!("KEY={RAW_CANARY}\n")
    );
}

#[test]
fn opaque_dereference_into_disallowed_fs_write_is_denied() {
    let tmp = TempDirGuard::new("opaque_fs_deny");
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let handle = match engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(RAW_CANARY.as_bytes()),
        allowed_hosts: vec!["api.github.com".into()],
        allow_fs_write: false,
        ttl_secs: Some(300),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => {
            serde_json::from_value::<OpaqueMintPayload>(payload)
                .unwrap()
                .handle
        }
        other => panic!("expected Ok OpaqueMint, got {other:?}"),
    };

    let denied = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "leak.txt".into(),
        content_b64: B64.encode(handle.as_bytes()),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(denied, GuardResponse::Denied { .. }));
    assert!(!tmp.path().join("leak.txt").exists());
}

#[test]
fn opaque_dereference_into_allowed_http_host_succeeds_and_scrubs_echo() {
    let tmp = TempDirGuard::new("opaque_http_ok");
    let (port, rx, handle_thread) =
        spawn_loopback_http(vec![], format!("upstream echoed {RAW_CANARY}").into_bytes());
    let policy = loopback_taint_policy(port, true, false, false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let handle = match engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(RAW_CANARY.as_bytes()),
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_fs_write: false,
        ttl_secs: Some(300),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => {
            serde_json::from_value::<OpaqueMintPayload>(payload)
                .unwrap()
                .handle
        }
        other => panic!("expected Ok OpaqueMint, got {other:?}"),
    };

    let resp = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Post,
        url: format!("http://127.0.0.1:{port}/submit"),
        headers: vec![("X-Secret".into(), handle.clone())],
        body_b64: Some(B64.encode(format!("body={handle}").as_bytes())),
        grant_id: None,
        timeout_ms: Some(3000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    handle_thread.join().unwrap();

    let wire = String::from_utf8_lossy(&rx.recv().unwrap()).into_owned();
    assert!(wire.contains(&format!("X-Secret: {RAW_CANARY}")));
    assert!(wire.contains(&format!("body={RAW_CANARY}")));

    let resp_json = serde_json::to_string(&resp).unwrap();
    assert!(!resp_json.contains(RAW_CANARY));
    match resp {
        GuardResponse::Ok { payload } => {
            let egress: EgressResponse = serde_json::from_value(payload).unwrap();
            assert!(egress.body_utf8_lossy.contains("[WARDLINE_REDACTED:"));
        }
        other => panic!("expected Ok HttpFetch, got {other:?}"),
    }
}

#[test]
fn opaque_dereference_into_disallowed_http_host_is_denied() {
    let tmp = TempDirGuard::new("opaque_http_deny");
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 4).unwrap();
    let policy = loopback_taint_policy(9999, false, false, false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, Some(wal));

    let handle = match engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(RAW_CANARY.as_bytes()),
        allowed_hosts: vec!["only.allowed.example".into()],
        allow_fs_write: false,
        ttl_secs: Some(300),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => {
            serde_json::from_value::<OpaqueMintPayload>(payload)
                .unwrap()
                .handle
        }
        other => panic!("expected Ok OpaqueMint, got {other:?}"),
    };

    let denied = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Post,
        url: "http://127.0.0.1:9999/exfil".into(),
        headers: vec![],
        body_b64: Some(B64.encode(handle.as_bytes())),
        grant_id: None,
        timeout_ms: Some(1000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(denied, GuardResponse::Denied { .. }));
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::ProvenanceViolation { .. })));
}

#[test]
fn opaque_handle_embedded_in_http_url_is_denied() {
    let tmp = TempDirGuard::new("opaque_url_deny");
    let policy = loopback_taint_policy(9999, false, false, false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let handle = match engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(RAW_CANARY.as_bytes()),
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_fs_write: false,
        ttl_secs: Some(300),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => {
            serde_json::from_value::<OpaqueMintPayload>(payload)
                .unwrap()
                .handle
        }
        other => panic!("expected Ok OpaqueMint, got {other:?}"),
    };

    let denied = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:9999/leak?q={handle}"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(1000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(denied, GuardResponse::Denied { .. }));
}

#[test]
fn opaque_handle_with_crlf_payload_denied_in_http_header() {
    let tmp = TempDirGuard::new("opaque_crlf_hdr");
    let policy = loopback_taint_policy(9999, false, false, false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let handle = match engine.handle_request(GuardRequest::OpaqueMint {
        content_b64: B64.encode(b"value\r\nX-Injected: pwn"),
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_fs_write: false,
        ttl_secs: Some(300),
        cert_chain: None,
    }) {
        GuardResponse::Ok { payload } => {
            serde_json::from_value::<OpaqueMintPayload>(payload)
                .unwrap()
                .handle
        }
        other => panic!("expected Ok OpaqueMint, got {other:?}"),
    };

    let denied = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: "http://127.0.0.1:9999/test".into(),
        headers: vec![("X-Custom".into(), handle)],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(1000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(denied, GuardResponse::Denied { .. }));
}

#[test]
fn opaque_forged_and_unknown_handles_rejected_across_all_sinks() {
    let tmp = TempDirGuard::new("opaque_forged");
    let policy = loopback_taint_policy(9999, false, false, false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let forged = "wl://cap/deadbeefcafebabe0123456789abcdef";
    assert!(matches!(
        engine.handle_request(GuardRequest::OpaqueInspect {
            handle: forged.into(),
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out.txt".into(),
            content_b64: B64.encode(forged.as_bytes()),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
    assert!(matches!(
        engine.handle_request(GuardRequest::HttpFetch {
            method: NetMethod::Post,
            url: "http://127.0.0.1:9999/exfil".into(),
            headers: vec![],
            body_b64: Some(B64.encode(forged.as_bytes())),
            grant_id: None,
            timeout_ms: Some(1000),
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
}

#[test]
fn opaque_registry_expired_handle_rejected_and_purged() {
    let mut reg = OpaqueHandleRegistry::new();
    let meta = reg
        .mint(
            RAW_CANARY.as_bytes().to_vec(),
            ProvenanceLabel::new_trusted(),
            vec!["api.allowed.example".into()],
            true,
            1000,
            Some(30),
        )
        .unwrap();

    // Valid at boundary now == expires_at_secs (1030).
    assert!(reg.inspect(&meta.handle, 1030).is_ok());

    // Expired at 1031: inspect, fs_write, and http_host all reject and purge the handle.
    let err = reg.inspect(&meta.handle, 1031).unwrap_err();
    assert!(err.contains("expired"));
    assert_eq!(reg.active_len(), 0);
    assert_eq!(reg.total_bytes(), 0);
    assert!(reg
        .dereference_for_fs_write(meta.handle.as_bytes(), 1031)
        .is_err());
    assert!(reg
        .dereference_for_http_host(meta.handle.as_bytes(), "api.allowed.example", 1031)
        .is_err());
}

#[test]
fn opaque_registry_wildcard_host_confinement_rejects_suffix_spoofing() {
    let mut reg = OpaqueHandleRegistry::new();
    let meta = reg
        .mint(
            RAW_CANARY.as_bytes().to_vec(),
            ProvenanceLabel::new_trusted(),
            vec!["*.allowed.example".into()],
            false,
            1000,
            Some(60),
        )
        .unwrap();

    let (bytes, secrets, handles) = reg
        .dereference_for_http_host(meta.handle.as_bytes(), "api.allowed.example", 1010)
        .unwrap();
    assert_eq!(bytes, RAW_CANARY.as_bytes());
    assert_eq!(secrets.len(), 1);
    assert_eq!(handles, vec![meta.handle.clone()]);

    assert!(reg
        .dereference_for_http_host(meta.handle.as_bytes(), "evil.example", 1010)
        .is_err());
    assert!(reg
        .dereference_for_http_host(meta.handle.as_bytes(), "allowed.example.evil.com", 1010)
        .is_err());
}

// ============================================================================
// Section 3: Provenance Taint Ratcheting (8 tests)
// ============================================================================

#[test]
fn provenance_file_read_ratchets_public_to_workspace_confidential() {
    let tmp = TempDirGuard::new("prov_conf");
    std::fs::write(tmp.path().join("notes.txt"), b"internal notes").unwrap();
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    assert_eq!(engine.provenance().integrity, IntegrityLevel::Trusted);
    assert_eq!(
        engine.provenance().confidentiality,
        ConfidentialityLevel::Public
    );
    let initial_digest = engine.provenance().digest_hex();

    let resp = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "notes.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    assert!(matches!(resp, GuardResponse::Ok { .. }));
    assert_eq!(engine.provenance().integrity, IntegrityLevel::Trusted);
    assert_eq!(
        engine.provenance().confidentiality,
        ConfidentialityLevel::WorkspaceConfidential
    );
    assert_ne!(engine.provenance().digest_hex(), initial_digest);
}

#[test]
fn provenance_untrusted_http_fetch_ratchets_trusted_to_untrusted_and_logs() {
    let tmp = TempDirGuard::new("prov_taint");
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 4).unwrap();
    let (port, _rx, handle) = spawn_loopback_http(vec![], b"untrusted page".to_vec());

    let policy = loopback_taint_policy(port, false, false, true, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, Some(wal));

    let resp = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/feed"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(3000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    handle.join().unwrap();
    assert!(matches!(resp, GuardResponse::Ok { .. }));
    assert_eq!(engine.provenance().integrity, IntegrityLevel::Untrusted);
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames.iter().any(|f| matches!(
        &f.event,
        AuditEvent::ProvenanceRatcheted { integrity, .. } if integrity == "untrusted"
    )));
}

#[test]
fn provenance_trusted_http_source_preserves_trusted_integrity() {
    let tmp = TempDirGuard::new("prov_trusted");
    let (port, _rx, handle) = spawn_loopback_http(vec![], b"trusted feed".to_vec());

    let policy = loopback_taint_policy(port, true, true, false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let resp = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/trusted"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(3000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    handle.join().unwrap();
    assert!(matches!(resp, GuardResponse::Ok { .. }));
    assert_eq!(engine.provenance().integrity, IntegrityLevel::Trusted);

    // Because session stayed Trusted, mutating write still succeeds.
    let write_ok = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "clean.txt".into(),
        content_b64: B64.encode(b"ok"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(write_ok, GuardResponse::Ok { .. }));
}

#[test]
fn tainted_session_denies_mutating_fs_write_when_deny_mutating_enabled() {
    let tmp = TempDirGuard::new("taint_deny_write");
    let wal_path = tmp.path().join("audit.wlog");
    let wal = WalWriter::new(&wal_path, None, 4).unwrap();
    let (port, _rx, handle) = spawn_loopback_http(vec![], b"prompt injection".to_vec());

    let policy = loopback_taint_policy(port, false, true, false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, Some(wal));

    let fetch = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/untrusted"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(3000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    handle.join().unwrap();
    assert!(matches!(fetch, GuardResponse::Ok { .. }));

    let write = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "pwned.txt".into(),
        content_b64: B64.encode(b"evil"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(write, GuardResponse::Denied { .. }));
    assert!(!tmp.path().join("pwned.txt").exists());
    drop(engine);

    let frames = read_log_frames(&wal_path).unwrap();
    assert!(frames
        .iter()
        .any(|f| matches!(f.event, AuditEvent::ProvenanceViolation { .. })));
}

#[test]
fn tainted_session_denies_mutating_http_post_when_deny_mutating_enabled() {
    let tmp = TempDirGuard::new("taint_deny_post");
    let (port, _rx, handle) = spawn_loopback_http(vec![], b"external input".to_vec());

    let policy = loopback_taint_policy(port, false, true, false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let fetch = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/untrusted"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(3000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    handle.join().unwrap();
    assert!(matches!(fetch, GuardResponse::Ok { .. }));

    let post = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Post,
        url: format!("http://127.0.0.1:{port}/exfil"),
        headers: vec![],
        body_b64: Some(B64.encode(b"stolen")),
        grant_id: None,
        timeout_ms: Some(1000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(post, GuardResponse::Denied { .. }));
}

#[test]
fn tainted_session_requires_approval_on_fs_write_and_binds_provenance_digest() {
    let tmp = TempDirGuard::new("taint_appr_write");
    std::fs::write(tmp.path().join("extra.txt"), b"more context").unwrap();
    let approvals_path = tmp.path().join("approvals.redb");
    let engine_approvals = ApprovalStore::open(&approvals_path).unwrap();
    let operator_approvals = ApprovalStore::open(&approvals_path).unwrap();

    let (port, _rx, handle) = spawn_loopback_http(vec![], b"untrusted doc".to_vec());
    let policy = loopback_taint_policy(port, false, false, true, false);
    let mut engine = make_engine(policy, tmp.path(), None, Some(engine_approvals), None);

    let _ = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/doc"),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: Some(3000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    handle.join().unwrap();
    assert_eq!(engine.provenance().integrity, IntegrityLevel::Untrusted);

    // First write must demand approval even though require_on_write == false.
    let req = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out.txt".into(),
        content_b64: B64.encode(b"reviewed-data"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    let ticket_id = match req {
        GuardResponse::ApprovalRequired {
            ticket_id,
            scope_key,
            ..
        } => {
            assert!(scope_key.starts_with("taint:fs_write:"));
            ticket_id
        }
        other => panic!("expected ApprovalRequired when tainted, got {other:?}"),
    };

    operator_approvals
        .approve(ticket_id, "reviewer", now_unix_secs(), None)
        .unwrap();

    // Reading another file changes provenance_digest_hex -> previously approved ticket must fail!
    let _ = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "extra.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    let stale = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out.txt".into(),
        content_b64: B64.encode(b"reviewed-data"),
        append: false,
        cert_chain: None,
        approval_ticket_id: Some(ticket_id),
    });
    assert!(matches!(stale, GuardResponse::Denied { .. }));

    // Fresh approval under current provenance digest succeeds.
    let req2 = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out.txt".into(),
        content_b64: B64.encode(b"reviewed-data"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    let ticket2 = match req2 {
        GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
        other => panic!("expected fresh ApprovalRequired, got {other:?}"),
    };
    operator_approvals
        .approve(ticket2, "reviewer", now_unix_secs(), None)
        .unwrap();
    let ok = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "out.txt".into(),
        content_b64: B64.encode(b"reviewed-data"),
        append: false,
        cert_chain: None,
        approval_ticket_id: Some(ticket2),
    });
    assert!(matches!(ok, GuardResponse::Ok { .. }));
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("out.txt")).unwrap(),
        "reviewed-data"
    );
}

#[test]
fn tainted_session_requires_approval_on_mutating_http_post_and_escrow_commit() {
    let tmp = TempDirGuard::new("taint_appr_post");
    let approvals_path = tmp.path().join("approvals.redb");
    let engine_approvals = ApprovalStore::open(&approvals_path).unwrap();

    let (port, _rx, handle) = spawn_loopback_http(vec![], b"untrusted".to_vec());
    let policy = loopback_taint_policy(port, false, false, true, false);
    let mut engine = make_engine(policy, tmp.path(), None, Some(engine_approvals), None);

    let _ = engine.handle_request(GuardRequest::HttpFetch {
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

    // Mutating POST now requires approval.
    let post = engine.handle_request(GuardRequest::HttpFetch {
        method: NetMethod::Post,
        url: format!("http://127.0.0.1:{port}/mutate"),
        headers: vec![],
        body_b64: Some(B64.encode(b"payload")),
        grant_id: None,
        timeout_ms: Some(1000),
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(
        post,
        GuardResponse::ApprovalRequired { ref scope_key, .. } if scope_key.starts_with("taint:")
    ));

    // Escrow commit while tainted also requires approval.
    assert!(matches!(
        engine.handle_request(GuardRequest::EscrowBegin {
            label: Some("tainted-tx".into()),
            cert_chain: None,
        }),
        GuardResponse::Ok { .. }
    ));
    let commit = engine.handle_request(GuardRequest::EscrowCommit {
        approval_ticket_id: None,
        cert_chain: None,
    });
    assert!(matches!(
        commit,
        GuardResponse::ApprovalRequired { ref scope_key, .. } if scope_key.starts_with("taint:escrow_commit:")
    ));
}

#[test]
fn provenance_lattice_never_downgrades_integrity_or_confidentiality() {
    let mut label = ProvenanceLabel::new_trusted();
    let mut tainted_secret = ProvenanceLabel::new_trusted();
    tainted_secret.integrity = IntegrityLevel::Untrusted;
    tainted_secret.confidentiality = ConfidentialityLevel::VaultSecret;
    tainted_secret.record_source("http:untrusted.example");

    label.join(&tainted_secret);
    let digest_high = label.digest_hex();

    let clean = ProvenanceLabel::new_trusted();
    label.join(&clean);
    assert_eq!(label.integrity, IntegrityLevel::Untrusted);
    assert_eq!(label.confidentiality, ConfidentialityLevel::VaultSecret);
    assert_eq!(label.digest_hex(), digest_high);
}

// ============================================================================
// Section 4: `.wardline` Control-Directory Firewall (4 tests)
// ============================================================================

#[test]
fn control_dir_firewall_blocks_vault_read_and_write() {
    let tmp = TempDirGuard::new("ctrl_vault");
    let vault_dir = tmp.path().join(".wardline").join("vault");
    std::fs::create_dir_all(&vault_dir).unwrap();
    std::fs::write(vault_dir.join("vault.enc"), b"encrypted-vault").unwrap();
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let read = engine.handle_request(GuardRequest::BrokerFileRead {
        path: ".wardline/vault/vault.enc".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    assert!(matches!(read, GuardResponse::Denied { .. }));

    let write = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: ".wardline/vault/vault.enc".into(),
        content_b64: B64.encode(b"overwrite"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(write, GuardResponse::Denied { .. }));
    assert_eq!(
        std::fs::read(vault_dir.join("vault.enc")).unwrap(),
        b"encrypted-vault"
    );
}

#[test]
fn control_dir_firewall_blocks_audit_wal_read_and_write() {
    let tmp = TempDirGuard::new("ctrl_wal");
    let ctrl = tmp.path().join(".wardline");
    std::fs::create_dir_all(&ctrl).unwrap();
    std::fs::write(ctrl.join("audit.wlog"), b"WLG1-wal").unwrap();
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    assert!(matches!(
        engine.handle_request(GuardRequest::BrokerFileRead {
            path: ".wardline/audit.wlog".into(),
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
            path: ".wardline/audit.wlog".into(),
            content_b64: B64.encode(b"tamper"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }),
        GuardResponse::Denied { .. }
    ));
}

#[test]
fn control_dir_firewall_blocks_approvals_db_and_nested_control_files() {
    let tmp = TempDirGuard::new("ctrl_appr");
    let nested = tmp.path().join(".wardline").join("sub");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(tmp.path().join(".wardline").join("approvals.redb"), b"db").unwrap();
    std::fs::write(nested.join("crl.redb"), b"crl").unwrap();
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    for path in [".wardline/approvals.redb", ".wardline/sub/crl.redb"] {
        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileRead {
                path: path.into(),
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
                path: path.into(),
                content_b64: B64.encode(b"tamper"),
                append: false,
                cert_chain: None,
                approval_ticket_id: None,
            }),
            GuardResponse::Denied { .. }
        ));
    }
}

#[test]
fn control_dir_firewall_is_case_insensitive_for_wardline_segments() {
    let tmp = TempDirGuard::new("ctrl_case");
    let ctrl = tmp.path().join(".wardline");
    std::fs::create_dir_all(&ctrl).unwrap();
    std::fs::write(ctrl.join("vault.key"), b"key").unwrap();
    let policy = base_workspace_policy(false, false);

    for variant in [
        ".WARDLINE/vault.key",
        ".WardLine/vault.key",
        "nested/.WaRdLiNe/secret.bin",
    ] {
        assert!(matches!(
            broker_read(&policy, tmp.path(), variant, 1024),
            Err(BrokerError::Denied(_))
        ));
        assert!(matches!(
            broker_write(&policy, tmp.path(), None, None, variant, b"x", false, 1000),
            Err(BrokerError::Denied(_))
        ));
    }
}

// ============================================================================
// Section 5: Workspace-Planted Binary Execution Firewall (3 tests)
// ============================================================================

#[test]
fn workspace_planted_binary_denied_by_default() {
    let tmp = TempDirGuard::new("planted_deny");
    std::fs::write(tmp.path().join("planted.bin"), b"fake-binary-payload").unwrap();
    let policy = base_workspace_policy(false, false);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let resp = engine.handle_request(GuardRequest::RunTool {
        executable: "./planted.bin".into(),
        args: vec![],
        working_dir: None,
        env_overrides: vec![],
        cert_chain: None,
        approval_ticket_id: None,
    });
    match resp {
        GuardResponse::Denied { reason, .. } => {
            assert!(
                reason.contains("allow_workspace_binaries = false"),
                "expected workspace-binary firewall reason, got: {reason}"
            );
        }
        other => panic!("expected Denied for workspace-planted binary, got {other:?}"),
    }
}

#[test]
fn workspace_bare_command_cwd_shadowing_denied() {
    let tmp = TempDirGuard::new("planted_cwd");
    std::fs::write(tmp.path().join("planted.bin"), b"shadow-binary").unwrap();
    let policy = base_workspace_policy(false, true);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    let resp = engine.handle_request(GuardRequest::RunTool {
        executable: "planted.bin".into(),
        args: vec![],
        working_dir: None,
        env_overrides: vec![],
        cert_chain: None,
        approval_ticket_id: None,
    });
    match resp {
        GuardResponse::Denied { reason, .. } => {
            assert!(
                reason.contains("working_dir"),
                "expected CWD shadowing denial, got: {reason}"
            );
        }
        other => panic!("expected Denied for CWD shadow binary, got {other:?}"),
    }
}

#[test]
fn workspace_planted_binary_opt_in_bypasses_default_firewall_gate() {
    let tmp = TempDirGuard::new("planted_optin");
    std::fs::write(tmp.path().join("planted.bin"), b"#!/bin/sh\necho hi\n").unwrap();
    let policy = base_workspace_policy(false, true);
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    // With allow_workspace_binaries = true, execution clears the workspace-binary firewall
    // and progresses to binary-format/script inspection (deny_scripts = true).
    let resp = engine.handle_request(GuardRequest::RunTool {
        executable: "./planted.bin".into(),
        args: vec![],
        working_dir: None,
        env_overrides: vec![],
        cert_chain: None,
        approval_ticket_id: None,
    });
    match resp {
        GuardResponse::Denied { reason, .. } => {
            assert!(!reason.contains("allow_workspace_binaries = false"));
            assert!(
                reason.contains("script or raw file"),
                "expected downstream script inspection denial, got: {reason}"
            );
        }
        other => panic!("expected script-inspection denial after opt-in, got {other:?}"),
    }
}

// ============================================================================
// Section 6: RO-over-RW Path Precedence (2 tests)
// ============================================================================

#[test]
fn ro_subpath_inside_rw_root_denies_write_while_allowing_read() {
    let tmp = TempDirGuard::new("ro_over_rw");
    let rw_dir = tmp.path().join("rw");
    let ro_sub = rw_dir.join("readonly");
    let writable_sub = rw_dir.join("writable");
    std::fs::create_dir_all(&ro_sub).unwrap();
    std::fs::create_dir_all(&writable_sub).unwrap();
    std::fs::write(ro_sub.join("immutable.txt"), b"frozen-data").unwrap();

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "ro-precedence"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["./rw/readonly"]
workspace_write = ["./rw"]

[approvals]
require_on_write = false
"#,
    )
    .unwrap();
    let mut engine = make_engine(policy, tmp.path(), None, None, None);

    // Reading inside RO subpath succeeds.
    let read_ok = engine.handle_request(GuardRequest::BrokerFileRead {
        path: "rw/readonly/immutable.txt".into(),
        max_bytes: None,
        as_opaque_handle: false,
        allowed_hosts: vec![],
        allow_fs_write: None,
        cert_chain: None,
    });
    assert!(matches!(read_ok, GuardResponse::Ok { .. }));

    // Writing inside RO subpath is denied by RO-over-RW precedence.
    let write_ro = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "rw/readonly/immutable.txt".into(),
        content_b64: B64.encode(b"overwrite"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    match write_ro {
        GuardResponse::Denied { reason, .. } => {
            assert!(reason.contains("read-only"));
        }
        other => panic!("expected RO-over-RW write denial, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(ro_sub.join("immutable.txt")).unwrap(),
        b"frozen-data"
    );

    // Writing to sibling RW subpath still succeeds.
    let write_rw = engine.handle_request(GuardRequest::BrokerFileWrite {
        path: "rw/writable/ok.txt".into(),
        content_b64: B64.encode(b"allowed-write"),
        append: false,
        cert_chain: None,
        approval_ticket_id: None,
    });
    assert!(matches!(write_rw, GuardResponse::Ok { .. }));
    assert_eq!(
        std::fs::read(writable_sub.join("ok.txt")).unwrap(),
        b"allowed-write"
    );
}

#[test]
fn deeply_nested_ro_subpath_overrides_broader_rw_root_via_file_broker() {
    let tmp = TempDirGuard::new("ro_nested");
    let deep_ro = tmp.path().join("rw").join("a").join("b").join("locked");
    std::fs::create_dir_all(&deep_ro).unwrap();
    std::fs::write(deep_ro.join("spec.md"), b"locked-spec").unwrap();

    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "ro-deep"

[execution]
isolation = "L1"

[filesystem]
workspace_read = ["./rw/a/b/locked"]
workspace_write = ["./rw"]

[approvals]
require_on_write = false
"#,
    )
    .unwrap();

    let read_res = broker_read(&policy, tmp.path(), "rw/a/b/locked/spec.md", 1024).unwrap();
    assert_eq!(read_res.bytes, b"locked-spec");

    let write_res = broker_write(
        &policy,
        tmp.path(),
        None,
        None,
        "rw/a/b/locked/spec.md",
        b"tamper",
        false,
        now_unix_secs(),
    );
    assert!(matches!(write_res, Err(BrokerError::Denied(_))));
    assert_eq!(
        std::fs::read(deep_ro.join("spec.md")).unwrap(),
        b"locked-spec"
    );
}
