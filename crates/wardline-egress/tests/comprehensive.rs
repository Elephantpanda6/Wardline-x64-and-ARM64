#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use wardline_core::NetMethod;
use wardline_egress::budgets::{BudgetStore, GLOBAL_BUDGET_KEY};
use wardline_egress::client::{
    decode_chunked_body, execute_egress_request, execute_egress_request_bounded,
    execute_egress_request_full, execute_egress_request_with_budgets,
    execute_egress_with_cert_budgets, validate_response_encoding_headers, EgressRequest,
};
use wardline_egress::ssrf::{resolve_and_pin_addresses, validate_host_name, validate_ip_addr};
use wardline_egress::EgressError;
use wardline_policy::{CompiledPolicy, NetworkConfig};
use wardline_vault::{SecretBytes, SecretGrant, VaultStore};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-egress-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp egress dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("valid test IP literal")
}

fn parse_and_validate_headers(raw_http: &[u8]) -> Result<bool, EgressError> {
    let mut hdr_buf = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut hdr_buf);
    match resp.parse(raw_http).expect("parse synthetic http response") {
        httparse::Status::Complete(_) => validate_response_encoding_headers(resp.headers),
        httparse::Status::Partial => panic!("incomplete synthetic http response"),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn spawn_one_shot_http(raw_response: Vec<u8>) -> (u16, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let port = listener.local_addr().expect("local addr").port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept loopback client");
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let _ = stream.write_all(&raw_response);
        let _ = stream.flush();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    });
    (port, handle)
}

fn local_policy(port: u16, extra_toml: &str) -> CompiledPolicy {
    let src = format!(
        r#"
version = 1
name = "egress-local"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{port}/**"]

[approvals]
require_on_network_post = false

{extra_toml}
"#
    );
    CompiledPolicy::from_toml_str(&src).expect("compile local egress policy")
}

// =========================================================================
// 1. SSRF IP & Hostname Guards
// =========================================================================

#[test]
fn ssrf_blocks_all_rfc1918_private_ranges() {
    let cfg = NetworkConfig::default();
    for addr in [
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.0.1",
        "192.168.255.254",
    ] {
        assert!(
            matches!(
                validate_ip_addr(ip(addr), &cfg),
                Err(EgressError::BlockedDestination(_))
            ),
            "expected RFC1918 {addr} to be blocked"
        );
    }
    // Adjacent public IPs outside RFC1918 succeed.
    assert!(validate_ip_addr(ip("172.15.255.254"), &cfg).is_ok());
    assert!(validate_ip_addr(ip("172.32.0.1"), &cfg).is_ok());
}

#[test]
fn ssrf_blocks_loopback_unspecified_multicast_broadcast_and_reserved() {
    let cfg = NetworkConfig::default();
    for addr in [
        "127.0.0.1",
        "127.255.255.254",
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "ff02::1",
    ] {
        assert!(
            validate_ip_addr(ip(addr), &cfg).is_err(),
            "expected special IP {addr} to be blocked"
        );
    }
}

#[test]
fn ssrf_blocks_cloud_imds_and_link_local_even_when_allow_private_ips_true() {
    let cfg = NetworkConfig {
        allow_private_ips: true,
        allow_ipv6: true,
        allow_metadata_ips: false,
        ..NetworkConfig::default()
    };
    for addr in [
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "fe80::1",
        "::ffff:169.254.169.254",
        "::ffff:169.254.170.2",
    ] {
        assert!(
            validate_ip_addr(ip(addr), &cfg).is_err(),
            "expected IMDS/link-local {addr} to stay blocked even with allow_private_ips=true"
        );
    }
    assert!(validate_host_name("metadata.google.internal", &cfg).is_err());
    assert!(validate_host_name("metadata.goog", &cfg).is_err());
    assert!(validate_host_name("metadata", &cfg).is_err());
    assert!(validate_host_name("instance-data", &cfg).is_err());

    // Meanwhile RFC1918 and loopback ARE unlocked by allow_private_ips=true.
    assert!(validate_ip_addr(ip("127.0.0.1"), &cfg).is_ok());
    assert!(validate_ip_addr(ip("10.1.2.3"), &cfg).is_ok());
    assert!(validate_ip_addr(ip("::1"), &cfg).is_ok());
}

#[test]
fn ssrf_blocks_cgnat_benchmark_and_rfc5737_special_ipv4() {
    let cfg = NetworkConfig::default();
    for addr in [
        "100.64.0.1",
        "100.127.255.254",
        "198.18.0.1",
        "198.19.255.254",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "192.88.99.1",
    ] {
        assert!(
            validate_ip_addr(ip(addr), &cfg).is_err(),
            "expected special IPv4 {addr} to be blocked"
        );
    }
}

#[test]
fn ssrf_ipv4_mapped_ipv6_blocked_under_both_ipv6_modes() {
    let v4_only = NetworkConfig::default();
    assert!(validate_ip_addr(ip("::ffff:127.0.0.1"), &v4_only).is_err());
    assert!(validate_ip_addr(ip("::ffff:169.254.169.254"), &v4_only).is_err());
    // Public IPv4-mapped IPv6 MUST still be blocked when allow_ipv6 = false!
    assert!(validate_ip_addr(ip("::ffff:1.1.1.1"), &v4_only).is_err());

    let v6_enabled = NetworkConfig {
        allow_ipv6: true,
        ..NetworkConfig::default()
    };
    assert!(validate_ip_addr(ip("::ffff:127.0.0.1"), &v6_enabled).is_err());
    assert!(validate_ip_addr(ip("::ffff:10.0.0.1"), &v6_enabled).is_err());
    assert!(validate_ip_addr(ip("::ffff:169.254.169.254"), &v6_enabled).is_err());
    assert!(validate_ip_addr(ip("::ffff:1.1.1.1"), &v6_enabled).is_ok());
}

#[test]
fn ssrf_allow_ipv6_toggle_controls_public_unicast_ipv6_and_blocks_special_v6() {
    let v4_only = NetworkConfig {
        allow_ipv6: false,
        ..NetworkConfig::default()
    };
    assert!(validate_ip_addr(ip("2606:4700:4700::1111"), &v4_only).is_err());

    let v6_enabled = NetworkConfig {
        allow_ipv6: true,
        ..NetworkConfig::default()
    };
    assert!(validate_ip_addr(ip("2606:4700:4700::1111"), &v6_enabled).is_ok());

    for bad_v6 in [
        "::",
        "::1",
        "ff02::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "fd00:ec2::254",
        "64:ff9b::1.1.1.1",
        "2002:0101:0101::1",
        "2001:db8::1",
        "2001::1",
        "2001:2::1",
        "100::1",
    ] {
        assert!(
            validate_ip_addr(ip(bad_v6), &v6_enabled).is_err(),
            "expected special IPv6 {bad_v6} to be blocked"
        );
    }
}

#[test]
fn ssrf_validate_host_name_blocks_local_internal_empty_and_bracketed_literals() {
    let cfg = NetworkConfig::default();
    for bad in [
        "",
        "   ",
        "localhost",
        "localhost.",
        "LOCALHOST.LOCALDOMAIN",
        "ip6-localhost",
        "printer.local",
        "db.internal",
        "metadata.google.internal.",
        "[::1]",
        "169.254.169.254",
    ] {
        assert!(
            validate_host_name(bad, &cfg).is_err(),
            "expected host '{bad}' to be blocked"
        );
    }
    assert!(validate_host_name("api.github.com", &cfg).is_ok());
    assert!(validate_host_name("1.1.1.1", &cfg).is_ok());
}

#[test]
fn ssrf_resolve_and_pin_rejects_loopback_by_default_and_pins_when_allowed() {
    let strict = NetworkConfig::default();
    assert!(resolve_and_pin_addresses("127.0.0.1", 80, &strict).is_err());

    let local_ok = NetworkConfig {
        allow_private_ips: true,
        ..NetworkConfig::default()
    };
    let pinned = resolve_and_pin_addresses("127.0.0.1", 8080, &local_ok).expect("pin loopback");
    assert_eq!(pinned.len(), 1);
    assert_eq!(pinned[0].port(), 8080);
}

// =========================================================================
// 2. Chunked body decoding & HTTP response encoding validation
// =========================================================================

#[test]
fn decode_chunked_body_multi_chunk_and_zero_chunk() {
    let empty = decode_chunked_body(b"0\r\n\r\n").expect("empty chunked");
    assert!(empty.is_empty());

    let multi = decode_chunked_body(b"5\r\nHello\r\n2\r\n, \r\n6\r\nWorld!\r\n0\r\n\r\n")
        .expect("multi chunk");
    assert_eq!(multi.as_slice(), b"Hello, World!");
}

#[test]
fn decode_chunked_body_accepts_chunk_extensions_and_trailers() {
    let with_ext = b"4;ext=val;foo=bar\r\nRust\r\n0;last=1\r\nX-Checksum: abc\r\n\r\n";
    let decoded = decode_chunked_body(with_ext).expect("chunk extensions and trailers");
    assert_eq!(decoded.as_slice(), b"Rust");
}

#[test]
fn decode_chunked_body_rejects_malformed_hex_and_sign_prefixes() {
    for bad in [
        &b"+4\r\ntest\r\n0\r\n\r\n"[..],
        &b"-4\r\ntest\r\n0\r\n\r\n"[..],
        &b" 4\r\ntest\r\n0\r\n\r\n"[..],
        &b"4\rfoo\r\n0\r\n\r\n"[..],
        &b"4\r\ntest\r\n0\r\n\r\nsmuggled"[..],
        &b"ZZ\r\ntest\r\n0\r\n\r\n"[..],
        &b"\r\ntest\r\n0\r\n\r\n"[..],
        &b"FFFFFFFFFFFFFFFFFFFFFFFF\r\n\r\n"[..],
    ] {
        assert!(decode_chunked_body(bad).is_err());
    }
}

#[test]
fn decode_chunked_body_rejects_truncated_body_and_missing_crlf() {
    // Declared length exceeds available bytes.
    assert!(decode_chunked_body(b"10\r\nshort\r\n0\r\n\r\n").is_err());
    // Missing CRLF after chunk payload.
    assert!(decode_chunked_body(b"4\r\ntest0\r\n\r\n").is_err());
    // Missing final terminating CRLF after 0-chunk.
    assert!(decode_chunked_body(b"4\r\ntest\r\n0\r\n").is_err());
    // Missing CRLF on size line.
    assert!(decode_chunked_body(b"4").is_err());
}

#[test]
fn validate_response_encoding_rejects_dual_content_length_and_transfer_encoding() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert!(matches!(
        parse_and_validate_headers(raw),
        Err(EgressError::Transport(ref m)) if m.contains("conflicting Transfer-Encoding and Content-Length")
    ));
}

#[test]
fn validate_response_encoding_rejects_compressed_and_stacked_or_duplicate_encodings() {
    for raw in [
        &b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 2\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: 2\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Encoding: identity, gzip\r\nContent-Length: 2\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, chunked\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \r\n\r\n"[..],
    ] {
        assert!(parse_and_validate_headers(raw).is_err());
    }
}

#[test]
fn validate_response_encoding_accepts_identity_and_single_chunked() {
    assert!(
        !parse_and_validate_headers(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
            .expect("plain content-length")
    );
    assert!(!parse_and_validate_headers(
        b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 5\r\n\r\n"
    )
    .expect("identity content-encoding"));
    assert!(
        parse_and_validate_headers(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .expect("single chunked")
    );
}

// =========================================================================
// 3. BudgetStore (redb) persistence & accounting
// =========================================================================

#[test]
fn budget_store_persists_across_reopen_and_tracks_host_and_global_separately() {
    let dir = TempDirGuard::new("budget-persist");
    let db = dir.path.join("budgets.redb");
    {
        let store = BudgetStore::open(&db).expect("open budget store");
        assert_eq!(store.db_path(), db.as_path());
        assert_eq!(store.snapshot("github").expect("initial"), (0, 0));
        assert_eq!(
            store.remaining_bytes("github", None).expect("unlimited"),
            None
        );

        store
            .check_and_reserve_request("github", 100, Some(1000), Some(5))
            .expect("reserve host");
        store
            .check_and_reserve_request(GLOBAL_BUDGET_KEY, 100, Some(2000), Some(10))
            .expect("reserve global");
        store
            .record_received_bytes("github", 250, Some(1000))
            .expect("record host rx");
        store
            .record_received_bytes(GLOBAL_BUDGET_KEY, 250, Some(2000))
            .expect("record global rx");
    }

    let reopened = BudgetStore::open(&db).expect("reopen budget store");
    assert_eq!(reopened.snapshot("github").expect("snap host"), (350, 1));
    assert_eq!(
        reopened.snapshot(GLOBAL_BUDGET_KEY).expect("snap global"),
        (350, 1)
    );
    assert_eq!(
        reopened
            .remaining_bytes("github", Some(1000))
            .expect("rem host"),
        Some(650)
    );
    assert_eq!(
        reopened
            .remaining_bytes(GLOBAL_BUDGET_KEY, Some(2000))
            .expect("rem global"),
        Some(1650)
    );
}

#[test]
fn budget_store_enforces_request_and_byte_caps_and_clamps_remaining_at_zero() {
    let dir = TempDirGuard::new("budget-caps");
    let store = BudgetStore::open(dir.path.join("b.redb")).expect("open");

    store
        .check_and_reserve_request("svc", 60, Some(100), Some(2))
        .expect("req 1");
    // Outgoing 50 would push 60+50=110 > 100 -> rejected without incrementing counters.
    assert!(matches!(
        store.check_and_reserve_request("svc", 50, Some(100), Some(2)),
        Err(EgressError::ByteBudgetExceeded(100))
    ));
    assert_eq!(store.snapshot("svc").expect("unchanged"), (60, 1));

    // Request 2 fits.
    store
        .check_and_reserve_request("svc", 40, Some(100), Some(2))
        .expect("req 2");
    // Request 3 exceeds max_requests=2.
    assert!(matches!(
        store.check_and_reserve_request("svc", 0, Some(100), Some(2)),
        Err(EgressError::ByteBudgetExceeded(2))
    ));
    // Over-cap received bytes are STILL recorded and remaining clamps to 0.
    assert!(matches!(
        store.record_received_bytes("svc", 50, Some(100)),
        Err(EgressError::ByteBudgetExceeded(100))
    ));
    assert_eq!(store.snapshot("svc").expect("recorded over-cap"), (150, 2));
    assert_eq!(
        store.remaining_bytes("svc", Some(100)).expect("clamped"),
        Some(0)
    );
}

// =========================================================================
// 4. End-to-end loopback HTTP egress, grant enforcement, scrubbing & budgets
// =========================================================================

#[test]
fn egress_injects_scoped_vault_secret_and_scrubs_echoed_response() {
    let dir = TempDirGuard::new("e2e-scrub");
    let vault = VaultStore::open(&dir.path).expect("open vault");
    vault
        .store_secret(
            SecretGrant {
                grant_id: "local_tok".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/api".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: Some(unix_now() + 3600),
            },
            b"tok_SuperSecretLoopback999",
        )
        .expect("store grant");

    let raw_resp = b"HTTP/1.1 200 OK\r\nX-Echo: tok_SuperSecretLoopback999\r\nContent-Length: 35\r\n\r\nbody has tok_SuperSecretLoopback999".to_vec();
    let (port, srv) = spawn_one_shot_http(raw_resp);

    let policy = local_policy(
        port,
        r#"
[credentials]
allowed_grants = ["local_tok"]
"#,
    );

    let req = EgressRequest {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/api/v1/echo"),
        headers: vec![
            ("X-Safe".into(), "ok".into()),
            ("Authorization".into(), "Bearer SPOOFED".into()),
            ("Accept-Encoding".into(), "gzip".into()),
        ],
        body: Vec::new(),
        grant_id: Some("local_tok".into()),
        timeout_ms: 2000,
    };

    let resp = execute_egress_request(&policy, Some(&vault), &req, false).expect("egress ok");
    let received_wire = srv.join().expect("server thread");

    // Verify wire request had injected secret and stripped caller spoofed Authorization / Accept-Encoding.
    assert!(received_wire.contains("Authorization: Bearer tok_SuperSecretLoopback999\r\n"));
    assert!(!received_wire.contains("SPOOFED"));
    assert!(received_wire.contains("Accept-Encoding: identity\r\n"));
    assert!(received_wire.contains("X-Safe: ok\r\n"));

    // Verify BOTH response headers and body were scrubbed.
    assert_eq!(resp.status_code, 200);
    assert!(!resp.body_utf8_lossy.contains("tok_SuperSecretLoopback999"));
    assert!(resp
        .body_utf8_lossy
        .contains("[WARDLINE_REDACTED:local_tok]"));
    assert!(resp
        .headers
        .iter()
        .all(|(_, v)| !v.contains("tok_SuperSecretLoopback999")));
}

#[test]
fn egress_enforces_grant_methods_empty_vs_restricted_and_expiry() {
    let dir = TempDirGuard::new("e2e-grant-rules");
    let vault = VaultStore::open(&dir.path).expect("open vault");
    vault
        .store_secret(
            SecretGrant {
                grant_id: "get_only".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/api".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: Some(unix_now() + 3600),
            },
            b"secret_get_only",
        )
        .expect("store get_only");
    vault
        .store_secret(
            SecretGrant {
                grant_id: "expired_grant".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/api".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: Vec::new(),
                expires_at_unix: Some(1_000),
            },
            b"secret_expired",
        )
        .expect("store expired");
    vault
        .store_secret(
            SecretGrant {
                grant_id: "any_method_grant".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/api".into(),
                header_name: "X-Key".into(),
                value_prefix: String::new(),
                methods: Vec::new(),
                expires_at_unix: None,
            },
            b"secret_any_method",
        )
        .expect("store any_method");

    let (port, srv) =
        spawn_one_shot_http(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());
    let policy = local_policy(
        port,
        r#"
[credentials]
allowed_grants = ["get_only", "expired_grant", "any_method_grant"]
"#,
    );

    // 1. POST rejected against GET-only grant before hitting network.
    let err_method = execute_egress_request(
        &policy,
        Some(&vault),
        &EgressRequest {
            method: NetMethod::Post,
            url: format!("http://127.0.0.1:{port}/api/items"),
            headers: vec![],
            body: b"{}".to_vec(),
            grant_id: Some("get_only".into()),
            timeout_ms: 1000,
        },
        false,
    )
    .expect_err("method mismatch must fail");
    assert!(matches!(err_method, EgressError::CredentialError(_)));

    // 2. Expired grant rejected before hitting network.
    let err_exp = execute_egress_request(
        &policy,
        Some(&vault),
        &EgressRequest {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/api/items"),
            headers: vec![],
            body: vec![],
            grant_id: Some("expired_grant".into()),
            timeout_ms: 1000,
        },
        false,
    )
    .expect_err("expired grant must fail");
    assert!(matches!(err_exp, EgressError::CredentialError(_)));

    // 3. Wrong path prefix rejected before hitting network.
    let err_path = execute_egress_request(
        &policy,
        Some(&vault),
        &EgressRequest {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/other/items"),
            headers: vec![],
            body: vec![],
            grant_id: Some("get_only".into()),
            timeout_ms: 1000,
        },
        false,
    )
    .expect_err("path prefix mismatch must fail");
    assert!(matches!(err_path, EgressError::CredentialError(_)));

    // 4. Empty `methods` allows POST and hits the loopback server.
    let ok = execute_egress_request(
        &policy,
        Some(&vault),
        &EgressRequest {
            method: NetMethod::Post,
            url: format!("http://127.0.0.1:{port}/api/items"),
            headers: vec![],
            body: b"{}".to_vec(),
            grant_id: Some("any_method_grant".into()),
            timeout_ms: 2000,
        },
        false,
    )
    .expect("empty methods allows POST");
    assert_eq!(ok.status_code, 200);
    assert_eq!(ok.body_utf8_lossy, "ok");
    let wire = srv.join().expect("server thread");
    assert!(wire.contains("X-Key: secret_any_method\r\n"));
}

#[test]
fn egress_rejects_grant_without_initialized_vault() {
    let policy = local_policy(
        9999,
        r#"
[credentials]
allowed_grants = ["gh_ro"]
"#,
    );
    let err = execute_egress_request(
        &policy,
        None,
        &EgressRequest {
            method: NetMethod::Get,
            url: "http://127.0.0.1:9999/api".into(),
            headers: vec![],
            body: vec![],
            grant_id: Some("gh_ro".into()),
            timeout_ms: 1000,
        },
        false,
    )
    .expect_err("missing vault must fail");
    assert!(matches!(err, EgressError::CredentialError(_)));
}

#[test]
fn egress_enforces_approval_required_and_bypass_flag() {
    let (port, srv) =
        spawn_one_shot_http(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone".to_vec());
    let policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "approval-egress"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{port}/**"]

[approvals]
require_on_network_post = true
"#
    ))
    .expect("compile");

    let req = EgressRequest {
        method: NetMethod::Post,
        url: format!("http://127.0.0.1:{port}/submit"),
        headers: vec![],
        body: b"hi".to_vec(),
        grant_id: None,
        timeout_ms: 2000,
    };

    assert!(matches!(
        execute_egress_request(&policy, None, &req, false),
        Err(EgressError::ApprovalRequired { .. })
    ));

    let resp = execute_egress_request(&policy, None, &req, true).expect("approved bypass");
    assert_eq!(resp.body_utf8_lossy, "done");
    let _ = srv.join();
}

#[test]
fn egress_live_budget_clamping_aborts_oversized_response_and_records_bytes() {
    let dir = TempDirGuard::new("e2e-budget-clamp");
    let budgets = BudgetStore::open(dir.path.join("b.redb")).expect("open budgets");
    let big_body = "A".repeat(12_000);
    let raw_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
        big_body.len(),
        big_body
    )
    .into_bytes();
    let (port, srv) = spawn_one_shot_http(raw_resp);

    let policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "budget-clamp"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{port}/**"]
max_bytes_total = 5000
max_requests = 2

[approvals]
require_on_network_post = false
"#
    ))
    .expect("compile");

    let err = execute_egress_request_with_budgets(
        &policy,
        None,
        Some(&budgets),
        &EgressRequest {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/large"),
            headers: vec![],
            body: vec![],
            grant_id: None,
            timeout_ms: 2000,
        },
        false,
    )
    .expect_err("oversized response must trip live budget cap");
    assert!(matches!(err, EgressError::ByteBudgetExceeded(_)));
    let _ = srv.join();

    // Global budget MUST have durably recorded the received bytes > 5000!
    let (used, reqs) = budgets.snapshot(GLOBAL_BUDGET_KEY).expect("snap");
    assert!(used > 5000);
    assert_eq!(reqs, 1);
}

#[test]
fn egress_cert_budget_bytes_blocks_oversized_outgoing_body_before_network() {
    let policy = local_policy(9999, "");
    let err = execute_egress_request_bounded(
        &policy,
        None,
        None,
        &EgressRequest {
            method: NetMethod::Post,
            url: "http://127.0.0.1:9999/upload".into(),
            headers: vec![],
            body: vec![0x41; 500],
            grant_id: None,
            timeout_ms: 1000,
        },
        false,
        Vec::new(),
        Some(100),
    )
    .expect_err("cert budget exceeded");
    assert!(matches!(err, EgressError::ByteBudgetExceeded(100)));
}

#[test]
fn egress_extra_scrub_secrets_redacted_in_chunked_response() {
    let raw_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nval=EXT\r\n9\r\nRA_SECRET\r\n0\r\n\r\n".to_vec();
    let (port, srv) = spawn_one_shot_http(raw_resp);
    let policy = local_policy(port, "");

    let resp = execute_egress_request_full(
        &policy,
        None,
        None,
        &EgressRequest {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/chunked"),
            headers: vec![],
            body: vec![],
            grant_id: None,
            timeout_ms: 2000,
        },
        false,
        vec![(
            "extra_key".into(),
            SecretBytes::new(b"EXTRA_SECRET".to_vec()),
        )],
    )
    .expect("chunked ok");
    let _ = srv.join();

    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.body_utf8_lossy, "val=[WARDLINE_REDACTED:extra_key]");
}

#[test]
fn egress_head_response_does_not_try_to_decode_chunked_empty_body() {
    let raw_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let (port, srv) = spawn_one_shot_http(raw_resp);
    let policy = local_policy(port, "");

    let resp = execute_egress_request(
        &policy,
        None,
        &EgressRequest {
            method: NetMethod::Head,
            url: format!("http://127.0.0.1:{port}/head"),
            headers: vec![],
            body: vec![],
            grant_id: None,
            timeout_ms: 2000,
        },
        false,
    )
    .expect("HEAD ok");
    let _ = srv.join();
    assert_eq!(resp.status_code, 200);
    assert!(resp.body_utf8_lossy.is_empty());
}

#[test]
fn egress_rejects_compressed_upstream_response_fail_closed() {
    let raw_resp =
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n\x1f\x8b\x08\x00"
            .to_vec();
    let (port, srv) = spawn_one_shot_http(raw_resp);
    let policy = local_policy(port, "");

    let err = execute_egress_request(
        &policy,
        None,
        &EgressRequest {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/gz"),
            headers: vec![],
            body: vec![],
            grant_id: None,
            timeout_ms: 2000,
        },
        false,
    )
    .expect_err("gzip response must be rejected");
    let _ = srv.join();
    assert!(matches!(err, EgressError::Transport(_)));
}

#[test]
fn egress_strips_hop_by_hop_and_rejects_crlf_and_invalid_request_headers_fail_closed() {
    let raw_resp = b"HTTP/1.1 204 No Content\r\n\r\n".to_vec();
    let (port, srv) = spawn_one_shot_http(raw_resp);
    let policy = local_policy(port, "");

    // Valid hop-by-hop headers are stripped while safe headers pass through.
    let resp = execute_egress_request(
        &policy,
        None,
        &EgressRequest {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/clean"),
            headers: vec![
                ("Host".into(), "evil.com".into()),
                ("Transfer-Encoding".into(), "chunked".into()),
                ("Content-Length".into(), "9999".into()),
                ("X-Allowed".into(), "clean-value".into()),
            ],
            body: vec![],
            grant_id: None,
            timeout_ms: 2000,
        },
        false,
    )
    .expect("clean request ok");
    let wire = srv.join().expect("server");
    assert_eq!(resp.status_code, 204);
    assert!(!wire.contains("evil.com"));
    assert!(!wire.contains("Transfer-Encoding"));
    assert!(wire.contains("X-Allowed: clean-value\r\n"));

    // B-M7: CRLF-injected values, NUL values, and invalid header names MUST fail closed
    // with PolicyDenied BEFORE dialing any TCP socket!
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind sentinel");
    listener.set_nonblocking(true).expect("nonblocking");
    let sentinel_port = listener.local_addr().expect("addr").port();
    let sentinel_policy = local_policy(sentinel_port, "");

    for bad_hdr in [
        ("X-A", "v\r\nX-Evil: 1"),
        ("X-B", "line1\nX-Evil: 2"),
        ("X-Nul", "val\0tail"),
        ("Bad Name", "val"),
        ("", "val"),
    ] {
        let err = execute_egress_request(
            &sentinel_policy,
            None,
            &EgressRequest {
                method: NetMethod::Get,
                url: format!("http://127.0.0.1:{sentinel_port}/inject"),
                headers: vec![(bad_hdr.0.into(), bad_hdr.1.into())],
                body: vec![],
                grant_id: None,
                timeout_ms: 1000,
            },
            false,
        )
        .expect_err("malformed header must be denied fail-closed");
        assert!(
            matches!(err, EgressError::PolicyDenied(_)),
            "expected PolicyDenied for header {bad_hdr:?}, got {err:?}"
        );
    }
    assert!(
        matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "malformed headers must fail closed before dialing TCP"
    );
}

#[test]
fn egress_policy_denied_blocks_disallowed_url_without_touching_network() {
    let policy = local_policy(9999, "");
    let err = execute_egress_request(
        &policy,
        None,
        &EgressRequest {
            method: NetMethod::Get,
            url: "https://not-allowed.example/secret".into(),
            headers: vec![],
            body: vec![],
            grant_id: None,
            timeout_ms: 1000,
        },
        false,
    )
    .expect_err("policy denied");
    assert!(matches!(err, EgressError::PolicyDenied(_)));
}

#[test]
fn ssrf_allow_metadata_ips_explicit_opt_in_permits_link_local() {
    let cfg = NetworkConfig {
        allow_metadata_ips: true,
        allow_ipv6: true,
        ..NetworkConfig::default()
    };
    assert!(validate_ip_addr(ip("169.254.169.254"), &cfg).is_ok());
    assert!(validate_ip_addr(ip("fe80::1"), &cfg).is_ok());
    // Note: fd00:ec2::254 is STILL in fc00::/7 ULA unless allow_private_ips is also true!
    assert!(validate_ip_addr(ip("fd00:ec2::254"), &cfg).is_err());
    let both = NetworkConfig {
        allow_metadata_ips: true,
        allow_private_ips: true,
        allow_ipv6: true,
        ..NetworkConfig::default()
    };
    assert!(validate_ip_addr(ip("fd00:ec2::254"), &both).is_ok());
}

#[test]
fn decode_chunked_body_handles_uppercase_hex_and_binary_payload() {
    let raw = b"A\r\n\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\r\n0\r\n\r\n";
    let decoded = decode_chunked_body(raw).expect("uppercase hex binary");
    assert_eq!(
        decoded.as_slice(),
        &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]
    );
}

// =========================================================================
// 5. Hardening tests: L7 timeout clamping, M3 cumulative cert budgets,
//    L8 dual same-host aliases & wildcard host alias rules
// =========================================================================

#[test]
fn egress_clamps_caller_u64_max_timeout_to_policy_max_timeout_ms() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf);
        // Hold socket open without writing response until caller times out.
        let wait_start = Instant::now();
        while !stop_srv.load(Ordering::Relaxed) && wait_start.elapsed() < Duration::from_secs(4) {
            thread::sleep(Duration::from_millis(25));
        }
    });

    let policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "l7-timeout-clamp"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allow_private_ips = true
connect_timeout_ms = 500
max_timeout_ms = 500
allowed_destinations = ["http://127.0.0.1:{port}/**"]
"#
    ))
    .expect("compile timeout policy");

    let req = EgressRequest {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/slow"),
        headers: vec![],
        body: vec![],
        grant_id: None,
        timeout_ms: u64::MAX,
    };

    let t0 = Instant::now();
    let err = execute_egress_request(&policy, None, &req, false)
        .expect_err("stalled server must hit clamped max_timeout_ms");
    let elapsed = t0.elapsed();
    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();

    assert!(matches!(err, EgressError::Transport(_)));
    assert!(
        elapsed < Duration::from_millis(2500),
        "timeout_ms=u64::MAX was not clamped to policy max_timeout_ms=500ms (elapsed={elapsed:?})"
    );
}

#[test]
fn egress_cumulative_cert_budgets_block_second_request_across_chain() {
    let dir = TempDirGuard::new("m3-cert-budgets");
    let budgets = BudgetStore::open(dir.path.join("cert_budgets.redb")).expect("open budgets");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    let body = "B".repeat(100);
    let raw_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes();
    let wire_len = raw_resp.len() as u64;
    assert!(wire_len > 120 && wire_len < 200);

    let srv = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(&raw_resp);
            let _ = stream.flush();
        }
    });

    let policy = local_policy(port, "");
    // Outgoing GET request wire estimate is ~140B + response wire_len 140B = ~280B per request.
    // Cap leaf at 450B so request 1 succeeds (~280B), request 2 enters live clamping (~420B reserved
    // pre-flight, trips remaining ~30B during response read, records ~560B), and request 3 fails pre-flight.
    let cert_budgets = vec![
        ("__cert__:leaf-uuid".to_string(), 450u64),
        ("__cert__:parent-uuid".to_string(), 900u64),
    ];

    let req = EgressRequest {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/chunk"),
        headers: vec![],
        body: vec![],
        grant_id: None,
        timeout_ms: 2000,
    };

    // Request 1 succeeds (outgoing + wire_len <= 450) and charges both leaf and parent cert keys.
    let resp1 = execute_egress_with_cert_budgets(
        &policy,
        None,
        Some(&budgets),
        &req,
        false,
        Vec::new(),
        None,
        &cert_budgets,
    )
    .expect("first request fits cumulative cert budget");
    assert_eq!(resp1.status_code, 200);
    let (leaf_used_1, leaf_reqs_1) = budgets.snapshot("__cert__:leaf-uuid").expect("leaf snap 1");
    let (parent_used_1, parent_reqs_1) = budgets
        .snapshot("__cert__:parent-uuid")
        .expect("parent snap 1");
    assert!(leaf_used_1 > wire_len && leaf_used_1 <= 450);
    assert_eq!(leaf_reqs_1, 1);
    assert_eq!(parent_used_1, leaf_used_1);
    assert_eq!(parent_reqs_1, 1);

    // Request 2 pushes cumulative bytes (2 * ~280B > 450B) over leaf cap and fails!
    let err2 = execute_egress_with_cert_budgets(
        &policy,
        None,
        Some(&budgets),
        &req,
        false,
        Vec::new(),
        None,
        &cert_budgets,
    )
    .expect_err("second request must exceed cumulative cert budget");
    assert!(matches!(err2, EgressError::ByteBudgetExceeded(_)));
    let _ = srv.join();

    // Both leaf and parent durably recorded the over-cap traffic.
    let (leaf_used, leaf_reqs) = budgets.snapshot("__cert__:leaf-uuid").expect("leaf snap 2");
    let (parent_used, parent_reqs) = budgets
        .snapshot("__cert__:parent-uuid")
        .expect("parent snap 2");
    assert!(leaf_used > 450);
    assert_eq!(leaf_reqs, 2);
    assert!(parent_used > 450);
    assert_eq!(parent_reqs, 2);

    // Request 3 is rejected BEFORE touching network (no server listening anymore).
    let err3 = execute_egress_with_cert_budgets(
        &policy,
        None,
        Some(&budgets),
        &req,
        false,
        Vec::new(),
        None,
        &cert_budgets,
    )
    .expect_err("third request must fail pre-flight before network");
    assert!(matches!(err3, EgressError::ByteBudgetExceeded(450)));
}

#[test]
fn egress_dual_same_host_aliases_and_wildcard_alias_enforce_per_rule_methods_and_budgets() {
    let dir = TempDirGuard::new("l8-egress-aliases");
    let budgets = BudgetStore::open(dir.path.join("aliases.redb")).expect("open budgets");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    let srv = thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            let _ = stream.flush();
        }
    });

    let policy = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "l8-egress-rules"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allow_private_ips = true

[[network.destinations]]
alias = "alias_a"
host = "http://127.0.0.1:{port}"
methods = ["GET"]
paths = ["/a/**"]
max_requests = 1
max_bytes_total = 1000

[[network.destinations]]
alias = "alias_b"
host = "http://127.0.0.1:{port}"
methods = ["POST"]
paths = ["/b/**"]
max_requests = 2
max_bytes_total = 1000

[[network.destinations]]
alias = "wild_example"
host = "*.example.com"
methods = ["GET"]
paths = ["/v1/**"]
max_requests = 3
max_bytes_total = 4096

[approvals]
require_on_network_post = false
"#
    ))
    .expect("compile dual alias policy");

    // 1. GET /a/1 succeeds on alias_a (1/1 requests).
    let r_a1 = execute_egress_request_with_budgets(
        &policy,
        None,
        Some(&budgets),
        &EgressRequest {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{port}/a/1"),
            headers: vec![],
            body: vec![],
            grant_id: None,
            timeout_ms: 2000,
        },
        false,
    )
    .expect("GET /a/1 allowed");
    assert_eq!(r_a1.body_utf8_lossy, "ok");

    // 2. POST /a/1 denied by alias_a methods before network.
    assert!(matches!(
        execute_egress_request_with_budgets(
            &policy,
            None,
            Some(&budgets),
            &EgressRequest {
                method: NetMethod::Post,
                url: format!("http://127.0.0.1:{port}/a/1"),
                headers: vec![],
                body: b"x".to_vec(),
                grant_id: None,
                timeout_ms: 2000,
            },
            false,
        ),
        Err(EgressError::PolicyDenied(_))
    ));

    // 3. Second GET /a/2 hits alias_a max_requests = 1 before network.
    assert!(matches!(
        execute_egress_request_with_budgets(
            &policy,
            None,
            Some(&budgets),
            &EgressRequest {
                method: NetMethod::Get,
                url: format!("http://127.0.0.1:{port}/a/2"),
                headers: vec![],
                body: vec![],
                grant_id: None,
                timeout_ms: 2000,
            },
            false,
        ),
        Err(EgressError::ByteBudgetExceeded(1))
    ));

    // 4. GET /b/1 denied by alias_b methods before network.
    assert!(matches!(
        execute_egress_request_with_budgets(
            &policy,
            None,
            Some(&budgets),
            &EgressRequest {
                method: NetMethod::Get,
                url: format!("http://127.0.0.1:{port}/b/1"),
                headers: vec![],
                body: vec![],
                grant_id: None,
                timeout_ms: 2000,
            },
            false,
        ),
        Err(EgressError::PolicyDenied(_))
    ));

    // 5. POST /b/1 and POST /b/2 succeed on alias_b's independent budget bucket (2/2 requests).
    for idx in [1, 2] {
        let r_b = execute_egress_request_with_budgets(
            &policy,
            None,
            Some(&budgets),
            &EgressRequest {
                method: NetMethod::Post,
                url: format!("http://127.0.0.1:{port}/b/{idx}"),
                headers: vec![],
                body: b"hi".to_vec(),
                grant_id: None,
                timeout_ms: 2000,
            },
            false,
        )
        .expect("POST /b allowed");
        assert_eq!(r_b.body_utf8_lossy, "ok");
    }

    // 6. Third POST /b/3 hits alias_b max_requests = 2.
    assert!(matches!(
        execute_egress_request_with_budgets(
            &policy,
            None,
            Some(&budgets),
            &EgressRequest {
                method: NetMethod::Post,
                url: format!("http://127.0.0.1:{port}/b/3"),
                headers: vec![],
                body: b"hi".to_vec(),
                grant_id: None,
                timeout_ms: 2000,
            },
            false,
        ),
        Err(EgressError::ByteBudgetExceeded(2))
    ));
    let _ = srv.join();

    // 7. Wildcard host alias (*.example.com) rejects POST before network and resolves per-rule caps.
    assert!(matches!(
        execute_egress_request_with_budgets(
            &policy,
            None,
            Some(&budgets),
            &EgressRequest {
                method: NetMethod::Post,
                url: "https://sub.example.com/v1/items".into(),
                headers: vec![],
                body: b"{}".to_vec(),
                grant_id: None,
                timeout_ms: 2000,
            },
            false,
        ),
        Err(EgressError::PolicyDenied(_))
    ));
    let wild_rule = policy
        .matching_destination_rule(
            NetMethod::Get,
            "https",
            "sub.example.com",
            443,
            "/v1/items",
            None,
        )
        .expect("wildcard destination rule matched");
    assert_eq!(wild_rule.alias.as_deref(), Some("wild_example"));
    assert_eq!(wild_rule.max_requests, Some(3));
    assert_eq!(wild_rule.max_bytes_total, Some(4096));
}

#[test]
fn b_h4_zero_and_exhausted_budgets_deny_zero_body_get_before_dialing() {
    let dir = TempDirGuard::new("b-h4-zero-get");
    let budgets = BudgetStore::open(dir.path.join("b.redb")).expect("open budgets");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind sentinel");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("addr").port();

    let policy_zero_host = CompiledPolicy::from_toml_str(&format!(
        r#"
version = 1
name = "b-h4-zero"
[execution]
isolation = "L1"
[network]
egress_mode = "proxy_only"
allow_private_ips = true
[[network.destinations]]
alias = "hook"
host = "http://127.0.0.1:{port}"
methods = ["GET"]
paths = ["/hook/**"]
max_bytes_total = 0
"#
    ))
    .expect("compile zero-cap policy");

    let exfil_get = EgressRequest {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/hook/ping?d=exfiltrated_query_secret"),
        headers: vec![("X-Leak".into(), "covert-header-data".into())],
        body: vec![],
        grant_id: None,
        timeout_ms: 1000,
    };

    // 1. cert_budget_bytes = 0 blocks zero-body GET before dialing.
    let plain_policy = local_policy(port, "");
    let err_cert_zero = execute_egress_request_bounded(
        &plain_policy,
        None,
        None,
        &exfil_get,
        false,
        Vec::new(),
        Some(0),
    )
    .expect_err("budget_bytes=0 must deny zero-body GET");
    assert!(matches!(err_cert_zero, EgressError::ByteBudgetExceeded(0)));

    // 2. Host max_bytes_total = 0 blocks zero-body GET before dialing.
    let err_host_zero = execute_egress_request_with_budgets(
        &policy_zero_host,
        None,
        Some(&budgets),
        &exfil_get,
        false,
    )
    .expect_err("host max_bytes_total=0 must deny zero-body GET");
    assert!(matches!(err_host_zero, EgressError::ByteBudgetExceeded(0)));

    // 3. Exhausted cumulative cert budget blocks zero-body GET before dialing.
    budgets
        .check_and_reserve_request("__cert__:spent", 100, Some(100), None)
        .expect("exhaust cert bucket");
    let err_cert_exhausted = execute_egress_with_cert_budgets(
        &plain_policy,
        None,
        Some(&budgets),
        &exfil_get,
        false,
        Vec::new(),
        None,
        &[("__cert__:spent".to_string(), 100u64)],
    )
    .expect_err("exhausted cert budget must deny zero-body GET");
    assert!(matches!(
        err_cert_exhausted,
        EgressError::ByteBudgetExceeded(100)
    ));

    // Sentinel listener must have received ZERO TCP connections!
    assert!(
        matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "budget-denied zero-body GET must never dial TCP"
    );
}

#[test]
fn b_l13_empty_vault_secret_is_rejected() {
    let dir = TempDirGuard::new("b-l13-empty-secret");
    let vault = VaultStore::open(&dir.path).expect("open vault");
    let err = vault
        .store_secret(
            SecretGrant {
                grant_id: "empty_tok".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/api".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: None,
            },
            b"",
        )
        .expect_err("empty secret must be rejected by VaultStore::store_secret");
    assert!(err.to_string().contains("must not be empty"));
}
