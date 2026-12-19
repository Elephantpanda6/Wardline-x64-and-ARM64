#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use wardline_core::NetMethod;
use wardline_egress::{
    decode_chunked_body, start_egress_proxy, BudgetStore, EgressClient, EgressError, EgressRequest,
    ProxyConfig, SseEvent, SseParser, StreamScrubber, GLOBAL_BUDGET_KEY,
};
use wardline_policy::CompiledPolicy;
use wardline_vault::{SecretGrant, VaultStore};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-proxy-e2e-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn send_raw_http(addr: SocketAddr, raw_req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");
    stream.write_all(raw_req).expect("write request");
    stream.flush().expect("flush request");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read proxy response");
    String::from_utf8_lossy(&resp).into_owned()
}

fn http_status_code(raw_resp: &str) -> u16 {
    raw_resp
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0)
}

fn read_full_http_request(conn: &mut TcpStream) -> String {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    loop {
        let n = conn.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let end = pos + 4;
                header_end = Some(end);
                let head_str = String::from_utf8_lossy(&buf[..pos]);
                for line in head_str.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if buf.len() >= end + content_len {
                break;
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

// =========================================================================
// 1. StreamScrubber unit & cross-chunk boundary tests
// =========================================================================

#[test]
fn stream_scrubber_catches_secrets_split_across_1_byte_3_byte_and_arbitrary_boundaries() {
    let secret_a = b"sk_live_WardlineAlpha987654321";
    let secret_b = b"ghp_BetaTokenXYZ";
    let input = format!(
        "start {} middle {} and again {} end",
        std::str::from_utf8(secret_a).expect("utf8"),
        std::str::from_utf8(secret_b).expect("utf8"),
        std::str::from_utf8(secret_a).expect("utf8"),
    );

    for chunk_size in [1usize, 2, 3, 5, 7, 13, 64] {
        let mut scrubber = StreamScrubber::new([secret_a.as_slice(), secret_b.as_slice()]);
        let mut out = Vec::new();
        for piece in input.as_bytes().chunks(chunk_size) {
            out.extend_from_slice(&scrubber.push(piece));
        }
        let (tail, hits) = scrubber.finish_with_hits();
        out.extend_from_slice(&tail);
        let text = String::from_utf8(out).expect("valid utf8 output");
        assert_eq!(
            text,
            "start [WARDLINE_REDACTED] middle [WARDLINE_REDACTED] and again [WARDLINE_REDACTED] end",
            "failed for chunk_size={chunk_size}"
        );
        assert_eq!(hits, 3, "unexpected hit count for chunk_size={chunk_size}");
        assert!(!text.contains("WardlineAlpha"));
        assert!(!text.contains("BetaToken"));
    }

    // Overlapping secrets must merge cleanly with zero tail leakage even across 1-byte chunks.
    let mut overlap = StreamScrubber::new([b"SECRET_OVERLAP".as_slice(), b"OVERLAP_TAIL_777"]);
    let mut out = Vec::new();
    for ch in b"pre SECRET_OVERLAP_TAIL_777 post".chunks(3) {
        out.extend_from_slice(&overlap.push(ch));
    }
    out.extend_from_slice(&overlap.flush());
    assert_eq!(overlap.scrubbed_hits(), 1);
    let tail = overlap.finish();
    assert!(tail.is_empty());
    let text = String::from_utf8(out).expect("utf8");
    assert_eq!(text, "pre [WARDLINE_REDACTED] post");
}

// =========================================================================
// 2. SseParser RFC/WHATWG compliance & DoS bounds tests
// =========================================================================

#[test]
fn sse_parser_handles_multievent_multiline_crlf_comments_retry_id_and_oversized_lines() {
    let raw_stream = concat!(
        "\u{FEFF}",
        ": initial keepalive comment\r\n",
        "event: delta\r\n",
        "id: evt-1\r\n",
        "retry: 2500\r\n",
        "data: line one\r\n",
        "data: line two\r\n",
        "\r\n",
        ": another comment\n",
        "id: evt-2\n",
        "data: second payload\n",
        "\n",
        "data: bare-cr-payload\r",
        "\r",
        "data: trailing-no-blank"
    );

    // Feed 1 byte at a time to exercise CRLF and UTF-8 boundary handling.
    let mut parser = SseParser::new();
    let mut events = Vec::new();
    for b in raw_stream.as_bytes() {
        events.extend(parser.feed(&[*b]));
    }
    if let Some(last) = parser.finish() {
        events.push(last);
    }

    assert_eq!(parser.overflow_error(), None);
    assert_eq!(parser.last_event_id(), Some("evt-2"));
    assert_eq!(events.len(), 4);
    assert_eq!(
        events[0],
        SseEvent {
            event: Some("delta".into()),
            data: "line one\nline two".into(),
            id: Some("evt-1".into()),
            retry_ms: Some(2500),
        }
    );
    assert_eq!(
        events[1],
        SseEvent {
            event: None,
            data: "second payload".into(),
            id: Some("evt-2".into()),
            retry_ms: None,
        }
    );
    assert_eq!(
        events[2],
        SseEvent {
            event: None,
            data: "bare-cr-payload".into(),
            id: None,
            retry_ms: None,
        }
    );
    assert_eq!(
        events[3],
        SseEvent {
            event: None,
            data: "trailing-no-blank".into(),
            id: None,
            retry_ms: None,
        }
    );

    // Oversized line must be rejected fail-closed.
    let mut bounded = SseParser::with_limits(32, 128);
    let oversized_line = format!("data: {}\n\n", "x".repeat(64));
    assert!(bounded.try_feed(oversized_line.as_bytes()).is_err());
    assert!(bounded.overflow_error().is_some());
    assert!(bounded.feed(b"data: after-overflow\n\n").is_empty());
    assert!(bounded.finish().is_none());

    // Oversized multi-line event must also be rejected fail-closed.
    let mut bounded_ev = SseParser::with_limits(64, 30);
    assert!(bounded_ev
        .try_feed(b"data: 12345678901234567890\ndata: 12345678901234567890\n\n")
        .is_err());
    assert!(bounded_ev.overflow_error().is_some());
}

// =========================================================================
// 3. EgressClient::execute_sse live chunked streaming + cross-chunk scrub
// =========================================================================

#[test]
fn egress_client_execute_sse_streams_chunked_events_live_and_scrubs_split_secret() {
    let dir = TempDirGuard::new("sse-live");
    let vault = Arc::new(VaultStore::open(&dir.path).expect("open vault"));
    let secret_str = "sk_sse_SplitAcrossChunkBoundary_42";
    vault
        .store_secret(
            SecretGrant {
                grant_id: "sse_tok".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/events".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: Some(unix_now() + 3600),
            },
            secret_str.as_bytes(),
        )
        .expect("store sse grant");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock sse server");
    let port = listener.local_addr().expect("local addr").port();

    let srv = thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept sse client");
        let wire_req = read_full_http_request(&mut conn);

        // Send headers with echoed secret, then 3 chunked SSE payloads with secret split across chunks 1 & 2.
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Echo-Secret: {secret_str}\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        conn.write_all(head.as_bytes()).expect("write sse head");
        conn.flush().expect("flush sse head");

        let chunks = [
            "event: token\nid: 1\ndata: hello sk_sse_SplitAcro",
            "ssChunkBoundary_42 world\n\n",
            "id: 2\ndata: clean second event\n\n",
            "event: done\ndata: [DONE]\n\n",
        ];
        for c in chunks {
            let frame = format!("{:x}\r\n{}\r\n", c.len(), c);
            conn.write_all(frame.as_bytes()).expect("write sse chunk");
            conn.flush().expect("flush sse chunk");
        }
        conn.write_all(b"0\r\n\r\n").expect("write final chunk");
        conn.flush().expect("flush final chunk");
        wire_req
    });

    let policy = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "sse-test"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["http://127.0.0.1:{port}/**"]

[credentials]
allowed_grants = ["sse_tok"]
"#
        ))
        .expect("compile sse policy"),
    );

    let client = EgressClient::new(policy, Some(vault), None).with_allow_loopback_for_tests(true);
    let req = EgressRequest {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/events/stream"),
        headers: vec![("Accept-Encoding".into(), "gzip".into())],
        body: Vec::new(),
        grant_id: Some("sse_tok".into()),
        timeout_ms: 5000,
    };

    let mut streamed: Vec<SseEvent> = Vec::new();
    let result = client
        .execute_sse(&req, &mut |ev| streamed.push(ev.clone()))
        .expect("execute_sse succeeds");
    let wire_req = srv.join().expect("join sse server");

    assert!(wire_req.contains("Accept: text/event-stream\r\n"));
    assert!(wire_req.contains("Accept-Encoding: identity\r\n"));
    assert!(wire_req.contains(&format!("Authorization: Bearer {secret_str}\r\n")));

    assert_eq!(result.status, 200);
    assert!(result.bytes_transferred > 0);
    assert_eq!(result.scrubbed_hits, 2);
    assert_eq!(result.events.len(), 3);
    assert_eq!(streamed, result.events);
    assert_eq!(result.events[0].event.as_deref(), Some("token"));
    assert_eq!(result.events[0].id.as_deref(), Some("1"));
    assert_eq!(result.events[0].data, "hello [WARDLINE_REDACTED] world");
    assert_eq!(result.events[1].data, "clean second event");
    assert_eq!(result.events[2].event.as_deref(), Some("done"));
    assert_eq!(result.events[2].data, "[DONE]");

    // Verify neither headers nor events leak any piece of the secret.
    assert!(result
        .headers
        .iter()
        .all(|(_, v)| !v.contains(secret_str) && !v.contains("SplitAcross")));
    assert!(result
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("x-echo-secret") && v == "[WARDLINE_REDACTED]"));
}

#[test]
fn egress_client_execute_sse_rejects_compressed_upstream_content_encoding() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind gzip mock");
    let port = listener.local_addr().expect("addr").port();
    let srv = thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("accept");
        let _ = read_full_http_request(&mut conn);
        let _ = conn.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nfake",
        );
    });

    let policy = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "sse-gzip-reject"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["http://127.0.0.1:{port}/**"]
"#
        ))
        .expect("compile policy"),
    );

    let client = EgressClient::new(policy, None, None).with_allow_loopback_for_tests(true);
    let req = EgressRequest {
        method: NetMethod::Get,
        url: format!("http://127.0.0.1:{port}/stream"),
        headers: vec![],
        body: vec![],
        grant_id: None,
        timeout_ms: 3000,
    };
    let err = client
        .execute_sse(&req, &mut |_| {})
        .expect_err("gzip SSE must be rejected fail-closed");
    assert!(matches!(err, EgressError::Transport(ref m) if m.contains("Content-Encoding")));
    let _ = srv.join();
}

// =========================================================================
// 4. Transparent Forward HTTP Proxy (auth, vault inject, scrub, SSRF deny)
// =========================================================================

#[test]
fn proxy_refuses_non_loopback_bind_without_auth_token() {
    let policy = Arc::new(
        CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "bind-guard"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
"#,
        )
        .expect("compile policy"),
    );
    let err = start_egress_proxy(
        policy,
        None,
        None,
        ProxyConfig {
            bind_addr: "0.0.0.0:0".to_string(),
            auth_token: None,
            ..ProxyConfig::default()
        },
    )
    .expect_err("non-loopback bind without auth_token must fail closed");
    assert!(matches!(err, EgressError::PolicyDenied(_)));
}

#[test]
fn proxy_forward_http_enforces_auth_injects_secret_scrubs_echo_and_denies_ssrf() {
    let dir = TempDirGuard::new("proxy-forward");
    let vault = Arc::new(VaultStore::open(&dir.path.join("vault")).expect("open vault"));
    let budgets = Arc::new(BudgetStore::open(dir.path.join("budgets.redb")).expect("open budgets"));
    let secret_str = "wl_secret_ForwardProxyVaultToken_777";
    vault
        .store_secret(
            SecretGrant {
                grant_id: "api_key".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/v1".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into(), "POST".into()],
                expires_at_unix: Some(unix_now() + 3600),
            },
            secret_str.as_bytes(),
        )
        .expect("store grant");

    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let up_port = upstream.local_addr().expect("upstream addr").port();

    // Expect 3 authorized requests to reach the upstream server.
    let srv = thread::spawn(move || {
        let mut seen_requests = Vec::new();
        for _ in 0..3 {
            let (mut conn, _) = upstream.accept().expect("accept proxied request");
            let wire = read_full_http_request(&mut conn);
            let body = format!("echoed={secret_str}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Upstream-Echo: {secret_str}\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            conn.write_all(resp.as_bytes())
                .expect("write upstream resp");
            conn.flush().expect("flush upstream resp");
            seen_requests.push(wire);
        }
        seen_requests
    });

    let policy = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "forward-proxy-test"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["http://127.0.0.1:{up_port}/**"]

[credentials]
allowed_grants = ["api_key"]

[approvals]
require_on_network_post = false
"#
        ))
        .expect("compile forward policy"),
    );

    let token = "proxy_secret_token_abc123";
    let proxy = start_egress_proxy(
        policy,
        Some(vault),
        Some(Arc::clone(&budgets)),
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            auth_token: Some(token.into()),
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start proxy");
    let proxy_addr = proxy.bind_addr();
    assert_eq!(proxy.auth_token(), Some(token));

    // 1. Missing auth -> 407 Proxy Authentication Required.
    let resp_no_auth = send_raw_http(
        proxy_addr,
        format!(
            "GET http://127.0.0.1:{up_port}/v1/data HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_no_auth), 407);

    // 2. Wrong Bearer token -> 407 Proxy Authentication Required.
    let resp_bad_auth = send_raw_http(
        proxy_addr,
        format!(
            "GET http://127.0.0.1:{up_port}/v1/data HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nProxy-Authorization: Bearer wrong_tok\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_bad_auth), 407);

    // 3. Valid Bearer auth + `Authorization: Bearer secret:api_key` placeholder -> 200 OK & scrubbed.
    let resp_bearer = send_raw_http(
        proxy_addr,
        format!(
            "GET http://127.0.0.1:{up_port}/v1/data HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nProxy-Authorization: Bearer {token}\r\nAuthorization: Bearer secret:api_key\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_bearer), 200);
    assert!(!resp_bearer.contains(secret_str));
    assert!(resp_bearer.contains("echoed=[WARDLINE_REDACTED]"));
    assert!(resp_bearer.contains("X-Upstream-Echo: [WARDLINE_REDACTED]"));

    // 4. Valid Basic `:token` auth + `X-Wardline-Grant: api_key` -> 200 OK & scrubbed.
    let basic_b64 = B64.encode(format!(":{token}"));
    let resp_basic = send_raw_http(
        proxy_addr,
        format!(
            "POST http://127.0.0.1:{up_port}/v1/submit HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nProxy-Authorization: Basic {basic_b64}\r\nX-Wardline-Grant: api_key\r\nContent-Length: 4\r\n\r\nping"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_basic), 200);
    assert!(!resp_basic.contains(secret_str));

    // 5. Valid `X-Wardline-Proxy-Token` header without grant -> 200 OK (still scrubs vault secrets!).
    let resp_hdr_tok = send_raw_http(
        proxy_addr,
        format!(
            "GET http://127.0.0.1:{up_port}/v1/public HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nX-Wardline-Proxy-Token: {token}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_hdr_tok), 200);
    assert!(!resp_hdr_tok.contains(secret_str));
    assert!(resp_hdr_tok.contains("[WARDLINE_REDACTED]"));

    // 6. Unlisted destination -> 403 Forbidden.
    let resp_unlisted = send_raw_http(
        proxy_addr,
        format!(
            "GET http://unlisted.example.test/secret HTTP/1.1\r\nHost: unlisted.example.test\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_unlisted), 403);

    // 7. SSRF metadata IP 169.254.169.254 -> 403 Forbidden.
    let resp_ssrf = send_raw_http(
        proxy_addr,
        format!(
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_ssrf), 403);

    let wire_reqs = srv.join().expect("join mock upstream");
    assert_eq!(wire_reqs.len(), 3);
    // Verify injected secret arrived on wire for requests 1 & 2, and proxy auth headers were stripped!
    assert!(wire_reqs[0].contains(&format!("Authorization: Bearer {secret_str}\r\n")));
    assert!(!wire_reqs[0].contains("secret:api_key"));
    assert!(!wire_reqs[0].contains(token));
    assert!(!wire_reqs[0]
        .to_ascii_lowercase()
        .contains("proxy-authorization"));

    assert!(wire_reqs[1].contains(&format!("Authorization: Bearer {secret_str}\r\n")));
    assert!(!wire_reqs[1]
        .to_ascii_lowercase()
        .contains("x-wardline-grant"));
    assert!(!wire_reqs[1].contains(token));
    assert!(wire_reqs[1].ends_with("ping"));

    assert!(!wire_reqs[2].contains(secret_str));
    assert!(!wire_reqs[2]
        .to_ascii_lowercase()
        .contains("x-wardline-proxy-token"));

    let stats = proxy.stats();
    assert_eq!(stats.requests_total, 7);
    assert_eq!(stats.requests_allowed, 3);
    assert_eq!(stats.requests_denied, 4);
    assert_eq!(stats.secrets_injected, 2);
    assert_eq!(stats.secrets_scrubbed, 6);
    assert!(stats.bytes_proxied > 0);

    let (used_bytes, used_reqs) = budgets.snapshot("127.0.0.1").expect("budget snapshot");
    assert!(used_bytes > 0);
    assert_eq!(used_reqs, 3);

    proxy.join();
}

// =========================================================================
// 5. Reverse-Proxy `/proxy/<alias>/...` Route (Buffered + Live SSE)
// =========================================================================

#[test]
fn proxy_reverse_alias_route_injects_secret_and_scrubs_buffered_and_sse() {
    let dir = TempDirGuard::new("proxy-reverse");
    let vault = Arc::new(VaultStore::open(&dir.path).expect("open vault"));
    let secret_str = "sk_alias_ReverseProxySecret_888";
    vault
        .store_secret(
            SecretGrant {
                grant_id: "llm_key".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/v1".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into(), "POST".into()],
                expires_at_unix: Some(unix_now() + 3600),
            },
            secret_str.as_bytes(),
        )
        .expect("store llm_key");

    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind alias mock");
    let up_port = upstream.local_addr().expect("addr").port();

    let srv = thread::spawn(move || {
        // Request 1: Buffered POST /v1/chat
        let (mut c1, _) = upstream.accept().expect("accept req 1");
        let w1 = read_full_http_request(&mut c1);
        let b1 = format!("{{\"reply\":\"ok\",\"leaked\":\"{secret_str}\"}}");
        let r1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            b1.len(),
            b1
        );
        c1.write_all(r1.as_bytes()).expect("write r1");
        c1.flush().expect("flush r1");
        drop(c1);

        // Request 2: Streaming SSE GET /v1/stream with secret split across chunks
        let (mut c2, _) = upstream.accept().expect("accept req 2");
        let w2 = read_full_http_request(&mut c2);
        c2.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .expect("write sse head");
        for part in [
            "data: part1 sk_alias_Reverse",
            "ProxySecret_888 end\n\n",
            "data: done\n\n",
        ] {
            let chunk = format!("{:x}\r\n{}\r\n", part.len(), part);
            c2.write_all(chunk.as_bytes()).expect("write sse chunk");
            c2.flush().expect("flush sse chunk");
        }
        c2.write_all(b"0\r\n\r\n").expect("write final sse chunk");
        c2.flush().expect("flush final sse chunk");
        (w1, w2)
    });

    let policy = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "reverse-alias-test"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"

[[network.destinations]]
alias = "local_llm"
host = "http://127.0.0.1:{up_port}"
methods = ["GET", "POST"]
paths = ["/v1/**"]
bind_grant = "llm_key"

[credentials]
allowed_grants = ["llm_key"]

[approvals]
require_on_network_post = false
"#
        ))
        .expect("compile alias policy"),
    );

    let proxy = start_egress_proxy(
        policy,
        Some(vault),
        None,
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start reverse proxy");
    let proxy_addr = proxy.bind_addr();

    // 1. Reverse-proxy buffered POST /proxy/local_llm/v1/chat (auto-injects bind_grant llm_key!).
    let resp_chat = send_raw_http(
        proxy_addr,
        b"POST /proxy/local_llm/v1/chat HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"msg\":\"hola\"}",
    );
    assert_eq!(http_status_code(&resp_chat), 200);
    assert!(!resp_chat.contains(secret_str));
    assert!(resp_chat.contains("\"leaked\":\"[WARDLINE_REDACTED]\""));

    // 2. Reverse-proxy streaming SSE GET /proxy/local_llm/v1/stream.
    let resp_sse = send_raw_http(
        proxy_addr,
        b"GET /proxy/local_llm/v1/stream HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n",
    );
    assert_eq!(http_status_code(&resp_sse), 200);
    assert!(!resp_sse.contains(secret_str));
    assert!(!resp_sse.contains("ReverseProxySecret"));
    let (sse_head, sse_raw_body) = resp_sse
        .split_once("\r\n\r\n")
        .expect("proxy SSE response has header/body separator");
    assert!(sse_head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked"));
    let decoded_sse = decode_chunked_body(sse_raw_body.as_bytes())
        .expect("proxy SSE chunked body must decode cleanly");
    let mut sse_parser = SseParser::new();
    let mut sse_events = sse_parser.feed(&decoded_sse);
    if let Some(ev) = sse_parser.finish() {
        sse_events.push(ev);
    }
    assert_eq!(sse_events.len(), 2);
    assert_eq!(sse_events[0].data, "part1 [WARDLINE_REDACTED] end");
    assert_eq!(sse_events[1].data, "done");

    // 3. Unknown alias -> 403 Forbidden.
    let resp_unknown = send_raw_http(
        proxy_addr,
        b"GET /proxy/no_such_alias/v1/chat HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(http_status_code(&resp_unknown), 403);

    // 4. Disallowed subpath on known alias -> 403 Forbidden.
    let resp_bad_path = send_raw_http(
        proxy_addr,
        b"GET /proxy/local_llm/admin/secret HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert_eq!(http_status_code(&resp_bad_path), 403);

    let (w1, w2) = srv.join().expect("join alias mock");
    assert!(w1.starts_with("POST /v1/chat HTTP/1.1\r\n"));
    assert!(w1.contains(&format!("Authorization: Bearer {secret_str}\r\n")));
    assert!(w2.starts_with("GET /v1/stream HTTP/1.1\r\n"));
    assert!(w2.contains(&format!("Authorization: Bearer {secret_str}\r\n")));

    let stats = proxy.stats();
    assert_eq!(stats.requests_total, 4);
    assert_eq!(stats.requests_allowed, 2);
    assert_eq!(stats.requests_denied, 2);
    assert_eq!(stats.secrets_injected, 2);
    assert_eq!(stats.secrets_scrubbed, 2);

    proxy.join();
}

// =========================================================================
// 6. HTTPS `CONNECT` Tunnel (SSRF denial, loopback relay, stats & budgets)
// =========================================================================

#[test]
fn proxy_connect_tunnel_blocks_ssrf_relays_loopback_and_tracks_stats() {
    let dir = TempDirGuard::new("proxy-connect");
    let budgets = Arc::new(BudgetStore::open(dir.path.join("budgets.redb")).expect("open budgets"));

    let echo_listener = TcpListener::bind("127.0.0.1:0").expect("bind echo server");
    let echo_port = echo_listener.local_addr().expect("echo addr").port();
    let echo_srv = thread::spawn(move || {
        let (mut conn, _) = echo_listener.accept().expect("accept tunnel");
        let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = [0u8; 1024];
        loop {
            match conn.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    conn.write_all(&buf[..n]).expect("echo write");
                    conn.flush().expect("echo flush");
                }
            }
        }
    });

    // Even if policy mistakenly listed 169.254.169.254, SSRF pinning MUST still block it!
    let policy = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "connect-tunnel-test"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = [
    "http://127.0.0.1:{echo_port}/**",
    "http://169.254.169.254/**",
    "https://10.0.0.1/**"
]
max_bytes_total = 1048576

[approvals]
require_on_network_post = false
"#
        ))
        .expect("compile connect policy"),
    );

    let proxy = start_egress_proxy(
        Arc::clone(&policy),
        None,
        Some(Arc::clone(&budgets)),
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            allow_connect_tunnel: true,
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start connect proxy");
    let proxy_addr = proxy.bind_addr();

    // 1. IMDS SSRF target denied fail-closed with 403!
    let resp_imds = send_raw_http(
        proxy_addr,
        b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n",
    );
    assert_eq!(http_status_code(&resp_imds), 403);

    // 2. RFC1918 private IP denied fail-closed with 403 even with allow_loopback_upstream_for_tests!
    let resp_rfc1918 = send_raw_http(
        proxy_addr,
        b"CONNECT 10.0.0.1:443 HTTP/1.1\r\nHost: 10.0.0.1:443\r\n\r\n",
    );
    assert_eq!(http_status_code(&resp_rfc1918), 403);

    // 3. Unlisted port on loopback denied with 403!
    let wrong_port = if echo_port == 65535 {
        65534
    } else {
        echo_port + 1
    };
    let resp_wrong_port = send_raw_http(
        proxy_addr,
        format!("CONNECT 127.0.0.1:{wrong_port} HTTP/1.1\r\nHost: 127.0.0.1:{wrong_port}\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_wrong_port), 403);

    // 4. Permitted loopback CONNECT tunnel relays bidirectional bytes cleanly!
    let mut tunnel = TcpStream::connect(proxy_addr).expect("connect for tunnel");
    tunnel
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    tunnel
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    let connect_req =
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n");
    tunnel
        .write_all(connect_req.as_bytes())
        .expect("send CONNECT");
    tunnel.flush().expect("flush CONNECT");

    let mut head_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") {
        let n = tunnel.read(&mut byte).expect("read CONNECT response");
        assert!(
            n > 0,
            "unexpected EOF waiting for 200 Connection Established"
        );
        head_buf.push(byte[0]);
    }
    let head_str = String::from_utf8_lossy(&head_buf);
    assert!(
        head_str.starts_with("HTTP/1.1 200"),
        "expected 200 Connection Established, got: {head_str}"
    );

    let payload = b"wardline-bidirectional-tunnel-check-2026";
    tunnel.write_all(payload).expect("send tunnel payload");
    tunnel.flush().expect("flush tunnel payload");
    tunnel
        .shutdown(Shutdown::Write)
        .expect("half-close tunnel write");

    let mut echoed = Vec::new();
    tunnel.read_to_end(&mut echoed).expect("read echoed bytes");
    assert_eq!(echoed.as_slice(), payload);

    echo_srv.join().expect("join echo server");

    let stats = proxy.stats();
    assert_eq!(stats.requests_total, 4);
    assert_eq!(stats.requests_allowed, 1);
    assert_eq!(stats.requests_denied, 3);
    assert_eq!(stats.tunnels_opened, 1);
    assert_eq!(stats.bytes_proxied, (payload.len() as u64) * 2);

    proxy.join();

    // Verify durable global budget recorded tunnel bytes too.
    let (global_bytes, global_reqs) = budgets
        .snapshot(GLOBAL_BUDGET_KEY)
        .expect("global budget snapshot");
    assert!(global_bytes >= (payload.len() as u64) * 2);
    assert_eq!(global_reqs, 1);

    // 5. Verify allow_connect_tunnel = false denies even allowlisted CONNECT targets.
    let no_tunnel_proxy = start_egress_proxy(
        policy,
        None,
        None,
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            allow_connect_tunnel: false,
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start no-tunnel proxy");
    let resp_disabled = send_raw_http(
        no_tunnel_proxy.bind_addr(),
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_disabled), 403);
    no_tunnel_proxy.join();
}

// =========================================================================
// 7. Adversarial Security Regression Tests (Findings 1-8)
// =========================================================================

#[test]
fn adversarial_upstream_echoing_secret_in_framing_headers_and_chunk_size_never_leaks_in_502() {
    let dir = TempDirGuard::new("no-secret-reflect");
    let vault = Arc::new(VaultStore::open(&dir.path).expect("open vault"));
    let secret_str = "sk_vault_NoReflectSecret_919191";
    vault
        .store_secret(
            SecretGrant {
                grant_id: "leak_tok".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/v1".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: Some(unix_now() + 3600),
            },
            secret_str.as_bytes(),
        )
        .expect("store grant");

    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind adversarial upstream");
    let up_port = upstream.local_addr().expect("addr").port();
    let payloads = vec![
        format!("HTTP/1.1 200 OK\r\nContent-Length: {secret_str}\r\n\r\n"),
        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {secret_str}\r\n\r\n"),
        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{secret_str}\r\n0\r\n\r\n"),
    ];

    let srv = thread::spawn(move || {
        for raw_resp in payloads {
            let (mut conn, _) = upstream.accept().expect("accept adversarial req");
            let _ = read_full_http_request(&mut conn);
            let _ = conn.write_all(raw_resp.as_bytes());
            let _ = conn.flush();
        }
    });

    let policy = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "no-reflect-test"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["http://127.0.0.1:{up_port}/**"]

[credentials]
allowed_grants = ["leak_tok"]

[approvals]
require_on_network_post = false
"#
        ))
        .expect("compile policy"),
    );

    let proxy = start_egress_proxy(
        policy,
        Some(vault),
        None,
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start proxy");
    let proxy_addr = proxy.bind_addr();

    for idx in 0..3 {
        let resp = send_raw_http(
            proxy_addr,
            format!(
                "GET http://127.0.0.1:{up_port}/v1/case{idx} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nX-Wardline-Grant: leak_tok\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            http_status_code(&resp),
            502,
            "case {idx} expected 502 Bad Gateway, got: {resp}"
        );
        assert!(
            !resp.contains(secret_str) && !resp.contains("NoReflectSecret"),
            "case {idx} leaked vault secret in 502 error body: {resp}"
        );
    }

    srv.join().expect("join adversarial server");
    proxy.join();
}

#[test]
fn connect_tunnel_enforces_approval_path_method_and_rejects_content_length_with_400() {
    let sentinel = TcpListener::bind("127.0.0.1:0").expect("bind sentinel");
    sentinel.set_nonblocking(true).expect("nonblocking");
    let port = sentinel.local_addr().expect("addr").port();

    // 1. Default policy (`require_on_network_post = true`) -> CONNECT denied 403.
    let policy_req_post = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "connect-req-post"
[execution]
isolation = "L1"
[network]
egress_mode = "proxy_only"
allowed_destinations = ["http://127.0.0.1:{port}/**"]
"#
        ))
        .expect("compile"),
    );
    let p1 = start_egress_proxy(
        policy_req_post,
        None,
        None,
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            allow_connect_tunnel: true,
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start p1");
    let r1 = send_raw_http(
        p1.bind_addr(),
        format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
    );
    assert_eq!(http_status_code(&r1), 403);
    assert!(r1.contains("CONNECT tunnel denied"));
    p1.join();

    // 2. Narrowed path rule (`/api/**`) -> CONNECT denied 403.
    let policy_narrow_path = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "connect-narrow-path"
[execution]
isolation = "L1"
[network]
egress_mode = "proxy_only"
allowed_destinations = ["http://127.0.0.1:{port}/api/**"]
[approvals]
require_on_network_post = false
"#
        ))
        .expect("compile"),
    );
    let p2 = start_egress_proxy(
        policy_narrow_path,
        None,
        None,
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            allow_connect_tunnel: true,
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start p2");
    let r2 = send_raw_http(
        p2.bind_addr(),
        format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
    );
    assert_eq!(http_status_code(&r2), 403);
    p2.join();

    // 3. Restricted method alias (`GET` only) -> CONNECT denied 403.
    let policy_narrow_method = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "connect-narrow-method"
[execution]
isolation = "L1"
[network]
egress_mode = "proxy_only"
[[network.destinations]]
alias = "ro_local"
host = "http://127.0.0.1:{port}"
methods = ["GET"]
[approvals]
require_on_network_post = false
"#
        ))
        .expect("compile"),
    );
    let p3 = start_egress_proxy(
        policy_narrow_method,
        None,
        None,
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            allow_connect_tunnel: true,
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start p3");
    let r3 = send_raw_http(
        p3.bind_addr(),
        format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
    );
    assert_eq!(http_status_code(&r3), 403);
    p3.join();

    // 4. Matching `approvals.require_for` HTTP rule -> CONNECT denied 403.
    let policy_req_for = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "connect-req-for"
[execution]
isolation = "L1"
[network]
egress_mode = "proxy_only"
allowed_destinations = ["http://127.0.0.1:{port}/**"]
[approvals]
require_on_network_post = false
[[approvals.require_for]]
action = "http"
hosts = ["127.0.0.1"]
"#
        ))
        .expect("compile"),
    );
    let p4 = start_egress_proxy(
        policy_req_for,
        None,
        None,
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            allow_connect_tunnel: true,
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start p4");
    let r4 = send_raw_http(
        p4.bind_addr(),
        format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes(),
    );
    assert_eq!(http_status_code(&r4), 403);
    p4.join();

    // 5. CONNECT with Content-Length or Transfer-Encoding -> rejected with 400 Bad Request!
    let policy_open = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "connect-open"
[execution]
isolation = "L1"
[network]
egress_mode = "proxy_only"
allowed_destinations = ["http://127.0.0.1:{port}/**"]
[approvals]
require_on_network_post = false
"#
        ))
        .expect("compile"),
    );
    let p5 = start_egress_proxy(
        policy_open,
        None,
        None,
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            allow_connect_tunnel: true,
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start p5");
    let r_cl = send_raw_http(
        p5.bind_addr(),
        format!(
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\n\r\nhello"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&r_cl), 400);
    let r_te = send_raw_http(
        p5.bind_addr(),
        format!(
            "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&r_te), 400);
    p5.join();

    assert!(
        matches!(sentinel.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "denied/rejected CONNECT requests must never dial upstream"
    );
}

#[test]
fn vault_secret_and_grant_with_crlf_rejected_fail_closed() {
    let dir = TempDirGuard::new("vault-crlf");
    let vault = Arc::new(VaultStore::open(&dir.path).expect("open vault"));
    vault
        .store_secret(
            SecretGrant {
                grant_id: "crlf_secret".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/v1".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: Some(unix_now() + 3600),
            },
            b"tok_part1\r\nX-Injected: evil",
        )
        .expect("store crlf secret");
    vault
        .store_secret(
            SecretGrant {
                grant_id: "crlf_prefix".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/v1".into(),
                header_name: "Authorization".into(),
                value_prefix: "Bearer \nX-Evil: 1".into(),
                methods: vec!["GET".into()],
                expires_at_unix: Some(unix_now() + 3600),
            },
            b"clean_secret_val",
        )
        .expect("store crlf prefix");
    vault
        .store_secret(
            SecretGrant {
                grant_id: "bad_hdr_name".into(),
                host_pattern: "127.0.0.1".into(),
                path_prefix: "/v1".into(),
                header_name: "Bad Header".into(),
                value_prefix: "Bearer ".into(),
                methods: vec!["GET".into()],
                expires_at_unix: Some(unix_now() + 3600),
            },
            b"clean_secret_val",
        )
        .expect("store bad header name");

    let sentinel = TcpListener::bind("127.0.0.1:0").expect("bind sentinel");
    sentinel.set_nonblocking(true).expect("nonblocking");
    let port = sentinel.local_addr().expect("addr").port();

    let policy = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "vault-crlf-guard"
[execution]
isolation = "L1"
[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{port}/**"]
[credentials]
allowed_grants = ["crlf_secret", "crlf_prefix", "bad_hdr_name"]
"#
        ))
        .expect("compile policy"),
    );

    let client = EgressClient::new(policy, Some(vault), None);
    for gid in ["crlf_secret", "crlf_prefix", "bad_hdr_name"] {
        let err = client
            .execute(&EgressRequest {
                method: NetMethod::Get,
                url: format!("http://127.0.0.1:{port}/v1/check"),
                headers: vec![],
                body: vec![],
                grant_id: Some(gid.into()),
                timeout_ms: 2000,
            })
            .expect_err("CRLF/invalid vault grant must fail closed");
        assert!(
            matches!(err, EgressError::CredentialError(_)),
            "expected CredentialError for {gid}, got {err:?}"
        );
        let msg = err.to_string();
        assert!(!msg.contains("X-Injected") && !msg.contains("tok_part1"));
    }

    assert!(
        matches!(sentinel.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "rejected vault CRLF grant must fail closed before dialing TCP"
    );
}

#[test]
fn stream_scrubber_self_overlapping_256kib_runs_in_linear_time_with_zero_leakage() {
    let mut payload = Vec::with_capacity(256 * 1024 + 16);
    payload.extend_from_slice(b"prefix:");
    payload.resize(payload.len() + 256 * 1024, b'A');
    payload.extend_from_slice(b":suffix");

    let t0 = Instant::now();
    let mut scrubber = StreamScrubber::new([b"AAAA".as_slice()]);
    let mut out = Vec::new();
    for chunk in payload.chunks(1024) {
        out.extend_from_slice(&scrubber.push(chunk));
    }
    let (tail, hits) = scrubber.finish_with_hits();
    out.extend_from_slice(&tail);
    let elapsed = t0.elapsed();

    let text = String::from_utf8(out).expect("utf8 output");
    assert_eq!(text, "prefix:[WARDLINE_REDACTED]:suffix");
    assert_eq!(hits, 1);
    assert!(
        elapsed < Duration::from_secs(2),
        "self-overlapping 256 KiB scrub took too long ({elapsed:?}), expected O(N)"
    );

    // Adjacent non-overlapping occurrences streamed 1 byte at a time emit distinct markers cleanly.
    let mut adj = StreamScrubber::new([b"ABCD".as_slice()]);
    let mut adj_out = Vec::new();
    for b in b"xABCDABCDy" {
        adj_out.extend_from_slice(&adj.push(&[*b]));
    }
    let (adj_tail, adj_hits) = adj.finish_with_hits();
    adj_out.extend_from_slice(&adj_tail);
    assert_eq!(
        String::from_utf8(adj_out).expect("utf8"),
        "x[WARDLINE_REDACTED][WARDLINE_REDACTED]y"
    );
    assert_eq!(adj_hits, 2);
}

#[test]
fn truncated_upstream_content_length_and_response_hop_headers_enforced() {
    let upstream = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let up_port = upstream.local_addr().expect("addr").port();

    let srv = thread::spawn(move || {
        // 1 & 2: Truncated Content-Length response (declares 50 bytes, sends 5 then closes).
        for _ in 0..2 {
            let (mut conn, _) = upstream.accept().expect("accept truncated req");
            let _ = read_full_http_request(&mut conn);
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort");
            let _ = conn.flush();
        }
        // 3: Custom header nominated in Connection: must be stripped by proxy.
        let (mut c3, _) = upstream.accept().expect("accept hop req");
        let _ = read_full_http_request(&mut c3);
        let _ = c3.write_all(
            b"HTTP/1.1 200 OK\r\nConnection: X-Custom-Hop\r\nX-Custom-Hop: strip-me\r\nX-Safe: keep\r\nContent-Length: 2\r\n\r\nok",
        );
        let _ = c3.flush();
        // 4: 204 No Content must omit Content-Length header in proxied response.
        let (mut c4, _) = upstream.accept().expect("accept 204 req");
        let _ = read_full_http_request(&mut c4);
        let _ = c4.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
        let _ = c4.flush();
    });

    let policy = Arc::new(
        CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "framing-hardening"
[execution]
isolation = "L1"
[network]
egress_mode = "proxy_only"
allowed_destinations = ["http://127.0.0.1:{up_port}/**"]
[approvals]
require_on_network_post = false
"#
        ))
        .expect("compile policy"),
    );

    // Verify ProxyConfig Debug redacts auth_token (Finding 8).
    let debug_cfg = format!(
        "{:?}",
        ProxyConfig {
            auth_token: Some("top_secret_proxy_token_42".into()),
            ..ProxyConfig::default()
        }
    );
    assert!(!debug_cfg.contains("top_secret_proxy_token_42"));
    assert!(debug_cfg.contains("[REDACTED]"));

    let proxy = start_egress_proxy(
        Arc::clone(&policy),
        None,
        None,
        ProxyConfig {
            bind_addr: "127.0.0.1:0".into(),
            allow_loopback_upstream_for_tests: true,
            ..ProxyConfig::default()
        },
    )
    .expect("start proxy");

    // 1. Proxy rejects truncated Content-Length response with 502 (never 200 OK).
    let resp_trunc = send_raw_http(
        proxy.bind_addr(),
        format!(
            "GET http://127.0.0.1:{up_port}/trunc HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_trunc), 502);

    // 2. Direct EgressClient also rejects truncated Content-Length response fail-closed.
    let client = EgressClient::new(policy, None, None).with_allow_loopback_for_tests(true);
    let err = client
        .execute(&EgressRequest {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{up_port}/trunc2"),
            headers: vec![],
            body: vec![],
            grant_id: None,
            timeout_ms: 3000,
        })
        .expect_err("truncated Content-Length must fail closed");
    assert!(matches!(err, EgressError::Transport(_)));

    // 3. Connection-nominated custom header is stripped while safe headers pass through.
    let resp_hop = send_raw_http(
        proxy.bind_addr(),
        format!("GET http://127.0.0.1:{up_port}/hop HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_hop), 200);
    assert!(!resp_hop.to_ascii_lowercase().contains("x-custom-hop"));
    assert!(resp_hop.contains("X-Safe: keep\r\n"));

    // 4. 204 No Content omits Content-Length.
    let resp_204 = send_raw_http(
        proxy.bind_addr(),
        format!(
            "GET http://127.0.0.1:{up_port}/empty HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n"
        )
        .as_bytes(),
    );
    assert_eq!(http_status_code(&resp_204), 204);
    assert!(!resp_204.to_ascii_lowercase().contains("content-length"));

    srv.join().expect("join mock upstream");
    proxy.join();
}
