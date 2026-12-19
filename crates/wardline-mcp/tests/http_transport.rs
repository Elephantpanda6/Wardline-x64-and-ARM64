#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use wardline_guard::protocol::{GuardRequest, GuardResponse};
use wardline_mcp::http::{
    parse_http_request_slice, start_mcp_http_server, McpHttpConfig, MCP_HTTP_PROTOCOL_VERSION,
};
use wardline_mcp::{GuardTransport, McpServer};

struct MockGuardTransport {
    replies: VecDeque<GuardResponse>,
}

impl MockGuardTransport {
    fn new(replies: Vec<GuardResponse>) -> Self {
        Self {
            replies: VecDeque::from(replies),
        }
    }
}

impl GuardTransport for MockGuardTransport {
    fn send(&mut self, _req: GuardRequest) -> Result<GuardResponse, String> {
        Ok(self
            .replies
            .pop_front()
            .unwrap_or_else(|| GuardResponse::Ok {
                payload: json!({ "ok": true }),
            }))
    }
}

struct HttpReply {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpReply {
    let mut stream = TcpStream::connect(addr).expect("connect to MCP HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");

    let mut wire = Vec::new();
    write!(wire, "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n").unwrap();
    let mut has_cl = false;
    let mut has_te = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        }
        if k.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
        }
        write!(wire, "{k}: {v}\r\n").unwrap();
    }
    if !body.is_empty() && !has_cl && !has_te {
        write!(wire, "Content-Length: {}\r\n", body.len()).unwrap();
    }
    write!(wire, "Connection: close\r\n\r\n").unwrap();
    wire.extend_from_slice(body);

    stream.write_all(&wire).expect("write HTTP request");
    stream.flush().expect("flush HTTP request");

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                ) && !raw.is_empty() =>
            {
                break;
            }
            Err(e) => panic!("HTTP response read error: {e}"),
        }
    }

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header terminator");
    let header_str = std::str::from_utf8(&raw[..split_pos]).expect("UTF-8 HTTP headers");
    let body_str = String::from_utf8(raw[split_pos + 4..].to_vec()).expect("UTF-8 HTTP body");

    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric status code");

    let mut parsed_headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            parsed_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    HttpReply {
        status,
        headers: parsed_headers,
        body: body_str,
    }
}

fn spawn_test_server(
    cfg: McpHttpConfig,
    replies: Vec<GuardResponse>,
) -> wardline_mcp::McpHttpHandle {
    let server = Arc::new(Mutex::new(McpServer::new(MockGuardTransport::new(replies))));
    start_mcp_http_server(server, cfg).expect("start MCP HTTP server")
}

#[test]
fn non_loopback_bind_without_explicit_token_fails_closed() {
    let server = Arc::new(Mutex::new(McpServer::new(MockGuardTransport::new(vec![]))));
    let cfg = McpHttpConfig {
        bind_addr: "0.0.0.0:0".to_string(),
        auth_token: None,
        ..McpHttpConfig::default()
    };
    let err = start_mcp_http_server(server, cfg)
        .err()
        .expect("non-loopback bind without auth_token must fail closed");
    assert!(err.contains("non-loopback"));
}

#[test]
fn healthz_auth_origin_and_oversized_payload_guards() {
    let cfg = McpHttpConfig {
        max_body_bytes: 256,
        ..McpHttpConfig::default()
    };
    let handle = spawn_test_server(cfg, vec![]);
    let addr = handle.bind_addr();
    let token = handle.auth_token().to_string();
    assert_eq!(
        token.len(),
        64,
        "auto-generated token should be 32-byte hex"
    );

    // 1. /healthz works without Bearer auth and never leaks the token.
    let health = send_http(addr, "GET", "/healthz", &[], b"");
    assert_eq!(health.status, 200);
    let health_json: Value = serde_json::from_str(&health.body).expect("health JSON");
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["protocol"], MCP_HTTP_PROTOCOL_VERSION);
    assert!(!health.body.contains(&token));

    // 2. Unauthorized POST /mcp -> 401.
    let init_body = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let unauth = send_http(addr, "POST", "/mcp", &[], init_body);
    assert_eq!(unauth.status, 401);
    assert!(unauth.headers.contains_key("www-authenticate"));

    let bad_tok = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", "Bearer deadbeef")],
        init_body,
    );
    assert_eq!(bad_tok.status, 401);

    // 3. Cross-origin Origin header -> 403 Forbidden (anti-DNS-rebinding).
    let auth_hdr = format!("Bearer {token}");
    for evil_origin in [
        "https://evil.example",
        "http://localhost.evil.example",
        "null",
    ] {
        let evil = send_http(
            addr,
            "POST",
            "/mcp",
            &[("Authorization", &auth_hdr), ("Origin", evil_origin)],
            init_body,
        );
        assert_eq!(
            evil.status, 403,
            "expected 403 for disallowed origin '{evil_origin}'"
        );
    }

    // Allowed loopback origin with port succeeds.
    let ok_origin = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Origin", "http://localhost:3000"),
        ],
        init_body,
    );
    assert_eq!(ok_origin.status, 200);

    // 4. Oversized payload (> max_body_bytes = 256) -> 413 Payload Too Large.
    let big_body = vec![b'a'; 512];
    let too_big = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_hdr)],
        &big_body,
    );
    assert_eq!(too_big.status, 413);

    // Oversized chunked payload also returns 413.
    let chunked_big = format!("200\r\n{}\r\n0\r\n\r\n", "b".repeat(512));
    let too_big_chunked = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Transfer-Encoding", "chunked"),
        ],
        chunked_big.as_bytes(),
    );
    assert_eq!(too_big_chunked.status, 413);

    handle.shutdown();
    handle.join();
}

#[test]
fn streamable_http_session_lifecycle_json_sse_notifications_batch_and_delete() {
    let handle = spawn_test_server(
        McpHttpConfig::default(),
        vec![GuardResponse::Ok {
            payload: json!({ "policy_name": "http-test-policy" }),
        }],
    );
    let addr = handle.bind_addr();
    let auth_hdr = format!("Bearer {}", handle.auth_token());

    // 1. initialize mints Mcp-Session-Id and returns MCP-Protocol-Version: 2025-03-26.
    let init_req = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#;
    let init_resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ],
        init_req,
    );
    assert_eq!(init_resp.status, 200);
    assert_eq!(
        init_resp
            .headers
            .get("mcp-protocol-version")
            .map(String::as_str),
        Some(MCP_HTTP_PROTOCOL_VERSION)
    );
    assert_eq!(
        init_resp.headers.get("content-type").map(String::as_str),
        Some("application/json")
    );
    let session_id = init_resp
        .headers
        .get("mcp-session-id")
        .expect("Mcp-Session-Id minted on initialize")
        .clone();
    assert!(!session_id.is_empty());

    let init_json: Value = serde_json::from_str(&init_resp.body).expect("init response JSON");
    assert_eq!(init_json["id"], 1);
    assert_eq!(
        init_json["result"]["protocolVersion"],
        MCP_HTTP_PROTOCOL_VERSION
    );

    // 2. Notification returns 202 Accepted with empty body.
    let notif_req = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let notif_resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Mcp-Session-Id", &session_id),
        ],
        notif_req,
    );
    assert_eq!(notif_resp.status, 202);
    assert!(notif_resp.body.is_empty());

    // 3. tools/list in application/json mode.
    let list_req = br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let list_json_resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Mcp-Session-Id", &session_id),
            ("Accept", "application/json"),
        ],
        list_req,
    );
    assert_eq!(list_json_resp.status, 200);
    assert_eq!(
        list_json_resp
            .headers
            .get("content-type")
            .map(String::as_str),
        Some("application/json")
    );
    let list_val: Value = serde_json::from_str(&list_json_resp.body).expect("tools/list JSON");
    assert_eq!(list_val["result"]["tools"].as_array().unwrap().len(), 17);

    // 4. tools/list in text/event-stream SSE mode.
    let list_sse_resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Mcp-Session-Id", &session_id),
            ("Accept", "text/event-stream"),
        ],
        list_req,
    );
    assert_eq!(list_sse_resp.status, 200);
    assert_eq!(
        list_sse_resp
            .headers
            .get("content-type")
            .map(String::as_str),
        Some("text/event-stream")
    );
    assert!(list_sse_resp.body.starts_with("event: message\ndata: "));
    let data_line = list_sse_resp
        .body
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("SSE data line");
    let sse_val: Value = serde_json::from_str(data_line).expect("SSE JSON payload");
    assert_eq!(sse_val["id"], 2);
    assert_eq!(sse_val["result"]["tools"].as_array().unwrap().len(), 17);

    // 5. JSON-RPC batch array mixing request + notification + tools/call.
    let batch_req = br#"[
        {"jsonrpc":"2.0","id":10,"method":"ping"},
        {"jsonrpc":"2.0","method":"notifications/cancelled"},
        {"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"wardline_learn","arguments":{}}}
    ]"#;
    let batch_resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Mcp-Session-Id", &session_id),
            ("Accept", "application/json"),
        ],
        batch_req,
    );
    assert_eq!(batch_resp.status, 200);
    let batch_val: Value = serde_json::from_str(&batch_resp.body).expect("batch JSON");
    let arr = batch_val.as_array().expect("batch array response");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["id"], 10);
    assert_eq!(arr[1]["id"], 11);
    assert_eq!(arr[1]["result"]["isError"], false);

    // 6. GET /mcp validates session ID and emits SSE ready comment.
    let get_missing = send_http(addr, "GET", "/mcp", &[("Authorization", &auth_hdr)], b"");
    assert_eq!(get_missing.status, 400);

    let get_ok = send_http(
        addr,
        "GET",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Mcp-Session-Id", &session_id),
        ],
        b"",
    );
    assert_eq!(get_ok.status, 200);
    assert_eq!(
        get_ok.headers.get("content-type").map(String::as_str),
        Some("text/event-stream")
    );
    assert!(get_ok.body.contains(": wardline-mcp-stream-ready"));

    // 7. DELETE /mcp terminates the session -> 204 No Content.
    let del_ok = send_http(
        addr,
        "DELETE",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Mcp-Session-Id", &session_id),
        ],
        b"",
    );
    assert_eq!(del_ok.status, 204);

    // 8. Subsequent POST, GET, and DELETE with the terminated session ID -> 404 Not Found.
    let post_after = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Mcp-Session-Id", &session_id),
        ],
        list_req,
    );
    assert_eq!(post_after.status, 404);

    let get_after = send_http(
        addr,
        "GET",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Mcp-Session-Id", &session_id),
        ],
        b"",
    );
    assert_eq!(get_after.status, 404);

    let del_after = send_http(
        addr,
        "DELETE",
        "/mcp",
        &[
            ("Authorization", &auth_hdr),
            ("Mcp-Session-Id", &session_id),
        ],
        b"",
    );
    assert_eq!(del_after.status, 404);

    handle.shutdown();
    handle.join();
}

fn send_raw_http(addr: SocketAddr, wire: &[u8]) -> HttpReply {
    let mut stream = TcpStream::connect(addr).expect("connect to MCP HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");
    stream.write_all(wire).expect("write raw HTTP request");
    stream.flush().expect("flush raw HTTP request");

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                ) && !raw.is_empty() =>
            {
                break;
            }
            Err(e) => panic!("HTTP response read error: {e}"),
        }
    }

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header terminator");
    let header_str = std::str::from_utf8(&raw[..split_pos]).expect("UTF-8 HTTP headers");
    let body_str = String::from_utf8(raw[split_pos + 4..].to_vec()).expect("UTF-8 HTTP body");

    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric status code");

    let mut parsed_headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            parsed_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    HttpReply {
        status,
        headers: parsed_headers,
        body: body_str,
    }
}

#[test]
fn f7_loopback_host_rebinding_sec_fetch_site_and_authoritative_allowed_origins() {
    let handle = spawn_test_server(McpHttpConfig::default(), vec![]);
    let addr = handle.bind_addr();
    let auth_hdr = format!("Bearer {}", handle.auth_token());
    let init_body = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;

    // 1. DNS rebinding Host header on GET /healthz -> 403 Forbidden.
    let rebind_healthz = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: rebind.attacker.example:8788\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(rebind_healthz.status, 403);

    // Missing Host header on loopback listener -> 403 Forbidden.
    let missing_host = send_raw_http(addr, b"GET /healthz HTTP/1.1\r\nConnection: close\r\n\r\n");
    assert_eq!(missing_host.status, 403);

    // Duplicate Host header on loopback listener -> 403 Forbidden.
    let dup_host = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: rebind.attacker.example\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(dup_host.status, 403);

    // DNS rebinding Host header on POST /mcp -> 403 Forbidden even with valid Bearer token.
    let rebind_mcp = send_raw_http(
        addr,
        format!(
            "POST /mcp HTTP/1.1\r\nHost: rebind.attacker.example:8788\r\nAuthorization: {auth_hdr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            init_body.len(),
            std::str::from_utf8(init_body).unwrap()
        )
        .as_bytes(),
    );
    assert_eq!(rebind_mcp.status, 403);

    // Valid IPv6 loopback Host header -> 200 OK.
    let v6_host = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: [::1]:8788\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(v6_host.status, 200);

    // 2. Sec-Fetch-Site outside same-origin/none -> 403 Forbidden on all routes.
    for bad_sfs in ["cross-site", "same-site"] {
        let sfs_health = send_http(addr, "GET", "/healthz", &[("Sec-Fetch-Site", bad_sfs)], b"");
        assert_eq!(
            sfs_health.status, 403,
            "expected 403 on /healthz for Sec-Fetch-Site: {bad_sfs}"
        );

        let sfs_mcp = send_http(
            addr,
            "POST",
            "/mcp",
            &[("Authorization", &auth_hdr), ("Sec-Fetch-Site", bad_sfs)],
            init_body,
        );
        assert_eq!(
            sfs_mcp.status, 403,
            "expected 403 on /mcp for Sec-Fetch-Site: {bad_sfs}"
        );
    }

    for ok_sfs in ["same-origin", "none"] {
        let sfs_ok = send_http(
            addr,
            "POST",
            "/mcp",
            &[("Authorization", &auth_hdr), ("Sec-Fetch-Site", ok_sfs)],
            init_body,
        );
        assert_eq!(
            sfs_ok.status, 200,
            "expected 200 on /mcp for Sec-Fetch-Site: {ok_sfs}"
        );
    }

    // Default allowed_origins includes http://[::1] and https://[::1].
    for ipv6_origin in ["http://[::1]:3000", "https://[::1]:8443"] {
        let ok_v6 = send_http(
            addr,
            "POST",
            "/mcp",
            &[("Authorization", &auth_hdr), ("Origin", ipv6_origin)],
            init_body,
        );
        assert_eq!(
            ok_v6.status, 200,
            "expected 200 for default IPv6 loopback origin {ipv6_origin}"
        );
    }

    handle.shutdown();
    handle.join();

    // 3. Empty allowed_origins must reject even loopback Origin headers (no hardcoded bypass).
    let strict_cfg = McpHttpConfig {
        allowed_origins: vec![],
        ..McpHttpConfig::default()
    };
    let strict_handle = spawn_test_server(strict_cfg, vec![]);
    let strict_addr = strict_handle.bind_addr();
    let strict_auth = format!("Bearer {}", strict_handle.auth_token());

    for loopback_origin in [
        "http://localhost:9999",
        "http://127.0.0.1:9999",
        "http://[::1]:9999",
    ] {
        let rejected = send_http(
            strict_addr,
            "POST",
            "/mcp",
            &[("Authorization", &strict_auth), ("Origin", loopback_origin)],
            init_body,
        );
        assert_eq!(
            rejected.status, 403,
            "empty allowed_origins must reject Origin '{loopback_origin}'"
        );
    }

    // Non-browser client without Origin header still succeeds.
    let no_origin = send_http(
        strict_addr,
        "POST",
        "/mcp",
        &[("Authorization", &strict_auth)],
        init_body,
    );
    assert_eq!(no_origin.status, 200);

    strict_handle.shutdown();
    strict_handle.join();
}

fn send_raw_http_allow_early_close(addr: SocketAddr, wire: &[u8]) -> HttpReply {
    let mut stream = TcpStream::connect(addr).expect("connect to MCP HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");
    // Server may reject and close before consuming the entire oversized/amplified body.
    let _ = stream.write_all(wire);
    let _ = stream.flush();

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                ) && !raw.is_empty() =>
            {
                break;
            }
            Err(e) => panic!("HTTP response read error: {e}"),
        }
    }

    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header terminator");
    let header_str = std::str::from_utf8(&raw[..split_pos]).expect("UTF-8 HTTP headers");
    let body_str = String::from_utf8(raw[split_pos + 4..].to_vec()).expect("UTF-8 HTTP body");

    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric status code");

    let mut parsed_headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            parsed_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    HttpReply {
        status,
        headers: parsed_headers,
        body: body_str,
    }
}

#[test]
fn a2_m4_rejects_unauthenticated_huge_body_with_401_before_reading_body() {
    let cfg = McpHttpConfig {
        max_body_bytes: 256,
        io_timeout_ms: 5_000,
        ..McpHttpConfig::default()
    };
    let handle = spawn_test_server(cfg, vec![]);
    let addr = handle.bind_addr();

    // 1. Unauthenticated POST /mcp claiming a 100 MB Content-Length with ZERO body sent:
    //    must immediately return 401 Unauthorized (NOT 413, and must NOT block waiting for body).
    let unauth_huge = send_raw_http(
        addr,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100000000\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(unauth_huge.status, 401);

    // 2. Unauthenticated chunked POST /mcp with ZERO body sent: immediately 401.
    let unauth_chunked = send_raw_http(
        addr,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(unauth_chunked.status, 401);

    // 3. Disallowed Origin claiming 100 MB Content-Length with ZERO body sent: immediately 403.
    let bad_origin_huge = send_raw_http(
        addr,
        b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nContent-Length: 100000000\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(bad_origin_huge.status, 403);

    // 4. Unknown route claiming 100 MB Content-Length with ZERO body sent: immediately 404.
    let unknown_route_huge = send_raw_http(
        addr,
        b"POST /unknown HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100000000\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(unknown_route_huge.status, 404);

    handle.shutdown();
    handle.join();
}

#[test]
fn a2_m4_enforces_chunked_wire_amplification_and_max_chunks_limits() {
    // 1. Chunk-extension wire amplification: 20 bytes decoded body (<< max_body_bytes = 256),
    //    but ~80 KiB on the wire (> 256 * 2 + 64 KiB = 66,048 bytes) -> 413 Payload Too Large.
    let ext = "x".repeat(4000);
    let mut amp_chunked = String::new();
    for _ in 0..20 {
        amp_chunked.push_str("1;");
        amp_chunked.push_str(&ext);
        amp_chunked.push_str("\r\na\r\n");
    }
    amp_chunked.push_str("0\r\n\r\n");

    let amp_slice_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n{amp_chunked}"
    );
    let amp_err = parse_http_request_slice(amp_slice_req.as_bytes(), 256)
        .expect_err("chunk extension wire amplification must fail");
    assert!(
        amp_err.contains("max_body_bytes"),
        "unexpected amplification error: {amp_err}"
    );

    let amp_handle = spawn_test_server(
        McpHttpConfig {
            max_body_bytes: 256,
            ..McpHttpConfig::default()
        },
        vec![],
    );
    let amp_wire = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{amp_chunked}",
        amp_handle.auth_token()
    );
    let amp_reply = send_raw_http_allow_early_close(amp_handle.bind_addr(), amp_wire.as_bytes());
    assert_eq!(amp_reply.status, 413);
    amp_handle.shutdown();
    amp_handle.join();

    // 2. Excess chunk count: 4097 tiny 1-byte chunks (> MAX_CHUNKS = 4096) even when decoded
    //    body (4097 <= 8192) and wire bytes (~24.5 KiB <= 80 KiB) fit -> 400 Bad Request.
    let mut many_chunks = String::with_capacity(4097 * 6 + 5);
    for _ in 0..4097 {
        many_chunks.push_str("1\r\na\r\n");
    }
    many_chunks.push_str("0\r\n\r\n");

    let many_slice_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n{many_chunks}"
    );
    let many_err = parse_http_request_slice(many_slice_req.as_bytes(), 8192)
        .expect_err("exceeding MAX_CHUNKS must fail");
    assert!(
        many_err.contains("too many HTTP chunks"),
        "unexpected max-chunks error: {many_err}"
    );

    let many_handle = spawn_test_server(
        McpHttpConfig {
            max_body_bytes: 8192,
            ..McpHttpConfig::default()
        },
        vec![],
    );
    let many_wire = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{many_chunks}",
        many_handle.auth_token()
    );
    let many_reply = send_raw_http_allow_early_close(many_handle.bind_addr(), many_wire.as_bytes());
    assert_eq!(many_reply.status, 400);
    many_handle.shutdown();
    many_handle.join();
}

#[test]
fn a2_m4_enforces_hard_wall_clock_deadline_against_slowloris() {
    let handle = spawn_test_server(
        McpHttpConfig {
            io_timeout_ms: 250,
            ..McpHttpConfig::default()
        },
        vec![],
    );
    let addr = handle.bind_addr();
    let auth_hdr = format!("Bearer {}", handle.auth_token());

    let mut stream = TcpStream::connect(addr).expect("connect slowloris client");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("set write timeout");
    let headers = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth_hdr}\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{{"
    );
    stream
        .write_all(headers.as_bytes())
        .expect("write initial slowloris headers");
    stream.flush().expect("flush initial headers");
    stream
        .set_nonblocking(true)
        .expect("set nonblocking for slowloris probe");

    let start = Instant::now();
    let mut terminated = false;
    let mut seen_bytes = Vec::new();
    let mut tmp = [0u8; 512];

    // Trickle 1 byte every 50 ms (5x faster than the 250 ms per-read timeout).
    // Without a hard wall-clock deadline this would stay open for all 35 iterations (~1.75 s).
    for _ in 0..35 {
        thread::sleep(Duration::from_millis(50));
        match stream.read(&mut tmp) {
            Ok(0) => {
                terminated = true;
                break;
            }
            Ok(n) => {
                seen_bytes.extend_from_slice(&tmp[..n]);
                if String::from_utf8_lossy(&seen_bytes).contains("408 Request Timeout") {
                    terminated = true;
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => {
                terminated = true;
                break;
            }
        }
        match stream.write(b" ") {
            Ok(0) => {
                terminated = true;
                break;
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => {
                terminated = true;
                break;
            }
        }
    }

    assert!(
        terminated,
        "Slowloris connection was not terminated by hard wall-clock deadline (elapsed {:?})",
        start.elapsed()
    );

    handle.shutdown();
    handle.join();
}

#[test]
fn s5a_m1_enforces_mcp_session_id_on_non_initialize_post_and_rejects_reinit() {
    let handle = spawn_test_server(McpHttpConfig::default(), vec![]);
    let addr = handle.bind_addr();
    let auth_hdr = format!("Bearer {}", handle.auth_token());

    // 1. Non-initialize requests/notifications/batches without Mcp-Session-Id -> 400 Bad Request.
    for payload in [
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#.as_slice(),
        br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.as_slice(),
        br#"{"jsonrpc":"2.0","method":"initialize"}"#.as_slice(),
        br#"[{"jsonrpc":"2.0","id":1,"method":"initialize"}]"#.as_slice(),
        br#"[{"jsonrpc":"2.0","id":1,"method":"initialize"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#.as_slice(),
    ] {
        let resp = send_http(addr, "POST", "/mcp", &[("Authorization", &auth_hdr)], payload);
        assert_eq!(
            resp.status,
            400,
            "expected 400 without Mcp-Session-Id for payload {}",
            String::from_utf8_lossy(payload)
        );
        assert!(resp.body.contains("missing Mcp-Session-Id header"));
    }

    // 2. Single non-batch initialize without Mcp-Session-Id succeeds and mints a session ID.
    let init_req = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#;
    let init_resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_hdr)],
        init_req,
    );
    assert_eq!(init_resp.status, 200);
    let sid = init_resp
        .headers
        .get("mcp-session-id")
        .expect("Mcp-Session-Id header")
        .clone();

    // 3. Re-initializing inside an already-established session (single or batch) -> 400 Bad Request.
    let reinit_single = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_hdr), ("Mcp-Session-Id", &sid)],
        init_req,
    );
    assert_eq!(reinit_single.status, 400);
    assert!(reinit_single.body.contains("initialize is not allowed"));

    let reinit_batch = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_hdr), ("Mcp-Session-Id", &sid)],
        br#"[{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","id":3,"method":"initialize","params":{}}]"#,
    );
    assert_eq!(reinit_batch.status, 400);
    assert!(reinit_batch.body.contains("initialize is not allowed"));

    handle.shutdown();
    handle.join();
}

#[test]
fn s5a_m2_rejects_bare_lf_and_bare_cr_header_desync() {
    // 1. Slice parser rejects bare LF, bare CR, and bare LF-LF boundary desync before CRLFCRLF.
    for raw in [
        b"GET /healthz HTTP/1.1\nHost: 127.0.0.1\r\n\r\n".as_slice(),
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\nX-Test: 1\r\n\r\n".as_slice(),
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\rX-Test: 1\r\n\r\n".as_slice(),
        b"POST /mcp HTTP/1.1\nHost: 127.0.0.1\n\nSMUGGLED\r\n\r\n".as_slice(),
    ] {
        let err = parse_http_request_slice(raw, 1024)
            .expect_err("bare LF/CR header framing must fail closed");
        assert!(
            err.contains("bare LF") || err.contains("bare CR") || err.contains("boundary"),
            "unexpected desync error: {err}"
        );
    }

    // 2. Live HTTP server responds 400 Bad Request on bare LF / bare CR wire requests.
    let handle = spawn_test_server(McpHttpConfig::default(), vec![]);
    let addr = handle.bind_addr();

    let bare_lf_reply = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\nConnection: close\r\n\r\n",
    );
    assert_eq!(bare_lf_reply.status, 400);

    let bare_cr_reply = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\rConnection: close\r\n\r\n",
    );
    assert_eq!(bare_cr_reply.status, 400);

    handle.shutdown();
    handle.join();
}
