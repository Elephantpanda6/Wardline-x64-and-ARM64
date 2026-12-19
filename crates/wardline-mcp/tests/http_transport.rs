#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use wardline_guard::protocol::{GuardRequest, GuardResponse};
use wardline_mcp::http::{start_mcp_http_server, McpHttpConfig, MCP_HTTP_PROTOCOL_VERSION};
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
    assert_eq!(list_val["result"]["tools"].as_array().unwrap().len(), 14);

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
    assert_eq!(sse_val["result"]["tools"].as_array().unwrap().len(), 14);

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
