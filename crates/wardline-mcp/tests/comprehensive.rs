#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io::{BufReader, Cursor, ErrorKind};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use uuid::Uuid;
use wardline_cert::{verify_request_proof, CertAuthority};
use wardline_core::capability::CapabilityScope;
use wardline_core::{IsolationLevel, NetMethod};
use wardline_guard::daemon::{GuardEngine, GuardRuntimeConfig};
use wardline_guard::protocol::{compute_request_pop_digest, GuardRequest, GuardResponse};
use wardline_mcp::learn::LearnRecorder;
use wardline_mcp::registry::{check_server_entry, McpRegistry, McpServerEntry};
use wardline_mcp::wrap::{ProxyFrameDecision, WrapConfig, WrappedMcpProxy};
use wardline_mcp::{
    read_line_bounded, server_name, GuardTransport, McpServer, MAX_RPC_FRAME_BYTES, MAX_RPC_ID_LEN,
};
use wardline_policy::{CompiledPolicy, SessionPhase};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-mcp-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp mcp dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct MockTransport {
    seen: Rc<RefCell<Vec<GuardRequest>>>,
    replies: VecDeque<Result<GuardResponse, String>>,
}

impl MockTransport {
    fn with_ok_replies(count: usize) -> Self {
        let (t, _) = Self::with_ok_replies_and_log(count);
        t
    }

    fn with_ok_replies_and_log(count: usize) -> (Self, Rc<RefCell<Vec<GuardRequest>>>) {
        let mut replies = VecDeque::new();
        for i in 0..count {
            replies.push_back(Ok(GuardResponse::Ok {
                payload: json!({ "seq": i }),
            }));
        }
        let log = Rc::new(RefCell::new(Vec::new()));
        (
            Self {
                seen: Rc::clone(&log),
                replies,
            },
            log,
        )
    }

    fn with_replies(replies: Vec<Result<GuardResponse, String>>) -> Self {
        Self {
            seen: Rc::new(RefCell::new(Vec::new())),
            replies: VecDeque::from(replies),
        }
    }
}

impl GuardTransport for MockTransport {
    fn send(&mut self, req: GuardRequest) -> Result<GuardResponse, String> {
        self.seen.borrow_mut().push(req);
        self.replies.pop_front().unwrap_or_else(|| {
            Ok(GuardResponse::Ok {
                payload: json!({ "default": true }),
            })
        })
    }
}

fn host_safe_binary() -> String {
    if cfg!(windows) {
        "whoami.exe".to_string()
    } else {
        "/usr/bin/id".to_string()
    }
}

fn strict_policy() -> CompiledPolicy {
    CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "mcp-strict"

[operator_forbid]
binaries = ["nc", "curl"]
hosts = ["169.254.169.254", "*.evil.internal"]
paths = ["C:\\work\\forbidden"]

[execution]
isolation = "L1"
deny_lolbins = true
deny_scripts = true

[filesystem]
workspace_read = ["C:\\work\\repo"]
workspace_write = ["C:\\work\\repo\\out"]

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/repos/**"]
"#,
    )
    .expect("compile strict policy")
}

// =========================================================================
// 1. read_line_bounded framing tests
// =========================================================================

#[test]
fn read_line_bounded_handles_lf_crlf_and_eof() {
    let mut reader = BufReader::new(Cursor::new(b"first\nsecond\r\nthird".as_slice()));
    assert_eq!(
        read_line_bounded(&mut reader, 64).expect("line 1"),
        Some("first".to_string())
    );
    assert_eq!(
        read_line_bounded(&mut reader, 64).expect("line 2"),
        Some("second".to_string())
    );
    assert_eq!(
        read_line_bounded(&mut reader, 64).expect("line 3 no trailing lf"),
        Some("third".to_string())
    );
    assert_eq!(read_line_bounded(&mut reader, 64).expect("eof"), None);
}

#[test]
fn read_line_bounded_accepts_exact_limit_and_rejects_one_byte_over_staying_aligned() {
    // Limit = 5: "12345\n" is exact (5 bytes before \n), "123456\n" is 1 byte over, "ok\n" follows.
    let data = b"12345\n123456\nok\n";
    let mut reader = BufReader::new(Cursor::new(data.as_slice()));

    assert_eq!(
        read_line_bounded(&mut reader, 5).expect("exact limit"),
        Some("12345".to_string())
    );
    let err = read_line_bounded(&mut reader, 5).expect_err("1 byte over must fail");
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    // Stream MUST remain aligned so the next valid line reads cleanly!
    assert_eq!(
        read_line_bounded(&mut reader, 5).expect("aligned next line"),
        Some("ok".to_string())
    );
}

#[test]
fn read_line_bounded_drains_multi_buffer_oversized_line_and_rejects_invalid_utf8() {
    // Small internal BufReader capacity (4 bytes) forces multi-chunk drain across fill_buf calls.
    let data = b"abcdefghijklmnop\nafter\n";
    let mut reader = BufReader::with_capacity(4, Cursor::new(data.as_slice()));
    let err = read_line_bounded(&mut reader, 6).expect_err("oversized multi-chunk line");
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert_eq!(
        read_line_bounded(&mut reader, 6).expect("aligned after drain"),
        Some("after".to_string())
    );

    let mut bad_utf8 = BufReader::new(Cursor::new(&b"\xff\xfe\xfd\n"[..]));
    let err_utf8 = read_line_bounded(&mut bad_utf8, 32).expect_err("invalid utf8");
    assert_eq!(err_utf8.kind(), ErrorKind::InvalidData);
}

// =========================================================================
// 2. McpServer JSON-RPC 2.0 protocol & 17-tool catalog tests
// =========================================================================

#[test]
fn mcp_server_initialize_and_ping_responses() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(0));

    let init = srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .expect("initialize response");
    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], server_name());

    let ping = srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":"p-1","method":"ping"}"#)
        .expect("ping response");
    assert_eq!(ping["id"], "p-1");
    assert_eq!(ping["result"], json!({}));
}

#[test]
fn mcp_server_tools_list_exposes_all_17_os_neutral_tools_with_valid_schemas() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(0));
    let resp = srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .expect("tools/list response");
    let tools = resp["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 17);

    let expected = [
        "wardline_exec",
        "wardline_fetch",
        "wardline_fs_read",
        "wardline_fs_write",
        "wardline_learn",
        "wardline_provenance_status",
        "wardline_session_advance",
        "wardline_opaque_mint",
        "wardline_opaque_inspect",
        "wardline_escrow_begin",
        "wardline_escrow_status",
        "wardline_escrow_commit",
        "wardline_escrow_rollback",
        "wardline_policy_reload",
        "wardline_subagent_spawn",
        "wardline_subagent_list",
        "wardline_subagent_revoke",
    ];
    let names: BTreeSet<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    for want in expected {
        assert!(names.contains(want), "missing MCP tool '{want}'");
    }
    for tool in tools {
        assert!(!tool["description"].as_str().unwrap_or("").is_empty());
        assert_eq!(tool["inputSchema"]["type"], "object");
    }
}

#[test]
fn mcp_server_distinguishes_null_id_request_from_missing_id_notification() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(0));

    // Missing `id` => JSON-RPC 2.0 notification => NO response frame!
    let notif = srv.handle_json_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    assert!(notif.is_none());

    // Explicit `"id": null` => valid request => MUST produce a response with `"id": null`!
    let null_id = srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#)
        .expect("id:null must reply");
    assert_eq!(null_id["id"], Value::Null);
    assert_eq!(null_id["result"], json!({}));
}

#[test]
fn mcp_server_rejects_bad_jsonrpc_version_oversized_id_bad_id_types_and_unknown_method() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(0));

    // Wrong jsonrpc version
    let bad_ver = srv
        .handle_json_line(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#)
        .expect("err");
    assert_eq!(bad_ver["error"]["code"], -32600);

    // Oversized string id (> MAX_RPC_ID_LEN)
    let huge_id = "x".repeat(MAX_RPC_ID_LEN + 1);
    let bad_id = srv
        .handle_json_line(&format!(
            r#"{{"jsonrpc":"2.0","id":"{huge_id}","method":"ping"}}"#
        ))
        .expect("err");
    assert_eq!(bad_id["error"]["code"], -32600);

    // Non-scalar id types (bool, array, object) rejected
    for raw in [
        r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":[1,2],"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}"#,
    ] {
        let r = srv.handle_json_line(raw).expect("err");
        assert_eq!(r["error"]["code"], -32600);
    }

    // Parse error & non-object payload
    assert_eq!(
        srv.handle_json_line("{not json").expect("err")["error"]["code"],
        -32700
    );
    assert_eq!(
        srv.handle_json_line("[1,2,3]").expect("err")["error"]["code"],
        -32600
    );

    // Unknown method
    let unknown = srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":9,"method":"nonexistent/method"}"#)
        .expect("err");
    assert_eq!(unknown["error"]["code"], -32601);

    // Frame exceeding MAX_RPC_FRAME_BYTES
    let gigantic = " ".repeat(MAX_RPC_FRAME_BYTES + 1);
    assert_eq!(
        srv.handle_json_line(&gigantic).expect("err")["error"]["code"],
        -32600
    );
}

#[test]
fn mcp_server_routes_exec_fetch_fs_read_and_fs_write_calls() {
    let (transport, log) = MockTransport::with_ok_replies_and_log(4);
    let mut srv = McpServer::new(transport);
    let ticket = Uuid::new_v4();

    // 1. wardline_exec
    let r_exec = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {
                    "name": "wardline_exec",
                    "arguments": {
                        "executable": "cargo",
                        "args": ["test"],
                        "working_dir": ".",
                        "approval_ticket_id": ticket
                    }
                }
            })
            .to_string(),
        )
        .expect("exec resp");
    assert_eq!(r_exec["result"]["isError"], false);

    // 2. wardline_fetch (with plaintext body auto-encoded to base64)
    let r_fetch = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "wardline_fetch",
                    "arguments": {
                        "method": "post",
                        "url": "https://api.github.com/repos/a/b",
                        "body": "{\"k\":1}",
                        "grant_id": "gh_ro"
                    }
                }
            })
            .to_string(),
        )
        .expect("fetch resp");
    assert_eq!(r_fetch["result"]["isError"], false);

    // 3. wardline_fs_read
    let r_read = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "wardline_fs_read",
                    "arguments": {
                        "path": "C:\\work\\repo\\README.md",
                        "as_opaque_handle": true,
                        "allowed_hosts": ["api.github.com"]
                    }
                }
            })
            .to_string(),
        )
        .expect("read resp");
    assert_eq!(r_read["result"]["isError"], false);

    // 4. wardline_fs_write
    let r_write = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {
                    "name": "wardline_fs_write",
                    "arguments": {
                        "path": "C:\\work\\repo\\out\\a.txt",
                        "content": "hello",
                        "append": true
                    }
                }
            })
            .to_string(),
        )
        .expect("write resp");
    assert_eq!(r_write["result"]["isError"], false);

    // Missing content & content_b64 on fs_write => -32602
    let bad_write = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": { "name": "wardline_fs_write", "arguments": { "path": "a.txt" } }
            })
            .to_string(),
        )
        .expect("bad write");
    assert_eq!(bad_write["error"]["code"], -32602);

    let sent = log.borrow();
    assert_eq!(sent.len(), 4);
    assert!(
        matches!(sent[0], GuardRequest::RunTool { ref executable, .. } if executable == "cargo")
    );
    assert!(matches!(
        sent[1],
        GuardRequest::HttpFetch {
            method: NetMethod::Post,
            body_b64: Some(_),
            ..
        }
    ));
    assert!(matches!(
        sent[2],
        GuardRequest::BrokerFileRead {
            as_opaque_handle: true,
            ..
        }
    ));
    assert!(matches!(
        sent[3],
        GuardRequest::BrokerFileWrite { append: true, .. }
    ));
}

#[test]
fn mcp_server_routes_opaque_escrow_session_provenance_learn_and_policy_reload() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(10));
    let calls = [
        json!({"name": "wardline_learn", "arguments": {}}),
        json!({"name": "wardline_provenance_status", "arguments": {}}),
        json!({"name": "wardline_session_advance", "arguments": {"target_phase": "run"}}),
        json!({"name": "wardline_opaque_mint", "arguments": {"content_b64": B64.encode(b"secret"), "allowed_hosts": ["api.github.com"], "ttl_secs": 60}}),
        json!({"name": "wardline_opaque_inspect", "arguments": {"handle": "wl://cap/0123456789abcdef0123456789abcdef"}}),
        json!({"name": "wardline_escrow_begin", "arguments": {"label": "tx1"}}),
        json!({"name": "wardline_escrow_status", "arguments": {}}),
        json!({"name": "wardline_escrow_commit", "arguments": {}}),
        json!({"name": "wardline_escrow_rollback", "arguments": {}}),
        json!({"name": "wardline_policy_reload", "arguments": {}}),
    ];

    for (idx, params) in calls.into_iter().enumerate() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": idx + 1,
            "method": "tools/call",
            "params": params
        });
        let resp = srv.handle_json_line(&req.to_string()).expect("tool resp");
        assert_eq!(resp["result"]["isError"], false, "tool call #{idx} failed");
    }

    // Invalid session phase & unknown tool => -32602
    let bad_phase = srv
        .handle_json_line(&json!({
            "jsonrpc": "2.0", "id": 99, "method": "tools/call",
            "params": { "name": "wardline_session_advance", "arguments": { "target_phase": "invalid" } }
        }).to_string())
        .expect("bad phase");
    assert_eq!(bad_phase["error"]["code"], -32602);

    let unknown_tool = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 100, "method": "tools/call",
                "params": { "name": "no_such_tool", "arguments": {} }
            })
            .to_string(),
        )
        .expect("unknown tool");
    assert_eq!(unknown_tool["error"]["code"], -32602);
}

#[test]
fn mcp_server_maps_approval_required_denied_error_and_transport_failure() {
    let ticket = Uuid::new_v4();
    let mock = MockTransport::with_replies(vec![
        Ok(GuardResponse::ApprovalRequired {
            ticket_id: ticket,
            action_digest_hex: "aabbcc".into(),
            scope_key: "fs_write:out.txt".into(),
            reason: "human gate".into(),
        }),
        Ok(GuardResponse::Denied {
            reason: "blocked by policy".into(),
            remediation: Some("update policy".into()),
        }),
        Ok(GuardResponse::Error {
            code: "internal".into(),
            message: "boom".into(),
        }),
        Err("pipe disconnected".into()),
    ]);
    let mut srv = McpServer::new(mock);

    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "wardline_policy_reload", "arguments": {} }
    })
    .to_string();

    let r1 = srv.handle_json_line(&call).expect("r1");
    assert_eq!(r1["result"]["isError"], true);
    let t1 = r1["result"]["content"][0]["text"].as_str().expect("text");
    assert!(t1.contains("approval_required"));
    assert!(t1.contains(&ticket.to_string()));

    let r2 = srv.handle_json_line(&call).expect("r2");
    assert_eq!(r2["result"]["isError"], true);
    let t2 = r2["result"]["content"][0]["text"].as_str().expect("text");
    assert!(t2.contains("DENIED: blocked by policy"));
    assert!(t2.contains("Remediation: update policy"));

    let r3 = srv.handle_json_line(&call).expect("r3");
    assert_eq!(r3["result"]["isError"], true);
    assert!(r3["result"]["content"][0]["text"]
        .as_str()
        .expect("text")
        .contains("ERROR (internal): boom"));

    let r4 = srv.handle_json_line(&call).expect("r4");
    assert_eq!(r4["result"]["isError"], true);
    assert!(r4["result"]["content"][0]["text"]
        .as_str()
        .expect("text")
        .contains("pipe disconnected"));
}

#[test]
fn mcp_server_learn_mode_filters_operator_forbid_entries_and_excludes_secrets() {
    let mut srv = McpServer::with_learn(MockTransport::with_ok_replies(6));
    let baseline = strict_policy().manifest;

    for req in [
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wardline_exec","arguments":{"executable":"cargo","args":["check"],"env_overrides":[["TOKEN","SUPER_SECRET_NEVER_PRINT"]]}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wardline_exec","arguments":{"executable":"nc","args":["1.2.3.4","4444"]}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wardline_fetch","arguments":{"method":"GET","url":"https://crates.io/api/v1/crates"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"wardline_fetch","arguments":{"method":"GET","url":"http://169.254.169.254/latest/meta-data/"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"wardline_fs_read","arguments":{"path":"C:\\work\\forbidden\\key.pem"}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"wardline_fs_write","arguments":{"path":"C:\\work\\extra\\file.txt","content":"hi"}}}),
    ] {
        let _ = srv.handle_json_line(&req.to_string());
    }

    let diff_toml = srv
        .render_learn_diff_toml(Some(&baseline))
        .expect("learn diff");
    assert!(diff_toml.contains("cargo"));
    assert!(!diff_toml.contains("\"nc\""));
    assert!(diff_toml.contains("crates.io"));
    assert!(!diff_toml.contains("169.254.169.254"));
    assert!(!diff_toml.contains("forbidden"));
    assert!(!diff_toml.contains("SUPER_SECRET_NEVER_PRINT"));
}

#[test]
fn mcp_server_run_stdio_loop_processes_stream_skips_notifications_and_recovers_from_bad_utf8() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(1));
    let mut input = Vec::new();
    input.extend_from_slice(b"\n"); // blank line ignored
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");
    input.extend_from_slice(b"\xff\xfe\n"); // invalid UTF-8 emits -32600 error
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");

    let mut out = Vec::new();
    srv.run_stdio_loop(BufReader::new(Cursor::new(input)), &mut out)
        .expect("stdio loop ok");

    let text = String::from_utf8(out).expect("utf8 output");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    let err_line: Value = serde_json::from_str(lines[0]).expect("parse err");
    assert_eq!(err_line["error"]["code"], -32600);
    let ping_line: Value = serde_json::from_str(lines[1]).expect("parse ping");
    assert_eq!(ping_line["id"], 7);
    assert_eq!(ping_line["result"], json!({}));
}

#[test]
fn learn_recorder_unwraps_wrappers_and_diffs_correctly() {
    let mut rec = LearnRecorder::default();
    rec.record_executable("env", &["timeout".into(), "5".into(), "rustc".into()]);
    rec.record_guard_request(&GuardRequest::SessionAdvancePhase {
        target_phase: SessionPhase::Run,
        cert_chain: None,
    });
    rec.record_guard_request(&GuardRequest::HttpFetch {
        method: NetMethod::Get,
        url: "https://example.com/".into(),
        headers: vec![],
        body_b64: None,
        grant_id: None,
        timeout_ms: None,
        cert_chain: None,
        approval_ticket_id: None,
    });
    let diff_text = rec.render_toml_diff(None);
    assert!(diff_text.contains("rustc"));
    assert!(diff_text.contains("https://example.com/**"));
}

// =========================================================================
// 3. WrappedMcpProxy tests
// =========================================================================

fn make_unisolated_proxy(allowed: &[&str]) -> WrappedMcpProxy {
    let allowed_set: BTreeSet<String> = allowed.iter().map(|s| (*s).to_string()).collect();
    let cfg = WrapConfig {
        server_name: "demo-mcp".into(),
        command: host_safe_binary(),
        args: vec![],
        working_dir: ".".into(),
        isolation: IsolationLevel::Unisolated,
        allowed_tools: allowed_set,
        fail_closed_sandbox: false,
        allow_unisolated_fallback: false,
    };
    WrappedMcpProxy::new(cfg, strict_policy(), true)
        .expect("proxy init")
        .with_scrub_secrets(vec![("api_key".into(), b"sk_live_SECRET_987654".to_vec())])
}

#[test]
fn wrapped_proxy_enforces_tool_allowlist_for_requests_and_notifications() {
    let mut proxy = make_unisolated_proxy(&["safe_read"]);

    let denied_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell_exec","arguments":{}}}"#;
    match proxy.inspect_client_line(denied_req, MAX_RPC_FRAME_BYTES) {
        ProxyFrameDecision::RespondLocally(v) => {
            assert_eq!(v["result"]["isError"], true);
            assert!(v["result"]["content"][0]["text"]
                .as_str()
                .expect("text")
                .contains("not in server allowlist"));
        }
        other => panic!("expected RespondLocally, got {other:?}"),
    }

    // Disallowed tool sent as notification (no id) => Ignore (never forwarded!).
    let denied_notif =
        r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"shell_exec","arguments":{}}}"#;
    assert_eq!(
        proxy.inspect_client_line(denied_notif, MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::Ignore
    );
}

#[test]
fn wrapped_proxy_blocks_lolbins_and_argv_shield_inside_tool_arguments() {
    let mut proxy = make_unisolated_proxy(&["run_cmd"]);

    let cmd_lolbin = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "run_cmd",
            "arguments": { "executable": "powershell.exe", "args": ["-EncodedCommand", "SQBE"] }
        }
    })
    .to_string();
    match proxy.inspect_client_line(&cmd_lolbin, MAX_RPC_FRAME_BYTES) {
        ProxyFrameDecision::RespondLocally(v) => {
            assert_eq!(v["result"]["isError"], true);
            assert!(v["result"]["content"][0]["text"]
                .as_str()
                .expect("text")
                .contains("blocked wrapped command"));
        }
        other => panic!("expected RespondLocally, got {other:?}"),
    }

    let env_split = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "run_cmd",
            "arguments": { "command": "env", "args": ["-S", "sh -c id"] }
        }
    })
    .to_string();
    assert!(matches!(
        proxy.inspect_client_line(&env_split, MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::RespondLocally(_)
    ));
}

#[test]
fn wrapped_proxy_blocks_disallowed_urls_and_paths_in_tool_arguments() {
    let mut proxy = make_unisolated_proxy(&["fetch_url", "read_file", "write_file"]);

    let bad_url = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "fetch_url",
            "arguments": { "url": "http://169.254.169.254/latest/meta-data/" }
        }
    })
    .to_string();
    assert!(matches!(
        proxy.inspect_client_line(&bad_url, MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::RespondLocally(v) if v["result"]["isError"] == true
    ));

    let good_url = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "fetch_url",
            "arguments": { "url": "https://api.github.com/repos/org/r" }
        }
    })
    .to_string();
    assert!(matches!(
        proxy.inspect_client_line(&good_url, MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::Forward(_)
    ));

    // Read inside workspace_read allowed; write outside workspace_write blocked.
    let good_read = json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": { "name": "read_file", "arguments": { "path": "C:\\work\\repo\\src\\lib.rs" } }
    })
    .to_string();
    assert!(matches!(
        proxy.inspect_client_line(&good_read, MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::Forward(_)
    ));

    let bad_write = json!({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": { "name": "write_file", "arguments": { "path": "C:\\work\\repo\\src\\lib.rs" } }
    })
    .to_string();
    assert!(matches!(
        proxy.inspect_client_line(&bad_write, MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::RespondLocally(v) if v["result"]["isError"] == true
    ));
}

#[test]
fn wrapped_proxy_distinguishes_forward_vs_forward_notification_and_scrubs_output() {
    let mut proxy = make_unisolated_proxy(&[]);

    assert!(matches!(
        proxy.inspect_client_line(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#,
            MAX_RPC_FRAME_BYTES
        ),
        ProxyFrameDecision::Forward(_)
    ));
    assert!(matches!(
        proxy.inspect_client_line(
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}"#,
            MAX_RPC_FRAME_BYTES
        ),
        ProxyFrameDecision::ForwardNotification(_)
    ));
    assert_eq!(
        proxy.inspect_client_line("   ", MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::Ignore
    );

    let scrubbed = proxy.scrub_line(r#"{"result":"key=sk_live_SECRET_987654"}"#);
    assert!(!scrubbed.contains("sk_live_SECRET_987654"));
    assert!(scrubbed.contains("[WARDLINE_REDACTED:api_key]"));
}

#[test]
fn wrapped_proxy_rejects_malformed_json_bad_version_missing_method_and_oversized_frame() {
    let mut proxy = make_unisolated_proxy(&[]);

    assert!(matches!(
        proxy.inspect_client_line("1234567890", 5),
        ProxyFrameDecision::RespondLocally(v) if v["error"]["code"] == -32600
    ));
    assert!(matches!(
        proxy.inspect_client_line("{broken", MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::RespondLocally(v) if v["error"]["code"] == -32700
    ));
    assert!(matches!(
        proxy.inspect_client_line("[1,2]", MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::RespondLocally(v) if v["error"]["code"] == -32600
    ));
    assert!(matches!(
        proxy.inspect_client_line(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#, MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::RespondLocally(v) if v["error"]["code"] == -32600
    ));
    assert!(matches!(
        proxy.inspect_client_line(r#"{"jsonrpc":"2.0","id":1}"#, MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::RespondLocally(v) if v["error"]["code"] == -32600
    ));
}

#[test]
fn wrapped_proxy_new_rejects_empty_nul_or_policy_denied_server_command() {
    let policy = strict_policy();

    let empty_cfg = WrapConfig {
        server_name: "empty".into(),
        command: "   ".into(),
        args: vec![],
        working_dir: ".".into(),
        isolation: IsolationLevel::Unisolated,
        allowed_tools: BTreeSet::new(),
        fail_closed_sandbox: false,
        allow_unisolated_fallback: false,
    };
    assert!(WrappedMcpProxy::new(empty_cfg, policy.clone(), false).is_err());

    let lolbin_cfg = WrapConfig {
        server_name: "bad-srv".into(),
        command: "powershell.exe".into(),
        args: vec!["-Command".into(), "echo hi".into()],
        working_dir: ".".into(),
        isolation: IsolationLevel::Unisolated,
        allowed_tools: BTreeSet::new(),
        fail_closed_sandbox: false,
        allow_unisolated_fallback: false,
    };
    assert!(WrappedMcpProxy::new(lolbin_cfg, policy, false).is_err());
}

#[test]
fn wrapped_proxy_refuses_unisolated_fallback_when_fail_closed_sandbox_enabled() {
    let permissive_scripts = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "fail-closed-test"

[execution]
isolation = "L0"
deny_scripts = false
deny_lolbins = true
"#,
    )
    .expect("compile policy");

    let cfg = WrapConfig {
        server_name: "nonexistent-srv".into(),
        command: "wardline_nonexistent_mcp_server_binary_xyz".into(),
        args: vec![],
        working_dir: ".".into(),
        isolation: IsolationLevel::L0,
        allowed_tools: BTreeSet::new(),
        fail_closed_sandbox: true,
        allow_unisolated_fallback: false,
    };
    let mut proxy = WrappedMcpProxy::new(cfg, permissive_scripts, false)
        .expect("proxy initializes with L0 capability available");

    let mut out = Vec::new();
    let err = proxy
        .run_stdio_proxy(BufReader::new(Cursor::new(b"" as &[u8])), &mut out)
        .expect_err("must fail closed rather than falling back to unisolated spawn");
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    assert!(err
        .to_string()
        .contains("fail-closed sandbox streaming spawn failed"));
}

// =========================================================================
// 4. McpRegistry CRUD, persistence & check_server_entry tests
// =========================================================================

#[test]
fn mcp_registry_register_overwrite_remove_and_persist_roundtrip() {
    let dir = TempDirGuard::new("registry");
    let reg_path = dir.path.join("servers.json");

    let mut reg = McpRegistry::load(&reg_path).expect("load nonexistent returns empty");
    assert_eq!(reg.version, 1);
    assert!(reg.list().is_empty());

    reg.register(McpServerEntry {
        name: "docs-server".into(),
        command: host_safe_binary(),
        args: vec!["--flag".into()],
        allowed_tools: vec!["read_doc".into()],
        policy_path: None,
        sandbox_tier: IsolationLevel::L0,
        registered_at_unix_secs: 1_750_000_000,
    })
    .expect("register docs-server");
    assert_eq!(reg.list().len(), 1);

    // Re-registering same name updates entry in place.
    reg.register(McpServerEntry {
        name: "docs-server".into(),
        command: host_safe_binary(),
        args: vec!["--v2".into()],
        allowed_tools: vec!["read_doc".into(), "search_doc".into()],
        policy_path: None,
        sandbox_tier: IsolationLevel::L0,
        registered_at_unix_secs: 1_750_000_100,
    })
    .expect("overwrite docs-server");
    assert_eq!(reg.list().len(), 1);
    assert_eq!(
        reg.get("docs-server").expect("exists").args,
        vec!["--v2".to_string()]
    );

    reg.save(&reg_path).expect("save registry");
    let mut reloaded = McpRegistry::load(&reg_path).expect("reload registry");
    assert_eq!(reloaded, reg);

    assert!(reloaded.remove("docs-server").is_some());
    assert!(reloaded.remove("docs-server").is_none());
    assert!(reloaded.list().is_empty());
}

#[test]
fn mcp_registry_rejects_invalid_server_names_commands_and_nul_args() {
    let mut reg = McpRegistry::default();

    for bad_name in ["", "   ", "bad name", "../escape", "a/b", "a:b"] {
        assert!(
            reg.register(McpServerEntry {
                name: bad_name.into(),
                command: "cargo".into(),
                args: vec![],
                allowed_tools: vec![],
                policy_path: None,
                sandbox_tier: IsolationLevel::L0,
                registered_at_unix_secs: 1,
            })
            .is_err(),
            "expected bad name '{bad_name}' to be rejected"
        );
    }

    assert!(reg
        .register(McpServerEntry {
            name: "ok".into(),
            command: "   ".into(),
            args: vec![],
            allowed_tools: vec![],
            policy_path: None,
            sandbox_tier: IsolationLevel::L0,
            registered_at_unix_secs: 1,
        })
        .is_err());

    assert!(reg
        .register(McpServerEntry {
            name: "ok".into(),
            command: "cargo\0evil".into(),
            args: vec![],
            allowed_tools: vec![],
            policy_path: None,
            sandbox_tier: IsolationLevel::L0,
            registered_at_unix_secs: 1,
        })
        .is_err());

    assert!(reg
        .register(McpServerEntry {
            name: "ok".into(),
            command: "cargo".into(),
            args: vec!["arg\0bad".into()],
            allowed_tools: vec![],
            policy_path: None,
            sandbox_tier: IsolationLevel::L0,
            registered_at_unix_secs: 1,
        })
        .is_err());
}

#[test]
fn check_server_entry_evaluates_policy_missing_policy_file_and_unisolated_warning() {
    let strict = strict_policy();

    // LOLBin blocked by policy.
    let bad = McpServerEntry {
        name: "bad".into(),
        command: "powershell.exe".into(),
        args: vec!["-Command".into(), "whoami".into()],
        allowed_tools: vec![],
        policy_path: None,
        sandbox_tier: IsolationLevel::L0,
        registered_at_unix_secs: 1,
    };
    let bad_rep = check_server_entry(&bad, Some(&strict));
    assert!(!bad_rep.ok);
    assert!(!bad_rep.policy_allowed);

    // Nonexistent policy_path fails closed.
    let missing_pol = McpServerEntry {
        name: "missing-pol".into(),
        command: host_safe_binary(),
        args: vec![],
        allowed_tools: vec![],
        policy_path: Some("nonexistent_wardline_policy_12345.toml".into()),
        sandbox_tier: IsolationLevel::L0,
        registered_at_unix_secs: 1,
    };
    let miss_rep = check_server_entry(&missing_pol, None);
    assert!(!miss_rep.ok);
    assert!(!miss_rep.policy_allowed);

    // Unisolated tier emits warning detail while reporting sandbox_supported = true.
    let uniso = McpServerEntry {
        name: "uniso".into(),
        command: host_safe_binary(),
        args: vec![],
        allowed_tools: vec![],
        policy_path: None,
        sandbox_tier: IsolationLevel::Unisolated,
        registered_at_unix_secs: 1,
    };
    let uniso_rep = check_server_entry(&uniso, None);
    assert!(uniso_rep.ok);
    assert!(uniso_rep.sandbox_supported);
    assert!(uniso_rep
        .details
        .iter()
        .any(|d| d.contains("unisolated tier weakens containment")));
}

// =========================================================================
// 5. Additional MCP edge-case tests
// =========================================================================

#[test]
fn mcp_server_fetch_rejects_unsupported_http_method() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(0));
    let resp = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {
                    "name": "wardline_fetch",
                    "arguments": { "method": "TRACE", "url": "https://api.github.com/" }
                }
            })
            .to_string(),
        )
        .expect("err");
    assert_eq!(resp["error"]["code"], -32602);
}

#[test]
fn mcp_server_tools_call_missing_name_returns_invalid_params() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(0));
    let resp = srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}"#)
        .expect("err");
    assert_eq!(resp["error"]["code"], -32602);
}

#[test]
fn mcp_server_escrow_commit_rejects_malformed_approval_ticket_uuid() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(0));
    let resp = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {
                    "name": "wardline_escrow_commit",
                    "arguments": { "approval_ticket_id": "not-a-valid-uuid" }
                }
            })
            .to_string(),
        )
        .expect("err");
    assert_eq!(resp["error"]["code"], -32602);
}

#[test]
fn mcp_server_opaque_inspect_missing_handle_returns_invalid_params() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(0));
    let resp = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "wardline_opaque_inspect", "arguments": {} }
            })
            .to_string(),
        )
        .expect("err");
    assert_eq!(resp["error"]["code"], -32602);
}

#[test]
fn mcp_server_render_learn_diff_is_none_when_learn_disabled() {
    let srv = McpServer::new(MockTransport::with_ok_replies(0));
    assert!(srv.render_learn_diff_toml(None).is_none());
}

#[test]
fn mcp_registry_load_rejects_corrupt_json_file() {
    let dir = TempDirGuard::new("reg-corrupt");
    let reg_path = dir.path.join("corrupt.json");
    fs::write(&reg_path, b"{not valid json").expect("write corrupt");
    assert!(McpRegistry::load(&reg_path).is_err());
}

#[test]
fn mcp_server_fs_write_prefers_content_b64_and_fetch_prefers_body_b64() {
    let mut srv = McpServer::new(MockTransport::with_ok_replies(2));
    let r1 = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {
                    "name": "wardline_fs_write",
                    "arguments": {
                        "path": "a.bin",
                        "content": "ignored",
                        "content_b64": B64.encode(b"\x00\x01\x02")
                    }
                }
            })
            .to_string(),
        )
        .expect("r1");
    assert_eq!(r1["result"]["isError"], false);

    let r2 = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "wardline_fetch",
                    "arguments": {
                        "method": "PUT",
                        "url": "https://api.github.com/repos/a/b",
                        "body": "ignored",
                        "body_b64": B64.encode(b"rawbytes")
                    }
                }
            })
            .to_string(),
        )
        .expect("r2");
    assert_eq!(r2["result"]["isError"], false);
}

#[test]
fn mcp_server_denied_without_remediation_omits_remediation_line() {
    let mock = MockTransport::with_replies(vec![Ok(GuardResponse::Denied {
        reason: "hard deny".into(),
        remediation: None,
    })]);
    let mut srv = McpServer::new(mock);
    let r = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "wardline_learn", "arguments": {} }
            })
            .to_string(),
        )
        .expect("resp");
    assert_eq!(r["result"]["isError"], true);
    let txt = r["result"]["content"][0]["text"].as_str().expect("text");
    assert_eq!(txt, "DENIED: hard deny");
}

#[test]
fn wrapped_proxy_empty_allowed_tools_permits_safe_tool_calls_to_forward() {
    let mut proxy = make_unisolated_proxy(&[]);
    let call = json!({
        "jsonrpc": "2.0", "id": 42, "method": "tools/call",
        "params": { "name": "any_safe_tool", "arguments": { "query": "rust" } }
    })
    .to_string();
    assert!(matches!(
        proxy.inspect_client_line(&call, MAX_RPC_FRAME_BYTES),
        ProxyFrameDecision::Forward(_)
    ));
}

#[test]
fn wrapped_proxy_records_learn_observations_for_allowed_tool_calls() {
    let mut proxy = make_unisolated_proxy(&["fetch_docs"]);
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "fetch_docs",
            "arguments": { "url": "https://api.github.com/repos/wardline/docs" }
        }
    })
    .to_string();
    let _ = proxy.inspect_client_line(&call, MAX_RPC_FRAME_BYTES);
    let diff = proxy
        .learn
        .as_ref()
        .expect("learn active")
        .render_toml_diff(None);
    assert!(diff.contains("fetch_docs"));
    assert!(diff.contains("https://api.github.com/repos/wardline/docs"));
}

// =========================================================================
// 6. H5 Operator-Bound Session Cert, Holder PoP & Structured error_kind tests
// =========================================================================

fn test_unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs()
}

struct InProcessGuardTransport {
    engine: GuardEngine,
}

impl GuardTransport for InProcessGuardTransport {
    fn send(&mut self, req: GuardRequest) -> Result<GuardResponse, String> {
        Ok(self.engine.handle_request(req))
    }
}

#[test]
fn operator_bound_cert_injects_into_cert_bearing_requests_and_omits_schema_field() {
    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let now = test_unix_now_secs();
    let cert = root
        .issue_root(
            "org/mcp/session-1",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![
                CapabilityScope::FsRead { root: ".".into() },
                CapabilityScope::FsWrite { root: ".".into() },
                CapabilityScope::Exec { binary: "*".into() },
                CapabilityScope::Net {
                    host_pattern: "api.github.com".into(),
                    path_prefix: "/".into(),
                    methods: vec![],
                },
            ],
        )
        .expect("issue operator cert");

    // Unbound server still exposes `cert_chain` on cert-bearing tool schemas.
    let mut unbound = McpServer::new(MockTransport::with_ok_replies(0));
    let unbound_list = unbound
        .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .expect("unbound tools/list");
    let unbound_exec = unbound_list["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .find(|t| t["name"] == "wardline_exec")
        .expect("wardline_exec");
    assert!(
        unbound_exec["inputSchema"]["properties"]
            .as_object()
            .expect("props")
            .contains_key("cert_chain"),
        "unbound server should expose cert_chain schema property"
    );

    // Operator-bound server omits `cert_chain` from every tool schema in `tools/list`.
    let (transport, log) = MockTransport::with_ok_replies_and_log(8);
    let mut srv = McpServer::new(transport).with_operator_cert(cert.clone(), None);
    let bound_list = srv
        .handle_json_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .expect("bound tools/list");
    for tool in bound_list["result"]["tools"].as_array().expect("tools") {
        let props = tool["inputSchema"]["properties"]
            .as_object()
            .expect("properties object");
        assert!(
            !props.contains_key("cert_chain"),
            "operator-bound tool '{}' must omit cert_chain from inputSchema",
            tool["name"]
        );
    }

    // All 7 cert-bearing calls automatically carry the operator cert; status ops do not.
    let calls = [
        json!({"name": "wardline_exec", "arguments": {"executable": "cargo"}}),
        json!({"name": "wardline_fetch", "arguments": {"method": "GET", "url": "https://api.github.com/repos/a/b"}}),
        json!({"name": "wardline_fs_read", "arguments": {"path": "README.md"}}),
        json!({"name": "wardline_fs_write", "arguments": {"path": "out.txt", "content": "hi"}}),
        json!({"name": "wardline_opaque_mint", "arguments": {"content_b64": B64.encode(b"secret")}}),
        json!({"name": "wardline_escrow_begin", "arguments": {"label": "tx"}}),
        json!({"name": "wardline_escrow_commit", "arguments": {}}),
        json!({"name": "wardline_learn", "arguments": {}}),
    ];
    for (i, params) in calls.into_iter().enumerate() {
        let resp = srv
            .handle_json_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": i + 10,
                    "method": "tools/call",
                    "params": params
                })
                .to_string(),
            )
            .expect("call resp");
        assert_eq!(resp["result"]["isError"], false, "call #{i} failed");
    }

    let sent = log.borrow();
    assert_eq!(sent.len(), 8);
    assert!(matches!(&sent[0], GuardRequest::RunTool { cert_chain: Some(c), .. } if c == &cert));
    assert!(matches!(&sent[1], GuardRequest::HttpFetch { cert_chain: Some(c), .. } if c == &cert));
    assert!(
        matches!(&sent[2], GuardRequest::BrokerFileRead { cert_chain: Some(c), .. } if c == &cert)
    );
    assert!(
        matches!(&sent[3], GuardRequest::BrokerFileWrite { cert_chain: Some(c), .. } if c == &cert)
    );
    assert!(matches!(&sent[4], GuardRequest::OpaqueMint { cert_chain: Some(c), .. } if c == &cert));
    assert!(
        matches!(&sent[5], GuardRequest::EscrowBegin { cert_chain: Some(c), .. } if c == &cert)
    );
    assert!(
        matches!(&sent[6], GuardRequest::EscrowCommit { cert_chain: Some(c), .. } if c == &cert)
    );
    assert!(matches!(&sent[7], GuardRequest::CapabilityLearn));
}

#[test]
fn dropping_or_swapping_cert_must_not_widen_rights() {
    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let now = test_unix_now_secs();
    let restricted_cert = root
        .issue_root(
            "org/mcp/restricted",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .expect("restricted cert");
    let wider_cert = root
        .issue_root(
            "org/mcp/wider",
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
        .expect("wider cert");

    let (transport, log) = MockTransport::with_ok_replies_and_log(2);
    let mut srv = McpServer::new(transport).with_operator_cert(restricted_cert, None);

    // Model attempts to swap in a wider cert_chain.
    let swap_resp = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "wardline_exec",
                    "arguments": {
                        "executable": "cargo",
                        "cert_chain": wider_cert
                    }
                }
            })
            .to_string(),
        )
        .expect("swap resp");
    assert_eq!(swap_resp["result"]["isError"], true);
    assert_eq!(swap_resp["result"]["error_kind"], "denied");
    let swap_txt = swap_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(swap_txt.contains(
        "cert_chain is operator-bound for this session and cannot be overridden by the model"
    ));

    // Model attempts to drop the cert by passing `"cert_chain": null`.
    let drop_resp = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "wardline_fs_read",
                    "arguments": {
                        "path": "README.md",
                        "cert_chain": null
                    }
                }
            })
            .to_string(),
        )
        .expect("drop resp");
    assert_eq!(drop_resp["result"]["isError"], true);
    assert_eq!(drop_resp["result"]["error_kind"], "denied");
    assert!(
        log.borrow().is_empty(),
        "rejected cert override attempts must never reach transport"
    );
}

#[test]
fn operator_bound_cert_with_holder_seed_signs_verifiable_pop_and_passes_guard_engine() {
    let root = CertAuthority::generate();
    let holder_seed = [0x77u8; 32];
    let holder = CertAuthority::from_seed(holder_seed);
    let now = test_unix_now_secs();
    let cert = root
        .issue_root(
            "org/mcp/pop-worker",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .expect("issue cert");
    let leaf_cert_id = cert.nodes[0].claim.cert_id;

    // 1. Inspect outgoing Authenticated envelope & verify CertProof cryptographically.
    let (transport, log) = MockTransport::with_ok_replies_and_log(2);
    let mut srv =
        McpServer::with_learn(transport).with_operator_cert(cert.clone(), Some(holder_seed));

    let read_resp = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "wardline_fs_read",
                    "arguments": { "path": "src/lib.rs" }
                }
            })
            .to_string(),
        )
        .expect("read resp");
    assert_eq!(read_resp["result"]["isError"], false);

    let learn_resp = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "wardline_learn", "arguments": {} }
            })
            .to_string(),
        )
        .expect("learn resp");
    assert_eq!(learn_resp["result"]["isError"], false);

    let sent = log.borrow();
    assert_eq!(sent.len(), 2);
    match &sent[0] {
        GuardRequest::Authenticated {
            request,
            cert_proof,
        } => {
            assert!(matches!(
                request.as_ref(),
                GuardRequest::BrokerFileRead { cert_chain: Some(c), .. } if c == &cert
            ));
            let digest = compute_request_pop_digest(request).expect("digest");
            verify_request_proof(
                &holder.public_key_bytes(),
                leaf_cert_id,
                &digest,
                cert_proof,
                test_unix_now_secs(),
                60,
            )
            .expect("holder PoP proof must verify cleanly");
        }
        other => panic!("expected GuardRequest::Authenticated, got {other:?}"),
    }
    assert!(matches!(&sent[1], GuardRequest::CapabilityLearn));
    assert!(srv
        .render_learn_diff_toml(None)
        .expect("learn diff")
        .contains("workspace_read"));

    // 2. End-to-end against live GuardEngine with require_holder_pop = true!
    let dir = TempDirGuard::new("mcp-pop-e2e");
    fs::write(dir.path.join("hello.txt"), b"pop-verified").expect("write hello.txt");
    let policy = CompiledPolicy::from_toml_str(
        r#"
version = 1
name = "mcp-pop-e2e"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
"#,
    )
    .expect("policy");
    let engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir: dir.path.clone(),
        vault: None,
        approvals: None,
        crl: None,
        revocation_list: None,
        budgets: None,
        session_state: None,
        wal: None,
        cert_root_pubkey: Some(root.public_key_bytes()),
        require_cert: true,
    })
    .with_require_holder_pop(true);

    let mut e2e_srv = McpServer::new(InProcessGuardTransport { engine })
        .with_operator_cert(cert, Some(holder_seed));
    let e2e_resp = e2e_srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "wardline_fs_read",
                    "arguments": { "path": "hello.txt" }
                }
            })
            .to_string(),
        )
        .expect("e2e resp");
    assert_eq!(e2e_resp["result"]["isError"], false, "got {e2e_resp:?}");
    assert!(e2e_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text")
        .contains(&B64.encode(b"pop-verified")));
}

#[test]
fn mcp_server_emits_structured_error_kind_for_exit_code_mapping() {
    let ticket = Uuid::new_v4();
    let mock = MockTransport::with_replies(vec![
        Ok(GuardResponse::ApprovalRequired {
            ticket_id: ticket,
            action_digest_hex: "001122".into(),
            scope_key: "fs_write:a.txt".into(),
            reason: "needs review".into(),
        }),
        Ok(GuardResponse::Denied {
            reason: "policy blocked".into(),
            remediation: None,
        }),
        Ok(GuardResponse::Error {
            code: "boom".into(),
            message: "failure".into(),
        }),
    ]);
    let mut srv = McpServer::new(mock);
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "wardline_learn", "arguments": {} }
    })
    .to_string();

    let r_app = srv.handle_json_line(&call).expect("approval");
    assert_eq!(r_app["result"]["error_kind"], "approval_required");
    assert_eq!(
        r_app["result"]["content"][0]["error_kind"],
        "approval_required"
    );
    let app_payload: Value = serde_json::from_str(
        r_app["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("approval JSON payload");
    assert_eq!(app_payload["error_kind"], "approval_required");
    assert_eq!(app_payload["status"], "approval_required");

    let r_den = srv.handle_json_line(&call).expect("denied");
    assert_eq!(r_den["result"]["error_kind"], "denied");
    assert_eq!(r_den["result"]["content"][0]["error_kind"], "denied");

    let r_err = srv.handle_json_line(&call).expect("error");
    assert_eq!(r_err["result"]["error_kind"], "runtime_error");
    assert_eq!(r_err["result"]["content"][0]["error_kind"], "runtime_error");
}

#[test]
fn b_m6_operator_bound_cert_and_pop_attach_to_mutating_control_tools() {
    let root = CertAuthority::generate();
    let holder_seed = [0x88u8; 32];
    let holder = CertAuthority::from_seed(holder_seed);
    let now = test_unix_now_secs();
    let cert = root
        .issue_root(
            "org/mcp/ctrl-op",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::FsWrite { root: ".".into() }],
        )
        .expect("issue ctrl cert");
    let leaf_cert_id = cert.nodes[0].claim.cert_id;

    let (transport, log) = MockTransport::with_ok_replies_and_log(3);
    let mut srv = McpServer::new(transport).with_operator_cert(cert.clone(), Some(holder_seed));

    let calls = [
        json!({"name": "wardline_session_advance", "arguments": {"target_phase": "run"}}),
        json!({"name": "wardline_escrow_rollback", "arguments": {}}),
        json!({"name": "wardline_policy_reload", "arguments": {}}),
    ];
    for (i, params) in calls.into_iter().enumerate() {
        let resp = srv
            .handle_json_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": i + 1,
                    "method": "tools/call",
                    "params": params
                })
                .to_string(),
            )
            .expect("call resp");
        assert_eq!(resp["result"]["isError"], false, "ctrl call #{i} failed");
    }

    let sent = log.borrow();
    assert_eq!(sent.len(), 3);
    for (i, req) in sent.iter().enumerate() {
        match req {
            GuardRequest::Authenticated {
                request,
                cert_proof,
            } => {
                match (i, request.as_ref()) {
                    (
                        0,
                        GuardRequest::SessionAdvancePhase {
                            target_phase: SessionPhase::Run,
                            cert_chain: Some(c),
                        },
                    )
                    | (
                        1,
                        GuardRequest::EscrowRollback {
                            cert_chain: Some(c),
                        },
                    )
                    | (
                        2,
                        GuardRequest::PolicyReload {
                            cert_chain: Some(c),
                        },
                    ) => {
                        assert_eq!(c, &cert);
                    }
                    other => panic!("unexpected inner control request #{i}: {other:?}"),
                }
                let digest = compute_request_pop_digest(request).expect("digest");
                verify_request_proof(
                    &holder.public_key_bytes(),
                    leaf_cert_id,
                    &digest,
                    cert_proof,
                    test_unix_now_secs(),
                    60,
                )
                .expect("holder PoP must verify on mutating control RPC");
            }
            other => panic!("expected Authenticated wrapper for ctrl call #{i}, got {other:?}"),
        }
    }
}

// =========================================================================
// 7. v1.1 Subagent MCP tools, agent_id scoping, PoP & HTTP slice helper tests
// =========================================================================

#[test]
fn mcp_server_routes_subagent_spawn_list_revoke_and_scoped_tool_calls_with_pop() {
    let root = CertAuthority::generate();
    let holder_seed = [0x99u8; 32];
    let holder = CertAuthority::from_seed(holder_seed);
    let now = test_unix_now_secs();
    let cert = root
        .issue_root(
            "org/mcp/subagent-op",
            holder.public_key_bytes(),
            now - 10,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            vec![
                CapabilityScope::FsRead { root: ".".into() },
                CapabilityScope::Exec { binary: "*".into() },
            ],
        )
        .expect("issue subagent op cert");
    let leaf_cert_id = cert.nodes[0].claim.cert_id;

    let (transport, log) = MockTransport::with_ok_replies_and_log(6);
    let mut srv =
        McpServer::with_learn(transport).with_operator_cert(cert.clone(), Some(holder_seed));

    let calls = [
        json!({
            "name": "wardline_subagent_spawn",
            "arguments": {
                "label": "researcher",
                "parent_agent_id": "root-agent",
                "max_actions": 25,
                "initial_phase": "setup",
                "isolated_escrow": true
            }
        }),
        json!({
            "name": "wardline_subagent_list",
            "arguments": {}
        }),
        json!({
            "name": "wardline_fs_read",
            "arguments": {
                "path": "src/lib.rs",
                "agent_id": "agent-123"
            }
        }),
        json!({
            "name": "wardline_exec",
            "arguments": {
                "executable": "cargo",
                "args": ["check"],
                "agent_id": "agent-123"
            }
        }),
        json!({
            "name": "wardline_provenance_status",
            "arguments": {
                "agent_id": "agent-123"
            }
        }),
        json!({
            "name": "wardline_subagent_revoke",
            "arguments": {
                "agent_id": "agent-123",
                "reason": "task complete"
            }
        }),
    ];

    for (idx, params) in calls.into_iter().enumerate() {
        let resp = srv
            .handle_json_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": idx + 1,
                    "method": "tools/call",
                    "params": params
                })
                .to_string(),
            )
            .expect("tool resp");
        assert_eq!(resp["result"]["isError"], false, "call #{idx} failed");
    }

    // Invalid empty label / empty agent_id rejected with -32602.
    let bad_spawn = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 90,
                "method": "tools/call",
                "params": {
                    "name": "wardline_subagent_spawn",
                    "arguments": { "label": "   " }
                }
            })
            .to_string(),
        )
        .expect("bad spawn");
    assert_eq!(bad_spawn["error"]["code"], -32602);

    let bad_revoke = srv
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 91,
                "method": "tools/call",
                "params": {
                    "name": "wardline_subagent_revoke",
                    "arguments": { "agent_id": "" }
                }
            })
            .to_string(),
        )
        .expect("bad revoke");
    assert_eq!(bad_revoke["error"]["code"], -32602);

    let sent = log.borrow();
    assert_eq!(sent.len(), 6);

    // 0: SubagentSpawn wrapped in Authenticated with injected cert_chain and verifiable PoP
    match &sent[0] {
        GuardRequest::Authenticated {
            request,
            cert_proof,
        } => {
            assert!(matches!(
                request.as_ref(),
                GuardRequest::SubagentSpawn {
                    label,
                    parent_agent_id: Some(parent),
                    max_actions: Some(25),
                    initial_phase: Some(SessionPhase::Setup),
                    isolated_escrow: true,
                    cert_chain: Some(c),
                } if label == "researcher" && parent == "root-agent" && c == &cert
            ));
            let digest = compute_request_pop_digest(request).expect("digest");
            verify_request_proof(
                &holder.public_key_bytes(),
                leaf_cert_id,
                &digest,
                cert_proof,
                test_unix_now_secs(),
                60,
            )
            .expect("SubagentSpawn PoP must verify");
        }
        other => panic!("expected Authenticated(SubagentSpawn), got {other:?}"),
    }

    // 1: SubagentList wrapped in Authenticated with injected cert_chain
    match &sent[1] {
        GuardRequest::Authenticated { request, .. } => {
            assert!(matches!(
                request.as_ref(),
                GuardRequest::SubagentList { cert_chain: Some(c) } if c == &cert
            ));
        }
        other => panic!("expected Authenticated(SubagentList), got {other:?}"),
    }

    // 2: Scoped BrokerFileRead wrapped in Authenticated (Scoped INSIDE Authenticated!)
    match &sent[2] {
        GuardRequest::Authenticated {
            request,
            cert_proof,
        } => {
            match request.as_ref() {
                GuardRequest::Scoped {
                    agent_id,
                    request: inner,
                } => {
                    assert_eq!(agent_id, "agent-123");
                    assert!(matches!(
                        inner.as_ref(),
                        GuardRequest::BrokerFileRead { path, cert_chain: Some(c), .. }
                            if path == "src/lib.rs" && c == &cert
                    ));
                }
                other => panic!("expected Scoped inside Authenticated, got {other:?}"),
            }
            let digest = compute_request_pop_digest(request).expect("digest");
            verify_request_proof(
                &holder.public_key_bytes(),
                leaf_cert_id,
                &digest,
                cert_proof,
                test_unix_now_secs(),
                60,
            )
            .expect("Scoped BrokerFileRead PoP must verify");
        }
        other => panic!("expected Authenticated(Scoped(BrokerFileRead)), got {other:?}"),
    }

    // 3: Scoped RunTool wrapped in Authenticated
    assert!(matches!(
        &sent[3],
        GuardRequest::Authenticated { request, .. }
            if matches!(
                request.as_ref(),
                GuardRequest::Scoped { agent_id, request: inner }
                    if agent_id == "agent-123"
                        && matches!(inner.as_ref(), GuardRequest::RunTool { executable, cert_chain: Some(_), .. } if executable == "cargo")
            )
    ));

    // 4: Scoped ProvenanceStatus (non-cert-bearing) stays Scoped
    assert!(matches!(
        &sent[4],
        GuardRequest::Scoped { agent_id, request }
            if agent_id == "agent-123" && matches!(request.as_ref(), GuardRequest::ProvenanceStatus)
    ));

    // 5: SubagentRevoke wrapped in Authenticated with injected cert_chain
    match &sent[5] {
        GuardRequest::Authenticated { request, .. } => {
            assert!(matches!(
                request.as_ref(),
                GuardRequest::SubagentRevoke {
                    agent_id,
                    reason: Some(r),
                    cert_chain: Some(c),
                } if agent_id == "agent-123" && r == "task complete" && c == &cert
            ));
        }
        other => panic!("expected Authenticated(SubagentRevoke), got {other:?}"),
    }

    // LearnRecorder must have recursed through Authenticated -> Scoped to record cargo & src/
    let diff = srv.render_learn_diff_toml(None).expect("learn diff");
    assert!(diff.contains("cargo"));
    assert!(diff.contains("workspace_read"));
}

#[test]
fn http_parse_request_slice_decodes_valid_and_chunked_and_rejects_smuggling() {
    let raw = b"POST /mcp?v=1 HTTP/1.1\r\nHost: 127.0.0.1:8788\r\nContent-Length: 4\r\n\r\nping";
    let (method, path, headers, body) =
        wardline_mcp::http::parse_http_request_slice(raw, 1024).expect("valid request");
    assert_eq!(method, "POST");
    assert_eq!(path, "/mcp");
    assert_eq!(headers.len(), 2);
    assert_eq!(body, b"ping");

    let chunked = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let (_, _, _, chunked_body) =
        wardline_mcp::http::parse_http_request_slice(chunked, 1024).expect("valid chunked");
    assert_eq!(chunked_body, b"hello");

    let smuggled = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert!(wardline_mcp::http::parse_http_request_slice(smuggled, 1024).is_err());
}

#[test]
fn a1_l1_rejects_explicit_empty_or_whitespace_agent_id_with_invalid_params() {
    let (transport, log) = MockTransport::with_ok_replies_and_log(4);
    let mut srv = McpServer::new(transport);

    // Explicit empty or whitespace-only `agent_id` MUST fail with -32602 (never silently fall back to root).
    for (id, tool_name, bad_args) in [
        (
            1,
            "wardline_fs_read",
            json!({ "path": "src/lib.rs", "agent_id": "" }),
        ),
        (
            2,
            "wardline_exec",
            json!({ "executable": "cargo", "agent_id": "   \t\n  " }),
        ),
        (3, "wardline_provenance_status", json!({ "agent_id": "" })),
        (
            4,
            "wardline_fs_read",
            json!({ "path": "src/lib.rs", "agent_id": 42 }),
        ),
    ] {
        let resp = srv
            .handle_json_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": tool_name, "arguments": bad_args }
                })
                .to_string(),
            )
            .expect("error response");
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected -32602 for {tool_name} call #{id}, got {resp}"
        );
    }
    assert!(
        log.borrow().is_empty(),
        "invalid agent_id calls must never reach transport"
    );

    // Absent `agent_id` and explicit `"agent_id": null` still run unscoped (root),
    // while a valid non-empty string wraps in `GuardRequest::Scoped`.
    for (id, arguments) in [
        (10, json!({ "path": "src/lib.rs" })),
        (11, json!({ "path": "src/lib.rs", "agent_id": null })),
        (
            12,
            json!({ "path": "src/lib.rs", "agent_id": "  worker-1  " }),
        ),
    ] {
        let resp = srv
            .handle_json_line(
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": "wardline_fs_read", "arguments": arguments }
                })
                .to_string(),
            )
            .expect("ok response");
        assert_eq!(resp["result"]["isError"], false);
    }

    let sent = log.borrow();
    assert_eq!(sent.len(), 3);
    assert!(matches!(&sent[0], GuardRequest::BrokerFileRead { .. }));
    assert!(matches!(&sent[1], GuardRequest::BrokerFileRead { .. }));
    assert!(matches!(
        &sent[2],
        GuardRequest::Scoped { agent_id, request }
            if agent_id == "worker-1" && matches!(request.as_ref(), GuardRequest::BrokerFileRead { .. })
    ));
}
