#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use uuid::Uuid;
use wardline_log::{is_tainted_marker_present, tainted_marker_path, AuditEvent, WalWriter};

const WARDLINE_BIN: &str = env!("CARGO_BIN_EXE_wardline");
const MAX_SSE_CONNS: usize = 8;
const MAX_RECENT_EVENTS: usize = 50;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let raw = std::env::temp_dir().join(format!(
            "wardline_console_e2e_{}_{}_{}",
            tag,
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&raw);
        fs::create_dir_all(&raw).expect("create temp test dir");
        let path = fs::canonicalize(&raw).unwrap_or(raw);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ConsoleProcessGuard {
    child: Child,
    _stdout: BufReader<std::process::ChildStdout>,
    addr: SocketAddr,
    token: String,
}

impl ConsoleProcessGuard {
    fn spawn(log_path: &Path, pipe_name: &str) -> Self {
        let mut child = Command::new(WARDLINE_BIN)
            .args([
                "console",
                "--bind",
                "127.0.0.1:0",
                "--log",
                &log_path.to_string_lossy(),
                "--pipe",
                pipe_name,
                "--refresh-ms",
                "100",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn wardline console");

        let stdout = child.stdout.take().expect("capture console stdout");
        let mut reader = BufReader::new(stdout);
        let mut url_str: Option<String> = None;
        let mut token_str: Option<String> = None;
        let mut line = String::new();

        for _ in 0..16 {
            line.clear();
            let n = reader.read_line(&mut line).expect("read console banner");
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("URL:") {
                url_str = Some(rest.trim().to_string());
            } else if let Some(rest) = trimmed.strip_prefix("Auth Token:") {
                token_str = Some(rest.trim().to_string());
            } else if trimmed.starts_with("Audit WAL:") && url_str.is_some() && token_str.is_some()
            {
                break;
            }
        }

        let (Some(url), Some(token)) = (url_str, token_str) else {
            let _ = child.kill();
            let out = child.wait_with_output().expect("collect failed console");
            panic!(
                "wardline console did not emit URL/Auth Token banner; stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        };

        let host_port = url
            .strip_prefix("http://")
            .unwrap_or_else(|| panic!("unexpected console URL format: {url}"));
        let addr: SocketAddr = host_port
            .parse()
            .unwrap_or_else(|e| panic!("invalid console bind addr '{host_port}': {e}"));

        Self {
            child,
            _stdout: reader,
            addr,
            token,
        }
    }
}

impl Drop for ConsoleProcessGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn absent_pipe_name(dir: &Path) -> String {
    #[cfg(windows)]
    {
        let _ = dir;
        format!(
            r"\\.\pipe\wardline_console_e2e_absent_{}",
            Uuid::new_v4().simple()
        )
    }
    #[cfg(unix)]
    {
        dir.join(format!("absent_{}.sock", Uuid::new_v4().simple()))
            .to_string_lossy()
            .into_owned()
    }
}

fn send_raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect console");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    stream.flush().expect("flush request");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn parse_http_response(raw: &str) -> (u16, String, String) {
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response: {raw:?}"));
    let status_line = head.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("invalid status line: {status_line:?}"));
    (status, head.to_string(), body.to_string())
}

#[test]
fn console_e2e_sse_rejects_query_token_streams_with_bearer_and_enforces_host_and_subquota() {
    let tmp = TempDirGuard::new("sse_and_security");
    let log_path = tmp.path().join("audit.wlog");
    let pipe = absent_pipe_name(tmp.path());

    // Seed 65 WAL frames to also verify bounded MAX_RECENT_EVENTS tail window (S5B-M2).
    let total_frames = (MAX_RECENT_EVENTS as u64) + 15;
    let writer = WalWriter::new(&log_path, None, 1).expect("create WAL");
    for i in 0..total_frames {
        writer
            .append(
                1_700_000_000_000 + i * 10,
                AuditEvent::PolicyDecision {
                    action: format!("exec:task-{i}"),
                    decision: "allow".into(),
                    reason: "ok".into(),
                    rule_id: Some("exec.allow".into()),
                    cert_id: None,
                },
            )
            .expect("append WAL frame");
    }

    let proc_guard = ConsoleProcessGuard::spawn(&log_path, &pipe);
    let addr = proc_guard.addr;
    let port = addr.port();
    let token = &proc_guard.token;

    // S5B-L1: Missing Host on HTTP/1.1 -> 400; missing port -> 403; matching Host -> 200.
    let (st_no_host, _, _) =
        parse_http_response(&send_raw_http(addr, "GET /api/health HTTP/1.1\r\n\r\n"));
    assert_eq!(st_no_host, 400);

    let (st_no_port, _, _) = parse_http_response(&send_raw_http(
        addr,
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    ));
    assert_eq!(st_no_port, 403);

    let (st_localhost, _, _) = parse_http_response(&send_raw_http(
        addr,
        &format!("GET /api/health HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"),
    ));
    assert_eq!(st_localhost, 200);

    // S5B-M1: GET /api/events?token=<valid> MUST return 401 (no query-string Bearer acceptance).
    let (st_query_sse, _, _) = parse_http_response(&send_raw_http(
        addr,
        &format!("GET /api/events?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    ));
    assert_eq!(
        st_query_sse, 401,
        "GET /api/events?token=<valid> must be rejected with 401"
    );

    // S5B-M1: GET /api/events with Authorization: Bearer streams verified WAL frames.
    let sse_req = format!(
        "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
    );
    {
        let mut sse_stream = TcpStream::connect(addr).expect("connect SSE");
        sse_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set SSE timeout");
        sse_stream
            .write_all(sse_req.as_bytes())
            .expect("write SSE request");
        sse_stream.flush().expect("flush SSE request");

        let mut received = String::new();
        let mut buf = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match sse_stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    received.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if received.contains("event: wal") && received.contains("exec:task-64") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        assert!(
            received.contains("Content-Type: text/event-stream; charset=utf-8"),
            "missing SSE content-type: {received}"
        );
        assert!(
            received.contains("event: wal") && received.contains("exec:task-64"),
            "expected tail WAL frames over Bearer SSE, got: {received}"
        );
    }

    // S5B-M2: Snapshot verifies full WAL count while bounding recent_events to MAX_RECENT_EVENTS.
    let (st_snap, _, body_snap) = parse_http_response(&send_raw_http(
        addr,
        &format!(
            "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
        ),
    ));
    assert_eq!(st_snap, 200);
    let snap: Value = serde_json::from_str(&body_snap).expect("parse snapshot JSON");
    assert_eq!(snap["wal"]["valid"], true);
    assert_eq!(snap["wal"]["total_frames"], total_frames);
    let recent = snap["wal"]["recent_events"]
        .as_array()
        .expect("recent_events array");
    assert_eq!(recent.len(), MAX_RECENT_EVENTS);
    assert_eq!(recent[0]["seq"], 15);
    assert_eq!(recent[MAX_RECENT_EVENTS - 1]["seq"], total_frames - 1);

    // S5B-H2: Chunked request exceeding 256 chunks returns 413 Payload Too Large.
    let mut oversized_chunks = format!(
        "POST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    for _ in 0..257 {
        oversized_chunks.push_str("1\r\na\r\n");
    }
    oversized_chunks.push_str("0\r\n\r\n");
    let (st_chunks, _, _) = parse_http_response(&send_raw_http(addr, &oversized_chunks));
    assert_eq!(st_chunks, 413);

    // S5B-H2: Fill all MAX_SSE_CONNS slots -> 9th SSE gets 503, control-plane POST /api/panic still gets 200!
    let mut held_sse = Vec::with_capacity(MAX_SSE_CONNS);
    for _ in 0..MAX_SSE_CONNS {
        let mut s = TcpStream::connect(addr).expect("connect SSE slot");
        s.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set SSE slot timeout");
        s.write_all(sse_req.as_bytes()).expect("write SSE slot req");
        s.flush().expect("flush SSE slot req");
        let mut hdr = [0u8; 256];
        let n = s.read(&mut hdr).expect("read SSE header");
        let head = String::from_utf8_lossy(&hdr[..n]);
        assert!(head.contains("200 OK"), "expected 200 OK SSE, got {head:?}");
        held_sse.push(s);
    }

    let (st_9th, _, _) = parse_http_response(&send_raw_http(addr, &sse_req));
    assert_eq!(st_9th, 503, "9th SSE stream must hit MAX_SSE_CONNS limit");

    // S5B-H1 + S5B-H2: Control-plane POST /api/panic works under SSE saturation and never truncates marker on retry.
    let panic_body = r#"{"reason":"e2e panic freeze under SSE load"}"#;
    let panic_req = format!(
        "POST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{panic_body}",
        panic_body.len()
    );
    let (st_p1, _, body_p1) = parse_http_response(&send_raw_http(addr, &panic_req));
    assert_eq!(st_p1, 200, "first panic failed: {body_p1}");
    assert!(is_tainted_marker_present(&log_path));
    let marker_path = tainted_marker_path(&log_path);
    let marker_first = fs::read_to_string(&marker_path).expect("read initial .tainted");

    let panic_body_2 = r#"{"reason":"second panic must preserve original marker"}"#;
    let panic_req_2 = format!(
        "POST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{panic_body_2}",
        panic_body_2.len()
    );
    let (st_p2, _, body_p2) = parse_http_response(&send_raw_http(addr, &panic_req_2));
    assert_eq!(st_p2, 200, "second panic failed: {body_p2}");
    let p2_json: Value = serde_json::from_str(&body_p2).expect("parse second panic JSON");
    assert_eq!(p2_json["already_frozen"], true);
    let marker_second = fs::read_to_string(&marker_path).expect("read preserved .tainted");
    assert_eq!(
        marker_first, marker_second,
        ".tainted marker must not be truncated or overwritten on repeat panic"
    );

    drop(held_sse);
}
