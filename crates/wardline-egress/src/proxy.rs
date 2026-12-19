#![forbid(unsafe_code)]

use std::hint::black_box;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use wardline_core::capability::host_matches_pattern;
use wardline_core::NetMethod;
use wardline_policy::{method_is_token, CompiledPolicy, DestinationRule, EgressMode};
use wardline_vault::{SecretBytes, VaultStore};
use zeroize::{Zeroize, Zeroizing};

use crate::budgets::{BudgetStore, InFlightBudgetGuard, GLOBAL_BUDGET_KEY};
use crate::client::{
    compute_deadline, connect_pinned, is_explicit_loopback_host, is_valid_http_header_name,
    is_valid_http_header_value_bytes, parse_content_length_strict,
    resolve_and_pin_with_test_loopback, trim_http_ows, validate_host_name_with_test_loopback,
    EgressClient, EgressRequest,
};
use crate::stream::{
    read_response_head_streaming, scrub_headers, HeadReadFailure, IncrementalChunkedDecoder,
    StreamScrubber,
};
use crate::EgressError;

const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const ACCEPT_POLL_MS: u64 = 10;
const TUNNEL_POLL_MS: u64 = 100;

/// Configuration for the transparent Wardline HTTP/HTTPS/SSE egress proxy.
#[derive(Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub bind_addr: String,
    pub auth_token: Option<String>,
    pub allow_connect_tunnel: bool,
    pub allow_loopback_upstream_for_tests: bool,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    pub connect_timeout_ms: u64,
    pub io_timeout_ms: u64,
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("bind_addr", &self.bind_addr)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allow_connect_tunnel", &self.allow_connect_tunnel)
            .field(
                "allow_loopback_upstream_for_tests",
                &self.allow_loopback_upstream_for_tests,
            )
            .field("max_request_bytes", &self.max_request_bytes)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("io_timeout_ms", &self.io_timeout_ms)
            .finish()
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:0".to_string(),
            auth_token: None,
            allow_connect_tunnel: true,
            allow_loopback_upstream_for_tests: false,
            max_request_bytes: 2 * 1024 * 1024,
            max_response_bytes: 16 * 1024 * 1024,
            connect_timeout_ms: 10_000,
            io_timeout_ms: 30_000,
        }
    }
}

/// Point-in-time snapshot of transparent egress proxy counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatsSnapshot {
    pub requests_total: u64,
    pub requests_allowed: u64,
    pub requests_denied: u64,
    pub tunnels_opened: u64,
    pub bytes_proxied: u64,
    pub secrets_injected: u64,
    pub secrets_scrubbed: u64,
}

/// Thread-safe atomic counters tracking egress proxy traffic, denials, tunnels, and secret redaction.
#[derive(Debug, Default)]
pub struct ProxyStats {
    requests_total: AtomicU64,
    requests_allowed: AtomicU64,
    requests_denied: AtomicU64,
    tunnels_opened: AtomicU64,
    bytes_proxied: AtomicU64,
    secrets_injected: AtomicU64,
    secrets_scrubbed: AtomicU64,
}

impl ProxyStats {
    /// Creates a new zero-initialized stats tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Captures a consistent snapshot of all counters.
    pub fn snapshot(&self) -> ProxyStatsSnapshot {
        ProxyStatsSnapshot {
            requests_total: self.requests_total.load(Ordering::Acquire),
            requests_allowed: self.requests_allowed.load(Ordering::Acquire),
            requests_denied: self.requests_denied.load(Ordering::Acquire),
            tunnels_opened: self.tunnels_opened.load(Ordering::Acquire),
            bytes_proxied: self.bytes_proxied.load(Ordering::Acquire),
            secrets_injected: self.secrets_injected.load(Ordering::Acquire),
            secrets_scrubbed: self.secrets_scrubbed.load(Ordering::Acquire),
        }
    }
}

/// Running handle for a transparent Wardline egress proxy listener.
pub struct EgressProxyHandle {
    bind_addr: SocketAddr,
    auth_token: Option<Zeroizing<String>>,
    stats: Arc<ProxyStats>,
    shutdown: Arc<AtomicBool>,
    active_workers: Arc<AtomicUsize>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl std::fmt::Debug for EgressProxyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressProxyHandle")
            .field("bind_addr", &self.bind_addr)
            .field("has_auth_token", &self.auth_token.is_some())
            .field("stats", &self.stats.snapshot())
            .finish()
    }
}

impl EgressProxyHandle {
    /// Returns the actual bound socket address (including resolved ephemeral port when `:0` was configured).
    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// Returns the configured proxy authentication token, if any.
    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_deref().map(String::as_str)
    }

    /// Returns a point-in-time snapshot of proxy traffic and security counters.
    pub fn stats(&self) -> ProxyStatsSnapshot {
        self.stats.snapshot()
    }

    /// Signals the accept loop and active tunnels to shut down promptly.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Signals shutdown and waits for the accept loop and active connection workers to terminate cleanly.
    pub fn join(mut self) {
        self.shutdown();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        while self.active_workers.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for EgressProxyHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ProxyContext {
    policy: Arc<CompiledPolicy>,
    vault: Option<Arc<VaultStore>>,
    budgets: Option<Arc<BudgetStore>>,
    config: ProxyConfig,
    auth_token: Option<Zeroizing<String>>,
    stats: Arc<ProxyStats>,
    shutdown: Arc<AtomicBool>,
}

struct ActiveWorkerGuard(Arc<AtomicUsize>);

impl Drop for ActiveWorkerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn validate_bind_target(
    bind_addr: &str,
    has_auth_token: bool,
) -> Result<Vec<SocketAddr>, EgressError> {
    let trimmed = bind_addr.trim();
    if trimmed.is_empty() {
        return Err(EgressError::PolicyDenied(
            "proxy bind_addr must not be empty".into(),
        ));
    }
    let addrs: Vec<SocketAddr> = if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        vec![sa]
    } else {
        trimmed
            .to_socket_addrs()
            .map_err(|e| {
                EgressError::Transport(format!("invalid proxy bind_addr '{trimmed}': {e}"))
            })?
            .collect()
    };
    if addrs.is_empty() {
        return Err(EgressError::Transport(format!(
            "proxy bind_addr '{trimmed}' resolved to no addresses"
        )));
    }
    if !has_auth_token && addrs.iter().any(|sa| !sa.ip().is_loopback()) {
        return Err(EgressError::PolicyDenied(format!(
            "refusing non-loopback proxy bind '{trimmed}' without auth_token (fail-closed)"
        )));
    }
    Ok(addrs)
}

/// Starts the pure-Rust transparent egress proxy enforcing [`CompiledPolicy`], DNS SSRF pinning,
/// durable [`BudgetStore`] limits, vault secret injection, and cross-chunk secret scrubbing.
pub fn start_egress_proxy(
    policy: Arc<CompiledPolicy>,
    vault: Option<Arc<VaultStore>>,
    budgets: Option<Arc<BudgetStore>>,
    mut config: ProxyConfig,
) -> Result<EgressProxyHandle, EgressError> {
    if config.max_request_bytes == 0 || config.max_response_bytes == 0 {
        return Err(EgressError::PolicyDenied(
            "proxy max_request_bytes and max_response_bytes must be greater than zero".into(),
        ));
    }
    let auth_token = match config.auth_token.take() {
        Some(mut tok) => {
            if tok.trim().is_empty() {
                tok.zeroize();
                return Err(EgressError::PolicyDenied(
                    "proxy auth_token cannot be empty or whitespace-only".into(),
                ));
            }
            Some(Zeroizing::new(tok))
        }
        None => None,
    };

    let bind_candidates = validate_bind_target(&config.bind_addr, auth_token.is_some())?;
    let listener = TcpListener::bind(bind_candidates.as_slice()).map_err(|e| {
        EgressError::Transport(format!(
            "failed to bind egress proxy on '{}': {e}",
            config.bind_addr
        ))
    })?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| EgressError::Transport(format!("failed reading proxy local_addr: {e}")))?;
    if auth_token.is_none() && !local_addr.ip().is_loopback() {
        return Err(EgressError::PolicyDenied(format!(
            "refusing non-loopback proxy listener on '{local_addr}' without auth_token"
        )));
    }
    listener.set_nonblocking(true).map_err(|e| {
        EgressError::Transport(format!("failed setting proxy listener non-blocking: {e}"))
    })?;

    let stats = Arc::new(ProxyStats::new());
    let shutdown = Arc::new(AtomicBool::new(false));
    let active_workers = Arc::new(AtomicUsize::new(0));

    let ctx = Arc::new(ProxyContext {
        policy,
        vault,
        budgets,
        config,
        auth_token: auth_token
            .as_ref()
            .map(|t| Zeroizing::new(t.as_str().to_string())),
        stats: Arc::clone(&stats),
        shutdown: Arc::clone(&shutdown),
    });

    let loop_shutdown = Arc::clone(&shutdown);
    let loop_workers = Arc::clone(&active_workers);
    let accept_thread = thread::Builder::new()
        .name("wardline-egress-proxy".to_string())
        .spawn(move || {
            while !loop_shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _peer)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut cur = loop_workers.load(Ordering::Acquire);
                        let reserved = loop {
                            if cur >= MAX_CONCURRENT_CONNECTIONS {
                                break false;
                            }
                            match loop_workers.compare_exchange_weak(
                                cur,
                                cur + 1,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => break true,
                                Err(next) => cur = next,
                            }
                        };
                        if !reserved {
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
                            let _ = write_json_error(
                                &mut stream,
                                503,
                                "proxy_overloaded",
                                "maximum concurrent proxy connections reached",
                                None,
                            );
                            continue;
                        }
                        let guard = ActiveWorkerGuard(Arc::clone(&loop_workers));
                        let worker_ctx = Arc::clone(&ctx);
                        let spawn_res = thread::Builder::new()
                            .name("wardline-proxy-conn".to_string())
                            .spawn(move || {
                                let _guard = guard;
                                handle_client_connection(stream, worker_ctx);
                            });
                        if spawn_res.is_err() {
                            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => {
                        if !loop_shutdown.load(Ordering::Acquire) {
                            thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
                        }
                    }
                }
            }
        })
        .map_err(|e| EgressError::Transport(format!("failed spawning proxy thread: {e}")))?;

    Ok(EgressProxyHandle {
        bind_addr: local_addr,
        auth_token,
        stats,
        shutdown,
        active_workers,
        accept_thread: Some(accept_thread),
    })
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = u8::from(a.len() != b.len());
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= ba ^ bb;
    }
    black_box(diff) == 0
}

fn verify_proxy_auth(headers: &[(String, String)], expected: Option<&str>) -> bool {
    let Some(expected_tok) = expected else {
        return true;
    };
    let expected_bytes = expected_tok.as_bytes();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("x-wardline-proxy-token") {
            if ct_eq(value.trim().as_bytes(), expected_bytes) {
                return true;
            }
        } else if name.eq_ignore_ascii_case("proxy-authorization") {
            let trimmed = value.trim();
            if trimmed
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
            {
                let candidate = trimmed[7..].trim();
                if ct_eq(candidate.as_bytes(), expected_bytes) {
                    return true;
                }
            } else if trimmed
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case("basic "))
            {
                let b64_part = trimmed[6..].trim();
                if let Ok(mut decoded) = B64.decode(b64_part) {
                    let matched = decoded
                        .iter()
                        .position(|&b| b == b':')
                        .is_some_and(|colon| ct_eq(&decoded[colon + 1..], expected_bytes));
                    decoded.zeroize();
                    if matched {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn http_reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Response",
    }
}

fn scrub_error_reason(
    reason: &str,
    secrets: Option<&[(String, SecretBytes)]>,
    vault: Option<&VaultStore>,
) -> String {
    if let Some(pairs) = secrets {
        if pairs.is_empty() {
            return reason.to_string();
        }
        let mut scrubber = StreamScrubber::from_labeled_secrets(pairs);
        let mut out = scrubber.push(reason.as_bytes());
        out.extend_from_slice(&scrubber.finish());
        return String::from_utf8_lossy(&out).into_owned();
    }
    if let Some(v) = vault {
        if let Ok(pairs) = v.all_secrets_for_scrubbing() {
            if !pairs.is_empty() {
                let mut scrubber = StreamScrubber::from_labeled_secrets(&pairs);
                let mut out = scrubber.push(reason.as_bytes());
                out.extend_from_slice(&scrubber.finish());
                return String::from_utf8_lossy(&out).into_owned();
            }
        }
    }
    reason.to_string()
}

fn write_json_error(
    stream: &mut TcpStream,
    status: u16,
    code: &str,
    reason: &str,
    extra_header: Option<&str>,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(&json!({
        "error": code,
        "reason": reason,
    }))
    .unwrap_or_else(|_| b"{\"error\":\"proxy_error\"}".to_vec());
    let phrase = http_reason_phrase(status);
    let mut resp = format!(
        "HTTP/1.1 {status} {phrase}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(hdr) = extra_header {
        resp.push_str(hdr);
        if !hdr.ends_with("\r\n") {
            resp.push_str("\r\n");
        }
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes())?;
    stream.write_all(&body)?;
    let _ = stream.flush();
    Ok(())
}

struct ParsedClientRequestHead {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    is_chunked: bool,
    content_length: Option<u64>,
    header_bytes: usize,
    excess: Zeroizing<Vec<u8>>,
}

enum ClientReadError {
    EmptyEof,
    TimedOut,
    BadRequest(String),
    PayloadTooLarge(String),
    Io,
}

fn validate_request_transfer_encoding(
    headers: &[httparse::Header<'_>],
) -> Result<bool, ClientReadError> {
    let mut has_te = false;
    let mut has_cl = false;
    let mut chunked_count = 0usize;
    for h in headers {
        if h.name.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            has_te = true;
            let raw = std::str::from_utf8(h.value).map_err(|_| {
                ClientReadError::BadRequest("non-UTF8 Transfer-Encoding header".into())
            })?;
            let tokens: Vec<&str> = raw
                .split(',')
                .map(trim_http_ows)
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.is_empty() {
                return Err(ClientReadError::BadRequest(
                    "empty Transfer-Encoding header".into(),
                ));
            }
            for tok in tokens {
                if tok.eq_ignore_ascii_case("chunked") {
                    chunked_count += 1;
                } else {
                    return Err(ClientReadError::BadRequest(
                        "unsupported request Transfer-Encoding".into(),
                    ));
                }
            }
        }
    }
    if has_te && has_cl {
        return Err(ClientReadError::BadRequest(
            "conflicting Transfer-Encoding and Content-Length headers".into(),
        ));
    }
    if chunked_count > 1 {
        return Err(ClientReadError::BadRequest(
            "duplicate chunked Transfer-Encoding header".into(),
        ));
    }
    if has_te && chunked_count != 1 {
        return Err(ClientReadError::BadRequest(
            "unsupported request Transfer-Encoding".into(),
        ));
    }
    Ok(chunked_count == 1)
}

fn read_client_request_head(
    client: &mut TcpStream,
    max_request_bytes: usize,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> Result<ParsedClientRequestHead, ClientReadError> {
    let header_cap = max_request_bytes.min(MAX_REQUEST_HEADER_BYTES);
    let mut buf = Zeroizing::new(Vec::with_capacity(1024));
    let mut chunk = Zeroizing::new([0u8; 4096]);

    loop {
        if shutdown.load(Ordering::Acquire) {
            chunk.zeroize();
            return Err(ClientReadError::Io);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            chunk.zeroize();
            return if buf.is_empty() {
                Err(ClientReadError::EmptyEof)
            } else {
                Err(ClientReadError::TimedOut)
            };
        }
        let _ = client.set_read_timeout(Some(
            rem.clamp(Duration::from_millis(1), Duration::from_millis(500)),
        ));

        let n = match client.read(&mut chunk[..]) {
            Ok(0) => {
                chunk.zeroize();
                if buf.is_empty() {
                    return Err(ClientReadError::EmptyEof);
                }
                return Err(ClientReadError::BadRequest(
                    "incomplete HTTP request headers before EOF".into(),
                ));
            }
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    chunk.zeroize();
                    return if buf.is_empty() {
                        Err(ClientReadError::EmptyEof)
                    } else {
                        Err(ClientReadError::TimedOut)
                    };
                }
                continue;
            }
            Err(_) => {
                chunk.zeroize();
                return Err(ClientReadError::Io);
            }
        };
        buf.extend_from_slice(&chunk[..n]);

        let mut hdr_slots = [httparse::EMPTY_HEADER; 128];
        let mut req = httparse::Request::new(&mut hdr_slots);
        match req.parse(&buf) {
            Ok(httparse::Status::Complete(body_offset)) => {
                if body_offset > header_cap {
                    chunk.zeroize();
                    return Err(ClientReadError::PayloadTooLarge(
                        "HTTP request headers exceeded maximum size".into(),
                    ));
                }
                let method = req
                    .method
                    .ok_or_else(|| ClientReadError::BadRequest("missing HTTP method".into()))?
                    .to_string();
                let target = req
                    .path
                    .ok_or_else(|| ClientReadError::BadRequest("missing request target".into()))?
                    .to_string();
                if !method_is_token(&method) {
                    chunk.zeroize();
                    return Err(ClientReadError::BadRequest(format!(
                        "invalid HTTP method token '{method}'"
                    )));
                }
                if target.is_empty() || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                    chunk.zeroize();
                    return Err(ClientReadError::BadRequest(
                        "control/CRLF or whitespace characters in request target rejected".into(),
                    ));
                }

                let is_chunked = validate_request_transfer_encoding(req.headers)?;
                let content_length = parse_content_length_strict(req.headers)
                    .map_err(|e| ClientReadError::BadRequest(e.to_string()))?;

                let mut headers = Vec::with_capacity(req.headers.len());
                for h in req.headers.iter() {
                    if !is_valid_http_header_name(h.name) {
                        chunk.zeroize();
                        return Err(ClientReadError::BadRequest(format!(
                            "invalid HTTP header name '{}'",
                            h.name
                        )));
                    }
                    let val = std::str::from_utf8(h.value).map_err(|_| {
                        ClientReadError::BadRequest(format!(
                            "non-UTF8 HTTP header value for '{}'",
                            h.name
                        ))
                    })?;
                    if !is_valid_http_header_value_bytes(val.as_bytes()) {
                        chunk.zeroize();
                        return Err(ClientReadError::BadRequest(format!(
                            "control/CRLF injection in header '{}' rejected",
                            h.name
                        )));
                    }
                    headers.push((h.name.to_string(), val.to_string()));
                }

                let excess = Zeroizing::new(buf[body_offset..].to_vec());
                chunk.zeroize();
                buf.zeroize();
                return Ok(ParsedClientRequestHead {
                    method,
                    target,
                    headers,
                    is_chunked,
                    content_length,
                    header_bytes: body_offset,
                    excess,
                });
            }
            Ok(httparse::Status::Partial) => {
                if buf.len() > header_cap {
                    chunk.zeroize();
                    return Err(ClientReadError::PayloadTooLarge(
                        "HTTP request headers exceeded maximum size".into(),
                    ));
                }
            }
            Err(e) => {
                chunk.zeroize();
                return Err(ClientReadError::BadRequest(format!(
                    "malformed HTTP request: {e}"
                )));
            }
        }
    }
}

fn read_client_request_body(
    client: &mut TcpStream,
    head: &ParsedClientRequestHead,
    max_request_bytes: usize,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> Result<Vec<u8>, ClientReadError> {
    let max_body = max_request_bytes.saturating_sub(head.header_bytes);
    if head.is_chunked {
        let mut decoder = IncrementalChunkedDecoder::new();
        let mut body = Vec::new();
        let mut wire_seen = head.excess.len();
        if wire_seen > max_body {
            return Err(ClientReadError::PayloadTooLarge(
                "chunked request body exceeded max_request_bytes".into(),
            ));
        }
        if !head.excess.is_empty() {
            let decoded = decoder
                .push(&head.excess)
                .map_err(|e| ClientReadError::BadRequest(e.to_string()))?;
            if body.len().saturating_add(decoded.len()) > max_body {
                return Err(ClientReadError::PayloadTooLarge(
                    "decoded chunked request body exceeded max_request_bytes".into(),
                ));
            }
            body.extend_from_slice(&decoded);
        }
        let mut scratch = Zeroizing::new([0u8; 4096]);
        while !decoder.is_done() {
            if shutdown.load(Ordering::Acquire) {
                scratch.zeroize();
                return Err(ClientReadError::Io);
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                scratch.zeroize();
                return Err(ClientReadError::TimedOut);
            }
            let _ = client.set_read_timeout(Some(
                rem.clamp(Duration::from_millis(1), Duration::from_millis(500)),
            ));
            let n = match client.read(&mut scratch[..]) {
                Ok(0) => {
                    scratch.zeroize();
                    return Err(ClientReadError::BadRequest(
                        "truncated chunked HTTP request body".into(),
                    ));
                }
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if Instant::now() >= deadline {
                        scratch.zeroize();
                        return Err(ClientReadError::TimedOut);
                    }
                    continue;
                }
                Err(_) => {
                    scratch.zeroize();
                    return Err(ClientReadError::Io);
                }
            };
            wire_seen = wire_seen.saturating_add(n);
            if wire_seen > max_body {
                scratch.zeroize();
                return Err(ClientReadError::PayloadTooLarge(
                    "chunked request body exceeded max_request_bytes".into(),
                ));
            }
            let decoded = decoder
                .push(&scratch[..n])
                .map_err(|e| ClientReadError::BadRequest(e.to_string()))?;
            if body.len().saturating_add(decoded.len()) > max_body {
                scratch.zeroize();
                return Err(ClientReadError::PayloadTooLarge(
                    "decoded chunked request body exceeded max_request_bytes".into(),
                ));
            }
            body.extend_from_slice(&decoded);
        }
        scratch.zeroize();
        return Ok(body);
    }

    let Some(cl_u64) = head.content_length else {
        return Ok(Vec::new());
    };
    let cl = usize::try_from(cl_u64).map_err(|_| {
        ClientReadError::PayloadTooLarge("Content-Length exceeded max_request_bytes".into())
    })?;
    if cl > max_body {
        return Err(ClientReadError::PayloadTooLarge(format!(
            "request body of {cl} bytes exceeded max_request_bytes limit"
        )));
    }
    let mut body = Vec::with_capacity(cl.min(64 * 1024));
    let initial_take = cl.min(head.excess.len());
    body.extend_from_slice(&head.excess[..initial_take]);
    let mut scratch = Zeroizing::new([0u8; 4096]);
    while body.len() < cl {
        if shutdown.load(Ordering::Acquire) {
            scratch.zeroize();
            return Err(ClientReadError::Io);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            scratch.zeroize();
            return Err(ClientReadError::TimedOut);
        }
        let _ = client.set_read_timeout(Some(
            rem.clamp(Duration::from_millis(1), Duration::from_millis(500)),
        ));
        let want = (cl - body.len()).min(scratch.len());
        let n = match client.read(&mut scratch[..want]) {
            Ok(0) => {
                scratch.zeroize();
                return Err(ClientReadError::BadRequest(
                    "truncated HTTP request body before Content-Length".into(),
                ));
            }
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    scratch.zeroize();
                    return Err(ClientReadError::TimedOut);
                }
                continue;
            }
            Err(_) => {
                scratch.zeroize();
                return Err(ClientReadError::Io);
            }
        };
        body.extend_from_slice(&scratch[..n]);
    }
    scratch.zeroize();
    Ok(body)
}

fn parse_net_method(method: &str) -> Option<NetMethod> {
    match method {
        "GET" => Some(NetMethod::Get),
        "HEAD" => Some(NetMethod::Head),
        "POST" => Some(NetMethod::Post),
        "PUT" => Some(NetMethod::Put),
        "PATCH" => Some(NetMethod::Patch),
        "DELETE" => Some(NetMethod::Delete),
        _ => None,
    }
}

fn is_valid_grant_id(gid: &str) -> bool {
    !gid.is_empty() && gid.bytes().all(|b| b > 0x20 && b != 0x7f)
}

fn extract_secret_placeholder(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if let Some(gid) = trimmed.strip_prefix("secret:") {
        return Some(gid);
    }
    let mut parts = trimmed.split_ascii_whitespace();
    let _scheme = parts.next()?;
    let cred = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    cred.strip_prefix("secret:")
}

fn is_hop_by_hop_header(name: &str, connection_tokens: &[String]) -> bool {
    name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("x-wardline-proxy-token")
        || name.eq_ignore_ascii_case("x-wardline-grant")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("accept-encoding")
        || name.eq_ignore_ascii_case("expect")
        || connection_tokens
            .iter()
            .any(|tok| name.eq_ignore_ascii_case(tok))
}

type ExtractedGrantAndHeaders = (Option<String>, Vec<(String, String)>);

fn extract_grant_and_filter_headers(
    raw_headers: &[(String, String)],
) -> Result<ExtractedGrantAndHeaders, String> {
    let mut connection_tokens: Vec<String> = Vec::new();
    for (k, v) in raw_headers {
        if k.eq_ignore_ascii_case("connection") {
            for tok in v.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                connection_tokens.push(tok.to_ascii_lowercase());
            }
        }
    }

    let mut grant_id: Option<String> = None;
    let mut set_grant = |candidate: &str| -> Result<(), String> {
        if !is_valid_grant_id(candidate) {
            return Err("invalid credential grant placeholder syntax".into());
        }
        if let Some(ref existing) = grant_id {
            if existing != candidate {
                return Err("conflicting credential grant IDs in request headers".into());
            }
        } else {
            grant_id = Some(candidate.to_string());
        }
        Ok(())
    };

    let mut filtered = Vec::with_capacity(raw_headers.len());
    for (k, v) in raw_headers {
        if k.eq_ignore_ascii_case("x-wardline-grant") {
            set_grant(v.trim())?;
            continue;
        }
        if is_hop_by_hop_header(k, &connection_tokens) {
            continue;
        }
        if let Some(gid) = extract_secret_placeholder(v) {
            set_grant(gid)?;
            continue;
        }
        filtered.push((k.clone(), v.clone()));
    }
    Ok((grant_id, filtered))
}

fn resolve_reverse_proxy_target(
    policy: &CompiledPolicy,
    method: NetMethod,
    target: &str,
    explicit_grant: Option<String>,
    has_vault: bool,
) -> Result<(String, Option<String>), String> {
    let Some(after_prefix) = target.strip_prefix("/proxy/") else {
        return Err("invalid reverse-proxy route prefix".into());
    };
    let (path_part, query_part) = match after_prefix.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (after_prefix, None),
    };
    let (alias, rest_path) = match path_part.split_once('/') {
        Some((a, rest)) => (a, format!("/{rest}")),
        None => (path_part, "/".to_string()),
    };
    if alias.is_empty()
        || alias == "."
        || alias == ".."
        || alias.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("invalid destination alias in /proxy/<alias>/... route".into());
    }

    let matching_rules: Vec<&DestinationRule> = policy
        .destination_rules
        .iter()
        .filter(|r| {
            r.alias
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(alias))
        })
        .collect();
    if matching_rules.is_empty() {
        return Err(format!(
            "destination alias '{alias}' is not declared in policy"
        ));
    }

    let Some(chosen) = matching_rules.iter().copied().find(|r| {
        r.matches(&r.scheme, &r.host_pattern, r.port, &rest_path)
            && r.allows_method(method)
            && r.allows_grant(explicit_grant.as_deref())
    }) else {
        return Err(format!(
            "destination alias '{alias}' does not permit {} on '{rest_path}' with requested grant",
            method.as_str()
        ));
    };

    if chosen.host_pattern.contains('*') {
        return Err(format!(
            "wildcard destination alias '{alias}' cannot be used as a reverse-proxy upstream"
        ));
    }

    let host_fmt = if chosen.host_pattern.contains(':') {
        format!("[{}]", chosen.host_pattern)
    } else {
        chosen.host_pattern.clone()
    };
    let default_port = if chosen.scheme == "https" { 443 } else { 80 };
    let mut url = if chosen.port == default_port {
        format!("{}://{}{}", chosen.scheme, host_fmt, rest_path)
    } else {
        format!(
            "{}://{}:{}{}",
            chosen.scheme, host_fmt, chosen.port, rest_path
        )
    };
    if let Some(q) = query_part {
        url.push('?');
        url.push_str(q);
    }

    let effective_grant = match explicit_grant {
        Some(g) => Some(g),
        None if has_vault => chosen.bind_grant.clone(),
        None => None,
    };

    Ok((url, effective_grant))
}

fn parse_connect_authority(target: &str) -> Result<(String, u16), String> {
    if target.is_empty()
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || target.contains(['/', '?', '#', '@', '\\'])
    {
        return Err("invalid CONNECT authority".into());
    }
    let (host, port_str) = if let Some(rest) = target.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return Err("malformed IPv6 literal in CONNECT target".into());
        };
        let Some(p_str) = after.strip_prefix(':') else {
            return Err("CONNECT target missing explicit port".into());
        };
        let ipv6 = addr
            .parse::<Ipv6Addr>()
            .map_err(|_| "invalid IPv6 literal in CONNECT target".to_string())?;
        (ipv6.to_string(), p_str)
    } else {
        let Some((h, p_str)) = target.rsplit_once(':') else {
            return Err("CONNECT target missing explicit port".into());
        };
        if h.contains(':') || h.contains('[') || h.contains(']') {
            return Err("invalid host syntax in CONNECT target".into());
        }
        let h_lc = h.to_ascii_lowercase();
        if h_lc.is_empty() || h_lc.starts_with('.') || h_lc.contains("..") {
            return Err("invalid host in CONNECT target".into());
        }
        let clean = h_lc.strip_suffix('.').unwrap_or(&h_lc);
        if clean.is_empty()
            || !clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
            || clean
                .split('.')
                .any(|lbl| lbl.is_empty() || lbl.starts_with('-') || lbl.ends_with('-'))
        {
            return Err("invalid host characters in CONNECT target".into());
        }
        (clean.to_string(), p_str)
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid port in CONNECT target".into());
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| "port out of range in CONNECT target".to_string())?;
    if port == 0 {
        return Err("port 0 rejected in CONNECT target".into());
    }
    Ok((host, port))
}

fn extract_host_from_spec_local(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_scheme = if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &trimmed[8..]
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &trimmed[7..]
    } else {
        trimmed
    };
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if let Some(rest_v6) = authority.strip_prefix('[') {
        rest_v6.split(']').next().unwrap_or(authority)
    } else if let Some((h, port_part)) = authority.rsplit_once(':') {
        if !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            authority
        }
    } else {
        authority
    }
}

fn connect_requires_http_approval(policy: &CompiledPolicy, host: &str) -> bool {
    if policy.manifest.approvals.require_on_network_post {
        return true;
    }
    let host_trimmed = host.trim_end_matches('.');
    policy.manifest.approvals.require_for.iter().any(|rule| {
        if !rule.action.trim().eq_ignore_ascii_case("http") {
            return false;
        }
        rule.hosts.is_empty()
            || rule.hosts.iter().any(|h| {
                let h_resolved = policy
                    .resolve_exact_alias_host(h)
                    .unwrap_or_else(|| extract_host_from_spec_local(h));
                let h_pat = h_resolved.trim_end_matches('.');
                h_pat == "*" || host_matches_pattern(host_trimmed, h_pat)
            })
    })
}

fn matching_connect_rules<'a>(
    policy: &'a CompiledPolicy,
    host: &str,
    port: u16,
    allow_loopback_for_tests: bool,
) -> Vec<&'a DestinationRule> {
    let loopback_http_ok = allow_loopback_for_tests && is_explicit_loopback_host(host);
    policy
        .destination_rules
        .iter()
        .filter(|rule| {
            rule.port == port
                && host_matches_pattern(host, &rule.host_pattern)
                && (rule.scheme == "https" || (loopback_http_ok && rule.scheme == "http"))
        })
        .collect()
}

fn handle_client_connection(mut client: TcpStream, ctx: Arc<ProxyContext>) {
    let io_timeout = Duration::from_millis(ctx.config.io_timeout_ms.max(200));
    let request_deadline = compute_deadline(io_timeout);
    let _ = client.set_read_timeout(Some(io_timeout));
    let _ = client.set_write_timeout(Some(io_timeout));

    let mut head = match read_client_request_head(
        &mut client,
        ctx.config.max_request_bytes,
        request_deadline,
        &ctx.shutdown,
    ) {
        Ok(h) => h,
        Err(ClientReadError::EmptyEof) | Err(ClientReadError::Io) => return,
        Err(ClientReadError::TimedOut) => {
            ctx.stats.requests_total.fetch_add(1, Ordering::AcqRel);
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = client.set_write_timeout(Some(Duration::from_millis(250)));
            let _ = write_json_error(
                &mut client,
                408,
                "request_timeout",
                "client request timed out",
                None,
            );
            return;
        }
        Err(ClientReadError::PayloadTooLarge(msg)) => {
            ctx.stats.requests_total.fetch_add(1, Ordering::AcqRel);
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = write_json_error(&mut client, 413, "payload_too_large", &msg, None);
            return;
        }
        Err(ClientReadError::BadRequest(msg)) => {
            ctx.stats.requests_total.fetch_add(1, Ordering::AcqRel);
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = write_json_error(&mut client, 400, "bad_request", &msg, None);
            return;
        }
    };

    ctx.stats.requests_total.fetch_add(1, Ordering::AcqRel);

    let auth_ok = verify_proxy_auth(&head.headers, ctx.auth_token.as_deref().map(String::as_str));
    for (name, value) in &mut head.headers {
        if name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("x-wardline-proxy-token")
        {
            value.zeroize();
        }
    }
    if !auth_ok {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            407,
            "proxy_authentication_required",
            "valid proxy authentication token required",
            Some("Proxy-Authenticate: Basic realm=\"Wardline\", Bearer realm=\"Wardline\""),
        );
        return;
    }

    if head.method == "CONNECT" {
        if head.content_length.is_some() || head.is_chunked {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = write_json_error(
                &mut client,
                400,
                "bad_request",
                "CONNECT request must not include Content-Length or Transfer-Encoding",
                None,
            );
            return;
        }
        handle_connect_tunnel(client, &head.target, head.header_bytes, &head.excess, &ctx);
        return;
    }

    let Some(net_method) = parse_net_method(&head.method) else {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            405,
            "method_not_allowed",
            &format!(
                "HTTP method '{}' is not supported by Wardline egress proxy",
                head.method
            ),
            None,
        );
        return;
    };

    let body = match read_client_request_body(
        &mut client,
        &head,
        ctx.config.max_request_bytes,
        request_deadline,
        &ctx.shutdown,
    ) {
        Ok(b) => b,
        Err(ClientReadError::TimedOut) => {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = client.set_write_timeout(Some(Duration::from_millis(250)));
            let _ = write_json_error(
                &mut client,
                408,
                "request_timeout",
                "client request body timed out",
                None,
            );
            return;
        }
        Err(ClientReadError::PayloadTooLarge(msg)) => {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = write_json_error(&mut client, 413, "payload_too_large", &msg, None);
            return;
        }
        Err(ClientReadError::BadRequest(msg)) => {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = write_json_error(&mut client, 400, "bad_request", &msg, None);
            return;
        }
        Err(ClientReadError::EmptyEof) | Err(ClientReadError::Io) => {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            return;
        }
    };

    let (explicit_grant, filtered_headers) = match extract_grant_and_filter_headers(&head.headers) {
        Ok(pair) => pair,
        Err(msg) => {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = write_json_error(&mut client, 403, "invalid_grant_header", &msg, None);
            return;
        }
    };

    let is_absolute_http = head
        .target
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || head
            .target
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"));

    if is_absolute_http {
        handle_http_forward(
            client,
            net_method,
            &head.target,
            filtered_headers,
            body,
            explicit_grant,
            &ctx,
        );
    } else if head.target.starts_with("/proxy/") {
        match resolve_reverse_proxy_target(
            &ctx.policy,
            net_method,
            &head.target,
            explicit_grant,
            ctx.vault.is_some(),
        ) {
            Ok((resolved_url, effective_grant)) => {
                handle_http_forward(
                    client,
                    net_method,
                    &resolved_url,
                    filtered_headers,
                    body,
                    effective_grant,
                    &ctx,
                );
            }
            Err(msg) => {
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let _ = write_json_error(&mut client, 403, "unknown_destination_alias", &msg, None);
            }
        }
    } else {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            403,
            "unsupported_proxy_request",
            "proxy accepts absolute HTTP(S) URLs, /proxy/<alias>/... routes, or CONNECT host:port",
            None,
        );
    }
}

fn is_response_hop_by_hop(name: &str, connection_tokens: &[String]) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("upgrade")
        || connection_tokens
            .iter()
            .any(|tok| name.eq_ignore_ascii_case(tok))
}

fn write_http_chunk(client: &mut TcpStream, data: &[u8]) -> std::io::Result<u64> {
    if data.is_empty() {
        return Ok(0);
    }
    let header = format!("{:x}\r\n", data.len());
    client.write_all(header.as_bytes())?;
    client.write_all(data)?;
    client.write_all(b"\r\n")?;
    let _ = client.flush();
    Ok(data.len() as u64)
}

fn handle_http_forward(
    mut client: TcpStream,
    method: NetMethod,
    target_url: &str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    grant_id: Option<String>,
    ctx: &ProxyContext,
) {
    let wants_sse = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("accept") && v.to_ascii_lowercase().contains("text/event-stream")
    });

    let egress_client = EgressClient::new(
        Arc::clone(&ctx.policy),
        ctx.vault.clone(),
        ctx.budgets.clone(),
    )
    .with_max_response_bytes(ctx.config.max_response_bytes as u64)
    .with_allow_loopback_for_tests(ctx.config.allow_loopback_upstream_for_tests);

    let egress_req = EgressRequest {
        method,
        url: target_url.to_string(),
        headers,
        body,
        grant_id,
        timeout_ms: ctx.config.io_timeout_ms,
    };

    let mut opened = match egress_client.open_upstream(&egress_req, wants_sse) {
        Ok(o) => o,
        Err(err) => {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let (status, code, clean_reason) = match &err {
                EgressError::BlockedDestination(_) => (
                    403,
                    "blocked_destination",
                    "destination blocked by egress guard".to_string(),
                ),
                EgressError::PolicyDenied(_) => (
                    403,
                    "policy_denied",
                    scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref()),
                ),
                EgressError::ApprovalRequired { .. } => (
                    403,
                    "approval_required",
                    scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref()),
                ),
                EgressError::CredentialError(_) => (
                    403,
                    "credential_error",
                    "credential grant scope mismatch or unavailable".to_string(),
                ),
                EgressError::ByteBudgetExceeded(_) => (
                    403,
                    "byte_budget_exceeded",
                    scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref()),
                ),
                EgressError::ResponseTooLarge(_) => (
                    502,
                    "response_too_large",
                    scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref()),
                ),
                EgressError::Transport(_) => (
                    502,
                    "bad_gateway",
                    scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref()),
                ),
            };
            let _ = write_json_error(&mut client, status, code, &clean_reason, None);
            return;
        }
    };

    if opened.injected_secret {
        ctx.stats.secrets_injected.fetch_add(1, Ordering::AcqRel);
    }

    let mut in_flight = InFlightBudgetGuard::new(
        ctx.budgets.as_deref(),
        &[
            (opened.budget_key.as_str(), opened.host_max_bytes),
            (GLOBAL_BUDGET_KEY, opened.global_max_bytes),
        ],
    );

    let head = match read_response_head_streaming(
        &mut opened.stream,
        opened.live_cap,
        opened.deadline,
        &mut in_flight,
    ) {
        Ok(h) => h,
        Err(HeadReadFailure::BudgetTripped { total_read }) => {
            let _ = egress_client.record_stream_bytes(
                &opened.budget_key,
                opened.host_max_bytes,
                opened.global_max_bytes,
                total_read,
                true,
                opened.live_cap,
            );
            in_flight.release_all();
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = write_json_error(
                &mut client,
                403,
                "byte_budget_exceeded",
                &format!("response exceeded byte cap of {} bytes", opened.live_cap),
                None,
            );
            return;
        }
        Err(HeadReadFailure::Error { err, total_read }) => {
            if total_read > 0 {
                let _ = egress_client.record_stream_bytes(
                    &opened.budget_key,
                    opened.host_max_bytes,
                    opened.global_max_bytes,
                    total_read,
                    false,
                    opened.live_cap,
                );
            }
            in_flight.release_all();
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let clean_reason =
                scrub_error_reason(&err.to_string(), Some(&opened.scrub_secrets), None);
            let _ = write_json_error(&mut client, 502, "bad_gateway", &clean_reason, None);
            return;
        }
    };

    let (scrubbed_headers, header_hits) = scrub_headers(&head.raw_headers, &opened.scrub_secrets);
    let mut response_connection_tokens: Vec<String> = Vec::new();
    for (k, v) in &scrubbed_headers {
        if k.eq_ignore_ascii_case("connection") {
            for tok in v.split(',').map(trim_http_ows).filter(|t| !t.is_empty()) {
                response_connection_tokens.push(tok.to_ascii_lowercase());
            }
        }
    }
    let safe_headers: Vec<(String, String)> = scrubbed_headers
        .into_iter()
        .filter(|(k, v)| {
            !is_response_hop_by_hop(k, &response_connection_tokens)
                && is_valid_http_header_name(k)
                && is_valid_http_header_value_bytes(v.as_bytes())
        })
        .collect();

    let is_sse_response = safe_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && v.to_ascii_lowercase().contains("text/event-stream")
    });
    let expect_body = method != NetMethod::Head && !matches!(head.status, 100..=199 | 204 | 304);
    let max_scrubbed_bytes = (ctx.config.max_response_bytes as u64).min(
        ctx.policy
            .manifest
            .credentials
            .max_bytes_per_request
            .max(4096),
    );
    let mut body_scrubber = StreamScrubber::from_labeled_secrets(&opened.scrub_secrets);
    let mut chunk_decoder = if head.is_chunked {
        Some(IncrementalChunkedDecoder::new())
    } else {
        None
    };

    let mut total_read = head.total_wire_read;
    let mut body_wire_read: u64 = head.initial_body.len() as u64;

    if !expect_body && !head.initial_body.is_empty() {
        if total_read > 0 {
            let _ = egress_client.record_stream_bytes(
                &opened.budget_key,
                opened.host_max_bytes,
                opened.global_max_bytes,
                total_read,
                false,
                opened.live_cap,
            );
        }
        in_flight.release_all();
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            502,
            "bad_gateway",
            "unexpected response body on bodyless HTTP response",
            None,
        );
        return;
    }

    if is_sse_response && expect_body {
        if head.content_length.is_some_and(|cl| body_wire_read > cl) {
            if total_read > 0 {
                let _ = egress_client.record_stream_bytes(
                    &opened.budget_key,
                    opened.host_max_bytes,
                    opened.global_max_bytes,
                    total_read,
                    false,
                    opened.live_cap,
                );
            }
            in_flight.release_all();
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = write_json_error(
                &mut client,
                502,
                "bad_gateway",
                "unexpected trailing bytes after upstream Content-Length",
                None,
            );
            return;
        }

        // Stream scrubbed SSE chunks live using chunked transfer encoding.
        let phrase = http_reason_phrase(head.status);
        let mut head_wire = format!("HTTP/1.1 {} {phrase}\r\n", head.status);
        for (k, v) in &safe_headers {
            head_wire.push_str(k);
            head_wire.push_str(": ");
            head_wire.push_str(v);
            head_wire.push_str("\r\n");
        }
        head_wire.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
        if client.write_all(head_wire.as_bytes()).is_err() {
            if total_read > 0 {
                let _ = egress_client.record_stream_bytes(
                    &opened.budget_key,
                    opened.host_max_bytes,
                    opened.global_max_bytes,
                    total_read,
                    false,
                    opened.live_cap,
                );
            }
            in_flight.release_all();
            return;
        }
        let _ = client.flush();

        let mut proxied_body_bytes: u64 = 0;
        let mut budget_tripped = false;
        let mut stream_ok = true;

        if !head.initial_body.is_empty() {
            let decoded_res: Result<Zeroizing<Vec<u8>>, EgressError> = match chunk_decoder.as_mut()
            {
                Some(dec) => dec.push(head.initial_body.as_slice()).map(Zeroizing::new),
                None => Ok(Zeroizing::new(head.initial_body.to_vec())),
            };
            match decoded_res {
                Ok(decoded) => {
                    let scrubbed = body_scrubber.push(&decoded);
                    if proxied_body_bytes.saturating_add(scrubbed.len() as u64) > max_scrubbed_bytes
                    {
                        stream_ok = false;
                    } else {
                        match write_http_chunk(&mut client, &scrubbed) {
                            Ok(written) => {
                                proxied_body_bytes = proxied_body_bytes.saturating_add(written);
                            }
                            Err(_) => stream_ok = false,
                        }
                    }
                }
                Err(_) => stream_ok = false,
            }
        }

        let mut need_more = stream_ok
            && !chunk_decoder
                .as_ref()
                .is_some_and(IncrementalChunkedDecoder::is_done);
        if let Some(cl) = head.content_length {
            if body_wire_read >= cl {
                need_more = false;
            }
        }

        opened
            .stream
            .set_read_timeout_cap(Some(Duration::from_millis(250)));
        let mut scratch = Zeroizing::new([0u8; 4096]);
        while need_more {
            if ctx.shutdown.load(Ordering::Acquire) {
                stream_ok = false;
                break;
            }
            if Instant::now() >= opened.deadline {
                stream_ok = false;
                break;
            }
            let n = match opened.stream.read(&mut scratch[..]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if ctx.shutdown.load(Ordering::Acquire) || Instant::now() >= opened.deadline {
                        stream_ok = false;
                        break;
                    }
                    continue;
                }
                Err(_) => {
                    stream_ok = false;
                    break;
                }
            };
            total_read = total_read.saturating_add(n as u64);
            if total_read > opened.live_cap || in_flight.consume(n as u64).is_err() {
                budget_tripped = true;
                stream_ok = false;
                break;
            }
            body_wire_read = body_wire_read.saturating_add(n as u64);
            if head.content_length.is_some_and(|cl| body_wire_read > cl) {
                stream_ok = false;
                break;
            }

            let decoded_res: Result<Zeroizing<Vec<u8>>, EgressError> = match chunk_decoder.as_mut()
            {
                Some(dec) => dec.push(&scratch[..n]).map(Zeroizing::new),
                None => Ok(Zeroizing::new(scratch[..n].to_vec())),
            };
            match decoded_res {
                Ok(decoded) => {
                    let scrubbed = body_scrubber.push(&decoded);
                    if proxied_body_bytes.saturating_add(scrubbed.len() as u64) > max_scrubbed_bytes
                    {
                        stream_ok = false;
                        break;
                    }
                    match write_http_chunk(&mut client, &scrubbed) {
                        Ok(written) => {
                            proxied_body_bytes = proxied_body_bytes.saturating_add(written);
                        }
                        Err(_) => {
                            stream_ok = false;
                            break;
                        }
                    }
                }
                Err(_) => {
                    stream_ok = false;
                    break;
                }
            }

            if chunk_decoder
                .as_ref()
                .is_some_and(IncrementalChunkedDecoder::is_done)
            {
                need_more = false;
            } else if let Some(cl) = head.content_length {
                if body_wire_read >= cl {
                    need_more = false;
                }
            }
        }
        scratch.zeroize();

        let budget_ok = egress_client
            .record_stream_bytes(
                &opened.budget_key,
                opened.host_max_bytes,
                opened.global_max_bytes,
                total_read,
                budget_tripped,
                opened.live_cap,
            )
            .is_ok();
        in_flight.release_all();
        let chunk_complete = match chunk_decoder {
            Some(ref dec) => dec.is_done(),
            None => true,
        };
        let cl_complete = head.content_length.is_none_or(|cl| body_wire_read == cl);

        let (tail, body_hits) = body_scrubber.finish_with_hits();
        let tail_fits = proxied_body_bytes.saturating_add(tail.len() as u64) <= max_scrubbed_bytes;
        ctx.stats.secrets_scrubbed.fetch_add(
            (header_hits.saturating_add(body_hits)) as u64,
            Ordering::AcqRel,
        );
        if stream_ok && budget_ok && chunk_complete && cl_complete && tail_fits {
            let tail_written = write_http_chunk(&mut client, &tail).unwrap_or(0);
            proxied_body_bytes = proxied_body_bytes.saturating_add(tail_written);
            ctx.stats.requests_allowed.fetch_add(1, Ordering::AcqRel);
            ctx.stats.bytes_proxied.fetch_add(
                opened.outgoing_bytes.saturating_add(proxied_body_bytes),
                Ordering::AcqRel,
            );
            let _ = client.write_all(b"0\r\n\r\n");
            let _ = client.flush();
        } else {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            ctx.stats.bytes_proxied.fetch_add(
                opened.outgoing_bytes.saturating_add(proxied_body_bytes),
                Ordering::AcqRel,
            );
        }
        return;
    }

    // Buffered response path: read full bounded body, validate framing, scrub completely, then
    // emit exact Content-Length matching the scrubbed output (omitted on 1xx/204).
    let mut scrubbed_body = Vec::new();
    let mut budget_tripped = false;

    if expect_body {
        if head.content_length.is_some_and(|cl| body_wire_read > cl) {
            if total_read > 0 {
                let _ = egress_client.record_stream_bytes(
                    &opened.budget_key,
                    opened.host_max_bytes,
                    opened.global_max_bytes,
                    total_read,
                    false,
                    opened.live_cap,
                );
            }
            in_flight.release_all();
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = write_json_error(
                &mut client,
                502,
                "bad_gateway",
                "unexpected trailing bytes after upstream Content-Length",
                None,
            );
            return;
        }

        if !head.initial_body.is_empty() {
            let decoded: Zeroizing<Vec<u8>> = match chunk_decoder.as_mut() {
                Some(dec) => match dec.push(head.initial_body.as_slice()) {
                    Ok(d) => Zeroizing::new(d),
                    Err(err) => {
                        if total_read > 0 {
                            let _ = egress_client.record_stream_bytes(
                                &opened.budget_key,
                                opened.host_max_bytes,
                                opened.global_max_bytes,
                                total_read,
                                false,
                                opened.live_cap,
                            );
                        }
                        in_flight.release_all();
                        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                        let clean_reason =
                            scrub_error_reason(&err.to_string(), Some(&opened.scrub_secrets), None);
                        let _ =
                            write_json_error(&mut client, 502, "bad_gateway", &clean_reason, None);
                        return;
                    }
                },
                None => Zeroizing::new(head.initial_body.to_vec()),
            };
            let out = body_scrubber.push(&decoded);
            if (scrubbed_body.len().saturating_add(out.len()) as u64) > max_scrubbed_bytes {
                if total_read > 0 {
                    let _ = egress_client.record_stream_bytes(
                        &opened.budget_key,
                        opened.host_max_bytes,
                        opened.global_max_bytes,
                        total_read,
                        false,
                        opened.live_cap,
                    );
                }
                in_flight.release_all();
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let _ = write_json_error(
                    &mut client,
                    502,
                    "response_too_large",
                    "scrubbed upstream response exceeded maximum allowed size",
                    None,
                );
                return;
            }
            scrubbed_body.extend_from_slice(&out);
        }

        let mut need_more = !chunk_decoder
            .as_ref()
            .is_some_and(IncrementalChunkedDecoder::is_done);
        if let Some(cl) = head.content_length {
            if body_wire_read >= cl {
                need_more = false;
            }
        }

        let mut scratch = Zeroizing::new([0u8; 8192]);
        while need_more {
            if Instant::now() >= opened.deadline {
                scratch.zeroize();
                if total_read > 0 {
                    let _ = egress_client.record_stream_bytes(
                        &opened.budget_key,
                        opened.host_max_bytes,
                        opened.global_max_bytes,
                        total_read,
                        false,
                        opened.live_cap,
                    );
                }
                in_flight.release_all();
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let _ = write_json_error(
                    &mut client,
                    504,
                    "gateway_timeout",
                    "upstream HTTP response timed out",
                    None,
                );
                return;
            }
            let n = match opened.stream.read(&mut scratch[..]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    scratch.zeroize();
                    if total_read > 0 {
                        let _ = egress_client.record_stream_bytes(
                            &opened.budget_key,
                            opened.host_max_bytes,
                            opened.global_max_bytes,
                            total_read,
                            false,
                            opened.live_cap,
                        );
                    }
                    in_flight.release_all();
                    ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                    let clean_reason =
                        scrub_error_reason(&e.to_string(), Some(&opened.scrub_secrets), None);
                    let _ = write_json_error(&mut client, 502, "bad_gateway", &clean_reason, None);
                    return;
                }
            };
            total_read = total_read.saturating_add(n as u64);
            if total_read > opened.live_cap || in_flight.consume(n as u64).is_err() {
                budget_tripped = true;
                break;
            }
            body_wire_read = body_wire_read.saturating_add(n as u64);
            if head.content_length.is_some_and(|cl| body_wire_read > cl) {
                scratch.zeroize();
                let _ = egress_client.record_stream_bytes(
                    &opened.budget_key,
                    opened.host_max_bytes,
                    opened.global_max_bytes,
                    total_read,
                    false,
                    opened.live_cap,
                );
                in_flight.release_all();
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let _ = write_json_error(
                    &mut client,
                    502,
                    "bad_gateway",
                    "unexpected trailing bytes after upstream Content-Length",
                    None,
                );
                return;
            }

            let decoded: Zeroizing<Vec<u8>> = match chunk_decoder.as_mut() {
                Some(dec) => match dec.push(&scratch[..n]) {
                    Ok(d) => Zeroizing::new(d),
                    Err(err) => {
                        scratch.zeroize();
                        if total_read > 0 {
                            let _ = egress_client.record_stream_bytes(
                                &opened.budget_key,
                                opened.host_max_bytes,
                                opened.global_max_bytes,
                                total_read,
                                false,
                                opened.live_cap,
                            );
                        }
                        in_flight.release_all();
                        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                        let clean_reason =
                            scrub_error_reason(&err.to_string(), Some(&opened.scrub_secrets), None);
                        let _ =
                            write_json_error(&mut client, 502, "bad_gateway", &clean_reason, None);
                        return;
                    }
                },
                None => Zeroizing::new(scratch[..n].to_vec()),
            };
            let out = body_scrubber.push(&decoded);
            if (scrubbed_body.len().saturating_add(out.len()) as u64) > max_scrubbed_bytes {
                scratch.zeroize();
                let _ = egress_client.record_stream_bytes(
                    &opened.budget_key,
                    opened.host_max_bytes,
                    opened.global_max_bytes,
                    total_read,
                    false,
                    opened.live_cap,
                );
                in_flight.release_all();
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let _ = write_json_error(
                    &mut client,
                    502,
                    "response_too_large",
                    "scrubbed upstream response exceeded maximum allowed size",
                    None,
                );
                return;
            }
            scrubbed_body.extend_from_slice(&out);

            if chunk_decoder
                .as_ref()
                .is_some_and(IncrementalChunkedDecoder::is_done)
            {
                need_more = false;
            } else if let Some(cl) = head.content_length {
                if body_wire_read >= cl {
                    need_more = false;
                }
            }
        }
        scratch.zeroize();
    }

    let rec_res = egress_client.record_stream_bytes(
        &opened.budget_key,
        opened.host_max_bytes,
        opened.global_max_bytes,
        total_read,
        budget_tripped,
        opened.live_cap,
    );
    in_flight.release_all();
    if let Err(err) = rec_res {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let clean_reason = scrub_error_reason(&err.to_string(), Some(&opened.scrub_secrets), None);
        let _ = write_json_error(
            &mut client,
            403,
            "byte_budget_exceeded",
            &clean_reason,
            None,
        );
        return;
    }

    if expect_body {
        if let Some(ref dec) = chunk_decoder {
            if !dec.is_done() {
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let _ = write_json_error(
                    &mut client,
                    502,
                    "bad_gateway",
                    "truncated chunked HTTP response from upstream",
                    None,
                );
                return;
            }
        }
        if let Some(cl) = head.content_length {
            if body_wire_read < cl {
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let _ = write_json_error(
                    &mut client,
                    502,
                    "bad_gateway",
                    "truncated upstream HTTP response body before Content-Length",
                    None,
                );
                return;
            }
            if body_wire_read > cl {
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let _ = write_json_error(
                    &mut client,
                    502,
                    "bad_gateway",
                    "unexpected trailing bytes after upstream Content-Length",
                    None,
                );
                return;
            }
        }
    }

    let (tail, body_hits) = body_scrubber.finish_with_hits();
    if (scrubbed_body.len().saturating_add(tail.len()) as u64) > max_scrubbed_bytes {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            502,
            "response_too_large",
            "scrubbed upstream response exceeded maximum allowed size",
            None,
        );
        return;
    }
    scrubbed_body.extend_from_slice(&tail);

    let phrase = http_reason_phrase(head.status);
    let mut out_head = format!("HTTP/1.1 {} {phrase}\r\n", head.status);
    for (k, v) in &safe_headers {
        out_head.push_str(k);
        out_head.push_str(": ");
        out_head.push_str(v);
        out_head.push_str("\r\n");
    }
    if !matches!(head.status, 100..=199 | 204) {
        out_head.push_str(&format!("Content-Length: {}\r\n", scrubbed_body.len()));
    }
    out_head.push_str("Connection: close\r\n\r\n");

    ctx.stats.requests_allowed.fetch_add(1, Ordering::AcqRel);
    ctx.stats.secrets_scrubbed.fetch_add(
        (header_hits.saturating_add(body_hits)) as u64,
        Ordering::AcqRel,
    );
    ctx.stats.bytes_proxied.fetch_add(
        opened
            .outgoing_bytes
            .saturating_add(scrubbed_body.len() as u64),
        Ordering::AcqRel,
    );

    let _ = client.write_all(out_head.as_bytes());
    if expect_body && !scrubbed_body.is_empty() {
        let _ = client.write_all(&scrubbed_body);
    }
    let _ = client.flush();
}

struct TunnelRelayShared {
    relayed_additional: Arc<AtomicU64>,
    stats: Arc<ProxyStats>,
    cap_bytes: u64,
    stop: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    idle_timeout: Duration,
    tunnel_start: Instant,
    last_activity_ms: AtomicU64,
    tunnel_deadline: Instant,
    in_flight: Mutex<InFlightBudgetGuard<Arc<BudgetStore>>>,
}

impl TunnelRelayShared {
    fn mark_activity(&self) {
        let elapsed_ms = u64::try_from(self.tunnel_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_activity_ms
            .fetch_max(elapsed_ms, Ordering::AcqRel);
    }

    fn idle_elapsed(&self) -> Duration {
        let now_ms = u64::try_from(self.tunnel_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last_ms = self.last_activity_ms.load(Ordering::Acquire);
        Duration::from_millis(now_ms.saturating_sub(last_ms))
    }
}

fn relay_one_direction(mut src: TcpStream, mut dst: TcpStream, shared: Arc<TunnelRelayShared>) {
    let mut buf = [0u8; 8192];
    loop {
        if shared.stop.load(Ordering::Acquire) || shared.shutdown.load(Ordering::Acquire) {
            let _ = dst.shutdown(Shutdown::Write);
            break;
        }
        if Instant::now() >= shared.tunnel_deadline {
            shared.stop.store(true, Ordering::Release);
            let _ = dst.shutdown(Shutdown::Both);
            let _ = src.shutdown(Shutdown::Both);
            break;
        }
        match src.read(&mut buf) {
            Ok(0) => {
                let _ = dst.shutdown(Shutdown::Write);
                break;
            }
            Ok(n) => {
                shared.mark_activity();
                let n_u64 = n as u64;
                let prev = shared.relayed_additional.fetch_add(n_u64, Ordering::AcqRel);
                let over_cap = prev.saturating_add(n_u64) > shared.cap_bytes;
                let in_flight_ok = !over_cap
                    && shared
                        .in_flight
                        .lock()
                        .is_ok_and(|mut g| g.consume(n_u64).is_ok());
                if over_cap || !in_flight_ok {
                    shared.stop.store(true, Ordering::Release);
                    let _ = dst.shutdown(Shutdown::Both);
                    let _ = src.shutdown(Shutdown::Both);
                    break;
                }
                shared
                    .stats
                    .bytes_proxied
                    .fetch_add(n_u64, Ordering::AcqRel);
                if dst.write_all(&buf[..n]).is_err() {
                    shared.stop.store(true, Ordering::Release);
                    let _ = src.shutdown(Shutdown::Both);
                    break;
                }
                let _ = dst.flush();
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if shared.idle_elapsed() >= shared.idle_timeout
                    || Instant::now() >= shared.tunnel_deadline
                {
                    shared.stop.store(true, Ordering::Release);
                    let _ = dst.shutdown(Shutdown::Both);
                    let _ = src.shutdown(Shutdown::Both);
                    break;
                }
            }
            Err(_) => {
                let _ = dst.shutdown(Shutdown::Write);
                break;
            }
        }
    }
}

fn handle_connect_tunnel(
    mut client: TcpStream,
    target: &str,
    header_bytes: usize,
    excess_bytes: &[u8],
    ctx: &ProxyContext,
) {
    if !ctx.config.allow_connect_tunnel {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            403,
            "connect_tunnel_disabled",
            "HTTPS CONNECT tunneling is disabled by proxy configuration",
            None,
        );
        return;
    }

    let (host, port) = match parse_connect_authority(target) {
        Ok(hp) => hp,
        Err(msg) => {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let _ = write_json_error(&mut client, 403, "invalid_connect_target", &msg, None);
            return;
        }
    };

    if ctx.policy.manifest.network.egress_mode == EgressMode::Blocked {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            403,
            "policy_denied",
            "network egress is disabled by policy",
            None,
        );
        return;
    }

    let host_trimmed = host.trim_end_matches('.');
    if ctx.policy.manifest.operator_forbid.hosts.iter().any(|h| {
        let h_trimmed = h.trim();
        h_trimmed == "*" || host_matches_pattern(host_trimmed, h_trimmed.trim_end_matches('.'))
    }) {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            403,
            "policy_denied",
            &format!("host '{host}' blocked by immutable operator_forbid policy"),
            None,
        );
        return;
    }

    let matching = matching_connect_rules(
        &ctx.policy,
        &host,
        port,
        ctx.config.allow_loopback_upstream_for_tests,
    );
    if matching.is_empty() {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            403,
            "policy_denied",
            &format!("CONNECT destination '{host}:{port}' not allowlisted by policy"),
            None,
        );
        return;
    }

    const ALL_METHODS: [NetMethod; 6] = [
        NetMethod::Get,
        NetMethod::Head,
        NetMethod::Post,
        NetMethod::Put,
        NetMethod::Patch,
        NetMethod::Delete,
    ];
    let is_unrestricted_root = |r: &DestinationRule| -> bool {
        let full_path = r.path_prefix == "/" && r.allow_subpaths;
        let all_methods = r.methods.is_empty() || ALL_METHODS.iter().all(|&m| r.allows_method(m));
        full_path && all_methods
    };

    let mut selected_root: Option<(&DestinationRule, (bool, bool))> = None;
    for &rule in &matching {
        if !is_unrestricted_root(rule) {
            continue;
        }
        let score = (rule.alias.is_some(), !rule.host_pattern.starts_with("*."));
        if selected_root.is_none_or(|(_, prev)| score > prev) {
            selected_root = Some((rule, score));
        }
    }
    let Some((matched_rule, _)) = selected_root else {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            403,
            "connect_tunnel_denied",
            "CONNECT tunnel denied because policy requires approval or path/method inspection; use /proxy/<alias>/ reverse proxy instead",
            None,
        );
        return;
    };

    let has_conflicting_rule = matching.iter().any(|&other| {
        if std::ptr::eq(other, matched_rule) {
            return false;
        }
        let other_restricts_methods =
            !other.methods.is_empty() && ALL_METHODS.iter().any(|&m| !other.allows_method(m));
        let other_tighter_bytes = match (other.max_bytes_total, matched_rule.max_bytes_total) {
            (Some(ob), Some(mb)) => ob < mb,
            (Some(_), None) => true,
            _ => false,
        };
        let other_tighter_reqs = match (other.max_requests, matched_rule.max_requests) {
            (Some(or), Some(mr)) => or < mr,
            (Some(_), None) => true,
            _ => false,
        };
        let other_distinct_grant = other.bind_grant != matched_rule.bind_grant;
        let other_narrows_path = other.path_prefix != "/" || !other.allow_subpaths;
        let other_distinct_cap_bucket = other.alias != matched_rule.alias
            && (other.max_bytes_total.is_some() || other.max_requests.is_some());
        let other_narrows_with_restriction = other_narrows_path
            && (other_restricts_methods
                || other_distinct_grant
                || other.bind_grant.is_some()
                || other.max_bytes_total.is_some()
                || other.max_requests.is_some());
        other_restricts_methods
            || other_tighter_bytes
            || other_tighter_reqs
            || other_distinct_grant
            || other_distinct_cap_bucket
            || other_narrows_with_restriction
    });
    let requires_approval = connect_requires_http_approval(&ctx.policy, &host);
    if has_conflicting_rule || requires_approval {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            403,
            "connect_tunnel_denied",
            "CONNECT tunnel denied because policy requires approval or path/method inspection; use /proxy/<alias>/ reverse proxy instead",
            None,
        );
        return;
    }

    if let Err(err) = validate_host_name_with_test_loopback(
        &host,
        &ctx.policy.manifest.network,
        ctx.config.allow_loopback_upstream_for_tests,
    ) {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let (status, code, clean_reason) = match &err {
            EgressError::BlockedDestination(_) => (
                403,
                "blocked_destination",
                "destination blocked by egress guard".to_string(),
            ),
            _ => (
                502,
                "bad_gateway",
                scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref()),
            ),
        };
        let _ = write_json_error(&mut client, status, code, &clean_reason, None);
        return;
    }

    let budget_key = matched_rule.alias.clone().unwrap_or_else(|| host.clone());
    let host_max_bytes = matched_rule.max_bytes_total;
    let host_max_reqs = matched_rule.max_requests;
    let global_max_bytes = ctx.policy.manifest.network.max_bytes_total;
    let global_max_reqs = ctx.policy.manifest.network.max_requests;

    let per_req_cap = (ctx.config.max_response_bytes as u64).min(
        ctx.policy
            .manifest
            .credentials
            .max_bytes_per_request
            .max(4096),
    );
    let excess_len = excess_bytes.len() as u64;
    if excess_len > per_req_cap {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            403,
            "byte_budget_exceeded",
            &format!("CONNECT payload exceeded byte cap of {per_req_cap} bytes"),
            None,
        );
        return;
    }
    if host_max_bytes == Some(0) || global_max_bytes == Some(0) {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            403,
            "byte_budget_exceeded",
            "CONNECT tunnel denied: configured byte budget cap is 0 bytes",
            None,
        );
        return;
    }

    let connect_charge = (header_bytes as u64).saturating_add(excess_len).max(1);
    let probe_charge = if excess_len == 0 {
        connect_charge.saturating_add(1)
    } else {
        connect_charge
    };

    let mut precheck_entries: Vec<(&str, u64, Option<u64>, Option<u64>)> = Vec::with_capacity(2);
    precheck_entries.push((
        budget_key.as_str(),
        probe_charge,
        host_max_bytes,
        host_max_reqs,
    ));
    if global_max_bytes.is_some() || global_max_reqs.is_some() {
        precheck_entries.push((
            GLOBAL_BUDGET_KEY,
            probe_charge,
            global_max_bytes,
            global_max_reqs,
        ));
    }

    let mut reserve_entries: Vec<(&str, u64, Option<u64>, Option<u64>)> = Vec::with_capacity(2);
    reserve_entries.push((
        budget_key.as_str(),
        connect_charge,
        host_max_bytes,
        host_max_reqs,
    ));
    if global_max_bytes.is_some() || global_max_reqs.is_some() {
        reserve_entries.push((
            GLOBAL_BUDGET_KEY,
            connect_charge,
            global_max_bytes,
            global_max_reqs,
        ));
    }

    // Precheck budgets BEFORE DNS lookup (blocks zero/exhausted caps without dialing or DNS).
    if let Some(b_store) = ctx.budgets.as_deref() {
        if let Err(err) = b_store.precheck_request_many(&precheck_entries) {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let clean_reason = scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref());
            let _ = write_json_error(
                &mut client,
                403,
                "byte_budget_exceeded",
                &clean_reason,
                None,
            );
            return;
        }
    } else {
        if let Some(hb) = host_max_bytes {
            if probe_charge > hb {
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let _ = write_json_error(
                    &mut client,
                    403,
                    "byte_budget_exceeded",
                    &format!("CONNECT request exceeded host byte cap of {hb} bytes"),
                    None,
                );
                return;
            }
        }
        if let Some(gb) = global_max_bytes {
            if probe_charge > gb {
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let _ = write_json_error(
                    &mut client,
                    403,
                    "byte_budget_exceeded",
                    &format!("CONNECT request exceeded global byte cap of {gb} bytes"),
                    None,
                );
                return;
            }
        }
    }

    let addrs = match resolve_and_pin_with_test_loopback(
        &host,
        port,
        &ctx.policy.manifest.network,
        ctx.config.allow_loopback_upstream_for_tests,
    ) {
        Ok(a) => a,
        Err(err) => {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let (status, code, clean_reason) = match &err {
                EgressError::BlockedDestination(_) => (
                    403,
                    "blocked_destination",
                    "destination blocked by egress guard".to_string(),
                ),
                _ => (
                    502,
                    "bad_gateway",
                    scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref()),
                ),
            };
            let _ = write_json_error(&mut client, status, code, &clean_reason, None);
            return;
        }
    };

    let mut live_cap = per_req_cap.saturating_sub(excess_len);
    if let Some(b_store) = ctx.budgets.as_deref() {
        if let Err(err) = b_store.check_and_reserve_many(&reserve_entries) {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let clean_reason = scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref());
            let _ = write_json_error(
                &mut client,
                403,
                "byte_budget_exceeded",
                &clean_reason,
                None,
            );
            return;
        }
        match b_store.remaining_bytes(&budget_key, host_max_bytes) {
            Ok(Some(rem)) => live_cap = live_cap.min(rem),
            Ok(None) => {}
            Err(err) => {
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let clean_reason = scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref());
                let _ =
                    write_json_error(&mut client, 503, "budget_store_error", &clean_reason, None);
                return;
            }
        }
        match b_store.remaining_bytes(GLOBAL_BUDGET_KEY, global_max_bytes) {
            Ok(Some(rem_g)) => live_cap = live_cap.min(rem_g),
            Ok(None) => {}
            Err(err) => {
                ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
                let clean_reason = scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref());
                let _ =
                    write_json_error(&mut client, 503, "budget_store_error", &clean_reason, None);
                return;
            }
        }
    } else {
        if let Some(hb) = host_max_bytes {
            live_cap = live_cap.min(hb.saturating_sub(connect_charge));
        }
        if let Some(gb) = global_max_bytes {
            live_cap = live_cap.min(gb.saturating_sub(connect_charge));
        }
    }

    if live_cap == 0 && excess_len == 0 {
        ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
        let _ = write_json_error(
            &mut client,
            403,
            "byte_budget_exceeded",
            "CONNECT tunnel denied: remaining byte budget exhausted",
            None,
        );
        return;
    }

    let io_timeout = Duration::from_millis(ctx.config.io_timeout_ms.max(200));
    let connect_ms = ctx
        .config
        .connect_timeout_ms
        .min(ctx.policy.manifest.network.connect_timeout_ms.max(500))
        .max(200);
    let connect_timeout = Duration::from_millis(connect_ms);
    let connect_deadline = compute_deadline(connect_timeout);
    let mut upstream = match connect_pinned(&addrs, connect_timeout, io_timeout, connect_deadline) {
        Ok(s) => s,
        Err(err) => {
            ctx.stats.requests_denied.fetch_add(1, Ordering::AcqRel);
            let clean_reason = scrub_error_reason(&err.to_string(), None, ctx.vault.as_deref());
            let _ = write_json_error(&mut client, 502, "bad_gateway", &clean_reason, None);
            return;
        }
    };
    let _ = upstream.set_write_timeout(Some(io_timeout));

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.flush();

    ctx.stats.requests_allowed.fetch_add(1, Ordering::AcqRel);
    ctx.stats.tunnels_opened.fetch_add(1, Ordering::AcqRel);

    if !excess_bytes.is_empty() {
        if upstream.write_all(excess_bytes).is_err() {
            return;
        }
        let _ = upstream.flush();
        ctx.stats
            .bytes_proxied
            .fetch_add(excess_len, Ordering::AcqRel);
    }

    let poll_dur = Duration::from_millis(TUNNEL_POLL_MS).min(io_timeout);
    let _ = client.set_read_timeout(Some(poll_dur));
    let _ = upstream.set_read_timeout(Some(poll_dur));
    let _ = client.set_write_timeout(Some(io_timeout));
    let _ = upstream.set_write_timeout(Some(io_timeout));

    let Ok(client_reader) = client.try_clone() else {
        return;
    };
    let Ok(upstream_writer) = upstream.try_clone() else {
        return;
    };

    let relayed_additional = Arc::new(AtomicU64::new(0));
    let max_tunnel_duration = io_timeout.saturating_mul(4).max(Duration::from_secs(60));
    let tunnel_start = Instant::now();
    let tunnel_deadline = compute_deadline(max_tunnel_duration);
    let in_flight_guard = InFlightBudgetGuard::new(
        ctx.budgets.clone(),
        &[
            (budget_key.as_str(), host_max_bytes),
            (GLOBAL_BUDGET_KEY, global_max_bytes),
        ],
    );

    let shared = Arc::new(TunnelRelayShared {
        relayed_additional: Arc::clone(&relayed_additional),
        stats: Arc::clone(&ctx.stats),
        cap_bytes: live_cap,
        stop: Arc::new(AtomicBool::new(false)),
        shutdown: Arc::clone(&ctx.shutdown),
        idle_timeout: io_timeout,
        tunnel_start,
        last_activity_ms: AtomicU64::new(0),
        tunnel_deadline,
        in_flight: Mutex::new(in_flight_guard),
    });
    let c2u_shared = Arc::clone(&shared);
    let c2u_handle = thread::Builder::new()
        .name("wardline-tunnel-c2u".to_string())
        .spawn(move || {
            relay_one_direction(client_reader, upstream_writer, c2u_shared);
        });

    relay_one_direction(upstream, client, Arc::clone(&shared));

    if let Ok(handle) = c2u_handle {
        let _ = handle.join();
    }

    let additional_bytes = relayed_additional.load(Ordering::Acquire);
    if let Some(b_store) = ctx.budgets.as_deref() {
        if additional_bytes > 0 {
            let _ = b_store.record_received_bytes(&budget_key, additional_bytes, host_max_bytes);
            if global_max_bytes.is_some() {
                let _ = b_store.record_received_bytes(
                    GLOBAL_BUDGET_KEY,
                    additional_bytes,
                    global_max_bytes,
                );
            }
        }
    }
    if let Ok(mut g) = shared.in_flight.lock() {
        g.release_all();
    };
}
