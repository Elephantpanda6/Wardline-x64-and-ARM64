#![forbid(unsafe_code)]

//! MCP Streamable HTTP (`2025-03-26`) transport wrapping [`McpServer`].
//!
//! Security properties (fail-closed by default):
//! - Always requires Bearer authentication on `/mcp`; if `auth_token` is omitted on a loopback
//!   bind address, a 32-byte CSPRNG hex token is automatically minted.
//! - Refuses non-loopback `bind_addr` unless `auth_token` is explicitly configured.
//! - Enforces loopback `Host` header validation (anti-DNS-rebinding), strict `Sec-Fetch-Site`
//!   enforcement, and authoritative `Origin` validation against `allowed_origins` on every request.
//! - Uses constant-time Bearer token comparison and rejects ambiguous/smuggled framing
//!   (`Content-Length` + `Transfer-Encoding`, duplicate `Content-Length`, oversize headers/bodies).
//! - Supports optional pure-Rust `rustls` TLS/mTLS when compiled with `--features tls`.

use std::collections::{HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
#[cfg(feature = "tls")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{GuardTransport, McpServer};

/// MCP Streamable HTTP specification protocol version implemented by this transport.
pub const MCP_HTTP_PROTOCOL_VERSION: &str = "2025-03-26";
/// Maximum number of active in-memory MCP HTTP sessions retained concurrently.
pub const MAX_HTTP_SESSIONS: usize = 256;
/// Maximum accepted HTTP request header section size in bytes.
pub const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
/// Maximum number of JSON-RPC messages permitted in a single batch array.
pub const MAX_JSONRPC_BATCH_LEN: usize = 64;
const MAX_CONCURRENT_HTTP_CONNS: usize = 64;
const MAX_CHUNK_LINE_BYTES: usize = 4096;

/// Configuration for the Wardline MCP Streamable HTTP (`2025-03-26`) transport.
#[derive(Debug, Clone)]
pub struct McpHttpConfig {
    pub bind_addr: String,
    pub auth_token: Option<String>,
    pub allowed_origins: Vec<String>,
    pub max_body_bytes: usize,
    pub io_timeout_ms: u64,
    #[cfg(feature = "tls")]
    pub tls_cert_pem: Option<PathBuf>,
    #[cfg(feature = "tls")]
    pub tls_key_pem: Option<PathBuf>,
    #[cfg(feature = "tls")]
    pub tls_client_ca_pem: Option<PathBuf>,
}

impl Default for McpHttpConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:0".to_string(),
            auth_token: None,
            allowed_origins: vec![
                "http://localhost".to_string(),
                "http://127.0.0.1".to_string(),
                "http://[::1]".to_string(),
                "https://localhost".to_string(),
                "https://127.0.0.1".to_string(),
                "https://[::1]".to_string(),
            ],
            max_body_bytes: 2 * 1024 * 1024,
            io_timeout_ms: 15_000,
            #[cfg(feature = "tls")]
            tls_cert_pem: None,
            #[cfg(feature = "tls")]
            tls_key_pem: None,
            #[cfg(feature = "tls")]
            tls_client_ca_pem: None,
        }
    }
}

/// Lifecycle handle for a running MCP Streamable HTTP server thread.
pub struct McpHttpHandle {
    bind_addr: SocketAddr,
    auth_token: String,
    shutdown: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl McpHttpHandle {
    /// Returns the actual bound socket address (useful when binding `:0`).
    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// Returns the active Bearer authentication token required on `/mcp`.
    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }

    /// Signals the accept loop to terminate cleanly.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Blocks until the accept loop thread exits.
    pub fn join(mut self) {
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for McpHttpHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

struct SessionStore {
    sessions: HashSet<String>,
    order: VecDeque<String>,
}

impl SessionStore {
    fn new() -> Self {
        Self {
            sessions: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn create(&mut self) -> String {
        while self.sessions.len() >= MAX_HTTP_SESSIONS {
            if let Some(oldest) = self.order.pop_front() {
                self.sessions.remove(&oldest);
            } else {
                break;
            }
        }
        let id = Uuid::new_v4().to_string();
        self.sessions.insert(id.clone());
        self.order.push_back(id.clone());
        id
    }

    fn contains(&self, id: &str) -> bool {
        self.sessions.contains(id)
    }

    fn remove(&mut self, id: &str) -> bool {
        let existed = self.sessions.remove(id);
        if existed {
            self.order.retain(|item| item != id);
        }
        existed
    }
}

struct HttpRuntimeState {
    auth_token: String,
    allowed_origins: Vec<String>,
    max_body_bytes: usize,
    enforce_loopback_host: bool,
    #[cfg(feature = "tls")]
    tls_config: Option<Arc<rustls::ServerConfig>>,
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn generate_bearer_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = u8::from(a.len() != b.len());
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_origin(raw: &str) -> Option<(String, String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return None;
    }
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', '\\']) {
        return None;
    }
    if let Some(after_bracket) = rest.strip_prefix('[') {
        let (v6, tail) = after_bracket.split_once(']')?;
        let ip: Ipv6Addr = v6.parse().ok()?;
        let port = if tail.is_empty() {
            None
        } else {
            let p_str = tail.strip_prefix(':')?;
            if p_str.is_empty() {
                return None;
            }
            Some(p_str.parse::<u16>().ok()?)
        };
        return Some((scheme, format!("[{ip}]"), port));
    }
    let (host_raw, port) = if let Some((h, p_str)) = rest.rsplit_once(':') {
        if p_str.is_empty() {
            return None;
        }
        (h, Some(p_str.parse::<u16>().ok()?))
    } else {
        (rest, None)
    };
    if host_raw.is_empty() || host_raw.contains(':') {
        return None;
    }
    Some((scheme, host_raw.to_ascii_lowercase(), port))
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

fn check_loopback_host_header(headers: &[(String, String)]) -> Result<(), String> {
    let Some(host_val) = find_unique_header(headers, "host")? else {
        return Err("missing Host header rejected on loopback listener".into());
    };
    let trimmed = host_val.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'/' | b'@' | b'\\' | b'?' | b'#'))
    {
        return Err("invalid Host header".into());
    }
    let host_only = if let Some(after) = trimmed.strip_prefix('[') {
        let Some((v6, tail)) = after.split_once(']') else {
            return Err("invalid IPv6 Host header".into());
        };
        if !tail.is_empty() {
            let Some(p) = tail.strip_prefix(':') else {
                return Err("invalid IPv6 Host port".into());
            };
            if p.is_empty() || p.parse::<u16>().is_err() {
                return Err("invalid Host port".into());
            }
        }
        let ip: Ipv6Addr = v6
            .parse()
            .map_err(|_| "invalid IPv6 Host address".to_string())?;
        format!("[{ip}]")
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        if h.is_empty() || h.contains(':') || p.is_empty() || p.parse::<u16>().is_err() {
            return Err("invalid Host header".into());
        }
        h.to_ascii_lowercase()
    } else {
        trimmed.to_ascii_lowercase()
    };

    if !is_loopback_host(&host_only) {
        return Err("non-loopback Host header rejected".into());
    }
    Ok(())
}

fn is_origin_allowed(origin_raw: &str, allowed_origins: &[String]) -> bool {
    let Some((scheme, host, port)) = parse_origin(origin_raw) else {
        return false;
    };
    allowed_origins.iter().any(|entry| {
        parse_origin(entry).is_some_and(|(a_scheme, a_host, a_port)| {
            scheme == a_scheme && host == a_host && (a_port.is_none() || a_port == port)
        })
    })
}

/// Starts an MCP Streamable HTTP (`2025-03-26`) server backed by `server` on a background thread.
///
/// Fails closed if:
/// - `config.bind_addr` resolves to a non-loopback interface without an explicit `auth_token`.
/// - `config.auth_token` is explicitly set to an empty/whitespace string.
/// - `config.max_body_bytes` or `config.io_timeout_ms` is zero.
/// - Under `--features tls`, only one of `tls_cert_pem` / `tls_key_pem` is provided or PEM loading fails.
pub fn start_mcp_http_server<T: GuardTransport + Send + 'static>(
    server: Arc<Mutex<McpServer<T>>>,
    config: McpHttpConfig,
) -> Result<McpHttpHandle, String> {
    if config.max_body_bytes == 0 {
        return Err("max_body_bytes must be greater than zero".into());
    }
    if config.io_timeout_ms == 0 {
        return Err("io_timeout_ms must be greater than zero".into());
    }

    let explicit_token = match config.auth_token.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("auth_token cannot be empty".into());
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    let resolved: SocketAddr = config
        .bind_addr
        .to_socket_addrs()
        .map_err(|e| format!("invalid bind_addr '{}': {e}", config.bind_addr))?
        .next()
        .ok_or_else(|| {
            format!(
                "bind_addr '{}' resolved to no socket addresses",
                config.bind_addr
            )
        })?;

    if !resolved.ip().is_loopback() && explicit_token.is_none() {
        return Err(format!(
            "refusing to bind MCP HTTP transport to non-loopback address '{resolved}' without an explicit auth_token"
        ));
    }

    #[cfg(feature = "tls")]
    let tls_config = match (
        config.tls_cert_pem.as_deref(),
        config.tls_key_pem.as_deref(),
    ) {
        (Some(cert), Some(key)) => Some(crate::tls::load_tls_server_config(
            cert,
            key,
            config.tls_client_ca_pem.as_deref(),
        )?),
        (None, None) => {
            if config.tls_client_ca_pem.is_some() {
                return Err("tls_client_ca_pem requires both tls_cert_pem and tls_key_pem".into());
            }
            None
        }
        _ => {
            return Err("both tls_cert_pem and tls_key_pem must be configured together".into());
        }
    };

    let auth_token = explicit_token.unwrap_or_else(generate_bearer_token);
    let listener = TcpListener::bind(resolved)
        .map_err(|e| format!("failed binding MCP HTTP listener on '{resolved}': {e}"))?;
    let bind_addr = listener
        .local_addr()
        .map_err(|e| format!("failed querying bound address: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed configuring nonblocking listener: {e}"))?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = Arc::clone(&shutdown);
    let sessions = Arc::new(Mutex::new(SessionStore::new()));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let io_timeout = Duration::from_millis(config.io_timeout_ms);
    let state = Arc::new(HttpRuntimeState {
        auth_token: auth_token.clone(),
        allowed_origins: config.allowed_origins,
        max_body_bytes: config.max_body_bytes,
        enforce_loopback_host: bind_addr.ip().is_loopback(),
        #[cfg(feature = "tls")]
        tls_config,
    });

    let join_handle = thread::Builder::new()
        .name("wardline-mcp-http".to_string())
        .spawn(move || {
            while !shutdown_loop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut tcp, _peer)) => {
                        let mut cur = active_conns.load(Ordering::Acquire);
                        let admitted = loop {
                            if cur >= MAX_CONCURRENT_HTTP_CONNS {
                                break false;
                            }
                            match active_conns.compare_exchange_weak(
                                cur,
                                cur + 1,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => break true,
                                Err(next) => cur = next,
                            }
                        };
                        if !admitted {
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                            let _ = write_json_error(
                                &mut tcp,
                                503,
                                "Service Unavailable",
                                "too many concurrent HTTP connections",
                            );
                            continue;
                        }
                        let guard = ActiveConnGuard(Arc::clone(&active_conns));
                        let server_c = Arc::clone(&server);
                        let sessions_c = Arc::clone(&sessions);
                        let state_c = Arc::clone(&state);
                        let _ = thread::spawn(move || {
                            let _conn_guard = guard;
                            handle_tcp_connection(
                                tcp,
                                io_timeout,
                                &server_c,
                                &sessions_c,
                                &state_c,
                            );
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        if shutdown_loop.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(25));
                    }
                }
            }
        })
        .map_err(|e| format!("failed spawning MCP HTTP server thread: {e}"))?;

    Ok(McpHttpHandle {
        bind_addr,
        auth_token,
        shutdown,
        join_handle: Some(join_handle),
    })
}

fn handle_tcp_connection<T: GuardTransport>(
    mut tcp: TcpStream,
    io_timeout: Duration,
    server: &Arc<Mutex<McpServer<T>>>,
    sessions: &Arc<Mutex<SessionStore>>,
    state: &HttpRuntimeState,
) {
    if tcp.set_nonblocking(false).is_err() {
        return;
    }
    let _ = tcp.set_read_timeout(Some(io_timeout));
    let _ = tcp.set_write_timeout(Some(io_timeout));

    #[cfg(feature = "tls")]
    if let Some(ref tls_cfg) = state.tls_config {
        if let Ok(conn) = rustls::ServerConnection::new(Arc::clone(tls_cfg)) {
            let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
            handle_http_stream(&mut tls_stream, server, sessions, state);
        }
        return;
    }

    handle_http_stream(&mut tcp, server, sessions, state);
    let _ = tcp.shutdown(std::net::Shutdown::Write);
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum HttpReadError {
    Eof,
    BadRequest(String),
    HeadersTooLarge,
    PayloadTooLarge,
    Io(#[allow(dead_code)] io::Error),
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn read_chunk_line<R: Read>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    pos: &mut usize,
) -> Result<String, HttpReadError> {
    loop {
        if let Some(rel) = buf[*pos..].windows(2).position(|w| w == b"\r\n") {
            if rel > MAX_CHUNK_LINE_BYTES {
                return Err(HttpReadError::BadRequest(
                    "chunk header line too long".into(),
                ));
            }
            let line = std::str::from_utf8(&buf[*pos..*pos + rel])
                .map_err(|_| HttpReadError::BadRequest("invalid UTF-8 in chunk header".into()))?
                .to_string();
            *pos += rel + 2;
            return Ok(line);
        }
        if buf.len().saturating_sub(*pos) > MAX_CHUNK_LINE_BYTES {
            return Err(HttpReadError::BadRequest(
                "chunk header line too long".into(),
            ));
        }
        let mut tmp = [0u8; 4096];
        let n = stream.read(&mut tmp).map_err(HttpReadError::Io)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest(
                "unexpected EOF in chunked body".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn read_exact_buffered<R: Read>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    pos: &mut usize,
    needed: usize,
) -> Result<Vec<u8>, HttpReadError> {
    while buf.len().saturating_sub(*pos) < needed {
        let mut tmp = [0u8; 8192];
        let remaining = needed - buf.len().saturating_sub(*pos);
        let to_read = remaining.min(tmp.len());
        let n = stream
            .read(&mut tmp[..to_read])
            .map_err(HttpReadError::Io)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest(
                "unexpected EOF while reading chunk data".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let out = buf[*pos..*pos + needed].to_vec();
    *pos += needed;
    if *pos >= 8192 {
        buf.drain(..*pos);
        *pos = 0;
    }
    Ok(out)
}

fn read_chunked_body<R: Read>(
    stream: &mut R,
    initial: &[u8],
    max_body_bytes: usize,
) -> Result<Vec<u8>, HttpReadError> {
    let mut buf = initial.to_vec();
    let mut pos = 0usize;
    let mut body = Vec::new();

    loop {
        let size_line = read_chunk_line(stream, &mut buf, &mut pos)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpReadError::BadRequest("invalid chunk size".into()));
        }
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpReadError::BadRequest("chunk size overflow".into()))?;
        if chunk_size == 0 {
            // Consume optional trailers until empty line.
            for _ in 0..32 {
                let trailer = read_chunk_line(stream, &mut buf, &mut pos)?;
                if trailer.is_empty() {
                    return Ok(body);
                }
            }
            return Err(HttpReadError::BadRequest("too many chunk trailers".into()));
        }
        let next_len = body
            .len()
            .checked_add(chunk_size)
            .ok_or(HttpReadError::PayloadTooLarge)?;
        if next_len > max_body_bytes {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let chunk = read_exact_buffered(stream, &mut buf, &mut pos, chunk_size)?;
        let crlf = read_exact_buffered(stream, &mut buf, &mut pos, 2)?;
        if crlf != b"\r\n" {
            return Err(HttpReadError::BadRequest(
                "missing CRLF after chunk payload".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
}

fn read_http_request<R: Read>(
    stream: &mut R,
    max_body_bytes: usize,
) -> Result<ParsedHttpRequest, HttpReadError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HttpReadError::HeadersTooLarge);
        }
        let remaining = MAX_HTTP_HEADER_BYTES - buf.len();
        let to_read = remaining.min(tmp.len());
        let n = stream
            .read(&mut tmp[..to_read])
            .map_err(HttpReadError::Io)?;
        if n == 0 {
            if buf.is_empty() {
                return Err(HttpReadError::Eof);
            }
            return Err(HttpReadError::BadRequest("incomplete HTTP request".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let mut header_slots = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut header_slots);
    let parsed_end = match parsed.parse(&buf[..header_end]) {
        Ok(httparse::Status::Complete(off)) => off,
        Ok(httparse::Status::Partial) => {
            return Err(HttpReadError::BadRequest("incomplete HTTP headers".into()));
        }
        Err(e) => {
            return Err(HttpReadError::BadRequest(format!(
                "malformed HTTP request: {e}"
            )));
        }
    };

    let method = parsed
        .method
        .ok_or_else(|| HttpReadError::BadRequest("missing HTTP method".into()))?
        .to_string();
    let raw_target = parsed
        .path
        .ok_or_else(|| HttpReadError::BadRequest("missing HTTP request target".into()))?;
    if raw_target.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(HttpReadError::BadRequest(
            "invalid characters in request target".into(),
        ));
    }
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = Vec::with_capacity(parsed.headers.len());
    let mut content_length: Option<usize> = None;
    let mut transfer_encoding: Option<String> = None;

    for h in parsed.headers.iter() {
        if h.name.is_empty() {
            continue;
        }
        let val = std::str::from_utf8(h.value)
            .map_err(|_| HttpReadError::BadRequest("non-UTF-8 HTTP header value".into()))?
            .trim()
            .to_string();
        if val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(HttpReadError::BadRequest(
                "control byte in HTTP header value".into(),
            ));
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpReadError::BadRequest(
                    "duplicate Content-Length header rejected".into(),
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpReadError::BadRequest(
                    "invalid Content-Length header".into(),
                ));
            }
            let len = val
                .parse::<usize>()
                .map_err(|_| HttpReadError::PayloadTooLarge)?;
            content_length = Some(len);
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer_encoding.is_some() {
                return Err(HttpReadError::BadRequest(
                    "duplicate Transfer-Encoding header rejected".into(),
                ));
            }
            transfer_encoding = Some(val.clone());
        }
        headers.push((h.name.to_string(), val));
    }

    if content_length.is_some() && transfer_encoding.is_some() {
        return Err(HttpReadError::BadRequest(
            "ambiguous Content-Length and Transfer-Encoding rejected".into(),
        ));
    }

    let initial_body = &buf[parsed_end..];
    let body = if let Some(te) = transfer_encoding {
        if !te.eq_ignore_ascii_case("chunked") {
            return Err(HttpReadError::BadRequest(format!(
                "unsupported Transfer-Encoding '{te}'"
            )));
        }
        read_chunked_body(stream, initial_body, max_body_bytes)?
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let mut body = Vec::with_capacity(len.min(64 * 1024));
        let take = initial_body.len().min(len);
        body.extend_from_slice(&initial_body[..take]);
        while body.len() < len {
            let mut chunk = [0u8; 16384];
            let want = (len - body.len()).min(chunk.len());
            let n = stream.read(&mut chunk[..want]).map_err(HttpReadError::Io)?;
            if n == 0 {
                return Err(HttpReadError::BadRequest(
                    "unexpected EOF while reading request body".into(),
                ));
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body
    } else {
        Vec::new()
    };

    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

/// Decoded HTTP/1.1 request tuple `(method, path, headers, body)`.
pub type ParsedHttpRequestParts = (String, String, Vec<(String, String)>, Vec<u8>);

/// Parses a single HTTP/1.1 request frame from an in-memory byte slice using the exact
/// production MCP Streamable HTTP framing and chunked-encoding decoder.
pub fn parse_http_request_slice(
    raw: &[u8],
    max_body_bytes: usize,
) -> Result<ParsedHttpRequestParts, String> {
    let mut cursor = io::Cursor::new(raw);
    match read_http_request(&mut cursor, max_body_bytes) {
        Ok(req) => Ok((req.method, req.path, req.headers, req.body)),
        Err(HttpReadError::Eof) => Err("unexpected EOF".to_string()),
        Err(HttpReadError::BadRequest(msg)) => Err(msg),
        Err(HttpReadError::HeadersTooLarge) => {
            Err("HTTP request headers exceed maximum size".to_string())
        }
        Err(HttpReadError::PayloadTooLarge) => {
            Err("request payload exceeds configured max_body_bytes limit".to_string())
        }
        Err(HttpReadError::Io(e)) => Err(format!("I/O error: {e}")),
    }
}

fn find_unique_header<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> Result<Option<&'a str>, String> {
    let mut found: Option<&'a str> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case(name) {
            if found.is_some() {
                return Err(format!("duplicate {name} header rejected"));
            }
            found = Some(v.as_str());
        }
    }
    Ok(found)
}

fn check_bearer_auth(headers: &[(String, String)], expected_token: &str) -> bool {
    let Ok(Some(auth_val)) = find_unique_header(headers, "authorization") else {
        return false;
    };
    let Some((scheme, rest)) = auth_val.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    if rest.is_empty() || rest.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return false;
    }
    constant_time_eq(rest.as_bytes(), expected_token.as_bytes())
}

fn write_http_response<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut wire = Vec::with_capacity(256 + body.len());
    write!(wire, "HTTP/1.1 {status} {reason}\r\n")?;
    for (k, v) in extra_headers {
        write!(wire, "{k}: {v}\r\n")?;
    }
    if status != 204 {
        write!(wire, "Content-Length: {}\r\n", body.len())?;
    }
    write!(wire, "Connection: close\r\n\r\n")?;
    if status != 204 {
        wire.extend_from_slice(body);
    }
    stream.write_all(&wire)?;
    stream.flush()
}

fn write_json_error<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    message: &str,
) -> io::Result<()> {
    let body = serde_json::to_vec(&json!({ "error": message })).unwrap_or_default();
    write_http_response(
        stream,
        status,
        reason,
        &[
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION),
        ],
        &body,
    )
}

fn handle_http_stream<S, T>(
    stream: &mut S,
    server: &Arc<Mutex<McpServer<T>>>,
    sessions: &Arc<Mutex<SessionStore>>,
    state: &HttpRuntimeState,
) where
    S: Read + Write,
    T: GuardTransport,
{
    let req = match read_http_request(stream, state.max_body_bytes) {
        Ok(r) => r,
        Err(HttpReadError::Eof | HttpReadError::Io(_)) => return,
        Err(HttpReadError::PayloadTooLarge) => {
            let _ = write_json_error(
                stream,
                413,
                "Payload Too Large",
                "request payload exceeds configured max_body_bytes limit",
            );
            return;
        }
        Err(HttpReadError::HeadersTooLarge) => {
            let _ = write_json_error(
                stream,
                431,
                "Request Header Fields Too Large",
                "HTTP request headers exceed maximum size",
            );
            return;
        }
        Err(HttpReadError::BadRequest(msg)) => {
            let _ = write_json_error(stream, 400, "Bad Request", &msg);
            return;
        }
    };

    // Security check #1: Loopback Host header validation (anti-DNS-rebinding) on ALL routes.
    if state.enforce_loopback_host {
        if let Err(msg) = check_loopback_host_header(&req.headers) {
            let _ = write_json_error(stream, 403, "Forbidden", &msg);
            return;
        }
    }

    // Security check #2: Strict Sec-Fetch-Site validation on every request.
    match find_unique_header(&req.headers, "sec-fetch-site") {
        Ok(Some(sfs)) => {
            if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
                let _ = write_json_error(stream, 403, "Forbidden", "Sec-Fetch-Site not allowed");
                return;
            }
        }
        Ok(None) => {}
        Err(msg) => {
            let _ = write_json_error(stream, 403, "Forbidden", &msg);
            return;
        }
    }

    // Security check #3: Authoritative Origin validation against config.allowed_origins.
    match find_unique_header(&req.headers, "origin") {
        Ok(Some(origin)) => {
            if !is_origin_allowed(origin, &state.allowed_origins) {
                let _ = write_json_error(stream, 403, "Forbidden", "Origin not allowed");
                return;
            }
        }
        Ok(None) => {}
        Err(msg) => {
            let _ = write_json_error(stream, 403, "Forbidden", &msg);
            return;
        }
    }

    // Health endpoint (no secrets exposed).
    if req.path == "/healthz" {
        if req.method == "GET" {
            let body = serde_json::to_vec(&json!({
                "status": "ok",
                "protocol": MCP_HTTP_PROTOCOL_VERSION
            }))
            .unwrap_or_default();
            let _ = write_http_response(
                stream,
                200,
                "OK",
                &[
                    ("Content-Type", "application/json"),
                    ("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION),
                ],
                &body,
            );
        } else {
            let _ = write_http_response(
                stream,
                405,
                "Method Not Allowed",
                &[
                    ("Allow", "GET"),
                    ("Content-Type", "application/json"),
                    ("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION),
                ],
                br#"{"error":"method not allowed"}"#,
            );
        }
        return;
    }

    if req.path != "/mcp" {
        let _ = write_json_error(stream, 404, "Not Found", "unknown endpoint");
        return;
    }

    // Security check #2: Constant-time Bearer token check on /mcp.
    if !check_bearer_auth(&req.headers, &state.auth_token) {
        let body = br#"{"error":"unauthorized"}"#;
        let _ = write_http_response(
            stream,
            401,
            "Unauthorized",
            &[
                ("Content-Type", "application/json"),
                ("WWW-Authenticate", r#"Bearer realm="wardline-mcp""#),
                ("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION),
            ],
            body,
        );
        return;
    }

    match req.method.as_str() {
        "POST" => handle_mcp_post(stream, &req, server, sessions),
        "GET" => handle_mcp_get(stream, &req, sessions),
        "DELETE" => handle_mcp_delete(stream, &req, sessions),
        _ => {
            let _ = write_http_response(
                stream,
                405,
                "Method Not Allowed",
                &[
                    ("Allow", "GET, POST, DELETE"),
                    ("Content-Type", "application/json"),
                    ("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION),
                ],
                br#"{"error":"method not allowed"}"#,
            );
        }
    }
}

fn handle_mcp_get<W: Write>(
    stream: &mut W,
    req: &ParsedHttpRequest,
    sessions: &Arc<Mutex<SessionStore>>,
) {
    let sid = match find_unique_header(&req.headers, "mcp-session-id") {
        Ok(Some(s)) if !s.is_empty() => s,
        Ok(_) => {
            let _ = write_json_error(stream, 400, "Bad Request", "missing Mcp-Session-Id header");
            return;
        }
        Err(msg) => {
            let _ = write_json_error(stream, 400, "Bad Request", &msg);
            return;
        }
    };
    let exists = match sessions.lock() {
        Ok(store) => store.contains(sid),
        Err(_) => {
            let _ = write_json_error(
                stream,
                500,
                "Internal Server Error",
                "session store lock poisoned",
            );
            return;
        }
    };
    if !exists {
        let _ = write_json_error(stream, 404, "Not Found", "unknown MCP session");
        return;
    }
    let _ = write_http_response(
        stream,
        200,
        "OK",
        &[
            ("Content-Type", "text/event-stream"),
            ("Cache-Control", "no-cache"),
            ("Mcp-Session-Id", sid),
            ("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION),
        ],
        b": wardline-mcp-stream-ready\n\n",
    );
}

fn handle_mcp_delete<W: Write>(
    stream: &mut W,
    req: &ParsedHttpRequest,
    sessions: &Arc<Mutex<SessionStore>>,
) {
    let sid = match find_unique_header(&req.headers, "mcp-session-id") {
        Ok(Some(s)) if !s.is_empty() => s,
        Ok(_) => {
            let _ = write_json_error(stream, 400, "Bad Request", "missing Mcp-Session-Id header");
            return;
        }
        Err(msg) => {
            let _ = write_json_error(stream, 400, "Bad Request", &msg);
            return;
        }
    };
    let removed = match sessions.lock() {
        Ok(mut store) => store.remove(sid),
        Err(_) => {
            let _ = write_json_error(
                stream,
                500,
                "Internal Server Error",
                "session store lock poisoned",
            );
            return;
        }
    };
    if !removed {
        let _ = write_json_error(stream, 404, "Not Found", "unknown MCP session");
        return;
    }
    let _ = write_http_response(
        stream,
        204,
        "No Content",
        &[("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION)],
        &[],
    );
}

fn handle_mcp_post<W: Write, T: GuardTransport>(
    stream: &mut W,
    req: &ParsedHttpRequest,
    server: &Arc<Mutex<McpServer<T>>>,
    sessions: &Arc<Mutex<SessionStore>>,
) {
    let req_sid = match find_unique_header(&req.headers, "mcp-session-id") {
        Ok(s) => s,
        Err(msg) => {
            let _ = write_json_error(stream, 400, "Bad Request", &msg);
            return;
        }
    };
    if let Some(sid) = req_sid {
        if sid.is_empty() {
            let _ = write_json_error(stream, 400, "Bad Request", "empty Mcp-Session-Id header");
            return;
        }
        let exists = match sessions.lock() {
            Ok(store) => store.contains(sid),
            Err(_) => {
                let _ = write_json_error(
                    stream,
                    500,
                    "Internal Server Error",
                    "session store lock poisoned",
                );
                return;
            }
        };
        if !exists {
            let _ = write_json_error(stream, 404, "Not Found", "unknown MCP session");
            return;
        }
    }

    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s.trim(),
        Err(_) => {
            let _ = write_json_error(stream, 400, "Bad Request", "request body must be UTF-8");
            return;
        }
    };
    let payload: Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(e) => {
            let err_json = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32700,
                    "message": format!("parse error: {e}")
                }
            }))
            .unwrap_or_default();
            let _ = write_http_response(
                stream,
                400,
                "Bad Request",
                &[
                    ("Content-Type", "application/json"),
                    ("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION),
                ],
                &err_json,
            );
            return;
        }
    };

    let (is_batch, items) = match payload {
        Value::Array(arr) => {
            if arr.is_empty() || arr.len() > MAX_JSONRPC_BATCH_LEN {
                let err_json = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32600,
                        "message": format!("JSON-RPC batch size must be 1..={MAX_JSONRPC_BATCH_LEN}")
                    }
                }))
                .unwrap_or_default();
                let _ = write_http_response(
                    stream,
                    400,
                    "Bad Request",
                    &[
                        ("Content-Type", "application/json"),
                        ("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION),
                    ],
                    &err_json,
                );
                return;
            }
            (true, arr)
        }
        single => (false, vec![single]),
    };

    let mut responses = Vec::with_capacity(items.len());
    let mut initialized_ok = false;

    {
        let Ok(mut srv) = server.lock() else {
            let _ = write_json_error(
                stream,
                500,
                "Internal Server Error",
                "MCP server lock poisoned",
            );
            return;
        };
        for item in &items {
            let is_init = item.get("method").and_then(Value::as_str) == Some("initialize");
            let requested_proto = item
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let line = match serde_json::to_string(item) {
                Ok(s) => s,
                Err(e) => {
                    responses.push(json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": format!("serialization error: {e}") }
                    }));
                    continue;
                }
            };
            if let Some(mut resp) = srv.handle_json_line(&line) {
                if is_init && resp.get("error").is_none() {
                    if let Some(result_obj) = resp.get_mut("result").and_then(Value::as_object_mut)
                    {
                        let negotiated = match requested_proto.as_deref() {
                            Some("2024-11-05") => "2024-11-05",
                            _ => MCP_HTTP_PROTOCOL_VERSION,
                        };
                        result_obj.insert(
                            "protocolVersion".to_string(),
                            Value::String(negotiated.to_string()),
                        );
                        initialized_ok = true;
                    }
                }
                responses.push(resp);
            }
        }
    }

    let active_sid: Option<String> = if let Some(existing) = req_sid {
        Some(existing.to_string())
    } else if initialized_ok {
        match sessions.lock() {
            Ok(mut store) => Some(store.create()),
            Err(_) => {
                let _ = write_json_error(
                    stream,
                    500,
                    "Internal Server Error",
                    "session store lock poisoned",
                );
                return;
            }
        }
    } else {
        None
    };

    // Pure notifications (no response messages) return 202 Accepted with empty body per spec.
    if responses.is_empty() {
        let mut hdrs: Vec<(&str, &str)> = vec![("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION)];
        if let Some(ref sid) = active_sid {
            hdrs.push(("Mcp-Session-Id", sid.as_str()));
        }
        let _ = write_http_response(stream, 202, "Accepted", &hdrs, &[]);
        return;
    }

    let wants_sse = req.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("accept") && v.to_ascii_lowercase().contains("text/event-stream")
    });

    if wants_sse {
        let mut sse = String::new();
        for resp in &responses {
            let raw = serde_json::to_string(resp).unwrap_or_default();
            sse.push_str("event: message\ndata: ");
            sse.push_str(&raw);
            sse.push_str("\n\n");
        }
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "text/event-stream"),
            ("Cache-Control", "no-cache"),
            ("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION),
        ];
        if let Some(ref sid) = active_sid {
            hdrs.push(("Mcp-Session-Id", sid.as_str()));
        }
        let _ = write_http_response(stream, 200, "OK", &hdrs, sse.as_bytes());
    } else {
        let body_val = if is_batch {
            Value::Array(responses)
        } else {
            responses.into_iter().next().unwrap_or(Value::Null)
        };
        let body = serde_json::to_vec(&body_val).unwrap_or_default();
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION),
        ];
        if let Some(ref sid) = active_sid {
            hdrs.push(("Mcp-Session-Id", sid.as_str()));
        }
        let _ = write_http_response(stream, 200, "OK", &hdrs, &body);
    }
}
