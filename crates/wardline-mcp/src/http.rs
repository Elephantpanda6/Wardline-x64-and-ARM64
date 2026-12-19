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
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{GuardTransport, McpServer, PreparedJsonRpc};

/// MCP Streamable HTTP specification protocol version implemented by this transport.
pub const MCP_HTTP_PROTOCOL_VERSION: &str = "2025-03-26";
/// Maximum number of active in-memory MCP HTTP sessions retained concurrently.
pub const MAX_HTTP_SESSIONS: usize = 256;
/// Maximum accepted HTTP request header section size in bytes.
pub const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
/// Maximum number of JSON-RPC messages permitted in a single batch array.
pub const MAX_JSONRPC_BATCH_LEN: usize = 64;
/// Maximum permitted per-connection socket I/O timeout in milliseconds (24 hours).
pub const MAX_IO_TIMEOUT_MS: u64 = 86_400_000;
const MAX_CONCURRENT_HTTP_CONNS: usize = 64;
const MAX_CHUNK_LINE_BYTES: usize = 4096;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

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
    active_conns: Arc<AtomicUsize>,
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

    fn drain_active_conns(&self) {
        let drain_deadline = deadline_from_timeout(SHUTDOWN_DRAIN_TIMEOUT);
        while self.active_conns.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Blocks until the accept loop thread exits and in-flight connections drain (bounded to 5 s).
    pub fn join(mut self) {
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
            self.drain_active_conns();
        }
    }
}

impl Drop for McpHttpHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
            self.drain_active_conns();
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

    fn contains(&mut self, id: &str) -> bool {
        if !self.sessions.contains(id) {
            return false;
        }
        if let Some(pos) = self.order.iter().position(|item| item == id) {
            if pos + 1 < self.order.len() {
                if let Some(sid) = self.order.remove(pos) {
                    self.order.push_back(sid);
                }
            }
        }
        true
    }

    fn remove(&mut self, id: &str) -> bool {
        let existed = self.sessions.remove(id);
        if existed {
            self.order.retain(|item| item != id);
        }
        existed
    }
}

fn lock_sessions(sessions: &Mutex<SessionStore>) -> MutexGuard<'_, SessionStore> {
    sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn deadline_from_timeout(io_timeout: Duration) -> Instant {
    let bounded = io_timeout.min(Duration::from_millis(MAX_IO_TIMEOUT_MS));
    Instant::now()
        .checked_add(bounded)
        .or_else(|| Instant::now().checked_add(Duration::from_secs(60)))
        .unwrap_or_else(Instant::now)
}

#[derive(Clone, Copy)]
struct RequestDeadlines {
    deadline: Instant,
    io_timeout: Duration,
}

struct HttpRuntimeState {
    auth_token: String,
    allowed_origins: Vec<String>,
    max_body_bytes: usize,
    io_timeout: Duration,
    enforce_loopback_host: bool,
    #[cfg(feature = "tls")]
    tls_config: Option<Arc<rustls::ServerConfig>>,
}

impl HttpRuntimeState {
    fn is_tls_enabled(&self) -> bool {
        #[cfg(feature = "tls")]
        {
            self.tls_config.is_some()
        }
        #[cfg(not(feature = "tls"))]
        {
            false
        }
    }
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
/// - `config.max_body_bytes` is zero, or `config.io_timeout_ms` is zero or exceeds `MAX_IO_TIMEOUT_MS`.
/// - Under `--features tls`, only one of `tls_cert_pem` / `tls_key_pem` is provided or PEM loading fails.
pub fn start_mcp_http_server<T: GuardTransport + Send + Sync + 'static>(
    server: Arc<Mutex<McpServer<T>>>,
    config: McpHttpConfig,
) -> Result<McpHttpHandle, String> {
    if config.max_body_bytes == 0 {
        return Err("max_body_bytes must be greater than zero".into());
    }
    if config.io_timeout_ms == 0 {
        return Err("io_timeout_ms must be greater than zero".into());
    }
    if config.io_timeout_ms > MAX_IO_TIMEOUT_MS {
        return Err(format!(
            "io_timeout_ms must not exceed {MAX_IO_TIMEOUT_MS} ms (24 hours)"
        ));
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
    let active_conns_loop = Arc::clone(&active_conns);
    let io_timeout = Duration::from_millis(config.io_timeout_ms);
    let state = Arc::new(HttpRuntimeState {
        auth_token: auth_token.clone(),
        allowed_origins: config.allowed_origins,
        max_body_bytes: config.max_body_bytes,
        io_timeout,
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
                        let mut cur = active_conns_loop.load(Ordering::Acquire);
                        let admitted = loop {
                            if cur >= MAX_CONCURRENT_HTTP_CONNS {
                                break false;
                            }
                            match active_conns_loop.compare_exchange_weak(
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
                            if !state.is_tls_enabled() {
                                // Best-effort non-blocking 503 on plain HTTP so a slow peer can
                                // never stall the accept loop; drop immediately afterwards.
                                let _ = tcp.set_nonblocking(true);
                                let body = br#"{"error":"too many concurrent HTTP connections"}"#;
                                let head = format!(
                                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nMCP-Protocol-Version: {MCP_HTTP_PROTOCOL_VERSION}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                let mut wire = Vec::with_capacity(head.len() + body.len());
                                wire.extend_from_slice(head.as_bytes());
                                wire.extend_from_slice(body);
                                let _ = tcp.write(&wire);
                            }
                            drop(tcp);
                            continue;
                        }
                        let guard = ActiveConnGuard(Arc::clone(&active_conns_loop));
                        let server_c = Arc::clone(&server);
                        let sessions_c = Arc::clone(&sessions);
                        let state_c = Arc::clone(&state);
                        if thread::Builder::new()
                            .name("wardline-mcp-http-conn".to_string())
                            .spawn(move || {
                                let _conn_guard = guard;
                                handle_tcp_connection(tcp, &server_c, &sessions_c, &state_c);
                            })
                            .is_err()
                        {
                            // Closure (and ActiveConnGuard) was dropped on spawn failure; back off
                            // briefly to avoid spinning under OS thread exhaustion.
                            thread::sleep(Duration::from_millis(10));
                        }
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
        active_conns,
        join_handle: Some(join_handle),
    })
}

struct DeadlineTcpStream {
    inner: TcpStream,
    deadline: Instant,
}

impl DeadlineTcpStream {
    fn new(inner: TcpStream, deadline: Instant) -> Self {
        Self { inner, deadline }
    }

    pub(crate) fn reset_deadline(&mut self, new_deadline: Instant) {
        self.deadline = new_deadline;
    }

    fn remaining(&self) -> io::Result<Duration> {
        match self.deadline.checked_duration_since(Instant::now()) {
            Some(rem) if !rem.is_zero() => Ok(rem.max(Duration::from_millis(1))),
            _ => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP/TLS connection wall-clock deadline exceeded",
            )),
        }
    }

    fn shutdown_write(&self) {
        let _ = self.inner.shutdown(std::net::Shutdown::Write);
    }
}

impl Read for DeadlineTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self.remaining()?;
        let _ = self.inner.set_read_timeout(Some(rem));
        self.inner.read(buf)
    }
}

impl Write for DeadlineTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = self.remaining()?;
        let _ = self.inner.set_write_timeout(Some(rem));
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let rem = self.remaining()?;
        let _ = self.inner.set_write_timeout(Some(rem));
        self.inner.flush()
    }
}

trait DeadlineRead: Read {
    fn set_read_timeout_opt(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn reset_deadline(&mut self, _new_deadline: Instant) {}
}

impl DeadlineRead for DeadlineTcpStream {
    fn set_read_timeout_opt(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn reset_deadline(&mut self, new_deadline: Instant) {
        DeadlineTcpStream::reset_deadline(self, new_deadline);
    }
}

#[cfg(feature = "tls")]
impl DeadlineRead for rustls::StreamOwned<rustls::ServerConnection, DeadlineTcpStream> {
    fn set_read_timeout_opt(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.get_ref().inner.set_read_timeout(timeout)
    }

    fn reset_deadline(&mut self, new_deadline: Instant) {
        self.sock.reset_deadline(new_deadline);
    }
}

impl DeadlineRead for io::Cursor<&[u8]> {}

fn handle_tcp_connection<T: GuardTransport>(
    tcp: TcpStream,
    server: &Arc<Mutex<McpServer<T>>>,
    sessions: &Arc<Mutex<SessionStore>>,
    state: &HttpRuntimeState,
) {
    if tcp.set_nonblocking(false).is_err() {
        return;
    }
    let _ = tcp.set_read_timeout(Some(state.io_timeout));
    let _ = tcp.set_write_timeout(Some(state.io_timeout));
    let deadline = deadline_from_timeout(state.io_timeout);
    let mut deadline_stream = DeadlineTcpStream::new(tcp, deadline);

    #[cfg(feature = "tls")]
    if let Some(ref tls_cfg) = state.tls_config {
        if let Ok(conn) = rustls::ServerConnection::new(Arc::clone(tls_cfg)) {
            let mut tls_stream = rustls::StreamOwned::new(conn, deadline_stream);
            handle_http_stream(&mut tls_stream, deadline, server, sessions, state);
            tls_stream.sock.reset_deadline(deadline_from_timeout(
                state.io_timeout.min(Duration::from_secs(2)),
            ));
            tls_stream.conn.send_close_notify();
            let _ = tls_stream.flush();
            tls_stream.sock.shutdown_write();
        }
        return;
    }

    handle_http_stream(&mut deadline_stream, deadline, server, sessions, state);
    deadline_stream.shutdown_write();
}

enum BodyFraming {
    None,
    ContentLength(usize),
    ContentLengthOverflow,
    Chunked,
    UnsupportedTransferEncoding(String),
}

struct ParsedHttpHeaders {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    framing: BodyFraming,
    initial_body: Vec<u8>,
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum HttpReadError {
    Eof,
    Timeout,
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

fn read_with_deadline<R: DeadlineRead>(
    stream: &mut R,
    buf: &mut [u8],
    deadline: Option<Instant>,
) -> Result<usize, HttpReadError> {
    loop {
        if let Some(dl) = deadline {
            let Some(remaining) = dl.checked_duration_since(Instant::now()) else {
                return Err(HttpReadError::Timeout);
            };
            if remaining.is_zero() {
                return Err(HttpReadError::Timeout);
            }
            let _ = stream.set_read_timeout_opt(Some(remaining.max(Duration::from_millis(1))));
        }
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(HttpReadError::Timeout);
            }
            Err(e) => return Err(HttpReadError::Io(e)),
        }
    }
}

struct ChunkReaderState {
    buf: Vec<u8>,
    pos: usize,
    wire_bytes_read: usize,
    max_wire_bytes: usize,
    deadline: Option<Instant>,
}

impl ChunkReaderState {
    fn read_more<R: DeadlineRead>(
        &mut self,
        stream: &mut R,
        max_read: usize,
    ) -> Result<usize, HttpReadError> {
        let mut tmp = [0u8; 8192];
        let to_read = max_read.min(tmp.len());
        let n = read_with_deadline(stream, &mut tmp[..to_read], self.deadline)?;
        if n > 0 {
            self.wire_bytes_read = self.wire_bytes_read.saturating_add(n);
            if self.wire_bytes_read > self.max_wire_bytes {
                return Err(HttpReadError::PayloadTooLarge);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    fn maybe_compact(&mut self) {
        if self.pos >= 8192 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    fn read_line<R: DeadlineRead>(&mut self, stream: &mut R) -> Result<String, HttpReadError> {
        let mut scan_from = self.pos;
        loop {
            let max_end = self
                .pos
                .saturating_add(MAX_CHUNK_LINE_BYTES)
                .saturating_add(2);
            let search_end = self.buf.len().min(max_end);
            if scan_from < search_end {
                if let Some(offset) = self.buf[scan_from..search_end]
                    .windows(2)
                    .position(|w| w == b"\r\n")
                {
                    let rel = (scan_from - self.pos) + offset;
                    if rel > MAX_CHUNK_LINE_BYTES {
                        return Err(HttpReadError::BadRequest(
                            "chunk header line too long".into(),
                        ));
                    }
                    let line = std::str::from_utf8(&self.buf[self.pos..self.pos + rel])
                        .map_err(|_| {
                            HttpReadError::BadRequest("invalid UTF-8 in chunk header".into())
                        })?
                        .to_string();
                    self.pos += rel + 2;
                    self.maybe_compact();
                    return Ok(line);
                }
                scan_from = search_end.saturating_sub(1).max(self.pos);
            }
            let buffered = self.buf.len().saturating_sub(self.pos);
            if buffered > MAX_CHUNK_LINE_BYTES + 1
                || (buffered == MAX_CHUNK_LINE_BYTES + 1
                    && self.buf[self.pos + MAX_CHUNK_LINE_BYTES] != b'\r')
            {
                return Err(HttpReadError::BadRequest(
                    "chunk header line too long".into(),
                ));
            }
            let n = self.read_more(stream, 4096)?;
            if n == 0 {
                return Err(HttpReadError::BadRequest(
                    "unexpected EOF in chunked body".into(),
                ));
            }
        }
    }

    fn read_exact<R: DeadlineRead>(
        &mut self,
        stream: &mut R,
        needed: usize,
    ) -> Result<Vec<u8>, HttpReadError> {
        while self.buf.len().saturating_sub(self.pos) < needed {
            let remaining = needed - self.buf.len().saturating_sub(self.pos);
            let n = self.read_more(stream, remaining)?;
            if n == 0 {
                return Err(HttpReadError::BadRequest(
                    "unexpected EOF while reading chunk data".into(),
                ));
            }
        }
        let out = self.buf[self.pos..self.pos + needed].to_vec();
        self.pos += needed;
        self.maybe_compact();
        Ok(out)
    }
}

fn read_chunked_body<R: DeadlineRead>(
    stream: &mut R,
    initial: &[u8],
    max_body_bytes: usize,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, HttpReadError> {
    const MAX_CHUNKS: usize = 4096;
    let max_wire_bytes = max_body_bytes.saturating_mul(2).saturating_add(64 * 1024);
    if initial.len() > max_wire_bytes {
        return Err(HttpReadError::PayloadTooLarge);
    }

    let mut reader = ChunkReaderState {
        buf: initial.to_vec(),
        pos: 0,
        wire_bytes_read: initial.len(),
        max_wire_bytes,
        deadline,
    };
    let mut body = Vec::new();
    let mut chunk_count: usize = 0;

    loop {
        let size_line = reader.read_line(stream)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpReadError::BadRequest("invalid chunk size".into()));
        }
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpReadError::BadRequest("chunk size overflow".into()))?;
        if chunk_size == 0 {
            // Consume optional trailers until empty line.
            for _ in 0..32 {
                let trailer = reader.read_line(stream)?;
                if trailer.is_empty() {
                    return Ok(body);
                }
            }
            return Err(HttpReadError::BadRequest("too many chunk trailers".into()));
        }
        chunk_count += 1;
        if chunk_count > MAX_CHUNKS {
            return Err(HttpReadError::BadRequest(
                "too many HTTP chunks in request body".into(),
            ));
        }
        let next_len = body
            .len()
            .checked_add(chunk_size)
            .ok_or(HttpReadError::PayloadTooLarge)?;
        if next_len > max_body_bytes {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let chunk = reader.read_exact(stream, chunk_size)?;
        let crlf = reader.read_exact(stream, 2)?;
        if crlf != b"\r\n" {
            return Err(HttpReadError::BadRequest(
                "missing CRLF after chunk payload".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
}

fn read_http_headers<R: DeadlineRead>(
    stream: &mut R,
    deadline: Option<Instant>,
) -> Result<ParsedHttpHeaders, HttpReadError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut scan_from: usize = 0;

    let header_end = loop {
        if let Some(rel_end) = find_header_end(&buf[scan_from..]) {
            break scan_from + rel_end;
        }
        scan_from = buf.len().saturating_sub(3);
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(HttpReadError::HeadersTooLarge);
        }
        let remaining = MAX_HTTP_HEADER_BYTES - buf.len();
        let to_read = remaining.min(tmp.len());
        let n = read_with_deadline(stream, &mut tmp[..to_read], deadline)?;
        if n == 0 {
            if buf.is_empty() {
                return Err(HttpReadError::Eof);
            }
            return Err(HttpReadError::BadRequest("incomplete HTTP request".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    // Reject any bare CR (not followed by LF) or bare LF (not preceded by CR) inside the
    // header block to prevent HTTP/1.1 bare-LF / bare-CR request smuggling (RFC 9112 §2.2).
    let header_bytes = &buf[..header_end];
    for (idx, &b) in header_bytes.iter().enumerate() {
        if b == b'\r' && header_bytes.get(idx + 1) != Some(&b'\n') {
            return Err(HttpReadError::BadRequest(
                "bare CR in HTTP headers rejected".into(),
            ));
        }
        if b == b'\n' && (idx == 0 || header_bytes[idx - 1] != b'\r') {
            return Err(HttpReadError::BadRequest(
                "bare LF in HTTP headers rejected".into(),
            ));
        }
    }

    let mut header_slots = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut header_slots);
    let parsed_end = match parsed.parse(header_bytes) {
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
    if parsed_end != header_end {
        return Err(HttpReadError::BadRequest(
            "HTTP header boundary mismatch rejected".into(),
        ));
    }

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
    let mut content_length: Option<Result<usize, ()>> = None;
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
            content_length = Some(val.parse::<usize>().map_err(|_| ()));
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

    let framing = if let Some(te) = transfer_encoding {
        if te.eq_ignore_ascii_case("chunked") {
            BodyFraming::Chunked
        } else {
            BodyFraming::UnsupportedTransferEncoding(te)
        }
    } else if let Some(cl_res) = content_length {
        match cl_res {
            Ok(len) => BodyFraming::ContentLength(len),
            Err(()) => BodyFraming::ContentLengthOverflow,
        }
    } else {
        BodyFraming::None
    };

    Ok(ParsedHttpHeaders {
        method,
        path,
        headers,
        framing,
        initial_body: buf[parsed_end..].to_vec(),
    })
}

fn read_http_body<R: DeadlineRead>(
    stream: &mut R,
    framing: &BodyFraming,
    initial_body: &[u8],
    max_body_bytes: usize,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, HttpReadError> {
    match framing {
        BodyFraming::None => Ok(Vec::new()),
        BodyFraming::ContentLengthOverflow => Err(HttpReadError::PayloadTooLarge),
        BodyFraming::UnsupportedTransferEncoding(te) => Err(HttpReadError::BadRequest(format!(
            "unsupported Transfer-Encoding '{te}'"
        ))),
        BodyFraming::Chunked => read_chunked_body(stream, initial_body, max_body_bytes, deadline),
        BodyFraming::ContentLength(len) => {
            let len = *len;
            if len > max_body_bytes {
                return Err(HttpReadError::PayloadTooLarge);
            }
            let mut body = Vec::with_capacity(len.min(64 * 1024));
            let take = initial_body.len().min(len);
            body.extend_from_slice(&initial_body[..take]);
            while body.len() < len {
                let mut chunk = [0u8; 16384];
                let want = (len - body.len()).min(chunk.len());
                let n = read_with_deadline(stream, &mut chunk[..want], deadline)?;
                if n == 0 {
                    return Err(HttpReadError::BadRequest(
                        "unexpected EOF while reading request body".into(),
                    ));
                }
                body.extend_from_slice(&chunk[..n]);
            }
            Ok(body)
        }
    }
}

fn read_http_request<R: DeadlineRead>(
    stream: &mut R,
    max_body_bytes: usize,
) -> Result<ParsedHttpRequest, HttpReadError> {
    let head = read_http_headers(stream, None)?;
    let body = read_http_body(
        stream,
        &head.framing,
        &head.initial_body,
        max_body_bytes,
        None,
    )?;
    Ok(ParsedHttpRequest {
        method: head.method,
        path: head.path,
        headers: head.headers,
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
        Err(HttpReadError::Timeout) => Err("HTTP request read timed out".to_string()),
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

fn write_read_error<W: Write>(stream: &mut W, err: HttpReadError) {
    match err {
        HttpReadError::Eof | HttpReadError::Io(_) => {}
        HttpReadError::Timeout => {
            let _ = write_json_error(stream, 408, "Request Timeout", "request timed out");
        }
        HttpReadError::PayloadTooLarge => {
            let _ = write_json_error(
                stream,
                413,
                "Payload Too Large",
                "request payload exceeds configured max_body_bytes limit",
            );
        }
        HttpReadError::HeadersTooLarge => {
            let _ = write_json_error(
                stream,
                431,
                "Request Header Fields Too Large",
                "HTTP request headers exceed maximum size",
            );
        }
        HttpReadError::BadRequest(msg) => {
            let _ = write_json_error(stream, 400, "Bad Request", &msg);
        }
    }
}

fn handle_http_stream<S, T>(
    stream: &mut S,
    deadline: Instant,
    server: &Arc<Mutex<McpServer<T>>>,
    sessions: &Arc<Mutex<SessionStore>>,
    state: &HttpRuntimeState,
) where
    S: DeadlineRead + Write,
    T: GuardTransport,
{
    let head = match read_http_headers(stream, Some(deadline)) {
        Ok(h) => h,
        Err(err) => {
            stream.reset_deadline(deadline_from_timeout(
                state.io_timeout.min(Duration::from_secs(2)),
            ));
            write_read_error(stream, err);
            return;
        }
    };

    // Security check #1: Loopback Host header validation (anti-DNS-rebinding) on ALL routes.
    if state.enforce_loopback_host {
        if let Err(msg) = check_loopback_host_header(&head.headers) {
            stream.reset_deadline(deadline_from_timeout(state.io_timeout));
            let _ = write_json_error(stream, 403, "Forbidden", &msg);
            return;
        }
    }

    // Security check #2: Strict Sec-Fetch-Site validation on every request.
    match find_unique_header(&head.headers, "sec-fetch-site") {
        Ok(Some(sfs)) => {
            if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
                stream.reset_deadline(deadline_from_timeout(state.io_timeout));
                let _ = write_json_error(stream, 403, "Forbidden", "Sec-Fetch-Site not allowed");
                return;
            }
        }
        Ok(None) => {}
        Err(msg) => {
            stream.reset_deadline(deadline_from_timeout(state.io_timeout));
            let _ = write_json_error(stream, 403, "Forbidden", &msg);
            return;
        }
    }

    // Security check #3: Authoritative Origin validation against config.allowed_origins.
    match find_unique_header(&head.headers, "origin") {
        Ok(Some(origin)) => {
            if !is_origin_allowed(origin, &state.allowed_origins) {
                stream.reset_deadline(deadline_from_timeout(state.io_timeout));
                let _ = write_json_error(stream, 403, "Forbidden", "Origin not allowed");
                return;
            }
        }
        Ok(None) => {}
        Err(msg) => {
            stream.reset_deadline(deadline_from_timeout(state.io_timeout));
            let _ = write_json_error(stream, 403, "Forbidden", &msg);
            return;
        }
    }

    // Health endpoint (no secrets exposed; handled before reading any body).
    if head.path == "/healthz" {
        stream.reset_deadline(deadline_from_timeout(state.io_timeout));
        if head.method == "GET" {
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

    if head.path != "/mcp" {
        stream.reset_deadline(deadline_from_timeout(state.io_timeout));
        let _ = write_json_error(stream, 404, "Not Found", "unknown endpoint");
        return;
    }

    // Security check #4: Constant-time Bearer token check on /mcp BEFORE reading any body.
    if !check_bearer_auth(&head.headers, &state.auth_token) {
        stream.reset_deadline(deadline_from_timeout(state.io_timeout));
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

    match head.method.as_str() {
        "POST" => {
            let body = match read_http_body(
                stream,
                &head.framing,
                &head.initial_body,
                state.max_body_bytes,
                Some(deadline),
            ) {
                Ok(b) => b,
                Err(err) => {
                    stream.reset_deadline(deadline_from_timeout(
                        state.io_timeout.min(Duration::from_secs(2)),
                    ));
                    write_read_error(stream, err);
                    return;
                }
            };
            let deadlines = RequestDeadlines {
                deadline,
                io_timeout: state.io_timeout,
            };
            handle_mcp_post(stream, &head.headers, &body, deadlines, server, sessions);
        }
        "GET" => handle_mcp_get(stream, &head.headers, state.io_timeout, sessions),
        "DELETE" => handle_mcp_delete(stream, &head.headers, state.io_timeout, sessions),
        _ => {
            stream.reset_deadline(deadline_from_timeout(state.io_timeout));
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

fn handle_mcp_get<S: DeadlineRead + Write>(
    stream: &mut S,
    headers: &[(String, String)],
    io_timeout: Duration,
    sessions: &Arc<Mutex<SessionStore>>,
) {
    stream.reset_deadline(deadline_from_timeout(io_timeout));
    let sid = match find_unique_header(headers, "mcp-session-id") {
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
    let exists = lock_sessions(sessions).contains(sid);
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

fn handle_mcp_delete<S: DeadlineRead + Write>(
    stream: &mut S,
    headers: &[(String, String)],
    io_timeout: Duration,
    sessions: &Arc<Mutex<SessionStore>>,
) {
    stream.reset_deadline(deadline_from_timeout(io_timeout));
    let sid = match find_unique_header(headers, "mcp-session-id") {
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
    let removed = lock_sessions(sessions).remove(sid);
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

fn handle_mcp_post<S: DeadlineRead + Write, T: GuardTransport>(
    stream: &mut S,
    headers: &[(String, String)],
    body: &[u8],
    deadlines: RequestDeadlines,
    server: &Arc<Mutex<McpServer<T>>>,
    sessions: &Arc<Mutex<SessionStore>>,
) {
    let req_sid = match find_unique_header(headers, "mcp-session-id") {
        Ok(s) => s,
        Err(msg) => {
            stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
            let _ = write_json_error(stream, 400, "Bad Request", &msg);
            return;
        }
    };
    if let Some(sid) = req_sid {
        if sid.is_empty() {
            stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
            let _ = write_json_error(stream, 400, "Bad Request", "empty Mcp-Session-Id header");
            return;
        }
        if !lock_sessions(sessions).contains(sid) {
            stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
            let _ = write_json_error(stream, 404, "Not Found", "unknown MCP session");
            return;
        }
    }

    let body_str = match std::str::from_utf8(body) {
        Ok(s) => s.trim(),
        Err(_) => {
            stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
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
            stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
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
                stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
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

    if req_sid.is_none() {
        let is_single_init = !is_batch
            && items.len() == 1
            && items[0].as_object().is_some_and(|obj| {
                obj.get("method").and_then(Value::as_str) == Some("initialize")
                    && obj.contains_key("id")
            });
        if !is_single_init {
            stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
            let _ = write_json_error(stream, 400, "Bad Request", "missing Mcp-Session-Id header");
            return;
        }
    } else if items.iter().any(|item| {
        item.as_object()
            .and_then(|obj| obj.get("method"))
            .and_then(Value::as_str)
            == Some("initialize")
    }) {
        stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
        let _ = write_json_error(
            stream,
            400,
            "Bad Request",
            "initialize is not allowed on an existing MCP session",
        );
        return;
    }

    let mut responses = Vec::with_capacity(items.len());
    let mut initialized_ok = false;

    for item in &items {
        // Abort before dispatching any late item once the request deadline has elapsed.
        if Instant::now() >= deadlines.deadline {
            stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
            let _ = write_json_error(
                stream,
                408,
                "Request Timeout",
                "request deadline exceeded before dispatch",
            );
            return;
        }
        // Re-verify session existence before each item to close POST/DELETE races.
        if let Some(sid) = req_sid {
            if !lock_sessions(sessions).contains(sid) {
                stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
                let _ = write_json_error(stream, 404, "Not Found", "unknown MCP session");
                return;
            }
        }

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

        // Hold server lock ONLY for fast in-memory JSON-RPC preparation, never across blocking IPC.
        let prepared = {
            let mut srv = server
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            srv.prepare_json_line(&line)
        };

        match prepared {
            PreparedJsonRpc::Notification => {}
            PreparedJsonRpc::Immediate(mut resp) => {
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
            PreparedJsonRpc::GuardCall {
                id,
                request,
                transport,
            } => {
                if Instant::now() >= deadlines.deadline {
                    stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
                    let _ = write_json_error(
                        stream,
                        408,
                        "Request Timeout",
                        "request deadline exceeded before tool dispatch",
                    );
                    return;
                }
                if let Some(sid) = req_sid {
                    if !lock_sessions(sessions).contains(sid) {
                        stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
                        let _ = write_json_error(stream, 404, "Not Found", "unknown MCP session");
                        return;
                    }
                }
                let res = McpServer::<T>::dispatch_guard_call(&transport, request);
                responses.push(McpServer::<T>::finish_guard_call(id, res));
            }
        }
    }

    // Re-check session after execution completes so a mid-flight DELETE /mcp never gets its
    // revoked Mcp-Session-Id echoed back as active.
    let active_sid: Option<String> = if let Some(existing) = req_sid {
        if !lock_sessions(sessions).contains(existing) {
            stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));
            let _ = write_json_error(stream, 404, "Not Found", "unknown MCP session");
            return;
        }
        Some(existing.to_string())
    } else if initialized_ok {
        Some(lock_sessions(sessions).create())
    } else {
        None
    };

    // Reset write deadline before sending response so legitimate long tool calls (> io_timeout)
    // always have a fresh I/O window to flush the HTTP response cleanly.
    stream.reset_deadline(deadline_from_timeout(deadlines.io_timeout));

    // Pure notifications (no response messages) return 202 Accepted with empty body per spec.
    if responses.is_empty() {
        let mut hdrs: Vec<(&str, &str)> = vec![("MCP-Protocol-Version", MCP_HTTP_PROTOCOL_VERSION)];
        if let Some(ref sid) = active_sid {
            hdrs.push(("Mcp-Session-Id", sid.as_str()));
        }
        let _ = write_http_response(stream, 202, "Accepted", &hdrs, &[]);
        return;
    }

    let wants_sse = headers.iter().any(|(k, v)| {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn i4_mcp_4_session_store_uses_lru_eviction_and_recovers_poisoned_mutex() {
        let mut store = SessionStore::new();
        let mut ids = Vec::with_capacity(MAX_HTTP_SESSIONS);
        for _ in 0..MAX_HTTP_SESSIONS {
            ids.push(store.create());
        }

        // Touch the oldest session (ids[0]) so it becomes MRU and must NOT be evicted next.
        assert!(store.contains(&ids[0]));
        let newest = store.create();

        assert!(
            store.contains(&ids[0]),
            "recently accessed session must survive LRU eviction"
        );
        assert!(
            !store.contains(&ids[1]),
            "least-recently-used session must be evicted first"
        );
        assert!(store.contains(&newest));

        // Poisoning the mutex must NOT permanently brick SessionStore access.
        #[cfg(panic = "unwind")]
        {
            let shared = Arc::new(Mutex::new(store));
            let shared_c = Arc::clone(&shared);
            let _ = thread::spawn(move || {
                let _guard = shared_c.lock().unwrap();
                panic!("simulated session lock panic");
            })
            .join();
            assert!(shared.is_poisoned());
            assert!(lock_sessions(&shared).contains(&ids[0]));
        }
    }

    #[test]
    fn i5_f7_deadline_from_timeout_never_overflows_on_max_duration() {
        let dl = deadline_from_timeout(Duration::MAX);
        assert!(dl >= Instant::now());
    }
}
