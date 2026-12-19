#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::{Deserialize, Serialize};
use url::Url;
use wardline_core::capability::{host_matches_pattern, parse_canonical_destination};
use wardline_core::{ActionRequest, Decision, NetMethod};
use wardline_policy::{
    evaluate_action, method_is_token, request_target_is_clean, CompiledPolicy, NetworkConfig,
};
use wardline_vault::{expand_secret_scrub_variants, SecretBytes, StreamingScrubber, VaultStore};
use zeroize::{Zeroize, Zeroizing};

use crate::budgets::{BudgetStore, InFlightBudgetGuard, GLOBAL_BUDGET_KEY};
use crate::ssrf::{resolve_and_pin_addresses, validate_host_name, validate_ip_addr};
use crate::stream::{read_response_head_streaming, HeadReadFailure, IncrementalChunkedDecoder};
use crate::EgressError;

const MAX_EFFECTIVE_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1000;

pub(crate) fn compute_deadline(timeout: Duration) -> Instant {
    let clamped = timeout.min(Duration::from_millis(MAX_EFFECTIVE_TIMEOUT_MS));
    Instant::now()
        .checked_add(clamped)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600))
}

#[derive(Debug, Clone)]
pub struct EgressRequest {
    pub method: NetMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub grant_id: Option<String>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressResponse {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub body_utf8_lossy: String,
    pub bytes_received: u64,
    #[serde(default)]
    pub registered_scrub_hits: usize,
}

pub(crate) struct DeadlineTcpStream {
    inner: TcpStream,
    deadline: Instant,
    read_slice_cap: Option<Duration>,
}

impl DeadlineTcpStream {
    pub(crate) fn new(inner: TcpStream, deadline: Instant) -> Self {
        Self {
            inner,
            deadline,
            read_slice_cap: None,
        }
    }

    pub(crate) fn set_read_timeout_cap(&mut self, cap: Option<Duration>) {
        self.read_slice_cap = cap;
    }

    fn remaining(&self) -> std::io::Result<Duration> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "upstream I/O exceeded wall-clock deadline",
            ));
        }
        Ok(rem)
    }
}

impl Read for DeadlineTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let rem = self.remaining()?;
        let eff = match self.read_slice_cap {
            Some(cap) => rem.min(cap).max(Duration::from_millis(1)),
            None => rem.max(Duration::from_millis(1)),
        };
        self.inner.set_read_timeout(Some(eff))?;
        self.inner.read(buf)
    }
}

impl Write for DeadlineTcpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let rem = self.remaining()?;
        self.inner
            .set_write_timeout(Some(rem.max(Duration::from_millis(1))))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let rem = self.remaining()?;
        self.inner
            .set_write_timeout(Some(rem.max(Duration::from_millis(1))))?;
        self.inner.flush()
    }
}

pub(crate) enum TransportStream {
    Plain(DeadlineTcpStream),
    Tls(Box<StreamOwned<ClientConnection, DeadlineTcpStream>>),
}

impl TransportStream {
    pub(crate) fn set_read_timeout_cap(&mut self, cap: Option<Duration>) {
        match self {
            Self::Plain(s) => s.set_read_timeout_cap(cap),
            Self::Tls(s) => s.get_mut().set_read_timeout_cap(cap),
        }
    }
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn shared_tls_client_config() -> Result<Arc<ClientConfig>, EgressError> {
    static TLS_CFG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    let res = TLS_CFG.get_or_init(|| {
        let mut root_store = RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
        if root_store.is_empty() {
            return Err("no native root TLS certificates available on host".into());
        }
        // `ring` is intentionally selected over `aws-lc-rs` for zero-CMake cross-OS/ARM64 builds.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol version init failed: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    });
    res.clone().map_err(EgressError::Transport)
}

pub(crate) fn connect_pinned(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
    io_timeout: Duration,
    deadline: Instant,
) -> Result<TcpStream, EgressError> {
    let mut last_err = None;
    for addr in addrs {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(EgressError::Transport(
                "TCP connect exceeded wall-clock deadline".into(),
            ));
        }
        let attempt_timeout = connect_timeout.min(rem).max(Duration::from_millis(1));
        match TcpStream::connect_timeout(addr, attempt_timeout) {
            Ok(stream) => {
                let io_rem = deadline.saturating_duration_since(Instant::now());
                if io_rem.is_zero() {
                    return Err(EgressError::Transport(
                        "TCP connect exceeded wall-clock deadline".into(),
                    ));
                }
                let eff_io = io_timeout.min(io_rem).max(Duration::from_millis(1));
                stream.set_read_timeout(Some(eff_io)).map_err(|e| {
                    EgressError::Transport(format!("failed setting socket timeout: {e}"))
                })?;
                stream.set_write_timeout(Some(eff_io)).map_err(|e| {
                    EgressError::Transport(format!("failed setting socket timeout: {e}"))
                })?;
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(EgressError::Transport(format!(
        "TCP connect failed: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no addresses".into())
    )))
}

fn validate_grant_scope(
    vault: &VaultStore,
    grant_id: &str,
    method: NetMethod,
    host: &str,
    path: &str,
    now_unix: u64,
) -> Result<(String, String, SecretBytes), EgressError> {
    let (grant, secret) = vault
        .unseal_secret(grant_id)
        .map_err(|e| EgressError::CredentialError(e.to_string()))?;
    if secret.as_bytes().is_empty() {
        return Err(EgressError::CredentialError(
            "credential secret must not be empty".into(),
        ));
    }
    if !is_valid_http_header_name(&grant.header_name) {
        return Err(EgressError::CredentialError(
            "credential grant header_name is not a valid HTTP header token".into(),
        ));
    }
    if is_reserved_request_header(&grant.header_name) {
        return Err(EgressError::CredentialError(
            "credential grant header_name uses a reserved HTTP framing or hop-by-hop header".into(),
        ));
    }
    if !is_valid_http_header_value_bytes(grant.value_prefix.as_bytes()) {
        return Err(EgressError::CredentialError(
            "credential grant value_prefix contains forbidden control or CRLF bytes".into(),
        ));
    }
    if !is_valid_http_header_value_bytes(secret.as_bytes()) {
        return Err(EgressError::CredentialError(
            "credential secret contains forbidden control or CRLF bytes".into(),
        ));
    }
    if let Some(exp) = grant.expires_at_unix {
        if now_unix > exp {
            return Err(EgressError::CredentialError(format!(
                "grant '{grant_id}' expired at unix timestamp {exp}"
            )));
        }
    }
    if !grant.methods.is_empty() {
        let method_upper = format!("{method:?}").to_ascii_uppercase();
        if !grant
            .methods
            .iter()
            .any(|m| m.trim().eq_ignore_ascii_case(&method_upper))
        {
            return Err(EgressError::CredentialError(format!(
                "grant '{grant_id}' restricted to methods {:?}, refused '{method_upper}'",
                grant.methods
            )));
        }
    }
    if !host_matches_pattern(host, &grant.host_pattern) {
        return Err(EgressError::CredentialError(format!(
            "grant '{grant_id}' restricted to host '{}', refused '{host}'",
            grant.host_pattern
        )));
    }
    let clean_prefix = grant.path_prefix.trim_end_matches('/');
    let path_ok = clean_prefix.is_empty()
        || grant.path_prefix == "/"
        || path == clean_prefix
        || path.starts_with(&format!("{clean_prefix}/"));
    if !path_ok {
        return Err(EgressError::CredentialError(format!(
            "grant '{grant_id}' restricted to path '{}', refused '{path}'",
            grant.path_prefix
        )));
    }
    Ok((grant.header_name, grant.value_prefix, secret))
}

pub(crate) fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub(crate) fn is_valid_http_header_value_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7F))
}

pub(crate) fn is_reserved_request_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("accept-encoding")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("expect")
}

pub(crate) fn is_explicit_loopback_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean == "localhost" {
        return true;
    }
    matches!(clean.parse::<IpAddr>(), Ok(ip) if ip.is_loopback())
}

pub(crate) fn validate_host_name_with_test_loopback(
    host: &str,
    cfg: &NetworkConfig,
    allow_loopback_for_tests: bool,
) -> Result<(), EgressError> {
    if !allow_loopback_for_tests || cfg.allow_private_ips || !is_explicit_loopback_host(host) {
        return validate_host_name(host, cfg);
    }
    let mut relaxed = cfg.clone();
    relaxed.allow_private_ips = true;
    validate_host_name(host, &relaxed)
}

pub(crate) fn resolve_and_pin_with_test_loopback(
    host: &str,
    port: u16,
    cfg: &NetworkConfig,
    allow_loopback_for_tests: bool,
) -> Result<Vec<SocketAddr>, EgressError> {
    if !allow_loopback_for_tests || cfg.allow_private_ips || !is_explicit_loopback_host(host) {
        return resolve_and_pin_addresses(host, port, cfg);
    }
    // Only explicit loopback literals/localhost may be relaxed when the test opt-in is active;
    // cloud metadata, RFC1918 private IPs, CGNAT, and disabled IPv6 stay strictly blocked.
    let mut relaxed = cfg.clone();
    relaxed.allow_private_ips = true;
    let addrs = resolve_and_pin_addresses(host, port, &relaxed)?;
    for addr in &addrs {
        if !addr.ip().is_loopback() {
            validate_ip_addr(addr.ip(), cfg)?;
        }
    }
    Ok(addrs)
}

pub(crate) fn trim_http_ows(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

pub(crate) fn parse_content_length_strict(
    headers: &[httparse::Header<'_>],
) -> Result<Option<u64>, EgressError> {
    let mut parsed_len: Option<u64> = None;
    for h in headers {
        if !h.name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        let raw = std::str::from_utf8(h.value).map_err(|_| {
            EgressError::Transport("non-UTF8 Content-Length header rejected".into())
        })?;
        for part in raw.split(',').map(trim_http_ows) {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(EgressError::Transport(
                    "invalid upstream Content-Length header".into(),
                ));
            }
            let len = part.parse::<u64>().map_err(|_| {
                EgressError::Transport("upstream Content-Length header overflow".into())
            })?;
            if let Some(prev) = parsed_len {
                if prev != len {
                    return Err(EgressError::Transport(
                        "conflicting duplicate Content-Length headers rejected".into(),
                    ));
                }
            } else {
                parsed_len = Some(len);
            }
        }
    }
    Ok(parsed_len)
}

pub fn decode_chunked_body(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, EgressError> {
    let mut decoder = IncrementalChunkedDecoder::new();
    let decoded = Zeroizing::new(decoder.push(raw)?);
    if !decoder.is_done() {
        return Err(EgressError::Transport(
            "truncated HTTP chunked response body".into(),
        ));
    }
    Ok(decoded)
}

pub fn validate_response_encoding_headers(
    headers: &[httparse::Header<'_>],
) -> Result<bool, EgressError> {
    let mut has_content_length = false;
    let mut has_transfer_encoding = false;
    let mut chunked_count = 0usize;

    for h in headers {
        if h.name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        } else if h.name.eq_ignore_ascii_case("content-encoding") {
            let val = std::str::from_utf8(h.value).map_err(|_| {
                EgressError::Transport(
                    "compressed upstream Content-Encoding rejected by zero-trust scrubber".into(),
                )
            })?;
            for token in val.split(',').map(trim_http_ows).filter(|t| !t.is_empty()) {
                if !token.eq_ignore_ascii_case("identity") {
                    return Err(EgressError::Transport(
                        "compressed upstream Content-Encoding rejected by zero-trust scrubber"
                            .into(),
                    ));
                }
            }
        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
            let val = std::str::from_utf8(h.value).map_err(|_| {
                EgressError::Transport("non-UTF8 Transfer-Encoding header rejected".into())
            })?;
            let tokens: Vec<&str> = val
                .split(',')
                .map(trim_http_ows)
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.is_empty() {
                return Err(EgressError::Transport(
                    "empty Transfer-Encoding header rejected".into(),
                ));
            }
            for token in tokens {
                if token.eq_ignore_ascii_case("chunked") {
                    chunked_count += 1;
                } else {
                    return Err(EgressError::Transport(
                        "unsupported upstream Transfer-Encoding".into(),
                    ));
                }
            }
        }
    }

    if has_transfer_encoding && has_content_length {
        return Err(EgressError::Transport(
            "conflicting Transfer-Encoding and Content-Length headers rejected".into(),
        ));
    }
    if chunked_count > 1 {
        return Err(EgressError::Transport(
            "duplicate chunked Transfer-Encoding rejected".into(),
        ));
    }
    if has_transfer_encoding && chunked_count != 1 {
        return Err(EgressError::Transport(
            "unsupported upstream Transfer-Encoding".into(),
        ));
    }

    Ok(chunked_count == 1)
}

#[allow(clippy::too_many_arguments)]
fn record_cert_request_bytes(
    budgets: Option<&BudgetStore>,
    budget_key: &str,
    host_max_bytes: Option<u64>,
    global_max_bytes: Option<u64>,
    cert_budgets: &[(String, u64)],
    total_read: u64,
    budget_tripped: bool,
    live_cap: u64,
) -> Result<(), EgressError> {
    if let Some(b_store) = budgets {
        let host_rec = b_store.record_received_bytes(budget_key, total_read, host_max_bytes);
        let global_rec = if global_max_bytes.is_some() {
            b_store.record_received_bytes(GLOBAL_BUDGET_KEY, total_read, global_max_bytes)
        } else {
            Ok(())
        };
        let mut cert_rec: Result<(), EgressError> = Ok(());
        for (ckey, cmax) in cert_budgets {
            let r = b_store.record_received_bytes(ckey, total_read, Some(*cmax));
            if cert_rec.is_ok() && r.is_err() {
                cert_rec = r;
            }
        }
        if budget_tripped {
            return Err(EgressError::ByteBudgetExceeded(live_cap));
        }
        host_rec?;
        global_rec?;
        cert_rec?;
    } else if budget_tripped {
        return Err(EgressError::ByteBudgetExceeded(live_cap));
    }
    Ok(())
}

fn scrub_bytes_bounded(
    scrubber: &mut StreamingScrubber,
    input: &[u8],
    cumulative: &mut u64,
    max_scrubbed_bytes: u64,
) -> Result<Zeroizing<Vec<u8>>, EgressError> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len().min(64 * 1024)));
    for slice in input.chunks(4096) {
        let mut piece = scrubber.push_chunk(slice);
        let next = cumulative.saturating_add(piece.len() as u64);
        if next > max_scrubbed_bytes {
            piece.zeroize();
            return Err(EgressError::ResponseTooLarge(max_scrubbed_bytes));
        }
        *cumulative = next;
        out.extend_from_slice(&piece);
        piece.zeroize();
    }
    let mut tail = scrubber.finish();
    let next = cumulative.saturating_add(tail.len() as u64);
    if next > max_scrubbed_bytes {
        tail.zeroize();
        return Err(EgressError::ResponseTooLarge(max_scrubbed_bytes));
    }
    *cumulative = next;
    out.extend_from_slice(&tail);
    tail.zeroize();
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn read_and_scrub_buffered_response<F>(
    stream: &mut TransportStream,
    method: NetMethod,
    live_cap: u64,
    max_scrubbed_bytes: u64,
    deadline: Instant,
    in_flight: &mut InFlightBudgetGuard<&BudgetStore>,
    scrub_secrets: Vec<(String, SecretBytes)>,
    mut record_bytes: F,
) -> Result<EgressResponse, EgressError>
where
    F: FnMut(u64, bool) -> Result<(), EgressError>,
{
    let head = match read_response_head_streaming(stream, live_cap, deadline, in_flight) {
        Ok(h) => h,
        Err(HeadReadFailure::BudgetTripped { total_read }) => {
            let rec_res = record_bytes(total_read, true);
            in_flight.release_all();
            rec_res?;
            return Err(EgressError::ByteBudgetExceeded(live_cap));
        }
        Err(HeadReadFailure::Error { err, total_read }) => {
            if total_read > 0 {
                let _ = record_bytes(total_read, false);
            }
            in_flight.release_all();
            return Err(err);
        }
    };

    let mut total_read = head.total_wire_read;
    let mut body_wire_read: u64 = head.initial_body.len() as u64;
    let expect_body = method != NetMethod::Head && !matches!(head.status, 100..=199 | 204 | 304);
    let mut body_buf = Zeroizing::new(Vec::new());
    let mut chunk_decoder = if head.is_chunked {
        Some(IncrementalChunkedDecoder::new())
    } else {
        None
    };
    let mut budget_tripped = false;

    if !expect_body {
        if !head.initial_body.is_empty() {
            if total_read > 0 {
                let _ = record_bytes(total_read, false);
            }
            in_flight.release_all();
            return Err(EgressError::Transport(
                "unexpected response body on bodyless HTTP response".into(),
            ));
        }
    } else {
        if head.content_length.is_some_and(|cl| body_wire_read > cl) {
            if total_read > 0 {
                let _ = record_bytes(total_read, false);
            }
            in_flight.release_all();
            return Err(EgressError::Transport(
                "unexpected trailing bytes after upstream Content-Length".into(),
            ));
        }

        if !head.initial_body.is_empty() {
            if let Some(ref mut dec) = chunk_decoder {
                match dec.push(head.initial_body.as_slice()) {
                    Ok(mut decoded) => {
                        body_buf.extend_from_slice(&decoded);
                        decoded.zeroize();
                    }
                    Err(err) => {
                        if total_read > 0 {
                            let _ = record_bytes(total_read, false);
                        }
                        in_flight.release_all();
                        return Err(err);
                    }
                }
            } else {
                body_buf.extend_from_slice(head.initial_body.as_slice());
            }
        }

        let mut need_more = !chunk_decoder
            .as_ref()
            .is_some_and(IncrementalChunkedDecoder::is_done);
        if let Some(cl) = head.content_length {
            if body_wire_read >= cl {
                need_more = false;
            }
        }

        let mut chunk = Zeroizing::new([0u8; 8192]);
        while need_more {
            if Instant::now() >= deadline {
                chunk.zeroize();
                if total_read > 0 {
                    let _ = record_bytes(total_read, false);
                }
                in_flight.release_all();
                return Err(EgressError::Transport(
                    "upstream HTTP response timed out".into(),
                ));
            }
            let n = match stream.read(&mut chunk[..]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    chunk.zeroize();
                    if total_read > 0 {
                        let _ = record_bytes(total_read, false);
                    }
                    in_flight.release_all();
                    return Err(EgressError::Transport(e.to_string()));
                }
            };
            total_read = total_read.saturating_add(n as u64);
            if total_read > live_cap || in_flight.consume(n as u64).is_err() {
                budget_tripped = true;
                break;
            }
            body_wire_read = body_wire_read.saturating_add(n as u64);
            if head.content_length.is_some_and(|cl| body_wire_read > cl) {
                chunk.zeroize();
                let _ = record_bytes(total_read, false);
                in_flight.release_all();
                return Err(EgressError::Transport(
                    "unexpected trailing bytes after upstream Content-Length".into(),
                ));
            }

            if let Some(ref mut dec) = chunk_decoder {
                match dec.push(&chunk[..n]) {
                    Ok(mut decoded) => {
                        body_buf.extend_from_slice(&decoded);
                        decoded.zeroize();
                    }
                    Err(err) => {
                        chunk.zeroize();
                        if total_read > 0 {
                            let _ = record_bytes(total_read, false);
                        }
                        in_flight.release_all();
                        return Err(err);
                    }
                }
            } else {
                body_buf.extend_from_slice(&chunk[..n]);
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
        chunk.zeroize();
    }

    let rec_res = record_bytes(total_read, budget_tripped);
    in_flight.release_all();
    rec_res?;

    if expect_body {
        if let Some(ref dec) = chunk_decoder {
            if !dec.is_done() {
                return Err(EgressError::Transport(
                    "truncated HTTP chunked response body".into(),
                ));
            }
        }
        if let Some(cl) = head.content_length {
            if body_wire_read < cl {
                return Err(EgressError::Transport(
                    "truncated upstream HTTP response body before Content-Length".into(),
                ));
            }
            if body_wire_read > cl {
                return Err(EgressError::Transport(
                    "unexpected trailing bytes after upstream Content-Length".into(),
                ));
            }
        }
    }

    let mut scrubber = StreamingScrubber::from_secret_bytes(scrub_secrets);
    let mut cumulative_scrubbed: u64 = 0;
    let mut clean_headers = Vec::with_capacity(head.raw_headers.len());
    for (name, value) in &head.raw_headers {
        let scrubbed_name_bytes = scrub_bytes_bounded(
            &mut scrubber,
            name.as_bytes(),
            &mut cumulative_scrubbed,
            max_scrubbed_bytes,
        )?;
        let scrubbed_name = String::from_utf8_lossy(&scrubbed_name_bytes).into_owned();
        let scrubbed_val_bytes = scrub_bytes_bounded(
            &mut scrubber,
            value.as_slice(),
            &mut cumulative_scrubbed,
            max_scrubbed_bytes,
        )?;
        let scrubbed_val = String::from_utf8_lossy(&scrubbed_val_bytes).into_owned();
        clean_headers.push((scrubbed_name, scrubbed_val));
    }

    let body_len = body_buf.len() as u64;
    let mut scrubbed_body = scrub_bytes_bounded(
        &mut scrubber,
        body_buf.as_slice(),
        &mut cumulative_scrubbed,
        max_scrubbed_bytes,
    )?;
    let registered_scrub_hits = scrubber.scrubbed_hits();
    let body_utf8_lossy = String::from_utf8_lossy(&scrubbed_body).into_owned();
    scrubbed_body.zeroize();
    body_buf.zeroize();

    Ok(EgressResponse {
        status_code: head.status,
        headers: clean_headers,
        body_utf8_lossy,
        bytes_received: body_len,
        registered_scrub_hits,
    })
}

fn append_expanded_secrets_for_scrubbing(
    scrub_pairs: &mut Vec<(String, SecretBytes)>,
    secrets: Vec<(String, SecretBytes)>,
) {
    if secrets.is_empty() {
        return;
    }
    for (egid, esec) in expand_secret_scrub_variants(secrets) {
        if !scrub_pairs
            .iter()
            .any(|(_, existing)| existing.as_bytes() == esec.as_bytes())
        {
            scrub_pairs.push((egid, esec));
        }
    }
}

fn append_injected_secret_for_scrubbing(
    scrub_pairs: &mut Vec<(String, SecretBytes)>,
    injected: Option<(String, SecretBytes)>,
) {
    if let Some(pair) = injected {
        append_expanded_secrets_for_scrubbing(scrub_pairs, vec![pair]);
    }
}

pub fn execute_egress_request(
    policy: &CompiledPolicy,
    vault: Option<&VaultStore>,
    req: &EgressRequest,
    approval_bypass_granted: bool,
) -> Result<EgressResponse, EgressError> {
    execute_egress_request_with_budgets(policy, vault, None, req, approval_bypass_granted)
}

pub fn execute_egress_request_with_budgets(
    policy: &CompiledPolicy,
    vault: Option<&VaultStore>,
    budgets: Option<&BudgetStore>,
    req: &EgressRequest,
    approval_bypass_granted: bool,
) -> Result<EgressResponse, EgressError> {
    execute_egress_request_full(
        policy,
        vault,
        budgets,
        req,
        approval_bypass_granted,
        Vec::new(),
    )
}

pub fn execute_egress_request_full(
    policy: &CompiledPolicy,
    vault: Option<&VaultStore>,
    budgets: Option<&BudgetStore>,
    req: &EgressRequest,
    approval_bypass_granted: bool,
    extra_scrub_secrets: Vec<(String, SecretBytes)>,
) -> Result<EgressResponse, EgressError> {
    execute_egress_request_bounded(
        policy,
        vault,
        budgets,
        req,
        approval_bypass_granted,
        extra_scrub_secrets,
        None,
    )
}

pub fn execute_egress_request_bounded(
    policy: &CompiledPolicy,
    vault: Option<&VaultStore>,
    budgets: Option<&BudgetStore>,
    req: &EgressRequest,
    approval_bypass_granted: bool,
    extra_scrub_secrets: Vec<(String, SecretBytes)>,
    cert_budget_bytes: Option<u64>,
) -> Result<EgressResponse, EgressError> {
    execute_egress_with_cert_budgets(
        policy,
        vault,
        budgets,
        req,
        approval_bypass_granted,
        extra_scrub_secrets,
        cert_budget_bytes,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_egress_with_cert_budgets(
    policy: &CompiledPolicy,
    vault: Option<&VaultStore>,
    budgets: Option<&BudgetStore>,
    req: &EgressRequest,
    approval_bypass_granted: bool,
    extra_scrub_secrets: Vec<(String, SecretBytes)>,
    cert_budget_bytes: Option<u64>,
    cert_budgets: &[(String, u64)],
) -> Result<EgressResponse, EgressError> {
    let action = ActionRequest::NetworkRequest {
        method: req.method,
        url: req.url.clone(),
        grant_id: req.grant_id.clone(),
    };
    match evaluate_action(policy, &action, None) {
        Decision::Allow => {}
        Decision::RequireApproval { reason, scope_key } => {
            if !approval_bypass_granted {
                return Err(EgressError::ApprovalRequired { reason, scope_key });
            }
        }
        Decision::Deny { reason } => return Err(EgressError::PolicyDenied(reason)),
    }

    let parsed = Url::parse(&req.url)
        .map_err(|e| EgressError::BlockedDestination(format!("invalid URL: {e}")))?;
    let (scheme, host, port, canon_path) = parse_canonical_destination(&req.url)
        .map_err(|e| EgressError::BlockedDestination(e.to_string()))?;
    let parsed_host_clean = parsed
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']'));
    if parsed.path() != canon_path
        || !parsed_host_clean.is_some_and(|h| h.eq_ignore_ascii_case(&host))
        || parsed.port_or_known_default() != Some(port)
    {
        return Err(EgressError::BlockedDestination(
            "URL parser normalization differential rejected".into(),
        ));
    }

    let mut request_target = canon_path.clone();
    if let Some(q) = parsed.query() {
        request_target.push('?');
        request_target.push_str(q);
    }
    if !request_target_is_clean(&request_target) {
        return Err(EgressError::BlockedDestination(
            "RFC 9110 request-target validation failed".into(),
        ));
    }

    let method_str = match req.method {
        NetMethod::Get => "GET",
        NetMethod::Head => "HEAD",
        NetMethod::Post => "POST",
        NetMethod::Put => "PUT",
        NetMethod::Patch => "PATCH",
        NetMethod::Delete => "DELETE",
    };
    if !method_is_token(method_str) {
        return Err(EgressError::PolicyDenied(
            "invalid RFC 9110 method token".into(),
        ));
    }

    // Fail-closed header validation before vault unsealing, budget reservation, DNS, or TCP dialing.
    for (k, v) in &req.headers {
        let k_trim = k.trim();
        if !is_valid_http_header_name(k) || !is_valid_http_header_name(k_trim) {
            return Err(EgressError::PolicyDenied(format!(
                "invalid HTTP request header name '{k}' rejected fail-closed"
            )));
        }
        if !is_valid_http_header_value_bytes(v.as_bytes()) {
            return Err(EgressError::PolicyDenied(format!(
                "control/CRLF characters in HTTP request header '{k_trim}' rejected fail-closed"
            )));
        }
    }

    let host_hdr_base = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        host_hdr_base
    } else {
        format!("{host_hdr_base}:{port}")
    };

    let headers_wire_len: usize = req
        .headers
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()).saturating_add(4))
        .sum();
    let outgoing_bytes: u64 = (method_str.len() as u64)
        .saturating_add(1)
        .saturating_add(request_target.len() as u64)
        .saturating_add(11)
        .saturating_add(host_header.len() as u64)
        .saturating_add(8)
        .saturating_add(headers_wire_len as u64)
        .saturating_add(96)
        .saturating_add(req.body.len() as u64);

    let matched_rule = policy.matching_destination_rule(
        req.method,
        &scheme,
        &host,
        port,
        &canon_path,
        req.grant_id.as_deref(),
    );
    let budget_key = matched_rule
        .and_then(|r| r.alias.clone())
        .unwrap_or_else(|| host.clone());
    let host_max_bytes = matched_rule.and_then(|r| r.max_bytes_total);
    let host_max_reqs = matched_rule.and_then(|r| r.max_requests);
    let global_max_bytes = policy.manifest.network.max_bytes_total;
    let global_max_reqs = policy.manifest.network.max_requests;

    // 1. Local validation checks BEFORE touching budgets or DNS (prevents budget burn on invalid
    // grants, missing vault, blocked literal hostnames, or invalid TLS ServerName).
    let mut injected_header: Option<(String, SecretBytes)> = None;
    let mut injected_scrub_pair: Option<(String, SecretBytes)> = None;
    let mut scrub_pairs: Vec<(String, SecretBytes)> = Vec::new();
    if let Some(v) = vault {
        if let Some(ref gid) = req.grant_id {
            let (hdr, prefix, secret) =
                validate_grant_scope(v, gid, req.method, &host, &canon_path, unix_now_secs())?;
            let mut full_val = prefix.into_bytes();
            full_val.extend_from_slice(secret.as_bytes());
            injected_header = Some((hdr, SecretBytes::new(full_val)));
            injected_scrub_pair = Some((gid.clone(), secret));
        }
        scrub_pairs = v
            .all_secrets_for_scrubbing()
            .map_err(|e| EgressError::CredentialError(format!("vault scrub load failed: {e}")))?;
    } else if req.grant_id.is_some() {
        return Err(EgressError::CredentialError(
            "credential grant requested without an initialized vault".into(),
        ));
    }
    append_injected_secret_for_scrubbing(&mut scrub_pairs, injected_scrub_pair);
    append_expanded_secrets_for_scrubbing(&mut scrub_pairs, extra_scrub_secrets);

    validate_host_name(&host, &policy.manifest.network)?;
    let server_name = if scheme == "https" {
        Some(ServerName::try_from(host.clone()).map_err(|_| {
            EgressError::BlockedDestination(format!("invalid TLS ServerName '{host}'"))
        })?)
    } else {
        None
    };

    // 2. Read-only budget precheck BEFORE DNS lookup (blocks exhausted/zero budgets without
    // DNS side-channel or partial commits).
    if let Some(cap) = cert_budget_bytes {
        if outgoing_bytes > cap {
            return Err(EgressError::ByteBudgetExceeded(cap));
        }
    }
    let mut budget_entries: Vec<(&str, u64, Option<u64>, Option<u64>)> =
        Vec::with_capacity(2 + cert_budgets.len());
    budget_entries.push((
        budget_key.as_str(),
        outgoing_bytes,
        host_max_bytes,
        host_max_reqs,
    ));
    if global_max_bytes.is_some() || global_max_reqs.is_some() {
        budget_entries.push((
            GLOBAL_BUDGET_KEY,
            outgoing_bytes,
            global_max_bytes,
            global_max_reqs,
        ));
    }
    for (ckey, cmax) in cert_budgets {
        budget_entries.push((ckey.as_str(), outgoing_bytes, Some(*cmax), None));
    }

    if let Some(b_store) = budgets {
        b_store.precheck_request_many(&budget_entries)?;
    } else {
        if let Some(hmax) = host_max_bytes {
            if outgoing_bytes > hmax {
                return Err(EgressError::ByteBudgetExceeded(hmax));
            }
        }
        if let Some(gmax) = global_max_bytes {
            if outgoing_bytes > gmax {
                return Err(EgressError::ByteBudgetExceeded(gmax));
            }
        }
        for (_, cmax) in cert_budgets {
            if outgoing_bytes > *cmax {
                return Err(EgressError::ByteBudgetExceeded(*cmax));
            }
        }
    }

    // 3. DNS resolution & anti-SSRF IP pinning.
    let addrs = resolve_and_pin_addresses(&host, port, &policy.manifest.network)?;

    // 4. Single atomic multi-bucket budget commit right before TCP dial.
    if let Some(b_store) = budgets {
        b_store.check_and_reserve_many(&budget_entries)?;
    }

    let max_ms = policy
        .manifest
        .network
        .max_timeout_ms
        .clamp(500, MAX_EFFECTIVE_TIMEOUT_MS);
    let eff_ms = if req.timeout_ms == 0 {
        max_ms
    } else {
        req.timeout_ms.clamp(500, max_ms)
    };
    let timeout = Duration::from_millis(eff_ms);
    let deadline = compute_deadline(timeout);
    let connect_ms = policy
        .manifest
        .network
        .connect_timeout_ms
        .max(500)
        .min(eff_ms);
    let connect_timeout = Duration::from_millis(connect_ms);
    let tcp = connect_pinned(&addrs, connect_timeout, timeout, deadline)?;
    let deadline_tcp = DeadlineTcpStream::new(tcp, deadline);
    let mut stream = if let Some(server_name) = server_name {
        let tls_cfg = shared_tls_client_config()?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| EgressError::Transport(format!("TLS client init failed: {e}")))?;
        TransportStream::Tls(Box::new(StreamOwned::new(conn, deadline_tcp)))
    } else {
        TransportStream::Plain(deadline_tcp)
    };

    let mut wire = Zeroizing::new(Vec::with_capacity(512 + req.body.len()));
    wire.extend_from_slice(format!("{method_str} {request_target} HTTP/1.1\r\n").as_bytes());
    wire.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
    wire.extend_from_slice(
        b"User-Agent: Wardline/0.1\r\nConnection: close\r\nAccept-Encoding: identity\r\n",
    );
    for (k, v) in &req.headers {
        let k_trim = k.trim();
        if is_reserved_request_header(k_trim)
            || injected_header
                .as_ref()
                .is_some_and(|(ih, _)| ih.eq_ignore_ascii_case(k_trim))
        {
            continue;
        }
        wire.extend_from_slice(format!("{k_trim}: {v}\r\n").as_bytes());
    }
    if let Some((ref hdr_name, ref val)) = injected_header {
        wire.extend_from_slice(hdr_name.as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(val.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    if !req.body.is_empty() {
        wire.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
    }
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(&req.body);

    let write_res = stream.write_all(&wire);
    wire.zeroize();
    write_res.map_err(|e| EgressError::Transport(e.to_string()))?;
    stream
        .flush()
        .map_err(|e| EgressError::Transport(e.to_string()))?;

    // Clamp live socket read budget to the tightest active cap so over-budget responses abort
    // mid-stream rather than buffering unbounded memory.
    let max_scrubbed_bytes = policy.manifest.credentials.max_bytes_per_request.max(4096);
    let mut live_cap = max_scrubbed_bytes;
    if let Some(cap) = cert_budget_bytes {
        let rem_cert = cap.saturating_sub(outgoing_bytes);
        live_cap = live_cap.min(rem_cert);
    }
    if let Some(b_store) = budgets {
        if let Some(rem) = b_store.remaining_bytes(&budget_key, host_max_bytes)? {
            live_cap = live_cap.min(rem);
        }
        if let Some(rem_g) = b_store.remaining_bytes(GLOBAL_BUDGET_KEY, global_max_bytes)? {
            live_cap = live_cap.min(rem_g);
        }
        for (ckey, cmax) in cert_budgets {
            if let Some(rem_c) = b_store.remaining_bytes(ckey, Some(*cmax))? {
                live_cap = live_cap.min(rem_c);
            }
        }
    } else {
        if let Some(hmax) = host_max_bytes {
            live_cap = live_cap.min(hmax.saturating_sub(outgoing_bytes));
        }
        if let Some(gmax) = global_max_bytes {
            live_cap = live_cap.min(gmax.saturating_sub(outgoing_bytes));
        }
        for (_, cmax) in cert_budgets {
            let rem_c = cmax.saturating_sub(outgoing_bytes);
            live_cap = live_cap.min(rem_c);
        }
    }

    let mut budget_candidates: Vec<(&str, Option<u64>)> =
        Vec::with_capacity(2 + cert_budgets.len());
    budget_candidates.push((budget_key.as_str(), host_max_bytes));
    budget_candidates.push((GLOBAL_BUDGET_KEY, global_max_bytes));
    for (ckey, cmax) in cert_budgets {
        budget_candidates.push((ckey.as_str(), Some(*cmax)));
    }
    let mut in_flight = InFlightBudgetGuard::new(budgets, &budget_candidates);

    let record_bytes = |total_read: u64, budget_tripped: bool| {
        record_cert_request_bytes(
            budgets,
            &budget_key,
            host_max_bytes,
            global_max_bytes,
            cert_budgets,
            total_read,
            budget_tripped,
            live_cap,
        )
    };
    read_and_scrub_buffered_response(
        &mut stream,
        req.method,
        live_cap,
        max_scrubbed_bytes,
        deadline,
        &mut in_flight,
        scrub_pairs,
        record_bytes,
    )
}

pub(crate) struct OpenedUpstream {
    pub(crate) stream: TransportStream,
    pub(crate) scrub_secrets: Vec<(String, SecretBytes)>,
    pub(crate) budget_key: String,
    pub(crate) host_max_bytes: Option<u64>,
    pub(crate) global_max_bytes: Option<u64>,
    pub(crate) live_cap: u64,
    pub(crate) deadline: Instant,
    pub(crate) outgoing_bytes: u64,
    pub(crate) injected_secret: bool,
}

/// Stateful policy-, vault-, and budget-enforcing HTTP/HTTPS/SSE egress client.
#[derive(Clone)]
pub struct EgressClient {
    policy: Arc<CompiledPolicy>,
    vault: Option<Arc<VaultStore>>,
    budgets: Option<Arc<BudgetStore>>,
    approval_bypass_granted: bool,
    extra_scrub_secrets: Arc<Vec<(String, SecretBytes)>>,
    max_response_bytes_override: Option<u64>,
    allow_loopback_upstream_for_tests: bool,
}

impl std::fmt::Debug for EgressClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressClient")
            .field("policy", &self.policy.manifest.name)
            .field("has_vault", &self.vault.is_some())
            .field("has_budgets", &self.budgets.is_some())
            .field("approval_bypass_granted", &self.approval_bypass_granted)
            .field("extra_scrub_secrets_count", &self.extra_scrub_secrets.len())
            .field(
                "max_response_bytes_override",
                &self.max_response_bytes_override,
            )
            .field(
                "allow_loopback_upstream_for_tests",
                &self.allow_loopback_upstream_for_tests,
            )
            .finish()
    }
}

impl EgressClient {
    /// Creates a new egress client bound to the compiled policy, optional secret vault, and
    /// optional durable budget store.
    pub fn new(
        policy: Arc<CompiledPolicy>,
        vault: Option<Arc<VaultStore>>,
        budgets: Option<Arc<BudgetStore>>,
    ) -> Self {
        Self {
            policy,
            vault,
            budgets,
            approval_bypass_granted: false,
            extra_scrub_secrets: Arc::new(Vec::new()),
            max_response_bytes_override: None,
            allow_loopback_upstream_for_tests: false,
        }
    }

    /// Configures whether requests returning `Decision::RequireApproval` are permitted to proceed.
    pub fn with_approval_bypass(mut self, allow: bool) -> Self {
        self.approval_bypass_granted = allow;
        self
    }

    /// Applies an additional upper bound on response bytes read from upstream (clamped with policy
    /// and budget caps).
    pub fn with_max_response_bytes(mut self, max_bytes: u64) -> Self {
        self.max_response_bytes_override = Some(max_bytes);
        self
    }

    /// Registers additional host-held secrets to scrub from upstream responses.
    pub fn with_extra_scrub_secrets(mut self, secrets: Vec<(String, SecretBytes)>) -> Self {
        self.extra_scrub_secrets = Arc::new(secrets);
        self
    }

    /// Test-only opt-in that permits dialing explicitly targeted loopback addresses even when
    /// `allow_private_ips = false` in policy. Cloud IMDS and RFC1918 targets remain blocked.
    pub fn with_allow_loopback_for_tests(mut self, allow: bool) -> Self {
        self.allow_loopback_upstream_for_tests = allow;
        self
    }

    pub fn policy(&self) -> &CompiledPolicy {
        &self.policy
    }

    pub fn vault(&self) -> Option<&VaultStore> {
        self.vault.as_deref()
    }

    pub fn budgets(&self) -> Option<&BudgetStore> {
        self.budgets.as_deref()
    }

    /// Runs full policy evaluation, canonical URL validation, CRLF header validation, pre-dial
    /// budget reservation, vault secret injection, single-lookup DNS anti-SSRF pinning, TLS
    /// handshake, and wire request dispatch, returning the open upstream stream ready to read.
    pub(crate) fn open_upstream(
        &self,
        req: &EgressRequest,
        sse_mode: bool,
    ) -> Result<OpenedUpstream, EgressError> {
        let action = ActionRequest::NetworkRequest {
            method: req.method,
            url: req.url.clone(),
            grant_id: req.grant_id.clone(),
        };
        match evaluate_action(&self.policy, &action, None) {
            Decision::Allow => {}
            Decision::RequireApproval { reason, scope_key } => {
                if !self.approval_bypass_granted {
                    return Err(EgressError::ApprovalRequired { reason, scope_key });
                }
            }
            Decision::Deny { reason } => return Err(EgressError::PolicyDenied(reason)),
        }

        let parsed = Url::parse(&req.url)
            .map_err(|e| EgressError::BlockedDestination(format!("invalid URL: {e}")))?;
        let (scheme, host, port, canon_path) = parse_canonical_destination(&req.url)
            .map_err(|e| EgressError::BlockedDestination(e.to_string()))?;
        let parsed_host_clean = parsed
            .host_str()
            .map(|h| h.trim_start_matches('[').trim_end_matches(']'));
        if parsed.path() != canon_path
            || !parsed_host_clean.is_some_and(|h| h.eq_ignore_ascii_case(&host))
            || parsed.port_or_known_default() != Some(port)
        {
            return Err(EgressError::BlockedDestination(
                "URL parser normalization differential rejected".into(),
            ));
        }

        let mut request_target = canon_path.clone();
        if let Some(q) = parsed.query() {
            request_target.push('?');
            request_target.push_str(q);
        }
        if !request_target_is_clean(&request_target) {
            return Err(EgressError::BlockedDestination(
                "RFC 9110 request-target validation failed".into(),
            ));
        }

        let method_str = match req.method {
            NetMethod::Get => "GET",
            NetMethod::Head => "HEAD",
            NetMethod::Post => "POST",
            NetMethod::Put => "PUT",
            NetMethod::Patch => "PATCH",
            NetMethod::Delete => "DELETE",
        };
        if !method_is_token(method_str) {
            return Err(EgressError::PolicyDenied(
                "invalid RFC 9110 method token".into(),
            ));
        }

        for (k, v) in &req.headers {
            let k_trim = k.trim();
            if !is_valid_http_header_name(k) || !is_valid_http_header_name(k_trim) {
                return Err(EgressError::PolicyDenied(format!(
                    "invalid HTTP request header name '{k}' rejected fail-closed"
                )));
            }
            if !is_valid_http_header_value_bytes(v.as_bytes()) {
                return Err(EgressError::PolicyDenied(format!(
                    "control/CRLF characters in HTTP request header '{k_trim}' rejected fail-closed"
                )));
            }
        }

        let host_hdr_base = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_header = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
        {
            host_hdr_base
        } else {
            format!("{host_hdr_base}:{port}")
        };

        let headers_wire_len: usize = req
            .headers
            .iter()
            .map(|(k, v)| k.len().saturating_add(v.len()).saturating_add(4))
            .sum();
        let outgoing_bytes: u64 = (method_str.len() as u64)
            .saturating_add(1)
            .saturating_add(request_target.len() as u64)
            .saturating_add(11)
            .saturating_add(host_header.len() as u64)
            .saturating_add(8)
            .saturating_add(headers_wire_len as u64)
            .saturating_add(if sse_mode { 128 } else { 96 })
            .saturating_add(req.body.len() as u64);

        let matched_rule = self.policy.matching_destination_rule(
            req.method,
            &scheme,
            &host,
            port,
            &canon_path,
            req.grant_id.as_deref(),
        );
        let budget_key = matched_rule
            .and_then(|r| r.alias.clone())
            .unwrap_or_else(|| host.clone());
        let host_max_bytes = matched_rule.and_then(|r| r.max_bytes_total);
        let host_max_reqs = matched_rule.and_then(|r| r.max_requests);
        let global_max_bytes = self.policy.manifest.network.max_bytes_total;
        let global_max_reqs = self.policy.manifest.network.max_requests;

        // 1. Local validation checks BEFORE budget precheck/reservation or DNS.
        let mut injected_header: Option<(String, SecretBytes)> = None;
        let mut injected_scrub_pair: Option<(String, SecretBytes)> = None;
        let mut scrub_pairs: Vec<(String, SecretBytes)> = Vec::new();
        if let Some(v) = self.vault.as_deref() {
            if let Some(ref gid) = req.grant_id {
                let (hdr, prefix, secret) =
                    validate_grant_scope(v, gid, req.method, &host, &canon_path, unix_now_secs())?;
                let mut full_val = prefix.into_bytes();
                full_val.extend_from_slice(secret.as_bytes());
                injected_header = Some((hdr, SecretBytes::new(full_val)));
                injected_scrub_pair = Some((gid.clone(), secret));
            }
            scrub_pairs = v.all_secrets_for_scrubbing().map_err(|e| {
                EgressError::CredentialError(format!("vault scrub load failed: {e}"))
            })?;
        } else if req.grant_id.is_some() {
            return Err(EgressError::CredentialError(
                "credential grant requested without an initialized vault".into(),
            ));
        }
        append_injected_secret_for_scrubbing(&mut scrub_pairs, injected_scrub_pair);
        let extra_cloned: Vec<(String, SecretBytes)> = self
            .extra_scrub_secrets
            .iter()
            .map(|(gid, sb)| (gid.clone(), SecretBytes::new(sb.as_bytes().to_vec())))
            .collect();
        append_expanded_secrets_for_scrubbing(&mut scrub_pairs, extra_cloned);

        validate_host_name_with_test_loopback(
            &host,
            &self.policy.manifest.network,
            self.allow_loopback_upstream_for_tests,
        )?;
        let server_name = if scheme == "https" {
            Some(ServerName::try_from(host.clone()).map_err(|_| {
                EgressError::BlockedDestination(format!("invalid TLS ServerName '{host}'"))
            })?)
        } else {
            None
        };

        // 2. Read-only budget precheck BEFORE DNS lookup.
        let mut budget_entries: Vec<(&str, u64, Option<u64>, Option<u64>)> = Vec::with_capacity(2);
        budget_entries.push((
            budget_key.as_str(),
            outgoing_bytes,
            host_max_bytes,
            host_max_reqs,
        ));
        if global_max_bytes.is_some() || global_max_reqs.is_some() {
            budget_entries.push((
                GLOBAL_BUDGET_KEY,
                outgoing_bytes,
                global_max_bytes,
                global_max_reqs,
            ));
        }

        if let Some(b_store) = self.budgets.as_deref() {
            b_store.precheck_request_many(&budget_entries)?;
        } else {
            if let Some(hmax) = host_max_bytes {
                if outgoing_bytes > hmax {
                    return Err(EgressError::ByteBudgetExceeded(hmax));
                }
            }
            if let Some(gmax) = global_max_bytes {
                if outgoing_bytes > gmax {
                    return Err(EgressError::ByteBudgetExceeded(gmax));
                }
            }
        }

        // 3. DNS resolution & anti-SSRF IP pinning.
        let addrs = resolve_and_pin_with_test_loopback(
            &host,
            port,
            &self.policy.manifest.network,
            self.allow_loopback_upstream_for_tests,
        )?;

        // 4. Single atomic multi-bucket budget commit right before TCP dial.
        if let Some(b_store) = self.budgets.as_deref() {
            b_store.check_and_reserve_many(&budget_entries)?;
        }

        let max_ms = self
            .policy
            .manifest
            .network
            .max_timeout_ms
            .clamp(500, MAX_EFFECTIVE_TIMEOUT_MS);
        let eff_ms = if req.timeout_ms == 0 {
            max_ms
        } else {
            req.timeout_ms.clamp(500, max_ms)
        };
        let timeout = Duration::from_millis(eff_ms);
        let deadline = compute_deadline(timeout);
        let connect_ms = self
            .policy
            .manifest
            .network
            .connect_timeout_ms
            .max(500)
            .min(eff_ms);
        let connect_timeout = Duration::from_millis(connect_ms);
        let tcp = connect_pinned(&addrs, connect_timeout, timeout, deadline)?;
        let deadline_tcp = DeadlineTcpStream::new(tcp, deadline);
        let mut stream = if let Some(server_name) = server_name {
            let tls_cfg = shared_tls_client_config()?;
            let conn = ClientConnection::new(tls_cfg, server_name)
                .map_err(|e| EgressError::Transport(format!("TLS client init failed: {e}")))?;
            TransportStream::Tls(Box::new(StreamOwned::new(conn, deadline_tcp)))
        } else {
            TransportStream::Plain(deadline_tcp)
        };

        let mut wire = Zeroizing::new(Vec::with_capacity(512 + req.body.len()));
        wire.extend_from_slice(format!("{method_str} {request_target} HTTP/1.1\r\n").as_bytes());
        wire.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
        wire.extend_from_slice(
            b"User-Agent: Wardline/0.1\r\nConnection: close\r\nAccept-Encoding: identity\r\n",
        );
        if sse_mode {
            wire.extend_from_slice(b"Accept: text/event-stream\r\n");
        }
        for (k, v) in &req.headers {
            let k_trim = k.trim();
            if is_reserved_request_header(k_trim)
                || (sse_mode && k_trim.eq_ignore_ascii_case("accept"))
                || injected_header
                    .as_ref()
                    .is_some_and(|(ih, _)| ih.eq_ignore_ascii_case(k_trim))
            {
                continue;
            }
            wire.extend_from_slice(format!("{k_trim}: {v}\r\n").as_bytes());
        }
        if let Some((ref hdr_name, ref val)) = injected_header {
            wire.extend_from_slice(hdr_name.as_bytes());
            wire.extend_from_slice(b": ");
            wire.extend_from_slice(val.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        if !req.body.is_empty() {
            wire.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
        }
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(&req.body);

        let write_res = stream.write_all(&wire);
        wire.zeroize();
        write_res.map_err(|e| EgressError::Transport(e.to_string()))?;
        stream
            .flush()
            .map_err(|e| EgressError::Transport(e.to_string()))?;

        let mut live_cap = self.max_scrubbed_response_bytes();
        if let Some(b_store) = self.budgets.as_deref() {
            if let Some(rem) = b_store.remaining_bytes(&budget_key, host_max_bytes)? {
                live_cap = live_cap.min(rem);
            }
            if let Some(rem_g) = b_store.remaining_bytes(GLOBAL_BUDGET_KEY, global_max_bytes)? {
                live_cap = live_cap.min(rem_g);
            }
        } else {
            if let Some(hmax) = host_max_bytes {
                live_cap = live_cap.min(hmax.saturating_sub(outgoing_bytes));
            }
            if let Some(gmax) = global_max_bytes {
                live_cap = live_cap.min(gmax.saturating_sub(outgoing_bytes));
            }
        }

        Ok(OpenedUpstream {
            stream,
            scrub_secrets: scrub_pairs,
            budget_key,
            host_max_bytes,
            global_max_bytes,
            live_cap,
            deadline,
            outgoing_bytes,
            injected_secret: injected_header.is_some(),
        })
    }

    pub(crate) fn max_scrubbed_response_bytes(&self) -> u64 {
        let policy_cap = self
            .policy
            .manifest
            .credentials
            .max_bytes_per_request
            .max(4096);
        match self.max_response_bytes_override {
            Some(ov) => policy_cap.min(ov),
            None => policy_cap,
        }
    }

    pub(crate) fn record_stream_bytes(
        &self,
        budget_key: &str,
        host_max_bytes: Option<u64>,
        global_max_bytes: Option<u64>,
        total_read: u64,
        budget_tripped: bool,
        live_cap: u64,
    ) -> Result<(), EgressError> {
        if let Some(b_store) = self.budgets.as_deref() {
            let host_rec = b_store.record_received_bytes(budget_key, total_read, host_max_bytes);
            let global_rec = if global_max_bytes.is_some() {
                b_store.record_received_bytes(GLOBAL_BUDGET_KEY, total_read, global_max_bytes)
            } else {
                Ok(())
            };
            if budget_tripped {
                return Err(EgressError::ByteBudgetExceeded(live_cap));
            }
            host_rec?;
            global_rec?;
        } else if budget_tripped {
            return Err(EgressError::ByteBudgetExceeded(live_cap));
        }
        Ok(())
    }

    /// Executes a buffered HTTP/HTTPS request enforcing policy, DNS SSRF pinning, budgets,
    /// vault secret injection, and response secret scrubbing.
    pub fn execute(&self, req: &EgressRequest) -> Result<EgressResponse, EgressError> {
        let OpenedUpstream {
            mut stream,
            scrub_secrets,
            budget_key,
            host_max_bytes,
            global_max_bytes,
            live_cap,
            deadline,
            ..
        } = self.open_upstream(req, false)?;
        let mut in_flight = InFlightBudgetGuard::new(
            self.budgets(),
            &[
                (budget_key.as_str(), host_max_bytes),
                (GLOBAL_BUDGET_KEY, global_max_bytes),
            ],
        );
        let max_scrubbed_bytes = self.max_scrubbed_response_bytes();
        let record_bytes = |total_read: u64, budget_tripped: bool| {
            self.record_stream_bytes(
                &budget_key,
                host_max_bytes,
                global_max_bytes,
                total_read,
                budget_tripped,
                live_cap,
            )
        };
        read_and_scrub_buffered_response(
            &mut stream,
            req.method,
            live_cap,
            max_scrubbed_bytes,
            deadline,
            &mut in_flight,
            scrub_secrets,
            record_bytes,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardline_vault::SecretGrant;

    fn policy_with_grant() -> CompiledPolicy {
        CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "egress-test"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**", "https://httpbin.org/**"]

[credentials]
allowed_grants = ["gh_token"]
max_bytes_per_request = 65536
"#,
        )
        .unwrap()
    }

    #[test]
    fn credential_grant_host_method_and_expiry_enforced() {
        let dir = std::env::temp_dir().join(format!("wardline_egress_v_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let vault = VaultStore::open(&dir).unwrap();
        vault
            .store_secret(
                SecretGrant {
                    grant_id: "gh_token".into(),
                    host_pattern: "api.github.com".into(),
                    path_prefix: "/repos".into(),
                    header_name: "Authorization".into(),
                    value_prefix: "Bearer ".into(),
                    methods: vec!["GET".into()],
                    expires_at_unix: Some(1_000),
                },
                b"ghp_secret",
            )
            .unwrap();

        let policy = policy_with_grant();
        let req = EgressRequest {
            method: NetMethod::Get,
            url: "https://httpbin.org/get".into(),
            headers: vec![],
            body: vec![],
            grant_id: Some("gh_token".into()),
            timeout_ms: 2000,
        };
        let err = execute_egress_request(&policy, Some(&vault), &req, false).unwrap_err();
        assert!(matches!(err, EgressError::CredentialError(_)));

        // Method mismatch rejected before network I/O
        assert!(matches!(
            validate_grant_scope(&vault, "gh_token", NetMethod::Post, "api.github.com", "/repos/x", 500),
            Err(EgressError::CredentialError(m)) if m.contains("restricted to methods")
        ));
        // Expiry rejected
        assert!(matches!(
            validate_grant_scope(&vault, "gh_token", NetMethod::Get, "api.github.com", "/repos/x", 2000),
            Err(EgressError::CredentialError(m)) if m.contains("expired")
        ));
        // Valid within expiry & method succeeds
        assert!(validate_grant_scope(
            &vault,
            "gh_token",
            NetMethod::Get,
            "api.github.com",
            "/repos/x",
            500
        )
        .is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blocks_imds_urls_before_network_io() {
        let policy = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "egress-imds"

[execution]
isolation = "L1"

[network]
egress_mode = "proxy_only"
allowed_destinations = ["http://169.254.169.254/**"]
"#,
        )
        .unwrap();
        let req = EgressRequest {
            method: NetMethod::Get,
            url: "http://169.254.169.254/latest/meta-data/".into(),
            headers: vec![],
            body: vec![],
            grant_id: None,
            timeout_ms: 1000,
        };
        let err = execute_egress_request(&policy, None, &req, false).unwrap_err();
        assert!(matches!(err, EgressError::BlockedDestination(_)));
    }

    #[test]
    fn decodes_chunked_body_strictly_and_scrubs_secret_split_across_chunks() {
        let chunked = b"a\r\ntoken=ghp_\r\n9\r\nSecret123\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(chunked).unwrap();
        assert_eq!(decoded.as_slice(), b"token=ghp_Secret123");

        // Leading '+' sign on hex chunk length must be rejected
        assert!(decode_chunked_body(b"+4\r\ntest\r\n0\r\n\r\n").is_err());
        // Missing final CRLF after 0-chunk must be rejected
        assert!(decode_chunked_body(b"4\r\ntest\r\n0\r\n").is_err());

        let mut scrubber =
            StreamingScrubber::new(vec![("gh_token".to_string(), b"ghp_Secret123".to_vec())]);
        let mut out = scrubber.push_chunk(&decoded);
        out.extend_from_slice(&scrubber.finish());
        let txt = String::from_utf8_lossy(&out);
        assert!(!txt.contains("ghp_Secret123"));
        assert!(txt.contains("WARDLINE_REDACTED:gh_token"));
    }

    fn parse_and_validate(raw: &[u8]) -> Result<bool, EgressError> {
        let mut hdr_buf = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Response::new(&mut hdr_buf);
        match parsed.parse(raw).unwrap() {
            httparse::Status::Complete(_) => validate_response_encoding_headers(parsed.headers),
            httparse::Status::Partial => panic!("incomplete test HTTP response"),
        }
    }

    #[test]
    fn rejects_compressed_duplicate_stacked_and_smuggled_encodings() {
        let gzip = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\ntest";
        assert!(matches!(
            parse_and_validate(gzip),
            Err(EgressError::Transport(ref m)) if m.contains("compressed upstream Content-Encoding")
        ));

        let dup_ce = b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\ntest";
        assert!(matches!(
            parse_and_validate(dup_ce),
            Err(EgressError::Transport(ref m)) if m.contains("compressed upstream Content-Encoding")
        ));

        let stacked_te = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n";
        assert!(matches!(
            parse_and_validate(stacked_te),
            Err(EgressError::Transport(ref m)) if m.contains("Transfer-Encoding")
        ));

        let dual_cl_te = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n";
        assert!(matches!(
            parse_and_validate(dual_cl_te),
            Err(EgressError::Transport(ref m)) if m.contains("conflicting Transfer-Encoding and Content-Length")
        ));

        let clean_id =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: IDENTITY\r\nContent-Length: 2\r\n\r\nok";
        assert!(!parse_and_validate(clean_id).unwrap());

        let clean_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
        assert!(parse_and_validate(clean_chunked).unwrap());
    }

    #[test]
    fn enforces_accept_encoding_identity_live_budget_clamping_and_extra_scrub_secrets() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 2048];
            let n = conn.read(&mut req_buf).unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]).into_owned();
            assert!(
                req_text.contains("Accept-Encoding: identity\r\n"),
                "wire request missing identity Accept-Encoding: {req_text}"
            );
            assert!(
                !req_text
                    .to_ascii_lowercase()
                    .contains("accept-encoding: gzip"),
                "caller gzip Accept-Encoding leaked to wire: {req_text}"
            );
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 23\r\n\r\necho=opaque_secret_999!")
                .unwrap();
        });

        let policy = CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "loopback-scrub"
[execution]
isolation = "L1"
[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{}/**"]
"#,
            addr.port()
        ))
        .unwrap();

        let req = EgressRequest {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{}/echo", addr.port()),
            headers: vec![("Accept-Encoding".into(), "gzip, br".into())],
            body: vec![],
            grant_id: None,
            timeout_ms: 2000,
        };
        let resp = execute_egress_request_full(
            &policy,
            None,
            None,
            &req,
            false,
            vec![(
                "wl://cap/0123".into(),
                SecretBytes::new(b"opaque_secret_999!".to_vec()),
            )],
        )
        .unwrap();
        srv.join().unwrap();
        assert!(!resp.body_utf8_lossy.contains("opaque_secret_999!"));
        assert!(resp.body_utf8_lossy.contains("WARDLINE_REDACTED"));
        assert_eq!(resp.registered_scrub_hits, 1);
    }

    #[test]
    fn s4a_h5_injected_secret_is_always_retained_in_scrub_pairs_after_rotation() {
        let old_secret = ["ward", "_old_rot_", "12345678"].concat();
        let new_secret = ["ward", "_new_rot_", "87654321"].concat();
        let mut scrub_pairs = vec![(
            "rot_tok".to_string(),
            SecretBytes::new(new_secret.as_bytes().to_vec()),
        )];
        append_injected_secret_for_scrubbing(
            &mut scrub_pairs,
            Some((
                "rot_tok".to_string(),
                SecretBytes::new(old_secret.as_bytes().to_vec()),
            )),
        );

        let mut scrubber = StreamingScrubber::from_secret_bytes(scrub_pairs);
        let input = format!("old={old_secret} new={new_secret}");
        let mut out = scrubber.push_chunk(input.as_bytes());
        out.extend_from_slice(&scrubber.finish());
        let txt = String::from_utf8_lossy(&out);
        assert!(!txt.contains(&old_secret));
        assert!(!txt.contains(&new_secret));
        assert_eq!(scrubber.scrubbed_hits(), 2);
    }

    #[test]
    fn extra_scrub_secrets_expand_base64_and_percent_variants() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let b64_variant = "b3BhcXVlX3NlY3JldF85OTkh";
        let pct_variant = "opaque_secret_999%21";
        let echo_body = format!("b64={b64_variant} pct={pct_variant}");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = conn.read(&mut req_buf).unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{echo_body}",
                echo_body.len()
            );
            conn.write_all(resp.as_bytes()).unwrap();
        });

        let policy = CompiledPolicy::from_toml_str(&format!(
            r#"
version = 1
name = "loopback-scrub-variants"
[execution]
isolation = "L1"
[network]
egress_mode = "proxy_only"
allow_private_ips = true
allowed_destinations = ["http://127.0.0.1:{}/**"]
"#,
            addr.port()
        ))
        .unwrap();

        let req = EgressRequest {
            method: NetMethod::Get,
            url: format!("http://127.0.0.1:{}/echo", addr.port()),
            headers: vec![],
            body: vec![],
            grant_id: None,
            timeout_ms: 2000,
        };
        let resp = execute_egress_request_full(
            &policy,
            None,
            None,
            &req,
            false,
            vec![(
                "wl://cap/0123".into(),
                SecretBytes::new(b"opaque_secret_999!".to_vec()),
            )],
        )
        .unwrap();
        srv.join().unwrap();
        assert!(!resp.body_utf8_lossy.contains(b64_variant));
        assert!(!resp.body_utf8_lossy.contains(pct_variant));
        assert_eq!(resp.registered_scrub_hits, 2);
    }
}
