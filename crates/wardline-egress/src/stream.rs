#![forbid(unsafe_code)]

use std::cmp::Reverse;
use std::io::{ErrorKind, Read};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use wardline_core::NetMethod;
use wardline_vault::SecretBytes;
use zeroize::{Zeroize, Zeroizing};

use crate::budgets::{BudgetStore, InFlightBudgetGuard, GLOBAL_BUDGET_KEY};
use crate::client::{
    is_valid_http_header_name, parse_content_length_strict, validate_response_encoding_headers,
    EgressClient, EgressRequest, TransportStream,
};
use crate::EgressError;

/// Standard redaction marker emitted by [`StreamScrubber`] for every scrubbed secret span.
pub const REDACTED_MARKER: &str = "[WARDLINE_REDACTED]";
/// Default maximum length (in bytes) of a single SSE line before fail-closed rejection.
pub const DEFAULT_MAX_SSE_LINE_BYTES: usize = 64 * 1024;
/// Default maximum accumulated payload size (in bytes) of a single SSE event before fail-closed rejection.
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;

const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4096;
const MAX_CHUNK_TRAILER_BYTES: usize = 16 * 1024;

/// Cross-chunk rolling-window secret scrubber that holds a tail window of
/// `max_secret_len.saturating_sub(1)` bytes across [`StreamScrubber::push`] calls so secrets
/// split arbitrarily across chunk boundaries are completely redacted with [`REDACTED_MARKER`].
pub struct StreamScrubber {
    secrets: Vec<Zeroizing<Vec<u8>>>,
    first_byte_buckets: [Vec<usize>; 256],
    max_secret_len: usize,
    pending: Zeroizing<Vec<u8>>,
    redacted_prefix: usize,
    in_redacted_span: bool,
    hits: usize,
}

impl std::fmt::Debug for StreamScrubber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamScrubber")
            .field("secret_count", &self.secrets.len())
            .field("max_secret_len", &self.max_secret_len)
            .field("pending_len", &self.pending.len())
            .field("in_redacted_span", &self.in_redacted_span)
            .field("hits", &self.hits)
            .finish()
    }
}

impl Drop for StreamScrubber {
    fn drop(&mut self) {
        self.pending.zeroize();
        self.redacted_prefix = 0;
        self.in_redacted_span = false;
        for secret in &mut self.secrets {
            secret.zeroize();
        }
    }
}

impl StreamScrubber {
    /// Creates a scrubber from an iterator of raw secret byte slices/vectors. Empty entries are ignored.
    pub fn new<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let raw = secrets
            .into_iter()
            .map(|s| Zeroizing::new(s.as_ref().to_vec()))
            .collect();
        Self::from_zeroizing(raw)
    }

    /// Creates a scrubber from vault [`SecretBytes`] instances.
    pub fn from_secret_bytes<I>(secrets: I) -> Self
    where
        I: IntoIterator<Item = SecretBytes>,
    {
        let raw = secrets
            .into_iter()
            .map(|s| Zeroizing::new(s.as_bytes().to_vec()))
            .collect();
        Self::from_zeroizing(raw)
    }

    /// Creates a scrubber from `(grant_id, SecretBytes)` pairs returned by the vault.
    pub fn from_labeled_secrets(secrets: &[(String, SecretBytes)]) -> Self {
        let raw = secrets
            .iter()
            .map(|(_, s)| Zeroizing::new(s.as_bytes().to_vec()))
            .collect();
        Self::from_zeroizing(raw)
    }

    fn from_zeroizing(raw: Vec<Zeroizing<Vec<u8>>>) -> Self {
        let mut filtered: Vec<Zeroizing<Vec<u8>>> =
            raw.into_iter().filter(|b| !b.is_empty()).collect();
        filtered.sort_by(|a, b| {
            Reverse(a.len())
                .cmp(&Reverse(b.len()))
                .then_with(|| a.as_slice().cmp(b.as_slice()))
        });
        filtered.dedup_by(|a, b| a.as_slice() == b.as_slice());
        let mut first_byte_buckets: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
        for (idx, secret) in filtered.iter().enumerate() {
            if let Some(&first) = secret.first() {
                first_byte_buckets[usize::from(first)].push(idx);
            }
        }
        let max_secret_len = filtered.iter().map(|b| b.len()).max().unwrap_or(0);
        Self {
            secrets: filtered,
            first_byte_buckets,
            max_secret_len,
            pending: Zeroizing::new(Vec::new()),
            redacted_prefix: 0,
            in_redacted_span: false,
            hits: 0,
        }
    }

    /// Returns `true` when no non-empty secrets are registered.
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// Returns the cumulative count of redacted secret spans emitted so far.
    pub fn scrubbed_hits(&self) -> usize {
        self.hits
    }

    /// Pushes a raw byte chunk through the rolling window, returning all bytes proven safe to emit.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.secrets.is_empty() {
            return chunk.to_vec();
        }
        if chunk.is_empty() {
            return Vec::new();
        }
        self.pending.extend_from_slice(chunk);
        self.drain(false)
    }

    /// Flushes all remaining buffered tail bytes without consuming the scrubber, allowing
    /// [`StreamScrubber::scrubbed_hits`] inspection or reuse on a fresh stream segment.
    pub fn flush(&mut self) -> Vec<u8> {
        self.drain(true)
    }

    /// Consumes the scrubber, flushes all remaining buffered bytes, and zeroizes secret copies on drop.
    pub fn finish(mut self) -> Vec<u8> {
        self.drain(true)
    }

    /// Consumes the scrubber and returns `(remaining_scrubbed_bytes, total_scrubbed_hits)`.
    pub fn finish_with_hits(mut self) -> (Vec<u8>, usize) {
        let tail = self.drain(true);
        (tail, self.hits)
    }

    fn drain(&mut self, final_flush: bool) -> Vec<u8> {
        if self.pending.is_empty() {
            if final_flush {
                self.redacted_prefix = 0;
                self.in_redacted_span = false;
            }
            return Vec::new();
        }
        if self.secrets.is_empty() {
            let out = self.pending.to_vec();
            self.pending.zeroize();
            self.pending.clear();
            self.redacted_prefix = 0;
            self.in_redacted_span = false;
            return out;
        }

        let buf_len = self.pending.len();
        let hold_back = if final_flush {
            0
        } else {
            self.max_secret_len.saturating_sub(1)
        };
        let safe_limit = buf_len.saturating_sub(hold_back);
        if !final_flush && safe_limit == 0 {
            return Vec::new();
        }

        let scan_limit = if final_flush { buf_len } else { safe_limit };
        let mut merged: Vec<(usize, usize)> = Vec::new();
        let active_prefix = self.redacted_prefix.min(buf_len);
        if active_prefix > 0 {
            merged.push((0, active_prefix));
        }

        // Single-pass scan bounded to `0..scan_limit` using first-byte dispatch buckets
        // (sorted longest-first) and on-the-fly merging. Any secret starting at `>= safe_limit`
        // stays in `pending` and merges via `active_prefix` if overlapping.
        for pos in 0..scan_limit {
            let bucket = &self.first_byte_buckets[usize::from(self.pending[pos])];
            if bucket.is_empty() {
                continue;
            }
            let remaining = buf_len - pos;
            for &secret_idx in bucket {
                let needle = self.secrets[secret_idx].as_slice();
                if needle.len() <= remaining && &self.pending[pos..pos + needle.len()] == needle {
                    let end = pos + needle.len();
                    if let Some(last) = merged.last_mut() {
                        if pos < last.1 {
                            if end > last.1 {
                                last.1 = end;
                            }
                            break;
                        }
                    }
                    merged.push((pos, end));
                    break;
                }
            }
        }

        let mut out = Vec::with_capacity(safe_limit);
        let mut cursor = 0usize;
        let mut next_redacted_prefix = 0usize;
        let mut next_in_redacted_span = false;

        for (s, e) in merged {
            if s >= safe_limit {
                break;
            }
            if s > cursor {
                out.extend_from_slice(&self.pending[cursor..s]);
            }
            let is_continuation = s == 0 && self.in_redacted_span && active_prefix > 0;
            if !is_continuation {
                out.extend_from_slice(REDACTED_MARKER.as_bytes());
                self.hits = self.hits.saturating_add(1);
            }
            if !final_flush && e > safe_limit {
                cursor = safe_limit;
                next_redacted_prefix = e - safe_limit;
                next_in_redacted_span = true;
                break;
            }
            cursor = e.max(cursor);
        }

        if cursor < safe_limit {
            out.extend_from_slice(&self.pending[cursor..safe_limit]);
            cursor = safe_limit;
        }

        if cursor > 0 {
            let rem = buf_len - cursor;
            self.pending.copy_within(cursor..buf_len, 0);
            self.pending[rem..buf_len].zeroize();
            self.pending.truncate(rem);
        }
        self.redacted_prefix = if final_flush { 0 } else { next_redacted_prefix };
        self.in_redacted_span = !final_flush && next_in_redacted_span;
        out
    }
}

/// A parsed Server-Sent Events (SSE) message frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
    pub retry_ms: Option<u64>,
}

/// Incremental RFC/WHATWG Server-Sent Events parser with strict per-line and per-event bounds.
#[derive(Debug, Clone)]
pub struct SseParser {
    max_line_bytes: usize,
    max_event_bytes: usize,
    line_buf: Vec<u8>,
    pending_cr: bool,
    first_line_seen: bool,
    current_event: Option<String>,
    current_data: String,
    has_data: bool,
    current_id: Option<String>,
    last_event_id: Option<String>,
    current_retry_ms: Option<u64>,
    current_event_bytes: usize,
    overflow_err: Option<String>,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    /// Creates a parser with default fail-closed memory limits ([`DEFAULT_MAX_SSE_LINE_BYTES`] and
    /// [`DEFAULT_MAX_SSE_EVENT_BYTES`]).
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_SSE_LINE_BYTES, DEFAULT_MAX_SSE_EVENT_BYTES)
    }

    /// Creates a parser enforcing explicit maximum line and event byte limits.
    pub fn with_limits(max_line_bytes: usize, max_event_bytes: usize) -> Self {
        Self {
            max_line_bytes,
            max_event_bytes,
            line_buf: Vec::new(),
            pending_cr: false,
            first_line_seen: false,
            current_event: None,
            current_data: String::new(),
            has_data: false,
            current_id: None,
            last_event_id: None,
            current_retry_ms: None,
            current_event_bytes: 0,
            overflow_err: None,
        }
    }

    /// Returns the fail-closed overflow error reason if a line or event exceeded configured bounds.
    pub fn overflow_error(&self) -> Option<&str> {
        self.overflow_err.as_deref()
    }

    /// Returns the most recently seen non-NUL `id:` field value across the stream.
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// Incrementally feeds bytes into the parser, returning completed SSE events or an error if a
    /// line or event exceeds bounded limits.
    pub fn try_feed(&mut self, bytes: &[u8]) -> Result<Vec<SseEvent>, EgressError> {
        let mut events = Vec::new();
        self.feed_into(bytes, &mut events)?;
        Ok(events)
    }

    /// Incrementally feeds bytes into the parser and returns all valid events completed before any
    /// limit violation. On limit violation, the parser transitions fail-closed and exposes the
    /// reason via [`SseParser::overflow_error`].
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        let mut events = Vec::new();
        let _ = self.feed_into(bytes, &mut events);
        events
    }

    /// Flushes any trailing unterminated event at EOF, returning an error if the parser previously
    /// overflowed.
    pub fn try_finish(&mut self) -> Result<Option<SseEvent>, EgressError> {
        if let Some(ref err) = self.overflow_err {
            return Err(EgressError::Transport(err.clone()));
        }
        self.pending_cr = false;
        if !self.line_buf.is_empty() {
            let _ = self.commit_line()?;
        }
        Ok(self.dispatch_current_event())
    }

    /// Flushes any trailing uncommitted event at EOF, returning `None` if no data is buffered or
    /// if the parser entered a fail-closed overflow state.
    pub fn finish(&mut self) -> Option<SseEvent> {
        self.try_finish().ok().flatten()
    }

    fn feed_into(&mut self, bytes: &[u8], events: &mut Vec<SseEvent>) -> Result<(), EgressError> {
        if let Some(ref err) = self.overflow_err {
            return Err(EgressError::Transport(err.clone()));
        }
        for &b in bytes {
            if self.pending_cr {
                self.pending_cr = false;
                if b == b'\n' {
                    continue;
                }
            }
            if b == b'\r' {
                if let Some(ev) = self.commit_line()? {
                    events.push(ev);
                }
                self.pending_cr = true;
            } else if b == b'\n' {
                if let Some(ev) = self.commit_line()? {
                    events.push(ev);
                }
            } else {
                if self.line_buf.len() >= self.max_line_bytes {
                    let msg = format!(
                        "SSE line exceeded max_line_bytes limit of {} bytes",
                        self.max_line_bytes
                    );
                    self.poison(msg.clone());
                    return Err(EgressError::Transport(msg));
                }
                self.line_buf.push(b);
            }
        }
        Ok(())
    }

    fn poison(&mut self, reason: String) {
        self.line_buf.clear();
        self.current_event = None;
        self.current_data.clear();
        self.has_data = false;
        self.current_id = None;
        self.current_retry_ms = None;
        self.current_event_bytes = 0;
        self.overflow_err = Some(reason);
    }

    fn commit_line(&mut self) -> Result<Option<SseEvent>, EgressError> {
        let raw_line = std::mem::take(&mut self.line_buf);
        let mut line = String::from_utf8_lossy(&raw_line).into_owned();
        if !self.first_line_seen {
            self.first_line_seen = true;
            if let Some(stripped) = line.strip_prefix('\u{FEFF}') {
                line = stripped.to_string();
            }
        }

        if line.is_empty() {
            return Ok(self.dispatch_current_event());
        }
        if line.starts_with(':') {
            return Ok(None);
        }

        let (field, val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line.as_str(), ""),
        };

        match field {
            "data" => {
                let add = val.len().saturating_add(usize::from(self.has_data));
                self.check_event_budget(add)?;
                if self.has_data {
                    self.current_data.push('\n');
                }
                self.current_data.push_str(val);
                self.has_data = true;
                self.current_event_bytes = self.current_event_bytes.saturating_add(add);
            }
            "event" => {
                self.check_event_budget(val.len())?;
                self.current_event = if val.is_empty() {
                    None
                } else {
                    Some(val.to_string())
                };
                self.current_event_bytes = self.current_event_bytes.saturating_add(val.len());
            }
            "id" => {
                if !val.contains('\0') {
                    self.check_event_budget(val.len())?;
                    let id_str = val.to_string();
                    self.current_id = Some(id_str.clone());
                    self.last_event_id = Some(id_str);
                    self.current_event_bytes = self.current_event_bytes.saturating_add(val.len());
                }
            }
            "retry" if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) => {
                if let Ok(ms) = val.parse::<u64>() {
                    self.current_retry_ms = Some(ms);
                }
            }
            _ => {}
        }

        Ok(None)
    }

    fn check_event_budget(&mut self, add_bytes: usize) -> Result<(), EgressError> {
        if self.current_event_bytes.saturating_add(add_bytes) > self.max_event_bytes {
            let msg = format!(
                "SSE event exceeded max_event_bytes limit of {} bytes",
                self.max_event_bytes
            );
            self.poison(msg.clone());
            return Err(EgressError::Transport(msg));
        }
        Ok(())
    }

    fn dispatch_current_event(&mut self) -> Option<SseEvent> {
        self.current_event_bytes = 0;
        if !self.has_data {
            self.current_event = None;
            self.current_id = None;
            self.current_retry_ms = None;
            return None;
        }
        self.has_data = false;
        Some(SseEvent {
            event: self.current_event.take(),
            data: std::mem::take(&mut self.current_data),
            id: self.current_id.take(),
            retry_ms: self.current_retry_ms.take(),
        })
    }
}

/// Summary returned by [`EgressClient::execute_sse`] after streaming completes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SseFetchResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub events: Vec<SseEvent>,
    pub bytes_transferred: u64,
    pub scrubbed_hits: usize,
}

enum ChunkState {
    ReadSizeLine {
        line: Vec<u8>,
    },
    ReadData {
        remaining: usize,
    },
    ExpectChunkCr,
    ExpectChunkLf,
    ReadTrailers {
        line: Vec<u8>,
        total_trailer_bytes: usize,
    },
    Done,
}

/// Strict incremental RFC 9112 `Transfer-Encoding: chunked` decoder for live streaming.
pub(crate) struct IncrementalChunkedDecoder {
    state: ChunkState,
}

impl IncrementalChunkedDecoder {
    pub(crate) fn new() -> Self {
        Self {
            state: ChunkState::ReadSizeLine { line: Vec::new() },
        }
    }

    pub(crate) fn is_done(&self) -> bool {
        matches!(self.state, ChunkState::Done)
    }

    pub(crate) fn push(&mut self, input: &[u8]) -> Result<Vec<u8>, EgressError> {
        let mut out = Vec::new();
        let mut idx = 0usize;
        while idx < input.len() {
            match &mut self.state {
                ChunkState::ReadSizeLine { line } => {
                    if line.len() >= MAX_CHUNK_LINE_BYTES {
                        return Err(EgressError::Transport(
                            "chunked size line exceeded safe limit".into(),
                        ));
                    }
                    let b = input[idx];
                    idx += 1;
                    if line.last() == Some(&b'\r') && b != b'\n' {
                        return Err(EgressError::Transport(
                            "malformed chunked size line: bare CR without LF".into(),
                        ));
                    }
                    line.push(b);
                    if line.ends_with(b"\r\n") {
                        let size_raw =
                            std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| {
                                EgressError::Transport("non-UTF8 chunked size line".into())
                            })?;
                        // Per RFC 9112 §7.1: reject leading whitespace before hex digits; only
                        // trim trailing ASCII OWS before an optional `;` chunk-ext or CRLF.
                        let before_ext = size_raw.split(';').next().unwrap_or("");
                        let size_hex = before_ext.trim_end_matches([' ', '\t']);
                        if size_hex.is_empty() || !size_hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                            return Err(EgressError::Transport(
                                "invalid upstream HTTP chunk size".into(),
                            ));
                        }
                        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| {
                            EgressError::Transport("invalid upstream HTTP chunk size".into())
                        })?;
                        if chunk_len == 0 {
                            self.state = ChunkState::ReadTrailers {
                                line: Vec::new(),
                                total_trailer_bytes: 0,
                            };
                        } else {
                            self.state = ChunkState::ReadData {
                                remaining: chunk_len,
                            };
                        }
                    } else if b == b'\n' {
                        return Err(EgressError::Transport(
                            "malformed chunked size line: bare LF without CR".into(),
                        ));
                    }
                }
                ChunkState::ReadData { remaining } => {
                    let take = (*remaining).min(input.len() - idx);
                    out.extend_from_slice(&input[idx..idx + take]);
                    idx += take;
                    *remaining -= take;
                    if *remaining == 0 {
                        self.state = ChunkState::ExpectChunkCr;
                    }
                }
                ChunkState::ExpectChunkCr => {
                    if input[idx] != b'\r' {
                        return Err(EgressError::Transport(
                            "malformed chunked HTTP body: missing CR after chunk".into(),
                        ));
                    }
                    idx += 1;
                    self.state = ChunkState::ExpectChunkLf;
                }
                ChunkState::ExpectChunkLf => {
                    if input[idx] != b'\n' {
                        return Err(EgressError::Transport(
                            "malformed chunked HTTP body: missing LF after chunk".into(),
                        ));
                    }
                    idx += 1;
                    self.state = ChunkState::ReadSizeLine { line: Vec::new() };
                }
                ChunkState::ReadTrailers {
                    line,
                    total_trailer_bytes,
                } => {
                    *total_trailer_bytes = total_trailer_bytes.saturating_add(1);
                    if *total_trailer_bytes > MAX_CHUNK_TRAILER_BYTES {
                        return Err(EgressError::Transport(
                            "chunked trailers exceeded safe limit".into(),
                        ));
                    }
                    let b = input[idx];
                    idx += 1;
                    if line.last() == Some(&b'\r') && b != b'\n' {
                        return Err(EgressError::Transport(
                            "malformed chunked trailer: bare CR without LF".into(),
                        ));
                    }
                    line.push(b);
                    if line.ends_with(b"\r\n") {
                        if line.len() == 2 {
                            self.state = ChunkState::Done;
                        } else {
                            let trailer_content = &line[..line.len() - 2];
                            let Some(colon) = trailer_content.iter().position(|&c| c == b':')
                            else {
                                return Err(EgressError::Transport(
                                    "malformed chunked trailer line".into(),
                                ));
                            };
                            let name =
                                std::str::from_utf8(&trailer_content[..colon]).map_err(|_| {
                                    EgressError::Transport("malformed chunked trailer line".into())
                                })?;
                            if !is_valid_http_header_name(name) || trailer_content.contains(&0) {
                                return Err(EgressError::Transport(
                                    "malformed chunked trailer line".into(),
                                ));
                            }
                            line.clear();
                        }
                    } else if b == b'\n' {
                        return Err(EgressError::Transport(
                            "malformed chunked trailer: bare LF without CR".into(),
                        ));
                    }
                }
                ChunkState::Done => {
                    return Err(EgressError::Transport(
                        "unexpected trailing bytes after chunked stream terminator".into(),
                    ));
                }
            }
        }
        Ok(out)
    }
}

pub(crate) struct ParsedResponseHead {
    pub(crate) status: u16,
    pub(crate) raw_headers: Vec<(String, Zeroizing<Vec<u8>>)>,
    pub(crate) is_chunked: bool,
    pub(crate) content_length: Option<u64>,
    pub(crate) initial_body: Zeroizing<Vec<u8>>,
    pub(crate) total_wire_read: u64,
}

pub(crate) enum HeadReadFailure {
    BudgetTripped { total_read: u64 },
    Error { err: EgressError, total_read: u64 },
}

pub(crate) fn read_response_head_streaming(
    stream: &mut TransportStream,
    live_cap: u64,
    deadline: Instant,
    in_flight: &mut InFlightBudgetGuard<&BudgetStore>,
) -> Result<ParsedResponseHead, HeadReadFailure> {
    let mut header_buf = Zeroizing::new(Vec::with_capacity(1024));
    let mut scratch = Zeroizing::new([0u8; 4096]);
    let mut total_read: u64 = 0;

    loop {
        if Instant::now() >= deadline {
            scratch.zeroize();
            return Err(HeadReadFailure::Error {
                err: EgressError::Transport("upstream response header read timed out".into()),
                total_read,
            });
        }
        let n = match stream.read(&mut scratch[..]) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                scratch.zeroize();
                return Err(HeadReadFailure::Error {
                    err: EgressError::Transport(e.to_string()),
                    total_read,
                });
            }
        };
        if n == 0 {
            scratch.zeroize();
            return Err(HeadReadFailure::Error {
                err: EgressError::Transport("incomplete HTTP response headers before EOF".into()),
                total_read,
            });
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > live_cap || in_flight.consume(n as u64).is_err() {
            scratch.zeroize();
            return Err(HeadReadFailure::BudgetTripped { total_read });
        }
        header_buf.extend_from_slice(&scratch[..n]);

        let mut hdr_slots = [httparse::EMPTY_HEADER; 256];
        let mut parsed = httparse::Response::new(&mut hdr_slots);
        match parsed.parse(&header_buf) {
            Ok(httparse::Status::Complete(body_offset)) => {
                if body_offset > MAX_RESPONSE_HEADER_BYTES {
                    scratch.zeroize();
                    header_buf.zeroize();
                    return Err(HeadReadFailure::Error {
                        err: EgressError::Transport(
                            "upstream HTTP response headers exceeded safe size limit".into(),
                        ),
                        total_read,
                    });
                }
                let status = parsed.code.unwrap_or(502);
                let is_chunked = match validate_response_encoding_headers(parsed.headers) {
                    Ok(c) => c,
                    Err(err) => {
                        scratch.zeroize();
                        return Err(HeadReadFailure::Error { err, total_read });
                    }
                };
                let content_length = match parse_content_length_strict(parsed.headers) {
                    Ok(cl) => cl,
                    Err(err) => {
                        scratch.zeroize();
                        return Err(HeadReadFailure::Error { err, total_read });
                    }
                };
                let raw_headers = parsed
                    .headers
                    .iter()
                    .map(|h| (h.name.to_string(), Zeroizing::new(h.value.to_vec())))
                    .collect();
                let initial_body = Zeroizing::new(header_buf[body_offset..].to_vec());
                scratch.zeroize();
                header_buf.zeroize();
                return Ok(ParsedResponseHead {
                    status,
                    raw_headers,
                    is_chunked,
                    content_length,
                    initial_body,
                    total_wire_read: total_read,
                });
            }
            Ok(httparse::Status::Partial) => {
                if header_buf.len() > MAX_RESPONSE_HEADER_BYTES {
                    scratch.zeroize();
                    return Err(HeadReadFailure::Error {
                        err: EgressError::Transport(
                            "upstream HTTP response headers exceeded safe size limit".into(),
                        ),
                        total_read,
                    });
                }
            }
            Err(e) => {
                scratch.zeroize();
                return Err(HeadReadFailure::Error {
                    err: EgressError::Transport(format!("HTTP response parse error: {e}")),
                    total_read,
                });
            }
        }
    }
}

pub(crate) fn scrub_headers(
    raw_headers: &[(String, Zeroizing<Vec<u8>>)],
    secrets: &[(String, SecretBytes)],
) -> (Vec<(String, String)>, usize) {
    let mut scrubber = StreamScrubber::from_labeled_secrets(secrets);
    let mut clean = Vec::with_capacity(raw_headers.len());
    for (name, value) in raw_headers {
        let mut scrubbed_name_bytes = scrubber.push(name.as_bytes());
        scrubbed_name_bytes.extend_from_slice(&scrubber.flush());
        let scrubbed_name = String::from_utf8_lossy(&scrubbed_name_bytes).into_owned();
        scrubbed_name_bytes.zeroize();

        let mut scrubbed_val_bytes = scrubber.push(value.as_slice());
        scrubbed_val_bytes.extend_from_slice(&scrubber.flush());
        let scrubbed_val = String::from_utf8_lossy(&scrubbed_val_bytes).into_owned();
        scrubbed_val_bytes.zeroize();

        clean.push((scrubbed_name, scrubbed_val));
    }
    let hits = scrubber.scrubbed_hits();
    (clean, hits)
}

#[allow(clippy::too_many_arguments)]
fn process_sse_wire_body(
    slice: &[u8],
    decoder: &mut Option<IncrementalChunkedDecoder>,
    scrubber: &mut StreamScrubber,
    sse: &mut SseParser,
    collected: &mut Vec<SseEvent>,
    cb: &mut dyn FnMut(&SseEvent),
    scrubbed_bytes_emitted: &mut u64,
    max_scrubbed_bytes: u64,
) -> Result<(), EgressError> {
    if slice.is_empty() {
        return Ok(());
    }
    let decoded_owned: Zeroizing<Vec<u8>>;
    let payload: &[u8] = if let Some(ref mut dec) = decoder {
        decoded_owned = Zeroizing::new(dec.push(slice)?);
        decoded_owned.as_slice()
    } else {
        slice
    };
    if payload.is_empty() {
        return Ok(());
    }
    let scrubbed = scrubber.push(payload);
    if !scrubbed.is_empty() {
        let next = scrubbed_bytes_emitted.saturating_add(scrubbed.len() as u64);
        if next > max_scrubbed_bytes {
            return Err(EgressError::ResponseTooLarge(max_scrubbed_bytes));
        }
        *scrubbed_bytes_emitted = next;
        for ev in sse.try_feed(&scrubbed)? {
            cb(&ev);
            collected.push(ev);
        }
    }
    Ok(())
}

impl EgressClient {
    /// Executes an HTTP/HTTPS Server-Sent Events (SSE) request with live cross-chunk secret
    /// scrubbing BEFORE SSE parsing, invoking `on_event` immediately for every parsed event while
    /// enforcing policy, DNS SSRF pinning, budgets, `max_response_bytes`, and `timeout_ms`.
    pub fn execute_sse(
        &self,
        req: &EgressRequest,
        on_event: &mut dyn FnMut(&SseEvent),
    ) -> Result<SseFetchResult, EgressError> {
        let mut opened = self.open_upstream(req, true)?;
        let mut in_flight = InFlightBudgetGuard::new(
            self.budgets(),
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
                let res = self.record_stream_bytes(
                    &opened.budget_key,
                    opened.host_max_bytes,
                    opened.global_max_bytes,
                    total_read,
                    true,
                    opened.live_cap,
                );
                in_flight.release_all();
                res?;
                return Err(EgressError::ByteBudgetExceeded(opened.live_cap));
            }
            Err(HeadReadFailure::Error { err, total_read }) => {
                if total_read > 0 {
                    let _ = self.record_stream_bytes(
                        &opened.budget_key,
                        opened.host_max_bytes,
                        opened.global_max_bytes,
                        total_read,
                        false,
                        opened.live_cap,
                    );
                }
                in_flight.release_all();
                return Err(err);
            }
        };

        let (clean_headers, header_hits) = scrub_headers(&head.raw_headers, &opened.scrub_secrets);
        let mut body_scrubber = StreamScrubber::from_labeled_secrets(&opened.scrub_secrets);
        let max_scrubbed_bytes = self.max_scrubbed_response_bytes();
        let mut scrubbed_bytes_emitted: u64 = 0;
        let mut parser = SseParser::new();
        let mut events = Vec::new();
        let mut total_read = head.total_wire_read;
        let mut body_wire_read: u64 = head.initial_body.len() as u64;
        let expect_body =
            req.method != NetMethod::Head && !matches!(head.status, 100..=199 | 204 | 304);

        let mut chunk_decoder = if head.is_chunked {
            Some(IncrementalChunkedDecoder::new())
        } else {
            None
        };

        let mut budget_tripped = false;
        if !expect_body {
            if !head.initial_body.is_empty() {
                if total_read > 0 {
                    let _ = self.record_stream_bytes(
                        &opened.budget_key,
                        opened.host_max_bytes,
                        opened.global_max_bytes,
                        total_read,
                        false,
                        opened.live_cap,
                    );
                }
                in_flight.release_all();
                return Err(EgressError::Transport(
                    "unexpected response body on bodyless HTTP response".into(),
                ));
            }
        } else {
            if let Some(cl) = head.content_length {
                if body_wire_read > cl {
                    if total_read > 0 {
                        let _ = self.record_stream_bytes(
                            &opened.budget_key,
                            opened.host_max_bytes,
                            opened.global_max_bytes,
                            total_read,
                            false,
                            opened.live_cap,
                        );
                    }
                    in_flight.release_all();
                    return Err(EgressError::Transport(
                        "unexpected trailing bytes after upstream Content-Length".into(),
                    ));
                }
            }

            if let Err(err) = process_sse_wire_body(
                head.initial_body.as_slice(),
                &mut chunk_decoder,
                &mut body_scrubber,
                &mut parser,
                &mut events,
                &mut *on_event,
                &mut scrubbed_bytes_emitted,
                max_scrubbed_bytes,
            ) {
                if total_read > 0 {
                    let _ = self.record_stream_bytes(
                        &opened.budget_key,
                        opened.host_max_bytes,
                        opened.global_max_bytes,
                        total_read,
                        false,
                        opened.live_cap,
                    );
                }
                in_flight.release_all();
                return Err(err);
            }

            let mut need_more = !chunk_decoder
                .as_ref()
                .is_some_and(IncrementalChunkedDecoder::is_done);
            if let Some(cl) = head.content_length {
                if body_wire_read >= cl {
                    need_more = false;
                }
            }

            let mut scratch = Zeroizing::new([0u8; 4096]);
            while need_more {
                if Instant::now() >= opened.deadline {
                    scratch.zeroize();
                    if total_read > 0 {
                        let _ = self.record_stream_bytes(
                            &opened.budget_key,
                            opened.host_max_bytes,
                            opened.global_max_bytes,
                            total_read,
                            false,
                            opened.live_cap,
                        );
                    }
                    in_flight.release_all();
                    return Err(EgressError::Transport("SSE stream read timed out".into()));
                }
                let n = match opened.stream.read(&mut scratch[..]) {
                    Ok(n) => n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => {
                        scratch.zeroize();
                        if total_read > 0 {
                            let _ = self.record_stream_bytes(
                                &opened.budget_key,
                                opened.host_max_bytes,
                                opened.global_max_bytes,
                                total_read,
                                false,
                                opened.live_cap,
                            );
                        }
                        in_flight.release_all();
                        return Err(EgressError::Transport(e.to_string()));
                    }
                };
                if n == 0 {
                    break;
                }
                total_read = total_read.saturating_add(n as u64);
                if total_read > opened.live_cap || in_flight.consume(n as u64).is_err() {
                    budget_tripped = true;
                    break;
                }

                body_wire_read = body_wire_read.saturating_add(n as u64);
                if let Some(cl) = head.content_length {
                    if body_wire_read > cl {
                        scratch.zeroize();
                        if total_read > 0 {
                            let _ = self.record_stream_bytes(
                                &opened.budget_key,
                                opened.host_max_bytes,
                                opened.global_max_bytes,
                                total_read,
                                false,
                                opened.live_cap,
                            );
                        }
                        in_flight.release_all();
                        return Err(EgressError::Transport(
                            "unexpected trailing bytes after upstream Content-Length".into(),
                        ));
                    }
                }

                if let Err(err) = process_sse_wire_body(
                    &scratch[..n],
                    &mut chunk_decoder,
                    &mut body_scrubber,
                    &mut parser,
                    &mut events,
                    &mut *on_event,
                    &mut scrubbed_bytes_emitted,
                    max_scrubbed_bytes,
                ) {
                    scratch.zeroize();
                    if total_read > 0 {
                        let _ = self.record_stream_bytes(
                            &opened.budget_key,
                            opened.host_max_bytes,
                            opened.global_max_bytes,
                            total_read,
                            false,
                            opened.live_cap,
                        );
                    }
                    in_flight.release_all();
                    return Err(err);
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
        }

        let rec_res = self.record_stream_bytes(
            &opened.budget_key,
            opened.host_max_bytes,
            opened.global_max_bytes,
            total_read,
            budget_tripped,
            opened.live_cap,
        );
        in_flight.release_all();
        rec_res?;

        if expect_body {
            if let Some(ref dec) = chunk_decoder {
                if !dec.is_done() {
                    return Err(EgressError::Transport(
                        "truncated chunked HTTP SSE response body".into(),
                    ));
                }
            }
            if let Some(cl) = head.content_length {
                if body_wire_read < cl {
                    return Err(EgressError::Transport(
                        "truncated upstream HTTP SSE response body before Content-Length".into(),
                    ));
                }
            }
        }

        let (tail, body_hits) = body_scrubber.finish_with_hits();
        if !tail.is_empty() {
            if scrubbed_bytes_emitted.saturating_add(tail.len() as u64) > max_scrubbed_bytes {
                return Err(EgressError::ResponseTooLarge(max_scrubbed_bytes));
            }
            for ev in parser.try_feed(&tail)? {
                on_event(&ev);
                events.push(ev);
            }
        }
        if let Some(ev) = parser.try_finish()? {
            on_event(&ev);
            events.push(ev);
        }

        Ok(SseFetchResult {
            status: head.status,
            headers: clean_headers,
            events,
            bytes_transferred: total_read,
            scrubbed_hits: header_hits.saturating_add(body_hits),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn s4b_m1_stream_scrubber_avoids_quadratic_rescan_with_many_long_secrets_and_tiny_chunks() {
        let mut secrets: Vec<Vec<u8>> = (0..128)
            .map(|i| format!("tok_synthetic_{i:03}_{}", "x".repeat(500)).into_bytes())
            .collect();
        let needle_short = ["ward", "_mid_", "sec_42"].concat();
        let needle_overlap = ["sec_42", "_tail_", "99"].concat();
        secrets.push(needle_short.as_bytes().to_vec());
        secrets.push(needle_overlap.as_bytes().to_vec());

        let mut payload = Vec::new();
        payload.extend_from_slice(b"hdr:");
        payload.resize(payload.len() + 8192, b'a');
        payload.extend_from_slice(needle_short.as_bytes());
        payload.extend_from_slice(b"|");
        payload.extend_from_slice(needle_short.as_bytes());
        payload.extend_from_slice(b"_tail_99");
        payload.resize(payload.len() + 8192, b'b');
        payload.extend_from_slice(&secrets[77]);
        payload.extend_from_slice(b":end");

        let t0 = Instant::now();
        let mut scrubber = StreamScrubber::new(secrets.iter().map(Vec::as_slice));
        let mut out = Vec::new();
        for ch in payload.chunks(4) {
            out.extend_from_slice(&scrubber.push(ch));
        }
        let (tail, hits) = scrubber.finish_with_hits();
        out.extend_from_slice(&tail);
        let elapsed = t0.elapsed();

        let text = String::from_utf8(out).expect("utf8");
        assert!(
            elapsed < Duration::from_secs(2),
            "expected linear-time scrubbing, took {elapsed:?}"
        );
        assert_eq!(hits, 3);
        assert!(!text.contains(&needle_short));
        assert!(!text.contains(&needle_overlap));
        assert!(!text.contains("tok_synthetic_077_"));
        assert!(text.starts_with("hdr:"));
        assert!(text.ends_with(":end"));
    }
}
