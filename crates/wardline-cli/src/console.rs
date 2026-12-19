#![forbid(unsafe_code)]

//! Live Operator Security Console (`wardline console`).
//!
//! Provides both:
//! - A loopback-only hardened HTTP + Server-Sent Events (SSE) Security Operations Center (SOC)
//!   web console with mandatory constant-time Bearer token auth, strict CSRF protection
//!   (`Origin` + `Sec-Fetch-Site`), CSP/frame-ancestors hardening, bounded concurrency, and
//!   real-time BLAKE3 audit WAL tamper detection.
//! - A high-signal ANSI terminal live TUI dashboard (`tui_mode = true`).

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;
use wardline_cert::{CertAuthority, WardCertChain};
use wardline_guard::protocol::{
    compute_request_pop_digest, CertRevokeListPayload, ConsoleSnapshotPayload, GuardRequest,
    GuardResponse,
};
use wardline_guard::send_pipe_request_with_timeout;
use wardline_log::query::event_metadata;
use wardline_log::{
    format_frames_as_cef, format_frames_as_ocsf, format_frames_as_otlp_json,
    format_frames_as_syslog, is_tainted_marker_present, tainted_marker_path, trigger_panic_freeze,
    verify_and_read_log_frames, verify_log_file_tail_window_with_checkpoint,
    write_tainted_marker_only, AuditEvent, AuditFrame, LogError, LogVerifyReport, WalWriter,
};
use wardline_policy::SessionPhase;

const CONSOLE_UI_HTML: &str = include_str!("console_ui.html");

const MAX_CONCURRENT_CONNS: usize = 32;
const EMERGENCY_SLOTS: usize = 4;
const MAX_SSE_CONNS: usize = 8;
const MAX_CONCURRENT_EXPORTS: usize = 2;
const MAX_REQUEST_BYTES: usize = 256 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4096;
const MAX_CHUNKS: usize = 256;
const MAX_CONSOLE_EXPORT_WAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_RECENT_EVENTS: usize = 50;
const MAX_SUBAGENT_ID_CHARS: usize = 128;
const MAX_REVOKE_REASON_CHARS: usize = 512;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
const EMERGENCY_IO_TIMEOUT: Duration = Duration::from_secs(3);
const READ_POLL_SLICE: Duration = Duration::from_millis(250);
const SSE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const CONSOLE_IPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const CONSOLE_IPC_IO_TIMEOUT: Duration = Duration::from_secs(3);
const GUARD_SNAPSHOT_CACHE_TTL: Duration = Duration::from_millis(500);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSIENT_WIN_LOCK_ESCALATE_AFTER: Duration = Duration::from_secs(5);
const WAL_CACHE_RACY_WINDOW: Duration = Duration::from_millis(150);
const WAL_CACHE_RACY_TTL: Duration = Duration::from_millis(60);
const MAX_WAL_CACHE_ENTRIES: usize = 16;

const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
    (
        "Content-Security-Policy",
        "default-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    ),
];

/// Configuration for the Wardline Live Operator Security Console.
#[derive(Debug, Clone)]
pub struct ConsoleConfig {
    pub bind_addr: String,
    pub pipe_name: String,
    pub log_path: PathBuf,
    pub auth_token: Option<String>,
    pub cert_chain: Option<WardCertChain>,
    pub holder_seed: Option<[u8; 32]>,
    pub tui_mode: bool,
    pub refresh_ms: u64,
    pub once: bool,
}

/// Lifecycle handle for a running loopback HTTP/SSE security console server.
pub struct ConsoleHandle {
    bind_addr: SocketAddr,
    auth_token: String,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    active_emergency_conns: Arc<AtomicUsize>,
    join_handle: Option<JoinHandle<()>>,
}

impl ConsoleHandle {
    /// Returns the actual bound loopback socket address.
    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// Returns the active Bearer authentication token required on console API routes.
    pub fn auth_token(&self) -> &str {
        &self.auth_token
    }

    /// Returns the base HTTP URL for the local operator console.
    pub fn url(&self) -> String {
        format!("http://{}", self.bind_addr())
    }

    /// Signals the accept loop and active SSE streams to shut down cleanly.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    fn drain_active_conns(&self) {
        let deadline = Instant::now() + SHUTDOWN_DRAIN_TIMEOUT;
        while (self.active_conns.load(Ordering::Acquire)
            + self.active_emergency_conns.load(Ordering::Acquire))
            > 0
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Blocks until the console server accept loop thread exits and active connections drain.
    pub fn join(mut self) {
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
            self.drain_active_conns();
        }
    }
}

impl Drop for ConsoleHandle {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
            self.drain_active_conns();
        }
    }
}

struct ConsoleRuntime {
    config: ConsoleConfig,
    auth_token: String,
    bound_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    active_sse_conns: Arc<AtomicUsize>,
    active_exports: Arc<AtomicUsize>,
    snapshot_cache: GuardSnapshotCache,
    wal_cache: WalVerifyCache,
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn_slot(counter: &Arc<AtomicUsize>, limit: usize) -> Option<ActiveConnGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= limit {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ActiveConnGuard(Arc::clone(counter))),
            Err(next) => cur = next,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ConsoleWalEvent {
    seq: u64,
    timestamp_unix_ms: u64,
    arch: String,
    event_type: String,
    action: String,
    decision: String,
    session_id: Option<String>,
    rule_id: Option<String>,
    cert_id: Option<String>,
    reason: Option<String>,
    record_hash_hex: String,
    sealed: bool,
}

#[derive(Debug, Clone, Serialize)]
struct WalSummary {
    path: String,
    exists: bool,
    total_frames: u64,
    verified_seals: u64,
    valid: bool,
    frozen: bool,
    merkle_root_hex: String,
    head_hash_hex: String,
    tamper_error: Option<String>,
    recent_events: Vec<ConsoleWalEvent>,
}

#[derive(Debug, Clone, Serialize)]
struct ConsoleApiSnapshot {
    timestamp_unix_ms: u64,
    guard_connected: bool,
    guard_error: Option<String>,
    panic_frozen: bool,
    guard: Option<ConsoleSnapshotPayload>,
    revocations: Option<CertRevokeListPayload>,
    wal: WalSummary,
}

#[derive(Debug, Deserialize)]
struct ApprovalDecideBody {
    ticket_id: Uuid,
    approve: bool,
    #[serde(default)]
    approver: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct EscrowCommitBody {
    #[serde(default)]
    approval_ticket_id: Option<Uuid>,
}

#[derive(Debug, Default, Deserialize)]
struct PanicBody {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SubagentRevokeBody {
    agent_id: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SiemExportFormat {
    Cef,
    Ocsf,
    Otlp,
    Syslog,
}

impl SiemExportFormat {
    fn parse_query(query: Option<&str>) -> std::result::Result<Self, &'static str> {
        let q = query.ok_or(
            "missing required query parameter 'format' (expected cef, ocsf, otlp, or syslog)",
        )?;
        let mut found: Option<String> = None;
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            if k == "format" {
                if found.is_some() {
                    return Err("duplicate 'format' query parameter rejected");
                }
                let decoded = percent_decode_ascii(v)
                    .ok_or("invalid percent-encoding in 'format' query parameter")?;
                found = Some(decoded);
            }
        }
        match found.as_deref() {
            Some("cef") => Ok(Self::Cef),
            Some("ocsf") => Ok(Self::Ocsf),
            Some("otlp") => Ok(Self::Otlp),
            Some("syslog") => Ok(Self::Syslog),
            Some(_) => Err("unsupported export format (expected cef, ocsf, otlp, or syslog)"),
            None => Err(
                "missing required query parameter 'format' (expected cef, ocsf, otlp, or syslog)",
            ),
        }
    }

    const fn content_type(self) -> &'static str {
        match self {
            Self::Cef | Self::Syslog => "text/plain; charset=utf-8",
            Self::Ocsf => "application/x-ndjson; charset=utf-8",
            Self::Otlp => "application/json; charset=utf-8",
        }
    }

    const fn filename(self) -> &'static str {
        match self {
            Self::Cef => "wardline-audit.cef",
            Self::Ocsf => "wardline-audit.ocsf.ndjson",
            Self::Otlp => "wardline-audit.otlp.json",
            Self::Syslog => "wardline-audit.syslog",
        }
    }

    fn format_frames(self, frames: &[AuditFrame]) -> std::result::Result<String, LogError> {
        match self {
            Self::Cef => Ok(format_frames_as_cef(frames)),
            Self::Ocsf => format_frames_as_ocsf(frames),
            Self::Otlp => format_frames_as_otlp_json(frames),
            Self::Syslog => Ok(format_frames_as_syslog(frames)),
        }
    }
}

fn validate_subagent_id(agent_id: &str) -> std::result::Result<(), &'static str> {
    if agent_id.is_empty() {
        return Err("agent_id must not be empty");
    }
    if agent_id.chars().count() > MAX_SUBAGENT_ID_CHARS {
        return Err("agent_id exceeds maximum length of 128 characters");
    }
    if agent_id
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("agent_id must not contain whitespace or control characters");
    }
    Ok(())
}

fn sanitize_optional_reason(raw: Option<String>) -> Option<String> {
    raw.and_then(|s| {
        let cleaned: String = s
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_REVOKE_REASON_CHARS)
            .collect();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn generate_session_token() -> String {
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

fn session_phase_str(phase: SessionPhase) -> &'static str {
    match phase {
        SessionPhase::Setup => "setup",
        SessionPhase::Run => "run",
    }
}

fn is_transient_win_io_error(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(32 | 33))
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

fn is_transient_win_lock_error(err: &LogError) -> bool {
    matches!(err, LogError::Io(io_err) if is_transient_win_io_error(io_err))
}

fn transient_lock_backoff(attempt: u32) -> Duration {
    let base_ms = 5u64.saturating_mul(1u64 << attempt.min(5)).min(100);
    let jitter_ms = u64::from(OsRng.next_u32() % 16);
    Duration::from_millis(base_ms + jitter_ms)
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(unix)]
const fn unix_open_nofollow_nonblock_flags() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        // O_NOFOLLOW (0o100000) | O_NONBLOCK (0o4000) | O_CLOEXEC (0o2000000)
        0o100000 | 0o4000 | 0o2000000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        // O_NOFOLLOW (0o400000) | O_NONBLOCK (0o4000) | O_CLOEXEC (0o2000000)
        0o400000 | 0o4000 | 0o2000000
    }
    #[cfg(target_os = "macos")]
    {
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) | O_CLOEXEC (0x1000000)
        0x0100 | 0x0004 | 0x1000000
    }
    #[cfg(target_os = "freebsd")]
    {
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) | O_CLOEXEC (0x100000)
        0x0100 | 0x0004 | 0x100000
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        0
    }
}

fn verify_and_read_log_with_retry(
    path: &Path,
) -> std::result::Result<(LogVerifyReport, Vec<AuditFrame>), LogError> {
    const MAX_ATTEMPTS: u32 = 6;
    let mut attempt = 0u32;
    loop {
        match verify_and_read_log_frames(path, None) {
            Ok(verified) => return Ok(verified),
            Err(err) if is_transient_win_lock_error(&err) && attempt + 1 < MAX_ATTEMPTS => {
                thread::sleep(transient_lock_backoff(attempt));
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

fn verify_log_tail_with_retry(
    path: &Path,
    expected_seal_pubkey: Option<&[u8; 32]>,
    max_tail: usize,
    expected_checkpoint: Option<(u64, [u8; 32])>,
    shutdown: Option<&AtomicBool>,
) -> std::result::Result<(LogVerifyReport, Vec<AuditFrame>), LogError> {
    const MAX_ATTEMPTS: u32 = 6;
    let mut attempt = 0u32;
    loop {
        match verify_log_file_tail_window_with_checkpoint(
            path,
            expected_seal_pubkey,
            max_tail,
            expected_checkpoint,
        ) {
            Ok(verified) => return Ok(verified),
            Err(err) if is_transient_win_lock_error(&err) && attempt + 1 < MAX_ATTEMPTS => {
                if shutdown.is_some_and(|s| s.load(Ordering::Acquire)) {
                    return Err(err);
                }
                thread::sleep(transient_lock_backoff(attempt));
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

type WalFileStamp = (u64, Option<SystemTime>);
type WalCheckpoint = (u64, [u8; 32]);

struct WalCacheEntry {
    file_len: u64,
    modified: Option<SystemTime>,
    checkpoint: Option<WalCheckpoint>,
    cached_at: Instant,
    racy: bool,
    report: LogVerifyReport,
    frames: Vec<AuditFrame>,
}

struct WalCacheState {
    generation: u64,
    entries: Vec<WalCacheEntry>,
}

struct VerifiedWalTail {
    report: LogVerifyReport,
    frames: Vec<AuditFrame>,
    racy: bool,
}

struct WalVerifyCache {
    verify_lock: Mutex<()>,
    state: Mutex<WalCacheState>,
}

impl WalVerifyCache {
    fn new() -> Self {
        Self {
            verify_lock: Mutex::new(()),
            state: Mutex::new(WalCacheState {
                generation: 0,
                entries: Vec::new(),
            }),
        }
    }

    fn invalidate(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.entries.clear();
        state.generation = state.generation.wrapping_add(1);
    }

    fn lookup(
        &self,
        stamp: WalFileStamp,
        expected_checkpoint: Option<WalCheckpoint>,
    ) -> Option<VerifiedWalTail> {
        stamp.1?;
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in &state.entries {
            if entry.file_len != stamp.0 || entry.modified != stamp.1 {
                continue;
            }
            if entry.checkpoint != expected_checkpoint && expected_checkpoint.is_some() {
                continue;
            }
            if entry.racy && entry.cached_at.elapsed() >= WAL_CACHE_RACY_TTL {
                continue;
            }
            return Some(VerifiedWalTail {
                report: entry.report.clone(),
                frames: entry.frames.clone(),
                racy: entry.racy,
            });
        }
        None
    }

    fn verify_tail(
        &self,
        log_path: &Path,
        stamp: WalFileStamp,
        expected_checkpoint: Option<WalCheckpoint>,
        shutdown: &AtomicBool,
    ) -> std::result::Result<VerifiedWalTail, LogError> {
        if let Some(hit) = self.lookup(stamp, expected_checkpoint) {
            return Ok(hit);
        }

        let _verify_guard = self
            .verify_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(hit) = self.lookup(stamp, expected_checkpoint) {
            return Ok(hit);
        }

        let start_gen = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation;

        let (report, frames) = verify_log_tail_with_retry(
            log_path,
            None,
            MAX_RECENT_EVENTS,
            expected_checkpoint,
            Some(shutdown),
        )?;

        let post_stamp = std::fs::metadata(log_path)
            .ok()
            .map(|m| (m.len(), m.modified().ok()));
        let stable_stamp = post_stamp == Some(stamp) && stamp.1.is_some();
        let racy = match (stable_stamp, stamp.1) {
            (true, Some(mtime)) => SystemTime::now()
                .duration_since(mtime)
                .map_or(true, |age| age < WAL_CACHE_RACY_WINDOW),
            _ => true,
        };

        if report.valid && stable_stamp {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.generation == start_gen {
                state
                    .entries
                    .retain(|e| e.file_len == stamp.0 && e.modified == stamp.1);
                if let Some(existing) = state
                    .entries
                    .iter_mut()
                    .find(|e| e.checkpoint == expected_checkpoint)
                {
                    existing.cached_at = Instant::now();
                    existing.racy = racy;
                    existing.report = report.clone();
                    existing.frames = frames.clone();
                } else {
                    if state.entries.len() >= MAX_WAL_CACHE_ENTRIES {
                        state.entries.remove(0);
                    }
                    state.entries.push(WalCacheEntry {
                        file_len: stamp.0,
                        modified: stamp.1,
                        checkpoint: expected_checkpoint,
                        cached_at: Instant::now(),
                        racy,
                        report: report.clone(),
                        frames: frames.clone(),
                    });
                }
            }
        }

        Ok(VerifiedWalTail {
            report,
            frames,
            racy,
        })
    }
}

#[derive(Debug, Clone)]
struct CachedGuardSnapshot {
    guard_connected: bool,
    guard_error: Option<String>,
    guard: Option<ConsoleSnapshotPayload>,
    revocations: Option<CertRevokeListPayload>,
}

struct SnapshotCacheState {
    entry: Option<(Instant, CachedGuardSnapshot)>,
    generation: u64,
    in_flight: bool,
}

struct GuardSnapshotCache {
    state: Mutex<SnapshotCacheState>,
    cond: Condvar,
}

struct SnapshotInFlightGuard<'a> {
    cache: &'a GuardSnapshotCache,
    armed: bool,
}

impl Drop for SnapshotInFlightGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = self
                .cache
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.in_flight = false;
            self.cache.cond.notify_all();
        }
    }
}

impl GuardSnapshotCache {
    fn new() -> Self {
        Self {
            state: Mutex::new(SnapshotCacheState {
                entry: None,
                generation: 0,
                in_flight: false,
            }),
            cond: Condvar::new(),
        }
    }

    fn invalidate(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.entry = None;
        state.generation = state.generation.wrapping_add(1);
    }

    fn get_or_fetch(&self, cfg: &ConsoleConfig) -> CachedGuardSnapshot {
        let start_gen = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                if let Some((fetched_at, ref cached)) = state.entry {
                    if fetched_at.elapsed() < GUARD_SNAPSHOT_CACHE_TTL {
                        return cached.clone();
                    }
                }
                if state.in_flight {
                    let (guard, _) = self
                        .cond
                        .wait_timeout(state, Duration::from_millis(250))
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state = guard;
                    continue;
                }
                state.in_flight = true;
                break state.generation;
            }
        };

        let mut in_flight_guard = SnapshotInFlightGuard {
            cache: self,
            armed: true,
        };
        let fresh = fetch_guard_snapshot(cfg);

        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.in_flight = false;
            in_flight_guard.armed = false;
            if state.generation == start_gen {
                state.entry = Some((Instant::now(), fresh.clone()));
            }
            self.cond.notify_all();
        }

        fresh
    }
}

fn extract_event_reason(event: &AuditEvent) -> Option<String> {
    match event {
        AuditEvent::ActionOutcome { reason, .. }
        | AuditEvent::PolicyDecision { reason, .. }
        | AuditEvent::PanicFreeze { reason }
        | AuditEvent::ProvenanceViolation { reason, .. }
        | AuditEvent::EscrowRolledBack { reason, .. }
        | AuditEvent::PolicyReloadRejected { reason }
        | AuditEvent::PolicyReloadFailed { reason }
        | AuditEvent::SubagentRevoked { reason, .. }
        | AuditEvent::AnomalyTripped { reason, .. } => Some(reason.clone()),
        AuditEvent::SubagentSpawned {
            label,
            parent_agent_id,
            depth,
            ..
        } => Some(format!(
            "label={label} parent={parent_agent_id} depth={depth}"
        )),
        AuditEvent::EgressRequest {
            method,
            status,
            bytes_transferred,
            ..
        } => Some(format!(
            "{method} status={status} bytes={bytes_transferred}"
        )),
        AuditEvent::SandboxExited {
            exit_code,
            timed_out,
            oom_killed,
            ..
        } => Some(format!(
            "exit={exit_code} timeout={timed_out} oom={oom_killed}"
        )),
        AuditEvent::SessionStarted {
            policy_name,
            distro,
            ..
        } => Some(format!("policy={policy_name} distro={distro}")),
        AuditEvent::ProvenanceRatcheted {
            integrity,
            confidentiality,
            ..
        } => Some(format!(
            "integrity={integrity} confidentiality={confidentiality}"
        )),
        AuditEvent::EscrowCommitted { files_changed, .. } => {
            Some(format!("files_changed={files_changed}"))
        }
        AuditEvent::SessionPhaseChanged {
            from_phase,
            to_phase,
            ..
        } => Some(format!("{from_phase} -> {to_phase}")),
        _ => None,
    }
}

fn frame_to_console_event(frame: &AuditFrame) -> ConsoleWalEvent {
    let (kind, action, decision, session_id) = event_metadata(&frame.event);
    ConsoleWalEvent {
        seq: frame.seq,
        timestamp_unix_ms: frame.timestamp_unix_ms,
        arch: frame.arch.distro_tag().to_string(),
        event_type: kind.to_string(),
        action: action.unwrap_or(kind).to_string(),
        decision: decision.unwrap_or("-").to_string(),
        session_id: session_id.map(ToOwned::to_owned),
        rule_id: frame.event.rule_id().map(ToOwned::to_owned),
        cert_id: frame.event.cert_id().map(ToOwned::to_owned),
        reason: extract_event_reason(&frame.event),
        record_hash_hex: hex::encode(frame.record_hash),
        sealed: frame.seal_signature.is_some(),
    }
}

fn empty_wal_summary(log_path: &Path, tainted: bool) -> WalSummary {
    WalSummary {
        path: log_path.display().to_string(),
        exists: false,
        total_frames: 0,
        verified_seals: 0,
        valid: true,
        frozen: tainted,
        merkle_root_hex: String::new(),
        head_hash_hex: String::new(),
        tamper_error: None,
        recent_events: Vec::new(),
    }
}

fn wal_summary_from_verified(
    log_path: &Path,
    tainted: bool,
    report: &LogVerifyReport,
    tail_frames: &[AuditFrame],
) -> WalSummary {
    let recent_events = tail_frames.iter().map(frame_to_console_event).collect();
    WalSummary {
        path: log_path.display().to_string(),
        exists: true,
        total_frames: report.total_frames,
        verified_seals: report.verified_seals,
        valid: report.valid,
        frozen: report.frozen || tainted,
        merkle_root_hex: report.merkle_root_hex.clone(),
        head_hash_hex: report.head_hash_hex.clone(),
        tamper_error: None,
        recent_events,
    }
}

fn wal_summary_from_error(
    log_path: &Path,
    tainted: bool,
    err_msg: String,
    frozen_hint: bool,
) -> WalSummary {
    WalSummary {
        path: log_path.display().to_string(),
        exists: true,
        total_frames: 0,
        verified_seals: 0,
        valid: false,
        frozen: tainted || frozen_hint,
        merkle_root_hex: String::new(),
        head_hash_hex: String::new(),
        tamper_error: Some(err_msg),
        recent_events: Vec::new(),
    }
}

fn inspect_wal_summary(log_path: &Path) -> WalSummary {
    let tainted = is_tainted_marker_present(log_path);
    if !log_path.exists() {
        return empty_wal_summary(log_path, tainted);
    }

    match verify_log_tail_with_retry(log_path, None, MAX_RECENT_EVENTS, None, None) {
        Ok((report, frames)) => wal_summary_from_verified(log_path, tainted, &report, &frames),
        Err(err) => wal_summary_from_error(
            log_path,
            tainted,
            err.to_string(),
            matches!(err, LogError::PanicFrozen(_)),
        ),
    }
}

fn inspect_wal_summary_cached(rt: &ConsoleRuntime) -> WalSummary {
    let log_path = &rt.config.log_path;
    let tainted = is_tainted_marker_present(log_path);
    match std::fs::metadata(log_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => empty_wal_summary(log_path, tainted),
        Err(err) => wal_summary_from_error(log_path, tainted, err.to_string(), false),
        Ok(meta) => {
            let stamp = (meta.len(), meta.modified().ok());
            match rt
                .wal_cache
                .verify_tail(log_path, stamp, None, &rt.shutdown)
            {
                Ok(VerifiedWalTail { report, frames, .. }) => {
                    wal_summary_from_verified(log_path, tainted, &report, &frames)
                }
                Err(err) => wal_summary_from_error(
                    log_path,
                    tainted,
                    err.to_string(),
                    matches!(err, LogError::PanicFrozen(_)),
                ),
            }
        }
    }
}

enum ExportWalError {
    Oversized(u64),
    Tamper(String),
}

fn open_export_wal_readonly_nofollow(log_path: &Path) -> io::Result<std::fs::File> {
    const MAX_ATTEMPTS: u32 = 6;
    let mut attempt = 0u32;
    loop {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(unix_open_nofollow_nonblock_flags());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        match opts.open(log_path) {
            Ok(file) => return Ok(file),
            Err(err) if is_transient_win_io_error(&err) && attempt + 1 < MAX_ATTEMPTS => {
                thread::sleep(transient_lock_backoff(attempt));
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

fn load_verified_wal_frames_for_export(
    log_path: &Path,
) -> std::result::Result<Vec<AuditFrame>, ExportWalError> {
    let sym_meta = match std::fs::symlink_metadata(log_path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(ExportWalError::Tamper(format!(
                "inspecting audit WAL '{}': {e}",
                log_path.display()
            )))
        }
    };
    if is_symlink_or_reparse(&sym_meta) || !sym_meta.is_file() {
        return Err(ExportWalError::Tamper(format!(
            "refusing SIEM export from symlink, reparse point, or non-regular file '{}'",
            log_path.display()
        )));
    }

    let file = match open_export_wal_readonly_nofollow(log_path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(ExportWalError::Tamper(format!(
                "opening audit WAL '{}': {e}",
                log_path.display()
            )))
        }
    };
    let opened_meta = file.metadata().map_err(|e| {
        ExportWalError::Tamper(format!(
            "inspecting opened audit WAL '{}': {e}",
            log_path.display()
        ))
    })?;
    if is_symlink_or_reparse(&opened_meta) || !opened_meta.is_file() {
        return Err(ExportWalError::Tamper(format!(
            "refusing SIEM export from opened symlink, reparse point, or non-regular file '{}'",
            log_path.display()
        )));
    }
    #[cfg(unix)]
    let opened_id = {
        use std::os::unix::fs::MetadataExt;
        let sym_id = (sym_meta.dev(), sym_meta.ino());
        let open_id = (opened_meta.dev(), opened_meta.ino());
        if sym_id != open_id {
            return Err(ExportWalError::Tamper(format!(
                "audit WAL '{}' changed identity during open (TOCTOU rejected)",
                log_path.display()
            )));
        }
        open_id
    };
    if opened_meta.len() > MAX_CONSOLE_EXPORT_WAL_BYTES {
        return Err(ExportWalError::Oversized(opened_meta.len()));
    }
    drop(file);

    let (report, frames) = verify_and_read_log_with_retry(log_path)
        .map_err(|e| ExportWalError::Tamper(e.to_string()))?;

    let post_meta = std::fs::symlink_metadata(log_path).map_err(|e| {
        ExportWalError::Tamper(format!(
            "re-verifying audit WAL metadata '{}': {e}",
            log_path.display()
        ))
    })?;
    if is_symlink_or_reparse(&post_meta) || !post_meta.is_file() {
        return Err(ExportWalError::Tamper(format!(
            "audit WAL '{}' changed to non-regular target during export",
            log_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (post_meta.dev(), post_meta.ino()) != opened_id {
            return Err(ExportWalError::Tamper(format!(
                "audit WAL '{}' was replaced during export (TOCTOU rejected)",
                log_path.display()
            )));
        }
    }
    if post_meta.len() > MAX_CONSOLE_EXPORT_WAL_BYTES {
        return Err(ExportWalError::Oversized(post_meta.len()));
    }

    if !report.valid {
        return Err(ExportWalError::Tamper(
            "audit WAL verification reported invalid state".to_string(),
        ));
    }
    if frames.len() as u64 != report.total_frames {
        return Err(ExportWalError::Tamper(format!(
            "audit WAL frame count mismatch (report={}, frames={})",
            report.total_frames,
            frames.len()
        )));
    }
    Ok(frames)
}

fn attach_cert_chain(req: &mut GuardRequest, chain: Option<WardCertChain>) {
    match req {
        GuardRequest::ConsoleSnapshot { cert_chain }
        | GuardRequest::CertRevokeList { cert_chain }
        | GuardRequest::ApprovalDecide { cert_chain, .. }
        | GuardRequest::EscrowCommit { cert_chain, .. }
        | GuardRequest::EscrowRollback { cert_chain }
        | GuardRequest::SubagentRevoke { cert_chain, .. } => {
            *cert_chain = chain;
        }
        _ => {}
    }
}

#[cfg(test)]
type MockPipeHandler = Arc<dyn Fn(GuardRequest) -> Result<GuardResponse> + Send + Sync>;

#[cfg(test)]
fn mock_pipe_registry(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, MockPipeHandler>> {
    static REGISTRY: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, MockPipeHandler>>,
    > = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn send_guard_ipc(cfg: &ConsoleConfig, mut req: GuardRequest) -> Result<GuardResponse> {
    attach_cert_chain(&mut req, cfg.cert_chain.clone());
    let wire_req = match (&cfg.cert_chain, cfg.holder_seed) {
        (Some(chain), Some(seed)) => {
            let leaf = chain
                .nodes
                .last()
                .ok_or_else(|| anyhow::anyhow!("operator WardCert chain is empty"))?;
            let digest = compute_request_pop_digest(&req).map_err(|e| anyhow::anyhow!(e))?;
            let authority = CertAuthority::from_seed(seed);
            let proof = authority.sign_request_proof(leaf.claim.cert_id, &digest, unix_now_secs());
            GuardRequest::Authenticated {
                request: Box::new(req),
                cert_proof: proof,
            }
        }
        (None, Some(_)) => {
            bail!("console holder_seed configured without cert_chain");
        }
        _ => req,
    };
    #[cfg(test)]
    {
        let handler = {
            let reg = mock_pipe_registry()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            reg.get(&cfg.pipe_name).cloned()
        };
        if let Some(handler) = handler {
            let encoded = serde_json::to_vec(&wire_req)
                .map_err(|e| anyhow::anyhow!("mock IPC encode error: {e}"))?;
            let decoded: GuardRequest = serde_json::from_slice(&encoded)
                .map_err(|e| anyhow::anyhow!("mock IPC decode error: {e}"))?;
            return handler(decoded);
        }
    }
    send_pipe_request_with_timeout(
        &cfg.pipe_name,
        &wire_req,
        CONSOLE_IPC_CONNECT_TIMEOUT,
        CONSOLE_IPC_IO_TIMEOUT,
    )
    .with_context(|| format!("guard IPC request failed on pipe '{}'", cfg.pipe_name))
}

fn fetch_guard_snapshot(cfg: &ConsoleConfig) -> CachedGuardSnapshot {
    let mut guard_connected = false;
    let mut guard_error: Option<String> = None;
    let mut guard_payload: Option<ConsoleSnapshotPayload> = None;
    let mut revocations_payload: Option<CertRevokeListPayload> = None;

    match send_guard_ipc(cfg, GuardRequest::ConsoleSnapshot { cert_chain: None }) {
        Ok(GuardResponse::Ok { payload }) => {
            match serde_json::from_value::<ConsoleSnapshotPayload>(payload) {
                Ok(parsed) => {
                    guard_connected = true;
                    guard_payload = Some(parsed);
                }
                Err(err) => {
                    guard_error = Some(format!("invalid ConsoleSnapshot payload: {err}"));
                }
            }
        }
        Ok(GuardResponse::Denied { reason, .. }) => {
            guard_error = Some(format!("guard denied ConsoleSnapshot: {reason}"));
        }
        Ok(GuardResponse::Error { code, message }) => {
            guard_error = Some(format!("guard error ({code}): {message}"));
        }
        Ok(GuardResponse::ApprovalRequired { reason, .. }) => {
            guard_error = Some(format!("guard requested approval: {reason}"));
        }
        Err(err) => {
            guard_error = Some(err.to_string());
        }
    }

    if guard_connected {
        if let Ok(GuardResponse::Ok { payload }) =
            send_guard_ipc(cfg, GuardRequest::CertRevokeList { cert_chain: None })
        {
            if let Ok(parsed) = serde_json::from_value::<CertRevokeListPayload>(payload) {
                revocations_payload = Some(parsed);
            }
        }
    }

    CachedGuardSnapshot {
        guard_connected,
        guard_error,
        guard: guard_payload,
        revocations: revocations_payload,
    }
}

fn build_console_api_snapshot(
    guard_snap: CachedGuardSnapshot,
    wal: WalSummary,
) -> ConsoleApiSnapshot {
    let panic_frozen = wal.frozen || guard_snap.guard.as_ref().is_some_and(|g| g.panic_frozen);
    ConsoleApiSnapshot {
        timestamp_unix_ms: unix_now_ms(),
        guard_connected: guard_snap.guard_connected,
        guard_error: guard_snap.guard_error,
        panic_frozen,
        guard: guard_snap.guard,
        revocations: guard_snap.revocations,
        wal,
    }
}

fn collect_console_snapshot(cfg: &ConsoleConfig) -> ConsoleApiSnapshot {
    let wal = inspect_wal_summary(&cfg.log_path);
    build_console_api_snapshot(fetch_guard_snapshot(cfg), wal)
}

fn collect_console_snapshot_cached(rt: &ConsoleRuntime) -> ConsoleApiSnapshot {
    let wal = inspect_wal_summary_cached(rt);
    collect_console_snapshot_with_wal_cached(rt, wal)
}

fn collect_console_snapshot_with_wal_cached(
    rt: &ConsoleRuntime,
    wal: WalSummary,
) -> ConsoleApiSnapshot {
    let guard_snap = rt.snapshot_cache.get_or_fetch(&rt.config);
    build_console_api_snapshot(guard_snap, wal)
}

fn execute_panic_freeze(log_path: &Path, raw_reason: Option<&str>) -> Result<Value> {
    let sanitized: String = raw_reason
        .unwrap_or("operator console panic freeze")
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .take(512)
        .collect();
    let reason = if sanitized.trim().is_empty() {
        "operator console panic freeze".to_string()
    } else {
        sanitized.trim().to_string()
    };
    let ts_ms = unix_now_ms();
    let marker_path = tainted_marker_path(log_path);

    match WalWriter::new(log_path, None, 1)
        .and_then(|writer| trigger_panic_freeze(&writer, ts_ms, &reason))
    {
        Ok(frame) => Ok(json!({
            "status": "ok",
            "panic_frozen": true,
            "already_frozen": false,
            "seq": frame.seq,
            "log_path": log_path.display().to_string(),
            "tainted_marker": marker_path.display().to_string(),
            "reason": reason,
        })),
        Err(LogError::Io(err)) if err.kind() == io::ErrorKind::PermissionDenied => {
            Err(LogError::Io(err)).with_context(|| {
                format!(
                "refusing panic freeze fallback due to permission/symlink/reparse denial on '{}'",
                log_path.display()
            )
            })
        }
        Err(LogError::PanicFrozen(_)) => {
            write_tainted_marker_only(log_path, ts_ms, &reason).with_context(|| {
                format!(
                    "verifying/creating panic freeze marker '{}'",
                    marker_path.display()
                )
            })?;
            Ok(json!({
                "status": "ok",
                "panic_frozen": true,
                "already_frozen": true,
                "seq": Value::Null,
                "log_path": log_path.display().to_string(),
                "tainted_marker": marker_path.display().to_string(),
                "reason": reason,
            }))
        }
        Err(err) => {
            let created =
                write_tainted_marker_only(log_path, ts_ms, &reason).with_context(|| {
                    format!(
                        "creating fallback panic freeze marker '{}'",
                        marker_path.display()
                    )
                })?;
            Ok(json!({
                "status": "ok",
                "panic_frozen": true,
                "already_frozen": !created,
                "seq": Value::Null,
                "log_path": log_path.display().to_string(),
                "tainted_marker": marker_path.display().to_string(),
                "reason": reason,
                "wal_append_error": err.to_string(),
            }))
        }
    }
}

/// Starts the loopback-hardened HTTP + SSE operator console server on a background thread.
///
/// Fails closed if `config.bind_addr` resolves to any non-loopback address, if an explicit
/// `auth_token` is empty/malformed, or if `holder_seed` is provided without `cert_chain`.
pub fn start_console_server(config: ConsoleConfig) -> Result<ConsoleHandle> {
    if config.holder_seed.is_some() && config.cert_chain.is_none() {
        bail!("console holder_seed requires cert_chain");
    }
    if config
        .cert_chain
        .as_ref()
        .is_some_and(|c| c.nodes.is_empty())
    {
        bail!("console cert_chain cannot be empty");
    }

    let resolved_addrs: Vec<SocketAddr> = config
        .bind_addr
        .to_socket_addrs()
        .with_context(|| format!("invalid console bind_addr '{}'", config.bind_addr))?
        .collect();
    if resolved_addrs.is_empty() {
        bail!(
            "console bind_addr '{}' resolved to no socket addresses",
            config.bind_addr
        );
    }
    if let Some(non_loopback) = resolved_addrs.iter().find(|addr| !addr.ip().is_loopback()) {
        bail!(
            "refusing to bind Wardline operator console to non-loopback address '{non_loopback}' (only loopback 127.0.0.1 / ::1 is permitted)"
        );
    }

    let auth_token = match config.auth_token.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("console auth_token cannot be empty");
            }
            if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
                bail!("console auth_token must not contain whitespace or control characters");
            }
            trimmed.to_string()
        }
        None => generate_session_token(),
    };

    let listener = TcpListener::bind(resolved_addrs.as_slice())
        .with_context(|| format!("failed binding console listener on '{}'", config.bind_addr))?;
    let bind_addr = listener
        .local_addr()
        .context("failed querying bound console socket address")?;
    if !bind_addr.ip().is_loopback() {
        bail!("bound console socket '{bind_addr}' is not loopback");
    }
    listener
        .set_nonblocking(true)
        .context("failed configuring nonblocking console listener")?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = Arc::clone(&shutdown);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let active_conns_loop = Arc::clone(&active_conns);
    let active_emergency_conns = Arc::new(AtomicUsize::new(0));
    let active_emergency_conns_loop = Arc::clone(&active_emergency_conns);
    let active_sse_conns = Arc::new(AtomicUsize::new(0));
    let active_exports = Arc::new(AtomicUsize::new(0));
    let runtime = Arc::new(ConsoleRuntime {
        config,
        auth_token: auth_token.clone(),
        bound_addr: bind_addr,
        shutdown: Arc::clone(&shutdown),
        active_sse_conns,
        active_exports,
        snapshot_cache: GuardSnapshotCache::new(),
        wal_cache: WalVerifyCache::new(),
    });
    let busy_503_wire = build_preformatted_503_response("too many concurrent console connections");

    let join_handle = thread::Builder::new()
        .name("wardline-console-http".to_string())
        .spawn(move || {
            while !shutdown_loop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut tcp, _peer)) => {
                        let slot = try_acquire_conn_slot(&active_conns_loop, MAX_CONCURRENT_CONNS)
                            .map(|guard| (guard, false))
                            .or_else(|| {
                                try_acquire_conn_slot(&active_emergency_conns_loop, EMERGENCY_SLOTS)
                                    .map(|guard| (guard, true))
                            });
                        let Some((guard, emergency_only)) = slot else {
                            let _ = tcp.set_nonblocking(true);
                            let _ = tcp.write(&busy_503_wire);
                            drop(tcp);
                            continue;
                        };
                        let rt = Arc::clone(&runtime);
                        let _ = thread::Builder::new()
                            .name("wardline-console-conn".to_string())
                            .spawn(move || {
                                let _conn_guard = guard;
                                handle_tcp_connection(tcp, &rt, emergency_only);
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
        .context("failed spawning console server thread")?;

    Ok(ConsoleHandle {
        bind_addr,
        auth_token,
        shutdown,
        active_conns,
        active_emergency_conns,
        join_handle: Some(join_handle),
    })
}

/// Runs the Wardline Live Operator Security Console in either ANSI TUI mode or HTTP/SSE web mode.
pub fn run_console(config: ConsoleConfig) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    if !config.once {
        let _ = wardline_guard::install_shutdown_handler(Arc::clone(&stop));
    }

    if config.tui_mode {
        let interval = Duration::from_millis(config.refresh_ms.max(100));
        if config.once {
            let frame = render_tui_frame(&config);
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{frame}")?;
            stdout.flush()?;
            return Ok(());
        }
        let mut stdout = io::stdout().lock();
        while !stop.load(Ordering::Acquire) && !wardline_guard::shutdown_signal_received() {
            let frame = render_tui_frame(&config);
            writeln!(stdout, "\x1b[2J\x1b[H{frame}")?;
            stdout.flush()?;
            let step_deadline = Instant::now() + interval;
            while Instant::now() < step_deadline
                && !stop.load(Ordering::Acquire)
                && !wardline_guard::shutdown_signal_received()
            {
                thread::sleep(Duration::from_millis(50));
            }
        }
        return Ok(());
    }

    let once = config.once;
    let pipe_name = config.pipe_name.clone();
    let log_path = config.log_path.clone();
    let handle = start_console_server(config)?;
    let url = handle.url();
    let token = handle.auth_token().to_string();
    {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "Wardline Live Operator Security Console")?;
        writeln!(stdout, "  URL:           {url}")?;
        writeln!(stdout, "  Auto-Auth URL: {url}/#token={token}")?;
        writeln!(stdout, "  Auth Token:    {token}")?;
        writeln!(stdout, "  Guard Pipe:    {pipe_name}")?;
        writeln!(stdout, "  Audit WAL:     {}", log_path.display())?;
        stdout.flush()?;
    }

    if once {
        handle.shutdown();
        handle.join();
        return Ok(());
    }

    while !stop.load(Ordering::Acquire) && !wardline_guard::shutdown_signal_received() {
        thread::sleep(Duration::from_millis(50));
    }
    handle.shutdown();
    handle.join();
    Ok(())
}

/// Renders a single ANSI terminal dashboard frame summarizing guard, escrow, approval, and WAL state.
pub fn render_tui_frame(config: &ConsoleConfig) -> String {
    let snap = collect_console_snapshot(config);
    let mut out = String::with_capacity(2048);

    const RESET: &str = "\x1b[0m";
    const BOLD: &str = "\x1b[1m";
    const DIM: &str = "\x1b[2m";
    const RED: &str = "\x1b[31m";
    const GREEN: &str = "\x1b[32m";
    const YELLOW: &str = "\x1b[33m";
    const CYAN: &str = "\x1b[36m";
    const MAGENTA: &str = "\x1b[35m";

    let guard_badge = if snap.guard_connected {
        format!("{GREEN}{BOLD}CONNECTED{RESET}")
    } else {
        format!("{YELLOW}{BOLD}OFFLINE (WAL-ONLY){RESET}")
    };
    let freeze_badge = if snap.panic_frozen {
        format!("{RED}{BOLD}*** PANIC FROZEN (.tainted ACTIVE) ***{RESET}")
    } else {
        format!("{GREEN}ACTIVE{RESET}")
    };

    out.push_str(&format!(
        "{CYAN}{BOLD}================================================================================{RESET}\n"
    ));
    out.push_str(&format!(
        "{BOLD}WARDLINE LIVE OPERATOR SECURITY CONSOLE{RESET}   ts={}ms\n",
        snap.timestamp_unix_ms
    ));
    out.push_str(&format!("Guard: {guard_badge}   State: {freeze_badge}\n"));
    out.push_str(&format!(
        "{CYAN}--------------------------------------------------------------------------------{RESET}\n"
    ));

    if let Some(ref g) = snap.guard {
        let phase_str = session_phase_str(g.session_phase);
        let phase_col = match g.session_phase {
            SessionPhase::Setup => YELLOW,
            SessionPhase::Run => GREEN,
        };
        let integ_str = g.provenance.integrity.as_str();
        let integ_col = if integ_str == "untrusted" { RED } else { GREEN };
        let conf_str = g.provenance.confidentiality.as_str();
        let policy_name_clean = sanitize_terminal_text(&g.policy_name);
        let distro_clean = sanitize_terminal_text(&g.distro);
        out.push_str(&format!(
            "Policy: {BOLD}{policy_name_clean}{RESET} ({distro_clean})   Phase: {phase_col}{BOLD}{phase_str}{RESET}\n"
        ));
        out.push_str(&format!(
            "Provenance: integrity={integ_col}{BOLD}{integ_str}{RESET} confidentiality={MAGENTA}{conf_str}{RESET} handles={}\n",
            g.active_handles
        ));
        out.push_str(&format!(
            "Revocations: certs={} prefixes={}\n",
            g.revoked_cert_count, g.revoked_prefix_count
        ));
    } else {
        let pipe_clean = sanitize_terminal_text(&config.pipe_name);
        out.push_str(&format!(
            "Policy: {DIM}offline{RESET}   Pipe: {DIM}{pipe_clean}{RESET}\n"
        ));
        if let Some(ref err) = snap.guard_error {
            let err_clean = sanitize_terminal_text(err);
            out.push_str(&format!("Guard Status: {YELLOW}{err_clean}{RESET}\n"));
        }
    }

    let wal_status = if snap.wal.valid {
        if snap.wal.exists {
            format!("{GREEN}{BOLD}VERIFIED{RESET}")
        } else {
            format!("{YELLOW}EMPTY (not created){RESET}")
        }
    } else {
        format!("{RED}{BOLD}TAMPER DETECTED{RESET}")
    };
    let merkle_clean = sanitize_terminal_text(&snap.wal.merkle_root_hex);
    let merkle_short = truncate_str(&merkle_clean, 24);
    out.push_str(&format!(
        "Audit WAL: {wal_status}   frames={} seals={} merkle={merkle_short}\n",
        snap.wal.total_frames, snap.wal.verified_seals
    ));
    if let Some(ref err) = snap.wal.tamper_error {
        let err_clean = sanitize_terminal_text(err);
        out.push_str(&format!(
            "{RED}{BOLD}WAL TAMPER ERROR: {err_clean}{RESET}\n"
        ));
    }

    out.push_str(&format!(
        "{CYAN}--- Behavioral Anomaly Guard ---------------------------------------------------{RESET}\n"
    ));
    if let Some(ref g) = snap.guard {
        if let Some(ref bs) = g.behavioral_status {
            let status_badge = if bs.tripped {
                format!("{RED}{BOLD}TRIPPED{RESET}")
            } else {
                format!("{GREEN}{BOLD}ARMED{RESET}")
            };
            let action_str = match bs.action {
                Some(action) => action.to_string(),
                None => "-".to_string(),
            };
            let cooldown_str = match bs.cooldown_until_unix_s {
                Some(ts) => ts.to_string(),
                None => "-".to_string(),
            };
            out.push_str(&format!(
                "  Status: {status_badge}   denies={}   scrub_hits={}   action={action_str}   cooldown_until={cooldown_str}\n",
                bs.recent_denies, bs.recent_scrub_hits
            ));
            if let Some(ref reason) = bs.reason {
                let reason_clean = sanitize_terminal_text(&reason.to_string());
                out.push_str(&format!("  Trip Reason: {RED}{reason_clean}{RESET}\n"));
            }
        } else {
            out.push_str(&format!(
                "  Status: {DIM}UNARMED{RESET} (not enabled in policy)\n"
            ));
        }
    } else {
        out.push_str("  (guard offline)\n");
    }

    out.push_str(&format!(
        "{CYAN}--- Subagent Hierarchy Tree ----------------------------------------------------{RESET}\n"
    ));
    if let Some(ref g) = snap.guard {
        if g.subagents.is_empty() {
            out.push_str("  (no delegated subagents)\n");
        } else {
            let active_count = g
                .subagents
                .iter()
                .filter(|s| s.active && !s.revoked)
                .count();
            let revoked_count = g.subagents.iter().filter(|s| s.revoked).count();
            out.push_str(&format!(
                "  Total: {} (active={GREEN}{active_count}{RESET} revoked={RED}{revoked_count}{RESET})\n",
                g.subagents.len()
            ));
            for sub in &g.subagents {
                let depth_clamped = usize::try_from(sub.depth.min(8)).unwrap_or(0);
                let indent = "  ".repeat(depth_clamped);
                let branch = if depth_clamped > 0 { "|- " } else { "" };
                let label_clean = sanitize_terminal_text(&sub.label);
                let id_clean = sanitize_terminal_text(&sub.agent_id);
                let label_display = truncate_str(&label_clean, 28);
                let id_display = truncate_str(&id_clean, 24);
                let quota = match sub.max_actions {
                    Some(max) => format!("{}/{max}", sub.actions_used),
                    None => format!("{}/inf", sub.actions_used),
                };
                let sub_integ = sub.provenance.integrity.as_str();
                let sub_conf = sub.provenance.confidentiality.as_str();
                let sub_integ_col = if sub_integ == "untrusted" { RED } else { GREEN };
                let state_tag = if sub.revoked {
                    format!("{RED}{BOLD}[REVOKED]{RESET}")
                } else if sub.active {
                    format!("{GREEN}[ACTIVE]{RESET}")
                } else {
                    format!("{DIM}[INACTIVE]{RESET}")
                };
                let escrow_tag = if sub.escrow_active {
                    " escrow=active"
                } else if sub.isolated_escrow {
                    " escrow=isolated"
                } else {
                    ""
                };
                let reason_suffix = if sub.revoked {
                    match sub.revoke_reason.as_deref() {
                        Some(raw) => {
                            let clean = sanitize_terminal_text(raw);
                            if clean.is_empty() {
                                String::new()
                            } else {
                                format!(" reason={}", truncate_str(&clean, 32))
                            }
                        }
                        None => String::new(),
                    }
                } else {
                    String::new()
                };
                out.push_str(&format!(
                    "  {indent}{branch}{BOLD}{label_display}{RESET} ({CYAN}{id_display}{RESET}) {state_tag} quota={quota} prov={sub_integ_col}{sub_integ}{RESET}/{MAGENTA}{sub_conf}{RESET} handles={}{escrow_tag}{reason_suffix}\n",
                    sub.active_handles
                ));
            }
        }
    } else {
        out.push_str("  (guard offline)\n");
    }

    out.push_str(&format!(
        "{CYAN}--- PE-OCH Workspace Escrow ----------------------------------------------------{RESET}\n"
    ));
    if let Some(ref g) = snap.guard {
        if g.escrow_active {
            let tx_clean = sanitize_terminal_text(g.escrow_tx_id.as_deref().unwrap_or("-"));
            let tx = if tx_clean.is_empty() {
                "-"
            } else {
                tx_clean.as_str()
            };
            if let Some(ref diff) = g.escrow_diff {
                let digest_clean = sanitize_terminal_text(&diff.diff_digest_hex);
                out.push_str(&format!(
                    "Active TX: {MAGENTA}{tx}{RESET}   +{} added / ~{} modified / -{} deleted   digest={}\n",
                    diff.added.len(),
                    diff.modified.len(),
                    diff.deleted.len(),
                    truncate_str(&digest_clean, 16)
                ));
                let mut shown = 0usize;
                for entry in &diff.added {
                    if shown >= 8 {
                        break;
                    }
                    let rel_clean = sanitize_terminal_text(&entry.rel_path);
                    out.push_str(&format!(
                        "  {GREEN}+ {rel_clean} ({} B){RESET}\n",
                        entry.size_bytes
                    ));
                    shown += 1;
                }
                for entry in &diff.modified {
                    if shown >= 8 {
                        break;
                    }
                    let rel_clean = sanitize_terminal_text(&entry.rel_path);
                    out.push_str(&format!(
                        "  {YELLOW}~ {rel_clean} ({} B){RESET}\n",
                        entry.size_bytes
                    ));
                    shown += 1;
                }
                for entry in &diff.deleted {
                    if shown >= 8 {
                        break;
                    }
                    let rel_clean = sanitize_terminal_text(&entry.rel_path);
                    out.push_str(&format!(
                        "  {RED}- {rel_clean} ({} B){RESET}\n",
                        entry.size_bytes
                    ));
                    shown += 1;
                }
            } else {
                out.push_str(&format!(
                    "Active TX: {MAGENTA}{tx}{RESET} (diff unavailable)\n"
                ));
            }
        } else {
            out.push_str("  (no active escrow transaction)\n");
        }
    } else {
        out.push_str("  (guard offline)\n");
    }

    out.push_str(&format!(
        "{CYAN}--- Pending HITL Approvals -----------------------------------------------------{RESET}\n"
    ));
    if let Some(ref g) = snap.guard {
        if g.pending_approvals.is_empty() {
            out.push_str("  (none)\n");
        } else {
            out.push_str(&format!(
                "  {BOLD}{:<36}  {:<24}  {:<16}  {:<10}{RESET}\n",
                "TICKET ID", "SCOPE", "DIGEST", "EXPIRES"
            ));
            for t in &g.pending_approvals {
                let scope_clean = sanitize_terminal_text(&t.scope_key);
                let digest_clean = sanitize_terminal_text(&t.action_digest_hex);
                out.push_str(&format!(
                    "  {:<36}  {:<24}  {:<16}  {}\n",
                    t.ticket_id,
                    truncate_str(&scope_clean, 24),
                    truncate_str(&digest_clean, 16),
                    t.expires_unix_s
                ));
            }
        }
    } else {
        out.push_str("  (guard offline)\n");
    }

    out.push_str(&format!(
        "{CYAN}--- Last 10 Audit WAL Events ---------------------------------------------------{RESET}\n"
    ));
    if snap.wal.recent_events.is_empty() {
        out.push_str("  (no verified audit frames)\n");
    } else {
        out.push_str(&format!(
            "  {BOLD}{:<5}  {:<22}  {:<26}  {:<16}  {:<18}{RESET}\n",
            "SEQ", "TYPE", "ACTION", "DECISION", "RULE"
        ));
        let tail_start = snap.wal.recent_events.len().saturating_sub(10);
        for ev in snap.wal.recent_events[tail_start..].iter().rev() {
            let type_clean = sanitize_terminal_text(&ev.event_type);
            let action_clean = sanitize_terminal_text(&ev.action);
            let decision_clean = sanitize_terminal_text(&ev.decision);
            let rule_clean = sanitize_terminal_text(ev.rule_id.as_deref().unwrap_or("-"));
            let rule_display = if rule_clean.is_empty() {
                "-"
            } else {
                rule_clean.as_str()
            };
            let dec_color = match decision_clean.as_str() {
                "allow" | "commit" | "approved" | "mint" => GREEN,
                "deny" | "denied" | "freeze" | "error" => RED,
                "require_approval" | "pending" | "untrusted" => YELLOW,
                _ => CYAN,
            };
            out.push_str(&format!(
                "  {:<5}  {:<22}  {:<26}  {dec_color}{:<16}{RESET}  {rule_display}\n",
                ev.seq,
                truncate_str(&type_clean, 22),
                truncate_str(&action_clean, 26),
                truncate_str(&decision_clean, 16)
            ));
        }
    }

    out.push_str(&format!(
        "{CYAN}{BOLD}================================================================================{RESET}"
    ));
    out
}

fn sanitize_terminal_text(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.is_empty() {
        return "-".to_string();
    }
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else if max_chars <= 3 {
        s.chars().take(max_chars).collect()
    } else {
        let mut out: String = s.chars().take(max_chars - 3).collect();
        out.push_str("...");
        out
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    query: Option<String>,
    http_version: u8,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug)]
enum HttpReadError {
    Eof,
    RequestTimeout,
    BadRequest(String),
    HeadersTooLarge,
    PayloadTooLarge,
    Shutdown,
    Io,
}

trait DeadlineRead: Read {
    fn set_read_deadline_timeout(&mut self, timeout: Duration) -> io::Result<()>;
}

impl DeadlineRead for TcpStream {
    fn set_read_deadline_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }
}

fn remaining_until(deadline: Instant) -> std::result::Result<Duration, HttpReadError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(HttpReadError::RequestTimeout);
    }
    let rem = deadline.saturating_duration_since(now);
    if rem.is_zero() {
        return Err(HttpReadError::RequestTimeout);
    }
    Ok(rem)
}

fn read_with_deadline<R: DeadlineRead>(
    stream: &mut R,
    dst: &mut [u8],
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::result::Result<usize, HttpReadError> {
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Err(HttpReadError::Shutdown);
        }
        let remaining = remaining_until(deadline)?;
        let slice = remaining.min(READ_POLL_SLICE);
        let _ = stream.set_read_deadline_timeout(slice);
        match stream.read(dst) {
            Ok(n) => return Ok(n),
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                if shutdown.load(Ordering::Acquire) {
                    return Err(HttpReadError::Shutdown);
                }
                if Instant::now() >= deadline {
                    return Err(HttpReadError::RequestTimeout);
                }
                continue;
            }
            Err(_) => return Err(HttpReadError::Io),
        }
    }
}

fn find_header_end_from(buf: &[u8], scan_from: usize) -> Option<usize> {
    let start = scan_from.min(buf.len());
    buf[start..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|rel| start + rel + 4)
}

fn read_chunk_line<R: DeadlineRead>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    pos: &mut usize,
    total_wire_bytes: &mut usize,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::result::Result<String, HttpReadError> {
    let mut scan_from = *pos;
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Err(HttpReadError::Shutdown);
        }
        let _ = remaining_until(deadline)?;
        let search_limit = buf.len().min(pos.saturating_add(MAX_CHUNK_LINE_BYTES + 2));
        let start = scan_from.max(*pos).min(search_limit);
        if let Some(rel_from_start) = buf[start..search_limit]
            .windows(2)
            .position(|w| w == b"\r\n")
        {
            let crlf_abs = start + rel_from_start;
            let rel = crlf_abs - *pos;
            if rel > MAX_CHUNK_LINE_BYTES {
                return Err(HttpReadError::BadRequest(
                    "chunk header line too long".into(),
                ));
            }
            let line_bytes = &buf[*pos..*pos + rel];
            if line_bytes.iter().any(|&b| b == b'\r' || b == b'\n') {
                return Err(HttpReadError::BadRequest(
                    "bare CR or LF in chunk header rejected".into(),
                ));
            }
            let line = std::str::from_utf8(line_bytes)
                .map_err(|_| HttpReadError::BadRequest("invalid UTF-8 in chunk header".into()))?
                .to_string();
            *pos += rel + 2;
            if *pos >= 8192 {
                buf.drain(..*pos);
                *pos = 0;
            }
            return Ok(line);
        }
        if buf.len().saturating_sub(*pos) >= MAX_CHUNK_LINE_BYTES + 2 {
            return Err(HttpReadError::BadRequest(
                "chunk header line too long".into(),
            ));
        }
        scan_from = search_limit.saturating_sub(1).max(*pos);
        if *total_wire_bytes >= MAX_REQUEST_BYTES {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let mut tmp = [0u8; 4096];
        let remaining_wire = MAX_REQUEST_BYTES - *total_wire_bytes;
        let to_read = tmp.len().min(remaining_wire);
        let n = read_with_deadline(stream, &mut tmp[..to_read], deadline, shutdown)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest(
                "unexpected EOF in chunked body".into(),
            ));
        }
        *total_wire_bytes = total_wire_bytes
            .checked_add(n)
            .ok_or(HttpReadError::PayloadTooLarge)?;
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn read_exact_buffered<R: DeadlineRead>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    pos: &mut usize,
    needed: usize,
    total_wire_bytes: &mut usize,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::result::Result<Vec<u8>, HttpReadError> {
    while buf.len().saturating_sub(*pos) < needed {
        if shutdown.load(Ordering::Acquire) {
            return Err(HttpReadError::Shutdown);
        }
        let remaining_needed = needed - buf.len().saturating_sub(*pos);
        if total_wire_bytes
            .checked_add(remaining_needed)
            .is_none_or(|t| t > MAX_REQUEST_BYTES)
        {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let mut tmp = [0u8; 8192];
        let to_read = remaining_needed.min(tmp.len());
        let n = read_with_deadline(stream, &mut tmp[..to_read], deadline, shutdown)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest(
                "unexpected EOF while reading chunk payload".into(),
            ));
        }
        *total_wire_bytes = total_wire_bytes
            .checked_add(n)
            .ok_or(HttpReadError::PayloadTooLarge)?;
        buf.extend_from_slice(&tmp[..n]);
    }
    let _ = remaining_until(deadline)?;
    let out = buf[*pos..*pos + needed].to_vec();
    *pos += needed;
    if *pos >= 8192 {
        buf.drain(..*pos);
        *pos = 0;
    }
    Ok(out)
}

fn read_chunked_body<R: DeadlineRead>(
    stream: &mut R,
    initial: &[u8],
    header_wire_bytes: usize,
    max_body_bytes: usize,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::result::Result<Vec<u8>, HttpReadError> {
    let mut total_wire_bytes = header_wire_bytes
        .checked_add(initial.len())
        .ok_or(HttpReadError::PayloadTooLarge)?;
    if total_wire_bytes > MAX_REQUEST_BYTES {
        return Err(HttpReadError::PayloadTooLarge);
    }

    let mut buf = initial.to_vec();
    let mut pos = 0usize;
    let mut body = Vec::new();
    let mut chunk_count: usize = 0;

    loop {
        let size_line = read_chunk_line(
            stream,
            &mut buf,
            &mut pos,
            &mut total_wire_bytes,
            deadline,
            shutdown,
        )?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpReadError::BadRequest("invalid chunk size".into()));
        }
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpReadError::BadRequest("chunk size overflow".into()))?;
        if chunk_size == 0 {
            for _ in 0..32 {
                let trailer = read_chunk_line(
                    stream,
                    &mut buf,
                    &mut pos,
                    &mut total_wire_bytes,
                    deadline,
                    shutdown,
                )?;
                if trailer.is_empty() {
                    return Ok(body);
                }
            }
            return Err(HttpReadError::BadRequest("too many chunk trailers".into()));
        }
        chunk_count += 1;
        if chunk_count > MAX_CHUNKS {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let next_len = body
            .len()
            .checked_add(chunk_size)
            .ok_or(HttpReadError::PayloadTooLarge)?;
        if next_len > max_body_bytes {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let chunk = read_exact_buffered(
            stream,
            &mut buf,
            &mut pos,
            chunk_size,
            &mut total_wire_bytes,
            deadline,
            shutdown,
        )?;
        let crlf = read_exact_buffered(
            stream,
            &mut buf,
            &mut pos,
            2,
            &mut total_wire_bytes,
            deadline,
            shutdown,
        )?;
        if crlf != b"\r\n" {
            return Err(HttpReadError::BadRequest(
                "missing CRLF after chunk payload".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
}

#[cfg(test)]
fn read_http_request<R: DeadlineRead>(
    stream: &mut R,
    deadline: Instant,
) -> std::result::Result<ParsedHttpRequest, HttpReadError> {
    let shutdown = AtomicBool::new(false);
    read_http_request_with_shutdown(stream, deadline, &shutdown)
}

fn read_http_request_with_shutdown<R: DeadlineRead>(
    stream: &mut R,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::result::Result<ParsedHttpRequest, HttpReadError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut scan_from = 0usize;

    let header_end = loop {
        if let Some(end) = find_header_end_from(&buf, scan_from) {
            break end;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(HttpReadError::HeadersTooLarge);
        }
        scan_from = buf.len().saturating_sub(3);
        let remaining = MAX_HEADER_BYTES - buf.len();
        let to_read = remaining.min(tmp.len());
        let n = read_with_deadline(stream, &mut tmp[..to_read], deadline, shutdown)?;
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

    let http_version = parsed.version.unwrap_or(1);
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
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (raw_target.to_string(), None),
    };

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

    let max_body_bytes = MAX_REQUEST_BYTES.saturating_sub(parsed_end);
    let initial_body = &buf[parsed_end..];
    let body = if let Some(te) = transfer_encoding {
        if !te.eq_ignore_ascii_case("chunked") {
            return Err(HttpReadError::BadRequest(format!(
                "unsupported Transfer-Encoding '{te}'"
            )));
        }
        read_chunked_body(
            stream,
            initial_body,
            parsed_end,
            max_body_bytes,
            deadline,
            shutdown,
        )?
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let mut body = Vec::with_capacity(len.min(64 * 1024));
        let take = initial_body.len().min(len);
        body.extend_from_slice(&initial_body[..take]);
        while body.len() < len {
            let mut chunk = [0u8; 8192];
            let want = (len - body.len()).min(chunk.len());
            let n = read_with_deadline(stream, &mut chunk[..want], deadline, shutdown)?;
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
        query,
        http_version,
        headers,
        body,
    })
}

fn find_unique_header<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> std::result::Result<Option<&'a str>, String> {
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

fn is_loopback_host(host: &str, bound_ip: IpAddr) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match bound_ip {
        IpAddr::V4(v4) => host.parse::<Ipv4Addr>().ok() == Some(v4),
        IpAddr::V6(v6) => {
            host.strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<Ipv6Addr>().ok())
                == Some(v6)
        }
    }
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

fn is_valid_loopback_origin(origin_raw: &str, bound_addr: SocketAddr) -> bool {
    let Some((scheme, host, port)) = parse_origin(origin_raw) else {
        return false;
    };
    scheme == "http"
        && is_loopback_host(&host, bound_addr.ip())
        && port.unwrap_or(80) == bound_addr.port()
}

fn check_host_header(
    headers: &[(String, String)],
    http_version: u8,
    bound_addr: SocketAddr,
) -> std::result::Result<(), (u16, &'static str, String)> {
    let host_opt = find_unique_header(headers, "host").map_err(|msg| (400, "Bad Request", msg))?;
    let Some(host_val) = host_opt else {
        if http_version >= 1 {
            return Err((
                400,
                "Bad Request",
                "missing required Host header on HTTP/1.1 request".into(),
            ));
        }
        return Ok(());
    };
    let trimmed = host_val.trim();
    if trimmed.is_empty() || trimmed.contains(['/', '@', '\\', ' ']) {
        return Err((403, "Forbidden", "invalid Host header".into()));
    }
    let (host_only, port_opt) = if let Some(after) = trimmed.strip_prefix('[') {
        let Some((v6, tail)) = after.split_once(']') else {
            return Err((403, "Forbidden", "invalid IPv6 Host header".into()));
        };
        let port = if tail.is_empty() {
            None
        } else {
            let Some(p) = tail.strip_prefix(':') else {
                return Err((403, "Forbidden", "invalid IPv6 Host port".into()));
            };
            let parsed = p
                .parse::<u16>()
                .map_err(|_| (403, "Forbidden", "invalid Host port".into()))?;
            Some(parsed)
        };
        let ip: Ipv6Addr = v6
            .parse()
            .map_err(|_| (403, "Forbidden", "invalid IPv6 Host address".into()))?;
        (format!("[{ip}]"), port)
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        let parsed = p
            .parse::<u16>()
            .map_err(|_| (403, "Forbidden", "invalid Host port".into()))?;
        (h.to_ascii_lowercase(), Some(parsed))
    } else {
        (trimmed.to_ascii_lowercase(), None)
    };

    if !is_loopback_host(&host_only, bound_addr.ip()) {
        return Err((403, "Forbidden", "non-loopback Host header rejected".into()));
    }
    if port_opt.unwrap_or(80) != bound_addr.port() {
        return Err((
            403,
            "Forbidden",
            "Host header port mismatch rejected".into(),
        ));
    }
    Ok(())
}

/// Validates any present `Origin` and `Sec-Fetch-Site` headers against loopback / same-origin rules.
fn check_present_csrf_headers(
    headers: &[(String, String)],
    bound_addr: SocketAddr,
) -> std::result::Result<bool, String> {
    if let Some(sfs) = find_unique_header(headers, "sec-fetch-site")? {
        if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
            return Err(format!("Sec-Fetch-Site '{sfs}' rejected"));
        }
    }
    match find_unique_header(headers, "origin")? {
        Some(origin) => {
            if !is_valid_loopback_origin(origin, bound_addr) {
                return Err("non-loopback or cross-origin Origin header rejected".into());
            }
            Ok(true)
        }
        None => Ok(false),
    }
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

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_ascii(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn write_http_response_with_headers<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut header_bytes = Vec::with_capacity(512);
    write!(header_bytes, "HTTP/1.1 {status} {reason}\r\n")?;
    write!(header_bytes, "Content-Type: {content_type}\r\n")?;
    for (k, v) in extra_headers {
        write!(header_bytes, "{k}: {v}\r\n")?;
    }
    for (k, v) in SECURITY_HEADERS {
        write!(header_bytes, "{k}: {v}\r\n")?;
    }
    write!(header_bytes, "Content-Length: {}\r\n", body.len())?;
    write!(header_bytes, "Connection: close\r\n\r\n")?;
    stream.write_all(&header_bytes)?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn write_http_response<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    write_http_response_with_headers(stream, status, reason, content_type, &[], body)
}

fn write_json_response<W: Write, T: Serialize>(
    stream: &mut W,
    status: u16,
    reason: &str,
    payload: &T,
) -> io::Result<()> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    write_http_response(
        stream,
        status,
        reason,
        "application/json; charset=utf-8",
        &body,
    )
}

fn write_json_error<W: Write>(
    stream: &mut W,
    status: u16,
    reason: &str,
    message: &str,
) -> io::Result<()> {
    write_json_response(
        stream,
        status,
        reason,
        &json!({ "status": "error", "error": message }),
    )
}

fn build_preformatted_503_response(message: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    let _ = write_json_error(&mut out, 503, "Service Unavailable", message);
    out
}

fn write_guard_response<W: Write>(stream: &mut W, resp: &GuardResponse) -> io::Result<()> {
    let (status, reason) = match resp {
        GuardResponse::Ok { .. } => (200, "OK"),
        GuardResponse::ApprovalRequired { .. } => (202, "Accepted"),
        GuardResponse::Denied { .. } => (403, "Forbidden"),
        GuardResponse::Error { .. } => (400, "Bad Request"),
    };
    write_json_response(stream, status, reason, resp)
}

fn write_sse_headers<W: Write>(stream: &mut W) -> io::Result<()> {
    let mut wire = Vec::with_capacity(512);
    write!(wire, "HTTP/1.1 200 OK\r\n")?;
    write!(wire, "Content-Type: text/event-stream; charset=utf-8\r\n")?;
    write!(wire, "X-Accel-Buffering: no\r\n")?;
    for (k, v) in SECURITY_HEADERS {
        write!(wire, "{k}: {v}\r\n")?;
    }
    write!(wire, "Connection: close\r\n\r\n")?;
    stream.write_all(&wire)?;
    stream.flush()
}

fn write_sse_event<W: Write>(
    stream: &mut W,
    event_name: &str,
    id: Option<u64>,
    payload: &Value,
) -> io::Result<()> {
    let data = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let mut wire = Vec::with_capacity(data.len() + 64);
    writeln!(wire, "event: {event_name}")?;
    if let Some(seq) = id {
        writeln!(wire, "id: {seq}")?;
    }
    writeln!(wire, "data: {data}")?;
    wire.push(b'\n');
    stream.write_all(&wire)?;
    stream.flush()
}

fn handle_sse_events(tcp: &mut TcpStream, rt: &ConsoleRuntime) {
    let _ = tcp.set_write_timeout(Some(SSE_WRITE_TIMEOUT));
    if write_sse_headers(tcp).is_err() {
        return;
    }

    let poll_ms = rt.config.refresh_ms.clamp(100, 1000);
    let snapshot_interval = Duration::from_millis(rt.config.refresh_ms.clamp(500, 5000));
    let mut last_emitted_seq: Option<u64> = None;
    let mut prev_total_frames: u64 = 0;
    let mut prev_checkpoint: Option<WalCheckpoint> = None;
    let mut initial_wal_sent = false;
    let mut last_tamper_error: Option<String> = None;
    let mut last_wal_stamp: Option<WalFileStamp> = None;
    let mut last_wal_racy = false;
    let mut transient_lock_since: Option<Instant> = None;
    let mut next_wal_retry_at: Option<Instant> = None;
    let mut cached_wal = empty_wal_summary(
        &rt.config.log_path,
        is_tainted_marker_present(&rt.config.log_path),
    );
    let mut last_snapshot_at = Instant::now()
        .checked_sub(snapshot_interval)
        .unwrap_or_else(Instant::now);

    while !rt.shutdown.load(Ordering::Acquire) {
        let log_path = &rt.config.log_path;
        let tainted = is_tainted_marker_present(log_path);
        let mut tamper_detected: Option<String> = None;

        if next_wal_retry_at.is_some_and(|until| Instant::now() < until) {
            if tainted && !cached_wal.frozen {
                cached_wal.frozen = true;
            }
        } else {
            next_wal_retry_at = None;
            match std::fs::metadata(log_path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    transient_lock_since = None;
                    last_wal_stamp = None;
                    last_wal_racy = false;
                    if prev_total_frames > 0 {
                        let msg = format!(
                            "audit log '{}' vanished during live stream",
                            log_path.display()
                        );
                        cached_wal = wal_summary_from_error(log_path, tainted, msg.clone(), false);
                        cached_wal.exists = false;
                        tamper_detected = Some(msg);
                    } else {
                        cached_wal = empty_wal_summary(log_path, tainted);
                    }
                }
                Err(err) if is_transient_win_io_error(&err) => {
                    let started = *transient_lock_since.get_or_insert_with(Instant::now);
                    let retry_delay =
                        Duration::from_millis(250 + u64::from(OsRng.next_u32() % 250));
                    next_wal_retry_at = Some(Instant::now() + retry_delay);
                    if started.elapsed() > TRANSIENT_WIN_LOCK_ESCALATE_AFTER {
                        let msg = format!(
                            "persistent audit WAL lock error for >{}s: {err}",
                            TRANSIENT_WIN_LOCK_ESCALATE_AFTER.as_secs()
                        );
                        cached_wal = wal_summary_from_error(log_path, tainted, msg.clone(), false);
                        tamper_detected = Some(msg);
                    } else if tainted && !cached_wal.frozen {
                        cached_wal.frozen = true;
                    }
                }
                Err(err) => {
                    transient_lock_since = None;
                    last_wal_stamp = None;
                    last_wal_racy = false;
                    let msg = err.to_string();
                    cached_wal = wal_summary_from_error(log_path, tainted, msg.clone(), false);
                    tamper_detected = Some(msg);
                }
                Ok(meta) => {
                    let stamp = (meta.len(), meta.modified().ok());
                    if last_wal_stamp != Some(stamp) || last_wal_racy {
                        match rt.wal_cache.verify_tail(
                            log_path,
                            stamp,
                            prev_checkpoint,
                            &rt.shutdown,
                        ) {
                            Ok(VerifiedWalTail { report, .. }) if !report.valid => {
                                transient_lock_since = None;
                                last_wal_stamp = Some(stamp);
                                last_wal_racy = false;
                                let msg =
                                    "audit WAL verification reported invalid state".to_string();
                                cached_wal = wal_summary_from_error(
                                    log_path,
                                    tainted,
                                    msg.clone(),
                                    report.frozen,
                                );
                                tamper_detected = Some(msg);
                            }
                            Ok(VerifiedWalTail {
                                report,
                                frames,
                                racy: is_racy,
                            }) => {
                                transient_lock_since = None;
                                let actual_len = report.total_frames;
                                if actual_len < prev_total_frames {
                                    tamper_detected = Some(format!(
                                        "audit log truncated from {prev_total_frames} to {actual_len} frames"
                                    ));
                                }

                                last_wal_stamp = Some(stamp);
                                last_wal_racy = is_racy;
                                if let Some(ref msg) = tamper_detected {
                                    cached_wal = wal_summary_from_error(
                                        log_path,
                                        tainted,
                                        msg.clone(),
                                        report.frozen,
                                    );
                                } else {
                                    last_tamper_error = None;
                                    prev_total_frames = actual_len;
                                    prev_checkpoint = frames.last().map(|f| (f.seq, f.record_hash));
                                    cached_wal = wal_summary_from_verified(
                                        log_path, tainted, &report, &frames,
                                    );

                                    if !initial_wal_sent {
                                        for frame in &frames {
                                            let ev = frame_to_console_event(frame);
                                            let val = serde_json::to_value(&ev).unwrap_or_default();
                                            if write_sse_event(tcp, "wal", Some(frame.seq), &val)
                                                .is_err()
                                            {
                                                return;
                                            }
                                            last_emitted_seq = Some(frame.seq);
                                        }
                                        initial_wal_sent = true;
                                    } else {
                                        for frame in &frames {
                                            if last_emitted_seq.is_none_or(|last| frame.seq > last)
                                            {
                                                let ev = frame_to_console_event(frame);
                                                let val =
                                                    serde_json::to_value(&ev).unwrap_or_default();
                                                if write_sse_event(
                                                    tcp,
                                                    "wal",
                                                    Some(frame.seq),
                                                    &val,
                                                )
                                                .is_err()
                                                {
                                                    return;
                                                }
                                                last_emitted_seq = Some(frame.seq);
                                            }
                                        }
                                    }
                                }
                            }
                            Err(err) if is_transient_win_lock_error(&err) => {
                                let started =
                                    *transient_lock_since.get_or_insert_with(Instant::now);
                                let retry_delay =
                                    Duration::from_millis(250 + u64::from(OsRng.next_u32() % 250));
                                next_wal_retry_at = Some(Instant::now() + retry_delay);
                                if started.elapsed() > TRANSIENT_WIN_LOCK_ESCALATE_AFTER {
                                    let msg = format!(
                                        "persistent audit WAL lock error for >{}s: {err}",
                                        TRANSIENT_WIN_LOCK_ESCALATE_AFTER.as_secs()
                                    );
                                    cached_wal = wal_summary_from_error(
                                        log_path,
                                        tainted,
                                        msg.clone(),
                                        false,
                                    );
                                    tamper_detected = Some(msg);
                                } else if tainted && !cached_wal.frozen {
                                    cached_wal.frozen = true;
                                }
                            }
                            Err(err) => {
                                transient_lock_since = None;
                                last_wal_stamp = Some(stamp);
                                last_wal_racy = false;
                                let msg = err.to_string();
                                cached_wal = wal_summary_from_error(
                                    log_path,
                                    tainted,
                                    msg.clone(),
                                    matches!(err, LogError::PanicFrozen(_)),
                                );
                                tamper_detected = Some(msg);
                            }
                        }
                    } else {
                        transient_lock_since = None;
                        if tainted && !cached_wal.frozen {
                            cached_wal.frozen = true;
                        }
                    }
                }
            }
        }

        if let Some(err_msg) = tamper_detected {
            if last_tamper_error.as_deref() != Some(err_msg.as_str()) {
                let payload = json!({
                    "error": err_msg,
                    "log_path": log_path.display().to_string(),
                    "timestamp_unix_ms": unix_now_ms(),
                });
                if write_sse_event(tcp, "tamper", None, &payload).is_err() {
                    return;
                }
                last_tamper_error = Some(err_msg);
            }
        }

        if last_snapshot_at.elapsed() >= snapshot_interval {
            let snap = collect_console_snapshot_with_wal_cached(rt, cached_wal.clone());
            let val = serde_json::to_value(&snap).unwrap_or_default();
            if write_sse_event(tcp, "snapshot", None, &val).is_err() {
                return;
            }
            last_snapshot_at = Instant::now();
        } else if tcp
            .write_all(b": keepalive\n\n")
            .and_then(|()| tcp.flush())
            .is_err()
        {
            return;
        }

        let mut slept = 0u64;
        while slept < poll_ms && !rt.shutdown.load(Ordering::Acquire) {
            let step = (poll_ms - slept).min(50);
            thread::sleep(Duration::from_millis(step));
            slept += step;
        }
    }
}

fn enforce_post_security(
    req: &ParsedHttpRequest,
    rt: &ConsoleRuntime,
) -> std::result::Result<(), (u16, &'static str, String)> {
    let has_origin = check_present_csrf_headers(&req.headers, rt.bound_addr)
        .map_err(|msg| (403, "Forbidden", msg))?;
    if !check_bearer_auth(&req.headers, &rt.auth_token) {
        return Err((
            401,
            "Unauthorized",
            "missing or invalid Bearer authorization token".to_string(),
        ));
    }
    if !has_origin {
        return Err((
            403,
            "Forbidden",
            "missing Origin header on mutating request".to_string(),
        ));
    }
    Ok(())
}

fn handle_tcp_connection(mut tcp: TcpStream, rt: &ConsoleRuntime, emergency_only: bool) {
    if tcp.set_nonblocking(false).is_err() {
        return;
    }
    let io_timeout = if emergency_only {
        EMERGENCY_IO_TIMEOUT
    } else {
        IO_TIMEOUT
    };
    let _ = tcp.set_read_timeout(Some(io_timeout.min(READ_POLL_SLICE)));
    let _ = tcp.set_write_timeout(Some(io_timeout));

    let deadline = Instant::now() + io_timeout;
    let req = match read_http_request_with_shutdown(&mut tcp, deadline, &rt.shutdown) {
        Ok(r) => r,
        Err(HttpReadError::Eof) | Err(HttpReadError::Shutdown) | Err(HttpReadError::Io) => return,
        Err(HttpReadError::RequestTimeout) => {
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
            let _ = write_json_error(
                &mut tcp,
                408,
                "Request Timeout",
                "HTTP request exceeded maximum read deadline",
            );
            let _ = tcp.shutdown(std::net::Shutdown::Write);
            return;
        }
        Err(HttpReadError::HeadersTooLarge) => {
            let _ = write_json_error(
                &mut tcp,
                431,
                "Request Header Fields Too Large",
                "HTTP request headers exceed maximum permitted size",
            );
            let _ = tcp.shutdown(std::net::Shutdown::Write);
            return;
        }
        Err(HttpReadError::PayloadTooLarge) => {
            let _ = write_json_error(
                &mut tcp,
                413,
                "Payload Too Large",
                "HTTP request exceeds 256 KiB or chunk count limit",
            );
            let _ = tcp.shutdown(std::net::Shutdown::Write);
            return;
        }
        Err(HttpReadError::BadRequest(msg)) => {
            let _ = write_json_error(&mut tcp, 400, "Bad Request", &msg);
            let _ = tcp.shutdown(std::net::Shutdown::Write);
            return;
        }
    };

    if let Err((code, reason, msg)) =
        check_host_header(&req.headers, req.http_version, rt.bound_addr)
    {
        let _ = write_json_error(&mut tcp, code, reason, &msg);
        let _ = tcp.shutdown(std::net::Shutdown::Write);
        return;
    }

    if emergency_only
        && !matches!(
            (req.method.as_str(), req.path.as_str()),
            ("POST", "/api/panic") | ("GET", "/api/health")
        )
    {
        let _ = write_json_error(
            &mut tcp,
            503,
            "Service Unavailable",
            "console general connection slots saturated; emergency slots only accept POST /api/panic and GET /api/health",
        );
        let _ = tcp.shutdown(std::net::Shutdown::Write);
        return;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            let _ = write_http_response(
                &mut tcp,
                200,
                "OK",
                "text/html; charset=utf-8",
                CONSOLE_UI_HTML.as_bytes(),
            );
        }
        ("GET", "/api/health") => {
            let _ = write_json_response(
                &mut tcp,
                200,
                "OK",
                &json!({ "status": "ok", "console": "wardline-v1" }),
            );
        }
        ("GET", "/api/snapshot") => {
            if let Err(msg) = check_present_csrf_headers(&req.headers, rt.bound_addr) {
                let _ = write_json_error(&mut tcp, 403, "Forbidden", &msg);
            } else if !check_bearer_auth(&req.headers, &rt.auth_token) {
                let _ = write_json_error(
                    &mut tcp,
                    401,
                    "Unauthorized",
                    "missing or invalid Bearer authorization token",
                );
            } else {
                let snap = collect_console_snapshot_cached(rt);
                let _ = write_json_response(&mut tcp, 200, "OK", &snap);
            }
        }
        ("GET", "/api/events") => {
            if let Err(msg) = check_present_csrf_headers(&req.headers, rt.bound_addr) {
                let _ = write_json_error(&mut tcp, 403, "Forbidden", &msg);
            } else if !check_bearer_auth(&req.headers, &rt.auth_token) {
                let _ = write_json_error(
                    &mut tcp,
                    401,
                    "Unauthorized",
                    "missing or invalid Bearer authorization token",
                );
            } else if let Some(_sse_guard) =
                try_acquire_conn_slot(&rt.active_sse_conns, MAX_SSE_CONNS)
            {
                handle_sse_events(&mut tcp, rt);
            } else {
                let _ = write_json_error(
                    &mut tcp,
                    503,
                    "Service Unavailable",
                    "too many concurrent SSE event streams",
                );
            }
        }
        ("GET", "/api/export") => {
            if let Err(msg) = check_present_csrf_headers(&req.headers, rt.bound_addr) {
                let _ = write_json_error(&mut tcp, 403, "Forbidden", &msg);
            } else if !check_bearer_auth(&req.headers, &rt.auth_token) {
                let _ = write_json_error(
                    &mut tcp,
                    401,
                    "Unauthorized",
                    "missing or invalid Bearer authorization token",
                );
            } else {
                match SiemExportFormat::parse_query(req.query.as_deref()) {
                    Ok(fmt) => {
                        if let Some(_export_guard) =
                            try_acquire_conn_slot(&rt.active_exports, MAX_CONCURRENT_EXPORTS)
                        {
                            match load_verified_wal_frames_for_export(&rt.config.log_path) {
                                Ok(frames) => match fmt.format_frames(&frames) {
                                    Ok(exported) => {
                                        let disposition =
                                            format!("attachment; filename=\"{}\"", fmt.filename());
                                        let _ = write_http_response_with_headers(
                                            &mut tcp,
                                            200,
                                            "OK",
                                            fmt.content_type(),
                                            &[("Content-Disposition", disposition.as_str())],
                                            exported.as_bytes(),
                                        );
                                    }
                                    Err(err) => {
                                        let _ = write_json_error(
                                            &mut tcp,
                                            500,
                                            "Internal Server Error",
                                            &format!("SIEM export serialization failed: {err}"),
                                        );
                                    }
                                },
                                Err(ExportWalError::Oversized(wal_bytes)) => {
                                    let _ = write_json_error(
                                        &mut tcp,
                                        413,
                                        "Payload Too Large",
                                        &format!(
                                            "audit WAL size ({wal_bytes} bytes) exceeds console export limit of {MAX_CONSOLE_EXPORT_WAL_BYTES} bytes; use CLI `wardline audit export --log {} --format ...` for large logs",
                                            rt.config.log_path.display()
                                        ),
                                    );
                                }
                                Err(ExportWalError::Tamper(tamper_err)) => {
                                    let _ = write_json_response(
                                        &mut tcp,
                                        409,
                                        "Conflict",
                                        &json!({
                                            "status": "error",
                                            "error": format!(
                                                "refusing SIEM export of tampered audit WAL: {tamper_err}"
                                            ),
                                            "tamper_error": tamper_err,
                                        }),
                                    );
                                }
                            }
                        } else {
                            let _ = write_json_error(
                                &mut tcp,
                                503,
                                "Service Unavailable",
                                "too many concurrent SIEM audit exports",
                            );
                        }
                    }
                    Err(err_msg) => {
                        let _ = write_json_error(&mut tcp, 400, "Bad Request", err_msg);
                    }
                }
            }
        }
        ("POST", "/api/subagents/revoke") => {
            if let Err((code, reason, msg)) = enforce_post_security(&req, rt) {
                let _ = write_json_error(&mut tcp, code, reason, &msg);
            } else {
                match serde_json::from_slice::<SubagentRevokeBody>(&req.body) {
                    Ok(body) => {
                        if let Err(err_msg) = validate_subagent_id(&body.agent_id) {
                            let _ = write_json_error(&mut tcp, 400, "Bad Request", err_msg);
                        } else {
                            let guard_req = GuardRequest::SubagentRevoke {
                                agent_id: body.agent_id,
                                reason: sanitize_optional_reason(body.reason),
                                cert_chain: None,
                            };
                            match send_guard_ipc(&rt.config, guard_req) {
                                Ok(resp) => {
                                    rt.snapshot_cache.invalidate();
                                    let _ = write_guard_response(&mut tcp, &resp);
                                }
                                Err(err) => {
                                    let _ = write_json_error(
                                        &mut tcp,
                                        503,
                                        "Service Unavailable",
                                        &err.to_string(),
                                    );
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let _ = write_json_error(
                            &mut tcp,
                            400,
                            "Bad Request",
                            &format!("invalid JSON body: {err}"),
                        );
                    }
                }
            }
        }
        ("POST", "/api/approvals/decide") => {
            if let Err((code, reason, msg)) = enforce_post_security(&req, rt) {
                let _ = write_json_error(&mut tcp, code, reason, &msg);
            } else {
                match serde_json::from_slice::<ApprovalDecideBody>(&req.body) {
                    Ok(body) => {
                        let guard_req = GuardRequest::ApprovalDecide {
                            ticket_id: body.ticket_id,
                            approve: body.approve,
                            approver: body.approver,
                            cert_chain: None,
                        };
                        match send_guard_ipc(&rt.config, guard_req) {
                            Ok(resp) => {
                                rt.snapshot_cache.invalidate();
                                let _ = write_guard_response(&mut tcp, &resp);
                            }
                            Err(err) => {
                                let _ = write_json_error(
                                    &mut tcp,
                                    503,
                                    "Service Unavailable",
                                    &err.to_string(),
                                );
                            }
                        }
                    }
                    Err(err) => {
                        let _ = write_json_error(
                            &mut tcp,
                            400,
                            "Bad Request",
                            &format!("invalid JSON body: {err}"),
                        );
                    }
                }
            }
        }
        ("POST", "/api/escrow/commit") => {
            if let Err((code, reason, msg)) = enforce_post_security(&req, rt) {
                let _ = write_json_error(&mut tcp, code, reason, &msg);
            } else {
                let parsed: std::result::Result<EscrowCommitBody, _> = if req.body.is_empty() {
                    Ok(EscrowCommitBody::default())
                } else {
                    serde_json::from_slice(&req.body)
                };
                match parsed {
                    Ok(body) => {
                        let guard_req = GuardRequest::EscrowCommit {
                            approval_ticket_id: body.approval_ticket_id,
                            cert_chain: None,
                        };
                        match send_guard_ipc(&rt.config, guard_req) {
                            Ok(resp) => {
                                rt.snapshot_cache.invalidate();
                                let _ = write_guard_response(&mut tcp, &resp);
                            }
                            Err(err) => {
                                let _ = write_json_error(
                                    &mut tcp,
                                    503,
                                    "Service Unavailable",
                                    &err.to_string(),
                                );
                            }
                        }
                    }
                    Err(err) => {
                        let _ = write_json_error(
                            &mut tcp,
                            400,
                            "Bad Request",
                            &format!("invalid JSON body: {err}"),
                        );
                    }
                }
            }
        }
        ("POST", "/api/escrow/rollback") => {
            if let Err((code, reason, msg)) = enforce_post_security(&req, rt) {
                let _ = write_json_error(&mut tcp, code, reason, &msg);
            } else {
                let guard_req = GuardRequest::EscrowRollback { cert_chain: None };
                match send_guard_ipc(&rt.config, guard_req) {
                    Ok(resp) => {
                        rt.snapshot_cache.invalidate();
                        let _ = write_guard_response(&mut tcp, &resp);
                    }
                    Err(err) => {
                        let _ = write_json_error(
                            &mut tcp,
                            503,
                            "Service Unavailable",
                            &err.to_string(),
                        );
                    }
                }
            }
        }
        ("POST", "/api/panic") => {
            if let Err((code, reason, msg)) = enforce_post_security(&req, rt) {
                let _ = write_json_error(&mut tcp, code, reason, &msg);
            } else {
                let parsed: std::result::Result<PanicBody, _> = if req.body.is_empty() {
                    Ok(PanicBody::default())
                } else {
                    serde_json::from_slice(&req.body)
                };
                match parsed {
                    Ok(body) => {
                        match execute_panic_freeze(&rt.config.log_path, body.reason.as_deref()) {
                            Ok(result) => {
                                rt.snapshot_cache.invalidate();
                                rt.wal_cache.invalidate();
                                let _ = write_json_response(&mut tcp, 200, "OK", &result);
                            }
                            Err(err) => {
                                let _ = write_json_error(
                                    &mut tcp,
                                    500,
                                    "Internal Server Error",
                                    &err.to_string(),
                                );
                            }
                        }
                    }
                    Err(err) => {
                        let _ = write_json_error(
                            &mut tcp,
                            400,
                            "Bad Request",
                            &format!("invalid JSON body: {err}"),
                        );
                    }
                }
            }
        }
        (
            _,
            "/"
            | "/api/health"
            | "/api/snapshot"
            | "/api/events"
            | "/api/export"
            | "/api/approvals/decide"
            | "/api/escrow/commit"
            | "/api/escrow/rollback"
            | "/api/subagents/revoke"
            | "/api/panic",
        ) => {
            let _ = write_json_error(
                &mut tcp,
                405,
                "Method Not Allowed",
                "HTTP method not allowed on this console route",
            );
        }
        _ => {
            let _ = write_json_error(&mut tcp, 404, "Not Found", "unknown console endpoint");
        }
    }

    let _ = tcp.shutdown(std::net::Shutdown::Write);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("wardline_console_{tag}_{}", Uuid::new_v4()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn absent_pipe_name(dir: &Path) -> String {
        #[cfg(windows)]
        {
            let _ = dir;
            format!(r"\\.\pipe\wardline_console_absent_{}", Uuid::new_v4())
        }
        #[cfg(unix)]
        {
            dir.join(format!("absent_{}.sock", Uuid::new_v4()))
                .to_string_lossy()
                .into_owned()
        }
    }

    fn base_test_config(dir: &Path, log_path: PathBuf) -> ConsoleConfig {
        ConsoleConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            pipe_name: absent_pipe_name(dir),
            log_path,
            auth_token: None,
            cert_chain: None,
            holder_seed: None,
            tui_mode: false,
            refresh_ms: 100,
            once: false,
        }
    }

    fn seed_wal(log_path: &Path) {
        let writer = WalWriter::new(log_path, None, 1).expect("create WalWriter");
        writer
            .append(
                1_700_000_000_000,
                AuditEvent::SessionStarted {
                    session_id: "sess-console".into(),
                    policy_name: "console-test".into(),
                    distro: "test-distro".into(),
                },
            )
            .expect("append SessionStarted");
        writer
            .append(
                1_700_000_001_000,
                AuditEvent::PolicyDecision {
                    action: "exec:whoami".into(),
                    decision: "allow".into(),
                    reason: "policy allowed".into(),
                    rule_id: Some("exec.allow".into()),
                    cert_id: None,
                },
            )
            .expect("append PolicyDecision");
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
    fn non_loopback_bind_rejected_fail_closed() {
        let dir = TempDirGuard::new("bind");
        let mut cfg = base_test_config(dir.path(), dir.path().join("audit.wlog"));
        cfg.bind_addr = "0.0.0.0:8788".to_string();
        let err = start_console_server(cfg.clone())
            .err()
            .expect("0.0.0.0 bind must fail");
        assert!(
            err.to_string().contains("non-loopback"),
            "unexpected error: {err}"
        );

        cfg.bind_addr = "[::]:8788".to_string();
        assert!(start_console_server(cfg.clone()).is_err());

        cfg.bind_addr = "127.0.0.1:0".to_string();
        cfg.auth_token = Some("   ".to_string());
        assert!(start_console_server(cfg).is_err());
    }

    #[test]
    fn get_root_and_health_include_security_headers_without_leaking_token() {
        let dir = TempDirGuard::new("root");
        let cfg = base_test_config(dir.path(), dir.path().join("audit.wlog"));
        let handle = start_console_server(cfg).expect("start console");
        assert_eq!(handle.auth_token().len(), 64);
        assert!(handle.url().starts_with("http://127.0.0.1:"));
        let port = handle.bind_addr().port();

        let raw_root = send_raw_http(
            handle.bind_addr(),
            &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        let (status, headers, body) = parse_http_response(&raw_root);
        assert_eq!(status, 200);
        assert!(headers.contains("Content-Type: text/html; charset=utf-8"));
        assert!(headers.contains("X-Content-Type-Options: nosniff"));
        assert!(headers.contains("X-Frame-Options: DENY"));
        assert!(headers.contains("Referrer-Policy: no-referrer"));
        assert!(headers.contains("Cache-Control: no-store"));
        assert!(headers.contains(
            "Content-Security-Policy: default-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
        ));
        assert!(body.contains("Wardline Security Console"));
        assert!(!body.contains(handle.auth_token()));

        let raw_health = send_raw_http(
            handle.bind_addr(),
            &format!("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        let (h_status, _, h_body) = parse_http_response(&raw_health);
        assert_eq!(h_status, 200);
        assert!(!h_body.contains(handle.auth_token()));
        let health_json: Value = serde_json::from_str(&h_body).expect("parse health JSON");
        assert_eq!(health_json["status"], "ok");
        assert_eq!(health_json["console"], "wardline-v1");

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn snapshot_enforces_bearer_auth_and_returns_verified_wal_summary() {
        let dir = TempDirGuard::new("snap");
        let log_path = dir.path().join("audit.wlog");
        seed_wal(&log_path);

        let cfg = base_test_config(dir.path(), log_path);
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let token = handle.auth_token().to_string();

        // Missing token -> 401
        let (st_missing, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!("GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        ));
        assert_eq!(st_missing, 401);

        // Wrong token -> 401
        let (st_wrong, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer wrongtoken\r\n\r\n"
            ),
        ));
        assert_eq!(st_wrong, 401);

        // Query token is rejected on /api/snapshot -> 401
        let (st_query, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!("GET /api/snapshot?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        ));
        assert_eq!(st_query, 401);

        // Valid Bearer token -> 200 with verified WAL frames & Merkle root
        let (st_ok, _, body_ok) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(st_ok, 200);
        let snap: Value = serde_json::from_str(&body_ok).expect("parse snapshot JSON");
        assert_eq!(snap["guard_connected"], false);
        assert_eq!(snap["panic_frozen"], false);
        assert_eq!(snap["wal"]["valid"], true);
        assert_eq!(snap["wal"]["total_frames"], 2);
        let merkle = snap["wal"]["merkle_root_hex"]
            .as_str()
            .expect("merkle_root_hex string");
        assert_eq!(merkle.len(), 64);
        let recent = snap["wal"]["recent_events"]
            .as_array()
            .expect("recent_events array");
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[1]["action"], "exec:whoami");
        assert_eq!(recent[1]["decision"], "allow");

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn post_approvals_decide_enforces_csrf_and_bearer_auth() {
        let dir = TempDirGuard::new("csrf");
        let cfg = base_test_config(dir.path(), dir.path().join("audit.wlog"));
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let token = handle.auth_token().to_string();
        let body = format!(
            "{{\"ticket_id\":\"{}\",\"approve\":true,\"approver\":\"tester\"}}",
            Uuid::new_v4()
        );

        // Cross-origin Origin -> 403
        let req_evil_origin = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let (st_origin, _, _) = parse_http_response(&send_raw_http(addr, &req_evil_origin));
        assert_eq!(st_origin, 403);

        // Cross-site Sec-Fetch-Site -> 403
        let req_cross_site = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            addr.port(),
            body.len()
        );
        let (st_sfs, _, _) = parse_http_response(&send_raw_http(addr, &req_cross_site));
        assert_eq!(st_sfs, 403);

        // Missing Origin even with valid Bearer -> 403
        let req_no_origin = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let (st_no_origin, _, _) = parse_http_response(&send_raw_http(addr, &req_no_origin));
        assert_eq!(st_no_origin, 403);

        // Missing Bearer token (with valid Origin) -> 401
        let req_no_auth = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            addr.port(),
            body.len()
        );
        let (st_no_auth, _, _) = parse_http_response(&send_raw_http(addr, &req_no_auth));
        assert_eq!(st_no_auth, 401);

        // Missing Bearer token (without Origin) -> 401
        let req_no_auth_no_origin = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let (st_no_auth_no_origin, _, _) =
            parse_http_response(&send_raw_http(addr, &req_no_auth_no_origin));
        assert_eq!(st_no_auth_no_origin, 401);

        // Non-loopback Host header (DNS rebinding attempt) -> 403
        let req_evil_host = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let (st_host, _, _) = parse_http_response(&send_raw_http(addr, &req_evil_host));
        assert_eq!(st_host, 403);

        // Cross-port loopback Origin -> 403
        let wrong_port = if addr.port() == 65534 { 65533 } else { 65534 };
        let req_wrong_port = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{wrong_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let (st_wrong_port, _, _) = parse_http_response(&send_raw_http(addr, &req_wrong_port));
        assert_eq!(st_wrong_port, 403);

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn sse_events_streams_verified_wal_frames_and_detects_tamper() {
        let dir = TempDirGuard::new("sse");
        let log_path = dir.path().join("audit.wlog");
        seed_wal(&log_path);

        let cfg = base_test_config(dir.path(), log_path.clone());
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let token = handle.auth_token().to_string();

        // Unauthenticated SSE rejected with 401
        let (st_unauth, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!("GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        ));
        assert_eq!(st_unauth, 401);

        // Query-string ?token= must be rejected with 401 (Bearer header required)
        let (st_query_tok, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!("GET /api/events?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        ));
        assert_eq!(st_query_tok, 401);

        // Authenticated SSE via Authorization: Bearer header streams real `event: wal` frames
        let mut stream = TcpStream::connect(addr).expect("connect SSE");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set SSE timeout");
        let req = format!(
            "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).expect("write SSE request");
        stream.flush().expect("flush SSE request");

        let mut received = String::new();
        let mut chunk = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    received.push_str(&String::from_utf8_lossy(&chunk[..n]));
                    if received.contains("event: wal") && received.contains("exec:whoami") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        drop(stream);

        assert!(
            received.contains("Content-Type: text/event-stream; charset=utf-8"),
            "missing SSE content-type: {received}"
        );
        assert!(
            received.contains("event: wal"),
            "missing event: wal in SSE stream: {received}"
        );
        assert!(
            received.contains("exec:whoami"),
            "missing seeded frame payload in SSE stream: {received}"
        );

        // Tamper with the WAL and verify SSE emits `event: tamper`
        let mut raw_wal = std::fs::read(&log_path).expect("read WAL");
        let mid = raw_wal.len() / 2;
        raw_wal[mid] ^= 0xFF;
        std::fs::write(&log_path, &raw_wal).expect("write tampered WAL");

        let mut tamper_stream = TcpStream::connect(addr).expect("connect tamper SSE");
        tamper_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set tamper SSE timeout");
        tamper_stream
            .write_all(req.as_bytes())
            .expect("write tamper SSE request");
        tamper_stream.flush().expect("flush tamper SSE request");

        let mut tamper_out = String::new();
        let tamper_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < tamper_deadline {
            match tamper_stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    tamper_out.push_str(&String::from_utf8_lossy(&chunk[..n]));
                    if tamper_out.contains("event: tamper") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        drop(tamper_stream);
        assert!(
            tamper_out.contains("event: tamper"),
            "expected event: tamper on corrupted WAL, got: {tamper_out}"
        );

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn post_panic_triggers_tainted_freeze_and_snapshot_reports_frozen() {
        let dir = TempDirGuard::new("panic");
        let log_path = dir.path().join("audit.wlog");
        seed_wal(&log_path);

        let cfg = base_test_config(dir.path(), log_path.clone());
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let token = handle.auth_token().to_string();

        let body = r#"{"reason":"console integration panic test"}"#;
        let panic_req = format!(
            "POST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            addr.port(),
            body.len()
        );
        let (st, _, resp_body) = parse_http_response(&send_raw_http(addr, &panic_req));
        assert_eq!(st, 200, "panic response body: {resp_body}");
        let panic_json: Value = serde_json::from_str(&resp_body).expect("parse panic JSON");
        assert_eq!(panic_json["panic_frozen"], true);
        assert!(is_tainted_marker_present(&log_path));

        let (snap_st, _, snap_body) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\n\r\n",
                addr.port()
            ),
        ));
        assert_eq!(snap_st, 200);
        let snap: Value = serde_json::from_str(&snap_body).expect("parse snapshot JSON");
        assert_eq!(snap["panic_frozen"], true);
        assert_eq!(snap["wal"]["frozen"], true);

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn render_tui_frame_and_run_console_once_produce_summary() {
        let dir = TempDirGuard::new("tui");
        let log_path = dir.path().join("audit.wlog");
        seed_wal(&log_path);

        let mut cfg = base_test_config(dir.path(), log_path);
        cfg.tui_mode = true;
        cfg.once = true;

        let frame = render_tui_frame(&cfg);
        assert!(frame.contains("WARDLINE LIVE OPERATOR SECURITY CONSOLE"));
        assert!(frame.contains("VERIFIED"));
        assert!(frame.contains("exec:whoami"));
        assert!(frame.contains("Last 10 Audit WAL Events"));

        run_console(cfg).expect("run_console tui once=true");
    }

    #[test]
    fn f6_loopback_origin_requires_http_scheme_and_exact_bound_port() {
        assert_eq!(
            parse_origin("http://127.0.0.1:8788"),
            Some(("http".to_string(), "127.0.0.1".to_string(), Some(8788)))
        );
        assert_eq!(
            parse_origin("https://[::1]:8788"),
            Some(("https".to_string(), "[::1]".to_string(), Some(8788)))
        );
        let v4_8788 = SocketAddr::from(([127, 0, 0, 1], 8788));
        let v4_80 = SocketAddr::from(([127, 0, 0, 1], 80));
        let v6_8788 = SocketAddr::from((Ipv6Addr::LOCALHOST, 8788));
        assert!(is_valid_loopback_origin("http://127.0.0.1:8788", v4_8788));
        assert!(is_valid_loopback_origin("http://localhost:8788", v4_8788));
        assert!(is_valid_loopback_origin("http://[::1]:8788", v6_8788));
        assert!(is_valid_loopback_origin("http://127.0.0.1", v4_80));
        assert!(!is_valid_loopback_origin("http://127.0.0.1", v4_8788));
        assert!(!is_valid_loopback_origin("https://127.0.0.1:8788", v4_8788));
        assert!(!is_valid_loopback_origin("https://localhost:8788", v4_8788));

        let dir = TempDirGuard::new("f6_origin");
        let cfg = base_test_config(dir.path(), dir.path().join("audit.wlog"));
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let token = handle.auth_token().to_string();
        assert_ne!(addr.port(), 80, "ephemeral test port should not be 80");

        let body = format!(
            "{{\"ticket_id\":\"{}\",\"approve\":true,\"approver\":\"tester\"}}",
            Uuid::new_v4()
        );

        // Implicit port 80 Origin on ephemeral port -> 403 Forbidden.
        let req_implicit_port = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let (st_implicit, _, _) = parse_http_response(&send_raw_http(addr, &req_implicit_port));
        assert_eq!(st_implicit, 403);

        let snap_implicit = format!(
            "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1\r\n\r\n",
            addr.port()
        );
        let (st_snap_implicit, _, _) = parse_http_response(&send_raw_http(addr, &snap_implicit));
        assert_eq!(st_snap_implicit, 403);

        // Wrong scheme (https://) on HTTP loopback console -> 403 Forbidden.
        let req_https = format!(
            "POST /api/approvals/decide HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nOrigin: https://127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            addr.port(),
            addr.port(),
            body.len()
        );
        let (st_https, _, _) = parse_http_response(&send_raw_http(addr, &req_https));
        assert_eq!(st_https, 403);

        let snap_https = format!(
            "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nOrigin: https://127.0.0.1:{}\r\n\r\n",
            addr.port(),
            addr.port()
        );
        let (st_snap_https, _, _) = parse_http_response(&send_raw_http(addr, &snap_https));
        assert_eq!(st_snap_https, 403);

        // Matching http:// + exact bound port succeeds on GET /api/snapshot.
        let snap_ok = format!(
            "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{}\r\n\r\n",
            addr.port(),
            addr.port()
        );
        let (st_snap_ok, _, _) = parse_http_response(&send_raw_http(addr, &snap_ok));
        assert_eq!(st_snap_ok, 200);

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn f9_render_tui_frame_strips_control_and_ansi_escape_sequences() {
        assert_eq!(
            sanitize_terminal_text("\x1b[2J\x1b]0;pwn\x07ok\r\n\u{009b}31m\x00"),
            "[2J]0;pwnok31m"
        );

        let dir = TempDirGuard::new("f9_ansi");
        let log_path = dir.path().join("audit.wlog");
        let writer = WalWriter::new(&log_path, None, 1).expect("create WalWriter");
        writer
            .append(
                1_700_000_000_000,
                AuditEvent::PolicyDecision {
                    action: "exec:safe\x1b[2J\x1b]0;hijack\x07\r\n".into(),
                    decision: "allow".into(),
                    reason: "ok".into(),
                    rule_id: Some("rule\x1b[2J\u{009b}31m".into()),
                    cert_id: None,
                },
            )
            .expect("append malicious WAL event");

        let mut cfg = base_test_config(dir.path(), log_path);
        cfg.pipe_name.push_str("\x1b[2J");
        cfg.tui_mode = true;
        cfg.once = true;

        let frame = render_tui_frame(&cfg);
        assert!(
            !frame.contains("\x1b[2J"),
            "ESC[2J clear-screen injection must be stripped: {frame:?}"
        );
        assert!(
            !frame.contains("\x1b]0;"),
            "OSC title injection must be stripped: {frame:?}"
        );
        assert!(!frame.contains('\x07'));
        assert!(!frame.contains('\r'));
        assert!(!frame.contains('\u{009b}'));
        assert!(frame.contains("exec:safe"));
    }

    struct MockPipeGuard {
        pipe_name: String,
    }

    impl MockPipeGuard {
        fn register<F>(pipe_name: String, handler: F) -> Self
        where
            F: Fn(GuardRequest) -> Result<GuardResponse> + Send + Sync + 'static,
        {
            mock_pipe_registry()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(pipe_name.clone(), Arc::new(handler));
            Self { pipe_name }
        }
    }

    impl Drop for MockPipeGuard {
        fn drop(&mut self) {
            mock_pipe_registry()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.pipe_name);
        }
    }

    fn assert_all_security_headers(headers: &str) {
        for (k, v) in SECURITY_HEADERS {
            let expected = format!("{k}: {v}");
            assert!(
                headers.contains(&expected),
                "missing security header '{expected}' in:\n{headers}"
            );
        }
    }

    #[test]
    fn post_subagents_revoke_enforces_security_validation_and_forwards_with_pop() {
        use std::sync::Mutex;
        use wardline_cert::verify_request_proof;
        use wardline_core::{CapabilityScope, IsolationLevel};

        let dir = TempDirGuard::new("subagent_revoke");
        let pipe_name = format!("mock://wardline_subagent_revoke_{}", Uuid::new_v4());

        let captured: Arc<Mutex<Vec<GuardRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = Arc::clone(&captured);
        let _mock_pipe = MockPipeGuard::register(pipe_name.clone(), move |req| {
            captured_srv
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(req);
            Ok(GuardResponse::Ok {
                payload: json!({
                    "root_agent_id": "sub-worker-1",
                    "revoked_agent_ids": ["sub-worker-1", "sub-worker-1-child"],
                    "rolled_back_escrows": 1,
                    "purged_handles": 2,
                    "reason": "runaway retries"
                }),
            })
        });

        let root_ca = CertAuthority::generate();
        let holder_seed = [0x42u8; 32];
        let holder_ca = CertAuthority::from_seed(holder_seed);
        let holder_pubkey = holder_ca.public_key_bytes();
        let now_s = unix_now_secs();
        let operator_chain = root_ca
            .issue_root(
                "operator/console",
                holder_pubkey,
                now_s.saturating_sub(10),
                now_s.saturating_add(3600),
                IsolationLevel::L1,
                None,
                0,
                vec![CapabilityScope::OperatorAdmin],
            )
            .expect("issue operator admin cert");

        let mut cfg = base_test_config(dir.path(), dir.path().join("audit.wlog"));
        cfg.pipe_name = pipe_name;
        cfg.cert_chain = Some(operator_chain.clone());
        cfg.holder_seed = Some(holder_seed);

        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let token = handle.auth_token().to_string();
        let port = addr.port();
        let valid_body = r#"{"agent_id":"sub-worker-1","reason":"runaway retries"}"#;

        // Missing Bearer token -> 401
        let req_no_auth = format!(
            "POST /api/subagents/revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{valid_body}",
            valid_body.len()
        );
        let (st_no_auth, _, _) = parse_http_response(&send_raw_http(addr, &req_no_auth));
        assert_eq!(st_no_auth, 401);

        // Wrong Bearer token -> 401
        let req_wrong_auth = format!(
            "POST /api/subagents/revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer invalid-token\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{valid_body}",
            valid_body.len()
        );
        let (st_wrong_auth, _, _) = parse_http_response(&send_raw_http(addr, &req_wrong_auth));
        assert_eq!(st_wrong_auth, 401);

        // Cross-origin CSRF -> 403
        let req_evil_origin = format!(
            "POST /api/subagents/revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{valid_body}",
            valid_body.len()
        );
        let (st_evil_origin, _, _) = parse_http_response(&send_raw_http(addr, &req_evil_origin));
        assert_eq!(st_evil_origin, 403);

        // Cross-site Sec-Fetch-Site -> 403
        let req_cross_site = format!(
            "POST /api/subagents/revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{valid_body}",
            valid_body.len()
        );
        let (st_cross_site, _, _) = parse_http_response(&send_raw_http(addr, &req_cross_site));
        assert_eq!(st_cross_site, 403);

        // Missing Origin -> 403
        let req_no_origin = format!(
            "POST /api/subagents/revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{valid_body}",
            valid_body.len()
        );
        let (st_no_origin, _, _) = parse_http_response(&send_raw_http(addr, &req_no_origin));
        assert_eq!(st_no_origin, 403);

        // Invalid agent_id payloads -> 400
        let oversized = format!("{{\"agent_id\":\"{}\"}}", "a".repeat(129));
        let bad_bodies = [
            r#"{"agent_id":""}"#,
            r#"{"agent_id":"   "}"#,
            r#"{"agent_id":"sub worker"}"#,
            r#"{"agent_id":"sub\tworker"}"#,
            r#"{"agent_id":"sub\u001b[31m"}"#,
            r#"{"agent_id":"sub\nworker"}"#,
            oversized.as_str(),
            r#"not-json"#,
        ];
        for bad in bad_bodies {
            let req_bad = format!(
                "POST /api/subagents/revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad}",
                bad.len()
            );
            let (st_bad, _, resp_bad) = parse_http_response(&send_raw_http(addr, &req_bad));
            assert_eq!(
                st_bad, 400,
                "expected 400 for body {bad:?}, got {st_bad}: {resp_bad}"
            );
        }

        // Wrong HTTP method -> 405
        let (st_method, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/subagents/revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(st_method, 405);

        // Ensure rejected requests never touched the guard pipe.
        assert!(captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty());

        // Valid request -> 200 and forwarded with OperatorAdmin cert + valid Ed25519 PoP
        let req_ok = format!(
            "POST /api/subagents/revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{valid_body}",
            valid_body.len()
        );
        let (st_ok, headers_ok, body_ok) = parse_http_response(&send_raw_http(addr, &req_ok));
        assert_eq!(st_ok, 200, "unexpected revoke response: {body_ok}");
        assert_all_security_headers(&headers_ok);
        let resp_json: Value = serde_json::from_str(&body_ok).expect("parse revoke JSON");
        assert_eq!(resp_json["status"], "ok");
        assert_eq!(resp_json["payload"]["root_agent_id"], "sub-worker-1");
        assert_eq!(
            resp_json["payload"]["revoked_agent_ids"]
                .as_array()
                .expect("revoked_agent_ids array")
                .len(),
            2
        );

        let sent = captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(sent.len(), 1);
        match &sent[0] {
            GuardRequest::Authenticated {
                request,
                cert_proof,
            } => {
                let digest =
                    compute_request_pop_digest(request).expect("recompute PoP request digest");
                match request.as_ref() {
                    GuardRequest::SubagentRevoke {
                        agent_id,
                        reason,
                        cert_chain,
                    } => {
                        assert_eq!(agent_id, "sub-worker-1");
                        assert_eq!(reason.as_deref(), Some("runaway retries"));
                        let chain = cert_chain
                            .as_ref()
                            .expect("OperatorAdmin cert_chain must be attached");
                        assert_eq!(chain, &operator_chain);
                        let leaf = chain.nodes.last().expect("leaf cert");
                        verify_request_proof(
                            &holder_pubkey,
                            leaf.claim.cert_id,
                            &digest,
                            cert_proof,
                            unix_now_secs(),
                            60,
                        )
                        .expect("Ed25519 PoP signature must verify");
                    }
                    other => panic!("expected inner SubagentRevoke, got {other:?}"),
                }
            }
            other => panic!("expected Authenticated wrapper, got {other:?}"),
        }

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn get_export_enforces_auth_validates_format_exports_siem_and_fails_closed_on_tamper() {
        let dir = TempDirGuard::new("export");
        let log_path = dir.path().join("audit.wlog");
        let cfg = base_test_config(dir.path(), log_path.clone());
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let token = handle.auth_token().to_string();

        // Unauthenticated -> 401
        let (st_no_auth, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!("GET /api/export?format=cef HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        ));
        assert_eq!(st_no_auth, 401);

        // Wrong Bearer -> 401
        let (st_wrong_auth, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/export?format=cef HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer badtoken\r\n\r\n"
            ),
        ));
        assert_eq!(st_wrong_auth, 401);

        // Query token alone is rejected on /api/export -> 401
        let (st_query_tok, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/export?format=cef&token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            ),
        ));
        assert_eq!(st_query_tok, 401);

        // Cross-origin CSRF -> 403
        let (st_csrf, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/export?format=cef HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: https://evil.example\r\n\r\n"
            ),
        ));
        assert_eq!(st_csrf, 403);

        // Missing/bad/duplicate formats -> 400
        for target in [
            "/api/export",
            "/api/export?foo=bar",
            "/api/export?format=",
            "/api/export?format=xml",
            "/api/export?format=CEF",
            "/api/export?format=cef&format=ocsf",
        ] {
            let (st_bad, _, _) = parse_http_response(&send_raw_http(
                addr,
                &format!(
                    "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
                ),
            ));
            assert_eq!(st_bad, 400, "expected 400 for {target}");
        }

        // Wrong method -> 405
        let (st_post, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "POST /api/export?format=cef HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(st_post, 405);

        // Missing WAL -> empty frame export succeeds cleanly
        let (st_empty_cef, hdr_empty_cef, body_empty_cef) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/export?format=cef HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(st_empty_cef, 200);
        assert_all_security_headers(&hdr_empty_cef);
        assert!(body_empty_cef.is_empty());

        let (st_empty_otlp, _, body_empty_otlp) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/export?format=otlp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(st_empty_otlp, 200);
        let empty_otlp: Value = serde_json::from_str(&body_empty_otlp).expect("parse empty OTLP");
        assert_eq!(
            empty_otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
                .as_array()
                .expect("logRecords array")
                .len(),
            0
        );

        // Seed valid WAL and verify all 4 SIEM formats + headers
        seed_wal(&log_path);

        // CEF
        let (st_cef, hdr_cef, body_cef) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/export?format=cef HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(st_cef, 200);
        assert!(hdr_cef.contains("Content-Type: text/plain; charset=utf-8"));
        assert!(
            hdr_cef.contains("Content-Disposition: attachment; filename=\"wardline-audit.cef\"")
        );
        assert_all_security_headers(&hdr_cef);
        assert!(body_cef.starts_with("CEF:0|Wardline|WardlineGuard|1.0|"));
        assert!(body_cef.contains("exec:whoami"));

        // OCSF
        let (st_ocsf, hdr_ocsf, body_ocsf) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/export?format=ocsf HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(st_ocsf, 200);
        assert!(hdr_ocsf.contains("Content-Type: application/x-ndjson; charset=utf-8"));
        assert!(hdr_ocsf
            .contains("Content-Disposition: attachment; filename=\"wardline-audit.ocsf.ndjson\""));
        assert_all_security_headers(&hdr_ocsf);
        let ocsf_lines: Vec<&str> = body_ocsf.lines().collect();
        assert_eq!(ocsf_lines.len(), 2);
        let first_ocsf: Value = serde_json::from_str(ocsf_lines[0]).expect("parse OCSF line 0");
        assert_eq!(first_ocsf["metadata"]["version"], "1.3.0");
        assert_eq!(first_ocsf["wardline_seq"], 0);

        // OTLP
        let (st_otlp, hdr_otlp, body_otlp) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/export?format=otlp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(st_otlp, 200);
        assert!(hdr_otlp.contains("Content-Type: application/json; charset=utf-8"));
        assert!(hdr_otlp
            .contains("Content-Disposition: attachment; filename=\"wardline-audit.otlp.json\""));
        assert_all_security_headers(&hdr_otlp);
        let otlp_json: Value = serde_json::from_str(&body_otlp).expect("parse OTLP JSON");
        assert_eq!(
            otlp_json["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
                .as_array()
                .expect("logRecords")
                .len(),
            2
        );

        // Syslog
        let (st_syslog, hdr_syslog, body_syslog) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/export?format=syslog HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(st_syslog, 200);
        assert!(hdr_syslog.contains("Content-Type: text/plain; charset=utf-8"));
        assert!(hdr_syslog
            .contains("Content-Disposition: attachment; filename=\"wardline-audit.syslog\""));
        assert_all_security_headers(&hdr_syslog);
        assert!(body_syslog.contains("wardline-guard"));
        assert!(body_syslog.contains("[wardline@32473 "));
        assert!(body_syslog.contains("exec:whoami"));

        // Corrupt WAL -> 409 Conflict fail-closed across all formats
        let mut raw_wal = std::fs::read(&log_path).expect("read WAL");
        let mid = raw_wal.len() / 2;
        raw_wal[mid] ^= 0xFF;
        std::fs::write(&log_path, &raw_wal).expect("write tampered WAL");

        for fmt in ["cef", "ocsf", "otlp", "syslog"] {
            let (st_tamp, hdr_tamp, body_tamp) = parse_http_response(&send_raw_http(
                addr,
                &format!(
                    "GET /api/export?format={fmt} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
                ),
            ));
            assert_eq!(
                st_tamp, 409,
                "expected 409 Conflict for tampered WAL ({fmt}), got {st_tamp}: {body_tamp}"
            );
            assert_all_security_headers(&hdr_tamp);
            let err_json: Value =
                serde_json::from_str(&body_tamp).expect("parse 409 tamper error JSON");
            assert_eq!(err_json["status"], "error");
            assert!(
                err_json["tamper_error"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty()),
                "missing tamper_error detail: {err_json}"
            );
        }

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn render_tui_frame_renders_subagents_behavioral_status_and_strips_ansi() {
        use wardline_core::{ConfidentialityLevel, IntegrityLevel, ProvenanceLabel};
        use wardline_guard::protocol::SubagentSummary;
        use wardline_policy::{AnomalyAction, AnomalyTripReason, BehavioralStatus};

        let dir = TempDirGuard::new("tui_v11");
        let log_path = dir.path().join("audit.wlog");
        seed_wal(&log_path);

        let pipe_name = format!("mock://wardline_tui_v11_{}", Uuid::new_v4());
        let mut untrusted_prov = ProvenanceLabel::new_trusted();
        untrusted_prov.integrity = IntegrityLevel::Untrusted;
        untrusted_prov.confidentiality = ConfidentialityLevel::WorkspaceConfidential;
        let trusted_prov = ProvenanceLabel::new_trusted();

        let subagents = vec![
            SubagentSummary {
                agent_id: "sub-alpha".to_string(),
                parent_agent_id: "root".to_string(),
                label: "worker-alpha\x1b[2J\x1b]0;subpwn\x07\r\n\u{009b}31m".to_string(),
                depth: 0,
                active: true,
                revoked: false,
                revoke_reason: None,
                created_unix_s: 1_700_000_000,
                actions_used: 3,
                max_actions: Some(10),
                session_phase: SessionPhase::Run,
                provenance: untrusted_prov.clone(),
                provenance_digest_hex: untrusted_prov.digest_hex(),
                active_handles: 2,
                isolated_escrow: true,
                escrow_active: true,
            },
            SubagentSummary {
                agent_id: "sub-beta".to_string(),
                parent_agent_id: "sub-alpha".to_string(),
                label: "worker-beta".to_string(),
                depth: 1,
                active: false,
                revoked: true,
                revoke_reason: Some("cascade breach\x1b[2J\x07".to_string()),
                created_unix_s: 1_700_000_050,
                actions_used: 1,
                max_actions: None,
                session_phase: SessionPhase::Run,
                provenance: trusted_prov.clone(),
                provenance_digest_hex: trusted_prov.digest_hex(),
                active_handles: 0,
                isolated_escrow: false,
                escrow_active: false,
            },
        ];

        let tripped_status = BehavioralStatus {
            tripped: true,
            action: Some(AnomalyAction::Lockdown),
            reason: Some(AnomalyTripReason::IdenticalDenyLoop {
                action_key: "exec:curl\x1b[2J\x07".to_string(),
                count: 4,
                limit: 4,
            }),
            cooldown_until_unix_s: Some(1_700_000_500),
            recent_denies: 4,
            recent_scrub_hits: 2,
        };

        let trusted_digest = trusted_prov.digest_hex();
        let snapshot_payload = json!({
            "distro": "win-x64",
            "policy_name": "v1.1-tui-test",
            "session_phase": SessionPhase::Run,
            "provenance": &trusted_prov,
            "provenance_digest_hex": trusted_digest,
            "active_handles": 2,
            "escrow_active": false,
            "escrow_tx_id": Value::Null,
            "escrow_diff": Value::Null,
            "pending_approvals": [],
            "revoked_cert_count": 0,
            "revoked_prefix_count": 0,
            "panic_frozen": false,
            "subagents": &subagents,
            "behavioral_status": &tripped_status,
        });

        let payload_srv = snapshot_payload.clone();
        let _mock_pipe = MockPipeGuard::register(pipe_name.clone(), move |req| match req {
            GuardRequest::ConsoleSnapshot { .. } => Ok(GuardResponse::Ok {
                payload: payload_srv.clone(),
            }),
            GuardRequest::CertRevokeList { .. } => Ok(GuardResponse::Ok {
                payload: json!({
                    "revoked_certs": [],
                    "revoked_prefixes": [],
                }),
            }),
            other => Err(anyhow::anyhow!("unexpected mock guard request: {other:?}")),
        });

        let mut cfg = base_test_config(dir.path(), log_path);
        cfg.pipe_name = pipe_name;
        cfg.tui_mode = true;
        cfg.once = true;

        let frame = render_tui_frame(&cfg);
        assert!(
            frame.contains("Behavioral Anomaly Guard"),
            "frame:\n{frame}"
        );
        assert!(frame.contains("TRIPPED"), "frame:\n{frame}");
        assert!(frame.contains("denies=4"), "frame:\n{frame}");
        assert!(frame.contains("scrub_hits=2"), "frame:\n{frame}");
        assert!(frame.contains("lockdown"), "frame:\n{frame}");
        assert!(frame.contains("1700000500"), "frame:\n{frame}");

        assert!(frame.contains("Subagent Hierarchy Tree"), "frame:\n{frame}");
        assert!(frame.contains("Total: 2"), "frame:\n{frame}");
        assert!(frame.contains("worker-alpha"), "frame:\n{frame}");
        assert!(frame.contains("sub-alpha"), "frame:\n{frame}");
        assert!(frame.contains("quota=3/10"), "frame:\n{frame}");
        assert!(frame.contains("untrusted"), "frame:\n{frame}");
        assert!(frame.contains("workspace_confidential"), "frame:\n{frame}");
        assert!(frame.contains("escrow=active"), "frame:\n{frame}");
        assert!(frame.contains("|- "), "frame:\n{frame}");
        assert!(frame.contains("worker-beta"), "frame:\n{frame}");
        assert!(frame.contains("sub-beta"), "frame:\n{frame}");
        assert!(frame.contains("[REVOKED]"), "frame:\n{frame}");
        assert!(frame.contains("quota=1/inf"), "frame:\n{frame}");

        // Malicious ANSI escapes / control chars must be stripped from all rendered fields.
        assert!(!frame.contains("\x1b[2J"), "ESC[2J survived: {frame:?}");
        assert!(!frame.contains("\x1b]0;"), "OSC title survived: {frame:?}");
        assert!(!frame.contains('\x07'), "BEL survived: {frame:?}");
        assert!(!frame.contains('\r'), "CR survived: {frame:?}");
        assert!(!frame.contains('\u{009b}'), "C1 CSI survived: {frame:?}");

        // Also test ARMED (non-tripped) behavioral status.
        let armed_pipe = format!("mock://wardline_tui_armed_{}", Uuid::new_v4());
        let armed_status = BehavioralStatus {
            tripped: false,
            action: None,
            reason: None,
            cooldown_until_unix_s: None,
            recent_denies: 1,
            recent_scrub_hits: 0,
        };
        let mut armed_payload = snapshot_payload;
        armed_payload["behavioral_status"] =
            serde_json::to_value(armed_status).expect("serialize armed status");
        let armed_srv = armed_payload;
        let _armed_mock = MockPipeGuard::register(armed_pipe.clone(), move |req| match req {
            GuardRequest::ConsoleSnapshot { .. } => Ok(GuardResponse::Ok {
                payload: armed_srv.clone(),
            }),
            GuardRequest::CertRevokeList { .. } => Ok(GuardResponse::Ok {
                payload: json!({ "revoked_certs": [], "revoked_prefixes": [] }),
            }),
            other => Err(anyhow::anyhow!("unexpected mock guard request: {other:?}")),
        });
        cfg.pipe_name = armed_pipe;
        let armed_frame = render_tui_frame(&cfg);
        assert!(armed_frame.contains("ARMED"), "armed_frame:\n{armed_frame}");
        assert!(
            !armed_frame.contains("TRIPPED"),
            "armed_frame:\n{armed_frame}"
        );
    }

    #[test]
    fn console_ui_html_enforces_zero_cdn_zero_xss_and_exposes_v11_controls() {
        let lower = CONSOLE_UI_HTML.to_ascii_lowercase();
        let forbidden = [
            "innerhtml",
            "outerhtml",
            "insertadjacenthtml",
            "document.write",
            "eval(",
            "new function",
            "http://",
            "https://",
            "<script src",
            "<link ",
            "@import",
            "onclick=",
            "onchange=",
            "oninput=",
            "onsubmit=",
            "onload=",
            "onerror=\"",
            "onerror='",
            "onmouseover=",
            "javascript:",
        ];
        for pat in forbidden {
            assert!(
                !lower.contains(pat),
                "console_ui.html contains forbidden XSS/CDN pattern '{pat}'"
            );
        }

        // Verify v1.1 SOC console UI controls are present.
        assert!(CONSOLE_UI_HTML.contains("behavioralPill"));
        assert!(CONSOLE_UI_HTML.contains("Circuit Breaker"));
        assert!(CONSOLE_UI_HTML.contains("Subagent Hierarchy Tree"));
        assert!(CONSOLE_UI_HTML.contains("subagentContainer"));
        assert!(CONSOLE_UI_HTML.contains("/api/subagents/revoke"));
        assert!(CONSOLE_UI_HTML.contains("Cascade Revoke"));
        assert!(CONSOLE_UI_HTML.contains("SIEM Export"));
        assert!(CONSOLE_UI_HTML.contains("/api/export?format="));
        assert!(CONSOLE_UI_HTML.contains("URL.createObjectURL"));
        assert!(CONSOLE_UI_HTML.contains("URL.revokeObjectURL"));
        assert!(CONSOLE_UI_HTML.contains("exportCefBtn"));
        assert!(CONSOLE_UI_HTML.contains("exportOcsfBtn"));
        assert!(CONSOLE_UI_HTML.contains("exportOtlpBtn"));
        assert!(CONSOLE_UI_HTML.contains("exportSyslogBtn"));

        // S5B-M1: SSE client must authenticate via fetch Authorization header, never EventSource ?token=
        assert!(
            !CONSOLE_UI_HTML.contains("EventSource"),
            "console_ui.html must not use EventSource"
        );
        assert!(
            !CONSOLE_UI_HTML.contains("/api/events?token="),
            "console_ui.html must not transmit Bearer token in SSE URL query string"
        );
        assert!(CONSOLE_UI_HTML.contains("fetch('/api/events'"));
        assert!(CONSOLE_UI_HTML.contains("getReader()"));
        assert!(CONSOLE_UI_HTML.contains("TextDecoder"));
        assert!(CONSOLE_UI_HTML.contains("AbortController"));
    }

    #[test]
    fn get_export_rejects_payload_mutated_wal_preserving_hashes_with_409() {
        let dir = TempDirGuard::new("export_payload_tamper");
        let log_path = dir.path().join("audit.wlog");
        seed_wal(&log_path);

        let (_report, mut frames) =
            verify_and_read_log_frames(&log_path, None).expect("read seeded WAL");
        assert_eq!(frames.len(), 2);
        let orig_seq = frames[1].seq;
        let orig_prev = frames[1].prev_hash;
        let orig_hash = frames[1].record_hash;
        // Mutate the event payload while preserving original seq, prev_hash, and record_hash bytes.
        frames[1].event = AuditEvent::PolicyDecision {
            action: "exec:whoami".into(),
            decision: "deny".into(),
            reason: "forged decision payload".into(),
            rule_id: Some("exec.forged".into()),
            cert_id: None,
        };
        assert_eq!(frames[1].seq, orig_seq);
        assert_eq!(frames[1].prev_hash, orig_prev);
        assert_eq!(frames[1].record_hash, orig_hash);

        let mut wire = Vec::new();
        for frame in &frames {
            let mut cbor = Vec::new();
            ciborium::into_writer(frame, &mut cbor).expect("encode canonical AuditFrame CBOR");
            let len_u32 = u32::try_from(cbor.len()).expect("frame length fits u32");
            wire.extend_from_slice(&wardline_log::WAL_MAGIC);
            wire.extend_from_slice(&len_u32.to_le_bytes());
            wire.extend_from_slice(&cbor);
        }
        std::fs::write(&log_path, &wire).expect("write payload-mutated WAL");

        let cfg = base_test_config(dir.path(), log_path);
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let token = handle.auth_token().to_string();

        for fmt in ["cef", "ocsf", "otlp", "syslog"] {
            let (status, headers, body) = parse_http_response(&send_raw_http(
                addr,
                &format!(
                    "GET /api/export?format={fmt} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
                ),
            ));
            assert_eq!(
                status, 409,
                "expected 409 Conflict for payload-mutated WAL ({fmt}), got {status}: {body}"
            );
            assert_all_security_headers(&headers);
            let err_json: Value = serde_json::from_str(&body).expect("parse 409 JSON");
            assert_eq!(err_json["status"], "error");
            assert!(
                err_json["tamper_error"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty()),
                "missing tamper_error detail: {err_json}"
            );
        }

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn get_export_returns_413_when_wal_exceeds_size_limit() {
        let dir = TempDirGuard::new("export_oversized");
        let log_path = dir.path().join("huge.wlog");
        let f = std::fs::File::create(&log_path).expect("create huge WAL placeholder");
        f.set_len(MAX_CONSOLE_EXPORT_WAL_BYTES + 1)
            .expect("extend WAL file past console export limit");
        drop(f);

        let cfg = base_test_config(dir.path(), log_path);
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let token = handle.auth_token().to_string();

        let (status, headers, body) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/export?format=cef HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(
            status, 413,
            "expected 413 Payload Too Large, got {status}: {body}"
        );
        assert_all_security_headers(&headers);
        let err_json: Value = serde_json::from_str(&body).expect("parse 413 JSON");
        assert_eq!(err_json["status"], "error");
        assert!(
            err_json["error"]
                .as_str()
                .is_some_and(|s| s.contains("wardline audit export")),
            "expected CLI export guidance in 413 error: {err_json}"
        );

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn s5b_h1_panic_freeze_uses_safe_marker_rejects_non_regular_and_preserves_existing() {
        let dir = TempDirGuard::new("s5b_h1_panic");
        let root = std::fs::canonicalize(dir.path()).unwrap_or_else(|_| dir.path().to_path_buf());

        // Corrupt WAL fallback creates .tainted safely and subsequent freeze does not truncate it.
        let corrupt_log = root.join("corrupt.wlog");
        std::fs::write(&corrupt_log, b"corrupted-wal-bytes-not-cbor").expect("write corrupt WAL");
        let first = execute_panic_freeze(&corrupt_log, Some("initial corrupt freeze"))
            .expect("fallback freeze on corrupt WAL should succeed safely");
        assert_eq!(first["panic_frozen"], true);
        assert_eq!(first["already_frozen"], false);
        let marker = tainted_marker_path(&corrupt_log);
        let marker_v1 = std::fs::read_to_string(&marker).expect("read initial marker");
        assert!(marker_v1.contains("initial corrupt freeze"));

        let second = execute_panic_freeze(&corrupt_log, Some("attempt overwrite"))
            .expect("second panic freeze reports already frozen");
        assert_eq!(second["panic_frozen"], true);
        assert_eq!(second["already_frozen"], true);
        let marker_v2 = std::fs::read_to_string(&marker).expect("read preserved marker");
        assert_eq!(
            marker_v1, marker_v2,
            "existing forensic .tainted marker must never be truncated or overwritten"
        );

        // Non-regular directory at .tainted must fail closed instead of succeeding.
        let dir_log = root.join("nonreg.wlog");
        seed_wal(&dir_log);
        let dir_marker = tainted_marker_path(&dir_log);
        std::fs::create_dir_all(&dir_marker).expect("create dir at .tainted path");
        assert!(
            execute_panic_freeze(&dir_log, Some("dir marker")).is_err(),
            "directory at .tainted path must fail closed"
        );

        // Symlink at .tainted must fail closed without touching symlink target.
        #[cfg(unix)]
        {
            let sym_log = root.join("sym.wlog");
            seed_wal(&sym_log);
            let victim = root.join("victim.txt");
            std::fs::write(&victim, "untouched-victim").expect("write victim");
            let sym_marker = tainted_marker_path(&sym_log);
            std::os::unix::fs::symlink(&victim, &sym_marker).expect("symlink .tainted");
            assert!(
                execute_panic_freeze(&sym_log, Some("symlink attack")).is_err(),
                "symlink at .tainted must fail closed"
            );
            assert_eq!(
                std::fs::read_to_string(&victim).expect("read victim"),
                "untouched-victim"
            );
        }
    }

    #[test]
    fn s5b_h2_total_deadline_chunked_wire_cap_and_sse_subquota() {
        // 1. Hard total wall-clock deadline defeats Slowloris byte-trickle.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind deadline listener");
        let laddr = listener.local_addr().expect("deadline local_addr");
        let trickle_done = Arc::new(AtomicBool::new(false));
        let trickle_done_srv = Arc::clone(&trickle_done);
        let sender = thread::spawn(move || {
            if let Ok(mut client) = TcpStream::connect(laddr) {
                let slow_bytes = b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n";
                for &b in slow_bytes {
                    if trickle_done_srv.load(Ordering::Acquire) {
                        break;
                    }
                    if client.write_all(&[b]).is_err() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
        });
        let (mut srv_stream, _) = listener.accept().expect("accept trickle client");
        let start = Instant::now();
        let read_res = read_http_request(&mut srv_stream, start + Duration::from_millis(120));
        trickle_done.store(true, Ordering::Release);
        drop(srv_stream);
        let _ = sender.join();
        assert!(
            matches!(read_res, Err(HttpReadError::RequestTimeout)),
            "slow trickle must trigger HttpReadError::RequestTimeout"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "deadline must enforce hard wall-clock bound"
        );

        // 2. Chunked >256 chunks and chunk-extension wire-size amplification rejected with 413.
        let dir = TempDirGuard::new("s5b_h2_srv");
        let log_path = dir.path().join("audit.wlog");
        seed_wal(&log_path);
        let cfg = base_test_config(dir.path(), log_path);
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let token = handle.auth_token().to_string();

        let mut many_chunks = format!(
            "POST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        for _ in 0..=MAX_CHUNKS {
            many_chunks.push_str("1\r\na\r\n");
        }
        many_chunks.push_str("0\r\n\r\n");
        let (st_chunks, _, _) = parse_http_response(&send_raw_http(addr, &many_chunks));
        assert_eq!(st_chunks, 413, "chunk count > MAX_CHUNKS must return 413");

        // Chunk-extension wire amplification (> MAX_REQUEST_BYTES wire bytes for tiny decoded body).
        let mut amp_req = format!(
            "POST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        let ext = "x".repeat(2000);
        // 150 chunks * ~2010 bytes = ~301 KiB > MAX_REQUEST_BYTES (256 KiB), with chunk_count <= 256
        for _ in 0..150 {
            amp_req.push_str(&format!("1;{ext}\r\na\r\n"));
        }
        amp_req.push_str("0\r\n\r\n");
        let (st_amp, _, _) = parse_http_response(&send_raw_http(addr, &amp_req));
        assert_eq!(
            st_amp, 413,
            "chunk extension wire amplification must return 413"
        );

        // 3. Dedicated SSE sub-quota (MAX_SSE_CONNS = 8) rejects 9th SSE with 503 while
        // keeping control-plane GET/POST routes responsive.
        let sse_req = format!(
            "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        let mut sse_streams = Vec::with_capacity(MAX_SSE_CONNS);
        for _ in 0..MAX_SSE_CONNS {
            let mut s = TcpStream::connect(addr).expect("connect SSE slot");
            s.set_read_timeout(Some(Duration::from_secs(3)))
                .expect("set SSE slot timeout");
            s.write_all(sse_req.as_bytes()).expect("write SSE slot req");
            s.flush().expect("flush SSE slot req");
            let mut hdr = [0u8; 256];
            let n = s.read(&mut hdr).expect("read SSE 200 header");
            let head = String::from_utf8_lossy(&hdr[..n]);
            assert!(
                head.contains("200 OK") && head.contains("text/event-stream"),
                "expected active SSE stream, got: {head:?}"
            );
            sse_streams.push(s);
        }

        // 9th SSE stream must be rejected with 503 Service Unavailable.
        let (st_ninth, _, body_ninth) = parse_http_response(&send_raw_http(addr, &sse_req));
        assert_eq!(
            st_ninth, 503,
            "9th SSE stream must hit MAX_SSE_CONNS sub-quota: {body_ninth}"
        );

        // Control-plane GET /api/snapshot and POST /api/panic must NOT be starved.
        let (st_snap, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!(
                "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
            ),
        ));
        assert_eq!(
            st_snap, 200,
            "GET /api/snapshot must stay available when SSE slots are full"
        );

        let panic_body = r#"{"reason":"control plane not starved by SSE"}"#;
        let panic_req = format!(
            "POST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{panic_body}",
            panic_body.len()
        );
        let (st_panic, _, body_panic) = parse_http_response(&send_raw_http(addr, &panic_req));
        assert_eq!(
            st_panic, 200,
            "POST /api/panic must stay available when SSE slots are full: {body_panic}"
        );

        drop(sse_streams);
        handle.shutdown();
        handle.join();
    }

    #[test]
    fn s5b_m2_inspect_wal_summary_retains_bounded_tail_window() {
        let dir = TempDirGuard::new("s5b_m2_tail");
        let log_path = dir.path().join("many_frames.wlog");
        let total = (MAX_RECENT_EVENTS as u64) + 15;
        let writer = WalWriter::new(&log_path, None, 1).expect("create WalWriter");
        for i in 0..total {
            writer
                .append(
                    1_700_000_000_000 + i * 10,
                    AuditEvent::PolicyDecision {
                        action: format!("exec:cmd-{i}"),
                        decision: "allow".into(),
                        reason: "ok".into(),
                        rule_id: Some("exec.allow".into()),
                        cert_id: None,
                    },
                )
                .expect("append frame");
        }

        let summary = inspect_wal_summary(&log_path);
        assert!(summary.valid);
        assert_eq!(summary.total_frames, total);
        assert_eq!(summary.recent_events.len(), MAX_RECENT_EVENTS);
        assert_eq!(summary.recent_events[0].seq, 15);
        assert_eq!(summary.recent_events[MAX_RECENT_EVENTS - 1].seq, total - 1);
    }

    #[test]
    fn s5b_l1_host_and_origin_validate_bound_ip_port_and_http11_host_presence() {
        let addr_v4_alt = SocketAddr::from(([127, 0, 0, 2], 8789));
        let addr_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 8789));

        // Bound loopback IP + localhost accepted; mismatched loopback IP rejected.
        assert!(is_loopback_host("127.0.0.2", addr_v4_alt.ip()));
        assert!(is_loopback_host("localhost", addr_v4_alt.ip()));
        assert!(!is_loopback_host("127.0.0.1", addr_v4_alt.ip()));
        assert!(is_valid_loopback_origin(
            "http://127.0.0.2:8789",
            addr_v4_alt
        ));
        assert!(is_valid_loopback_origin(
            "http://localhost:8789",
            addr_v4_alt
        ));
        assert!(!is_valid_loopback_origin(
            "http://127.0.0.1:8789",
            addr_v4_alt
        ));
        assert!(is_valid_loopback_origin("http://[::1]:8789", addr_v6));
        assert!(!is_valid_loopback_origin("http://127.0.0.1:8789", addr_v6));

        // Missing Host rejected on HTTP/1.1; matching bound IP + port accepted; wrong port rejected.
        assert_eq!(
            check_host_header(&[], 1, addr_v4_alt).map_err(|(c, _, _)| c),
            Err(400)
        );
        assert!(check_host_header(&[], 0, addr_v4_alt).is_ok());
        assert!(check_host_header(
            &[("Host".to_string(), "127.0.0.2:8789".to_string())],
            1,
            addr_v4_alt
        )
        .is_ok());
        assert!(check_host_header(
            &[("Host".to_string(), "localhost:8789".to_string())],
            1,
            addr_v4_alt
        )
        .is_ok());
        assert_eq!(
            check_host_header(
                &[("Host".to_string(), "127.0.0.2".to_string())],
                1,
                addr_v4_alt
            )
            .map_err(|(c, _, _)| c),
            Err(403)
        );
        assert_eq!(
            check_host_header(
                &[("Host".to_string(), "127.0.0.1:8789".to_string())],
                1,
                addr_v4_alt
            )
            .map_err(|(c, _, _)| c),
            Err(403)
        );

        // Live server enforces Host presence and exact port.
        let dir = TempDirGuard::new("s5b_l1_live");
        let cfg = base_test_config(dir.path(), dir.path().join("audit.wlog"));
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let wrong_port = if port == 65534 { 65533 } else { 65534 };

        let (st_missing_host, _, _) =
            parse_http_response(&send_raw_http(addr, "GET /api/health HTTP/1.1\r\n\r\n"));
        assert_eq!(st_missing_host, 400);

        let (st_no_port, _, _) = parse_http_response(&send_raw_http(
            addr,
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        ));
        assert_eq!(st_no_port, 403);

        let (st_wrong_port, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{wrong_port}\r\n\r\n"),
        ));
        assert_eq!(st_wrong_port, 403);

        let (st_localhost, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!("GET /api/health HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"),
        ));
        assert_eq!(st_localhost, 200);

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn i4_con1_post_panic_and_health_succeed_when_all_32_general_slots_saturated() {
        let dir = TempDirGuard::new("i4_con1_emergency");
        let log_path = dir.path().join("audit.wlog");
        seed_wal(&log_path);

        let cfg = base_test_config(dir.path(), log_path.clone());
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let token = handle.auth_token().to_string();

        // Occupy all 32 general connection slots with incomplete HTTP request heads.
        let mut parked_sockets = Vec::with_capacity(MAX_CONCURRENT_CONNS);
        let partial_req = format!("GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
        for _ in 0..MAX_CONCURRENT_CONNS {
            let mut s = TcpStream::connect(addr).expect("connect general slot");
            s.set_write_timeout(Some(Duration::from_secs(2)))
                .expect("set write timeout");
            s.write_all(partial_req.as_bytes())
                .expect("write partial request");
            s.flush().expect("flush partial request");
            parked_sockets.push(s);
        }

        // Wait until all 32 general slots are actively held and a non-emergency GET /api/snapshot
        // hits the emergency-only slot gate and returns 503 Service Unavailable.
        let snap_req = format!(
            "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        let wait_deadline = Instant::now() + Duration::from_secs(4);
        let mut saw_503 = false;
        while Instant::now() < wait_deadline {
            let (st, _, _) = parse_http_response(&send_raw_http(addr, &snap_req));
            if st == 503 {
                saw_503 = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            saw_503,
            "expected GET /api/snapshot to receive 503 once all 32 general slots are saturated"
        );

        // Emergency slot MUST still serve GET /api/health immediately.
        let (st_health, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        ));
        assert_eq!(
            st_health, 200,
            "GET /api/health must succeed via emergency slots when all 32 general slots are full"
        );

        // Emergency slot MUST still serve authenticated POST /api/panic immediately.
        let panic_body = r#"{"reason":"emergency panic under full slot saturation"}"#;
        let panic_req = format!(
            "POST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{panic_body}",
            panic_body.len()
        );
        let (st_panic, _, resp_panic) = parse_http_response(&send_raw_http(addr, &panic_req));
        assert_eq!(
            st_panic, 200,
            "POST /api/panic must succeed even when all 32 general slots are occupied: {resp_panic}"
        );
        let panic_json: Value = serde_json::from_str(&resp_panic).expect("parse panic JSON");
        assert_eq!(panic_json["panic_frozen"], true);
        assert!(is_tainted_marker_present(&log_path));

        // Verify I4-CON-5: shutdown + join drains all 32 parked readers promptly via 250ms read slices
        // even while client sockets remain open.
        let stop_started = Instant::now();
        handle.shutdown();
        handle.join();
        assert!(
            stop_started.elapsed() < Duration::from_secs(4),
            "ConsoleHandle::join took too long to drain parked connections: {:?}",
            stop_started.elapsed()
        );
        drop(parked_sockets);
    }

    #[test]
    fn i4_con1_snapshot_cache_coalesces_and_invalidates_on_mutation() {
        use wardline_core::ProvenanceLabel;

        let dir = TempDirGuard::new("i4_con1_snap_cache");
        let log_path = dir.path().join("audit.wlog");
        seed_wal(&log_path);

        let pipe_name = format!("mock://wardline_snap_cache_{}", Uuid::new_v4());
        let snapshot_calls = Arc::new(AtomicUsize::new(0));
        let snapshot_calls_srv = Arc::clone(&snapshot_calls);
        let trusted_prov = ProvenanceLabel::new_trusted();
        let trusted_digest = trusted_prov.digest_hex();
        let snap_payload = json!({
            "distro": "win-x64",
            "policy_name": "cache-test",
            "session_phase": SessionPhase::Run,
            "provenance": &trusted_prov,
            "provenance_digest_hex": trusted_digest,
            "active_handles": 0,
            "escrow_active": false,
            "escrow_tx_id": Value::Null,
            "escrow_diff": Value::Null,
            "pending_approvals": [],
            "revoked_cert_count": 0,
            "revoked_prefix_count": 0,
            "panic_frozen": false,
            "subagents": [],
            "behavioral_status": Value::Null,
        });

        let _mock_pipe = MockPipeGuard::register(pipe_name.clone(), move |req| match req {
            GuardRequest::ConsoleSnapshot { .. } => {
                snapshot_calls_srv.fetch_add(1, Ordering::SeqCst);
                Ok(GuardResponse::Ok {
                    payload: snap_payload.clone(),
                })
            }
            GuardRequest::CertRevokeList { .. } => Ok(GuardResponse::Ok {
                payload: json!({
                    "revoked_certs": [],
                    "revoked_prefixes": [],
                }),
            }),
            GuardRequest::SubagentRevoke { .. } => Ok(GuardResponse::Ok {
                payload: json!({
                    "root_agent_id": "sub-1",
                    "revoked_agent_ids": ["sub-1"],
                    "rolled_back_escrows": 0,
                    "purged_handles": 0,
                }),
            }),
            other => Err(anyhow::anyhow!("unexpected request: {other:?}")),
        });

        let mut cfg = base_test_config(dir.path(), log_path);
        cfg.pipe_name = pipe_name;
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let token = handle.auth_token().to_string();

        let snap_req = format!(
            "GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        let t0 = Instant::now();
        let (st1, _, _) = parse_http_response(&send_raw_http(addr, &snap_req));
        let (st2, _, _) = parse_http_response(&send_raw_http(addr, &snap_req));
        let elapsed = t0.elapsed();
        assert_eq!(st1, 200);
        assert_eq!(st2, 200);
        let calls_before_mutate = snapshot_calls.load(Ordering::SeqCst);
        if elapsed < Duration::from_millis(400) {
            assert_eq!(
                calls_before_mutate, 1,
                "second /api/snapshot within cache TTL must reuse cached guard snapshot"
            );
        }

        // Mutating operator POST must immediately invalidate snapshot cache.
        let revoke_body = r#"{"agent_id":"sub-1","reason":"cache invalidation check"}"#;
        let revoke_req = format!(
            "POST /api/subagents/revoke HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{revoke_body}",
            revoke_body.len()
        );
        let (st_rev, _, _) = parse_http_response(&send_raw_http(addr, &revoke_req));
        assert_eq!(st_rev, 200);

        let (st3, _, _) = parse_http_response(&send_raw_http(addr, &snap_req));
        assert_eq!(st3, 200);
        assert_eq!(
            snapshot_calls.load(Ordering::SeqCst),
            calls_before_mutate + 1,
            "mutating operator route must invalidate cached guard snapshot"
        );

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn i5_f6_bare_lf_bare_cr_and_smuggled_headers_rejected() {
        struct SliceDeadlineReader<'a>(io::Cursor<&'a [u8]>);

        impl Read for SliceDeadlineReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.read(buf)
            }
        }

        impl DeadlineRead for SliceDeadlineReader<'_> {
            fn set_read_deadline_timeout(&mut self, _timeout: Duration) -> io::Result<()> {
                Ok(())
            }
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        let malformed_cases: &[(&str, &[u8])] = &[
            (
                "bare LF in request line",
                b"GET /api/health HTTP/1.1\nHost: 127.0.0.1:8789\r\n\r\n",
            ),
            (
                "bare LF between headers",
                b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8789\nX-Smuggle: 1\r\n\r\n",
            ),
            (
                "bare CR inside header",
                b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8789\rX-Smuggle: 1\r\n\r\n",
            ),
            (
                "embedded LF-LF request smuggling before CRLF-CRLF",
                b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8789\n\nPOST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:8789\r\n\r\n",
            ),
            (
                "bare LF inside chunked size line",
                b"POST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:8789\r\nTransfer-Encoding: chunked\r\n\r\n1\n;ext\r\na\r\n0\r\n\r\n",
            ),
        ];

        for (label, raw) in malformed_cases {
            let mut reader = SliceDeadlineReader(io::Cursor::new(*raw));
            let res = read_http_request(&mut reader, deadline);
            assert!(
                matches!(res, Err(HttpReadError::BadRequest(_))),
                "case '{label}' must be rejected as BadRequest"
            );
        }

        // Oversized chunk header line (> MAX_CHUNK_LINE_BYTES) is rejected cleanly.
        let mut oversized_chunk = b"POST /api/panic HTTP/1.1\r\nHost: 127.0.0.1:8789\r\nTransfer-Encoding: chunked\r\n\r\n1;".to_vec();
        oversized_chunk.resize(oversized_chunk.len() + MAX_CHUNK_LINE_BYTES + 16, b'x');
        oversized_chunk.extend_from_slice(b"\r\na\r\n0\r\n\r\n");
        let mut reader = SliceDeadlineReader(io::Cursor::new(&oversized_chunk));
        assert!(matches!(
            read_http_request(&mut reader, deadline),
            Err(HttpReadError::BadRequest(_))
        ));

        // Valid CRLF request parses cleanly.
        let valid = b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8789\r\n\r\n";
        let mut valid_reader = SliceDeadlineReader(io::Cursor::new(valid));
        let parsed =
            read_http_request(&mut valid_reader, deadline).expect("valid CRLF request must parse");
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.path, "/api/health");

        // End-to-end live server rejects bare-LF smuggling with 400 Bad Request.
        let dir = TempDirGuard::new("i5_f6_live");
        let cfg = base_test_config(dir.path(), dir.path().join("audit.wlog"));
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let (st_smuggle, _, _) = parse_http_response(&send_raw_http(
            addr,
            &format!("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\nX-Smuggle: 1\r\n\r\n"),
        ));
        assert_eq!(st_smuggle, 400);

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn i4_con3_live_sse_detects_history_rewrite_with_over_60_forged_frames() {
        let dir = TempDirGuard::new("i4_con3_rewrite");
        let log_path = dir.path().join("audit.wlog");

        // Seed initial valid WAL with 5 frames (seq 0..=4).
        {
            let writer = WalWriter::new(&log_path, None, 1).expect("create initial WalWriter");
            for i in 0..5u64 {
                writer
                    .append(
                        1_700_000_000_000 + i * 10,
                        AuditEvent::PolicyDecision {
                            action: format!("exec:orig-{i}"),
                            decision: "allow".into(),
                            reason: "original".into(),
                            rule_id: Some("exec.orig".into()),
                            cert_id: None,
                        },
                    )
                    .expect("append initial frame");
            }
        }

        let cfg = base_test_config(dir.path(), log_path.clone());
        let handle = start_console_server(cfg).expect("start console");
        let addr = handle.bind_addr();
        let port = addr.port();
        let token = handle.auth_token().to_string();

        let mut stream = TcpStream::connect(addr).expect("connect live SSE");
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("set SSE read timeout");
        let req = format!(
            "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).expect("write SSE request");
        stream.flush().expect("flush SSE request");

        // Wait until SSE has delivered initial frames up through seq 4 (checkpoint locked).
        let mut received = String::new();
        let mut chunk = [0u8; 4096];
        let init_deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < init_deadline {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    received.push_str(&String::from_utf8_lossy(&chunk[..n]));
                    if received.contains("exec:orig-4") {
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        assert!(
            received.contains("exec:orig-4"),
            "expected initial SSE wal frames through seq 4, got: {received}"
        );

        // Replace WAL with 65 newly forged valid frames (> MAX_RECENT_EVENTS=50, so seq 4
        // falls completely outside the 50-frame tail window [15..=64]).
        let forged_path = dir.path().join("forged.wlog");
        {
            let forged_writer =
                WalWriter::new(&forged_path, None, 1).expect("create forged WalWriter");
            for i in 0..65u64 {
                forged_writer
                    .append(
                        1_700_000_100_000 + i * 10,
                        AuditEvent::PolicyDecision {
                            action: format!("exec:forged-{i}"),
                            decision: "allow".into(),
                            reason: "forged history".into(),
                            rule_id: Some("exec.forged".into()),
                            cert_id: None,
                        },
                    )
                    .expect("append forged frame");
            }
        }
        let forged_bytes = std::fs::read(&forged_path).expect("read forged WAL bytes");
        let mut replaced = false;
        for _ in 0..20 {
            if std::fs::write(&log_path, &forged_bytes).is_ok() {
                replaced = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(replaced, "failed replacing WAL with forged history");

        // Same live SSE connection MUST detect the rewritten checkpoint at seq 4 and emit event: tamper.
        let mut after_rewrite = String::new();
        let tamper_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < tamper_deadline {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    after_rewrite.push_str(&String::from_utf8_lossy(&chunk[..n]));
                    if after_rewrite.contains("event: tamper") {
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        drop(stream);

        assert!(
            after_rewrite.contains("event: tamper"),
            "expected event: tamper on >60-frame history rewrite, got: {after_rewrite}"
        );

        handle.shutdown();
        handle.join();
    }

    #[test]
    fn i4_con4_export_concurrency_cap_and_symlink_rejection() {
        let active_exports = Arc::new(AtomicUsize::new(0));
        let g1 = try_acquire_conn_slot(&active_exports, MAX_CONCURRENT_EXPORTS)
            .expect("first export slot");
        let g2 = try_acquire_conn_slot(&active_exports, MAX_CONCURRENT_EXPORTS)
            .expect("second export slot");
        assert!(
            try_acquire_conn_slot(&active_exports, MAX_CONCURRENT_EXPORTS).is_none(),
            "third concurrent export must be rejected"
        );
        drop(g1);
        let g3 = try_acquire_conn_slot(&active_exports, MAX_CONCURRENT_EXPORTS)
            .expect("slot released after drop");
        drop(g2);
        drop(g3);
        assert_eq!(active_exports.load(Ordering::Acquire), 0);

        #[cfg(unix)]
        {
            let dir = TempDirGuard::new("i4_con4_symlink");
            let real_wal = dir.path().join("real.wlog");
            seed_wal(&real_wal);
            let sym_wal = dir.path().join("sym.wlog");
            std::os::unix::fs::symlink(&real_wal, &sym_wal).expect("create symlink WAL");

            let cfg = base_test_config(dir.path(), sym_wal);
            let handle = start_console_server(cfg).expect("start console");
            let addr = handle.bind_addr();
            let port = addr.port();
            let token = handle.auth_token().to_string();

            let (st, _, body) = parse_http_response(&send_raw_http(
                addr,
                &format!(
                    "GET /api/export?format=cef HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\r\n"
                ),
            ));
            assert_eq!(
                st, 409,
                "symlink WAL export must fail closed with 409 Conflict: {body}"
            );

            handle.shutdown();
            handle.join();
        }
    }
}
