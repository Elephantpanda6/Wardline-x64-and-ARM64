#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use wardline_core::TargetArch;
use wardline_platform::acl::protect_path_owner_only;
use wardline_platform::flock::file_identity;

use crate::lock::{FileReadLock, FileWriteLock};
use crate::LogError;

pub const WAL_MAGIC: [u8; 4] = *b"WLG1";
pub(crate) const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
const HASH_DOMAIN: &[u8] = b"wardline.wlog.v1\0";
const SEAL_DOMAIN: &[u8] = b"wardline.seal.v1\0";
const ARGV_DIGEST_DOMAIN: &[u8] = b"wardline.argv.v3\0";

pub fn compute_argv_digest_hex(executable: &str, args: &[String]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(ARGV_DIGEST_DOMAIN);
    h.update(&(executable.len() as u64).to_le_bytes());
    h.update(executable.as_bytes());
    for a in args {
        h.update(&(a.len() as u64).to_le_bytes());
        h.update(a.as_bytes());
    }
    hex::encode(h.finalize().as_bytes())
}

pub(crate) fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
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
pub(crate) const fn unix_open_nofollow_cloexec_flags() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        // O_NOFOLLOW (0o100000) | O_CLOEXEC (0o2000000)
        0o100000 | 0o2000000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        // O_NOFOLLOW (0o400000) | O_CLOEXEC (0o2000000)
        0o400000 | 0o2000000
    }
    #[cfg(target_os = "macos")]
    {
        // O_NOFOLLOW (0x0100) | O_CLOEXEC (0x1000000)
        0x0100 | 0x1000000
    }
    #[cfg(target_os = "freebsd")]
    {
        // O_NOFOLLOW (0x0100) | O_CLOEXEC (0x100000)
        0x0100 | 0x100000
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        0
    }
}

fn open_wal_file_for_write(path: &Path) -> Result<(File, bool), LogError> {
    let created_new = match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(LogError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to open WAL symlink or reparse point '{}'",
                        path.display()
                    ),
                )));
            }
            if !meta.is_file() {
                return Err(LogError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to open non-regular WAL target '{}'",
                        path.display()
                    ),
                )));
            }
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(LogError::Io(e)),
    };

    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(unix_open_nofollow_cloexec_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts.open(path)?;
    let opened_meta = file.metadata()?;
    if is_symlink_or_reparse(&opened_meta) {
        return Err(LogError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to use opened WAL symlink or reparse point '{}'",
                path.display()
            ),
        )));
    }
    if !opened_meta.is_file() {
        return Err(LogError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to use opened non-regular WAL target '{}'",
                path.display()
            ),
        )));
    }
    Ok((file, created_new))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuditEvent {
    SessionStarted {
        session_id: String,
        policy_name: String,
        distro: String,
    },
    ActionIntent {
        action_id: String,
        session_id: String,
        action: String,
        argv_digest_hex: String,
        isolation: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_subject: Option<String>,
    },
    ActionOutcome {
        action_id: String,
        session_id: String,
        action: String,
        decision: String,
        reason: String,
        exit_code: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_id: Option<String>,
    },
    PolicyDecision {
        action: String,
        decision: String,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_id: Option<String>,
    },
    SandboxSpawned {
        pid: u32,
        isolation: String,
        executable: String,
        emulation_prism: bool,
        acg_applied: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effective_isolation: Option<String>,
    },
    SandboxExited {
        pid: u32,
        exit_code: u32,
        timed_out: bool,
        oom_killed: bool,
        peak_memory_bytes: u64,
        #[serde(default)]
        stdout_truncated: bool,
        #[serde(default)]
        stderr_truncated: bool,
    },
    EgressRequest {
        method: String,
        destination: String,
        status: u16,
        bytes_transferred: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_id: Option<String>,
    },
    VaultAccess {
        grant_id: String,
        destination: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cert_id: Option<String>,
    },
    Checkpoint,
    PanicFreeze {
        reason: String,
    },
    ProvenanceRatcheted {
        session_id: String,
        integrity: String,
        confidentiality: String,
        source: String,
        provenance_digest_hex: String,
    },
    ProvenanceViolation {
        session_id: String,
        action: String,
        reason: String,
    },
    OpaqueHandleMinted {
        session_id: String,
        handle_id: String,
        confidentiality: String,
        byte_len: u64,
    },
    OpaqueHandleDereferenced {
        session_id: String,
        handle_id: String,
        sink: String,
    },
    EscrowStarted {
        session_id: String,
        tx_id: String,
        strategy: String,
    },
    EscrowCommitted {
        session_id: String,
        tx_id: String,
        files_changed: u64,
        diff_digest_hex: String,
    },
    EscrowRolledBack {
        session_id: String,
        tx_id: String,
        reason: String,
    },
    SessionPhaseChanged {
        session_id: String,
        from_phase: String,
        to_phase: String,
    },
    PolicyReloaded {
        old_digest_hex: String,
        new_digest_hex: String,
    },
    PolicyReloadRejected {
        reason: String,
    },
    PolicyReloadFailed {
        reason: String,
    },
    McpServerSpawned {
        server_name: String,
        isolation: String,
        pid: u32,
    },
    SubagentSpawned {
        session_id: String,
        agent_id: String,
        parent_agent_id: String,
        label: String,
        depth: u32,
        max_actions: Option<u64>,
        isolated_escrow: bool,
    },
    SubagentRevoked {
        session_id: String,
        root_agent_id: String,
        revoked_agent_ids: Vec<String>,
        reason: String,
    },
    AnomalyTripped {
        session_id: String,
        action: String,
        reason: String,
        cooldown_until_unix_s: u64,
    },
}

impl AuditEvent {
    pub fn rule_id(&self) -> Option<&str> {
        match self {
            AuditEvent::ActionOutcome { rule_id, .. }
            | AuditEvent::PolicyDecision { rule_id, .. }
            | AuditEvent::EgressRequest { rule_id, .. } => rule_id.as_deref(),
            _ => None,
        }
    }

    pub fn cert_id(&self) -> Option<&str> {
        match self {
            AuditEvent::ActionIntent { cert_id, .. }
            | AuditEvent::ActionOutcome { cert_id, .. }
            | AuditEvent::PolicyDecision { cert_id, .. }
            | AuditEvent::EgressRequest { cert_id, .. }
            | AuditEvent::VaultAccess { cert_id, .. } => cert_id.as_deref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFrame {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub timestamp_unix_ms: u64,
    pub arch: TargetArch,
    pub event: AuditEvent,
    pub record_hash: [u8; 32],
    pub seal_signature: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogVerifyReport {
    pub path: String,
    pub total_frames: u64,
    pub verified_seals: u64,
    pub head_hash_hex: String,
    pub merkle_root_hex: String,
    pub final_seq: Option<u64>,
    pub frozen: bool,
    pub valid: bool,
}

pub(crate) fn compute_record_hash_with_buf(
    seq: u64,
    prev_hash: &[u8; 32],
    timestamp_unix_ms: u64,
    arch: TargetArch,
    event: &AuditEvent,
    payload: &mut Vec<u8>,
) -> Result<[u8; 32], LogError> {
    payload.clear();
    ciborium::into_writer(&(arch, event), &mut *payload)
        .map_err(|e| LogError::Encoding(e.to_string()))?;

    let mut hasher = blake3::Hasher::new();
    hasher.update(HASH_DOMAIN);
    hasher.update(&seq.to_le_bytes());
    hasher.update(prev_hash);
    hasher.update(&timestamp_unix_ms.to_le_bytes());
    hasher.update(payload);
    Ok(*hasher.finalize().as_bytes())
}

pub(crate) fn compute_record_hash(
    seq: u64,
    prev_hash: &[u8; 32],
    timestamp_unix_ms: u64,
    arch: TargetArch,
    event: &AuditEvent,
) -> Result<[u8; 32], LogError> {
    let mut payload = Vec::with_capacity(256);
    compute_record_hash_with_buf(seq, prev_hash, timestamp_unix_ms, arch, event, &mut payload)
}

pub(crate) fn compute_seal_message(seq: u64, record_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SEAL_DOMAIN.len() + 40);
    msg.extend_from_slice(SEAL_DOMAIN);
    msg.extend_from_slice(&seq.to_le_bytes());
    msg.extend_from_slice(record_hash);
    msg
}

type ResolvedTailState = (u64, [u8; 32], u64, (u64, u64));

#[derive(Debug, Clone, Copy)]
struct TailCacheState {
    file_identity: (u64, u64),
    file_len: u64,
    mtime: SystemTime,
    next_seq: u64,
    prev_hash: [u8; 32],
    last_frame_offset: u64,
}

pub struct WalWriter {
    path: PathBuf,
    seal_key: Option<SigningKey>,
    seal_interval: u64,
    tail_cache: Mutex<Option<TailCacheState>>,
    frozen: AtomicBool,
}

impl WalWriter {
    pub fn new(
        path: impl Into<PathBuf>,
        seal_key_seed: Option<[u8; 32]>,
        seal_interval: u64,
    ) -> Result<Self, LogError> {
        let path = path.into();
        if crate::freeze::is_tainted_marker_present(&path) {
            return Err(LogError::PanicFrozen(format!(
                "tainted marker present for '{}'",
                path.display()
            )));
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(LogError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing to open WAL symlink or reparse point '{}'",
                            path.display()
                        ),
                    )));
                }
                if !meta.is_file() {
                    return Err(LogError::Io(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing to open non-regular WAL target '{}'",
                            path.display()
                        ),
                    )));
                }
                let (_, frames) = verify_and_read_log_frames(&path, None)?;
                crate::freeze::check_not_frozen(&path, &frames)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(LogError::Io(e)),
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        Ok(Self {
            path,
            seal_key: seal_key_seed.map(|s| SigningKey::from_bytes(&s)),
            seal_interval: seal_interval.max(1),
            tail_cache: Mutex::new(None),
            frozen: AtomicBool::new(false),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn acquire_locked_wal_for_write(&self) -> Result<FileWriteLock, LogError> {
        let open_and_lock = || -> Result<FileWriteLock, LogError> {
            let (file, created_new) = open_wal_file_for_write(&self.path)?;
            if created_new {
                let _ = protect_path_owner_only(&self.path);
            }
            FileWriteLock::acquire_exclusive(file).map_err(LogError::Io)
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            for attempt in 0..2u8 {
                let locked = open_and_lock()?;
                let locked_id = file_identity(&locked)?;
                let path_matches = match std::fs::symlink_metadata(&self.path) {
                    Ok(meta) => {
                        if is_symlink_or_reparse(&meta) || !meta.is_file() {
                            return Err(LogError::Io(std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                format!(
                                    "refusing to write WAL symlink/reparse/non-regular target '{}'",
                                    self.path.display()
                                ),
                            )));
                        }
                        (meta.dev(), meta.ino()) == locked_id
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Err(e) => return Err(LogError::Io(e)),
                };
                if path_matches {
                    return Ok(locked);
                }
                if attempt == 1 {
                    return Err(LogError::Io(std::io::Error::other(format!(
                        "WAL path '{}' rotated concurrently while acquiring lock",
                        self.path.display()
                    ))));
                }
                drop(locked);
            }
            unreachable!("loop returns on attempt 0 or 1")
        }
        #[cfg(not(unix))]
        {
            open_and_lock()
        }
    }

    fn resolve_tail_state(&self, file: &mut File) -> Result<ResolvedTailState, LogError> {
        let meta = file.metadata()?;
        let file_len = meta.len();
        let file_mtime = meta.modified().ok();
        let file_id = file_identity(file)?;
        let cached = self.tail_cache.lock().ok().and_then(|g| *g);

        if let Some(state) = cached.filter(|s| s.file_identity == file_id) {
            if file_len == state.file_len
                && file_mtime == Some(state.mtime)
                && verify_cached_tail_frame(file, &state, file_len)?
            {
                return Ok((state.next_seq, state.prev_hash, file_len, file_id));
            }
            if file_len > state.file_len
                && state.next_seq > 0
                && verify_cached_tail_frame(file, &state, state.file_len)?
            {
                let (next_seq, prev_hash, tail_offset) =
                    scan_tail_state(file, state.file_len, state.next_seq, state.prev_hash)?;
                return Ok((next_seq, prev_hash, tail_offset, file_id));
            }
        }

        let (next_seq, prev_hash, tail_offset) = scan_tail_state(file, 0, 0, [0u8; 32])?;
        Ok((next_seq, prev_hash, tail_offset, file_id))
    }

    pub fn append(
        &self,
        timestamp_unix_ms: u64,
        event: AuditEvent,
    ) -> Result<AuditFrame, LogError> {
        self.append_inner(timestamp_unix_ms, event, false)
    }

    /// Group-commits a batch of events under a single exclusive WAL lock and single `sync_data()`.
    pub fn append_batch(&self, items: &[(u64, AuditEvent)]) -> Result<Vec<AuditFrame>, LogError> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if self.frozen.load(Ordering::Acquire)
            || crate::freeze::is_tainted_marker_present(&self.path)
        {
            return Err(LogError::PanicFrozen(format!(
                "refusing WAL batch append: panic freeze active for '{}'",
                self.path.display()
            )));
        }

        let mut locked = self.acquire_locked_wal_for_write()?;
        if crate::freeze::is_tainted_marker_present(&self.path) {
            return Err(LogError::PanicFrozen(format!(
                "refusing WAL batch append: tainted marker active for '{}'",
                self.path.display()
            )));
        }
        let (mut next_seq, mut prev_hash, tail_offset, file_id) =
            self.resolve_tail_state(&mut locked)?;

        let mut frames = Vec::with_capacity(items.len());
        let mut wire_buf = Vec::with_capacity(items.len() * 256);
        let mut payload_buf = Vec::with_capacity(256);
        let mut cbor_bytes = Vec::with_capacity(512);
        let host_arch = TargetArch::host();
        let mut froze_in_batch = false;
        let mut last_frame_rel_offset = 0usize;

        for (ts_ms, ev) in items {
            if froze_in_batch {
                return Err(LogError::PanicFrozen(
                    "cannot append events after PanicFreeze in batch".into(),
                ));
            }
            let record_hash = compute_record_hash_with_buf(
                next_seq,
                &prev_hash,
                *ts_ms,
                host_arch,
                ev,
                &mut payload_buf,
            )?;
            let should_seal = matches!(
                ev,
                AuditEvent::Checkpoint
                    | AuditEvent::SessionStarted { .. }
                    | AuditEvent::PanicFreeze { .. }
            ) || ((next_seq + 1) % self.seal_interval == 0);
            let seal_signature = if should_seal {
                self.seal_key.as_ref().map(|sk| {
                    let msg = compute_seal_message(next_seq, &record_hash);
                    sk.sign(&msg).to_bytes().to_vec()
                })
            } else {
                None
            };
            if matches!(ev, AuditEvent::PanicFreeze { .. }) {
                froze_in_batch = true;
            }
            let frame = AuditFrame {
                seq: next_seq,
                prev_hash,
                timestamp_unix_ms: *ts_ms,
                arch: host_arch,
                event: ev.clone(),
                record_hash,
                seal_signature,
            };
            cbor_bytes.clear();
            ciborium::into_writer(&frame, &mut cbor_bytes)
                .map_err(|e| LogError::Encoding(e.to_string()))?;
            if cbor_bytes.is_empty() || cbor_bytes.len() > MAX_FRAME_LEN {
                return Err(LogError::Encoding(format!(
                    "frame CBOR length {} out of bounds (1..={MAX_FRAME_LEN})",
                    cbor_bytes.len()
                )));
            }
            let len_u32 = u32::try_from(cbor_bytes.len())
                .map_err(|_| LogError::Encoding("frame exceeds u32 max".into()))?;
            last_frame_rel_offset = wire_buf.len();
            wire_buf.extend_from_slice(&WAL_MAGIC);
            wire_buf.extend_from_slice(&len_u32.to_le_bytes());
            wire_buf.extend_from_slice(&cbor_bytes);

            prev_hash = record_hash;
            next_seq += 1;
            frames.push(frame);
        }

        locked.seek(SeekFrom::Start(tail_offset))?;
        if let Err(err) = locked
            .write_all(&wire_buf)
            .and_then(|()| locked.sync_data())
        {
            let _ = locked.set_len(tail_offset);
            let _ = locked.sync_all();
            if let Ok(mut cache) = self.tail_cache.lock() {
                *cache = None;
            }
            return Err(LogError::Io(err));
        }

        if froze_in_batch {
            self.frozen.store(true, Ordering::Release);
        }

        let new_meta = locked.metadata()?;
        let new_len = new_meta.len();
        let new_mtime = new_meta.modified().ok();
        let new_last_frame_offset = tail_offset + last_frame_rel_offset as u64;
        if let Ok(mut cache) = self.tail_cache.lock() {
            *cache = new_mtime.map(|mtime| TailCacheState {
                file_identity: file_id,
                file_len: new_len,
                mtime,
                next_seq,
                prev_hash,
                last_frame_offset: new_last_frame_offset,
            });
        }

        Ok(frames)
    }

    pub(crate) fn append_panic_freeze(
        &self,
        timestamp_unix_ms: u64,
        reason: String,
    ) -> Result<AuditFrame, LogError> {
        self.append_inner(timestamp_unix_ms, AuditEvent::PanicFreeze { reason }, true)
    }

    fn append_inner(
        &self,
        timestamp_unix_ms: u64,
        event: AuditEvent,
        allow_with_tainted_marker: bool,
    ) -> Result<AuditFrame, LogError> {
        if self.frozen.load(Ordering::Acquire)
            || (!allow_with_tainted_marker && crate::freeze::is_tainted_marker_present(&self.path))
        {
            return Err(LogError::PanicFrozen(format!(
                "refusing WAL append: panic freeze active for '{}'",
                self.path.display()
            )));
        }

        let mut locked = self.acquire_locked_wal_for_write()?;
        if !allow_with_tainted_marker && crate::freeze::is_tainted_marker_present(&self.path) {
            return Err(LogError::PanicFrozen(format!(
                "refusing WAL append: tainted marker active for '{}'",
                self.path.display()
            )));
        }
        let (next_seq, prev_hash, tail_offset, file_id) = self.resolve_tail_state(&mut locked)?;

        let record_hash = compute_record_hash(
            next_seq,
            &prev_hash,
            timestamp_unix_ms,
            TargetArch::host(),
            &event,
        )?;

        let should_seal = matches!(
            event,
            AuditEvent::Checkpoint
                | AuditEvent::SessionStarted { .. }
                | AuditEvent::PanicFreeze { .. }
        ) || ((next_seq + 1) % self.seal_interval == 0);
        let seal_signature = if should_seal {
            self.seal_key.as_ref().map(|sk| {
                let msg = compute_seal_message(next_seq, &record_hash);
                sk.sign(&msg).to_bytes().to_vec()
            })
        } else {
            None
        };

        let frame = AuditFrame {
            seq: next_seq,
            prev_hash,
            timestamp_unix_ms,
            arch: TargetArch::host(),
            event,
            record_hash,
            seal_signature,
        };

        let mut cbor_bytes = Vec::with_capacity(256);
        ciborium::into_writer(&frame, &mut cbor_bytes)
            .map_err(|e| LogError::Encoding(e.to_string()))?;
        if cbor_bytes.is_empty() || cbor_bytes.len() > MAX_FRAME_LEN {
            return Err(LogError::Encoding(format!(
                "frame CBOR length {} out of bounds (1..={MAX_FRAME_LEN})",
                cbor_bytes.len()
            )));
        }
        let len_u32 = u32::try_from(cbor_bytes.len())
            .map_err(|_| LogError::Encoding("frame exceeds u32 max".into()))?;
        let mut wire_buf = Vec::with_capacity(8 + cbor_bytes.len());
        wire_buf.extend_from_slice(&WAL_MAGIC);
        wire_buf.extend_from_slice(&len_u32.to_le_bytes());
        wire_buf.extend_from_slice(&cbor_bytes);

        locked.seek(SeekFrom::Start(tail_offset))?;
        if let Err(err) = locked.write_all(&wire_buf).and_then(|()| locked.sync_all()) {
            let _ = locked.set_len(tail_offset);
            let _ = locked.sync_all();
            if let Ok(mut cache) = self.tail_cache.lock() {
                *cache = None;
            }
            return Err(LogError::Io(err));
        }

        if matches!(frame.event, AuditEvent::PanicFreeze { .. }) {
            self.frozen.store(true, Ordering::Release);
        }

        let new_meta = locked.metadata()?;
        let new_len = new_meta.len();
        let new_mtime = new_meta.modified().ok();
        if let Ok(mut cache) = self.tail_cache.lock() {
            *cache = new_mtime.map(|mtime| TailCacheState {
                file_identity: file_id,
                file_len: new_len,
                mtime,
                next_seq: next_seq + 1,
                prev_hash: record_hash,
                last_frame_offset: tail_offset,
            });
        }

        Ok(frame)
    }
}

fn verify_cached_tail_frame(
    file: &mut File,
    state: &TailCacheState,
    expected_end_offset: u64,
) -> Result<bool, LogError> {
    if state.next_seq == 0 || state.last_frame_offset >= expected_end_offset {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(state.last_frame_offset))?;
    let mut reader = BufReader::with_capacity(512, file);
    match read_next_frame(&mut reader, state.last_frame_offset) {
        Ok(Some((frame, next_off))) => {
            if matches!(frame.event, AuditEvent::PanicFreeze { .. }) {
                return Err(LogError::PanicFrozen(format!(
                    "audit log frozen in hash chain at seq={}",
                    frame.seq
                )));
            }
            if frame.seq != state.next_seq - 1
                || frame.record_hash != state.prev_hash
                || next_off != expected_end_offset
            {
                return Ok(false);
            }
            let expected_hash = compute_record_hash(
                frame.seq,
                &frame.prev_hash,
                frame.timestamp_unix_ms,
                frame.arch,
                &frame.event,
            )?;
            Ok(expected_hash == frame.record_hash)
        }
        Ok(None) | Err(LogError::CorruptFrame(_, _)) => Ok(false),
        Err(e) => Err(e),
    }
}

pub(crate) fn decode_canonical_frame(payload: &[u8], offset: u64) -> Result<AuditFrame, LogError> {
    let mut slice = payload;
    let frame: AuditFrame = ciborium::from_reader(&mut slice)
        .map_err(|e| LogError::CorruptFrame(offset, format!("CBOR decode failure: {e}")))?;
    if !slice.is_empty() {
        return Err(LogError::CorruptFrame(
            offset,
            format!("trailing {} bytes after CBOR frame", slice.len()),
        ));
    }
    // Enforce canonical CBOR round-trip so fixed-length array headers (e.g. [u8; 32] length byte)
    // and non-minimal/unknown-field encodings cannot be mutated without failing verification.
    let mut canonical = Vec::with_capacity(payload.len());
    ciborium::into_writer(&frame, &mut canonical).map_err(|e| LogError::Encoding(e.to_string()))?;
    if canonical != payload {
        return Err(LogError::CorruptFrame(
            offset,
            "non-canonical or tampered CBOR frame bytes".into(),
        ));
    }
    Ok(frame)
}

fn read_next_frame<R: Read>(
    reader: &mut R,
    offset: u64,
) -> Result<Option<(AuditFrame, u64)>, LogError> {
    let mut magic = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match reader.read(&mut magic[got..]) {
            Ok(0) => {
                if got == 0 {
                    return Ok(None);
                }
                return Err(LogError::CorruptFrame(
                    offset,
                    "truncated frame magic at EOF".into(),
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(LogError::Io(e)),
        }
    }
    if magic != WAL_MAGIC {
        return Err(LogError::CorruptFrame(
            offset,
            format!("expected magic WLG1, found {:?}", magic),
        ));
    }
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            LogError::CorruptFrame(offset, format!("truncated frame length: {e}"))
        } else {
            LogError::Io(e)
        }
    })?;
    let frame_len = u32::from_le_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_FRAME_LEN {
        return Err(LogError::CorruptFrame(
            offset,
            format!("invalid frame length {frame_len}"),
        ));
    }
    let mut payload = Vec::with_capacity(frame_len.min(64 * 1024));
    let n = reader
        .by_ref()
        .take(frame_len as u64)
        .read_to_end(&mut payload)
        .map_err(LogError::Io)?;
    if n != frame_len {
        return Err(LogError::CorruptFrame(
            offset,
            format!("truncated frame body: expected {frame_len} bytes, got {n}"),
        ));
    }

    let frame = decode_canonical_frame(&payload, offset)?;
    let next_offset = offset + 8 + frame_len as u64;
    Ok(Some((frame, next_offset)))
}

fn scan_tail_state(
    file: &mut File,
    start_offset: u64,
    start_seq: u64,
    start_prev_hash: [u8; 32],
) -> Result<(u64, [u8; 32], u64), LogError> {
    file.seek(SeekFrom::Start(start_offset))?;
    let mut reader = BufReader::new(file);
    let mut offset = start_offset;
    let mut next_seq = start_seq;
    let mut prev_hash = start_prev_hash;

    while let Some((frame, next_off)) = read_next_frame(&mut reader, offset)? {
        if matches!(frame.event, AuditEvent::PanicFreeze { .. }) {
            return Err(LogError::PanicFrozen(format!(
                "audit log frozen in hash chain at seq={}",
                frame.seq
            )));
        }
        if frame.seq != next_seq {
            return Err(LogError::ChainTamper(
                frame.seq,
                format!("expected seq {next_seq}, got {}", frame.seq),
            ));
        }
        if frame.prev_hash != prev_hash {
            return Err(LogError::ChainTamper(
                frame.seq,
                "tail prev_hash mismatch while appending".into(),
            ));
        }
        let expected_hash = compute_record_hash(
            frame.seq,
            &frame.prev_hash,
            frame.timestamp_unix_ms,
            frame.arch,
            &frame.event,
        )?;
        if expected_hash != frame.record_hash {
            return Err(LogError::ChainTamper(
                frame.seq,
                "tail frame record_hash mismatch".into(),
            ));
        }
        next_seq += 1;
        prev_hash = frame.record_hash;
        offset = next_off;
    }

    Ok((next_seq, prev_hash, offset))
}

pub fn read_log_frames(path: &Path) -> Result<Vec<AuditFrame>, LogError> {
    let file = File::open(path)?;
    let locked = FileReadLock::acquire_shared(file)?;
    let mut reader = BufReader::new(&*locked);
    let mut offset = 0u64;
    let mut frames = Vec::new();
    while let Some((frame, next_off)) = read_next_frame(&mut reader, offset)? {
        frames.push(frame);
        offset = next_off;
    }
    Ok(frames)
}

#[derive(Clone, Copy)]
enum FrameCollectMode {
    None,
    All,
    TailWindow(usize),
}

fn verify_log_file_inner(
    path: &Path,
    expected_seal_pubkey: Option<&[u8; 32]>,
    collect_mode: FrameCollectMode,
    expected_checkpoint: Option<(u64, [u8; 32])>,
) -> Result<(LogVerifyReport, Vec<AuditFrame>), LogError> {
    let file = File::open(path)?;
    let locked = FileReadLock::acquire_shared(file)?;
    let mut reader = BufReader::new(&*locked);
    let mut offset = 0u64;
    let mut expected_seq = 0u64;
    let mut expected_prev = [0u8; 32];
    let mut verified_seals = 0u64;
    let mut last_frame_sealed = false;
    let mut unclosed_session = false;
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    let mut frames: Vec<AuditFrame> = Vec::new();
    let mut tail_ring: std::collections::VecDeque<AuditFrame> = match collect_mode {
        FrameCollectMode::TailWindow(cap) => {
            std::collections::VecDeque::with_capacity(cap.min(1024))
        }
        _ => std::collections::VecDeque::new(),
    };
    let mut saw_freeze = false;
    let mut saw_expected_checkpoint = false;

    let vk = match expected_seal_pubkey {
        Some(bytes) => Some(VerifyingKey::from_bytes(bytes).map_err(|_| LogError::InvalidSeal(0))?),
        None => None,
    };

    while let Some((frame, next_off)) = read_next_frame(&mut reader, offset)? {
        if saw_freeze {
            return Err(LogError::PanicFrozen(format!(
                "log extended after panic freeze at seq={}",
                frame.seq
            )));
        }
        if frame.seq != expected_seq {
            return Err(LogError::ChainTamper(
                frame.seq,
                format!("expected contiguous seq {expected_seq}, got {}", frame.seq),
            ));
        }
        if frame.prev_hash != expected_prev {
            return Err(LogError::ChainTamper(
                frame.seq,
                "broken prev_hash link".into(),
            ));
        }

        let recomputed = compute_record_hash(
            frame.seq,
            &frame.prev_hash,
            frame.timestamp_unix_ms,
            frame.arch,
            &frame.event,
        )?;
        if recomputed != frame.record_hash {
            return Err(LogError::ChainTamper(
                frame.seq,
                "BLAKE3 record digest mismatch (frame altered)".into(),
            ));
        }

        if let Some((cp_seq, cp_hash)) = expected_checkpoint {
            if frame.seq == cp_seq {
                if frame.record_hash != cp_hash {
                    return Err(LogError::ChainTamper(
                        cp_seq,
                        format!(
                            "checkpoint hash mismatch at seq {cp_seq} (expected {}, got {}; history rewrite detected)",
                            hex::encode(cp_hash),
                            hex::encode(frame.record_hash)
                        ),
                    ));
                }
                saw_expected_checkpoint = true;
            }
        }

        last_frame_sealed = false;
        match frame.event {
            AuditEvent::SessionStarted { .. } => unclosed_session = true,
            AuditEvent::Checkpoint | AuditEvent::PanicFreeze { .. } => unclosed_session = false,
            _ => {}
        }

        if let Some(ref verifying_key) = vk {
            if let Some(sig_bytes) = &frame.seal_signature {
                let sig_arr: [u8; 64] = sig_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| LogError::InvalidSeal(frame.seq))?;
                let sig = Signature::from_bytes(&sig_arr);
                let msg = compute_seal_message(frame.seq, &frame.record_hash);
                verifying_key
                    .verify_strict(&msg, &sig)
                    .map_err(|_| LogError::InvalidSeal(frame.seq))?;
                verified_seals += 1;
                last_frame_sealed = true;
            } else if matches!(
                frame.event,
                AuditEvent::Checkpoint
                    | AuditEvent::SessionStarted { .. }
                    | AuditEvent::PanicFreeze { .. }
            ) {
                return Err(LogError::InvalidSeal(frame.seq));
            }
        }

        if matches!(frame.event, AuditEvent::PanicFreeze { .. }) {
            saw_freeze = true;
        }
        hashes.push(frame.record_hash);
        expected_prev = frame.record_hash;
        expected_seq += 1;
        offset = next_off;
        match collect_mode {
            FrameCollectMode::None => {}
            FrameCollectMode::All => frames.push(frame),
            FrameCollectMode::TailWindow(cap) if cap > 0 => {
                if tail_ring.len() == cap {
                    tail_ring.pop_front();
                }
                tail_ring.push_back(frame);
            }
            FrameCollectMode::TailWindow(_) => {}
        }
    }

    if let Some((cp_seq, _)) = expected_checkpoint {
        if !saw_expected_checkpoint {
            return Err(LogError::ChainTamper(
                cp_seq,
                format!(
                    "audit log truncated before expected checkpoint seq {cp_seq} (total_frames={expected_seq})"
                ),
            ));
        }
    }

    if vk.is_some() {
        if expected_seq == 0 || verified_seals == 0 {
            return Err(LogError::InvalidSeal(0));
        }
        if !last_frame_sealed {
            return Err(LogError::InvalidSeal(expected_seq - 1));
        }
        if unclosed_session {
            return Err(LogError::ChainTamper(
                expected_seq - 1,
                "session missing closing checkpoint (log truncated)".into(),
            ));
        }
    }

    let merkle_root_hex =
        hex::encode(crate::merkle::MerkleTree::from_record_hashes(&hashes).root());
    let frozen = saw_freeze || crate::freeze::is_tainted_marker_present(path);

    let report = LogVerifyReport {
        path: path.display().to_string(),
        total_frames: expected_seq,
        verified_seals,
        head_hash_hex: hex::encode(expected_prev),
        merkle_root_hex,
        final_seq: if expected_seq == 0 {
            None
        } else {
            Some(expected_seq - 1)
        },
        frozen,
        valid: true,
    };
    let out_frames = match collect_mode {
        FrameCollectMode::TailWindow(_) => tail_ring.into_iter().collect(),
        _ => frames,
    };
    Ok((report, out_frames))
}

/// Verifies the full WAL hash chain, canonical CBOR encoding, optional Ed25519 seals,
/// and terminal `PanicFreeze` invariant from a single open file handle while accumulating
/// every verified [`AuditFrame`] in one pass (eliminating verify-then-read TOCTOU).
pub fn verify_and_read_log_frames(
    path: &Path,
    expected_seal_pubkey: Option<&[u8; 32]>,
) -> Result<(LogVerifyReport, Vec<AuditFrame>), LogError> {
    verify_log_file_inner(path, expected_seal_pubkey, FrameCollectMode::All, None)
}

/// Verifies the full WAL hash chain and seals in a single streaming pass while keeping
/// at most `max_tail` most-recent [`AuditFrame`] records in memory (bounded-RAM tail window).
pub fn verify_log_file_tail_window(
    path: &Path,
    expected_seal_pubkey: Option<&[u8; 32]>,
    max_tail: usize,
) -> Result<(LogVerifyReport, Vec<AuditFrame>), LogError> {
    verify_log_file_tail_window_with_checkpoint(path, expected_seal_pubkey, max_tail, None)
}

/// Verifies the full WAL hash chain and seals in a single streaming pass while keeping
/// at most `max_tail` most-recent [`AuditFrame`] records in memory and pinning an earlier
/// observed checkpoint `(seq, record_hash)` against full-history rewrite or truncation.
pub fn verify_log_file_tail_window_with_checkpoint(
    path: &Path,
    expected_seal_pubkey: Option<&[u8; 32]>,
    max_tail: usize,
    expected_checkpoint: Option<(u64, [u8; 32])>,
) -> Result<(LogVerifyReport, Vec<AuditFrame>), LogError> {
    verify_log_file_inner(
        path,
        expected_seal_pubkey,
        FrameCollectMode::TailWindow(max_tail),
        expected_checkpoint,
    )
}

pub fn verify_log_file(
    path: &Path,
    expected_seal_pubkey: Option<&[u8; 32]>,
) -> Result<LogVerifyReport, LogError> {
    verify_log_file_inner(path, expected_seal_pubkey, FrameCollectMode::None, None)
        .map(|(report, _)| report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::sync::Arc;

    #[test]
    fn concurrent_writers_produce_valid_hash_chain_and_detects_tamper() {
        let log_path =
            std::env::temp_dir().join(format!("wardline_wal_test_{}.wlog", std::process::id()));
        let _ = std::fs::remove_file(&log_path);

        let seed = [0x42u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key().to_bytes();

        let writer = Arc::new(WalWriter::new(&log_path, Some(seed), 4).unwrap());
        let mut handles = Vec::new();
        for t in 0..4u32 {
            let w = Arc::clone(&writer);
            handles.push(std::thread::spawn(move || {
                for i in 0..5u32 {
                    w.append(
                        1_700_000_000_000 + u64::from(t * 100 + i),
                        AuditEvent::PolicyDecision {
                            action: format!("act_{t}_{i}"),
                            decision: "allow".into(),
                            reason: "ok".into(),
                            rule_id: None,
                            cert_id: None,
                        },
                    )
                    .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let report = verify_log_file(&log_path, Some(&vk)).unwrap();
        assert_eq!(report.total_frames, 20);
        assert_eq!(report.verified_seals, 5);
        assert!(report.valid);

        let mut raw = std::fs::read(&log_path).unwrap();
        let mid = raw.len() / 2;
        raw[mid] ^= 0xFF;
        std::fs::write(&log_path, &raw).unwrap();
        assert!(verify_log_file(&log_path, Some(&vk)).is_err());

        let _ = std::fs::remove_file(&log_path);
    }

    #[test]
    fn intent_outcome_and_panic_freeze_enforced_fail_closed() {
        let dir = std::env::temp_dir().join(format!("wardline_freeze_t_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("audit.wlog");

        let seed = [0x11u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key().to_bytes();

        let writer = WalWriter::new(&log_path, Some(seed), 1).unwrap();
        let digest = compute_argv_digest_hex("whoami.exe", &["/all".into()]);
        assert_eq!(digest.len(), 64);

        writer
            .append(
                1000,
                AuditEvent::ActionIntent {
                    action_id: "act-1".into(),
                    session_id: "sess-1".into(),
                    action: "exec:whoami.exe".into(),
                    argv_digest_hex: digest,
                    isolation: "L1".into(),
                    cert_id: None,
                    cert_subject: None,
                },
            )
            .unwrap();
        writer
            .append(
                1001,
                AuditEvent::ActionOutcome {
                    action_id: "act-1".into(),
                    session_id: "sess-1".into(),
                    action: "exec:whoami.exe".into(),
                    decision: "allow".into(),
                    reason: "ok".into(),
                    exit_code: Some(0),
                    rule_id: None,
                    cert_id: None,
                },
            )
            .unwrap();

        let cp = crate::merkle::create_signed_checkpoint(&log_path, seed, 1002).unwrap();
        let report =
            crate::merkle::verify_checkpoint_against_log(&log_path, &cp, &vk, Some(&vk)).unwrap();
        assert_eq!(report.total_frames, 2);
        assert!(!report.frozen);

        crate::freeze::trigger_panic_freeze(&writer, 1005, "compromise detected").unwrap();
        assert!(crate::freeze::is_tainted_marker_present(&log_path));
        assert!(matches!(
            writer.append(1006, AuditEvent::Checkpoint),
            Err(LogError::PanicFrozen(_))
        ));

        // Even if attacker deletes `.tainted`, chain-embedded PanicFreeze still blocks writes.
        let _ = std::fs::remove_file(crate::freeze::tainted_marker_path(&log_path));
        assert!(matches!(
            WalWriter::new(&log_path, Some(seed), 1),
            Err(LogError::PanicFrozen(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tail_rescan_rejects_concurrently_appended_forged_record_hash() {
        let log_path = std::env::temp_dir().join(format!(
            "wardline_wal_tail_hash_{}.wlog",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&log_path);

        let seed = [0x33u8; 32];
        let writer = WalWriter::new(&log_path, Some(seed), 4).unwrap();
        let f0 = writer
            .append(
                1_700_000_000_000,
                AuditEvent::PolicyDecision {
                    action: "init".into(),
                    decision: "allow".into(),
                    reason: "ok".into(),
                    rule_id: None,
                    cert_id: None,
                },
            )
            .unwrap();

        // Simulate a rogue/corrupted concurrent writer appending a frame with matching seq and
        // prev_hash, but a forged BLAKE3 record_hash.
        let forged = AuditFrame {
            seq: 1,
            prev_hash: f0.record_hash,
            timestamp_unix_ms: 1_700_000_000_001,
            arch: TargetArch::host(),
            event: AuditEvent::PolicyDecision {
                action: "forged".into(),
                decision: "allow".into(),
                reason: "tampered".into(),
                rule_id: None,
                cert_id: None,
            },
            record_hash: [0xDEu8; 32],
            seal_signature: None,
        };
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&forged, &mut cbor_bytes).unwrap();
        let len_u32 = u32::try_from(cbor_bytes.len()).unwrap();
        {
            let mut raw_f = OpenOptions::new().append(true).open(&log_path).unwrap();
            raw_f.write_all(&WAL_MAGIC).unwrap();
            raw_f.write_all(&len_u32.to_le_bytes()).unwrap();
            raw_f.write_all(&cbor_bytes).unwrap();
            raw_f.sync_all().unwrap();
        }

        // Next append triggers tail rescan (`file_len > cached_len`) and MUST fail closed!
        let err = writer.append(1_700_000_000_002, AuditEvent::Checkpoint);
        assert!(
            matches!(err, Err(LogError::ChainTamper(1, ref msg)) if msg.contains("record_hash mismatch")),
            "expected ChainTamper on forged tail frame, got {err:?}"
        );

        let batch_err = writer.append_batch(&[(1_700_000_000_003, AuditEvent::Checkpoint)]);
        assert!(
            matches!(batch_err, Err(LogError::ChainTamper(1, ref msg)) if msg.contains("record_hash mismatch")),
            "expected ChainTamper in append_batch on forged tail frame, got {batch_err:?}"
        );

        let _ = std::fs::remove_file(&log_path);
    }

    #[test]
    fn every_single_byte_flip_in_wal_is_detected_by_verify() {
        for (tag, seed_opt) in [("unsigned", None), ("signed", Some([0x77u8; 32]))] {
            let log_path = std::env::temp_dir().join(format!(
                "wardline_wal_byteflip_{tag}_{}.wlog",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&log_path);

            let vk_opt = seed_opt.map(|s| SigningKey::from_bytes(&s).verifying_key().to_bytes());
            let writer = WalWriter::new(&log_path, seed_opt, 1).unwrap();
            writer
                .append(
                    1_700_000_000_000,
                    AuditEvent::SessionStarted {
                        session_id: "sess-bf".into(),
                        policy_name: "p".into(),
                        distro: "test".into(),
                    },
                )
                .unwrap();
            writer
                .append(
                    1_700_000_000_100,
                    AuditEvent::PolicyDecision {
                        action: "exec:test".into(),
                        decision: "deny".into(),
                        reason: "blocked".into(),
                        rule_id: Some("r1".into()),
                        cert_id: None,
                    },
                )
                .unwrap();
            writer
                .append(1_700_000_000_200, AuditEvent::Checkpoint)
                .unwrap();

            assert!(verify_log_file(&log_path, vk_opt.as_ref()).is_ok());

            let orig = std::fs::read(&log_path).unwrap();
            let mut_path = std::env::temp_dir().join(format!(
                "wardline_wal_byteflip_mut_{tag}_{}.wlog",
                std::process::id()
            ));
            for mask in [0xFFu8, 0x01u8] {
                for idx in 0..orig.len() {
                    let mut mutated = orig.clone();
                    mutated[idx] ^= mask;
                    std::fs::write(&mut_path, &mutated).unwrap();
                    let res = verify_log_file(&mut_path, vk_opt.as_ref());
                    assert!(
                        res.is_err(),
                        "mode={tag} mask={mask:#04x} offset={idx} ({:#04x} -> {:#04x}) was NOT detected by verify_log_file!",
                        orig[idx],
                        mutated[idx]
                    );
                }
            }
            let _ = std::fs::remove_file(&mut_path);
            let _ = std::fs::remove_file(&log_path);
        }
    }

    #[test]
    fn wal_tail_cache_detects_in_place_overwrite_and_handles_rotation_and_truncation() {
        let dir =
            std::env::temp_dir().join(format!("wardline_wal_cache_rot_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Same-length, same-inode in-place overwrite detected by O(1) tail frame check.
        let log_tamper = dir.join("tamper.wlog");
        let w_tamper = WalWriter::new(&log_tamper, None, 1).unwrap();
        w_tamper
            .append(
                1000,
                AuditEvent::PolicyDecision {
                    action: "exec:test".into(),
                    decision: "allow".into(),
                    reason: "original_reason".into(),
                    rule_id: None,
                    cert_id: None,
                },
            )
            .unwrap();
        let mut raw = std::fs::read(&log_tamper).unwrap();
        let needle = b"original_reason";
        let pos = raw
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("find reason");
        raw[pos..pos + needle.len()].copy_from_slice(b"tampered_reason");
        {
            let mut f = OpenOptions::new().write(true).open(&log_tamper).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&raw).unwrap();
            f.sync_all().unwrap();
        }
        let cached_state = w_tamper.tail_cache.lock().unwrap().expect("cached tail");
        {
            let mut f_chk = File::open(&log_tamper).unwrap();
            assert!(
                !verify_cached_tail_frame(&mut f_chk, &cached_state, raw.len() as u64).unwrap(),
                "verify_cached_tail_frame must detect same-length in-place overwrite even within same mtime tick"
            );
        }
        let err = w_tamper.append(1001, AuditEvent::Checkpoint);
        assert!(
            matches!(err, Err(LogError::ChainTamper(0, _))),
            "in-place same-length overwrite must fail closed, got {err:?}"
        );

        // 2. Rotation to a LARGER file on a new file identity scans from offset 0 cleanly.
        let log_rot = dir.join("rot.wlog");
        let log_rot_old = dir.join("rot.old.wlog");
        let w_rot = WalWriter::new(&log_rot, None, 1).unwrap();
        w_rot.append(1000, AuditEvent::Checkpoint).unwrap();
        std::fs::rename(&log_rot, &log_rot_old).unwrap();

        let w_new = WalWriter::new(&log_rot, None, 1).unwrap();
        for i in 0..3u64 {
            w_new
                .append(
                    2000 + i,
                    AuditEvent::PolicyDecision {
                        action: format!("rotated_op_{i}"),
                        decision: "allow".into(),
                        reason: "after_rotation_longer_payload".into(),
                        rule_id: None,
                        cert_id: None,
                    },
                )
                .unwrap();
        }
        drop(w_new);

        let f3 = w_rot.append(3000, AuditEvent::Checkpoint).unwrap();
        assert_eq!(f3.seq, 3);
        let rep = verify_log_file(&log_rot, None).unwrap();
        assert_eq!(rep.total_frames, 4);

        // 3. Truncation invalidates tail cache cleanly.
        std::fs::write(&log_rot, b"").unwrap();
        let f0 = w_rot.append(4000, AuditEvent::Checkpoint).unwrap();
        assert_eq!(f0.seq, 0);
        assert_eq!(verify_log_file(&log_rot, None).unwrap().total_frames, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_rejects_oversized_frame_exceeding_max_frame_len_without_corrupting_wal() {
        let log_path = std::env::temp_dir().join(format!(
            "wardline_wal_oversized_{}.wlog",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&log_path);

        let writer = WalWriter::new(&log_path, None, 1).unwrap();
        writer.append(1000, AuditEvent::Checkpoint).unwrap();
        let orig_len = std::fs::metadata(&log_path).unwrap().len();

        let huge_reason = "x".repeat(MAX_FRAME_LEN + 1024);
        assert!(matches!(
            writer.append(
                2000,
                AuditEvent::PolicyReloadFailed {
                    reason: huge_reason.clone(),
                },
            ),
            Err(LogError::Encoding(_))
        ));
        assert!(matches!(
            writer.append_batch(&[(
                2001,
                AuditEvent::PolicyReloadFailed {
                    reason: huge_reason,
                },
            )]),
            Err(LogError::Encoding(_))
        ));

        assert_eq!(std::fs::metadata(&log_path).unwrap().len(), orig_len);
        assert_eq!(verify_log_file(&log_path, None).unwrap().total_frames, 1);
        let _ = std::fs::remove_file(&log_path);
    }

    #[test]
    fn read_next_frame_maps_only_unexpected_eof_to_corrupt_frame_and_propagates_io_errors() {
        struct FailingReader {
            prefix: Vec<u8>,
            pos: usize,
            err_kind: std::io::ErrorKind,
        }

        impl Read for FailingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos < self.prefix.len() {
                    let n = (self.prefix.len() - self.pos).min(buf.len());
                    buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
                    self.pos += n;
                    return Ok(n);
                }
                Err(std::io::Error::new(self.err_kind, "injected io error"))
            }
        }

        // OS I/O error during length read propagates as LogError::Io.
        let mut r_len = FailingReader {
            prefix: WAL_MAGIC.to_vec(),
            pos: 0,
            err_kind: std::io::ErrorKind::PermissionDenied,
        };
        let err_len = read_next_frame(&mut r_len, 0).unwrap_err();
        assert!(
            matches!(err_len, LogError::Io(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied),
            "expected LogError::Io(PermissionDenied), got {err_len:?}"
        );

        // OS I/O error during body read propagates as LogError::Io.
        let mut body_prefix = WAL_MAGIC.to_vec();
        body_prefix.extend_from_slice(&32u32.to_le_bytes());
        let mut r_body = FailingReader {
            prefix: body_prefix,
            pos: 0,
            err_kind: std::io::ErrorKind::BrokenPipe,
        };
        let err_body = read_next_frame(&mut r_body, 0).unwrap_err();
        assert!(
            matches!(err_body, LogError::Io(ref e) if e.kind() == std::io::ErrorKind::BrokenPipe),
            "expected LogError::Io(BrokenPipe), got {err_body:?}"
        );

        // UnexpectedEof during body read maps to LogError::CorruptFrame.
        let mut trunc = WAL_MAGIC.to_vec();
        trunc.extend_from_slice(&32u32.to_le_bytes());
        trunc.extend_from_slice(&[1, 2, 3]);
        let mut cursor = std::io::Cursor::new(trunc);
        assert!(matches!(
            read_next_frame(&mut cursor, 0),
            Err(LogError::CorruptFrame(0, _))
        ));
    }

    #[test]
    fn file_read_lock_allows_concurrent_shared_readers() {
        let log_path = std::env::temp_dir().join(format!(
            "wardline_wal_shared_lock_{}.wlog",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&log_path);

        let writer = WalWriter::new(&log_path, None, 1).unwrap();
        writer.append(1000, AuditEvent::Checkpoint).unwrap();
        writer.append(1001, AuditEvent::Checkpoint).unwrap();

        let lock1 = FileReadLock::acquire_shared(File::open(&log_path).unwrap()).unwrap();
        let lock2 = FileReadLock::acquire_shared(File::open(&log_path).unwrap()).unwrap();
        assert_eq!(read_log_frames(&log_path).unwrap().len(), 2);
        assert_eq!(verify_log_file(&log_path, None).unwrap().total_frames, 2);
        drop(lock2);
        drop(lock1);

        let _ = std::fs::remove_file(&log_path);
    }

    #[test]
    fn read_next_frame_rejects_truncated_16mib_header_without_giant_allocation() {
        let mut hdr = Vec::with_capacity(8);
        hdr.extend_from_slice(&WAL_MAGIC);
        hdr.extend_from_slice(&(MAX_FRAME_LEN as u32).to_le_bytes());

        let mut cursor = std::io::Cursor::new(hdr.clone());
        let err = read_next_frame(&mut cursor, 0).unwrap_err();
        assert!(
            matches!(err, LogError::CorruptFrame(0, ref msg) if msg.contains("truncated frame body")),
            "expected CorruptFrame on 8-byte 16 MiB header, got {err:?}"
        );

        let log_path = std::env::temp_dir().join(format!(
            "wardline_wal_trunc_16m_{}.wlog",
            std::process::id()
        ));
        std::fs::write(&log_path, &hdr).unwrap();
        assert!(matches!(
            verify_log_file(&log_path, None),
            Err(LogError::CorruptFrame(0, _))
        ));
        let _ = std::fs::remove_file(&log_path);
    }

    #[test]
    fn verify_log_file_tail_window_with_checkpoint_catches_history_rewrite_and_truncation() {
        let log_path =
            std::env::temp_dir().join(format!("wardline_wal_tail_cp_{}.wlog", std::process::id()));
        let _ = std::fs::remove_file(&log_path);

        let writer = WalWriter::new(&log_path, None, 10).unwrap();
        let mut checkpoint_frame = None;
        for i in 0..60u64 {
            let f = writer
                .append(
                    1_700_000_000_000 + i,
                    AuditEvent::PolicyDecision {
                        action: format!("orig_{i}"),
                        decision: "allow".into(),
                        reason: "ok".into(),
                        rule_id: None,
                        cert_id: None,
                    },
                )
                .unwrap();
            if i == 49 {
                checkpoint_frame = Some((f.seq, f.record_hash));
            }
        }
        let cp = checkpoint_frame.expect("checkpoint at seq 49");

        // Append 100 more frames so seq 49 is well outside the 50-frame tail window (110..160).
        for i in 60..160u64 {
            writer
                .append(
                    1_700_000_000_000 + i,
                    AuditEvent::PolicyDecision {
                        action: format!("orig_{i}"),
                        decision: "allow".into(),
                        reason: "ok".into(),
                        rule_id: None,
                        cert_id: None,
                    },
                )
                .unwrap();
        }
        drop(writer);

        let (report, tail) =
            verify_log_file_tail_window_with_checkpoint(&log_path, None, 50, Some(cp)).unwrap();
        assert_eq!(report.total_frames, 160);
        assert_eq!(tail.len(), 50);
        assert_eq!(tail[0].seq, 110);
        assert_eq!(tail[49].seq, 159);

        // Full-history rewrite: rebuild a valid 160-frame chain from seq 0 with altered history.
        std::fs::remove_file(&log_path).unwrap();
        let rewritten = WalWriter::new(&log_path, None, 10).unwrap();
        for i in 0..160u64 {
            rewritten
                .append(
                    1_700_000_000_000 + i,
                    AuditEvent::PolicyDecision {
                        action: if i == 0 {
                            "rewritten_genesis".into()
                        } else {
                            format!("orig_{i}")
                        },
                        decision: "allow".into(),
                        reason: "ok".into(),
                        rule_id: None,
                        cert_id: None,
                    },
                )
                .unwrap();
        }
        drop(rewritten);

        // Without checkpoint, the rewritten unsigned chain looks internally valid;
        // WITH checkpoint (seq 49, cp_hash), the full-history rewrite MUST be caught!
        assert!(verify_log_file_tail_window(&log_path, None, 50).is_ok());
        let err =
            verify_log_file_tail_window_with_checkpoint(&log_path, None, 50, Some(cp)).unwrap_err();
        assert!(
            matches!(err, LogError::ChainTamper(49, _)),
            "expected ChainTamper at checkpoint seq 49 on history rewrite, got {err:?}"
        );

        // Truncated WAL shorter than checkpoint seq 49 MUST also fail closed!
        std::fs::remove_file(&log_path).unwrap();
        let truncated = WalWriter::new(&log_path, None, 10).unwrap();
        for i in 0..20u64 {
            truncated
                .append(1_700_000_000_000 + i, AuditEvent::Checkpoint)
                .unwrap();
        }
        drop(truncated);
        let trunc_err =
            verify_log_file_tail_window_with_checkpoint(&log_path, None, 50, Some(cp)).unwrap_err();
        assert!(
            matches!(trunc_err, LogError::ChainTamper(49, _)),
            "expected ChainTamper at checkpoint seq 49 on truncation, got {trunc_err:?}"
        );

        let _ = std::fs::remove_file(&log_path);
    }
}
