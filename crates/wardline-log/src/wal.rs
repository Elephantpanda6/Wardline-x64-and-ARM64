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

use crate::lock::FileWriteLock;
use crate::LogError;

pub const WAL_MAGIC: [u8; 4] = *b"WLG1";
const WAL_MAGIC_BYTES: &[u8; 4] = b"WLG1";
pub(crate) const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
const HASH_DOMAIN: &[u8] = b"wardline.wlog.v1\0";
const SEAL_DOMAIN: &[u8] = b"wardline.seal.v1\0";
const ARGV_DIGEST_DOMAIN: &[u8] = b"wardline.argv.v2\0";

pub fn compute_argv_digest_hex(executable: &str, args: &[String]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(ARGV_DIGEST_DOMAIN);
    h.update(executable.as_bytes());
    h.update(&[0u8]);
    for a in args {
        h.update(&(a.len() as u64).to_le_bytes());
        h.update(a.as_bytes());
    }
    hex::encode(h.finalize().as_bytes())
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

type TailCacheState = (u64, Option<SystemTime>, u64, [u8; 32]);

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
        if path.exists() {
            let (_, frames) = verify_and_read_log_frames(&path, None)?;
            crate::freeze::check_not_frozen(&path, &frames)?;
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
        let created_new = !self.path.exists();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.path)?;
        if created_new {
            let _ = protect_path_owner_only(&self.path);
        }

        let mut locked = FileWriteLock::acquire_exclusive(file)?;
        if crate::freeze::is_tainted_marker_present(&self.path) {
            return Err(LogError::PanicFrozen(format!(
                "refusing WAL batch append: tainted marker active for '{}'",
                self.path.display()
            )));
        }
        let meta = locked.metadata()?;
        let file_len = meta.len();
        let file_mtime = meta.modified().ok();
        let cached = self.tail_cache.lock().ok().and_then(|g| *g);
        let (mut next_seq, mut prev_hash, _) = match cached {
            Some((cached_len, cached_mtime, cached_seq, cached_hash))
                if file_len == cached_len && file_mtime == cached_mtime =>
            {
                (cached_seq, cached_hash, cached_len)
            }
            Some((cached_len, _, cached_seq, cached_hash)) if file_len > cached_len => {
                scan_tail_state(&mut locked, cached_len, cached_seq, cached_hash)?
            }
            _ => scan_tail_state(&mut locked, 0, 0, [0u8; 32])?,
        };

        let mut frames = Vec::with_capacity(items.len());
        let mut wire_buf = Vec::with_capacity(items.len() * 256);
        let mut payload_buf = Vec::with_capacity(256);
        let mut cbor_bytes = Vec::with_capacity(512);
        let host_arch = TargetArch::host();
        let mut froze_in_batch = false;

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
            let len_u32 = u32::try_from(cbor_bytes.len())
                .map_err(|_| LogError::Encoding("frame exceeds u32 max".into()))?;
            wire_buf.extend_from_slice(&WAL_MAGIC);
            wire_buf.extend_from_slice(&len_u32.to_le_bytes());
            wire_buf.extend_from_slice(&cbor_bytes);

            prev_hash = record_hash;
            next_seq += 1;
            frames.push(frame);
        }

        locked.seek(SeekFrom::End(0))?;
        locked.write_all(&wire_buf)?;
        locked.sync_data()?;

        if froze_in_batch {
            self.frozen.store(true, Ordering::Release);
        }

        let new_meta = locked.metadata()?;
        let new_len = new_meta.len();
        let new_mtime = new_meta.modified().ok();
        if let Ok(mut cache) = self.tail_cache.lock() {
            *cache = Some((new_len, new_mtime, next_seq, prev_hash));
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
        let _ = WAL_MAGIC_BYTES;
        let created_new = !self.path.exists();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.path)?;
        if created_new {
            let _ = protect_path_owner_only(&self.path);
        }

        let mut locked = FileWriteLock::acquire_exclusive(file)?;
        if !allow_with_tainted_marker && crate::freeze::is_tainted_marker_present(&self.path) {
            return Err(LogError::PanicFrozen(format!(
                "refusing WAL append: tainted marker active for '{}'",
                self.path.display()
            )));
        }
        let meta = locked.metadata()?;
        let file_len = meta.len();
        let file_mtime = meta.modified().ok();
        let cached = self.tail_cache.lock().ok().and_then(|g| *g);
        let (next_seq, prev_hash, _) = match cached {
            Some((cached_len, cached_mtime, cached_seq, cached_hash))
                if file_len == cached_len && file_mtime == cached_mtime =>
            {
                (cached_seq, cached_hash, cached_len)
            }
            Some((cached_len, _, cached_seq, cached_hash)) if file_len > cached_len => {
                scan_tail_state(&mut locked, cached_len, cached_seq, cached_hash)?
            }
            _ => scan_tail_state(&mut locked, 0, 0, [0u8; 32])?,
        };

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
        let len_u32 = u32::try_from(cbor_bytes.len())
            .map_err(|_| LogError::Encoding("frame exceeds u32 max".into()))?;

        locked.seek(SeekFrom::End(0))?;
        locked.write_all(&WAL_MAGIC)?;
        locked.write_all(&len_u32.to_le_bytes())?;
        locked.write_all(&cbor_bytes)?;
        locked.sync_all()?;

        if matches!(frame.event, AuditEvent::PanicFreeze { .. }) {
            self.frozen.store(true, Ordering::Release);
        }

        let new_meta = locked.metadata()?;
        let new_len = new_meta.len();
        let new_mtime = new_meta.modified().ok();
        if let Ok(mut cache) = self.tail_cache.lock() {
            *cache = Some((new_len, new_mtime, next_seq + 1, record_hash));
        }

        Ok(frame)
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
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| LogError::CorruptFrame(offset, format!("truncated frame length: {e}")))?;
    let frame_len = u32::from_le_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_FRAME_LEN {
        return Err(LogError::CorruptFrame(
            offset,
            format!("invalid frame length {frame_len}"),
        ));
    }
    let mut payload = vec![0u8; frame_len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| LogError::CorruptFrame(offset, format!("truncated frame body: {e}")))?;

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
    let mut reader = BufReader::new(file);
    let mut offset = 0u64;
    let mut frames = Vec::new();
    while let Some((frame, next_off)) = read_next_frame(&mut reader, offset)? {
        frames.push(frame);
        offset = next_off;
    }
    Ok(frames)
}

fn verify_log_file_inner(
    path: &Path,
    expected_seal_pubkey: Option<&[u8; 32]>,
    collect_frames: bool,
) -> Result<(LogVerifyReport, Vec<AuditFrame>), LogError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut offset = 0u64;
    let mut expected_seq = 0u64;
    let mut expected_prev = [0u8; 32];
    let mut verified_seals = 0u64;
    let mut last_frame_sealed = false;
    let mut unclosed_session = false;
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    let mut frames: Vec<AuditFrame> = Vec::new();
    let mut saw_freeze = false;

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
        if collect_frames {
            frames.push(frame);
        }
    }

    if vk.is_some() && expected_seq > 0 {
        if verified_seals == 0 {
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
    Ok((report, frames))
}

/// Verifies the full WAL hash chain, canonical CBOR encoding, optional Ed25519 seals,
/// and terminal `PanicFreeze` invariant from a single open file handle while accumulating
/// every verified [`AuditFrame`] in one pass (eliminating verify-then-read TOCTOU).
pub fn verify_and_read_log_frames(
    path: &Path,
    expected_seal_pubkey: Option<&[u8; 32]>,
) -> Result<(LogVerifyReport, Vec<AuditFrame>), LogError> {
    verify_log_file_inner(path, expected_seal_pubkey, true)
}

pub fn verify_log_file(
    path: &Path,
    expected_seal_pubkey: Option<&[u8; 32]>,
) -> Result<LogVerifyReport, LogError> {
    verify_log_file_inner(path, expected_seal_pubkey, false).map(|(report, _)| report)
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
}
