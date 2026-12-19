#![forbid(unsafe_code)]

pub mod freeze;
pub mod lock;
pub mod merkle;
pub mod query;
pub mod siem;
pub mod tail;
pub mod wal;

pub use freeze::{
    check_not_frozen, is_tainted_marker_present, tainted_marker_path, trigger_panic_freeze,
    write_tainted_marker_only,
};
pub use merkle::{
    create_signed_checkpoint, default_checkpoint_path, verify_checkpoint_against_frames,
    verify_checkpoint_against_log, verify_checkpoint_signature, write_checkpoint_file,
    InclusionProof, MerkleTree, ProofStep, SignedCheckpoint,
};
pub use query::{
    compute_stats, export_events, export_events_filtered, query_events, AuditStats, EventFilter,
    ExportFormat,
};
pub use siem::{
    format_frames_as_cef, format_frames_as_ocsf, format_frames_as_otlp_json,
    format_frames_as_syslog,
};
pub use tail::{tail_audit_log, TailOptions, TailSummary};
pub use wal::{
    compute_argv_digest_hex, read_log_frames, verify_and_read_log_frames, verify_log_file,
    verify_log_file_tail_window, verify_log_file_tail_window_with_checkpoint, AuditEvent,
    AuditFrame, LogVerifyReport, WalWriter, WAL_MAGIC,
};

/// Recomputes the canonical BLAKE3 record digest for an in-memory [`AuditFrame`] using the same
/// domain-separated CBOR serialization as [`verify_log_file`].
pub fn compute_frame_record_hash(
    seq: u64,
    prev_hash: &[u8; 32],
    timestamp_unix_ms: u64,
    arch: wardline_core::TargetArch,
    event: &AuditEvent,
) -> Result<[u8; 32], LogError> {
    wal::compute_record_hash(seq, prev_hash, timestamp_unix_ms, arch, event)
}

use thiserror::Error;

#[derive(Debug, Error)]
pub enum LogError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization failure: {0}")]
    Encoding(String),
    #[error("corrupt frame at offset {0}: {1}")]
    CorruptFrame(u64, String),
    #[error("hash chain tamper detected at seq {0}: {1}")]
    ChainTamper(u64, String),
    #[error("audit log tamper detected: {0}")]
    TamperDetected(String),
    #[error("Ed25519 seal verification failed at seq {0}")]
    InvalidSeal(u64),
    #[error("audit log frozen by panic killswitch: {0}")]
    PanicFrozen(String),
    #[error("checkpoint verification failed: {0}")]
    CheckpointMismatch(String),
}
