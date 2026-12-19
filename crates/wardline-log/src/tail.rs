#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, SystemTime};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::freeze::is_tainted_marker_present;
use crate::query::event_metadata;
use crate::wal::{
    compute_record_hash, compute_seal_message, decode_canonical_frame, AuditEvent, AuditFrame,
    MAX_FRAME_LEN, WAL_MAGIC,
};
use crate::LogError;

const FULL_PREFIX_REHASH_THRESHOLD: u64 = 4 * 1024 * 1024;
const LARGE_LOG_REHASH_POLL_INTERVAL: usize = 20;

#[derive(Debug, Clone)]
pub struct TailOptions {
    pub lines: usize,
    pub follow: bool,
    pub interval_ms: u64,
    pub max_polls: Option<usize>,
    pub since_ms: Option<u64>,
    pub until_ms: Option<u64>,
    pub sessions: Vec<String>,
    pub actions: Vec<String>,
    pub decisions: Vec<String>,
    pub raw: bool,
    pub color: bool,
    pub seal_pubkey: Option<[u8; 32]>,
}

impl Default for TailOptions {
    fn default() -> Self {
        Self {
            lines: 20,
            follow: false,
            interval_ms: 250,
            max_polls: None,
            since_ms: None,
            until_ms: None,
            sessions: Vec::new(),
            actions: Vec::new(),
            decisions: Vec::new(),
            raw: false,
            color: false,
            seal_pubkey: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailSummary {
    pub frames_read: u64,
    pub frames_emitted: u64,
    pub polls: usize,
    pub last_seq: Option<u64>,
    pub head_hash_hex: String,
    pub frozen: bool,
}

enum FrameScan {
    Complete {
        frame: Box<AuditFrame>,
        raw_bytes: Vec<u8>,
        next_offset: u64,
    },
    IncompleteTrailing,
    Eof,
}

fn is_transient_win_lock_error(e: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        matches!(e.raw_os_error(), Some(32 | 33))
    }
    #[cfg(not(windows))]
    {
        let _ = e;
        false
    }
}

fn open_read_lock_retry(path: &Path) -> std::io::Result<File> {
    for attempt in 0..50 {
        match File::open(path) {
            Ok(f) => return Ok(f),
            Err(e) if is_transient_win_lock_error(&e) && attempt < 49 => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
    File::open(path)
}

fn read_chunk_lock_retry(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    for attempt in 0..50 {
        match file.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if is_transient_win_lock_error(&e) && attempt < 49 => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e),
        }
    }
    file.read(buf)
}

fn read_exact_lock_retry(file: &mut File, mut buf: &mut [u8]) -> std::io::Result<()> {
    while !buf.is_empty() {
        match read_chunk_lock_retry(file, buf)? {
            0 => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            n => buf = &mut buf[n..],
        }
    }
    Ok(())
}

fn verify_prefix_digest(
    file: &mut File,
    byte_offset: u64,
    expected: &[u8; 32],
) -> Result<(), LogError> {
    if byte_offset == 0 {
        return Ok(());
    }
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    let mut remaining = byte_offset;
    let mut buf = [0u8; 65536];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        match read_chunk_lock_retry(file, &mut buf[..want]) {
            Ok(0) => {
                return Err(LogError::TamperDetected(format!(
                    "audit log truncated while verifying prefix at offset {byte_offset}"
                )));
            }
            Ok(n) => {
                hasher.update(&buf[..n]);
                remaining -= n as u64;
            }
            Err(e) => return Err(LogError::Io(e)),
        }
    }
    let actual = *hasher.finalize().as_bytes();
    if &actual != expected {
        return Err(LogError::TamperDetected(format!(
            "prefix BLAKE3 mismatch at offset {byte_offset} (same-length rewrite or historical tamper detected)"
        )));
    }
    Ok(())
}

fn read_verified_tail_frame(
    file: &mut File,
    offset: u64,
    file_len: u64,
) -> Result<FrameScan, LogError> {
    let remaining = file_len.saturating_sub(offset);
    if remaining == 0 {
        return Ok(FrameScan::Eof);
    }

    file.seek(SeekFrom::Start(offset))?;
    if remaining < 4 {
        let mut partial = vec![0u8; remaining as usize];
        read_exact_lock_retry(file, &mut partial)?;
        if WAL_MAGIC.starts_with(&partial) {
            return Ok(FrameScan::IncompleteTrailing);
        }
        return Err(LogError::CorruptFrame(
            offset,
            format!("corrupt trailing magic prefix {:?}", partial),
        ));
    }

    let mut magic = [0u8; 4];
    read_exact_lock_retry(file, &mut magic)?;
    if magic != WAL_MAGIC {
        return Err(LogError::CorruptFrame(
            offset,
            format!("expected magic WLG1, found {:?}", magic),
        ));
    }

    if remaining < 8 {
        return Ok(FrameScan::IncompleteTrailing);
    }
    let mut len_buf = [0u8; 4];
    read_exact_lock_retry(file, &mut len_buf)?;
    let frame_len = u32::from_le_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_FRAME_LEN {
        return Err(LogError::CorruptFrame(
            offset,
            format!("invalid frame length {frame_len}"),
        ));
    }

    let needed = 8u64 + frame_len as u64;
    if remaining < needed {
        return Ok(FrameScan::IncompleteTrailing);
    }

    let mut raw_bytes = vec![0u8; needed as usize];
    raw_bytes[..4].copy_from_slice(&magic);
    raw_bytes[4..8].copy_from_slice(&len_buf);
    read_exact_lock_retry(file, &mut raw_bytes[8..])?;

    let frame = decode_canonical_frame(&raw_bytes[8..], offset)?;
    Ok(FrameScan::Complete {
        frame: Box::new(frame),
        raw_bytes,
        next_offset: offset + needed,
    })
}

fn matches_filters(frame: &AuditFrame, opts: &TailOptions) -> bool {
    if let Some(since) = opts.since_ms {
        if frame.timestamp_unix_ms < since {
            return false;
        }
    }
    if let Some(until) = opts.until_ms {
        if frame.timestamp_unix_ms > until {
            return false;
        }
    }
    let (kind, act, dec, sess) = event_metadata(&frame.event);
    if !opts.sessions.is_empty()
        && !sess.is_some_and(|s| opts.sessions.iter().any(|want| want == s))
    {
        return false;
    }
    if !opts.actions.is_empty()
        && !opts
            .actions
            .iter()
            .any(|want| act.is_some_and(|a| a.contains(want.as_str())) || kind == want)
    {
        return false;
    }
    if !opts.decisions.is_empty()
        && !dec.is_some_and(|d| {
            opts.decisions
                .iter()
                .any(|want| want.eq_ignore_ascii_case(d))
        })
    {
        return false;
    }
    true
}

fn sanitize_terminal_field(s: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                let _ = write!(out, "\\u{{{:04x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn format_frame_line(frame: &AuditFrame, opts: &TailOptions) -> Result<String, LogError> {
    if opts.raw {
        return serde_json::to_string(frame).map_err(|e| LogError::Encoding(e.to_string()));
    }
    let (kind, act, dec, sess) = event_metadata(&frame.event);
    let hash_hex = hex::encode(frame.record_hash);
    let short_hash = &hash_hex[..12];
    let sess_str = sanitize_terminal_field(sess.unwrap_or("-"));
    let act_str = sanitize_terminal_field(act.unwrap_or(kind));
    let dec_str = sanitize_terminal_field(dec.unwrap_or("-"));

    if opts.color {
        let dec_colored = match dec_str.as_str() {
            "deny" | "freeze" => format!("\x1b[31m{dec_str}\x1b[0m"),
            "require_approval" => format!("\x1b[33m{dec_str}\x1b[0m"),
            "allow" | "commit" | "mint" => format!("\x1b[32m{dec_str}\x1b[0m"),
            _ => format!("\x1b[36m{dec_str}\x1b[0m"),
        };
        Ok(format!(
            "[seq={}] ts={}ms {} session={} action={} decision={} hash={}",
            frame.seq, frame.timestamp_unix_ms, kind, sess_str, act_str, dec_colored, short_hash
        ))
    } else {
        Ok(format!(
            "[seq={}] ts={}ms {} session={} action={} decision={} hash={}",
            frame.seq, frame.timestamp_unix_ms, kind, sess_str, act_str, dec_str, short_hash
        ))
    }
}

fn write_frame_line<W: Write>(
    out: &mut W,
    frame: &AuditFrame,
    opts: &TailOptions,
) -> Result<(), LogError> {
    let line = format_frame_line(frame, opts)?;
    writeln!(out, "{line}")?;
    Ok(())
}

pub fn tail_audit_log<W: Write>(
    path: &Path,
    opts: &TailOptions,
    out: &mut W,
) -> Result<TailSummary, LogError> {
    let vk = match opts.seal_pubkey {
        Some(pk) => Some(VerifyingKey::from_bytes(&pk).map_err(|_| LogError::InvalidSeal(0))?),
        None => None,
    };
    let mut byte_offset = 0u64;
    let mut last_mtime: Option<SystemTime> = None;
    let mut last_seq: Option<u64> = None;
    let mut next_seq = 0u64;
    let mut last_record_hash = [0u8; 32];
    let mut prefix_hasher = blake3::Hasher::new();
    let mut prefix_blake3_at_offset = *blake3::hash(b"").as_bytes();
    let mut saw_freeze = false;
    let mut frozen = false;
    let mut frames_read = 0u64;
    let mut frames_emitted = 0u64;
    let mut verified_seals = 0u64;
    let mut last_frame_sealed = false;
    let mut polls = 0usize;

    loop {
        polls += 1;
        if !path.exists() && byte_offset > 0 {
            return Err(LogError::TamperDetected(format!(
                "audit log '{}' vanished while tailing",
                path.display()
            )));
        }

        let mut file = open_read_lock_retry(path)?;
        let meta = file.metadata()?;
        let file_len = meta.len();
        let cur_mtime = meta.modified().ok();
        if file_len < byte_offset {
            return Err(LogError::TamperDetected(format!(
                "audit log truncated from {byte_offset} to {file_len} bytes"
            )));
        }

        let should_verify_prefix = byte_offset > 0
            && (byte_offset <= FULL_PREFIX_REHASH_THRESHOLD
                || cur_mtime != last_mtime
                || file_len > byte_offset
                || polls.is_multiple_of(LARGE_LOG_REHASH_POLL_INTERVAL));
        if should_verify_prefix {
            verify_prefix_digest(&mut file, byte_offset, &prefix_blake3_at_offset)?;
        }
        last_mtime = cur_mtime;
        if is_tainted_marker_present(path) {
            frozen = true;
        }

        let mut newly_verified = Vec::new();
        loop {
            match read_verified_tail_frame(&mut file, byte_offset, file_len)? {
                FrameScan::Eof | FrameScan::IncompleteTrailing => break,
                FrameScan::Complete {
                    frame,
                    raw_bytes,
                    next_offset,
                } => {
                    let frame = *frame;
                    if saw_freeze {
                        return Err(LogError::PanicFrozen(format!(
                            "audit log extended after panic freeze at seq={}",
                            frame.seq
                        )));
                    }
                    if frame.seq != next_seq {
                        return Err(LogError::ChainTamper(
                            frame.seq,
                            format!("expected seq {next_seq}, got {}", frame.seq),
                        ));
                    }
                    if frame.prev_hash != last_record_hash {
                        return Err(LogError::ChainTamper(
                            frame.seq,
                            "broken prev_hash link while tailing".into(),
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
                            "BLAKE3 record digest mismatch while tailing".into(),
                        ));
                    }
                    last_frame_sealed = false;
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

                    prefix_hasher.update(&raw_bytes);
                    prefix_blake3_at_offset = *prefix_hasher.finalize().as_bytes();
                    byte_offset = next_offset;
                    last_seq = Some(frame.seq);
                    next_seq += 1;
                    last_record_hash = frame.record_hash;
                    frames_read += 1;
                    if matches!(frame.event, AuditEvent::PanicFreeze { .. }) {
                        saw_freeze = true;
                        frozen = true;
                    }
                    newly_verified.push(frame);
                }
            }
        }

        if vk.is_some() && !opts.follow {
            if frames_read == 0 || verified_seals == 0 {
                return Err(LogError::InvalidSeal(0));
            }
            if !last_frame_sealed {
                return Err(LogError::InvalidSeal(last_seq.unwrap_or(0)));
            }
        }

        if polls == 1 {
            if opts.lines > 0 {
                let mut ring = VecDeque::with_capacity(opts.lines.min(newly_verified.len()));
                for frame in newly_verified
                    .into_iter()
                    .filter(|f| matches_filters(f, opts))
                {
                    if ring.len() == opts.lines {
                        ring.pop_front();
                    }
                    ring.push_back(frame);
                }
                for frame in ring {
                    write_frame_line(out, &frame, opts)?;
                    frames_emitted += 1;
                }
            }
        } else {
            for frame in newly_verified
                .into_iter()
                .filter(|f| matches_filters(f, opts))
            {
                write_frame_line(out, &frame, opts)?;
                frames_emitted += 1;
            }
        }
        out.flush()?;

        if !opts.follow || opts.max_polls.is_some_and(|max| polls >= max) {
            break;
        }
        std::thread::sleep(Duration::from_millis(opts.interval_ms.max(10)));
    }

    if vk.is_some() && opts.follow && frames_read > 0 && verified_seals == 0 {
        return Err(LogError::InvalidSeal(0));
    }

    Ok(TailSummary {
        frames_read,
        frames_emitted,
        polls,
        last_seq,
        head_hash_hex: hex::encode(last_record_hash),
        frozen,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freeze::trigger_panic_freeze;
    use crate::wal::WalWriter;
    use std::fs::OpenOptions;

    fn temp_log(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wardline_tail_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("audit.wlog")
    }

    fn append_sample_events(writer: &WalWriter) {
        writer
            .append(
                1000,
                AuditEvent::SessionStarted {
                    session_id: "s1".into(),
                    policy_name: "p1".into(),
                    distro: "win-x64".into(),
                },
            )
            .unwrap();
        writer
            .append(
                2000,
                AuditEvent::ActionOutcome {
                    action_id: "a1".into(),
                    session_id: "s1".into(),
                    action: "fs_write:out.txt".into(),
                    decision: "allow".into(),
                    reason: "ok".into(),
                    exit_code: Some(0),
                    rule_id: None,
                    cert_id: None,
                },
            )
            .unwrap();
        writer
            .append(
                3000,
                AuditEvent::ActionOutcome {
                    action_id: "a2".into(),
                    session_id: "s2".into(),
                    action: "exec:curl".into(),
                    decision: "deny".into(),
                    reason: "blocked".into(),
                    exit_code: None,
                    rule_id: None,
                    cert_id: None,
                },
            )
            .unwrap();
    }

    #[test]
    fn tail_filters_raw_jsonl_and_lines_cap() {
        let log_path = temp_log("filters");
        let writer = WalWriter::new(&log_path, None, 1).unwrap();
        append_sample_events(&writer);

        let mut out = Vec::new();
        let summary = tail_audit_log(
            &log_path,
            &TailOptions {
                lines: 10,
                since_ms: Some(1500),
                until_ms: Some(3000),
                sessions: vec!["s2".into()],
                decisions: vec!["deny".into()],
                raw: true,
                ..TailOptions::default()
            },
            &mut out,
        )
        .unwrap();

        assert_eq!(summary.frames_read, 3);
        assert_eq!(summary.frames_emitted, 1);
        let text = String::from_utf8(out).unwrap();
        let parsed: AuditFrame = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(parsed.seq, 2);

        // --lines 1 returns only the newest matching frame.
        let mut out2 = Vec::new();
        let summary2 = tail_audit_log(
            &log_path,
            &TailOptions {
                lines: 1,
                ..TailOptions::default()
            },
            &mut out2,
        )
        .unwrap();
        assert_eq!(summary2.frames_emitted, 1);
        let text2 = String::from_utf8(out2).unwrap();
        assert!(text2.contains("[seq=2]"));

        let _ = std::fs::remove_dir_all(log_path.parent().unwrap());
    }

    #[test]
    fn tail_follow_handles_incomplete_trailing_write_and_streaming() {
        let log_path = temp_log("incomplete");
        let writer = WalWriter::new(&log_path, None, 1).unwrap();
        append_sample_events(&writer);

        // Append a partial trailing WLG1 header (incomplete write in progress).
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(b"WLG1\x80\x00\x00\x00part").unwrap();
        f.flush().unwrap();
        drop(f);

        let mut out = Vec::new();
        let summary = tail_audit_log(
            &log_path,
            &TailOptions {
                lines: 20,
                follow: true,
                interval_ms: 15,
                max_polls: Some(2),
                ..TailOptions::default()
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(summary.frames_read, 3);
        assert_eq!(summary.frames_emitted, 3);
        assert_eq!(summary.polls, 2);

        let _ = std::fs::remove_dir_all(log_path.parent().unwrap());
    }

    #[test]
    fn tail_detects_truncation_and_same_length_rewrite_across_polls() {
        // 1. Truncation test
        let log_trunc = temp_log("trunc");
        let writer = WalWriter::new(&log_trunc, None, 1).unwrap();
        append_sample_events(&writer);
        let log_clone = log_trunc.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(35));
            let mut raw = std::fs::read(&log_clone).unwrap();
            raw.truncate(raw.len() / 2);
            std::fs::write(&log_clone, raw).unwrap();
        });
        let mut out = Vec::new();
        let err = tail_audit_log(
            &log_trunc,
            &TailOptions {
                lines: 10,
                follow: true,
                interval_ms: 15,
                max_polls: Some(15),
                ..TailOptions::default()
            },
            &mut out,
        )
        .unwrap_err();
        handle.join().unwrap();
        assert!(matches!(err, LogError::TamperDetected(_)), "got {err:?}");
        let _ = std::fs::remove_dir_all(log_trunc.parent().unwrap());

        // 2. Same-length prefix rewrite test
        let log_rewrite = temp_log("rewrite");
        let writer2 = WalWriter::new(&log_rewrite, None, 1).unwrap();
        append_sample_events(&writer2);
        let log_clone2 = log_rewrite.clone();
        let handle2 = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(35));
            let mut raw = std::fs::read(&log_clone2).unwrap();
            let idx = 20.min(raw.len() - 1);
            raw[idx] ^= 0x55;
            std::fs::write(&log_clone2, raw).unwrap();
        });
        let mut out2 = Vec::new();
        let err2 = tail_audit_log(
            &log_rewrite,
            &TailOptions {
                lines: 10,
                follow: true,
                interval_ms: 15,
                max_polls: Some(15),
                ..TailOptions::default()
            },
            &mut out2,
        )
        .unwrap_err();
        handle2.join().unwrap();
        assert!(matches!(err2, LogError::TamperDetected(_)), "got {err2:?}");
        let _ = std::fs::remove_dir_all(log_rewrite.parent().unwrap());
    }

    #[test]
    fn tail_reports_panic_freeze_marker() {
        let log_path = temp_log("freeze");
        let writer = WalWriter::new(&log_path, None, 1).unwrap();
        append_sample_events(&writer);
        trigger_panic_freeze(&writer, 4000, "test freeze").unwrap();

        let mut out = Vec::new();
        let summary = tail_audit_log(&log_path, &TailOptions::default(), &mut out).unwrap();
        assert!(summary.frozen);
        assert_eq!(summary.frames_read, 4);

        let _ = std::fs::remove_dir_all(log_path.parent().unwrap());
    }
}
