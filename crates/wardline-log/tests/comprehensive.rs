#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use wardline_log::{
    check_not_frozen, compute_argv_digest_hex, compute_stats, create_signed_checkpoint,
    default_checkpoint_path, export_events, export_events_filtered, is_tainted_marker_present,
    query_events, read_log_frames, tail_audit_log, tainted_marker_path, trigger_panic_freeze,
    verify_checkpoint_against_log, verify_log_file, write_checkpoint_file, AuditEvent, AuditFrame,
    EventFilter, ExportFormat, LogError, MerkleTree, ProofStep, TailOptions, WalWriter, WAL_MAGIC,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-log-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp log dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn keypair(seed_byte: u8) -> ([u8; 32], [u8; 32]) {
    let seed = [seed_byte; 32];
    let vk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    (seed, vk)
}

fn decision_event(action: &str, decision: &str) -> AuditEvent {
    AuditEvent::PolicyDecision {
        action: action.into(),
        decision: decision.into(),
        reason: "test".into(),
        rule_id: None,
        cert_id: None,
    }
}

fn outcome_event(session: &str, action: &str, decision: &str) -> AuditEvent {
    AuditEvent::ActionOutcome {
        action_id: format!("id-{action}"),
        session_id: session.into(),
        action: action.into(),
        decision: decision.into(),
        reason: "ok".into(),
        exit_code: Some(0),
        rule_id: None,
        cert_id: None,
    }
}

// =========================================================================
// 1. WalWriter hash chain, batching, seals & tamper verification
// =========================================================================

#[test]
fn wal_genesis_hash_chain_and_multi_frame_continuity() {
    let dir = TempDirGuard::new("genesis");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0x11);

    let writer = WalWriter::new(&log, Some(seed), 2).expect("open wal");
    let f0 = writer
        .append(
            1000,
            AuditEvent::SessionStarted {
                session_id: "s1".into(),
                policy_name: "strict".into(),
                distro: "win-x64".into(),
            },
        )
        .expect("f0");
    let f1 = writer
        .append(1001, decision_event("fs_read", "allow"))
        .expect("f1");
    let f2 = writer.append(1002, AuditEvent::Checkpoint).expect("f2");

    assert_eq!(f0.seq, 0);
    assert_eq!(f0.prev_hash, [0u8; 32]);
    assert!(f0.seal_signature.is_some()); // SessionStarted always sealed
    assert_eq!(f1.seq, 1);
    assert_eq!(f1.prev_hash, f0.record_hash);
    assert!(f1.seal_signature.is_some()); // (seq+1) % 2 == 0
    assert_eq!(f2.seq, 2);
    assert_eq!(f2.prev_hash, f1.record_hash);
    assert!(f2.seal_signature.is_some()); // Checkpoint always sealed

    let report = verify_log_file(&log, Some(&vk)).expect("verify sealed log");
    assert!(report.valid);
    assert_eq!(report.total_frames, 3);
    assert_eq!(report.verified_seals, 3);
    assert_eq!(report.final_seq, Some(2));
    assert_eq!(report.head_hash_hex, hex::encode(f2.record_hash));
    assert!(!report.frozen);
}

#[test]
fn wal_append_batch_atomicity_and_configurable_seal_interval() {
    let dir = TempDirGuard::new("batch");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0x22);

    let writer = WalWriter::new(&log, Some(seed), 3).expect("open wal");
    // Empty batch is a no-op.
    assert!(writer.append_batch(&[]).expect("empty batch").is_empty());

    let items: Vec<(u64, AuditEvent)> = (0..6u64)
        .map(|i| (2000 + i, decision_event(&format!("op_{i}"), "allow")))
        .collect();
    let frames = writer.append_batch(&items).expect("batch append");
    assert_eq!(frames.len(), 6);
    assert!(frames[0].seal_signature.is_none());
    assert!(frames[1].seal_signature.is_none());
    assert!(frames[2].seal_signature.is_some()); // seq 2 => (2+1)%3 == 0
    assert!(frames[3].seal_signature.is_none());
    assert!(frames[4].seal_signature.is_none());
    assert!(frames[5].seal_signature.is_some()); // seq 5 => (5+1)%3 == 0

    let report = verify_log_file(&log, Some(&vk)).expect("verify batch");
    assert_eq!(report.total_frames, 6);
    assert_eq!(report.verified_seals, 2);
}

#[test]
fn wal_append_batch_rejects_events_after_panic_freeze_in_same_batch() {
    let dir = TempDirGuard::new("batch-freeze");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open wal");

    let err = writer
        .append_batch(&[
            (
                1000,
                AuditEvent::PanicFreeze {
                    reason: "halt".into(),
                },
            ),
            (1001, decision_event("after", "allow")),
        ])
        .expect_err("cannot append after PanicFreeze in batch");
    assert!(matches!(err, LogError::PanicFrozen(_)));
}

#[test]
fn wal_verify_detects_bit_flip_in_frame_body_hash_and_seal() {
    let dir = TempDirGuard::new("bitflip");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0x33);

    let writer = WalWriter::new(&log, Some(seed), 1).expect("open wal");
    writer
        .append(1000, decision_event("fs_read:/a", "allow"))
        .expect("f0");
    writer
        .append(1001, decision_event("fs_read:/b", "allow"))
        .expect("f1");

    let orig = fs::read(&log).expect("read original");

    // Flip byte in the middle of frame body -> CBOR or BLAKE3 tamper detected.
    let mut flip_body = orig.clone();
    let mid = orig.len() / 2;
    flip_body[mid] ^= 0x01;
    let p_body = dir.path.join("flip_body.wlog");
    fs::write(&p_body, &flip_body).expect("write");
    assert!(verify_log_file(&p_body, Some(&vk)).is_err());

    // Flip last byte (inside seal signature) -> InvalidSeal or CorruptFrame.
    let mut flip_seal = orig.clone();
    let last = flip_seal.len() - 1;
    flip_seal[last] ^= 0x01;
    let p_seal = dir.path.join("flip_seal.wlog");
    fs::write(&p_seal, &flip_seal).expect("write");
    assert!(verify_log_file(&p_seal, Some(&vk)).is_err());

    // Wrong verifying pubkey -> InvalidSeal.
    let (_, wrong_vk) = keypair(0x44);
    assert!(matches!(
        verify_log_file(&log, Some(&wrong_vk)),
        Err(LogError::InvalidSeal(_))
    ));
}

#[test]
fn wal_verify_detects_bad_magic_truncation_and_unclosed_session() {
    let dir = TempDirGuard::new("corrupt");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0x55);

    let writer = WalWriter::new(&log, Some(seed), 1).expect("open");
    writer
        .append(
            1000,
            AuditEvent::SessionStarted {
                session_id: "s1".into(),
                policy_name: "p".into(),
                distro: "linux-x64".into(),
            },
        )
        .expect("start");

    // SessionStarted without closing Checkpoint fails when seal_pubkey is verified.
    assert!(matches!(
        verify_log_file(&log, Some(&vk)),
        Err(LogError::ChainTamper(_, _))
    ));

    writer.append(1001, AuditEvent::Checkpoint).expect("close");
    assert!(verify_log_file(&log, Some(&vk)).is_ok());

    let orig = fs::read(&log).expect("read");

    // Bad magic header.
    let mut bad_magic = orig.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    let p_magic = dir.path.join("bad_magic.wlog");
    fs::write(&p_magic, &bad_magic).expect("write");
    assert!(matches!(
        verify_log_file(&p_magic, None),
        Err(LogError::CorruptFrame(0, _))
    ));

    // Truncated mid-frame.
    let p_trunc = dir.path.join("trunc.wlog");
    fs::write(&p_trunc, &orig[..orig.len() - 5]).expect("write");
    assert!(matches!(
        verify_log_file(&p_trunc, None),
        Err(LogError::CorruptFrame(_, _))
    ));

    // Zero frame length rejected.
    let p_zero = dir.path.join("zero.wlog");
    let mut z = Vec::new();
    z.extend_from_slice(&WAL_MAGIC);
    z.extend_from_slice(&0u32.to_le_bytes());
    fs::write(&p_zero, &z).expect("write");
    assert!(matches!(
        verify_log_file(&p_zero, None),
        Err(LogError::CorruptFrame(0, _))
    ));
}

#[test]
fn wal_verify_rejects_unsealed_trailing_frame_when_seal_pubkey_provided() {
    let dir = TempDirGuard::new("unsealed-tail");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0x56);

    let writer = WalWriter::new(&log, Some(seed), 4).expect("open");
    writer
        .append(1000, decision_event("a", "allow"))
        .expect("f0");
    // seq=0 with seal_interval=4 has no seal -> verify with pubkey must reject!
    assert!(matches!(
        verify_log_file(&log, Some(&vk)),
        Err(LogError::InvalidSeal(_))
    ));
    // Once checkpoint seals the tail, verification succeeds.
    writer.append(1001, AuditEvent::Checkpoint).expect("cp");
    assert!(verify_log_file(&log, Some(&vk)).is_ok());
}

#[test]
fn compute_argv_digest_hex_is_length_prefixed_and_collision_free() {
    let d1 = compute_argv_digest_hex("git", &["a".into(), "bc".into()]);
    let d2 = compute_argv_digest_hex("git", &["ab".into(), "c".into()]);
    let d3 = compute_argv_digest_hex("git", &["a".into(), "bc".into()]);
    assert_eq!(d1.len(), 64);
    assert_eq!(d1, d3);
    assert_ne!(d1, d2);
}

// =========================================================================
// 2. MerkleTree, InclusionProof parity binding & SignedCheckpoint
// =========================================================================

#[test]
fn merkle_tree_empty_and_sizes_1_2_3_4_5_7_8_16_verify_every_leaf() {
    let empty = MerkleTree::from_record_hashes(&[]);
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.root(), [0u8; 32]);
    assert!(empty.prove(0).is_none());

    for n in [1usize, 2, 3, 4, 5, 7, 8, 16] {
        let hashes: Vec<[u8; 32]> = (0..n)
            .map(|i| *blake3::hash(format!("leaf-{n}-{i}").as_bytes()).as_bytes())
            .collect();
        let tree = MerkleTree::from_record_hashes(&hashes);
        assert_eq!(tree.len(), n);
        let root = tree.root();
        assert_ne!(root, [0u8; 32]);
        assert!(tree.prove(n).is_none());

        for (idx, h) in hashes.iter().enumerate() {
            let proof = tree.prove(idx).expect("proof for valid index");
            assert_eq!(proof.leaf_index, idx);
            assert_eq!(proof.tree_size, n);
            assert!(
                proof.verify_inclusion(h, &root),
                "valid proof failed for n={n}, idx={idx}"
            );
        }
    }
}

#[test]
fn merkle_inclusion_proof_enforces_parity_binding_and_rejects_swapped_siblings() {
    let hashes: Vec<[u8; 32]> = (0..5usize)
        .map(|i| *blake3::hash(format!("parity-{i}").as_bytes()).as_bytes())
        .collect();
    let tree = MerkleTree::from_record_hashes(&hashes);
    let root = tree.root();

    // Flip `is_right` on step 0 of leaf 0 -> MUST fail!
    let mut bad_dir = tree.prove(0).expect("proof 0");
    bad_dir.steps[0].is_right = !bad_dir.steps[0].is_right;
    assert!(!bad_dir.verify_inclusion(&hashes[0], &root));

    // Reassign leaf 0's proof to leaf 1 -> parity mismatch MUST fail!
    let mut wrong_idx = tree.prove(0).expect("proof 0");
    wrong_idx.leaf_index = 1;
    assert!(!wrong_idx.verify_inclusion(&hashes[0], &root));

    // Flip `has_sibling` on promoted odd leaf (index 4 in 5-leaf tree) -> MUST fail!
    let mut bad_odd = tree.prove(4).expect("proof 4");
    bad_odd.steps[0].has_sibling = true;
    assert!(!bad_odd.verify_inclusion(&hashes[4], &root));

    // Non-zero sibling hash when `has_sibling == false` -> MUST fail!
    let mut dirty_promoted = tree.prove(4).expect("proof 4");
    dirty_promoted.steps[0].sibling_hash = [1u8; 32];
    assert!(!dirty_promoted.verify_inclusion(&hashes[4], &root));

    // Appending an extra step -> MUST fail!
    let mut extra_step = tree.prove(0).expect("proof 0");
    extra_step.steps.push(ProofStep {
        sibling_hash: [0u8; 32],
        is_right: false,
        has_sibling: false,
    });
    assert!(!extra_step.verify_inclusion(&hashes[0], &root));

    // Truncating steps -> MUST fail!
    let mut short_step = tree.prove(0).expect("proof 0");
    short_step.steps.pop();
    assert!(!short_step.verify_inclusion(&hashes[0], &root));
}

#[test]
fn merkle_inclusion_proof_rejects_wrong_leaf_and_wrong_root() {
    let hashes: Vec<[u8; 32]> = (0..4usize).map(|i| [i as u8 + 1; 32]).collect();
    let tree = MerkleTree::from_record_hashes(&hashes);
    let root = tree.root();
    let proof = tree.prove(2).expect("proof 2");

    assert!(proof.verify_inclusion(&hashes[2], &root));
    assert!(!proof.verify_inclusion(&hashes[1], &root));

    let mut wrong_root = root;
    wrong_root[0] ^= 0x80;
    assert!(!proof.verify_inclusion(&hashes[2], &wrong_root));
}

#[test]
fn signed_checkpoint_create_write_verify_and_survives_log_append() {
    let dir = TempDirGuard::new("checkpoint");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0x66);

    let writer = WalWriter::new(&log, Some(seed), 1).expect("open");
    for i in 0..4u64 {
        writer
            .append(1000 + i, decision_event(&format!("ev_{i}"), "allow"))
            .expect("append");
    }

    let cp = create_signed_checkpoint(&log, seed, 5000).expect("create checkpoint");
    assert_eq!(cp.version, 2);
    assert_eq!(cp.seq, 3);
    assert_eq!(cp.frame_count, 4);

    let default_path = default_checkpoint_path(&log, cp.seq);
    let written = write_checkpoint_file(&log, &cp, None).expect("write default cp");
    assert_eq!(written, default_path);
    assert!(written.exists());

    let sink_dir = dir.path.join("sink");
    let sink_written = write_checkpoint_file(&log, &cp, Some(&sink_dir)).expect("write sink cp");
    assert!(sink_written.starts_with(&sink_dir));

    verify_checkpoint_against_log(&log, &cp, &vk, Some(&vk)).expect("verify checkpoint");

    // Appending MORE frames later keeps earlier prefix checkpoint valid!
    writer
        .append(2000, decision_event("ev_later", "allow"))
        .expect("append later");
    let report =
        verify_checkpoint_against_log(&log, &cp, &vk, Some(&vk)).expect("prefix still valid");
    assert_eq!(report.total_frames, 5);
}

#[test]
fn signed_checkpoint_rejects_tampering_wrong_key_version_and_truncation() {
    let dir = TempDirGuard::new("cp-tamper");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0x77);
    let (_, other_vk) = keypair(0x78);

    // Empty log cannot be checkpointed.
    fs::write(&log, b"").expect("empty log");
    assert!(matches!(
        create_signed_checkpoint(&log, seed, 1000),
        Err(LogError::CheckpointMismatch(_))
    ));
    let _ = fs::remove_file(&log);

    let writer = WalWriter::new(&log, Some(seed), 1).expect("open");
    writer
        .append(1000, decision_event("a", "allow"))
        .expect("f0");
    writer
        .append(1001, decision_event("b", "allow"))
        .expect("f1");
    let cp = create_signed_checkpoint(&log, seed, 2000).expect("cp");

    // Wrong pubkey.
    assert!(matches!(
        verify_checkpoint_against_log(&log, &cp, &other_vk, Some(&vk)),
        Err(LogError::CheckpointMismatch(_))
    ));

    // Tampered version.
    let mut bad_ver = cp.clone();
    bad_ver.version = 1;
    assert!(matches!(
        verify_checkpoint_against_log(&log, &bad_ver, &vk, None),
        Err(LogError::CheckpointMismatch(_))
    ));

    // Tampered merkle root.
    let mut bad_root = cp.clone();
    bad_root.merkle_root_hex = "00".repeat(32);
    assert!(matches!(
        verify_checkpoint_against_log(&log, &bad_root, &vk, None),
        Err(LogError::CheckpointMismatch(_))
    ));

    // Tampered signature hex.
    let mut bad_sig = cp.clone();
    bad_sig.signature_hex = "ff".repeat(64);
    assert!(matches!(
        verify_checkpoint_against_log(&log, &bad_sig, &vk, None),
        Err(LogError::CheckpointMismatch(_))
    ));

    // Log truncated below checkpoint frame_count (replace with 1-frame log).
    let short_log = dir.path.join("short.wlog");
    let w_short = WalWriter::new(&short_log, Some(seed), 1).expect("short");
    w_short
        .append(1000, decision_event("a", "allow"))
        .expect("f0");
    assert!(matches!(
        verify_checkpoint_against_log(&short_log, &cp, &vk, None),
        Err(LogError::CheckpointMismatch(_))
    ));
}

// =========================================================================
// 3. tail_audit_log filtering, sealing & live tamper detection
// =========================================================================

#[test]
fn tail_audit_log_filters_by_time_session_action_decision_and_lines() {
    let dir = TempDirGuard::new("tail-filter");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, outcome_event("s1", "fs_read:/a", "allow"))
        .expect("f0");
    writer
        .append(2000, outcome_event("s1", "exec:cargo", "allow"))
        .expect("f1");
    writer
        .append(3000, outcome_event("s2", "exec:curl", "deny"))
        .expect("f2");
    writer
        .append(4000, outcome_event("s2", "fs_write:/b", "deny"))
        .expect("f3");

    // Combined filter: s2 + exec + deny + [2500..=3500]
    let mut out = Vec::new();
    let summary = tail_audit_log(
        &log,
        &TailOptions {
            lines: 10,
            since_ms: Some(2500),
            until_ms: Some(3500),
            sessions: vec!["s2".into()],
            actions: vec!["exec".into()],
            decisions: vec!["DENY".into()],
            raw: true,
            ..TailOptions::default()
        },
        &mut out,
    )
    .expect("tail filtered");

    assert_eq!(summary.frames_read, 4);
    assert_eq!(summary.frames_emitted, 1);
    assert_eq!(summary.last_seq, Some(3));
    let parsed: AuditFrame =
        serde_json::from_str(String::from_utf8(out).expect("utf8").trim()).expect("json frame");
    assert_eq!(parsed.seq, 2);

    // `-n 2` emits only the last 2 matching frames.
    let mut out_n2 = Vec::new();
    let s2 = tail_audit_log(
        &log,
        &TailOptions {
            lines: 2,
            color: true,
            ..TailOptions::default()
        },
        &mut out_n2,
    )
    .expect("tail n2");
    assert_eq!(s2.frames_emitted, 2);
    let txt = String::from_utf8(out_n2).expect("utf8");
    assert!(!txt.contains("[seq=0]"));
    assert!(!txt.contains("[seq=1]"));
    assert!(txt.contains("[seq=2]"));
    assert!(txt.contains("[seq=3]"));
    assert!(txt.contains("\x1b[31mdeny\x1b[0m"));
}

#[test]
fn tail_audit_log_verifies_seal_pubkey_live_and_rejects_wrong_key() {
    let dir = TempDirGuard::new("tail-seal");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0x88);
    let (_, wrong_vk) = keypair(0x89);

    let writer = WalWriter::new(&log, Some(seed), 1).expect("open");
    writer
        .append(1000, decision_event("op", "allow"))
        .expect("f0");
    writer.append(1001, AuditEvent::Checkpoint).expect("f1");

    let mut out = Vec::new();
    let ok = tail_audit_log(
        &log,
        &TailOptions {
            seal_pubkey: Some(vk),
            ..TailOptions::default()
        },
        &mut out,
    )
    .expect("valid seal key");
    assert_eq!(ok.frames_read, 2);

    let mut out2 = Vec::new();
    let err = tail_audit_log(
        &log,
        &TailOptions {
            seal_pubkey: Some(wrong_vk),
            ..TailOptions::default()
        },
        &mut out2,
    )
    .expect_err("wrong seal key must fail");
    assert!(matches!(err, LogError::InvalidSeal(0)));
}

#[test]
fn tail_audit_log_detects_same_length_in_place_overwrite_across_polls() {
    let dir = TempDirGuard::new("tail-overwrite");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, decision_event("op1", "allow"))
        .expect("f0");
    writer
        .append(1001, decision_event("op2", "allow"))
        .expect("f1");

    let log_bg = log.clone();
    let mutator = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        let mut raw = fs::read(&log_bg).expect("read");
        raw[16] ^= 0xAA;
        fs::write(&log_bg, &raw).expect("overwrite same length");
    });

    let mut out = Vec::new();
    let err = tail_audit_log(
        &log,
        &TailOptions {
            follow: true,
            interval_ms: 25,
            max_polls: Some(80),
            ..TailOptions::default()
        },
        &mut out,
    )
    .expect_err("same-length overwrite must trigger TamperDetected");
    mutator.join().expect("mutator thread");
    assert!(matches!(err, LogError::TamperDetected(_)));
}

#[test]
fn tail_audit_log_tolerates_incomplete_trailing_frame_write() {
    let dir = TempDirGuard::new("tail-partial");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, decision_event("op1", "allow"))
        .expect("f0");

    let mut f = OpenOptions::new().append(true).open(&log).expect("append");
    f.write_all(b"WLG").expect("partial magic");
    f.flush().expect("flush");
    drop(f);

    let mut out = Vec::new();
    let summary = tail_audit_log(
        &log,
        &TailOptions {
            follow: false,
            ..TailOptions::default()
        },
        &mut out,
    )
    .expect("partial magic tolerated");
    assert_eq!(summary.frames_read, 1);
    assert_eq!(summary.frames_emitted, 1);
}

// =========================================================================
// 4. Panic freeze killswitch tests
// =========================================================================

#[test]
fn trigger_panic_freeze_creates_tainted_marker_appends_frame_and_blocks_future_writes() {
    let dir = TempDirGuard::new("freeze");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0x99);

    let writer = WalWriter::new(&log, Some(seed), 4).expect("open");
    writer
        .append(1000, decision_event("before", "allow"))
        .expect("f0");
    assert!(!is_tainted_marker_present(&log));

    let freeze_frame =
        trigger_panic_freeze(&writer, 2000, "integrity breach").expect("trigger freeze");
    assert_eq!(freeze_frame.seq, 1);
    assert!(freeze_frame.seal_signature.is_some());
    assert!(is_tainted_marker_present(&log));
    let marker = tainted_marker_path(&log);
    let marker_txt = fs::read_to_string(&marker).expect("read marker");
    assert!(marker_txt.contains("seq=1"));
    assert!(marker_txt.contains("integrity breach"));

    // Subsequent single & batch appends MUST fail closed with PanicFrozen.
    assert!(matches!(
        writer.append(3000, decision_event("after", "allow")),
        Err(LogError::PanicFrozen(_))
    ));
    assert!(matches!(
        writer.append_batch(&[(3001, decision_event("after2", "allow"))]),
        Err(LogError::PanicFrozen(_))
    ));

    // Reopening a fresh WalWriter MUST also fail closed.
    assert!(matches!(
        WalWriter::new(&log, Some(seed), 1),
        Err(LogError::PanicFrozen(_))
    ));

    // Verification still succeeds and marks report.frozen = true.
    let report = verify_log_file(&log, Some(&vk)).expect("frozen log verifies cleanly");
    assert!(report.frozen);
    assert_eq!(report.total_frames, 2);

    // Even if marker were deleted, in-chain PanicFreeze still causes check_not_frozen to fail!
    fs::remove_file(&marker).expect("remove marker");
    assert!(!is_tainted_marker_present(&log));
    let frames = read_log_frames(&log).expect("read frames");
    assert!(matches!(
        check_not_frozen(&log, &frames),
        Err(LogError::PanicFrozen(_))
    ));
}

// =========================================================================
// 5. query_events, compute_stats & export_events_filtered (JSON/JSONL/CSV)
// =========================================================================

#[test]
fn query_events_returns_newest_first_with_filters_and_limit() {
    let dir = TempDirGuard::new("query");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, outcome_event("s1", "fs_read:a", "allow"))
        .expect("f0");
    writer
        .append(2000, outcome_event("s1", "fs_write:b", "deny"))
        .expect("f1");
    writer
        .append(3000, outcome_event("s2", "fs_write:c", "deny"))
        .expect("f2");
    writer
        .append(4000, outcome_event("s1", "fs_write:d", "deny"))
        .expect("f3");

    let all = query_events(&log, &EventFilter::default()).expect("query all");
    assert_eq!(all.len(), 4);
    assert_eq!(all[0].seq, 3);
    assert_eq!(all[3].seq, 0);

    let filtered = query_events(
        &log,
        &EventFilter {
            session_id: Some("s1".into()),
            action: Some("fs_write".into()),
            decision: Some("deny".into()),
            rule_id: None,
            cert_id: None,
            since_ms: Some(1500),
            until_ms: Some(4000),
            limit: Some(1),
        },
    )
    .expect("query filtered");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].seq, 3);
}

#[test]
fn compute_stats_aggregates_decisions_actions_sessions_and_merkle_root() {
    let dir = TempDirGuard::new("stats");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, outcome_event("s1", "exec:git", "allow"))
        .expect("f0");
    writer
        .append(2500, outcome_event("s1", "exec:git", "allow"))
        .expect("f1");
    writer
        .append(5000, outcome_event("s2", "exec:curl", "deny"))
        .expect("f2");

    let stats = compute_stats(&log).expect("compute stats");
    assert_eq!(stats.total_frames, 3);
    assert!(stats.file_size_bytes > 0);
    assert_eq!(stats.first_timestamp_ms, Some(1000));
    assert_eq!(stats.last_timestamp_ms, Some(5000));
    assert_eq!(stats.by_decision.get("allow"), Some(&2));
    assert_eq!(stats.by_decision.get("deny"), Some(&1));
    assert_eq!(stats.by_action.get("exec:git"), Some(&2));
    assert_eq!(stats.by_action.get("exec:curl"), Some(&1));
    assert_eq!(stats.by_session.get("s1"), Some(&2));
    assert_eq!(stats.by_session.get("s2"), Some(&1));
    assert!(!stats.frozen);

    let frames = read_log_frames(&log).expect("frames");
    assert_eq!(
        stats.merkle_root_hex,
        hex::encode(MerkleTree::from_frames(&frames).root())
    );
}

#[test]
fn export_events_filtered_supports_json_jsonl_and_csv_with_escaping() {
    let dir = TempDirGuard::new("export");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(
            1000,
            outcome_event("sess,1", "exec:echo \"hi,world\"\nline2", "allow"),
        )
        .expect("f0");
    writer
        .append(2000, outcome_event("sess2", "fs_read:/plain", "deny"))
        .expect("f1");

    // Full JSON export parses back to 2 AuditFrames.
    let json_str = export_events(&log, ExportFormat::Json).expect("export json");
    let parsed_json: Vec<AuditFrame> = serde_json::from_str(&json_str).expect("parse json");
    assert_eq!(parsed_json.len(), 2);

    // Filtered JSONL export with limit=1.
    let jsonl_str = export_events_filtered(
        &log,
        ExportFormat::Jsonl,
        &EventFilter {
            limit: Some(1),
            ..EventFilter::default()
        },
    )
    .expect("export jsonl");
    let lines: Vec<&str> = jsonl_str.lines().collect();
    assert_eq!(lines.len(), 1);
    let f0: AuditFrame = serde_json::from_str(lines[0]).expect("parse jsonl line");
    assert_eq!(f0.seq, 0);

    // CSV export properly RFC-4180 escapes commas, quotes (doubled), and embedded newlines!
    let csv_str = export_events(&log, ExportFormat::Csv).expect("export csv");
    assert!(csv_str.starts_with(
        "seq,timestamp_unix_ms,arch,kind,action,decision,session_id,rule_id,cert_id,record_hash\n"
    ));
    assert!(csv_str.contains("\"exec:echo \"\"hi,world\"\"\nline2\""));
    assert!(csv_str.contains("\"sess,1\""));
    assert!(csv_str.contains(",fs_read:/plain,deny,sess2,"));
}

// =========================================================================
// 6. Additional coverage for diverse AuditEvent variants & edge cases
// =========================================================================

#[test]
fn wal_roundtrips_all_provenance_escrow_policy_and_mcp_event_variants() {
    let dir = TempDirGuard::new("all-events");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0xAA);
    let writer = WalWriter::new(&log, Some(seed), 1).expect("open");

    let events = vec![
        AuditEvent::ActionIntent {
            action_id: "a1".into(),
            session_id: "s1".into(),
            action: "exec:git".into(),
            argv_digest_hex: compute_argv_digest_hex("git", &["status".into()]),
            isolation: "L1".into(),
            cert_id: Some("cert-1".into()),
            cert_subject: Some("org/team-a/worker".into()),
        },
        AuditEvent::SandboxSpawned {
            pid: 1234,
            isolation: "L1".into(),
            executable: "git".into(),
            emulation_prism: false,
            acg_applied: true,
            effective_isolation: Some("L1".into()),
        },
        AuditEvent::SandboxExited {
            pid: 1234,
            exit_code: 0,
            timed_out: false,
            oom_killed: false,
            peak_memory_bytes: 1024 * 1024,
            stdout_truncated: true,
            stderr_truncated: false,
        },
        AuditEvent::EgressRequest {
            method: "GET".into(),
            destination: "https://api.github.com/repos".into(),
            status: 200,
            bytes_transferred: 512,
            rule_id: Some("egress-gh".into()),
            cert_id: Some("cert-1".into()),
        },
        AuditEvent::VaultAccess {
            grant_id: "gh_ro".into(),
            destination: "api.github.com".into(),
            cert_id: Some("cert-1".into()),
        },
        AuditEvent::ProvenanceRatcheted {
            session_id: "s1".into(),
            integrity: "untrusted".into(),
            confidentiality: "workspace_confidential".into(),
            source: "http:example.com".into(),
            provenance_digest_hex: "aa".repeat(32),
        },
        AuditEvent::ProvenanceViolation {
            session_id: "s1".into(),
            action: "fs_write".into(),
            reason: "tainted".into(),
        },
        AuditEvent::OpaqueHandleMinted {
            session_id: "s1".into(),
            handle_id: "wl://cap/0123456789abcdef0123456789abcdef".into(),
            confidentiality: "vault_secret".into(),
            byte_len: 32,
        },
        AuditEvent::OpaqueHandleDereferenced {
            session_id: "s1".into(),
            handle_id: "wl://cap/0123456789abcdef0123456789abcdef".into(),
            sink: "https://api.github.com".into(),
        },
        AuditEvent::EscrowStarted {
            session_id: "s1".into(),
            tx_id: "tx1".into(),
            strategy: "copy".into(),
        },
        AuditEvent::EscrowCommitted {
            session_id: "s1".into(),
            tx_id: "tx1".into(),
            files_changed: 2,
            diff_digest_hex: "bb".repeat(32),
        },
        AuditEvent::EscrowRolledBack {
            session_id: "s1".into(),
            tx_id: "tx2".into(),
            reason: "rejected".into(),
        },
        AuditEvent::SessionPhaseChanged {
            session_id: "s1".into(),
            from_phase: "setup".into(),
            to_phase: "run".into(),
        },
        AuditEvent::PolicyReloaded {
            old_digest_hex: "11".repeat(32),
            new_digest_hex: "22".repeat(32),
        },
        AuditEvent::PolicyReloadRejected {
            reason: "weakened".into(),
        },
        AuditEvent::PolicyReloadFailed {
            reason: "parse".into(),
        },
        AuditEvent::McpServerSpawned {
            server_name: "docs".into(),
            isolation: "L1".into(),
            pid: 5678,
        },
    ];

    let batch: Vec<(u64, AuditEvent)> = events
        .iter()
        .enumerate()
        .map(|(i, ev)| (10_000 + i as u64, ev.clone()))
        .collect();
    let written = writer.append_batch(&batch).expect("batch all variants");
    assert_eq!(written.len(), events.len());

    let report = verify_log_file(&log, Some(&vk)).expect("verify all variants");
    assert_eq!(report.total_frames as usize, events.len());
    let stats = compute_stats(&log).expect("stats on all variants");
    assert_eq!(stats.total_frames as usize, events.len());
}

#[test]
fn wal_reopen_continues_sequence_and_prev_hash_across_writer_instances() {
    let dir = TempDirGuard::new("reopen");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0xAB);

    let h1 = {
        let w1 = WalWriter::new(&log, Some(seed), 1).expect("w1");
        w1.append(1000, decision_event("first", "allow"))
            .expect("f0");
        w1.append(1001, decision_event("second", "allow"))
            .expect("f1")
            .record_hash
    };

    let w2 = WalWriter::new(&log, Some(seed), 1).expect("w2");
    let f2 = w2
        .append(1002, decision_event("third", "allow"))
        .expect("f2");
    assert_eq!(f2.seq, 2);
    assert_eq!(f2.prev_hash, h1);

    let report = verify_log_file(&log, Some(&vk)).expect("verify across reopen");
    assert_eq!(report.total_frames, 3);
    assert_eq!(report.verified_seals, 3);
}

#[test]
fn merkle_tree_from_frames_matches_verify_log_file_merkle_root() {
    let dir = TempDirGuard::new("merkle-sync");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    for i in 0..7u64 {
        writer
            .append(1000 + i, decision_event(&format!("op-{i}"), "allow"))
            .expect("append");
    }
    let report = verify_log_file(&log, None).expect("verify");
    let frames = read_log_frames(&log).expect("frames");
    let tree = MerkleTree::from_frames(&frames);
    assert_eq!(hex::encode(tree.root()), report.merkle_root_hex);
    for (idx, frame) in frames.iter().enumerate() {
        let proof = tree.prove(idx).expect("proof");
        assert!(proof.verify_inclusion(&frame.record_hash, &tree.root()));
    }
}

#[test]
fn merkle_tree_order_sensitive_swapping_two_leaves_changes_root() {
    let a = [0x11u8; 32];
    let b = [0x22u8; 32];
    let t1 = MerkleTree::from_record_hashes(&[a, b]);
    let t2 = MerkleTree::from_record_hashes(&[b, a]);
    assert_ne!(t1.root(), t2.root());
}

#[test]
fn merkle_inclusion_proof_rejects_empty_tree_and_oob_leaf_index() {
    let p_empty = wardline_log::InclusionProof {
        leaf_index: 0,
        tree_size: 0,
        steps: vec![],
    };
    assert!(!p_empty.verify_inclusion(&[0u8; 32], &[0u8; 32]));

    let p_oob = wardline_log::InclusionProof {
        leaf_index: 3,
        tree_size: 3,
        steps: vec![],
    };
    assert!(!p_oob.verify_inclusion(&[1u8; 32], &[1u8; 32]));
}

#[test]
fn tail_audit_log_detects_truncation_across_follow_polls() {
    let dir = TempDirGuard::new("tail-trunc");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, decision_event("op1", "allow"))
        .expect("f0");
    writer
        .append(1001, decision_event("op2", "allow"))
        .expect("f1");

    let log_bg = log.clone();
    let truncator = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        let mut raw = fs::read(&log_bg).expect("read");
        raw.truncate(raw.len() / 2);
        fs::write(&log_bg, &raw).expect("truncate");
    });

    let mut out = Vec::new();
    let err = tail_audit_log(
        &log,
        &TailOptions {
            follow: true,
            interval_ms: 25,
            max_polls: Some(80),
            ..TailOptions::default()
        },
        &mut out,
    )
    .expect_err("truncation must fail");
    truncator.join().expect("truncator");
    assert!(matches!(err, LogError::TamperDetected(_)));
}

#[test]
fn tail_audit_log_lines_zero_emits_no_initial_history() {
    let dir = TempDirGuard::new("tail-zero");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, decision_event("op1", "allow"))
        .expect("f0");
    writer
        .append(1001, decision_event("op2", "allow"))
        .expect("f1");

    let mut out = Vec::new();
    let summary = tail_audit_log(
        &log,
        &TailOptions {
            lines: 0,
            follow: false,
            ..TailOptions::default()
        },
        &mut out,
    )
    .expect("tail lines=0");
    assert_eq!(summary.frames_read, 2);
    assert_eq!(summary.frames_emitted, 0);
    assert!(out.is_empty());
}

#[test]
fn tail_audit_log_streams_newly_appended_frames_on_subsequent_polls() {
    let dir = TempDirGuard::new("tail-stream");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, decision_event("initial", "allow"))
        .expect("f0");

    let appender = thread::spawn(move || {
        thread::sleep(Duration::from_millis(40));
        writer
            .append(2000, decision_event("streamed", "deny"))
            .expect("f1");
    });

    let mut out = Vec::new();
    let summary = tail_audit_log(
        &log,
        &TailOptions {
            lines: 10,
            follow: true,
            interval_ms: 25,
            max_polls: Some(80),
            ..TailOptions::default()
        },
        &mut out,
    )
    .expect("streamed tail");
    appender.join().expect("appender");
    assert_eq!(summary.frames_read, 2);
    assert_eq!(summary.frames_emitted, 2);
    let txt = String::from_utf8(out).expect("utf8");
    assert!(txt.contains("initial"));
    assert!(txt.contains("streamed"));
}

#[test]
fn wal_verify_empty_log_file_returns_valid_zero_report() {
    let dir = TempDirGuard::new("empty-wal");
    let log = dir.path.join("empty.wlog");
    fs::write(&log, b"").expect("create empty");
    let report = verify_log_file(&log, None).expect("verify empty");
    assert!(report.valid);
    assert_eq!(report.total_frames, 0);
    assert_eq!(report.final_seq, None);
    assert!(!report.frozen);
}

#[test]
fn query_events_by_event_kind_name_matches_when_action_none() {
    let dir = TempDirGuard::new("query-kind");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer.append(1000, AuditEvent::Checkpoint).expect("cp");
    writer
        .append(2000, decision_event("other", "allow"))
        .expect("dec");

    let res = query_events(
        &log,
        &EventFilter {
            action: Some("checkpoint".into()),
            ..EventFilter::default()
        },
    )
    .expect("query checkpoint");
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].seq, 0);
}

#[test]
fn export_events_filtered_by_decision_excludes_non_matching_rows() {
    let dir = TempDirGuard::new("export-filter");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, outcome_event("s1", "a", "allow"))
        .expect("f0");
    writer
        .append(2000, outcome_event("s1", "b", "deny"))
        .expect("f1");
    writer
        .append(3000, outcome_event("s1", "c", "allow"))
        .expect("f2");

    let csv = export_events_filtered(
        &log,
        ExportFormat::Csv,
        &EventFilter {
            decision: Some("deny".into()),
            ..EventFilter::default()
        },
    )
    .expect("filtered csv");
    let rows: Vec<&str> = csv.lines().collect();
    assert_eq!(rows.len(), 2); // header + 1 deny row
    assert!(rows[1].contains(",b,deny,"));
}

#[test]
fn wal_verify_rejects_log_extended_after_panic_freeze_frame() {
    let dir = TempDirGuard::new("post-freeze-tamper");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    let f0 = writer
        .append(
            1000,
            AuditEvent::PanicFreeze {
                reason: "halt".into(),
            },
        )
        .expect("freeze frame");

    // Craft a synthetic second frame appended directly to disk after PanicFreeze.
    let fake_frame = AuditFrame {
        seq: 1,
        prev_hash: f0.record_hash,
        timestamp_unix_ms: 1001,
        arch: f0.arch,
        event: decision_event("illegal", "allow"),
        record_hash: [0u8; 32],
        seal_signature: None,
    };
    let mut cbor = Vec::new();
    ciborium::into_writer(&fake_frame, &mut cbor).expect("cbor");
    let mut f = OpenOptions::new().append(true).open(&log).expect("open");
    f.write_all(&WAL_MAGIC).expect("magic");
    f.write_all(&(cbor.len() as u32).to_le_bytes())
        .expect("len");
    f.write_all(&cbor).expect("body");
    drop(f);

    assert!(matches!(
        verify_log_file(&log, None),
        Err(LogError::PanicFrozen(_))
    ));
}

#[test]
fn compute_stats_reports_frozen_true_after_panic_freeze() {
    let dir = TempDirGuard::new("stats-frozen");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, decision_event("op", "allow"))
        .expect("f0");
    trigger_panic_freeze(&writer, 2000, "panic").expect("freeze");

    let stats = compute_stats(&log).expect("stats");
    assert!(stats.frozen);
    assert_eq!(stats.total_frames, 2);
    assert_eq!(stats.by_decision.get("freeze"), Some(&1));
}

#[test]
fn tail_audit_log_reports_frozen_and_handles_missing_log_error() {
    let dir = TempDirGuard::new("tail-missing");
    let missing = dir.path.join("nope.wlog");
    let mut out = Vec::new();
    assert!(matches!(
        tail_audit_log(&missing, &TailOptions::default(), &mut out),
        Err(LogError::Io(_))
    ));
}

#[test]
fn wal_seal_interval_zero_clamped_to_one() {
    let dir = TempDirGuard::new("interval-zero");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0xCD);
    let writer = WalWriter::new(&log, Some(seed), 0).expect("interval 0 clamped to 1");
    let f0 = writer
        .append(1000, decision_event("a", "allow"))
        .expect("f0");
    assert!(f0.seal_signature.is_some());
    let rep = verify_log_file(&log, Some(&vk)).expect("verify");
    assert_eq!(rep.verified_seals, 1);
}

#[test]
fn audit_attribution_rule_id_cert_id_filtering_export_and_backcompat() {
    let dir = TempDirGuard::new("attribution");
    let log = dir.path.join("audit.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");

    let e0 = AuditEvent::ActionIntent {
        action_id: "act-1".into(),
        session_id: "s1".into(),
        action: "exec:cargo".into(),
        argv_digest_hex: compute_argv_digest_hex("cargo", &["check".into()]),
        isolation: "L1".into(),
        cert_id: Some("cert-alpha".into()),
        cert_subject: Some("org/team-a/worker".into()),
    };
    let e1 = AuditEvent::PolicyDecision {
        action: "exec:cargo".into(),
        decision: "allow".into(),
        reason: "matched exec rule".into(),
        rule_id: Some("rule-exec-cargo".into()),
        cert_id: Some("cert-alpha".into()),
    };
    let e2 = AuditEvent::EgressRequest {
        method: "GET".into(),
        destination: "https://api.github.com/repos".into(),
        status: 200,
        bytes_transferred: 1024,
        rule_id: Some("rule-net-gh".into()),
        cert_id: Some("cert-beta".into()),
    };
    let e3 = AuditEvent::VaultAccess {
        grant_id: "gh_token".into(),
        destination: "api.github.com".into(),
        cert_id: Some("cert-beta".into()),
    };

    assert_eq!(e0.rule_id(), None);
    assert_eq!(e0.cert_id(), Some("cert-alpha"));
    assert_eq!(e1.rule_id(), Some("rule-exec-cargo"));
    assert_eq!(e1.cert_id(), Some("cert-alpha"));
    assert_eq!(e2.rule_id(), Some("rule-net-gh"));
    assert_eq!(e2.cert_id(), Some("cert-beta"));
    assert_eq!(e3.rule_id(), None);
    assert_eq!(e3.cert_id(), Some("cert-beta"));
    assert_eq!(AuditEvent::Checkpoint.rule_id(), None);
    assert_eq!(AuditEvent::Checkpoint.cert_id(), None);

    writer.append(1000, e0).expect("f0");
    writer.append(2000, e1).expect("f1");
    writer.append(3000, e2).expect("f2");
    writer.append(4000, e3).expect("f3");

    let by_rule = query_events(
        &log,
        &EventFilter {
            rule_id: Some("rule-exec-cargo".into()),
            ..EventFilter::default()
        },
    )
    .expect("query rule_id");
    assert_eq!(by_rule.len(), 1);
    assert_eq!(by_rule[0].seq, 1);

    let by_cert = query_events(
        &log,
        &EventFilter {
            cert_id: Some("cert-beta".into()),
            ..EventFilter::default()
        },
    )
    .expect("query cert_id");
    assert_eq!(by_cert.len(), 2);
    assert_eq!(by_cert[0].seq, 3);
    assert_eq!(by_cert[1].seq, 2);

    let csv = export_events_filtered(
        &log,
        ExportFormat::Csv,
        &EventFilter {
            rule_id: Some("rule-net-gh".into()),
            ..EventFilter::default()
        },
    )
    .expect("export filtered csv");
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0],
        "seq,timestamp_unix_ms,arch,kind,action,decision,session_id,rule_id,cert_id,record_hash"
    );
    assert!(lines[1].contains(",rule-net-gh,cert-beta,"));

    let jsonl = export_events_filtered(
        &log,
        ExportFormat::Jsonl,
        &EventFilter {
            cert_id: Some("cert-alpha".into()),
            ..EventFilter::default()
        },
    )
    .expect("export filtered jsonl");
    let jsonl_lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(jsonl_lines.len(), 2);
    assert!(jsonl_lines[1].contains("\"rule_id\":\"rule-exec-cargo\""));
    assert!(jsonl_lines[1].contains("\"cert_id\":\"cert-alpha\""));

    // Legacy JSON without new optional fields deserializes cleanly.
    let legacy_exit = r#"{"type":"sandbox_exited","pid":42,"exit_code":0,"timed_out":false,"oom_killed":false,"peak_memory_bytes":1024}"#;
    let parsed_exit: AuditEvent = serde_json::from_str(legacy_exit).expect("legacy sandbox_exited");
    assert!(matches!(
        parsed_exit,
        AuditEvent::SandboxExited {
            stdout_truncated: false,
            stderr_truncated: false,
            ..
        }
    ));

    let legacy_dec =
        r#"{"type":"policy_decision","action":"fs_read","decision":"allow","reason":"ok"}"#;
    let parsed_dec: AuditEvent = serde_json::from_str(legacy_dec).expect("legacy policy_decision");
    assert_eq!(parsed_dec.rule_id(), None);
    assert_eq!(parsed_dec.cert_id(), None);
}

// =========================================================================
// 7. Session 3 security & hardening regression tests (S3C-*)
// =========================================================================

#[cfg(unix)]
fn try_create_file_symlink(target: &std::path::Path, link: &std::path::Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn try_create_file_symlink(target: &std::path::Path, link: &std::path::Path) -> bool {
    std::os::windows::fs::symlink_file(target, link).is_ok()
}

#[test]
fn s3c_h1_empty_zero_byte_wal_fails_closed_when_seal_pubkey_provided() {
    let dir = TempDirGuard::new("s3c-h1-empty-sealed");
    let log = dir.path.join("empty.wlog");
    let (_, vk) = keypair(0xD1);
    fs::write(&log, b"").expect("create empty wal");

    // Without seal pubkey, empty WAL remains valid with 0 frames.
    let unsigned_rep = verify_log_file(&log, None).expect("empty unsigned wal");
    assert_eq!(unsigned_rep.total_frames, 0);

    // With seal pubkey, 0-byte WAL MUST fail closed with InvalidSeal(0).
    assert!(matches!(
        verify_log_file(&log, Some(&vk)),
        Err(LogError::InvalidSeal(0))
    ));
    assert!(matches!(
        wardline_log::verify_and_read_log_frames(&log, Some(&vk)),
        Err(LogError::InvalidSeal(0))
    ));
}

#[test]
fn s3c_h2_verify_inclusion_for_size_rejects_forged_leaf_index_and_tree_size() {
    let hashes: Vec<[u8; 32]> = (0..3usize)
        .map(|i| *blake3::hash(format!("s3c-h2-{i}").as_bytes()).as_bytes())
        .collect();
    let tree = MerkleTree::from_record_hashes(&hashes);
    let root = tree.root();

    // Real proof for leaf 2 in 3-leaf tree has 2 steps: [promoted, left=H(L0, L1)].
    let real_proof = tree.prove(2).expect("proof for leaf 2");
    assert!(real_proof.verify_inclusion_for_size(&hashes[2], &root, 3));
    assert!(!real_proof.verify_inclusion_for_size(&hashes[2], &root, 0));
    assert!(!real_proof.verify_inclusion_for_size(&hashes[2], &root, 4));

    // Forged proof claiming leaf_index=1 in tree_size=2 using only step[1] (H(L0, L1))
    // recomputes the exact same root hash when tree_size is NOT pinned!
    let forged = wardline_log::InclusionProof {
        leaf_index: 1,
        tree_size: 2,
        steps: vec![real_proof.steps[1].clone()],
    };
    assert!(
        forged.verify_inclusion(&hashes[2], &root),
        "unpinned verify_inclusion demonstrates why expected_tree_size pinning is required"
    );
    assert!(
        !forged.verify_inclusion_for_size(&hashes[2], &root, 3),
        "verify_inclusion_for_size MUST reject forged (leaf_index=1, tree_size=2) against 3-leaf tree"
    );
}

#[test]
fn s3c_h3_checkpoint_create_and_verify_fail_closed_single_pass_on_tamper() {
    let dir = TempDirGuard::new("s3c-h3-single-pass");
    let log = dir.path.join("audit.wlog");
    let (seed, vk) = keypair(0xD3);
    let writer = WalWriter::new(&log, Some(seed), 1).expect("open");
    let f0 = writer
        .append(1000, decision_event("orig_action_0", "allow"))
        .expect("f0");
    let f1 = writer
        .append(1001, decision_event("orig_action_1", "allow"))
        .expect("f1");

    let cp = create_signed_checkpoint(&log, seed, 2000).expect("cp");
    assert_eq!(cp.chain_head_hex, hex::encode(f1.record_hash));
    assert_ne!(f0.record_hash, f1.record_hash);
    verify_checkpoint_against_log(&log, &cp, &vk, Some(&vk)).expect("valid checkpoint");

    // Equal-length payload mutation preserves canonical CBOR while breaking BLAKE3 hash chain.
    let mut raw = fs::read(&log).expect("read wal");
    let needle = b"orig_action_0";
    let pos = raw
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("find needle");
    raw[pos..pos + needle.len()].copy_from_slice(b"evil_action_0");
    fs::write(&log, &raw).expect("write tampered wal");

    assert!(matches!(
        create_signed_checkpoint(&log, seed, 3000),
        Err(LogError::ChainTamper(0, _))
    ));
    assert!(matches!(
        verify_checkpoint_against_log(&log, &cp, &vk, Some(&vk)),
        Err(LogError::ChainTamper(0, _))
    ));
}

#[test]
fn s3c_h4_l2_l4_freeze_non_clobber_symlink_rejection_and_osstring_sidecars() {
    let dir = TempDirGuard::new("s3c-h4-l2-l4");
    let log = dir.path.join("audit.wlog");
    let (seed, _) = keypair(0xD4);
    let writer = WalWriter::new(&log, Some(seed), 1).expect("open");
    writer
        .append(1000, decision_event("op", "allow"))
        .expect("f0");

    // First freeze writes finalized seq=1 marker with original reason.
    trigger_panic_freeze(&writer, 2000, "first-incident").expect("first freeze");
    let marker = tainted_marker_path(&log);
    let orig_marker = fs::read_to_string(&marker).expect("read marker");
    assert!(orig_marker.contains("seq=1"));
    assert!(orig_marker.contains("first-incident"));

    // Second freeze MUST fail with PanicFrozen WITHOUT clobbering the original marker!
    assert!(matches!(
        trigger_panic_freeze(&writer, 3000, "second-clobber-attempt"),
        Err(LogError::PanicFrozen(_))
    ));
    let after_marker = fs::read_to_string(&marker).expect("re-read marker");
    assert_eq!(after_marker, orig_marker);

    // Non-regular directory targets fail closed for WAL, freeze marker, and checkpoint writes.
    let dir_wal = dir.path.join("dir_as_wal.wlog");
    fs::create_dir_all(&dir_wal).expect("create dir wal");
    assert!(WalWriter::new(&dir_wal, None, 1).is_err());

    let log_dir_marker = dir.path.join("dir_marker.wlog");
    let w_dm = WalWriter::new(&log_dir_marker, None, 1).expect("open dm");
    fs::create_dir_all(tainted_marker_path(&log_dir_marker)).expect("dir at marker");
    assert!(matches!(
        trigger_panic_freeze(&w_dm, 1000, "blocked"),
        Err(LogError::Io(_))
    ));

    let cp_log = dir.path.join("cp_dir.wlog");
    let w_cp = WalWriter::new(&cp_log, Some(seed), 1).expect("open cp_log");
    w_cp.append(1000, AuditEvent::Checkpoint).expect("cp frame");
    let cp = create_signed_checkpoint(&cp_log, seed, 1001).expect("create cp");
    fs::create_dir_all(default_checkpoint_path(&cp_log, cp.seq)).expect("dir at cp path");
    assert!(matches!(
        write_checkpoint_file(&cp_log, &cp, None),
        Err(LogError::Io(_))
    ));

    // Symlink targets MUST fail closed without modifying target contents.
    let victim = dir.path.join("victim.txt");
    fs::write(&victim, b"untouched").expect("write victim");

    let sym_wal = dir.path.join("sym.wlog");
    let sym_created = try_create_file_symlink(&victim, &sym_wal);
    #[cfg(unix)]
    assert!(sym_created, "unix symlink creation must succeed");
    if sym_created {
        assert!(WalWriter::new(&sym_wal, None, 1).is_err());

        let delayed_sym_wal = dir.path.join("delayed_sym.wlog");
        let w_delayed = WalWriter::new(&delayed_sym_wal, None, 1).expect("new before symlink");
        assert!(try_create_file_symlink(&victim, &delayed_sym_wal));
        assert!(matches!(
            w_delayed.append(1000, AuditEvent::Checkpoint),
            Err(LogError::Io(_))
        ));
        assert!(matches!(
            w_delayed.append_batch(&[(1001, AuditEvent::Checkpoint)]),
            Err(LogError::Io(_))
        ));

        let log_sym_marker = dir.path.join("sym_marker.wlog");
        let w_sm = WalWriter::new(&log_sym_marker, None, 1).expect("open sm");
        assert!(try_create_file_symlink(
            &victim,
            &tainted_marker_path(&log_sym_marker)
        ));
        assert!(matches!(
            trigger_panic_freeze(&w_sm, 1000, "sym"),
            Err(LogError::Io(_))
        ));

        let sym_cp_log = dir.path.join("sym_cp.wlog");
        let w_scp = WalWriter::new(&sym_cp_log, Some(seed), 1).expect("open scp");
        w_scp.append(1000, AuditEvent::Checkpoint).expect("f0");
        let scp = create_signed_checkpoint(&sym_cp_log, seed, 1001).expect("scp");
        assert!(try_create_file_symlink(
            &victim,
            &default_checkpoint_path(&sym_cp_log, scp.seq)
        ));
        assert!(matches!(
            write_checkpoint_file(&sym_cp_log, &scp, None),
            Err(LogError::Io(_))
        ));

        assert_eq!(fs::read(&victim).expect("victim intact"), b"untouched");
    }

    // S3C-L4: OsString sidecar construction preserves raw bytes on Unix without U+FFFD loss.
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let raw_path = std::path::Path::new(OsStr::from_bytes(b"/tmp/raw\xfflog.wlog"));
        assert_eq!(
            tainted_marker_path(raw_path).as_os_str().as_bytes(),
            b"/tmp/raw\xfflog.wlog.tainted"
        );
        assert_eq!(
            default_checkpoint_path(raw_path, 7).as_os_str().as_bytes(),
            b"/tmp/raw\xfflog.wlog.checkpoint.7.json"
        );
    }
}

#[test]
fn s3c_l3_compute_argv_digest_hex_length_prefixes_executable() {
    // Under v2 (NUL-terminated executable), these two inputs produced an identical byte stream.
    let d1 = compute_argv_digest_hex("a", &[String::new(), String::new()]);
    let d2 = compute_argv_digest_hex("a\0\0\0\0\0\0\0\0", &[String::new()]);
    assert_ne!(
        d1, d2,
        "length-prefixed executable must prevent embedded-NUL collision"
    );

    let d3 = compute_argv_digest_hex("a\0b", &[]);
    let d4 = compute_argv_digest_hex("a", &["b".into()]);
    assert_ne!(d3, d4);
}

#[test]
fn s3c_h7_m6_l4_tail_seals_sanitization_and_lines_cap() {
    let dir = TempDirGuard::new("s3c-tail-hardening");
    let (seed, vk) = keypair(0xD7);

    // 1. S3C-H7: 0-byte WAL with seal_pubkey fails closed.
    let empty_log = dir.path.join("empty.wlog");
    fs::write(&empty_log, b"").expect("empty");
    let mut out = Vec::new();
    assert!(matches!(
        tail_audit_log(
            &empty_log,
            &TailOptions {
                seal_pubkey: Some(vk),
                ..TailOptions::default()
            },
            &mut out,
        ),
        Err(LogError::InvalidSeal(0))
    ));

    // 2. S3C-H7: Unsigned WAL with PolicyDecision frames fails closed in both non-follow & follow.
    let unsigned_log = dir.path.join("unsigned.wlog");
    let w_unsigned = WalWriter::new(&unsigned_log, None, 1).expect("open unsigned");
    w_unsigned
        .append(1000, decision_event("op", "allow"))
        .expect("f0");
    let mut out_u = Vec::new();
    assert!(matches!(
        tail_audit_log(
            &unsigned_log,
            &TailOptions {
                seal_pubkey: Some(vk),
                follow: false,
                ..TailOptions::default()
            },
            &mut out_u,
        ),
        Err(LogError::InvalidSeal(0))
    ));
    assert!(out_u.is_empty(), "unsealed WAL must not emit lines");

    let mut out_uf = Vec::new();
    assert!(matches!(
        tail_audit_log(
            &unsigned_log,
            &TailOptions {
                seal_pubkey: Some(vk),
                follow: true,
                interval_ms: 10,
                max_polls: Some(1),
                ..TailOptions::default()
            },
            &mut out_uf,
        ),
        Err(LogError::InvalidSeal(0))
    ));

    // 3. S3C-H7: Sealed WAL with unsealed trailing frame fails closed in non-follow mode.
    let partial_seal = dir.path.join("partial_seal.wlog");
    let w_part = WalWriter::new(&partial_seal, Some(seed), 4).expect("open partial");
    w_part
        .append(
            1000,
            AuditEvent::SessionStarted {
                session_id: "s1".into(),
                policy_name: "p".into(),
                distro: "d".into(),
            },
        )
        .expect("sealed f0");
    w_part
        .append(1001, decision_event("trailing_unsealed", "allow"))
        .expect("unsealed f1");
    let mut out_p = Vec::new();
    assert!(matches!(
        tail_audit_log(
            &partial_seal,
            &TailOptions {
                seal_pubkey: Some(vk),
                follow: false,
                ..TailOptions::default()
            },
            &mut out_p,
        ),
        Err(LogError::InvalidSeal(1))
    ));

    // 4. S3C-M6 & S3C-L4: Control/ANSI/line-sep injection sanitized & huge `--lines` does not OOM.
    let ansi_log = dir.path.join("ansi.wlog");
    let w_ansi = WalWriter::new(&ansi_log, None, 1).expect("open ansi");
    w_ansi
        .append(
            1000,
            outcome_event(
                "sess\x1b[31mFAKE\r\n[seq=999]",
                "act\x07bell\u{2028}sep\u{2029}end",
                "deny\x1b]0;pwn\x07",
            ),
        )
        .expect("f0");
    let mut out_ansi = Vec::new();
    let summary = tail_audit_log(
        &ansi_log,
        &TailOptions {
            lines: usize::MAX,
            color: false,
            ..TailOptions::default()
        },
        &mut out_ansi,
    )
    .expect("tail huge lines must not OOM");
    assert_eq!(summary.frames_emitted, 1);
    let txt = String::from_utf8(out_ansi).expect("utf8");
    let rendered_lines: Vec<&str> = txt.lines().collect();
    assert_eq!(
        rendered_lines.len(),
        1,
        "newline injection must not forge extra lines: {txt:?}"
    );
    assert!(!rendered_lines[0]
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')));
    assert!(rendered_lines[0].contains("\\u{001b}"));
    assert!(rendered_lines[0].contains("\\r\\n"));
}

#[test]
fn s3c_m3_l1_csv_formula_injection_neutralized_and_query_limit_zero() {
    let dir = TempDirGuard::new("s3c-m3-l1");
    let log = dir.path.join("formula.wlog");
    let writer = WalWriter::new(&log, None, 1).expect("open");
    writer
        .append(1000, outcome_event("=cmd|' /C calc'!A0", "+1+1", "-2+3"))
        .expect("f0");
    writer
        .append(
            2000,
            outcome_event("@SUM(A1:A2)", "|id", "  =HYPERLINK(\"http://x\",\"y\")"),
        )
        .expect("f1");
    writer
        .append(3000, outcome_event("\t=1+1", "\r=1+1", "\tbenign"))
        .expect("f2");

    // S3C-M3: CSV export prepends `'` and applies RFC-4180 quoting to all formula-risk cells.
    let csv = export_events(&log, ExportFormat::Csv).expect("export csv");
    assert!(csv.contains("\"'=cmd|' /C calc'!A0\""));
    assert!(csv.contains("\"'+1+1\""));
    assert!(csv.contains("\"'-2+3\""));
    assert!(csv.contains("\"'@SUM(A1:A2)\""));
    assert!(csv.contains("\"'|id\""));
    assert!(csv.contains("\"'  =HYPERLINK(\"\"http://x\"\",\"\"y\"\")\""));
    assert!(csv.contains("\"'\t=1+1\""));
    assert!(csv.contains("\"'\r=1+1\""));
    assert!(csv.contains("\"'\tbenign\""));

    // S3C-L1: limit == Some(0) returns empty Vec on valid WAL.
    let empty_res = query_events(
        &log,
        &EventFilter {
            limit: Some(0),
            ..EventFilter::default()
        },
    )
    .expect("query limit 0");
    assert!(empty_res.is_empty());

    // S3C-L1: limit == Some(0) STILL verifies WAL integrity and fails closed on tamper.
    let mut raw = fs::read(&log).expect("read");
    let needle = b"@SUM(A1:A2)";
    let pos = raw
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("find needle");
    raw[pos] = b'!';
    fs::write(&log, &raw).expect("tamper");
    assert!(matches!(
        query_events(
            &log,
            &EventFilter {
                limit: Some(0),
                ..EventFilter::default()
            },
        ),
        Err(LogError::ChainTamper(1, _))
    ));
}
