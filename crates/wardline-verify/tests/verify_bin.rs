#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use wardline_log::{
    create_signed_checkpoint, read_log_frames, trigger_panic_freeze, write_checkpoint_file,
    AuditEvent, MerkleTree, WalWriter,
};
use wardline_verify::{
    discover_sibling_checkpoints, prove_and_verify_leaf, verify_checkpoint_file,
    verify_discovered_checkpoints, verify_path_with_hex_key,
};

const VERIFY_BIN: &str = env!("CARGO_BIN_EXE_wardline-verify");

// RFC 8032 Section 7.1 TEST 1 deterministic Ed25519 keypair.
const RFC8032_SEED_1_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_PUB_1_HEX: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

// RFC 8032 Section 7.1 TEST 2 deterministic Ed25519 keypair (wrong key for negative tests).
const RFC8032_PUB_2_HEX: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline_verify_e2e_{}_{}_{}",
            tag,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn seed_bytes(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("32 bytes")
}

fn run_verify(args: &[&str]) -> Output {
    Command::new(VERIFY_BIN)
        .args(args)
        .output()
        .expect("spawn wardline-verify binary")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn parse_stdout_json(out: &Output) -> Value {
    let txt = stdout_str(out);
    serde_json::from_str(&txt).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}):\nstdout={txt}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn write_sample_wal(path: &Path, count: usize, seed: Option<[u8; 32]>, seal_interval: u64) {
    let writer = WalWriter::new(path, seed, seal_interval).expect("create WalWriter");
    for i in 0..count {
        let ts = 1_750_000_000_000u64 + (i as u64) * 100;
        let ev = if i + 1 == count {
            AuditEvent::Checkpoint
        } else {
            AuditEvent::PolicyDecision {
                action: format!("act_marker_{i}"),
                decision: "allow".into(),
                reason: format!("reason_payload_{i}"),
                rule_id: None,
                cert_id: None,
            }
        };
        writer.append(ts, ev).expect("append frame");
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Locates a CBOR map field whose value is a fixed-length byte array (`[u8; N]` or `Vec<u8>`)
/// encoded by ciborium as either a CBOR array (`[0x98, N, ...u8s]`) or byte string
/// (`[0x58, N, ...bytes]`), and flips 1 bit in the first decoded byte while keeping CBOR valid.
fn tamper_cbor_u8_array_field(
    raw: &mut [u8],
    search_from: usize,
    field_name: &[u8],
    expected_len: u8,
) {
    let rel = find_subslice(&raw[search_from..], field_name).unwrap_or_else(|| {
        panic!(
            "field {:?} not found in WAL frame",
            std::str::from_utf8(field_name)
        )
    });
    let val_pos = search_from + rel + field_name.len();
    match (raw[val_pos], raw[val_pos + 1]) {
        (0x98, len) if len == expected_len => {
            let elem0 = val_pos + 2;
            if raw[elem0] == 0x18 {
                raw[elem0 + 1] ^= 0x01;
            } else {
                raw[elem0] ^= 0x01;
            }
        }
        (0x58, len) if len == expected_len => {
            raw[val_pos + 2] ^= 0x01;
        }
        (tag, len) => panic!(
            "unexpected CBOR tag=0x{tag:02x} len={len} for field {:?}",
            std::str::from_utf8(field_name)
        ),
    }
}

#[test]
fn bin_verifies_valid_multiframe_wal_json_output() {
    let tmp = TempDirGuard::new("valid_json");
    let log = tmp.path().join("audit.wlog");
    write_sample_wal(&log, 5, None, 1);

    let out = run_verify(&["--log", &log.to_string_lossy(), "--json"]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = parse_stdout_json(&out);
    assert_eq!(v["valid"], true);
    assert_eq!(v["total_frames"], 5);
    assert_eq!(v["final_seq"], 4);
    assert_eq!(v["frozen"], false);
    assert_eq!(v["checkpoints_verified"], 0);
    assert_eq!(v["head_hash_hex"].as_str().unwrap().len(), 64);
    assert_eq!(v["merkle_root_hex"].as_str().unwrap().len(), 64);
}

#[test]
fn bin_verifies_valid_multiframe_wal_text_output() {
    let tmp = TempDirGuard::new("valid_text");
    let log = tmp.path().join("audit.wlog");
    write_sample_wal(&log, 4, None, 1);

    let out = run_verify(&["--log", &log.to_string_lossy()]);
    assert!(out.status.success());
    let text = stdout_str(&out);
    assert!(text.contains("VERIFIED log="), "stdout={text}");
    assert!(text.contains("frames=4"), "stdout={text}");
    assert!(text.contains("frozen=false"), "stdout={text}");
}

#[test]
fn bin_verifies_signed_seals_with_correct_pubkey() {
    let tmp = TempDirGuard::new("seal_ok");
    let log = tmp.path().join("sealed.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 5, Some(seed), 2);

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--seal-pubkey",
        RFC8032_PUB_1_HEX,
        "--json",
    ]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = parse_stdout_json(&out);
    assert_eq!(v["valid"], true);
    assert_eq!(v["total_frames"], 5);
    assert!(v["verified_seals"].as_u64().unwrap() >= 3);
}

#[test]
fn bin_rejects_signed_seals_with_wrong_pubkey() {
    let tmp = TempDirGuard::new("seal_wrong_pk");
    let log = tmp.path().join("sealed.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 3, Some(seed), 1);

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--seal-pubkey",
        RFC8032_PUB_2_HEX,
    ]);
    assert!(!out.status.success());
}

#[test]
fn bin_rejects_unsigned_wal_when_seal_pubkey_required() {
    let tmp = TempDirGuard::new("seal_missing");
    let log = tmp.path().join("unsigned.wlog");
    write_sample_wal(&log, 3, None, 1);

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--seal-pubkey",
        RFC8032_PUB_1_HEX,
    ]);
    assert!(!out.status.success());
}

#[test]
fn bin_rejects_unclosed_session_when_seal_pubkey_required() {
    let tmp = TempDirGuard::new("unclosed_sess");
    let log = tmp.path().join("unclosed.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    let writer = WalWriter::new(&log, Some(seed), 1).unwrap();
    writer
        .append(
            1_750_000_000_000,
            AuditEvent::SessionStarted {
                session_id: "s-unclosed".into(),
                policy_name: "p".into(),
                distro: "d".into(),
            },
        )
        .unwrap();
    writer
        .append(
            1_750_000_000_100,
            AuditEvent::PolicyDecision {
                action: "read".into(),
                decision: "allow".into(),
                reason: "ok".into(),
                rule_id: None,
                cert_id: None,
            },
        )
        .unwrap();

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--seal-pubkey",
        RFC8032_PUB_1_HEX,
    ]);
    assert!(!out.status.success());
}

#[test]
fn bin_verifies_explicit_signed_checkpoint_json_and_text() {
    let tmp = TempDirGuard::new("cp_explicit");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 4, Some(seed), 1);

    let cp = create_signed_checkpoint(&log, seed, 1_750_000_001_000).unwrap();
    let cp_path = write_checkpoint_file(&log, &cp, None).unwrap();

    let out_json = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--checkpoint",
        &cp_path.to_string_lossy(),
        "--checkpoint-pubkey",
        RFC8032_PUB_1_HEX,
        "--seal-pubkey",
        RFC8032_PUB_1_HEX,
        "--json",
    ]);
    assert!(
        out_json.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let v = parse_stdout_json(&out_json);
    assert_eq!(v["valid"], true);
    assert_eq!(v["checkpoints_verified"], 1);

    let out_txt = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--checkpoint",
        &cp_path.to_string_lossy(),
        "--pubkey",
        RFC8032_PUB_1_HEX,
    ]);
    assert!(out_txt.status.success());
    assert!(stdout_str(&out_txt).contains("checkpoints=1"));
}

#[test]
fn bin_rejects_checkpoint_without_pubkey_flag() {
    let tmp = TempDirGuard::new("cp_nopk");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 2, Some(seed), 1);
    let cp = create_signed_checkpoint(&log, seed, 1_750_000_001_000).unwrap();
    let cp_path = write_checkpoint_file(&log, &cp, None).unwrap();

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--checkpoint",
        &cp_path.to_string_lossy(),
    ]);
    assert!(!out.status.success());
}

#[test]
fn bin_rejects_checkpoint_with_wrong_pubkey() {
    let tmp = TempDirGuard::new("cp_badpk");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 3, Some(seed), 1);
    let cp = create_signed_checkpoint(&log, seed, 1_750_000_001_000).unwrap();
    let cp_path = write_checkpoint_file(&log, &cp, None).unwrap();

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--checkpoint",
        &cp_path.to_string_lossy(),
        "--checkpoint-pubkey",
        RFC8032_PUB_2_HEX,
    ]);
    assert!(!out.status.success());
}

#[test]
fn bin_auto_discovers_sibling_checkpoints_via_checkpoint_pubkey() {
    let tmp = TempDirGuard::new("cp_discover");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 4, Some(seed), 1);
    let cp = create_signed_checkpoint(&log, seed, 1_750_000_001_000).unwrap();
    let _cp_path = write_checkpoint_file(&log, &cp, None).unwrap();

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--checkpoint-pubkey",
        RFC8032_PUB_1_HEX,
        "--seal-pubkey",
        RFC8032_PUB_1_HEX,
        "--json",
    ]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = parse_stdout_json(&out);
    assert_eq!(v["valid"], true);
    assert_eq!(v["checkpoints_verified"], 1);
}

#[test]
fn bin_auto_discovery_fails_closed_when_no_sibling_checkpoints() {
    let tmp = TempDirGuard::new("cp_disc_empty");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 3, Some(seed), 1);

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--checkpoint-pubkey",
        RFC8032_PUB_1_HEX,
    ]);
    assert!(!out.status.success());
}

#[test]
fn bin_auto_discovery_verifies_multiple_sibling_checkpoints() {
    let tmp = TempDirGuard::new("cp_disc_multi");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    let writer = WalWriter::new(&log, Some(seed), 1).unwrap();
    writer.append(1000, AuditEvent::Checkpoint).unwrap();
    let cp0 = create_signed_checkpoint(&log, seed, 1001).unwrap();
    write_checkpoint_file(&log, &cp0, None).unwrap();

    writer
        .append(
            2000,
            AuditEvent::PolicyDecision {
                action: "exec".into(),
                decision: "allow".into(),
                reason: "ok".into(),
                rule_id: None,
                cert_id: None,
            },
        )
        .unwrap();
    writer.append(3000, AuditEvent::Checkpoint).unwrap();
    let cp2 = create_signed_checkpoint(&log, seed, 3001).unwrap();
    write_checkpoint_file(&log, &cp2, None).unwrap();

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--checkpoint-pubkey",
        RFC8032_PUB_1_HEX,
        "--json",
    ]);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = parse_stdout_json(&out);
    assert_eq!(v["checkpoints_verified"], 2);
}

#[test]
fn bin_proof_index_outputs_merkle_proof_json_and_text() {
    let tmp = TempDirGuard::new("proof_cli");
    let log = tmp.path().join("audit.wlog");
    write_sample_wal(&log, 5, None, 1);

    let out_json = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--proof-index",
        "2",
        "--json",
    ]);
    assert!(out_json.status.success());
    let v = parse_stdout_json(&out_json);
    assert_eq!(v["report"]["valid"], true);
    assert_eq!(v["proof"]["leaf_index"], 2);
    assert_eq!(v["proof"]["tree_size"], 5);

    let out_txt = run_verify(&["--log", &log.to_string_lossy(), "--proof-index", "2"]);
    assert!(out_txt.status.success());
    assert!(stdout_str(&out_txt).contains("MERKLE PROOF OK leaf=2 tree_size=5"));
}

#[test]
fn bin_proof_index_out_of_bounds_exits_nonzero() {
    let tmp = TempDirGuard::new("proof_oob");
    let log = tmp.path().join("audit.wlog");
    write_sample_wal(&log, 3, None, 1);

    let out = run_verify(&["--log", &log.to_string_lossy(), "--proof-index", "3"]);
    assert!(!out.status.success());
}

#[test]
fn bin_tamper_header_magic_byte_fails_closed() {
    let tmp = TempDirGuard::new("tamp_magic");
    let log = tmp.path().join("audit.wlog");
    write_sample_wal(&log, 3, None, 1);

    let mut raw = fs::read(&log).unwrap();
    raw[0] ^= 0x01; // "WLG1" -> corrupted magic byte 0
    fs::write(&log, &raw).unwrap();

    let out = run_verify(&["--log", &log.to_string_lossy()]);
    assert!(!out.status.success());
}

#[test]
fn bin_tamper_frame_length_byte_fails_closed() {
    let tmp = TempDirGuard::new("tamp_len");
    let log = tmp.path().join("audit.wlog");
    write_sample_wal(&log, 3, None, 1);

    let mut raw = fs::read(&log).unwrap();
    raw[4] = raw[4].wrapping_add(1); // frame 0 u32 LE length byte 0
    fs::write(&log, &raw).unwrap();

    let out = run_verify(&["--log", &log.to_string_lossy()]);
    assert!(!out.status.success());
}

#[test]
fn bin_tamper_cbor_payload_byte_fails_closed() {
    let tmp = TempDirGuard::new("tamp_cbor");
    let log = tmp.path().join("audit.wlog");
    write_sample_wal(&log, 3, None, 1);

    let mut raw = fs::read(&log).unwrap();
    let pos = find_subslice(&raw, b"reason_payload_0").expect("payload marker in CBOR");
    raw[pos] ^= 0x01; // 1-byte flip inside UTF-8 string keeps CBOR valid but breaks BLAKE3
    fs::write(&log, &raw).unwrap();

    let out = run_verify(&["--log", &log.to_string_lossy()]);
    assert!(!out.status.success());
}

#[test]
fn bin_tamper_record_hash_byte_fails_closed() {
    let tmp = TempDirGuard::new("tamp_rechash");
    let log = tmp.path().join("audit.wlog");
    write_sample_wal(&log, 3, None, 1);

    let mut raw = fs::read(&log).unwrap();
    tamper_cbor_u8_array_field(&mut raw, 8, b"record_hash", 32);
    fs::write(&log, &raw).unwrap();

    let out = run_verify(&["--log", &log.to_string_lossy()]);
    assert!(!out.status.success());
}

#[test]
fn bin_tamper_prev_hash_byte_fails_closed() {
    let tmp = TempDirGuard::new("tamp_prevhash");
    let log = tmp.path().join("audit.wlog");
    write_sample_wal(&log, 3, None, 1);

    let mut raw = fs::read(&log).unwrap();
    tamper_cbor_u8_array_field(&mut raw, 8, b"prev_hash", 32);
    fs::write(&log, &raw).unwrap();

    let out = run_verify(&["--log", &log.to_string_lossy()]);
    assert!(!out.status.success());
}

#[test]
fn bin_tamper_seal_signature_byte_fails_closed() {
    let tmp = TempDirGuard::new("tamp_seal");
    let log = tmp.path().join("sealed.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 3, Some(seed), 1);

    let mut raw = fs::read(&log).unwrap();
    tamper_cbor_u8_array_field(&mut raw, 8, b"seal_signature", 64);
    fs::write(&log, &raw).unwrap();

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--seal-pubkey",
        RFC8032_PUB_1_HEX,
    ]);
    assert!(!out.status.success());
}

#[test]
fn bin_truncated_trailing_frame_fails_closed() {
    let tmp = TempDirGuard::new("trunc_tail");
    let log = tmp.path().join("audit.wlog");
    write_sample_wal(&log, 3, None, 1);

    let mut raw = fs::read(&log).unwrap();
    let new_len = raw.len().saturating_sub(7);
    raw.truncate(new_len);
    fs::write(&log, &raw).unwrap();

    let out = run_verify(&["--log", &log.to_string_lossy()]);
    assert!(!out.status.success());
}

#[test]
fn bin_truncated_magic_header_fails_closed() {
    let tmp = TempDirGuard::new("trunc_magic");
    let log = tmp.path().join("short.wlog");
    fs::write(&log, b"WL").unwrap();

    let out = run_verify(&["--log", &log.to_string_lossy()]);
    assert!(!out.status.success());
}

#[test]
fn bin_missing_log_file_fails_closed() {
    let tmp = TempDirGuard::new("missing");
    let log = tmp.path().join("does_not_exist.wlog");

    let out = run_verify(&["--log", &log.to_string_lossy()]);
    assert!(!out.status.success());
}

#[test]
fn bin_empty_file_fails_proof_and_checkpoint_creation_and_reports_zero_frames() {
    let tmp = TempDirGuard::new("empty");
    let log = tmp.path().join("empty.wlog");
    fs::write(&log, b"").unwrap();

    let proof_out = run_verify(&["--log", &log.to_string_lossy(), "--proof-index", "0"]);
    assert!(!proof_out.status.success());

    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    assert!(create_signed_checkpoint(&log, seed, 1000).is_err());

    let report = verify_path_with_hex_key(&log, None).unwrap();
    assert_eq!(report.total_frames, 0);
    assert_eq!(report.final_seq, None);
}

#[test]
fn bin_panic_frozen_wal_reports_frozen_true_json_and_text() {
    let tmp = TempDirGuard::new("panic_frozen");
    let log = tmp.path().join("frozen.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    let writer = WalWriter::new(&log, Some(seed), 1).unwrap();
    writer
        .append(
            1_750_000_000_000,
            AuditEvent::PolicyDecision {
                action: "exec".into(),
                decision: "deny".into(),
                reason: "blocked".into(),
                rule_id: None,
                cert_id: None,
            },
        )
        .unwrap();
    trigger_panic_freeze(&writer, 1_750_000_000_500, "emergency-drill").unwrap();

    let out_json = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--seal-pubkey",
        RFC8032_PUB_1_HEX,
        "--json",
    ]);
    assert!(
        out_json.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let v = parse_stdout_json(&out_json);
    assert_eq!(v["valid"], true);
    assert_eq!(v["frozen"], true);
    assert_eq!(v["total_frames"], 2);

    let out_txt = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--seal-pubkey",
        RFC8032_PUB_1_HEX,
    ]);
    assert!(out_txt.status.success());
    assert!(stdout_str(&out_txt).contains("frozen=true"));
}

#[test]
fn lib_verify_path_with_hex_key_accepts_valid_and_rejects_bad_hex() {
    let tmp = TempDirGuard::new("lib_hex");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 3, Some(seed), 1);

    let report = verify_path_with_hex_key(&log, Some(RFC8032_PUB_1_HEX)).unwrap();
    assert!(report.valid);
    assert_eq!(report.total_frames, 3);
    assert_eq!(report.verified_seals, 3);

    assert!(verify_path_with_hex_key(&log, Some("not-hex")).is_err());
    assert!(verify_path_with_hex_key(&log, Some("deadbeef")).is_err());
}

#[test]
fn lib_verify_checkpoint_file_accepts_valid_and_rejects_tampered_checkpoint() {
    let tmp = TempDirGuard::new("lib_cp");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 4, Some(seed), 1);
    let cp = create_signed_checkpoint(&log, seed, 1_750_000_001_000).unwrap();
    let cp_path = write_checkpoint_file(&log, &cp, None).unwrap();

    let rep =
        verify_checkpoint_file(&log, &cp_path, RFC8032_PUB_1_HEX, Some(RFC8032_PUB_1_HEX)).unwrap();
    assert!(rep.valid);
    assert_eq!(rep.total_frames, 4);

    let mut tampered = cp.clone();
    tampered.frame_count += 1;
    let bad_cp_path = tmp.path().join("bad_cp.json");
    fs::write(&bad_cp_path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
    assert!(verify_checkpoint_file(&log, &bad_cp_path, RFC8032_PUB_1_HEX, None).is_err());
}

#[test]
fn lib_discover_sibling_checkpoints_sorted_and_ignores_unrelated_files() {
    let tmp = TempDirGuard::new("lib_disc");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    let writer = WalWriter::new(&log, Some(seed), 1).unwrap();
    writer.append(100, AuditEvent::Checkpoint).unwrap();
    let cp0 = create_signed_checkpoint(&log, seed, 101).unwrap();
    write_checkpoint_file(&log, &cp0, None).unwrap();
    writer.append(200, AuditEvent::Checkpoint).unwrap();
    let cp1 = create_signed_checkpoint(&log, seed, 201).unwrap();
    write_checkpoint_file(&log, &cp1, None).unwrap();

    // Unrelated files in the same directory must be ignored
    fs::write(tmp.path().join("other.wlog.checkpoint.0.json"), "{}").unwrap();
    fs::write(tmp.path().join("audit.wlog.checkpoint.0.txt"), "ignored").unwrap();

    let found = discover_sibling_checkpoints(&log).unwrap();
    assert_eq!(found.len(), 2);
    assert!(found[0]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .ends_with(".checkpoint.0.json"));
    assert!(found[1]
        .file_name()
        .unwrap()
        .to_string_lossy()
        .ends_with(".checkpoint.1.json"));
}

#[test]
fn lib_verify_discovered_checkpoints_fails_closed_on_empty_and_passes_on_valid() {
    let tmp = TempDirGuard::new("lib_disc_ver");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 2, Some(seed), 1);

    assert!(verify_discovered_checkpoints(&log, RFC8032_PUB_1_HEX, None).is_err());

    let cp = create_signed_checkpoint(&log, seed, 5000).unwrap();
    write_checkpoint_file(&log, &cp, None).unwrap();
    let (rep, count) =
        verify_discovered_checkpoints(&log, RFC8032_PUB_1_HEX, Some(RFC8032_PUB_1_HEX)).unwrap();
    assert!(rep.valid);
    assert_eq!(count, 1);
}

#[test]
fn lib_prove_and_verify_leaf_single_leaf_tree() {
    let tmp = TempDirGuard::new("merkle_1");
    let log = tmp.path().join("one.wlog");
    write_sample_wal(&log, 1, None, 1);

    let proof = prove_and_verify_leaf(&log, 0).unwrap();
    assert_eq!(proof.leaf_index, 0);
    assert_eq!(proof.tree_size, 1);
    assert!(proof.steps.is_empty());
    assert!(prove_and_verify_leaf(&log, 1).is_err());
}

#[test]
fn lib_prove_and_verify_leaf_odd_trees_3_5_7() {
    let tmp = TempDirGuard::new("merkle_odd");
    for n in [3usize, 5, 7] {
        let log = tmp.path().join(format!("odd_{n}.wlog"));
        write_sample_wal(&log, n, None, 1);
        let frames = read_log_frames(&log).unwrap();
        let root = MerkleTree::from_frames(&frames).root();

        for (idx, frame) in frames.iter().enumerate() {
            let proof = prove_and_verify_leaf(&log, idx).unwrap();
            assert_eq!(proof.leaf_index, idx);
            assert_eq!(proof.tree_size, n);
            assert!(proof.verify_inclusion(&frame.record_hash, &root));
            let mut wrong_hash = frame.record_hash;
            wrong_hash[0] ^= 0xFF;
            assert!(!proof.verify_inclusion(&wrong_hash, &root));
        }
        assert!(prove_and_verify_leaf(&log, n).is_err());
    }
}

#[test]
fn lib_prove_and_verify_leaf_even_trees_2_4_8_and_oob_errors() {
    let tmp = TempDirGuard::new("merkle_even");
    for n in [2usize, 4, 8] {
        let log = tmp.path().join(format!("even_{n}.wlog"));
        write_sample_wal(&log, n, None, 1);
        let frames = read_log_frames(&log).unwrap();
        let root = MerkleTree::from_frames(&frames).root();

        for (idx, frame) in frames.iter().enumerate() {
            let proof = prove_and_verify_leaf(&log, idx).unwrap();
            assert_eq!(proof.leaf_index, idx);
            assert_eq!(proof.tree_size, n);
            assert!(proof.verify_inclusion(&frame.record_hash, &root));
        }
        assert!(prove_and_verify_leaf(&log, n).is_err());
        assert!(prove_and_verify_leaf(&log, n + 100).is_err());
    }
}

#[cfg(unix)]
fn try_create_cp_symlink(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn try_create_cp_symlink(target: &Path, link: &Path) -> bool {
    std::os::windows::fs::symlink_file(target, link).is_ok()
}

#[test]
fn s3c_h1_bin_rejects_empty_wal_when_seal_pubkey_required() {
    let tmp = TempDirGuard::new("s3c_h1_empty_bin");
    let log = tmp.path().join("empty.wlog");
    fs::write(&log, b"").unwrap();

    let out = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--seal-pubkey",
        RFC8032_PUB_1_HEX,
    ]);
    assert!(
        !out.status.success(),
        "0-byte WAL must fail closed when --seal-pubkey is provided"
    );
}

#[test]
fn s3c_h6_checkpoint_discovery_and_read_reject_symlinks_dirs_and_oversized_files() {
    let tmp = TempDirGuard::new("s3c_h6_cp_hardening");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 3, Some(seed), 1);

    let cp = create_signed_checkpoint(&log, seed, 1_750_000_010_000).unwrap();
    let real_cp = write_checkpoint_file(&log, &cp, None).unwrap();

    // Directory matching sibling pattern must be skipped by discovery and rejected directly.
    let dir_cp = tmp.path().join("audit.wlog.checkpoint.99.json");
    fs::create_dir_all(&dir_cp).unwrap();
    assert!(verify_checkpoint_file(&log, &dir_cp, RFC8032_PUB_1_HEX, None).is_err());

    // Symlink matching sibling pattern must be skipped by discovery and rejected directly.
    let sym_cp = tmp.path().join("audit.wlog.checkpoint.98.json");
    let sym_created = try_create_cp_symlink(&real_cp, &sym_cp);
    #[cfg(unix)]
    assert!(sym_created, "unix symlink creation must succeed");
    if sym_created {
        assert!(verify_checkpoint_file(&log, &sym_cp, RFC8032_PUB_1_HEX, None).is_err());
    }

    let discovered = discover_sibling_checkpoints(&log).unwrap();
    assert_eq!(discovered, vec![real_cp]);

    // Oversized checkpoint (> MAX_CHECKPOINT_FILE_BYTES) fails closed without full load.
    let oversized_cp = tmp.path().join("oversized.checkpoint.json");
    {
        let f = fs::File::create(&oversized_cp).unwrap();
        f.set_len((wardline_verify::MAX_CHECKPOINT_FILE_BYTES + 1) as u64)
            .unwrap();
    }
    assert!(verify_checkpoint_file(&log, &oversized_cp, RFC8032_PUB_1_HEX, None).is_err());
}

#[test]
fn s3c_m4_prove_and_verify_leaf_rejects_tampered_wal_and_cli_single_pass_proof_with_checkpoint() {
    let tmp = TempDirGuard::new("s3c_m4_proof");
    let log = tmp.path().join("audit.wlog");
    let seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_sample_wal(&log, 4, Some(seed), 1);

    let cp = create_signed_checkpoint(&log, seed, 1_750_000_020_000).unwrap();
    let cp_path = write_checkpoint_file(&log, &cp, None).unwrap();

    // Combined --checkpoint + --proof-index succeeds in a single WAL pass.
    let out_cp = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--checkpoint",
        &cp_path.to_string_lossy(),
        "--checkpoint-pubkey",
        RFC8032_PUB_1_HEX,
        "--seal-pubkey",
        RFC8032_PUB_1_HEX,
        "--proof-index",
        "1",
        "--json",
    ]);
    assert!(
        out_cp.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_cp.stderr)
    );
    let v_cp = parse_stdout_json(&out_cp);
    assert_eq!(v_cp["report"]["valid"], true);
    assert_eq!(v_cp["checkpoints_verified"], 1);
    assert_eq!(v_cp["proof"]["leaf_index"], 1);
    assert_eq!(v_cp["proof"]["tree_size"], 4);

    // Combined auto-discovered --checkpoint-pubkey + --proof-index succeeds in a single pass.
    let out_disc = run_verify(&[
        "--log",
        &log.to_string_lossy(),
        "--checkpoint-pubkey",
        RFC8032_PUB_1_HEX,
        "--proof-index",
        "2",
        "--json",
    ]);
    assert!(
        out_disc.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out_disc.stderr)
    );
    let v_disc = parse_stdout_json(&out_disc);
    assert_eq!(v_disc["checkpoints_verified"], 1);
    assert_eq!(v_disc["proof"]["leaf_index"], 2);

    // Equal-length payload mutation preserves canonical CBOR while breaking BLAKE3 record_hash;
    // prove_and_verify_leaf MUST verify the WAL and fail closed!
    let mut raw = fs::read(&log).unwrap();
    let pos = find_subslice(&raw, b"reason_payload_0").expect("payload marker");
    raw[pos] ^= 0x01;
    fs::write(&log, &raw).unwrap();
    assert!(
        read_log_frames(&log).is_ok(),
        "mutated WAL still has canonical CBOR"
    );
    assert!(
        prove_and_verify_leaf(&log, 0).is_err(),
        "prove_and_verify_leaf MUST fail closed on tampered WAL"
    );
}
