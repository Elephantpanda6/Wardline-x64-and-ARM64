#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signer, SigningKey};
use wardline_log::{trigger_panic_freeze, AuditEvent, WalWriter};
use wardline_verify::bundle::MAX_BUNDLE_FILE_BYTES;
use wardline_verify::{
    create_signed_incident_bundle, read_signed_incident_bundle, verify_signed_incident_bundle,
    write_signed_incident_bundle, SignedIncidentBundle, INCIDENT_BUNDLE_FORMAT_VERSION,
};

// RFC 8032 Section 7.1 TEST 1 deterministic Ed25519 keypair (bundle signer).
const RFC8032_SEED_1_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC8032_PUB_1_HEX: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

// RFC 8032 Section 7.1 TEST 2 deterministic Ed25519 keypair (WAL seal key / wrong signer test).
const RFC8032_SEED_2_HEX: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
const RFC8032_PUB_2_HEX: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

const BUNDLE_SIGNING_DOMAIN: &[u8] = b"wardline.incident.bundle.v1\0";

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline_bundle_e2e_{tag}_{}_{id}",
            std::process::id()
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

/// Re-computes `payload_blake3_hex` and Ed25519 `signature_hex` for a mutated bundle payload so
/// tests can verify that inner chain/policy/Merkle/proof checks independently fail closed even
/// when the outer bundle signature is valid.
fn resign_bundle_with_seed(bundle: &mut SignedIncidentBundle, seed: [u8; 32]) {
    let canonical = serde_json::to_vec(&bundle.payload).expect("serialize payload");
    let mut hasher = blake3::Hasher::new();
    hasher.update(BUNDLE_SIGNING_DOMAIN);
    hasher.update(&canonical);
    let digest = *hasher.finalize().as_bytes();

    let mut sig_msg = Vec::with_capacity(BUNDLE_SIGNING_DOMAIN.len() + 32);
    sig_msg.extend_from_slice(BUNDLE_SIGNING_DOMAIN);
    sig_msg.extend_from_slice(&digest);

    let sk = SigningKey::from_bytes(&seed);
    bundle.payload_blake3_hex = hex::encode(digest);
    bundle.signer_pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    bundle.signature_hex = hex::encode(sk.sign(&sig_msg).to_bytes());
}

fn write_incident_wal(path: &Path, seal_seed: Option<[u8; 32]>) {
    let writer = WalWriter::new(path, seal_seed, 1).expect("create WalWriter");
    let ts = 1_750_000_000_000u64;

    writer
        .append(
            ts,
            AuditEvent::SessionStarted {
                session_id: "sess-ir-1".into(),
                policy_name: "prod-strict".into(),
                distro: "win-x64".into(),
            },
        )
        .expect("session started");
    writer
        .append(
            ts + 100,
            AuditEvent::PolicyDecision {
                action: "fs_read:README.md".into(),
                decision: "allow".into(),
                reason: "in workspace".into(),
                rule_id: Some("allow-ws-read".into()),
                cert_id: None,
            },
        )
        .expect("allow decision");
    writer
        .append(
            ts + 200,
            AuditEvent::PolicyDecision {
                action: "exec:powershell.exe".into(),
                decision: "deny".into(),
                reason: "blocked LOLBin execution".into(),
                rule_id: Some("deny-lolbin".into()),
                cert_id: Some("cert-1".into()),
            },
        )
        .expect("deny decision");
    writer
        .append(
            ts + 300,
            AuditEvent::ProvenanceViolation {
                session_id: "sess-ir-1".into(),
                action: "egress:exfil.invalid".into(),
                reason: "untrusted taint reached egress".into(),
            },
        )
        .expect("provenance violation");
    writer
        .append(
            ts + 400,
            AuditEvent::PolicyReloadRejected {
                reason: "unsigned policy update".into(),
            },
        )
        .expect("reload rejected");
    writer
        .append(
            ts + 500,
            AuditEvent::PolicyReloadFailed {
                reason: "I/O error reading candidate policy".into(),
            },
        )
        .expect("reload failed");
    trigger_panic_freeze(&writer, ts + 600, "automated containment").expect("panic freeze");
}

#[test]
fn create_persist_and_verify_signed_incident_bundle_round_trip() {
    let tmp = TempDirGuard::new("roundtrip");
    let log = tmp.path().join("incident.wlog");
    let policy_path = tmp.path().join("policy.toml");
    let bundle_path = tmp.path().join("evidence.bundle.json");

    let bundle_seed = seed_bytes(RFC8032_SEED_1_HEX);
    let seal_seed = seed_bytes(RFC8032_SEED_2_HEX);
    let policy_contents = "[policy]\nname = \"prod-strict\"\ndefault_decision = \"deny\"\n";
    fs::write(&policy_path, policy_contents).expect("write policy");
    write_incident_wal(&log, Some(seal_seed));

    let bundle = create_signed_incident_bundle(
        &log,
        bundle_seed,
        Some(&policy_path),
        Some(RFC8032_PUB_2_HEX),
        1_750_000_005_000,
    )
    .expect("create signed incident bundle");

    assert_eq!(
        bundle.payload.format_version,
        INCIDENT_BUNDLE_FORMAT_VERSION
    );
    assert_eq!(bundle.payload.distro, "win-x64");
    assert_eq!(bundle.payload.total_frames, 7);
    assert_eq!(bundle.payload.verified_seals, 7);
    assert!(bundle.payload.frozen);
    // High-interest incidents: deny (seq 2), provenance_violation (seq 3),
    // policy_reload_rejected (seq 4), policy_reload_failed (seq 5), panic_freeze (seq 6)
    assert_eq!(bundle.payload.incident_proofs.len(), 5);
    assert_eq!(bundle.signer_pubkey_hex, RFC8032_PUB_1_HEX);

    let expected_policy_digest = hex::encode(blake3::hash(policy_contents.as_bytes()).as_bytes());
    assert_eq!(
        bundle.payload.policy_digest_blake3_hex.as_deref(),
        Some(expected_policy_digest.as_str())
    );
    assert_eq!(bundle.payload.policy_toml.as_deref(), Some(policy_contents));

    write_signed_incident_bundle(&bundle_path, &bundle).expect("write bundle json");
    let loaded = read_signed_incident_bundle(&bundle_path).expect("read bundle json");
    assert_eq!(loaded, bundle);

    let report = verify_signed_incident_bundle(&loaded, Some(RFC8032_PUB_1_HEX))
        .expect("verify bundle with expected signer");
    assert!(report.valid);
    assert!(report.signer_pinned);
    assert_eq!(report.format_version, INCIDENT_BUNDLE_FORMAT_VERSION);
    assert_eq!(report.total_frames, 7);
    assert_eq!(report.incident_proofs_verified, 5);
    assert!(report.frozen);
    assert_eq!(report.signer_pubkey_hex, RFC8032_PUB_1_HEX);
    assert_eq!(
        report.policy_digest_blake3_hex.as_deref(),
        Some(expected_policy_digest.as_str())
    );

    // Self-contained verification (without pinned expected pubkey) also succeeds and marks
    // signer_pinned = false.
    let self_report =
        verify_signed_incident_bundle(&loaded, None).expect("verify bundle self-contained");
    assert!(!self_report.signer_pinned);
    let mut expected_self = report.clone();
    expected_self.signer_pinned = false;
    assert_eq!(self_report, expected_self);
}

#[test]
fn bundle_without_policy_and_unsigned_wal_verifies_cleanly() {
    let tmp = TempDirGuard::new("no_policy");
    let log = tmp.path().join("unsigned.wlog");
    let bundle_seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_incident_wal(&log, None);

    let bundle = create_signed_incident_bundle(&log, bundle_seed, None, None, 1_750_000_009_000)
        .expect("create bundle");
    assert!(bundle.payload.policy_digest_blake3_hex.is_none());
    assert!(bundle.payload.policy_toml.is_none());

    let report = verify_signed_incident_bundle(&bundle, Some(RFC8032_PUB_1_HEX))
        .expect("verify bundle without policy");
    assert!(report.valid);
    assert_eq!(report.incident_proofs_verified, 5);
    assert!(report.policy_digest_blake3_hex.is_none());
}

#[test]
fn verify_rejects_wrong_signer_pubkey_and_corrupted_signature() {
    let tmp = TempDirGuard::new("wrong_signer");
    let log = tmp.path().join("incident.wlog");
    let bundle_seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_incident_wal(&log, None);

    let bundle = create_signed_incident_bundle(&log, bundle_seed, None, None, 1_750_000_010_000)
        .expect("create bundle");

    // Wrong expected signer public key fails closed
    assert!(verify_signed_incident_bundle(&bundle, Some(RFC8032_PUB_2_HEX)).is_err());
    // Invalid expected signer hex fails closed
    assert!(verify_signed_incident_bundle(&bundle, Some("not-valid-hex")).is_err());

    // Corrupted Ed25519 signature fails closed
    let mut bad_sig = bundle.clone();
    let mut sig_raw = hex::decode(&bad_sig.signature_hex).expect("sig hex");
    sig_raw[0] ^= 0x01;
    bad_sig.signature_hex = hex::encode(sig_raw);
    assert!(verify_signed_incident_bundle(&bad_sig, Some(RFC8032_PUB_1_HEX)).is_err());

    // Unsupported format_version fails closed even if re-signed
    let mut bad_ver = bundle.clone();
    bad_ver.payload.format_version = 999;
    resign_bundle_with_seed(&mut bad_ver, bundle_seed);
    assert!(verify_signed_incident_bundle(&bad_ver, Some(RFC8032_PUB_1_HEX)).is_err());
}

#[test]
fn verify_rejects_tampered_frame_raw_and_resigned() {
    let tmp = TempDirGuard::new("tamper_frame");
    let log = tmp.path().join("incident.wlog");
    let bundle_seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_incident_wal(&log, None);

    let bundle = create_signed_incident_bundle(&log, bundle_seed, None, None, 1_750_000_011_000)
        .expect("create bundle");

    // 1. Raw mutation without re-signing fails closed (digest + signature)
    let mut raw_tampered = bundle.clone();
    if let AuditEvent::PolicyDecision { decision, .. } = &mut raw_tampered.payload.frames[2].event {
        *decision = "allow".into();
    } else {
        panic!("expected PolicyDecision at seq 2");
    }
    assert!(verify_signed_incident_bundle(&raw_tampered, Some(RFC8032_PUB_1_HEX)).is_err());

    // 2. Re-signed mutation STILL fails closed because frame BLAKE3 record_hash chain is broken
    let mut resigned_tampered = raw_tampered;
    resign_bundle_with_seed(&mut resigned_tampered, bundle_seed);
    assert!(verify_signed_incident_bundle(&resigned_tampered, Some(RFC8032_PUB_1_HEX)).is_err());
}

#[test]
fn verify_rejects_tampered_policy_raw_and_resigned() {
    let tmp = TempDirGuard::new("tamper_policy");
    let log = tmp.path().join("incident.wlog");
    let policy_path = tmp.path().join("policy.toml");
    let bundle_seed = seed_bytes(RFC8032_SEED_1_HEX);

    fs::write(&policy_path, "default_decision = \"deny\"\n").expect("write policy");
    write_incident_wal(&log, None);

    let bundle = create_signed_incident_bundle(
        &log,
        bundle_seed,
        Some(&policy_path),
        None,
        1_750_000_012_000,
    )
    .expect("create bundle");

    // 1. Raw policy text mutation fails closed
    let mut tampered = bundle.clone();
    tampered.payload.policy_toml = Some("default_decision = \"allow\"\n".into());
    assert!(verify_signed_incident_bundle(&tampered, Some(RFC8032_PUB_1_HEX)).is_err());

    // 2. Re-signed policy text mutation STILL fails closed against policy_digest_blake3_hex
    resign_bundle_with_seed(&mut tampered, bundle_seed);
    assert!(verify_signed_incident_bundle(&tampered, Some(RFC8032_PUB_1_HEX)).is_err());

    // 3. Stripping policy_toml while leaving digest present fails closed even if re-signed
    let mut stripped = bundle;
    stripped.payload.policy_toml = None;
    resign_bundle_with_seed(&mut stripped, bundle_seed);
    assert!(verify_signed_incident_bundle(&stripped, Some(RFC8032_PUB_1_HEX)).is_err());
}

#[test]
fn verify_rejects_tampered_inclusion_proof_and_missing_proofs() {
    let tmp = TempDirGuard::new("tamper_proof");
    let log = tmp.path().join("incident.wlog");
    let bundle_seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_incident_wal(&log, None);

    let bundle = create_signed_incident_bundle(&log, bundle_seed, None, None, 1_750_000_013_000)
        .expect("create bundle");
    assert!(!bundle.payload.incident_proofs[0]
        .inclusion_proof
        .steps
        .is_empty());

    // 1. Raw sibling_hash mutation fails closed
    let mut tampered = bundle.clone();
    tampered.payload.incident_proofs[0].inclusion_proof.steps[0].sibling_hash[0] ^= 0xFF;
    assert!(verify_signed_incident_bundle(&tampered, Some(RFC8032_PUB_1_HEX)).is_err());

    // 2. Re-signed sibling_hash mutation STILL fails closed at RFC-6962 proof verification
    resign_bundle_with_seed(&mut tampered, bundle_seed);
    assert!(verify_signed_incident_bundle(&tampered, Some(RFC8032_PUB_1_HEX)).is_err());

    // 3. Dropping an incident proof entry fails closed even if re-signed
    let mut omitted = bundle.clone();
    omitted.payload.incident_proofs.pop();
    resign_bundle_with_seed(&mut omitted, bundle_seed);
    assert!(verify_signed_incident_bundle(&omitted, Some(RFC8032_PUB_1_HEX)).is_err());

    // 4. Tampering merkle_root_hex fails closed even if re-signed
    let mut bad_root = bundle;
    let mut root_bytes = hex::decode(&bad_root.payload.merkle_root_hex).expect("root hex");
    root_bytes[0] ^= 0xAA;
    bad_root.payload.merkle_root_hex = hex::encode(root_bytes);
    resign_bundle_with_seed(&mut bad_root, bundle_seed);
    assert!(verify_signed_incident_bundle(&bad_root, Some(RFC8032_PUB_1_HEX)).is_err());
}

#[test]
fn bundle_creation_fails_closed_on_tampered_wal_or_bad_seal_key() {
    let tmp = TempDirGuard::new("tampered_wal");
    let log = tmp.path().join("sealed.wlog");
    let bundle_seed = seed_bytes(RFC8032_SEED_1_HEX);
    let seal_seed = seed_bytes(RFC8032_SEED_2_HEX);
    write_incident_wal(&log, Some(seal_seed));

    // Wrong seal pubkey fails closed before signing bundle
    assert!(create_signed_incident_bundle(
        &log,
        bundle_seed,
        None,
        Some(RFC8032_PUB_1_HEX),
        1_750_000_014_000,
    )
    .is_err());

    // Missing policy path fails closed
    let missing_policy = tmp.path().join("does_not_exist.toml");
    assert!(create_signed_incident_bundle(
        &log,
        bundle_seed,
        Some(&missing_policy),
        Some(RFC8032_PUB_2_HEX),
        1_750_000_014_000,
    )
    .is_err());

    // Mutate 1 byte inside the WAL on disk -> creation MUST fail closed
    let mut raw = fs::read(&log).expect("read wal");
    let marker = b"blocked LOLBin execution";
    let pos = raw
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("find marker in wal");
    raw[pos] ^= 0x01;
    fs::write(&log, &raw).expect("write tampered wal");

    assert!(
        create_signed_incident_bundle(&log, bundle_seed, None, None, 1_750_000_014_000,).is_err()
    );
    assert!(create_signed_incident_bundle(
        &log,
        bundle_seed,
        None,
        Some(RFC8032_PUB_2_HEX),
        1_750_000_014_000,
    )
    .is_err());
}

#[cfg(unix)]
fn create_bundle_symlink(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[cfg(windows)]
fn create_bundle_symlink(target: &Path, link: &Path) -> bool {
    std::os::windows::fs::symlink_file(target, link).is_ok()
}

#[test]
fn anomaly_tripped_and_subagent_revoked_generate_proofs_and_omission_fails_closed() {
    let tmp = TempDirGuard::new("v11_incidents");
    let log = tmp.path().join("v11.wlog");
    let bundle_seed = seed_bytes(RFC8032_SEED_1_HEX);

    let writer = WalWriter::new(&log, None, 1).expect("create WalWriter");
    let ts = 1_760_000_000_000u64;
    writer
        .append(
            ts,
            AuditEvent::SessionStarted {
                session_id: "sess-v11".into(),
                policy_name: "strict".into(),
                distro: "win-x64".into(),
            },
        )
        .expect("session started");
    writer
        .append(
            ts + 100,
            AuditEvent::SubagentSpawned {
                session_id: "sess-v11".into(),
                agent_id: "sub-1".into(),
                parent_agent_id: "root".into(),
                label: "worker".into(),
                depth: 1,
                max_actions: Some(10),
                isolated_escrow: true,
            },
        )
        .expect("subagent spawned");
    writer
        .append(
            ts + 200,
            AuditEvent::SubagentRevoked {
                session_id: "sess-v11".into(),
                root_agent_id: "sub-1".into(),
                revoked_agent_ids: vec!["sub-1".into()],
                reason: "containment revoke".into(),
            },
        )
        .expect("subagent revoked");
    writer
        .append(
            ts + 300,
            AuditEvent::AnomalyTripped {
                session_id: "sess-v11".into(),
                action: "lockdown".into(),
                reason: "secret leak burst".into(),
                cooldown_until_unix_s: 1_760_000_120,
            },
        )
        .expect("anomaly tripped");
    writer
        .append(ts + 400, AuditEvent::Checkpoint)
        .expect("checkpoint");

    let bundle = create_signed_incident_bundle(&log, bundle_seed, None, None, ts + 500)
        .expect("create v1.1 incident bundle");
    assert_eq!(bundle.payload.incident_proofs.len(), 2);
    assert_eq!(
        bundle.payload.incident_proofs[0].event_type,
        "subagent_revoked"
    );
    assert_eq!(bundle.payload.incident_proofs[0].seq, 2);
    assert_eq!(
        bundle.payload.incident_proofs[1].event_type,
        "anomaly_tripped"
    );
    assert_eq!(bundle.payload.incident_proofs[1].seq, 3);

    let report = verify_signed_incident_bundle(&bundle, Some(RFC8032_PUB_1_HEX))
        .expect("verify v1.1 incident bundle");
    assert!(report.valid);
    assert_eq!(report.incident_proofs_verified, 2);

    // Stripping SubagentRevoked proof MUST fail closed even when re-signed.
    let mut missing_revoked = bundle.clone();
    missing_revoked
        .payload
        .incident_proofs
        .retain(|p| p.event_type != "subagent_revoked");
    resign_bundle_with_seed(&mut missing_revoked, bundle_seed);
    assert!(verify_signed_incident_bundle(&missing_revoked, Some(RFC8032_PUB_1_HEX)).is_err());

    // Stripping AnomalyTripped proof MUST fail closed even when re-signed.
    let mut missing_anomaly = bundle;
    missing_anomaly
        .payload
        .incident_proofs
        .retain(|p| p.event_type != "anomaly_tripped");
    resign_bundle_with_seed(&mut missing_anomaly, bundle_seed);
    assert!(verify_signed_incident_bundle(&missing_anomaly, Some(RFC8032_PUB_1_HEX)).is_err());
}

#[test]
fn bundle_io_rejects_oversized_directory_and_symlink_paths_and_overwrites_atomically() {
    let tmp = TempDirGuard::new("bundle_io_hardening");
    let log = tmp.path().join("incident.wlog");
    let bundle_seed = seed_bytes(RFC8032_SEED_1_HEX);
    write_incident_wal(&log, None);

    let bundle = create_signed_incident_bundle(&log, bundle_seed, None, None, 1_760_000_010_000)
        .expect("create bundle");

    // 1. Atomic write and overwrite of an existing regular file leaves no stray .tmp files.
    let bundle_path = tmp.path().join("evidence.bundle.json");
    write_signed_incident_bundle(&bundle_path, &bundle).expect("first write");
    write_signed_incident_bundle(&bundle_path, &bundle).expect("atomic overwrite");
    let loaded = read_signed_incident_bundle(&bundle_path).expect("read overwritten bundle");
    assert_eq!(loaded, bundle);
    for entry in fs::read_dir(tmp.path()).expect("read dir") {
        let name = entry.expect("entry").file_name();
        assert!(
            !name.to_string_lossy().ends_with(".tmp"),
            "unexpected leftover temp file: {:?}",
            name
        );
    }

    // 2. Reading or writing a directory fails closed.
    assert!(read_signed_incident_bundle(tmp.path()).is_err());
    assert!(write_signed_incident_bundle(tmp.path(), &bundle).is_err());

    // 3. Oversized bundle file (> MAX_BUNDLE_FILE_BYTES) fails closed without full load.
    let oversized_path = tmp.path().join("oversized.bundle.json");
    {
        let f = fs::File::create(&oversized_path).expect("create oversized file");
        f.set_len((MAX_BUNDLE_FILE_BYTES + 1) as u64)
            .expect("set oversized length");
    }
    assert!(read_signed_incident_bundle(&oversized_path).is_err());

    // 4. Symlink target fails closed on both read and write.
    let symlink_path = tmp.path().join("symlink.bundle.json");
    let link_created = create_bundle_symlink(&bundle_path, &symlink_path);
    #[cfg(unix)]
    assert!(link_created, "unix symlink creation must succeed");
    if link_created {
        assert!(read_signed_incident_bundle(&symlink_path).is_err());
        assert!(write_signed_incident_bundle(&symlink_path, &bundle).is_err());
    }
}

#[test]
fn s3c_m5_bundle_rejects_empty_inflated_seals_malformed_seal_len_and_tracks_signer_pinned() {
    let tmp = TempDirGuard::new("s3c_m5");
    let bundle_seed = seed_bytes(RFC8032_SEED_1_HEX);

    // 1. Empty 0-byte WAL MUST be rejected by create_signed_incident_bundle.
    let empty_log = tmp.path().join("empty.wlog");
    fs::write(&empty_log, b"").expect("write empty wal");
    assert!(
        create_signed_incident_bundle(&empty_log, bundle_seed, None, None, 1_760_000_020_000)
            .is_err()
    );

    // Build a valid unsigned bundle to craft tampered re-signed variants.
    let log = tmp.path().join("unsigned.wlog");
    write_incident_wal(&log, None);
    let base = create_signed_incident_bundle(&log, bundle_seed, None, None, 1_760_000_021_000)
        .expect("create baseline bundle");

    // 2. Empty 0-frame bundle MUST be rejected by verify_signed_incident_bundle even if signed.
    let mut empty_bundle = base.clone();
    empty_bundle.payload.frames.clear();
    empty_bundle.payload.incident_proofs.clear();
    empty_bundle.payload.total_frames = 0;
    empty_bundle.payload.verified_seals = 0;
    empty_bundle.payload.frozen = false;
    empty_bundle.payload.head_hash_hex = "00".repeat(32);
    empty_bundle.payload.merkle_root_hex = "00".repeat(32);
    resign_bundle_with_seed(&mut empty_bundle, bundle_seed);
    assert!(verify_signed_incident_bundle(&empty_bundle, Some(RFC8032_PUB_1_HEX)).is_err());

    // 3. Inflated verified_seals (> actual sealed frame count) MUST fail closed even if re-signed.
    let mut inflated_seals = base.clone();
    inflated_seals.payload.verified_seals = 1;
    resign_bundle_with_seed(&mut inflated_seals, bundle_seed);
    assert!(verify_signed_incident_bundle(&inflated_seals, Some(RFC8032_PUB_1_HEX)).is_err());

    // 4. Malformed seal_signature length (!= 64 bytes) MUST fail closed even if re-signed.
    let mut bad_seal_len = base.clone();
    bad_seal_len.payload.frames[0].seal_signature = Some(vec![0xAAu8; 32]);
    resign_bundle_with_seed(&mut bad_seal_len, bundle_seed);
    assert!(verify_signed_incident_bundle(&bad_seal_len, Some(RFC8032_PUB_1_HEX)).is_err());

    // 5. signer_pinned accurately reflects pinned vs self-signed verification.
    let pinned = verify_signed_incident_bundle(&base, Some(RFC8032_PUB_1_HEX)).expect("pinned");
    assert!(pinned.signer_pinned);
    let unpinned = verify_signed_incident_bundle(&base, None).expect("unpinned");
    assert!(!unpinned.signer_pinned);
}
