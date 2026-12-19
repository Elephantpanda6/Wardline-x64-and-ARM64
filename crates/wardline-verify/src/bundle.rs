#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::{anyhow, bail, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use wardline_core::TargetArch;
use wardline_log::query::event_metadata;
use wardline_log::{
    compute_frame_record_hash, verify_and_read_log_frames, AuditEvent, AuditFrame, InclusionProof,
    MerkleTree,
};
use wardline_platform::acl::write_secret_file_owner_only;

use crate::{is_symlink_or_reparse, read_bounded_regular_file};

pub const INCIDENT_BUNDLE_FORMAT_VERSION: u32 = 1;
pub const MAX_BUNDLE_FILE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_POLICY_FILE_BYTES: usize = 4 * 1024 * 1024;
const BUNDLE_SIGNING_DOMAIN: &[u8] = b"wardline.incident.bundle.v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentProofEntry {
    pub seq: u64,
    pub leaf_index: usize,
    pub event_type: String,
    pub decision: String,
    pub record_hash_hex: String,
    pub inclusion_proof: InclusionProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentBundlePayload {
    pub format_version: u32,
    pub created_unix_ms: u64,
    pub distro: String,
    pub total_frames: u64,
    pub verified_seals: u64,
    pub frozen: bool,
    pub head_hash_hex: String,
    pub merkle_root_hex: String,
    pub policy_digest_blake3_hex: Option<String>,
    pub policy_toml: Option<String>,
    pub frames: Vec<AuditFrame>,
    pub incident_proofs: Vec<IncidentProofEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedIncidentBundle {
    pub payload: IncidentBundlePayload,
    pub payload_blake3_hex: String,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerifyReport {
    pub valid: bool,
    pub format_version: u32,
    pub total_frames: u64,
    pub incident_proofs_verified: usize,
    pub merkle_root_hex: String,
    pub head_hash_hex: String,
    pub frozen: bool,
    pub policy_digest_blake3_hex: Option<String>,
    pub signer_pubkey_hex: String,
    #[serde(default)]
    pub signer_pinned: bool,
}

fn is_high_interest_incident(event: &AuditEvent) -> bool {
    match event {
        AuditEvent::PanicFreeze { .. }
        | AuditEvent::ProvenanceViolation { .. }
        | AuditEvent::PolicyReloadRejected { .. }
        | AuditEvent::PolicyReloadFailed { .. }
        | AuditEvent::AnomalyTripped { .. }
        | AuditEvent::SubagentRevoked { .. } => true,
        AuditEvent::ActionOutcome { decision, .. }
        | AuditEvent::PolicyDecision { decision, .. } => {
            let lower = decision.to_ascii_lowercase();
            lower == "deny" || lower.contains("violation")
        }
        _ => false,
    }
}

fn decode_hex_array<const N: usize>(hex_str: &str, field: &str) -> Result<[u8; N]> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| anyhow!("invalid hex in {field}: {e}"))?;
    raw.try_into().map_err(|v: Vec<u8>| {
        anyhow!(
            "{field} must decode to {N} bytes ({} hex chars), got {} bytes",
            N * 2,
            v.len()
        )
    })
}

fn compute_payload_digest(payload: &IncidentBundlePayload) -> Result<[u8; 32]> {
    let canonical_bytes = serde_json::to_vec(payload)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(BUNDLE_SIGNING_DOMAIN);
    hasher.update(&canonical_bytes);
    Ok(*hasher.finalize().as_bytes())
}

fn bundle_signing_message(payload_digest: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(BUNDLE_SIGNING_DOMAIN.len() + payload_digest.len());
    msg.extend_from_slice(BUNDLE_SIGNING_DOMAIN);
    msg.extend_from_slice(payload_digest);
    msg
}

/// Creates an Ed25519-signed forensic incident evidence bundle from a verified `.wlog` WAL file.
///
/// Fails closed if the WAL fails integrity or seal verification, or if `policy_path` cannot be
/// read. Generates RFC-6962 Merkle inclusion proofs for every high-interest incident frame
/// (`deny`, `violation`, `panic_freeze`, `policy_reload_rejected`, `policy_reload_failed`,
/// `anomaly_tripped`, `subagent_revoked`).
pub fn create_signed_incident_bundle(
    log_path: &Path,
    mut signing_seed: [u8; 32],
    policy_path: Option<&Path>,
    seal_pubkey_hex: Option<&str>,
    created_unix_ms: u64,
) -> Result<SignedIncidentBundle> {
    let signing_key = SigningKey::from_bytes(&signing_seed);
    signing_seed.fill(0);
    let _ = std::hint::black_box(&signing_seed);

    let seal_pubkey = match seal_pubkey_hex {
        Some(hex_str) => Some(decode_hex_array::<32>(hex_str, "seal_pubkey_hex")?),
        None => None,
    };
    let (report, frames) = verify_and_read_log_frames(log_path, seal_pubkey.as_ref())?;
    if frames.is_empty() {
        bail!("cannot create incident bundle from empty audit log (0 frames)");
    }
    if frames.len() as u64 != report.total_frames {
        bail!(
            "WAL frame count mismatch during bundle creation (verified={}, read={})",
            report.total_frames,
            frames.len()
        );
    }

    let tree = MerkleTree::from_frames(&frames);
    let root = tree.root();
    let merkle_root_hex = hex::encode(root);
    if !report.merkle_root_hex.is_empty() && report.merkle_root_hex != merkle_root_hex {
        bail!(
            "WAL merkle root changed during bundle creation (verified={}, read={})",
            report.merkle_root_hex,
            merkle_root_hex
        );
    }

    let mut incident_proofs = Vec::new();
    for (leaf_index, frame) in frames.iter().enumerate() {
        if !is_high_interest_incident(&frame.event) {
            continue;
        }
        let inclusion_proof = tree.prove(leaf_index).ok_or_else(|| {
            anyhow!("failed to build Merkle inclusion proof for leaf {leaf_index}")
        })?;
        if !inclusion_proof.verify_inclusion_for_size(&frame.record_hash, &root, frames.len()) {
            bail!("Merkle inclusion self-check failed for leaf {leaf_index}");
        }
        let (event_type, _, decision, _) = event_metadata(&frame.event);
        incident_proofs.push(IncidentProofEntry {
            seq: frame.seq,
            leaf_index,
            event_type: event_type.to_string(),
            decision: decision.unwrap_or("").to_string(),
            record_hash_hex: hex::encode(frame.record_hash),
            inclusion_proof,
        });
    }

    let (policy_digest_blake3_hex, policy_toml) = match policy_path {
        Some(path) => {
            let raw = read_bounded_regular_file(path, MAX_POLICY_FILE_BYTES, "policy file")?;
            let contents = String::from_utf8(raw)
                .map_err(|e| anyhow!("policy file '{}' is not valid UTF-8: {e}", path.display()))?;
            let digest = hex::encode(blake3::hash(contents.as_bytes()).as_bytes());
            (Some(digest), Some(contents))
        }
        None => (None, None),
    };

    let distro = frames
        .iter()
        .find_map(|f| match &f.event {
            AuditEvent::SessionStarted { distro, .. } if !distro.is_empty() => Some(distro.clone()),
            _ => None,
        })
        .unwrap_or_else(|| {
            frames
                .first()
                .map_or(TargetArch::host(), |f| f.arch)
                .distro_tag()
                .to_string()
        });

    let payload = IncidentBundlePayload {
        format_version: INCIDENT_BUNDLE_FORMAT_VERSION,
        created_unix_ms,
        distro,
        total_frames: report.total_frames,
        verified_seals: report.verified_seals,
        frozen: report.frozen,
        head_hash_hex: report.head_hash_hex,
        merkle_root_hex,
        policy_digest_blake3_hex,
        policy_toml,
        frames,
        incident_proofs,
    };

    let payload_digest = compute_payload_digest(&payload)?;
    let signer_pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let sig_msg = bundle_signing_message(&payload_digest);
    let signature = signing_key.sign(&sig_msg);
    drop(signing_key);

    Ok(SignedIncidentBundle {
        payload,
        payload_blake3_hex: hex::encode(payload_digest),
        signer_pubkey_hex,
        signature_hex: hex::encode(signature.to_bytes()),
    })
}

/// Verifies an Ed25519-signed forensic incident evidence bundle completely offline (fail-closed).
///
/// Validates format version, signer public key, canonical BLAKE3 payload digest, strict Ed25519
/// signature, policy TOML BLAKE3 digest, complete WAL frame hash chain, Merkle tree root, and
/// every incident Merkle inclusion proof.
pub fn verify_signed_incident_bundle(
    bundle: &SignedIncidentBundle,
    expected_signer_pubkey_hex: Option<&str>,
) -> Result<BundleVerifyReport> {
    if bundle.payload.format_version != INCIDENT_BUNDLE_FORMAT_VERSION {
        bail!(
            "unsupported incident bundle format_version {} (expected {INCIDENT_BUNDLE_FORMAT_VERSION})",
            bundle.payload.format_version
        );
    }

    let signer_pk_bytes = decode_hex_array::<32>(&bundle.signer_pubkey_hex, "signer_pubkey_hex")?;
    let verifying_key = VerifyingKey::from_bytes(&signer_pk_bytes)
        .map_err(|_| anyhow!("invalid Ed25519 signer_pubkey_hex"))?;

    let signer_pinned = expected_signer_pubkey_hex.is_some();
    if let Some(expected_hex) = expected_signer_pubkey_hex {
        let expected_pk_bytes = decode_hex_array::<32>(expected_hex, "expected_signer_pubkey_hex")?;
        if signer_pk_bytes != expected_pk_bytes {
            bail!(
                "incident bundle signer public key mismatch (expected {}, got {})",
                hex::encode(expected_pk_bytes),
                hex::encode(signer_pk_bytes)
            );
        }
    }

    let declared_digest = decode_hex_array::<32>(&bundle.payload_blake3_hex, "payload_blake3_hex")?;
    let recomputed_digest = compute_payload_digest(&bundle.payload)?;
    if declared_digest != recomputed_digest {
        bail!("incident bundle payload_blake3_hex mismatch (payload altered)");
    }

    let sig_bytes = decode_hex_array::<64>(&bundle.signature_hex, "signature_hex")?;
    let signature = Signature::from_bytes(&sig_bytes);
    let sig_msg = bundle_signing_message(&recomputed_digest);
    verifying_key
        .verify_strict(&sig_msg, &signature)
        .map_err(|_| anyhow!("incident bundle Ed25519 signature verification failed"))?;

    match (
        &bundle.payload.policy_digest_blake3_hex,
        &bundle.payload.policy_toml,
    ) {
        (Some(digest_hex), Some(policy_text)) => {
            let declared_policy_digest =
                decode_hex_array::<32>(digest_hex, "policy_digest_blake3_hex")?;
            let actual_policy_digest = *blake3::hash(policy_text.as_bytes()).as_bytes();
            if declared_policy_digest != actual_policy_digest {
                bail!("incident bundle policy_toml BLAKE3 digest mismatch (policy altered)");
            }
        }
        (None, None) => {}
        (Some(_), None) | (None, Some(_)) => {
            bail!(
                "incident bundle policy_digest_blake3_hex and policy_toml must either both be present or both be absent"
            );
        }
    }

    if bundle.payload.frames.is_empty() || bundle.payload.total_frames == 0 {
        bail!("incident bundle must contain at least one audit frame");
    }

    let frame_count = bundle.payload.frames.len() as u64;
    if frame_count != bundle.payload.total_frames {
        bail!(
            "incident bundle total_frames mismatch (declared={}, actual={frame_count})",
            bundle.payload.total_frames
        );
    }
    if bundle.payload.verified_seals > bundle.payload.total_frames {
        bail!(
            "incident bundle verified_seals ({}) exceeds total_frames ({})",
            bundle.payload.verified_seals,
            bundle.payload.total_frames
        );
    }

    let mut expected_prev = [0u8; 32];
    let mut saw_freeze = false;
    let mut actual_sealed_count = 0u64;
    let mut expected_incident_leaves = BTreeSet::new();

    for (idx, frame) in bundle.payload.frames.iter().enumerate() {
        if saw_freeze {
            bail!(
                "incident bundle contains frame seq={} after terminal PanicFreeze",
                frame.seq
            );
        }
        let expected_seq = idx as u64;
        if frame.seq != expected_seq {
            bail!(
                "incident bundle frame sequence tamper: expected seq {expected_seq}, got {}",
                frame.seq
            );
        }
        if frame.prev_hash != expected_prev {
            bail!(
                "incident bundle broken prev_hash chain link at seq {}",
                frame.seq
            );
        }
        let recomputed_hash = compute_frame_record_hash(
            frame.seq,
            &frame.prev_hash,
            frame.timestamp_unix_ms,
            frame.arch,
            &frame.event,
        )?;
        if recomputed_hash != frame.record_hash {
            bail!(
                "incident bundle BLAKE3 record_hash mismatch at seq {} (frame tampered)",
                frame.seq
            );
        }
        if let Some(ref sig_bytes) = frame.seal_signature {
            if sig_bytes.len() != 64 {
                bail!(
                    "incident bundle frame seq {} has malformed seal_signature length {} (expected 64)",
                    frame.seq,
                    sig_bytes.len()
                );
            }
            actual_sealed_count += 1;
        }
        if matches!(frame.event, AuditEvent::PanicFreeze { .. }) {
            saw_freeze = true;
        }
        if is_high_interest_incident(&frame.event) {
            expected_incident_leaves.insert(idx);
        }
        expected_prev = frame.record_hash;
    }

    if bundle.payload.verified_seals > actual_sealed_count {
        bail!(
            "incident bundle verified_seals ({}) exceeds sealed frame count ({actual_sealed_count})",
            bundle.payload.verified_seals
        );
    }

    let declared_head = decode_hex_array::<32>(&bundle.payload.head_hash_hex, "head_hash_hex")?;
    if declared_head != expected_prev {
        bail!("incident bundle head_hash_hex does not match final frame record_hash");
    }
    if saw_freeze && !bundle.payload.frozen {
        bail!("incident bundle contains PanicFreeze frame but frozen=false");
    }

    let tree = MerkleTree::from_frames(&bundle.payload.frames);
    let actual_root = tree.root();
    let declared_root = decode_hex_array::<32>(&bundle.payload.merkle_root_hex, "merkle_root_hex")?;
    if declared_root != actual_root {
        bail!("incident bundle merkle_root_hex mismatch (tree altered)");
    }

    let mut seen_leaves = BTreeSet::new();
    for entry in &bundle.payload.incident_proofs {
        if !seen_leaves.insert(entry.leaf_index) {
            bail!(
                "duplicate incident inclusion proof for leaf_index {}",
                entry.leaf_index
            );
        }
        if entry.leaf_index >= bundle.payload.frames.len() {
            bail!(
                "incident proof leaf_index {} out of bounds (frames={})",
                entry.leaf_index,
                bundle.payload.frames.len()
            );
        }
        if entry.inclusion_proof.leaf_index != entry.leaf_index {
            bail!(
                "incident proof leaf_index mismatch (entry={}, proof={})",
                entry.leaf_index,
                entry.inclusion_proof.leaf_index
            );
        }
        if entry.inclusion_proof.tree_size != bundle.payload.frames.len() {
            bail!(
                "incident proof tree_size mismatch (proof={}, frames={})",
                entry.inclusion_proof.tree_size,
                bundle.payload.frames.len()
            );
        }

        let frame = &bundle.payload.frames[entry.leaf_index];
        if entry.seq != frame.seq {
            bail!(
                "incident proof seq {} does not match frame seq {} at leaf {}",
                entry.seq,
                frame.seq,
                entry.leaf_index
            );
        }
        let entry_hash =
            decode_hex_array::<32>(&entry.record_hash_hex, "incident_proof.record_hash_hex")?;
        if entry_hash != frame.record_hash {
            bail!(
                "incident proof record_hash_hex mismatch at leaf {}",
                entry.leaf_index
            );
        }
        let (expected_type, _, expected_dec, _) = event_metadata(&frame.event);
        if entry.event_type != expected_type || entry.decision != expected_dec.unwrap_or("") {
            bail!(
                "incident proof metadata mismatch at leaf {} (expected {}/{}, got {}/{})",
                entry.leaf_index,
                expected_type,
                expected_dec.unwrap_or(""),
                entry.event_type,
                entry.decision
            );
        }
        if !entry.inclusion_proof.verify_inclusion_for_size(
            &frame.record_hash,
            &actual_root,
            bundle.payload.frames.len(),
        ) {
            bail!(
                "incident proof Merkle inclusion verification failed for seq {} (leaf {})",
                entry.seq,
                entry.leaf_index
            );
        }
    }

    if !expected_incident_leaves.is_subset(&seen_leaves) {
        bail!("incident bundle is missing one or more required high-interest incident proofs");
    }

    Ok(BundleVerifyReport {
        valid: true,
        format_version: bundle.payload.format_version,
        total_frames: bundle.payload.total_frames,
        incident_proofs_verified: bundle.payload.incident_proofs.len(),
        merkle_root_hex: hex::encode(actual_root),
        head_hash_hex: hex::encode(expected_prev),
        frozen: bundle.payload.frozen,
        policy_digest_blake3_hex: bundle.payload.policy_digest_blake3_hex.clone(),
        signer_pubkey_hex: hex::encode(signer_pk_bytes),
        signer_pinned,
    })
}

/// Serializes a [`SignedIncidentBundle`] atomically to pretty JSON on disk.
///
/// Refuses to overwrite symlinks, Windows reparse points, or directories. Delegates atomic
/// owner-only temp-file creation, fsync, and replacement to `write_secret_file_owner_only`.
pub fn write_signed_incident_bundle(path: &Path, bundle: &SignedIncidentBundle) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                bail!(
                    "refusing to write incident bundle to symlink or reparse point '{}'",
                    path.display()
                );
            }
            if !meta.is_file() {
                bail!(
                    "refusing to write incident bundle to non-regular file '{}'",
                    path.display()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    if path.file_name().is_none() {
        bail!("incident bundle path '{}' has no filename", path.display());
    }

    let json = serde_json::to_vec_pretty(bundle)?;
    if json.len() > MAX_BUNDLE_FILE_BYTES {
        bail!(
            "serialized incident bundle size {} exceeds maximum allowed {} bytes",
            json.len(),
            MAX_BUNDLE_FILE_BYTES
        );
    }

    write_secret_file_owner_only(path, &json)?;
    Ok(())
}

/// Reads and deserializes a [`SignedIncidentBundle`] from disk with fail-closed symlink/reparse,
/// no-follow open, `file_identity` TOCTOU, regular-file, and bounded-size checks.
pub fn read_signed_incident_bundle(path: &Path) -> Result<SignedIncidentBundle> {
    let raw = read_bounded_regular_file(path, MAX_BUNDLE_FILE_BYTES, "incident bundle")?;
    let bundle: SignedIncidentBundle = serde_json::from_slice(&raw)?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardline_log::WalWriter;

    #[test]
    fn create_signed_incident_bundle_enforces_bounded_regular_utf8_policy_file() {
        let dir = std::env::temp_dir().join(format!(
            "wardline_bundle_policy_bounded_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let log_path = dir.join("audit.wlog");
        let writer = WalWriter::new(&log_path, None, 1).expect("create wal");
        writer
            .append(1_700_000_000_000, AuditEvent::Checkpoint)
            .expect("append frame");
        drop(writer);

        // 1. Valid regular UTF-8 policy file succeeds.
        let good_policy = dir.join("policy.toml");
        fs::write(&good_policy, "name = \"default\"\n").expect("write policy");
        let bundle = create_signed_incident_bundle(
            &log_path,
            [0x55u8; 32],
            Some(&good_policy),
            None,
            1_700_000_000_001,
        )
        .expect("valid policy bundle");
        assert_eq!(
            bundle.payload.policy_toml.as_deref(),
            Some("name = \"default\"\n")
        );
        assert!(bundle.payload.policy_digest_blake3_hex.is_some());

        // 2. Oversized policy file (> 4 MiB) is rejected.
        let big_policy = dir.join("oversized.toml");
        fs::write(&big_policy, vec![b'a'; MAX_POLICY_FILE_BYTES + 1]).expect("write big policy");
        assert!(create_signed_incident_bundle(
            &log_path,
            [0x55u8; 32],
            Some(&big_policy),
            None,
            1_700_000_000_002,
        )
        .is_err());

        // 3. Non-UTF-8 policy file is rejected.
        let bad_utf8 = dir.join("bad_utf8.toml");
        fs::write(&bad_utf8, [0xFFu8, 0xFE, 0x00, 0x80]).expect("write bad utf8");
        assert!(create_signed_incident_bundle(
            &log_path,
            [0x55u8; 32],
            Some(&bad_utf8),
            None,
            1_700_000_000_003,
        )
        .is_err());

        // 4. Directory / symlink policy path is rejected.
        assert!(create_signed_incident_bundle(
            &log_path,
            [0x55u8; 32],
            Some(&dir),
            None,
            1_700_000_000_004,
        )
        .is_err());

        let sym_policy = dir.join("sym_policy.toml");
        #[cfg(unix)]
        let sym_ok = std::os::unix::fs::symlink(&good_policy, &sym_policy).is_ok();
        #[cfg(windows)]
        let sym_ok = std::os::windows::fs::symlink_file(&good_policy, &sym_policy).is_ok();
        if sym_ok {
            assert!(create_signed_incident_bundle(
                &log_path,
                [0x55u8; 32],
                Some(&sym_policy),
                None,
                1_700_000_000_005,
            )
            .is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
