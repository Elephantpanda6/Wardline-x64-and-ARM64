#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{anyhow, bail, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use wardline_core::TargetArch;
use wardline_log::query::event_metadata;
use wardline_log::{
    compute_frame_record_hash, verify_and_read_log_frames, AuditEvent, AuditFrame, InclusionProof,
    MerkleTree,
};

pub const INCIDENT_BUNDLE_FORMAT_VERSION: u32 = 1;
pub const MAX_BUNDLE_FILE_BYTES: usize = 64 * 1024 * 1024;
const BUNDLE_SIGNING_DOMAIN: &[u8] = b"wardline.incident.bundle.v1\0";

static TMP_BUNDLE_SEQ: AtomicU64 = AtomicU64::new(0);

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

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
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
        if !inclusion_proof.verify_inclusion(&frame.record_hash, &root) {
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
            let contents = fs::read_to_string(path)?;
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
        if matches!(frame.event, AuditEvent::PanicFreeze { .. }) {
            saw_freeze = true;
        }
        if is_high_interest_incident(&frame.event) {
            expected_incident_leaves.insert(idx);
        }
        expected_prev = frame.record_hash;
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
        if !entry
            .inclusion_proof
            .verify_inclusion(&frame.record_hash, &actual_root)
        {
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
    })
}

/// Serializes a [`SignedIncidentBundle`] atomically to pretty JSON on disk.
///
/// Refuses to overwrite symlinks, Windows reparse points, or directories. Writes to an
/// exclusively created (`create_new(true)`) owner-only sibling temporary file, fsyncs it,
/// and atomically renames it into place.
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

    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("incident bundle path '{}' has no filename", path.display()))?
        .to_string_lossy();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let json = serde_json::to_vec_pretty(bundle)?;
    if json.len() > MAX_BUNDLE_FILE_BYTES {
        bail!(
            "serialized incident bundle size {} exceeds maximum allowed {} bytes",
            json.len(),
            MAX_BUNDLE_FILE_BYTES
        );
    }

    let mut allocated = None;
    for _ in 0..32 {
        let seq = TMP_BUNDLE_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                allocated = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }

    let (tmp_path, mut tmp_file) = allocated.ok_or_else(|| {
        anyhow!(
            "failed to allocate unique temporary file in '{}' for incident bundle",
            parent.display()
        )
    })?;

    let write_res: Result<()> = (|| {
        tmp_file.write_all(&json)?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

/// Reads and deserializes a [`SignedIncidentBundle`] from disk with fail-closed symlink/reparse,
/// regular-file, and bounded-size (`MAX_BUNDLE_FILE_BYTES`) checks.
pub fn read_signed_incident_bundle(path: &Path) -> Result<SignedIncidentBundle> {
    let meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&meta) {
        bail!(
            "refusing to read incident bundle from symlink or reparse point '{}'",
            path.display()
        );
    }
    if !meta.is_file() {
        bail!(
            "refusing to read incident bundle from non-regular file '{}'",
            path.display()
        );
    }
    if meta.len() > MAX_BUNDLE_FILE_BYTES as u64 {
        bail!(
            "incident bundle '{}' size {} exceeds maximum allowed {} bytes",
            path.display(),
            meta.len(),
            MAX_BUNDLE_FILE_BYTES
        );
    }

    let file = fs::File::open(path)?;
    let opened_meta = file.metadata()?;
    if is_symlink_or_reparse(&opened_meta) || !opened_meta.is_file() {
        bail!(
            "refusing to read incident bundle from non-regular file '{}'",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != opened_meta.dev() || meta.ino() != opened_meta.ino() {
            bail!(
                "incident bundle '{}' changed identity during open (TOCTOU rejected)",
                path.display()
            );
        }
    }

    let mut raw = Vec::new();
    file.take((MAX_BUNDLE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_BUNDLE_FILE_BYTES {
        bail!(
            "incident bundle '{}' exceeds maximum allowed {} bytes",
            path.display(),
            MAX_BUNDLE_FILE_BYTES
        );
    }

    let bundle: SignedIncidentBundle = serde_json::from_slice(&raw)?;
    Ok(bundle)
}
