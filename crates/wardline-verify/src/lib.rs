#![forbid(unsafe_code)]

pub mod bundle;

use std::path::{Path, PathBuf};

pub use bundle::{
    create_signed_incident_bundle, read_signed_incident_bundle, verify_signed_incident_bundle,
    write_signed_incident_bundle, BundleVerifyReport, IncidentBundlePayload, IncidentProofEntry,
    SignedIncidentBundle, INCIDENT_BUNDLE_FORMAT_VERSION,
};
pub use wardline_log::{
    read_log_frames, verify_checkpoint_against_log, verify_log_file, InclusionProof, LogError,
    LogVerifyReport, MerkleTree, SignedCheckpoint,
};

fn decode_key32(pubkey_hex: &str) -> Result<[u8; 32], anyhow::Error> {
    let raw = hex::decode(pubkey_hex.trim())?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key must be 32 bytes (64 hex chars)"))?;
    Ok(arr)
}

pub fn verify_path_with_hex_key(
    log_path: &Path,
    pubkey_hex: Option<&str>,
) -> Result<LogVerifyReport, anyhow::Error> {
    let key_bytes = match pubkey_hex {
        Some(h) => Some(decode_key32(h)?),
        None => None,
    };
    let report = verify_log_file(log_path, key_bytes.as_ref())?;
    Ok(report)
}

pub fn verify_checkpoint_file(
    log_path: &Path,
    checkpoint_path: &Path,
    checkpoint_pubkey_hex: &str,
    seal_pubkey_hex: Option<&str>,
) -> Result<LogVerifyReport, anyhow::Error> {
    let cp_raw = std::fs::read(checkpoint_path)?;
    let cp: SignedCheckpoint = serde_json::from_slice(&cp_raw)?;
    let cp_pk = decode_key32(checkpoint_pubkey_hex)?;
    let seal_pk = match seal_pubkey_hex {
        Some(h) => Some(decode_key32(h)?),
        None => None,
    };
    let report = verify_checkpoint_against_log(log_path, &cp, &cp_pk, seal_pk.as_ref())?;
    Ok(report)
}

/// Discovers all sibling signed checkpoint files matching `<log_file_name>.checkpoint.*.json`
/// in the same directory as `log_path`, sorted deterministically by filename.
pub fn discover_sibling_checkpoints(log_path: &Path) -> Result<Vec<PathBuf>, anyhow::Error> {
    let parent = log_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let log_name = log_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            anyhow::anyhow!("log path '{}' has no valid filename", log_path.display())
        })?;
    let prefix = format!("{log_name}.checkpoint.");

    let mut found = Vec::new();
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.starts_with(&prefix) && name.ends_with(".json") {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

/// Verifies all sibling checkpoints next to `log_path` against `checkpoint_pubkey_hex`, failing
/// closed if no sibling checkpoints exist.
pub fn verify_discovered_checkpoints(
    log_path: &Path,
    checkpoint_pubkey_hex: &str,
    seal_pubkey_hex: Option<&str>,
) -> Result<(LogVerifyReport, usize), anyhow::Error> {
    let checkpoints = discover_sibling_checkpoints(log_path)?;
    if checkpoints.is_empty() {
        anyhow::bail!(
            "no sibling checkpoint files (<log>.checkpoint.*.json) found next to '{}' (fail-closed)",
            log_path.display()
        );
    }
    let mut last_report = None;
    for cp in &checkpoints {
        last_report = Some(verify_checkpoint_file(
            log_path,
            cp,
            checkpoint_pubkey_hex,
            seal_pubkey_hex,
        )?);
    }
    Ok((
        last_report.expect("checkpoints is non-empty"),
        checkpoints.len(),
    ))
}

pub fn prove_and_verify_leaf(
    log_path: &Path,
    leaf_index: usize,
) -> Result<InclusionProof, anyhow::Error> {
    let frames = read_log_frames(log_path)?;
    let tree = MerkleTree::from_frames(&frames);
    let root = tree.root();
    let proof = tree.prove(leaf_index).ok_or_else(|| {
        anyhow::anyhow!(
            "leaf index {leaf_index} out of bounds (frames={})",
            frames.len()
        )
    })?;
    if !proof.verify_inclusion(&frames[leaf_index].record_hash, &root) {
        anyhow::bail!("Merkle inclusion self-check failed for index {leaf_index}");
    }
    Ok(proof)
}
