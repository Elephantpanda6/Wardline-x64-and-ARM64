#![forbid(unsafe_code)]

pub mod bundle;

use std::io::Read as _;
use std::path::{Path, PathBuf};

pub use bundle::{
    create_signed_incident_bundle, read_signed_incident_bundle, verify_signed_incident_bundle,
    write_signed_incident_bundle, BundleVerifyReport, IncidentBundlePayload, IncidentProofEntry,
    SignedIncidentBundle, INCIDENT_BUNDLE_FORMAT_VERSION,
};
pub use wardline_log::{
    read_log_frames, verify_and_read_log_frames, verify_checkpoint_against_frames,
    verify_checkpoint_against_log, verify_checkpoint_signature, verify_log_file, AuditFrame,
    InclusionProof, LogError, LogVerifyReport, MerkleTree, SignedCheckpoint,
};

pub const MAX_CHECKPOINT_FILE_BYTES: usize = 64 * 1024;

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
const fn unix_open_nofollow_nonblock_flags() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        // O_NOFOLLOW (0o100000) | O_NONBLOCK (0o4000) | O_CLOEXEC (0o2000000)
        0o100000 | 0o4000 | 0o2000000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        // O_NOFOLLOW (0o400000) | O_NONBLOCK (0o4000) | O_CLOEXEC (0o2000000)
        0o400000 | 0o4000 | 0o2000000
    }
    #[cfg(target_os = "macos")]
    {
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) | O_CLOEXEC (0x1000000)
        0x0100 | 0x0004 | 0x1000000
    }
    #[cfg(target_os = "freebsd")]
    {
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) | O_CLOEXEC (0x100000)
        0x0100 | 0x0004 | 0x100000
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        0
    }
}

pub(crate) fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, anyhow::Error> {
    let meta = std::fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&meta) {
        anyhow::bail!(
            "refusing to read {label} from symlink or reparse point '{}'",
            path.display()
        );
    }
    if !meta.is_file() {
        anyhow::bail!(
            "refusing to read {label} from non-regular file '{}'",
            path.display()
        );
    }
    if meta.len() > max_bytes as u64 {
        anyhow::bail!(
            "{label} '{}' size {} exceeds maximum allowed {max_bytes} bytes",
            path.display(),
            meta.len()
        );
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_open_nofollow_nonblock_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts.open(path)?;
    let opened_meta = file.metadata()?;
    if is_symlink_or_reparse(&opened_meta) || !opened_meta.is_file() {
        anyhow::bail!(
            "refusing to read {label} from non-regular file '{}'",
            path.display()
        );
    }
    let opened_id = wardline_platform::flock::file_identity(&file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != opened_id {
            anyhow::bail!(
                "{label} '{}' changed identity during open (TOCTOU rejected)",
                path.display()
            );
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        let mut recheck_opts = std::fs::OpenOptions::new();
        recheck_opts
            .read(true)
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let recheck_file = recheck_opts.open(path)?;
        let recheck_meta = recheck_file.metadata()?;
        if is_symlink_or_reparse(&recheck_meta) || !recheck_meta.is_file() {
            anyhow::bail!(
                "refusing to read {label} from symlink, reparse point, or non-regular file '{}'",
                path.display()
            );
        }
        let recheck_id = wardline_platform::flock::file_identity(&recheck_file)?;
        if opened_id != recheck_id {
            anyhow::bail!(
                "{label} '{}' changed identity during open (TOCTOU rejected)",
                path.display()
            );
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = opened_id;
    }

    let mut raw = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        anyhow::bail!(
            "{label} '{}' exceeds maximum allowed {max_bytes} bytes",
            path.display()
        );
    }
    Ok(raw)
}

fn decode_key32(pubkey_hex: &str) -> Result<[u8; 32], anyhow::Error> {
    let raw = hex::decode(pubkey_hex.trim())?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key must be 32 bytes (64 hex chars)"))?;
    Ok(arr)
}

pub fn verify_path_with_hex_key_and_frames(
    log_path: &Path,
    pubkey_hex: Option<&str>,
) -> Result<(LogVerifyReport, Vec<AuditFrame>), anyhow::Error> {
    let key_bytes = match pubkey_hex {
        Some(h) => Some(decode_key32(h)?),
        None => None,
    };
    let result = verify_and_read_log_frames(log_path, key_bytes.as_ref())?;
    Ok(result)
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

pub fn verify_checkpoint_file_and_frames(
    log_path: &Path,
    checkpoint_path: &Path,
    checkpoint_pubkey_hex: &str,
    seal_pubkey_hex: Option<&str>,
) -> Result<(LogVerifyReport, Vec<AuditFrame>), anyhow::Error> {
    let cp_raw = read_bounded_regular_file(
        checkpoint_path,
        MAX_CHECKPOINT_FILE_BYTES,
        "checkpoint file",
    )?;
    let cp: SignedCheckpoint = serde_json::from_slice(&cp_raw)?;
    let cp_pk = decode_key32(checkpoint_pubkey_hex)?;
    let seal_pk = match seal_pubkey_hex {
        Some(h) => Some(decode_key32(h)?),
        None => None,
    };
    verify_checkpoint_signature(&cp, &cp_pk)?;
    let (report, frames) = verify_and_read_log_frames(log_path, seal_pk.as_ref())?;
    verify_checkpoint_against_frames(&frames, &cp, &cp_pk)?;
    Ok((report, frames))
}

pub fn verify_checkpoint_file(
    log_path: &Path,
    checkpoint_path: &Path,
    checkpoint_pubkey_hex: &str,
    seal_pubkey_hex: Option<&str>,
) -> Result<LogVerifyReport, anyhow::Error> {
    let (report, _) = verify_checkpoint_file_and_frames(
        log_path,
        checkpoint_path,
        checkpoint_pubkey_hex,
        seal_pubkey_hex,
    )?;
    Ok(report)
}

/// Discovers all sibling signed checkpoint files matching `<log_file_name>.checkpoint.*.json`
/// in the same directory as `log_path`, sorted deterministically by filename.
/// Skips symlinks, Windows reparse points, and non-regular files.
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
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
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

/// Verifies all sibling checkpoints next to `log_path` against `checkpoint_pubkey_hex` in a single
/// WAL read pass, returning the verified report, verified frames, and checkpoint count.
pub fn verify_discovered_checkpoints_and_frames(
    log_path: &Path,
    checkpoint_pubkey_hex: &str,
    seal_pubkey_hex: Option<&str>,
) -> Result<(LogVerifyReport, Vec<AuditFrame>, usize), anyhow::Error> {
    let checkpoints = discover_sibling_checkpoints(log_path)?;
    if checkpoints.is_empty() {
        anyhow::bail!(
            "no sibling checkpoint files (<log>.checkpoint.*.json) found next to '{}' (fail-closed)",
            log_path.display()
        );
    }
    let cp_pk = decode_key32(checkpoint_pubkey_hex)?;
    let seal_pk = match seal_pubkey_hex {
        Some(h) => Some(decode_key32(h)?),
        None => None,
    };

    let mut parsed_checkpoints = Vec::with_capacity(checkpoints.len());
    for cp_path in &checkpoints {
        let cp_raw =
            read_bounded_regular_file(cp_path, MAX_CHECKPOINT_FILE_BYTES, "checkpoint file")?;
        let cp: SignedCheckpoint = serde_json::from_slice(&cp_raw)?;
        verify_checkpoint_signature(&cp, &cp_pk)?;
        parsed_checkpoints.push(cp);
    }

    let (report, frames) = verify_and_read_log_frames(log_path, seal_pk.as_ref())?;
    for cp in &parsed_checkpoints {
        verify_checkpoint_against_frames(&frames, cp, &cp_pk)?;
    }
    Ok((report, frames, parsed_checkpoints.len()))
}

/// Verifies all sibling checkpoints next to `log_path` against `checkpoint_pubkey_hex`, failing
/// closed if no sibling checkpoints exist.
pub fn verify_discovered_checkpoints(
    log_path: &Path,
    checkpoint_pubkey_hex: &str,
    seal_pubkey_hex: Option<&str>,
) -> Result<(LogVerifyReport, usize), anyhow::Error> {
    let (report, _, count) =
        verify_discovered_checkpoints_and_frames(log_path, checkpoint_pubkey_hex, seal_pubkey_hex)?;
    Ok((report, count))
}

pub fn prove_and_verify_leaf_from_frames(
    frames: &[AuditFrame],
    leaf_index: usize,
) -> Result<InclusionProof, anyhow::Error> {
    let tree = MerkleTree::from_frames(frames);
    let root = tree.root();
    let proof = tree.prove(leaf_index).ok_or_else(|| {
        anyhow::anyhow!(
            "leaf index {leaf_index} out of bounds (frames={})",
            frames.len()
        )
    })?;
    if !proof.verify_inclusion_for_size(&frames[leaf_index].record_hash, &root, frames.len()) {
        anyhow::bail!("Merkle inclusion self-check failed for index {leaf_index}");
    }
    Ok(proof)
}

pub fn prove_and_verify_leaf(
    log_path: &Path,
    leaf_index: usize,
) -> Result<InclusionProof, anyhow::Error> {
    let (_, frames) = verify_and_read_log_frames(log_path, None)?;
    prove_and_verify_leaf_from_frames(&frames, leaf_index)
}
