#![forbid(unsafe_code)]

use std::fs::{Metadata, OpenOptions};
use std::io::Read;
use std::path::Path;

pub mod cert;
pub mod crl;
pub mod policy_sig;

pub use cert::{
    chain_budget_constraints, subject_matches_prefix, verify_cert_chain,
    verify_cert_chain_with_revocations, verify_request_proof, CapabilityClaim, CertAuthority,
    CertProof, WardCertChain, WardCertNode, MAX_CHAIN_DEPTH, MAX_SCOPES_PER_CERT,
    MAX_SCOPE_STR_BYTES,
};
pub use crl::{CrlEntry, CrlStore, PrefixRevocationEntry, RevocationList};
pub use policy_sig::{
    compute_policy_blake3_hex, default_policy_sig_path, read_policy_envelope, sign_policy_bytes,
    verify_policy_bytes, write_policy_envelope, SignedPolicyEnvelope, VerifiedPolicySignature,
    SIGNED_POLICY_FORMAT_VERSION,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CertError {
    #[error("certificate chain cannot be empty")]
    EmptyChain,
    #[error("certificate signature verification failed")]
    InvalidSignature,
    #[error("certificate expired at {expired_at}, now is {now}")]
    Expired { expired_at: u64, now: u64 },
    #[error("certificate not valid before {not_before}, now is {now}")]
    NotYetValid { not_before: u64, now: u64 },
    #[error("certificate {0} has been revoked")]
    Revoked(uuid::Uuid),
    #[error("monotonic attenuation violated: {0}")]
    AttenuationViolation(String),
    #[error("serialization failure: {0}")]
    Encoding(String),
    #[error("CRL database error: {0}")]
    Storage(String),
}

pub(crate) fn is_symlink_or_reparse(meta: &Metadata) -> bool {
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

pub(crate) fn reject_non_regular_existing_path(path: &Path, label: &str) -> Result<(), CertError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if is_symlink_or_reparse(&meta) {
            return Err(CertError::Storage(format!(
                "refusing to use symlink or reparse point {label} '{}'",
                path.display()
            )));
        }
        if !meta.is_file() {
            return Err(CertError::Storage(format!(
                "{label} target '{}' is not a regular file",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn unix_safe_read_open_flags() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    {
        0o400_000 | 0o4_000 | 0o2_000_000 // O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100_000 | 0o4_000 | 0o2_000_000 // O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    }
    #[cfg(target_os = "macos")]
    {
        0x0100 | 0x0004 | 0x0100_0000 // O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    }
    #[cfg(target_os = "freebsd")]
    {
        0x0100 | 0x0004 | 0x0010_0000 // O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
        ),
        all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")),
        target_os = "macos",
        target_os = "freebsd",
    )))]
    {
        0
    }
}

pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, CertError> {
    let pre_meta =
        std::fs::symlink_metadata(path).map_err(|e| CertError::Storage(e.to_string()))?;
    if is_symlink_or_reparse(&pre_meta) {
        return Err(CertError::Storage(format!(
            "refusing to read symlink or reparse point '{}'",
            path.display()
        )));
    }
    if !pre_meta.is_file() {
        return Err(CertError::Storage(format!(
            "refusing to read non-regular file '{}'",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_safe_read_open_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts
        .open(path)
        .map_err(|e| CertError::Storage(e.to_string()))?;
    let fd_meta = file
        .metadata()
        .map_err(|e| CertError::Storage(e.to_string()))?;
    if is_symlink_or_reparse(&fd_meta) {
        return Err(CertError::Storage(format!(
            "opened path '{}' is a symlink or reparse point",
            path.display()
        )));
    }
    if !fd_meta.is_file() {
        return Err(CertError::Storage(format!(
            "opened path '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd_meta.dev(), fd_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(CertError::Storage(format!(
                "TOCTOU file identity mismatch while opening '{}'",
                path.display()
            )));
        }
    }

    let cap_limit = (max_bytes as u64).saturating_add(1);
    let mut raw = Vec::new();
    file.take(cap_limit)
        .read_to_end(&mut raw)
        .map_err(|e| CertError::Storage(e.to_string()))?;
    if raw.len() > max_bytes {
        return Err(CertError::Encoding(format!(
            "file '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(raw)
}
