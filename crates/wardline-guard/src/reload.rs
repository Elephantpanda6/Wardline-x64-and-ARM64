#![forbid(unsafe_code)]

use std::fs::{File, Metadata, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use wardline_core::IsolationLevel;
use wardline_policy::diff::check_operator_forbid_monotonic;
use wardline_policy::{CedarEvaluator, CompiledPolicy, OperatorForbidConfig};

use crate::daemon::unix_now_secs;

/// Hard upper bound on policy and Cedar ABAC manifest files loaded into memory (4 MiB).
pub const MAX_POLICY_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper bound on detached Ed25519 signed policy envelope JSON files (64 KiB).
const MAX_POLICY_SIG_FILE_BYTES: usize = 64 * 1024;

fn is_symlink_or_reparse(meta: &Metadata) -> bool {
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
fn unix_safe_read_open_flags() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        // O_NOFOLLOW (0o100000) | O_NONBLOCK (0o4000) | O_CLOEXEC (0o2000000)
        0o100_000 | 0o4_000 | 0o2_000_000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        // O_NOFOLLOW (0o400000) | O_NONBLOCK (0o4000) | O_CLOEXEC (0o2000000)
        0o400_000 | 0o4_000 | 0o2_000_000
    }
    #[cfg(target_os = "macos")]
    {
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) | O_CLOEXEC (0x01000000)
        0x0100 | 0x0004 | 0x0100_0000
    }
    #[cfg(target_os = "freebsd")]
    {
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) | O_CLOEXEC (0x00100000)
        0x0100 | 0x0004 | 0x0010_0000
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    mtime: Option<SystemTime>,
    len: u64,
    identity: (u64, u64),
}

fn open_regular_file_no_follow(path: &Path) -> std::io::Result<(File, FileFingerprint)> {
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

    let file = opts.open(path)?;
    let fd_meta = file.metadata()?;
    if is_symlink_or_reparse(&fd_meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing to read symlink or reparse point '{}'",
                path.display()
            ),
        ));
    }
    if !fd_meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to read non-regular file '{}'", path.display()),
        ));
    }
    let identity = wardline_platform::flock::file_identity(&file)?;
    let fp = FileFingerprint {
        mtime: fd_meta.modified().ok(),
        len: fd_meta.len(),
        identity,
    };
    Ok((file, fp))
}

fn read_open_file_bounded(file: File, path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let cap_limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap_limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "file '{}' exceeds maximum allowed size of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// Safely opens `path` without following symlinks/reparse points and without blocking on FIFOs,
/// verifies the opened handle is a regular file, and reads at most `max_bytes` bytes.
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let (file, _) = open_regular_file_no_follow(path)?;
    read_open_file_bounded(file, path, max_bytes)
}

#[derive(Debug, Clone)]
pub enum ReloadOutcome {
    Unchanged,
    Reloaded {
        old_digest_hex: String,
        new_digest_hex: String,
        policy: Box<CompiledPolicy>,
        cedar: Option<Box<CedarEvaluator>>,
    },
    Rejected {
        reason: String,
    },
    Failed {
        reason: String,
        enter_deny_all: bool,
    },
}

/// Cross-OS fail-closed policy hot-reloader using BLAKE3 file digest + handle-verified
/// `(mtime, len, file_identity)` fingerprints.
///
/// Guarantees strict monotonic ratcheting across reloads:
/// - `[operator_forbid]` rules (including rules added by prior reloads) can NEVER be weakened.
/// - `execution.isolation` can NEVER be downgraded below the highest accepted tier.
/// - `execution.allow_degraded_linux_l1_without_userns` can NEVER transition `false -> true`.
/// - When `policy_pubkey` is configured, every reload MUST pass Ed25519 signature verification
///   with non-decreasing `issued_unix_s` (rollback protection) BEFORE parsing or compiling.
#[derive(Debug)]
pub struct PolicyReloader {
    path: PathBuf,
    effective_operator_forbid: OperatorForbidConfig,
    min_isolation: IsolationLevel,
    allow_degraded_l1: bool,
    last_digest: [u8; 32],
    last_fingerprint: Option<FileFingerprint>,
    strict_reload: bool,
    policy_pubkey: Option<[u8; 32]>,
    policy_sig_path: Option<PathBuf>,
    last_sig_fingerprint: Option<FileFingerprint>,
    last_sig_issued_unix_s: Option<u64>,
    cedar_path: Option<PathBuf>,
    last_cedar_digest: Option<[u8; 32]>,
    last_cedar_fingerprint: Option<FileFingerprint>,
}

impl PolicyReloader {
    pub fn new(
        path: impl Into<PathBuf>,
        initial_policy: &CompiledPolicy,
        strict_reload: bool,
    ) -> std::io::Result<Self> {
        let path = path.into();
        let (file, fp) = open_regular_file_no_follow(&path)?;
        let bytes = read_open_file_bounded(file, &path, MAX_POLICY_FILE_BYTES)?;
        let mut reloader = Self::from_preloaded(path, initial_policy, &bytes, strict_reload);
        reloader.last_fingerprint = Some(fp);
        Ok(reloader)
    }

    /// Constructs a reloader directly from preloaded policy bytes without re-reading the file
    /// from disk (eliminating startup TOCTOU between signature verification and reloader init).
    pub fn from_preloaded(
        path: impl Into<PathBuf>,
        initial_policy: &CompiledPolicy,
        initial_policy_bytes: &[u8],
        strict_reload: bool,
    ) -> Self {
        let path = path.into();
        let last_digest = *blake3::hash(initial_policy_bytes).as_bytes();
        Self {
            path,
            effective_operator_forbid: initial_policy.manifest.operator_forbid.clone(),
            min_isolation: initial_policy.manifest.execution.isolation,
            allow_degraded_l1: initial_policy
                .manifest
                .execution
                .allow_degraded_linux_l1_without_userns,
            last_digest,
            last_fingerprint: None,
            strict_reload,
            policy_pubkey: None,
            policy_sig_path: None,
            last_sig_fingerprint: None,
            last_sig_issued_unix_s: None,
            cedar_path: None,
            last_cedar_digest: None,
            last_cedar_fingerprint: None,
        }
    }

    /// Arms Ed25519 signed-policy enforcement on every hot-reload.
    pub fn with_policy_signature(mut self, pubkey: [u8; 32], sig_path: Option<PathBuf>) -> Self {
        self.policy_pubkey = Some(pubkey);
        self.policy_sig_path = sig_path;
        self.last_sig_fingerprint = None;
        self
    }

    /// Seeds the anti-rollback minimum signature timestamp from an already-verified startup policy.
    pub fn with_initial_sig_issued_unix_s(mut self, issued_unix_s: u64) -> Self {
        self.last_sig_issued_unix_s = Some(
            self.last_sig_issued_unix_s
                .map_or(issued_unix_s, |prev| prev.max(issued_unix_s)),
        );
        self
    }

    /// Tracks a companion Cedar ABAC policy file alongside the TOML manifest for live reloads.
    pub fn with_cedar(
        mut self,
        cedar_path: impl Into<PathBuf>,
        initial_cedar_bytes: Option<&[u8]>,
    ) -> Self {
        self.cedar_path = Some(cedar_path.into());
        self.last_cedar_digest = initial_cedar_bytes.map(|b| *blake3::hash(b).as_bytes());
        self.last_cedar_fingerprint = None;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn current_digest_hex(&self) -> String {
        hex::encode(self.last_digest)
    }

    pub fn check_and_reload(&mut self, force_read: bool) -> ReloadOutcome {
        let (policy_file, cur_policy_fp) = match open_regular_file_no_follow(&self.path) {
            Ok(pair) => pair,
            Err(e) => {
                return ReloadOutcome::Failed {
                    reason: format!("failed reading policy '{}': {e}", self.path.display()),
                    enter_deny_all: self.strict_reload,
                };
            }
        };

        let cur_cedar_open = if let Some(ref cpath) = self.cedar_path {
            match open_regular_file_no_follow(cpath) {
                Ok(pair) => Some(pair),
                Err(e) => {
                    return ReloadOutcome::Failed {
                        reason: format!("failed reading cedar policy '{}': {e}", cpath.display()),
                        enter_deny_all: self.strict_reload,
                    };
                }
            }
        } else {
            None
        };

        let sig_path_opt = self.policy_pubkey.map(|_| {
            self.policy_sig_path
                .clone()
                .unwrap_or_else(|| wardline_cert::default_policy_sig_path(&self.path))
        });
        let cur_sig_open = sig_path_opt
            .as_ref()
            .map(|sp| open_regular_file_no_follow(sp));

        let policy_fp_unchanged = self.last_fingerprint == Some(cur_policy_fp);
        let cedar_fp_unchanged = match cur_cedar_open.as_ref() {
            None => true,
            Some((_, fp)) => self.last_cedar_fingerprint == Some(*fp),
        };
        let sig_fp_unchanged = match cur_sig_open.as_ref() {
            None => true,
            Some(Ok((_, fp))) => self.last_sig_fingerprint == Some(*fp),
            Some(Err(_)) => false,
        };

        if !force_read && policy_fp_unchanged && cedar_fp_unchanged && sig_fp_unchanged {
            // Fast path when handle-verified (mtime, len, file_identity) has not moved on
            // policy, cedar, or signature files. Explicit RPC reload passes `force_read = true`.
            return ReloadOutcome::Unchanged;
        }

        let bytes = match read_open_file_bounded(policy_file, &self.path, MAX_POLICY_FILE_BYTES) {
            Ok(b) => b,
            Err(e) => {
                return ReloadOutcome::Failed {
                    reason: format!("failed reading policy '{}': {e}", self.path.display()),
                    enter_deny_all: self.strict_reload,
                };
            }
        };
        let (cedar_bytes, cur_cedar_fp) = match cur_cedar_open {
            Some((cfile, cfp)) => {
                let cpath = self
                    .cedar_path
                    .as_deref()
                    .expect("cedar_path is Some when cur_cedar_open is Some");
                match read_open_file_bounded(cfile, cpath, MAX_POLICY_FILE_BYTES) {
                    Ok(b) => (Some(b), Some(cfp)),
                    Err(e) => {
                        return ReloadOutcome::Failed {
                            reason: format!(
                                "failed reading cedar policy '{}': {e}",
                                cpath.display()
                            ),
                            enter_deny_all: self.strict_reload,
                        };
                    }
                }
            }
            None => (None, None),
        };

        let new_digest = *blake3::hash(&bytes).as_bytes();
        let new_cedar_digest = cedar_bytes.as_deref().map(|b| *blake3::hash(b).as_bytes());
        let policy_changed = new_digest != self.last_digest;
        let cedar_changed = new_cedar_digest != self.last_cedar_digest;

        let mut verified_sig_update: Option<(FileFingerprint, u64)> = None;
        if let Some(pk) = self
            .policy_pubkey
            .filter(|_| policy_changed || cedar_changed || force_read || !sig_fp_unchanged)
        {
            let sig_path = sig_path_opt
                .as_deref()
                .expect("sig_path_opt is Some when policy_pubkey is Some");
            let (sig_file, sig_fp) = match cur_sig_open {
                Some(Ok(pair)) => pair,
                Some(Err(e)) => {
                    return ReloadOutcome::Rejected {
                        reason: format!(
                            "signed policy reload rejected fail-closed: failed opening '{}': {e}",
                            sig_path.display()
                        ),
                    };
                }
                None => {
                    return ReloadOutcome::Rejected {
                        reason: "signed policy reload rejected fail-closed: missing signature path"
                            .into(),
                    };
                }
            };
            let sig_raw =
                match read_open_file_bounded(sig_file, sig_path, MAX_POLICY_SIG_FILE_BYTES) {
                    Ok(b) => b,
                    Err(e) => {
                        return ReloadOutcome::Rejected {
                            reason: format!(
                            "signed policy reload rejected fail-closed: failed reading '{}': {e}",
                            sig_path.display()
                        ),
                        };
                    }
                };
            let envelope: wardline_cert::SignedPolicyEnvelope =
                match serde_json::from_slice(&sig_raw) {
                    Ok(env) => env,
                    Err(e) => {
                        return ReloadOutcome::Rejected {
                            reason: format!("signed policy reload rejected fail-closed: {e}"),
                        };
                    }
                };
            let verified_sig = match wardline_cert::verify_policy_bytes(
                &bytes,
                cedar_bytes.as_deref(),
                &envelope,
                &pk,
                unix_now_secs(),
            ) {
                Ok(v) => v,
                Err(e) => {
                    return ReloadOutcome::Rejected {
                        reason: format!("signed policy reload rejected fail-closed: {e}"),
                    };
                }
            };
            if let Some(prev_issued) = self.last_sig_issued_unix_s {
                if verified_sig.issued_unix_s < prev_issued {
                    return ReloadOutcome::Rejected {
                        reason: format!(
                            "signed policy reload rejected fail-closed: rollback detected (issued_unix_s {} < previous {prev_issued})",
                            verified_sig.issued_unix_s
                        ),
                    };
                }
            }
            verified_sig_update = Some((sig_fp, verified_sig.issued_unix_s));
        }

        if !policy_changed && !cedar_changed {
            // Digest verified unchanged (and signature verified when armed) -> safe to cache fingerprints.
            self.last_fingerprint = Some(cur_policy_fp);
            self.last_cedar_fingerprint = cur_cedar_fp;
            if let Some((sig_fp, issued)) = verified_sig_update {
                self.last_sig_fingerprint = Some(sig_fp);
                self.last_sig_issued_unix_s = Some(
                    self.last_sig_issued_unix_s
                        .map_or(issued, |prev| prev.max(issued)),
                );
            }
            return ReloadOutcome::Unchanged;
        }

        let src = match std::str::from_utf8(&bytes) {
            Ok(s) => s,
            Err(e) => {
                return ReloadOutcome::Failed {
                    reason: format!("policy file is not valid UTF-8: {e}"),
                    enter_deny_all: self.strict_reload,
                };
            }
        };

        let candidate = match CompiledPolicy::from_toml_str(src) {
            Ok(p) => p,
            Err(e) => {
                return ReloadOutcome::Failed {
                    reason: format!("candidate policy failed validation: {e}"),
                    enter_deny_all: self.strict_reload,
                };
            }
        };

        let candidate_cedar = if let Some(ref cbytes) = cedar_bytes {
            let csrc = match std::str::from_utf8(cbytes) {
                Ok(s) => s,
                Err(e) => {
                    return ReloadOutcome::Failed {
                        reason: format!("cedar policy file is not valid UTF-8: {e}"),
                        enter_deny_all: self.strict_reload,
                    };
                }
            };
            match CedarEvaluator::from_cedar_str(csrc) {
                Ok(eval) => Some(Box::new(eval)),
                Err(e) => {
                    return ReloadOutcome::Failed {
                        reason: format!("candidate cedar policy failed validation: {e}"),
                        enter_deny_all: self.strict_reload,
                    };
                }
            }
        } else {
            None
        };

        let weakened = check_operator_forbid_monotonic(
            &self.effective_operator_forbid,
            &candidate.manifest.operator_forbid,
        );
        if !weakened.is_empty() {
            return ReloadOutcome::Rejected {
                reason: format!(
                    "policy reload rejected fail-closed: immutable operator_forbid weakened ({})",
                    weakened.join(", ")
                ),
            };
        }

        if candidate.manifest.execution.isolation < self.min_isolation {
            return ReloadOutcome::Rejected {
                reason: format!(
                    "policy reload rejected fail-closed: execution.isolation downgraded ({:?} < {:?})",
                    candidate.manifest.execution.isolation, self.min_isolation
                ),
            };
        }

        if !self.allow_degraded_l1
            && candidate
                .manifest
                .execution
                .allow_degraded_linux_l1_without_userns
        {
            return ReloadOutcome::Rejected {
                reason: "policy reload rejected fail-closed: execution.allow_degraded_linux_l1_without_userns cannot be enabled on reload (false -> true)"
                    .into(),
            };
        }

        // All signature, compilation, and monotonicity checks succeeded -> commit and ratchet.
        let old_digest_hex = hex::encode(self.last_digest);
        let new_digest_hex = hex::encode(new_digest);
        self.effective_operator_forbid = candidate.manifest.operator_forbid.clone();
        self.min_isolation = self
            .min_isolation
            .max(candidate.manifest.execution.isolation);
        self.allow_degraded_l1 = self.allow_degraded_l1
            && candidate
                .manifest
                .execution
                .allow_degraded_linux_l1_without_userns;
        self.last_digest = new_digest;
        self.last_cedar_digest = new_cedar_digest;
        self.last_fingerprint = Some(cur_policy_fp);
        self.last_cedar_fingerprint = cur_cedar_fp;
        if let Some((sig_fp, issued)) = verified_sig_update {
            self.last_sig_fingerprint = Some(sig_fp);
            self.last_sig_issued_unix_s = Some(
                self.last_sig_issued_unix_s
                    .map_or(issued, |prev| prev.max(issued)),
            );
        }

        ReloadOutcome::Reloaded {
            old_digest_hex,
            new_digest_hex,
            policy: Box::new(candidate),
            cedar: candidate_cedar,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use wardline_cert::{sign_policy_bytes, write_policy_envelope, CertAuthority};

    fn fresh_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wardline_reload_unit_{tag}_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn policy_toml(name: &str, isolation: &str, degraded_l1: bool, forbid_bins: &[&str]) -> String {
        let bins = forbid_bins
            .iter()
            .map(|b| format!("\"{b}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            r#"
version = 1
name = "{name}"
[execution]
isolation = "{isolation}"
allow_degraded_linux_l1_without_userns = {degraded_l1}
[operator_forbid]
binaries = [{bins}]
"#
        )
    }

    #[test]
    fn s4c_h8_monotonic_ratcheting_blocks_weakening_after_strengthening() {
        let dir = fresh_dir("ratchet");
        let path = dir.join("policy.toml");

        let v1 = policy_toml("v1", "L0", true, &["curl"]);
        std::fs::write(&path, &v1).unwrap();
        let compiled_v1 = CompiledPolicy::from_toml_str(&v1).unwrap();
        let mut reloader = PolicyReloader::new(&path, &compiled_v1, false).unwrap();

        // Reload 1: strengthen isolation L0 -> L1, disable degraded L1, add "wget" to operator_forbid.
        let v2 = policy_toml("v2", "L1", false, &["curl", "wget"]);
        std::fs::write(&path, &v2).unwrap();
        assert!(matches!(
            reloader.check_and_reload(true),
            ReloadOutcome::Reloaded { .. }
        ));

        // Reload 2a: removing newly-ratcheted "wget" (even though v1 didn't have it!) MUST reject.
        let drop_wget = policy_toml("drop-wget", "L1", false, &["curl"]);
        std::fs::write(&path, &drop_wget).unwrap();
        assert!(matches!(
            reloader.check_and_reload(true),
            ReloadOutcome::Rejected { ref reason } if reason.contains("operator_forbid weakened")
        ));

        // Reload 2b: downgrading isolation L1 -> L0 MUST reject.
        let downgrade_iso = policy_toml("downgrade-iso", "L0", false, &["curl", "wget"]);
        std::fs::write(&path, &downgrade_iso).unwrap();
        assert!(matches!(
            reloader.check_and_reload(true),
            ReloadOutcome::Rejected { ref reason } if reason.contains("isolation downgraded")
        ));

        // Reload 2c: re-enabling degraded L1 (false -> true) MUST reject.
        let enable_degraded = policy_toml("enable-degraded", "L1", true, &["curl", "wget"]);
        std::fs::write(&path, &enable_degraded).unwrap();
        assert!(matches!(
            reloader.check_and_reload(true),
            ReloadOutcome::Rejected { ref reason } if reason.contains("allow_degraded_linux_l1_without_userns")
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s4c_h8_signed_policy_rollback_rejected_and_fingerprint_not_poisoned() {
        let dir = fresh_dir("rollback");
        let path = dir.join("policy.toml");
        let sig_path = dir.join("policy.toml.sig.json");

        let signer_seed = [0x5Au8; 32];
        let signer_pk = CertAuthority::from_seed(signer_seed).public_key_bytes();
        let now = unix_now_secs();

        let v1 = policy_toml("signed-v1", "L1", false, &["curl"]);
        let env_v1 = sign_policy_bytes(
            v1.as_bytes(),
            None,
            signer_seed,
            "org/sec",
            now.saturating_sub(100),
            Some(now + 3600),
        )
        .unwrap();
        std::fs::write(&path, &v1).unwrap();
        write_policy_envelope(&sig_path, &env_v1).unwrap();

        let compiled_v1 = CompiledPolicy::from_toml_str(&v1).unwrap();
        let mut reloader = PolicyReloader::new(&path, &compiled_v1, false)
            .unwrap()
            .with_policy_signature(signer_pk, Some(sig_path.clone()))
            .with_initial_sig_issued_unix_s(now.saturating_sub(100));

        // Upgrade to newer signed policy v2 (issued = now - 10).
        let v2 = policy_toml("signed-v2", "L1", false, &["curl"]);
        let env_v2 = sign_policy_bytes(
            v2.as_bytes(),
            None,
            signer_seed,
            "org/sec",
            now.saturating_sub(10),
            Some(now + 3600),
        )
        .unwrap();
        std::fs::write(&path, &v2).unwrap();
        write_policy_envelope(&sig_path, &env_v2).unwrap();
        assert!(matches!(
            reloader.check_and_reload(true),
            ReloadOutcome::Reloaded { .. }
        ));

        // Rollback attempt to older validly-signed v1 MUST be rejected fail-closed!
        std::fs::write(&path, &v1).unwrap();
        write_policy_envelope(&sig_path, &env_v1).unwrap();
        assert!(matches!(
            reloader.check_and_reload(false),
            ReloadOutcome::Rejected { ref reason } if reason.contains("rollback")
        ));

        // Rejected candidate must NOT poison cached fingerprint -> non-forced check still rejects!
        assert!(matches!(
            reloader.check_and_reload(false),
            ReloadOutcome::Rejected { ref reason } if reason.contains("rollback")
        ));

        // Restoring v2 returns Unchanged cleanly.
        std::fs::write(&path, &v2).unwrap();
        write_policy_envelope(&sig_path, &env_v2).unwrap();
        assert!(matches!(
            reloader.check_and_reload(false),
            ReloadOutcome::Unchanged
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s4c_m4_read_bounded_file_rejects_oversized_non_regular_and_symlinks() {
        let dir = fresh_dir("bounded_safe");
        let regular = dir.join("small.toml");
        std::fs::write(&regular, b"hello-world").unwrap();

        assert_eq!(read_bounded_file(&regular, 11).unwrap(), b"hello-world");
        assert!(read_bounded_file(&regular, 10).is_err());

        // Directory (non-regular file) rejected.
        assert!(read_bounded_file(&dir, 1024).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&regular, &link).unwrap();
            assert!(read_bounded_file(&link, 1024).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s4c_h8_atomic_replace_same_length_detected_by_handle_identity() {
        let dir = fresh_dir("identity");
        let path = dir.join("policy.toml");
        let v1 = policy_toml("same-len-1", "L1", false, &["curl"]);
        let v2 = policy_toml("same-len-2", "L1", false, &["curl"]);
        assert_eq!(v1.len(), v2.len());

        std::fs::write(&path, &v1).unwrap();
        let compiled_v1 = CompiledPolicy::from_toml_str(&v1).unwrap();
        let mut reloader = PolicyReloader::new(&path, &compiled_v1, false).unwrap();

        // Create replacement file while original still exists so OS assigns a distinct file identity.
        let staging = dir.join("policy.toml.next");
        std::fs::write(&staging, &v2).unwrap();
        #[cfg(windows)]
        {
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::rename(&staging, &path).unwrap();

        // Non-forced check must detect distinct file identity even when byte length matches.
        assert!(matches!(
            reloader.check_and_reload(false),
            ReloadOutcome::Reloaded { .. }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
