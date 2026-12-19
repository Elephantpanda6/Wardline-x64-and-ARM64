#![forbid(unsafe_code)]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use wardline_policy::diff::check_operator_forbid_monotonic;
use wardline_policy::{CedarEvaluator, CompiledPolicy, OperatorForbidConfig};

use crate::daemon::unix_now_secs;

/// Hard upper bound on policy and Cedar ABAC manifest files loaded into memory (4 MiB).
pub(crate) const MAX_POLICY_FILE_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn read_bounded_file(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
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

/// Cross-OS fail-closed policy hot-reloader using BLAKE3 file digest + mtime checks.
/// Guarantees `[operator_forbid]` monotonicity: a reloaded policy can NEVER weaken or remove any
/// initial `operator_forbid` binary, host, or path rule. When `policy_pubkey` is configured,
/// every reload MUST pass Ed25519 signature verification BEFORE parsing or compiling.
#[derive(Debug)]
pub struct PolicyReloader {
    path: PathBuf,
    initial_operator_forbid: OperatorForbidConfig,
    last_digest: [u8; 32],
    last_mtime: Option<SystemTime>,
    strict_reload: bool,
    policy_pubkey: Option<[u8; 32]>,
    policy_sig_path: Option<PathBuf>,
    last_sig_mtime: Option<SystemTime>,
    cedar_path: Option<PathBuf>,
    last_cedar_digest: Option<[u8; 32]>,
    last_cedar_mtime: Option<SystemTime>,
}

impl PolicyReloader {
    pub fn new(
        path: impl Into<PathBuf>,
        initial_policy: &CompiledPolicy,
        strict_reload: bool,
    ) -> std::io::Result<Self> {
        let path = path.into();
        let bytes = read_bounded_file(&path, MAX_POLICY_FILE_BYTES)?;
        Ok(Self::from_preloaded(
            path,
            initial_policy,
            &bytes,
            strict_reload,
        ))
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
        let last_mtime = std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok());
        Self {
            path,
            initial_operator_forbid: initial_policy.manifest.operator_forbid.clone(),
            last_digest,
            last_mtime,
            strict_reload,
            policy_pubkey: None,
            policy_sig_path: None,
            last_sig_mtime: None,
            cedar_path: None,
            last_cedar_digest: None,
            last_cedar_mtime: None,
        }
    }

    /// Arms Ed25519 signed-policy enforcement on every hot-reload.
    pub fn with_policy_signature(mut self, pubkey: [u8; 32], sig_path: Option<PathBuf>) -> Self {
        let effective_sig = sig_path
            .clone()
            .unwrap_or_else(|| wardline_cert::default_policy_sig_path(&self.path));
        self.last_sig_mtime = std::fs::metadata(&effective_sig)
            .ok()
            .and_then(|m| m.modified().ok());
        self.policy_pubkey = Some(pubkey);
        self.policy_sig_path = sig_path;
        self
    }

    /// Tracks a companion Cedar ABAC policy file alongside the TOML manifest for live reloads.
    pub fn with_cedar(
        mut self,
        cedar_path: impl Into<PathBuf>,
        initial_cedar_bytes: Option<&[u8]>,
    ) -> Self {
        let cpath = cedar_path.into();
        self.last_cedar_mtime = std::fs::metadata(&cpath)
            .ok()
            .and_then(|m| m.modified().ok());
        self.last_cedar_digest = initial_cedar_bytes.map(|b| *blake3::hash(b).as_bytes());
        self.cedar_path = Some(cpath);
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn current_digest_hex(&self) -> String {
        hex::encode(self.last_digest)
    }

    pub fn check_and_reload(&mut self, force_read: bool) -> ReloadOutcome {
        let cur_mtime = std::fs::metadata(&self.path)
            .ok()
            .and_then(|m| m.modified().ok());
        let cur_cedar_mtime = self
            .cedar_path
            .as_ref()
            .map(|p| std::fs::metadata(p).ok().and_then(|m| m.modified().ok()));
        let sig_path_opt = self.policy_pubkey.map(|_| {
            self.policy_sig_path
                .clone()
                .unwrap_or_else(|| wardline_cert::default_policy_sig_path(&self.path))
        });
        let cur_sig_mtime = sig_path_opt
            .as_ref()
            .map(|p| std::fs::metadata(p).ok().and_then(|m| m.modified().ok()));

        let policy_mtime_unchanged = cur_mtime.is_some() && cur_mtime == self.last_mtime;
        let cedar_mtime_unchanged = match cur_cedar_mtime {
            None => true,
            Some(m) => m.is_some() && m == self.last_cedar_mtime,
        };
        let sig_mtime_unchanged = match cur_sig_mtime {
            None => true,
            Some(m) => m.is_some() && m == self.last_sig_mtime,
        };

        if !force_read && policy_mtime_unchanged && cedar_mtime_unchanged && sig_mtime_unchanged {
            // Fast path when filesystem mtime hasn't moved on policy, cedar, or signature files.
            // Note: callers triggering explicit RPC reload pass `force_read = true`.
            return ReloadOutcome::Unchanged;
        }

        let bytes = match read_bounded_file(&self.path, MAX_POLICY_FILE_BYTES) {
            Ok(b) => b,
            Err(e) => {
                return ReloadOutcome::Failed {
                    reason: format!("failed reading policy '{}': {e}", self.path.display()),
                    enter_deny_all: self.strict_reload,
                };
            }
        };
        let cedar_bytes = if let Some(ref cpath) = self.cedar_path {
            match read_bounded_file(cpath, MAX_POLICY_FILE_BYTES) {
                Ok(b) => Some(b),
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

        let new_digest = *blake3::hash(&bytes).as_bytes();
        let new_cedar_digest = cedar_bytes.as_deref().map(|b| *blake3::hash(b).as_bytes());
        self.last_mtime = cur_mtime;
        if let Some(cm) = cur_cedar_mtime {
            self.last_cedar_mtime = cm;
        }

        let policy_changed = new_digest != self.last_digest;
        let cedar_changed = new_cedar_digest != self.last_cedar_digest;

        if let Some(pk) = self
            .policy_pubkey
            .filter(|_| policy_changed || cedar_changed || force_read || !sig_mtime_unchanged)
        {
            let sig_path = sig_path_opt
                .as_deref()
                .expect("sig_path_opt is Some when policy_pubkey is Some");
            let envelope = match wardline_cert::read_policy_envelope(sig_path) {
                Ok(env) => env,
                Err(e) => {
                    return ReloadOutcome::Rejected {
                        reason: format!("signed policy reload rejected fail-closed: {e}"),
                    };
                }
            };
            if let Err(e) = wardline_cert::verify_policy_bytes(
                &bytes,
                cedar_bytes.as_deref(),
                &envelope,
                &pk,
                unix_now_secs(),
            ) {
                return ReloadOutcome::Rejected {
                    reason: format!("signed policy reload rejected fail-closed: {e}"),
                };
            }
            if let Some(sm) = cur_sig_mtime {
                self.last_sig_mtime = sm;
            }
        }

        if !policy_changed && !cedar_changed {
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
            &self.initial_operator_forbid,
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

        let old_digest_hex = hex::encode(self.last_digest);
        let new_digest_hex = hex::encode(new_digest);
        self.last_digest = new_digest;
        self.last_cedar_digest = new_cedar_digest;
        ReloadOutcome::Reloaded {
            old_digest_hex,
            new_digest_hex,
            policy: Box::new(candidate),
            cedar: candidate_cedar,
        }
    }
}
