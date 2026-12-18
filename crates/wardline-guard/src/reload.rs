#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use wardline_policy::diff::check_operator_forbid_monotonic;
use wardline_policy::{CompiledPolicy, OperatorForbidConfig};

#[derive(Debug, Clone)]
pub enum ReloadOutcome {
    Unchanged,
    Reloaded {
        old_digest_hex: String,
        new_digest_hex: String,
        policy: Box<CompiledPolicy>,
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
/// initial `operator_forbid` binary, host, or path rule.
#[derive(Debug)]
pub struct PolicyReloader {
    path: PathBuf,
    initial_operator_forbid: OperatorForbidConfig,
    last_digest: [u8; 32],
    last_mtime: Option<SystemTime>,
    strict_reload: bool,
}

impl PolicyReloader {
    pub fn new(
        path: impl Into<PathBuf>,
        initial_policy: &CompiledPolicy,
        strict_reload: bool,
    ) -> std::io::Result<Self> {
        let path = path.into();
        let bytes = std::fs::read(&path)?;
        let last_digest = *blake3::hash(&bytes).as_bytes();
        let last_mtime = std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok());
        Ok(Self {
            path,
            initial_operator_forbid: initial_policy.manifest.operator_forbid.clone(),
            last_digest,
            last_mtime,
            strict_reload,
        })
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
        if !force_read && cur_mtime.is_some() && cur_mtime == self.last_mtime {
            // Fast path when filesystem mtime hasn't moved; still read if mtime is None.
            // Note: callers triggering explicit RPC reload pass `force_read = true`.
            return ReloadOutcome::Unchanged;
        }

        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) => {
                return ReloadOutcome::Failed {
                    reason: format!("failed reading policy '{}': {e}", self.path.display()),
                    enter_deny_all: self.strict_reload,
                };
            }
        };
        let new_digest = *blake3::hash(&bytes).as_bytes();
        self.last_mtime = cur_mtime;
        if new_digest == self.last_digest {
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
        ReloadOutcome::Reloaded {
            old_digest_hex,
            new_digest_hex,
            policy: Box::new(candidate),
        }
    }
}
