use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;
use wardline_policy::argv_shield::{inspect_argv, unwrap_command};

use crate::protocol::{MAX_ARG_LEN_BYTES, MAX_EXEC_ARGS, MAX_REL_PATH_BYTES};

/// Fixed guest PATH injected unconditionally on Unix (caller can never override PATH or HOME).
pub const GUEST_FIXED_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const SAFE_ENV_KEYS: &[&str] = &[
    "LANG",
    "LC_ALL",
    "TZ",
    "TERM",
    "TMPDIR",
    "NO_COLOR",
    "RUST_BACKTRACE",
    "CI",
];

const RESERVED_DOS_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("invalid exec argument: {0}")]
    InvalidExec(String),
    #[error("secret material must not appear literally in guest env for '{0}' (expected secret:<grant_id>)")]
    LiteralSecretInEnv(String),
    #[error("workspace confinement violation: {0}")]
    PathViolation(String),
}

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

fn is_reserved_dos_name(seg: &str) -> bool {
    for part in seg.split('\\') {
        let trimmed = part.trim_end_matches([' ', '.']);
        let stem = trimmed
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end_matches([' ', '.']);
        if !stem.is_empty()
            && RESERVED_DOS_NAMES
                .iter()
                .any(|reserved| stem.eq_ignore_ascii_case(reserved))
        {
            return true;
        }
    }
    false
}

fn is_forbidden_env_key(k: &str) -> bool {
    let up = k.to_ascii_uppercase();
    up == "PATH"
        || up == "HOME"
        || up == "IFS"
        || up == "ENV"
        || up == "BASH_ENV"
        || up == "SHELLOPTS"
        || up == "PS4"
        || up == "SYSTEMROOT"
        || up == "WINDIR"
        || up.starts_with("LD_")
        || up.starts_with("DYLD_")
        || up.starts_with("PYTHON")
        || up.starts_with("NODE_OPTIONS")
}

pub fn validate_exec_request(
    executable: &str,
    args: &[String],
    working_dir: Option<&str>,
    env: &[(String, String)],
) -> Result<(), ValidationError> {
    if executable.is_empty() || executable.contains(['\0', '\r', '\n']) {
        return Err(ValidationError::InvalidExec(
            "executable must be non-empty and free of NUL/CR/LF".into(),
        ));
    }
    if executable.len() > MAX_ARG_LEN_BYTES {
        return Err(ValidationError::InvalidExec(
            "executable path exceeds maximum allowed length".into(),
        ));
    }
    if args.len() > MAX_EXEC_ARGS {
        return Err(ValidationError::InvalidExec(format!(
            "argument count {} exceeds limit {MAX_EXEC_ARGS}",
            args.len()
        )));
    }
    for (idx, arg) in args.iter().enumerate() {
        if arg.contains('\0') {
            return Err(ValidationError::InvalidExec(format!(
                "argument {idx} contains embedded NUL byte"
            )));
        }
        if arg.len() > MAX_ARG_LEN_BYTES {
            return Err(ValidationError::InvalidExec(format!(
                "argument {idx} exceeds {MAX_ARG_LEN_BYTES} bytes"
            )));
        }
    }

    // Defense-in-depth argv_shield inside the guest agent: block wrapper escapes & inline shell/interpreter eval.
    let unwrapped = unwrap_command(executable, args).map_err(ValidationError::InvalidExec)?;
    if let Err((reason, _)) = inspect_argv(&unwrapped, false) {
        return Err(ValidationError::InvalidExec(reason));
    }

    if let Some(wd) = working_dir {
        if wd.contains('\0') {
            return Err(ValidationError::InvalidExec(
                "working_dir contains NUL byte".into(),
            ));
        }
        if wd.len() > MAX_REL_PATH_BYTES {
            return Err(ValidationError::InvalidExec(format!(
                "working_dir length {} exceeds limit {MAX_REL_PATH_BYTES}",
                wd.len()
            )));
        }
    }
    for (k, v) in env {
        if k.len() > MAX_ARG_LEN_BYTES || v.len() > MAX_ARG_LEN_BYTES {
            return Err(ValidationError::InvalidExec(format!(
                "env entry exceeds maximum allowed length of {MAX_ARG_LEN_BYTES} bytes"
            )));
        }
        if k.is_empty() || k.contains(['\0', '=', '\r', '\n']) || v.contains(['\0', '\r', '\n']) {
            return Err(ValidationError::InvalidExec(format!(
                "invalid env entry '{k}'"
            )));
        }
        if is_forbidden_env_key(k) {
            return Err(ValidationError::InvalidExec(format!(
                "protected environment variable '{k}' cannot be overridden inside guest"
            )));
        }
        let is_safe_key = SAFE_ENV_KEYS
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(k));
        let is_placeholder = v.starts_with("secret:") && v.len() > "secret:".len();
        if !is_safe_key && !is_placeholder {
            return Err(ValidationError::LiteralSecretInEnv(k.clone()));
        }
    }
    Ok(())
}

/// Validates a guest-relative path for `PutFile`/`GetFile` or relative working directories and checks
/// that no existing component inside `workspace_root` is a symlink or reparse point.
pub fn resolve_confined_workspace_path(
    workspace_root: &Path,
    rel_path: &str,
) -> Result<PathBuf, ValidationError> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(ValidationError::PathViolation(
            "relative path must be non-empty and NUL-free".into(),
        ));
    }
    if rel_path.len() > MAX_REL_PATH_BYTES {
        return Err(ValidationError::PathViolation(format!(
            "relative path length {} exceeds limit {MAX_REL_PATH_BYTES}",
            rel_path.len()
        )));
    }
    if rel_path.starts_with('/') || rel_path.starts_with('\\') {
        return Err(ValidationError::PathViolation(
            "absolute path rejected inside guest workspace".into(),
        ));
    }
    if rel_path.as_bytes().get(1) == Some(&b':') || rel_path.contains(':') {
        return Err(ValidationError::PathViolation(
            "drive prefix or stream syntax rejected in workspace path".into(),
        ));
    }

    if let Ok(root_meta) = std::fs::symlink_metadata(workspace_root) {
        if is_symlink_or_reparse(&root_meta) {
            return Err(ValidationError::PathViolation(format!(
                "workspace root '{}' must not be a symlink or reparse point",
                workspace_root.display()
            )));
        }
    }

    let p = Path::new(rel_path);
    let mut cur = workspace_root.to_path_buf();
    let mut normal_count = 0usize;
    let mut ancestor_missing = false;
    for comp in p.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                if let Some(seg_str) = seg.to_str() {
                    if is_reserved_dos_name(seg_str) {
                        return Err(ValidationError::PathViolation(format!(
                            "reserved Windows DOS device name rejected in '{rel_path}'"
                        )));
                    }
                }
                normal_count += 1;
                cur.push(seg);
                if !ancestor_missing {
                    match std::fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if is_symlink_or_reparse(&meta) {
                                return Err(ValidationError::PathViolation(format!(
                                    "symlink/reparse traversal blocked at '{}'",
                                    cur.display()
                                )));
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::NotFound => {
                            ancestor_missing = true;
                        }
                        Err(e) => {
                            return Err(ValidationError::PathViolation(format!(
                                "failed to inspect path '{}': {e}",
                                cur.display()
                            )));
                        }
                    }
                }
            }
            _ => {
                return Err(ValidationError::PathViolation(format!(
                    "disallowed path component in '{rel_path}'"
                )));
            }
        }
    }

    if normal_count == 0 {
        return Err(ValidationError::PathViolation(format!(
            "workspace path '{rel_path}' must contain at least one path segment"
        )));
    }

    Ok(cur)
}
