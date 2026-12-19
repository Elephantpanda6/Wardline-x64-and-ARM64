#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use wardline_platform::acl::{protect_path_owner_only, write_secret_file_owner_only};

use crate::wal::{is_symlink_or_reparse, AuditEvent, AuditFrame, WalWriter};
use crate::LogError;

pub fn tainted_marker_path(log_path: &Path) -> PathBuf {
    let mut os = OsString::from(log_path.as_os_str());
    os.push(".tainted");
    PathBuf::from(os)
}

pub fn is_tainted_marker_present(log_path: &Path) -> bool {
    let p = tainted_marker_path(log_path);
    p.exists() || p.symlink_metadata().is_ok()
}

pub fn check_not_frozen(log_path: &Path, frames: &[AuditFrame]) -> Result<(), LogError> {
    if is_tainted_marker_present(log_path) {
        return Err(LogError::PanicFrozen(format!(
            "tainted killswitch marker present at '{}'",
            tainted_marker_path(log_path).display()
        )));
    }
    if let Some(frame) = frames
        .iter()
        .find(|f| matches!(f.event, AuditEvent::PanicFreeze { .. }))
    {
        return Err(LogError::PanicFrozen(format!(
            "audit log frozen in hash chain at seq={}",
            frame.seq
        )));
    }
    Ok(())
}

/// Safely creates a `.tainted` killswitch marker without truncating any existing marker
/// and without following symlinks, Windows reparse points, or non-regular paths (including
/// any existing ancestor directory components).
///
/// Returns `Ok(true)` if the marker was newly created, `Ok(false)` if a regular `.tainted`
/// marker already existed on disk.
pub fn write_tainted_marker_only(
    log_path: &Path,
    timestamp_unix_ms: u64,
    reason: &str,
) -> Result<bool, LogError> {
    let marker = tainted_marker_path(log_path);

    // Reject any symlink/reparse point along existing ancestor directories before create_dir_all.
    let mut prefix = PathBuf::new();
    if let Some(parent) = marker.parent() {
        for comp in parent.components() {
            prefix.push(comp.as_os_str());
            if !matches!(comp, std::path::Component::Normal(_)) {
                continue;
            }
            #[cfg(target_os = "macos")]
            if prefix == Path::new("/var")
                || prefix == Path::new("/tmp")
                || prefix == Path::new("/etc")
            {
                continue;
            }
            match std::fs::symlink_metadata(&prefix) {
                Ok(meta) => {
                    if is_symlink_or_reparse(&meta) {
                        return Err(LogError::Io(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing to traverse symlink/reparse ancestor '{}' for panic marker",
                                prefix.display()
                            ),
                        )));
                    }
                    if !meta.is_dir() {
                        return Err(LogError::Io(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!(
                                "panic marker ancestor '{}' is not a directory",
                                prefix.display()
                            ),
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(LogError::Io(e)),
            }
        }
    }

    match std::fs::symlink_metadata(&marker) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(LogError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to write panic freeze marker to symlink/reparse/non-regular path '{}'",
                        marker.display()
                    ),
                )));
            }
            return Ok(false);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(LogError::Io(e)),
    }

    if let Some(parent) = marker.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(crate::wal::unix_open_nofollow_cloexec_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    match opts.open(&marker) {
        Ok(mut f) => {
            writeln!(
                f,
                "seq=fallback timestamp_ms={} reason={}",
                timestamp_unix_ms, reason
            )?;
            f.sync_all()?;
            drop(f);
            let _ = protect_path_owner_only(&marker);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            match std::fs::symlink_metadata(&marker) {
                Ok(meta) if !is_symlink_or_reparse(&meta) && meta.is_file() => Ok(false),
                _ => Err(LogError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to write panic freeze marker to symlink/reparse/non-regular path '{}'",
                        marker.display()
                    ),
                ))),
            }
        }
        Err(e) => Err(LogError::Io(e)),
    }
}

/// Triggers an irreversible fail-closed panic freeze:
/// 1. Refuses to clobber an existing `.tainted` marker or follow symlinks/reparse points.
/// 2. Atomically creates (`create_new(true)`) and fsyncs the initial `seq=pending` `.tainted`
///    killswitch marker FIRST so even a full disk or damaged WAL immediately blocks future writes.
/// 3. Appends the terminal `AuditEvent::PanicFreeze` frame into the WAL chain (ignoring the newly
///    created marker for this single terminal frame) and atomically updates the marker with the
///    final `seq` via `write_secret_file_owner_only`.
pub fn trigger_panic_freeze(
    writer: &WalWriter,
    timestamp_unix_ms: u64,
    reason: impl Into<String>,
) -> Result<AuditFrame, LogError> {
    let reason = reason.into();
    let marker = tainted_marker_path(writer.path());

    match std::fs::symlink_metadata(&marker) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(LogError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to write panic freeze marker to symlink or reparse point '{}'",
                        marker.display()
                    ),
                )));
            }
            if !meta.is_file() {
                return Err(LogError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to write panic freeze marker to non-regular path '{}'",
                        marker.display()
                    ),
                )));
            }
            return Err(LogError::PanicFrozen(format!(
                "tainted killswitch marker already present at '{}' (refusing to overwrite original freeze record)",
                marker.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(LogError::Io(e)),
    }

    if let Some(parent) = marker.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(crate::wal::unix_open_nofollow_cloexec_flags());
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut f = match opts.open(&marker) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                match std::fs::symlink_metadata(&marker) {
                    Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => {
                        return Err(LogError::Io(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing to write panic freeze marker to symlink/reparse/non-regular path '{}'",
                                marker.display()
                            ),
                        )));
                    }
                    _ => {
                        return Err(LogError::PanicFrozen(format!(
                            "tainted killswitch marker already present at '{}' (refusing to overwrite original freeze record)",
                            marker.display()
                        )));
                    }
                }
            }
            Err(e) => return Err(LogError::Io(e)),
        };
        writeln!(
            f,
            "seq=pending timestamp_ms={} reason={}",
            timestamp_unix_ms, reason
        )?;
        f.sync_all()?;
        drop(f);
        let _ = protect_path_owner_only(&marker);
    }

    let frame = writer.append_panic_freeze(timestamp_unix_ms, reason.clone())?;
    let finalized = format!(
        "seq={} timestamp_ms={} reason={}\n",
        frame.seq, timestamp_unix_ms, reason
    );
    if let Err(
        e @ (wardline_platform::PlatformError::ReparseBlocked(_)
        | wardline_platform::PlatformError::Denied(_)),
    ) = write_secret_file_owner_only(&marker, finalized.as_bytes())
    {
        return Err(LogError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            e.to_string(),
        )));
    }
    Ok(frame)
}
