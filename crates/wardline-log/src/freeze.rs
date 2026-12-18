use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use wardline_platform::acl::protect_path_owner_only;

use crate::wal::{AuditEvent, AuditFrame, WalWriter};
use crate::LogError;

pub fn tainted_marker_path(log_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.tainted", log_path.display()))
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

/// Triggers an irreversible fail-closed panic freeze:
/// 1. Writes and fsyncs the `.tainted` killswitch marker FIRST so even a full disk or damaged WAL
///    immediately blocks future writes.
/// 2. Appends the terminal `AuditEvent::PanicFreeze` frame into the WAL chain (ignoring the newly
///    created marker for this single terminal frame) and updates the marker with the final `seq`.
pub fn trigger_panic_freeze(
    writer: &WalWriter,
    timestamp_unix_ms: u64,
    reason: impl Into<String>,
) -> Result<AuditFrame, LogError> {
    let reason = reason.into();
    let marker = tainted_marker_path(writer.path());
    if let Some(parent) = marker.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&marker)?;
        writeln!(
            f,
            "seq=pending timestamp_ms={} reason={}",
            timestamp_unix_ms, reason
        )?;
        f.sync_all()?;
        let _ = protect_path_owner_only(&marker);
    }

    let frame = writer.append_panic_freeze(timestamp_unix_ms, reason.clone())?;
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&marker)
    {
        let _ = writeln!(
            f,
            "seq={} timestamp_ms={} reason={}",
            frame.seq, timestamp_unix_ms, reason
        );
        let _ = f.sync_all();
        let _ = protect_path_owner_only(&marker);
    }
    Ok(frame)
}
