#![forbid(unsafe_code)]

//! Bounded, symlink/reparse-safe regular-file reading and secret-file loading helpers.

use std::fs::{File, Metadata, OpenOptions};
use std::io::Read;
use std::path::Path;

use zeroize::Zeroizing;

/// Hard upper bound on TLS PEM certificate / private-key files (256 KiB).
pub const MAX_PEM_BYTES: usize = 256 * 1024;
/// Hard upper bound on serialized WardCert chain files (1 MiB).
pub const MAX_CERT_BYTES: usize = 1024 * 1024;
/// Hard upper bound on Ed25519 holder private-seed files (4 KiB).
pub const MAX_SEED_BYTES: usize = 4 * 1024;
/// Hard upper bound on TOML policy manifest files (4 MiB).
pub const MAX_POLICY_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper bound on MCP server registry JSON files (4 MiB).
pub const MAX_REGISTRY_BYTES: usize = 4 * 1024 * 1024;

/// Returns `true` if `meta` describes a symlink or (on Windows) any NTFS reparse point.
pub fn is_symlink_or_reparse(meta: &Metadata) -> bool {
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

fn open_regular_file_no_follow(path: &Path, label: &str) -> Result<(File, Metadata), String> {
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
        .map_err(|e| format!("failed opening {label} '{}': {e}", path.display()))?;
    let fd_meta = file
        .metadata()
        .map_err(|e| format!("failed inspecting {label} '{}': {e}", path.display()))?;
    if is_symlink_or_reparse(&fd_meta) {
        return Err(format!(
            "refusing to read symlink or reparse point for {label} '{}'",
            path.display()
        ));
    }
    if !fd_meta.is_file() {
        return Err(format!(
            "refusing to read non-regular file for {label} '{}'",
            path.display()
        ));
    }
    Ok((file, fd_meta))
}

/// Safely opens `path` without following symlinks/reparse points and without blocking on FIFOs,
/// verifies the opened descriptor is a regular file, and reads at most `max_bytes` bytes.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let (file, fd_meta) = open_regular_file_no_follow(path, label)?;
    if fd_meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    let cap_limit = (max_bytes as u64).saturating_add(1);
    let initial_cap = usize::try_from(fd_meta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut buf = Vec::with_capacity(initial_cap);
    file.take(cap_limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading {label} '{}': {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

/// Reads a bounded regular UTF-8 text file without following symlinks or reparse points.
pub fn read_regular_file_string_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<String, String> {
    let bytes = read_regular_file_bounded(path, max_bytes, label)?;
    String::from_utf8(bytes)
        .map_err(|e| format!("{label} '{}' is not valid UTF-8: {e}", path.display()))
}

/// Verifies owner-only permissions on `path` via [`wardline_vault::verify_owner_only_file`],
/// opens it without following symlinks/reparse points, validates it is a regular file, and loads
/// at most `max_bytes` directly into a [`Zeroizing<Vec<u8>>`] buffer.
pub fn read_secret_file_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    wardline_vault::verify_owner_only_file(path).map_err(|e| {
        format!(
            "{label} '{}' failed owner-only permission check: {e}",
            path.display()
        )
    })?;
    let (file, fd_meta) = open_regular_file_no_follow(path, label)?;
    if fd_meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    let cap_limit = (max_bytes as u64).saturating_add(1);
    // Preallocate exact capacity + 1 inside Zeroizing so read_to_end avoids reallocating
    // unzeroized intermediate heap buffers.
    let initial_cap = usize::try_from(fd_meta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes)
        .saturating_add(1);
    let mut buf = Zeroizing::new(Vec::with_capacity(initial_cap));
    file.take(cap_limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading {label} '{}': {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

/// Rejects an existing target path if it is a symlink, reparse point, directory, or non-regular
/// file (such as a FIFO or socket). Nonexistent paths are accepted.
pub fn reject_existing_non_regular_target(path: &Path, label: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(format!(
                    "{label} '{}' must not be a symlink or reparse point",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!(
                    "{label} '{}' exists and is not a regular file",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed inspecting {label} '{}': {e}",
            path.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn bounded_reader_enforces_size_regular_file_and_owner_only_secret_checks() {
        let dir = std::env::temp_dir().join(format!(
            "wardline_mcp_fs_safe_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let regular = dir.join("ok.txt");
        std::fs::write(&regular, b"0123456789").unwrap();
        assert_eq!(
            read_regular_file_bounded(&regular, 10, "test").unwrap(),
            b"0123456789"
        );
        let over = read_regular_file_bounded(&regular, 9, "test").unwrap_err();
        assert!(over.contains("exceeds maximum size"));

        // Directories must be rejected as non-regular files.
        assert!(read_regular_file_bounded(&dir, 1024, "dir").is_err());
        assert!(reject_existing_non_regular_target(&dir, "dir").is_err());

        // Owner-only secret file written via write_secret_file_owner_only loads into Zeroizing.
        let secret = dir.join("secret.key");
        wardline_vault::write_secret_file_owner_only(&secret, b"secret-key-bytes").unwrap();
        let loaded = read_secret_file_bounded(&secret, MAX_SEED_BYTES, "holder key").unwrap();
        assert_eq!(loaded.as_slice(), b"secret-key-bytes");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&regular, &link).unwrap();
            assert!(read_regular_file_bounded(&link, 1024, "link").is_err());
            assert!(reject_existing_non_regular_target(&link, "link").is_err());

            let world = dir.join("world.key");
            std::fs::write(&world, b"exposed-key").unwrap();
            std::fs::set_permissions(&world, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_secret_file_bounded(&world, MAX_SEED_BYTES, "holder key").is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
