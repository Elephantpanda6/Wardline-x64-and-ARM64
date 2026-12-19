#[cfg(windows)]
use std::ptr::{null, null_mut};

#[cfg(windows)]
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HLOCAL};
#[cfg(windows)]
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use zeroize::Zeroize;

use crate::memlock::LockedBuffer;
use crate::PlatformError;

#[cfg(windows)]
pub fn protect_master_blob(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, PlatformError> {
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())
            .map_err(|_| PlatformError::Crypto("plaintext exceeds DPAPI size limit".into()))?,
        pbData: plaintext.as_ptr().cast_mut(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len())
            .map_err(|_| PlatformError::Crypto("entropy exceeds DPAPI size limit".into()))?,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &data_in,
            null(),
            if entropy.is_empty() {
                null()
            } else {
                &entropy_blob
            },
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(PlatformError::Win32(err, "CryptProtectData failed".into()));
    }

    let out = if data_out.cbData == 0 {
        Vec::new()
    } else if data_out.pbData.is_null() {
        return Err(PlatformError::Crypto(
            "CryptProtectData returned null buffer with non-zero length".into(),
        ));
    } else {
        unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize) }.to_vec()
    };
    if !data_out.pbData.is_null() {
        unsafe {
            let _ = LocalFree(data_out.pbData as HLOCAL);
        }
    }
    Ok(out)
}

#[cfg(windows)]
pub fn unprotect_master_blob(
    ciphertext: &[u8],
    entropy: &[u8],
) -> Result<LockedBuffer, PlatformError> {
    let data_in = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len())
            .map_err(|_| PlatformError::Crypto("ciphertext exceeds DPAPI size limit".into()))?,
        pbData: ciphertext.as_ptr().cast_mut(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len())
            .map_err(|_| PlatformError::Crypto("entropy exceeds DPAPI size limit".into()))?,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut data_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            null_mut(),
            if entropy.is_empty() {
                null()
            } else {
                &entropy_blob
            },
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut data_out,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(PlatformError::Win32(
            err,
            "CryptUnprotectData failed".into(),
        ));
    }

    let secret = if data_out.cbData == 0 {
        LockedBuffer::new(Vec::new())
    } else if data_out.pbData.is_null() {
        return Err(PlatformError::Crypto(
            "CryptUnprotectData returned null buffer with non-zero length".into(),
        ));
    } else {
        let plain_slice =
            unsafe { std::slice::from_raw_parts_mut(data_out.pbData, data_out.cbData as usize) };
        let buf = LockedBuffer::new(plain_slice.to_vec());
        plain_slice.zeroize();
        buf
    };
    if !data_out.pbData.is_null() {
        unsafe {
            let _ = LocalFree(data_out.pbData as HLOCAL);
        }
    }
    Ok(secret)
}

#[cfg(unix)]
const UNIX_WRAP_MAGIC_V1: &[u8; 4] = b"WLV1";
#[cfg(unix)]
const UNIX_WRAP_MAGIC_V2: &[u8; 4] = b"WLV2";

#[cfg(unix)]
fn unix_custody_key_path() -> Result<std::path::PathBuf, PlatformError> {
    if let Ok(explicit_path) = std::env::var("WARDLINE_CUSTODY_KEY_PATH") {
        let trimmed = explicit_path.trim();
        if !trimmed.is_empty() {
            return Ok(std::path::PathBuf::from(trimmed));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(std::path::PathBuf::from(trimmed)
                .join("wardline")
                .join("custody.key"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Ok(std::path::PathBuf::from(trimmed)
                .join(".local")
                .join("share")
                .join("wardline")
                .join("custody.key"));
        }
    }
    let uid = unsafe { libc::geteuid() };
    Ok(std::env::temp_dir()
        .join(format!("wardline-custody-{uid}"))
        .join("custody.key"))
}

/// Verifies an existing custody parent directory (or creates it with `0o700`) is not a symlink,
/// is a directory owned by the current effective UID, and has zero group/other permission bits.
#[cfg(unix)]
fn verify_or_create_unix_custody_dir(parent: &std::path::Path) -> Result<(), PlatformError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    match std::fs::symlink_metadata(parent) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        Err(e) => return Err(PlatformError::Io(e)),
    }

    let meta = std::fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() {
        return Err(PlatformError::ReparseBlocked(format!(
            "custody key directory '{}' must not be a symlink",
            parent.display()
        )));
    }
    if !meta.is_dir() {
        return Err(PlatformError::Denied(format!(
            "custody key parent '{}' is not a directory",
            parent.display()
        )));
    }
    let my_uid = unsafe { libc::geteuid() };
    if meta.uid() != my_uid {
        return Err(PlatformError::InsecurePermissions(format!(
            "custody key directory '{}' owned by uid {} (expected {my_uid})",
            parent.display(),
            meta.uid()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(PlatformError::InsecurePermissions(format!(
            "custody key directory '{}' has group/other permissions {:o}",
            parent.display(),
            mode
        )));
    }
    Ok(())
}

/// Opens a Unix custody key file with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies via `fstat`
/// that the open descriptor is a regular file owned by `geteuid()` with zero group/other bits,
/// and reads at most 33 bytes to verify exact 32-byte length without OOM or FIFO hangs.
#[cfg(unix)]
fn read_unix_custody_key_file(key_path: &std::path::Path) -> Result<LockedBuffer, PlatformError> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(key_path)
        .map_err(|e| {
            let is_symlink_err = e.raw_os_error() == Some(libc::ELOOP);
            #[cfg(target_os = "freebsd")]
            let is_symlink_err = is_symlink_err || e.raw_os_error() == Some(libc::EMLINK);
            if is_symlink_err {
                PlatformError::ReparseBlocked(format!(
                    "custody key '{}' must not be a symlink",
                    key_path.display()
                ))
            } else {
                PlatformError::Io(e)
            }
        })?;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
        return Err(PlatformError::Io(std::io::Error::last_os_error()));
    }
    let ftype = st.st_mode & libc::S_IFMT;
    if ftype == libc::S_IFLNK {
        return Err(PlatformError::ReparseBlocked(format!(
            "custody key '{}' must not be a symlink",
            key_path.display()
        )));
    }
    if ftype != libc::S_IFREG {
        return Err(PlatformError::Denied(format!(
            "custody key '{}' is not a regular file",
            key_path.display()
        )));
    }
    let my_uid = unsafe { libc::geteuid() };
    if st.st_uid != my_uid {
        return Err(PlatformError::InsecurePermissions(format!(
            "custody key '{}' owned by uid {} (expected {my_uid})",
            key_path.display(),
            st.st_uid
        )));
    }
    let mode = st.st_mode & 0o777;
    if (mode & 0o077) != 0 {
        return Err(PlatformError::InsecurePermissions(format!(
            "custody key '{}' has group/other permissions {:o}",
            key_path.display(),
            mode
        )));
    }

    let mut raw = Vec::with_capacity(33);
    f.take(33).read_to_end(&mut raw)?;
    if raw.len() != 32 {
        raw.zeroize();
        return Err(PlatformError::Crypto(
            "invalid unix custody key file length (expected 32 bytes)".into(),
        ));
    }
    Ok(LockedBuffer::new(raw))
}

#[cfg(unix)]
fn load_or_init_unix_custody_seed_at(
    key_path: &std::path::Path,
) -> Result<LockedBuffer, PlatformError> {
    use rand::rngs::OsRng;
    use rand::RngCore;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    if let Some(parent) = key_path.parent() {
        if !parent.as_os_str().is_empty() {
            verify_or_create_unix_custody_dir(parent)?;
        }
    }

    match std::fs::symlink_metadata(key_path) {
        Ok(_) => return read_unix_custody_key_file(key_path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(PlatformError::Io(e)),
    }

    let mut seed = vec![0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let tmp_path = key_path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)?;
    let fchmod_res = if unsafe { libc::fchmod(f.as_raw_fd(), 0o600) } != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    };
    let write_res = fchmod_res
        .and_then(|_| f.write_all(&seed))
        .and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        seed.zeroize();
        return Err(PlatformError::Io(e));
    }
    // Race-safe publish: if another process created custody.key first, load theirs.
    if std::fs::hard_link(&tmp_path, key_path).is_ok() {
        let _ = std::fs::remove_file(&tmp_path);
        return Ok(LockedBuffer::new(seed));
    }
    let _ = std::fs::remove_file(&tmp_path);
    seed.zeroize();

    read_unix_custody_key_file(key_path)
}

/// Loads or initializes a random 32-byte per-user custody root key stored in an owner-only `0700`
/// directory (`0600` file, `O_NOFOLLOW | O_NONBLOCK`), avoiding deterministic derivation from
/// world-readable host files like `/etc/machine-id`.
#[cfg(unix)]
fn load_or_init_unix_custody_seed() -> Result<LockedBuffer, PlatformError> {
    let key_path = unix_custody_key_path()?;
    load_or_init_unix_custody_seed_at(&key_path)
}

#[cfg(unix)]
fn unix_legacy_machine_wrap_key(entropy: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wardline.unix.vault.kdf.v1\0");

    if let Ok(explicit) = std::env::var("WARDLINE_VAULT_KEY") {
        if !explicit.is_empty() {
            hasher.update(b"env:");
            hasher.update(explicit.as_bytes());
            hasher.update(b"\0");
            hasher.update(entropy);
            return *hasher.finalize().as_bytes();
        }
    }

    for mid_path in ["/etc/machine-id", "/var/lib/dbus/machine-id", "/etc/hostid"] {
        if let Ok(bytes) = std::fs::read(mid_path) {
            if !bytes.is_empty() {
                hasher.update(mid_path.as_bytes());
                hasher.update(b":");
                hasher.update(&bytes);
                hasher.update(b"\0");
                break;
            }
        }
    }

    let uid = unsafe { libc::geteuid() };
    hasher.update(&uid.to_le_bytes());

    if let Ok(home) = std::env::var("HOME") {
        hasher.update(home.as_bytes());
    }
    if let Ok(host) = std::fs::read("/etc/hostname") {
        hasher.update(&host);
    }
    hasher.update(b"\0");
    hasher.update(entropy);
    *hasher.finalize().as_bytes()
}

#[cfg(unix)]
fn unix_v2_wrap_key(entropy: &[u8]) -> Result<[u8; 32], PlatformError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wardline.unix.vault.kdf.v2\0");

    if let Ok(explicit) = std::env::var("WARDLINE_VAULT_KEY") {
        if !explicit.is_empty() {
            hasher.update(b"env:");
            hasher.update(explicit.as_bytes());
            hasher.update(b"\0");
            hasher.update(entropy);
            return Ok(*hasher.finalize().as_bytes());
        }
    }

    let custody_seed = load_or_init_unix_custody_seed()?;
    let uid = unsafe { libc::geteuid() };
    hasher.update(b"seed:");
    hasher.update(custody_seed.as_bytes());
    hasher.update(&uid.to_le_bytes());
    hasher.update(b"\0");
    hasher.update(entropy);
    Ok(*hasher.finalize().as_bytes())
}

#[cfg(unix)]
fn unix_wrap_aad(version: u8, entropy: &[u8]) -> Vec<u8> {
    let prefix = if version >= 2 {
        &b"wardline.unix.vault.blob.v2\0"[..]
    } else {
        &b"wardline.unix.vault.blob.v1\0"[..]
    };
    let mut aad = Vec::from(prefix);
    aad.extend_from_slice(entropy);
    aad
}

#[cfg(unix)]
pub fn protect_master_blob(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, PlatformError> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    use rand::rngs::OsRng;
    use rand::RngCore;

    let mut key_bytes = unix_v2_wrap_key(entropy)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    key_bytes.zeroize();

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = unix_wrap_aad(2, entropy);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| PlatformError::Crypto(format!("unix vault wrap failed: {e}")))?;

    let mut out = Vec::with_capacity(4 + 12 + ct.len());
    out.extend_from_slice(UNIX_WRAP_MAGIC_V2);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

#[cfg(unix)]
pub fn unprotect_master_blob(
    ciphertext: &[u8],
    entropy: &[u8],
) -> Result<LockedBuffer, PlatformError> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

    if ciphertext.len() < 16 {
        return Err(PlatformError::Crypto(
            "invalid unix vault key blob header".into(),
        ));
    }
    let (mut key_bytes, version) = if &ciphertext[..4] == UNIX_WRAP_MAGIC_V2 {
        (unix_v2_wrap_key(entropy)?, 2u8)
    } else if &ciphertext[..4] == UNIX_WRAP_MAGIC_V1 {
        (unix_legacy_machine_wrap_key(entropy), 1u8)
    } else {
        return Err(PlatformError::Crypto(
            "invalid unix vault key blob header".into(),
        ));
    };

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    key_bytes.zeroize();

    let nonce = Nonce::from_slice(&ciphertext[4..16]);
    let aad = unix_wrap_aad(version, entropy);
    let mut pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ciphertext[16..],
                aad: &aad,
            },
        )
        .map_err(|e| PlatformError::Crypto(format!("unix vault unwrap failed: {e}")))?;

    let secret = LockedBuffer::new(pt.clone());
    pt.zeroize();
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn dpapi_roundtrip_handles_empty_and_nonempty_payloads() {
        let ct_empty = protect_master_blob(b"", b"entropy-empty").expect("protect empty");
        let pt_empty = unprotect_master_blob(&ct_empty, b"entropy-empty").expect("unprotect empty");
        assert_eq!(pt_empty.as_bytes(), b"");

        let ct = protect_master_blob(b"custody-secret-payload", b"entropy-1").expect("protect");
        let pt = unprotect_master_blob(&ct, b"entropy-1").expect("unprotect");
        assert_eq!(pt.as_bytes(), b"custody-secret-payload");
    }

    #[cfg(unix)]
    #[test]
    fn unix_custody_rejects_squatted_parent_dir_and_fifo_or_oversized_key() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        let root = std::env::temp_dir().join(format!(
            "wardline_custody_test_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).expect("create test root");

        // 1. World-readable (0755) parent dir MUST fail closed.
        let wide_dir = root.join("wide_parent");
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&wide_dir)
            .expect("create wide dir");
        std::fs::set_permissions(&wide_dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");
        assert!(matches!(
            load_or_init_unix_custody_seed_at(&wide_dir.join("custody.key")),
            Err(PlatformError::InsecurePermissions(_))
        ));

        // 2. Symlink parent dir MUST fail closed with ReparseBlocked.
        let real_0700 = root.join("real_0700");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&real_0700)
            .expect("create real 0700 dir");
        let link_dir = root.join("link_parent");
        std::os::unix::fs::symlink(&real_0700, &link_dir).expect("symlink dir");
        assert!(matches!(
            load_or_init_unix_custody_seed_at(&link_dir.join("custody.key")),
            Err(PlatformError::ReparseBlocked(_))
        ));

        // 3. FIFO at custody.key MUST fail immediately (O_NONBLOCK) with Denied.
        let fifo_dir = root.join("fifo_parent");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&fifo_dir)
            .expect("create fifo dir");
        let fifo_key = fifo_dir.join("custody.key");
        let cfifo = CString::new(fifo_key.as_os_str().as_bytes()).expect("cstr");
        assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            load_or_init_unix_custody_seed_at(&fifo_key),
            Err(PlatformError::Denied(_))
        ));

        // 4. Oversized custody.key (capped at 33 bytes) MUST fail with Crypto.
        let big_dir = root.join("big_parent");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&big_dir)
            .expect("create big dir");
        let big_key = big_dir.join("custody.key");
        std::fs::write(&big_key, vec![0x42u8; 64]).expect("write oversized key");
        std::fs::set_permissions(&big_key, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        assert!(matches!(
            load_or_init_unix_custody_seed_at(&big_key),
            Err(PlatformError::Crypto(_))
        ));

        // 5. Group-readable custody.key MUST fail with InsecurePermissions.
        let perm_dir = root.join("perm_parent");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&perm_dir)
            .expect("create perm dir");
        let perm_key = perm_dir.join("custody.key");
        std::fs::write(&perm_key, vec![0x11u8; 32]).expect("write key");
        std::fs::set_permissions(&perm_key, std::fs::Permissions::from_mode(0o640))
            .expect("chmod 0640");
        assert!(matches!(
            load_or_init_unix_custody_seed_at(&perm_key),
            Err(PlatformError::InsecurePermissions(_))
        ));

        // 6. Clean owner-only path creates 32-byte key and reloads deterministically.
        let clean_key = root.join("clean_parent").join("custody.key");
        let s1 = load_or_init_unix_custody_seed_at(&clean_key).expect("init clean seed");
        let s2 = load_or_init_unix_custody_seed_at(&clean_key).expect("reload clean seed");
        assert_eq!(s1.as_bytes().len(), 32);
        assert_eq!(s1.as_bytes(), s2.as_bytes());

        let _ = std::fs::remove_dir_all(&root);
    }
}
