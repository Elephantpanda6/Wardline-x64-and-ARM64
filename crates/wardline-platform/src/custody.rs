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

    let out =
        unsafe { std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(data_out.pbData as HLOCAL);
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

    let plain_slice =
        unsafe { std::slice::from_raw_parts_mut(data_out.pbData, data_out.cbData as usize) };
    let secret = LockedBuffer::new(plain_slice.to_vec());
    plain_slice.zeroize();
    unsafe {
        let _ = LocalFree(data_out.pbData as HLOCAL);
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

/// Loads or initializes a random 32-byte per-user custody root key stored in an owner-only `0700`
/// directory (`0600` file, `O_NOFOLLOW`), avoiding deterministic derivation from world-readable
/// host files like `/etc/machine-id`.
#[cfg(unix)]
fn load_or_init_unix_custody_seed() -> Result<LockedBuffer, PlatformError> {
    use rand::rngs::OsRng;
    use rand::RngCore;
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    let key_path = unix_custody_key_path()?;
    if let Some(parent) = key_path.parent() {
        if !parent.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }

    if key_path.exists() {
        crate::acl::verify_owner_only_file(&key_path)?;
        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&key_path)?;
        let mut raw = Vec::with_capacity(32);
        f.read_to_end(&mut raw)?;
        if raw.len() != 32 {
            raw.zeroize();
            return Err(PlatformError::Crypto(
                "invalid unix custody key file length (expected 32 bytes)".into(),
            ));
        }
        return Ok(LockedBuffer::new(raw));
    }

    let mut seed = vec![0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let tmp_path = key_path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)?;
    let write_res = f.write_all(&seed).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        seed.zeroize();
        return Err(PlatformError::Io(e));
    }
    // Race-safe publish: if another process created custody.key first, load theirs.
    if std::fs::hard_link(&tmp_path, &key_path).is_ok() {
        let _ = std::fs::remove_file(&tmp_path);
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        return Ok(LockedBuffer::new(seed));
    }
    let _ = std::fs::remove_file(&tmp_path);
    seed.zeroize();

    crate::acl::verify_owner_only_file(&key_path)?;
    let mut existing = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&key_path)?;
    let mut raw = Vec::with_capacity(32);
    existing.read_to_end(&mut raw)?;
    if raw.len() != 32 {
        raw.zeroize();
        return Err(PlatformError::Crypto(
            "invalid unix custody key file length".into(),
        ));
    }
    Ok(LockedBuffer::new(raw))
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
