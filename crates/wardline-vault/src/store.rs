#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wardline_platform::acl::write_secret_file_owner_only;
use wardline_platform::flock::ExclusiveFileLock;
use zeroize::{Zeroize, Zeroizing};

use crate::acl::{protect_path_owner_only, verify_owner_only_file};
use crate::dpapi::{dpapi_protect, dpapi_unprotect, SecretBytes};
use crate::scrub::expand_secret_scrub_variants;
use crate::VaultError;

const MASTER_ENTROPY: &[u8] = b"wardline.vault.master.v1";
const VAULT_LOCK_FILE: &str = ".vault.lock";
const MAX_SECRET_FILE_BYTES: usize = 1024 * 1024;
const MAX_VAULT_KEY_BYTES: usize = 1024 * 1024;
const MAX_VAULT_DB_BYTES: usize = 16 * 1024 * 1024;
const MAX_JOURNAL_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretGrant {
    pub grant_id: String,
    pub host_pattern: String,
    pub path_prefix: String,
    pub header_name: String,
    pub value_prefix: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub expires_at_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedVaultEntry {
    grant: SecretGrant,
    nonce_b64: String,
    ciphertext_b64: String,
    #[serde(default = "default_entry_aad_version")]
    aad_version: u8,
}

fn default_entry_aad_version() -> u8 {
    1
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultFile {
    version: u32,
    entries: BTreeMap<String, EncryptedVaultEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RotationJournal {
    staged_key_file: String,
    staged_db_file: String,
}

struct MasterKeyState {
    key: SecretBytes,
    disk_hash: [u8; 32],
}

type CachedSecrets = ([u8; 32], [u8; 32], Vec<(String, SecretBytes)>);

#[allow(dead_code)]
enum VaultIoGuard<'a> {
    // Fields drop in declaration order: release OS file lock BEFORE in-process RwLock.
    Read(ExclusiveFileLock, RwLockReadGuard<'a, ()>),
    Write(ExclusiveFileLock, RwLockWriteGuard<'a, ()>),
}

pub struct VaultStore {
    dir: PathBuf,
    master_key: RwLock<MasterKeyState>,
    io_lock: RwLock<()>,
    scrub_cache: Mutex<Option<CachedSecrets>>,
}

impl std::fmt::Debug for VaultStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultStore")
            .field("dir", &self.dir)
            .field("master_key", &"<REDACTED>")
            .finish()
    }
}

impl Drop for VaultStore {
    fn drop(&mut self) {
        if let Ok(mut cache) = self.scrub_cache.lock() {
            *cache = None;
        }
    }
}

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
const fn unix_safe_open_flags() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000 | 0o4000 | 0o2000000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000 | 0o4000 | 0o2000000
    }
    #[cfg(target_os = "macos")]
    {
        0x0100 | 0x0004 | 0x1000000
    }
    #[cfg(target_os = "freebsd")]
    {
        0x0100 | 0x0004 | 0x100000
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        0
    }
}

fn open_regular_file_no_follow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_safe_open_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

fn verify_optional_regular_owner_only(path: &Path, label: &str) -> Result<bool, VaultError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(VaultError::Crypto(format!(
                    "{label} '{}' must not be a symlink or reparse point",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(VaultError::Crypto(format!(
                    "{label} '{}' must be a regular file",
                    path.display()
                )));
            }
            verify_owner_only_file(path)?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(VaultError::Io(e)),
    }
}

fn read_bounded_owner_only_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let file = open_regular_file_no_follow(path)?;
    let opened_meta = file.metadata()?;
    if is_symlink_or_reparse(&opened_meta) {
        return Err(VaultError::Crypto(format!(
            "{label} '{}' must not be a symlink or reparse point",
            path.display()
        )));
    }
    if !opened_meta.is_file() {
        return Err(VaultError::Crypto(format!(
            "{label} '{}' must be a regular file",
            path.display()
        )));
    }
    if opened_meta.len() > max_bytes as u64 {
        return Err(VaultError::Crypto(format!(
            "{label} '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = opened_meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(VaultError::Crypto(format!(
                "{label} '{}' has insecure permissions (mode {mode:o})",
                path.display()
            )));
        }
        let path_meta = std::fs::symlink_metadata(path)?;
        if is_symlink_or_reparse(&path_meta)
            || path_meta.dev() != opened_meta.dev()
            || path_meta.ino() != opened_meta.ino()
        {
            return Err(VaultError::Crypto(format!(
                "{label} '{}' changed identity during open",
                path.display()
            )));
        }
    }
    verify_owner_only_file(path)?;
    let _ = wardline_platform::flock::file_identity(&file)?;

    let mut raw = Zeroizing::new(Vec::new());
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(VaultError::Crypto(format!(
            "{label} '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(raw)
}

fn acquire_vault_lock_inner(dir: &Path, exclusive: bool) -> Result<ExclusiveFileLock, VaultError> {
    let lock_path = dir.join(VAULT_LOCK_FILE);
    for attempt in 0..4 {
        match std::fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(VaultError::Crypto(format!(
                        "vault lock file '{}' must not be a symlink or reparse point",
                        lock_path.display()
                    )));
                }
                if !meta.is_file() {
                    return Err(VaultError::Crypto(format!(
                        "vault lock file '{}' must be a regular file",
                        lock_path.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(VaultError::Io(e)),
        }

        let open_existing = || {
            let mut open_opts = OpenOptions::new();
            open_opts.read(true);
            if exclusive {
                open_opts.write(true);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.custom_flags(unix_safe_open_flags());
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            open_opts.open(&lock_path)
        };

        let create_new_lock = || {
            let mut create_opts = OpenOptions::new();
            create_opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                create_opts.mode(0o600).custom_flags(unix_safe_open_flags());
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                create_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            create_opts.open(&lock_path)
        };

        let (file, created_new) = if exclusive {
            match create_new_lock() {
                Ok(f) => (f, true),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match open_existing() {
                    Ok(f) => (f, false),
                    Err(open_err) if open_err.kind() == io::ErrorKind::NotFound && attempt < 3 => {
                        continue;
                    }
                    Err(open_err) => return Err(VaultError::Io(open_err)),
                },
                Err(e) => return Err(VaultError::Io(e)),
            }
        } else {
            match open_existing() {
                Ok(f) => (f, false),
                Err(e) if e.kind() == io::ErrorKind::NotFound => match create_new_lock() {
                    Ok(f) => (f, true),
                    Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists && attempt < 3 => {
                        continue;
                    }
                    Err(ce) => return Err(VaultError::Io(ce)),
                },
                Err(e) => return Err(VaultError::Io(e)),
            }
        };

        let meta = file.metadata()?;
        if is_symlink_or_reparse(&meta) {
            return Err(VaultError::Crypto(format!(
                "vault lock file '{}' must not be a symlink or reparse point",
                lock_path.display()
            )));
        }
        if !meta.is_file() {
            return Err(VaultError::Crypto(format!(
                "vault lock file '{}' must be a regular file",
                lock_path.display()
            )));
        }

        if created_new {
            protect_path_owner_only(&lock_path)?;
        }

        let guard = if exclusive {
            ExclusiveFileLock::acquire_exclusive(file)?
        } else {
            ExclusiveFileLock::acquire_shared(file)?
        };
        verify_owner_only_file(&lock_path)?;
        return Ok(guard);
    }

    Err(VaultError::Crypto(format!(
        "failed to acquire vault lock file '{}'",
        lock_path.display()
    )))
}

fn acquire_vault_lock(dir: &Path) -> Result<ExclusiveFileLock, VaultError> {
    acquire_vault_lock_inner(dir, true)
}

fn acquire_vault_lock_shared(dir: &Path) -> Result<ExclusiveFileLock, VaultError> {
    acquire_vault_lock_inner(dir, false)
}

fn write_owner_only_atomic(target: &Path, data: &[u8]) -> Result<(), VaultError> {
    write_secret_file_owner_only(target, data).map_err(Into::into)
}

fn write_staged_file(dir: &Path, file_name: &str, data: &[u8]) -> Result<PathBuf, VaultError> {
    let path = dir.join(file_name);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            return Err(VaultError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("staged vault file '{}' already exists", path.display()),
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(VaultError::Io(e)),
    }
    write_secret_file_owner_only(&path, data)?;
    Ok(path)
}

fn validate_staged_filename(name: &str, expected_prefix: &str) -> Result<(), VaultError> {
    if !name.starts_with(expected_prefix)
        || name.len() <= expected_prefix.len()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains(':')
        || name.contains('\0')
    {
        return Err(VaultError::Crypto(format!(
            "invalid rotation journal staged filename '{name}'"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(VaultError::Crypto(format!(
            "invalid rotation journal staged filename '{name}'"
        ))),
    }
}

fn recover_pending_rotation(dir: &Path) -> Result<(), VaultError> {
    let journal_path = dir.join(".rotate.pending");
    if !verify_optional_regular_owner_only(&journal_path, "rotation journal")? {
        return Ok(());
    }
    let raw = read_bounded_owner_only_file(&journal_path, MAX_JOURNAL_BYTES, "rotation journal")?;
    let Ok(journal) = serde_json::from_slice::<RotationJournal>(&raw) else {
        let _ = std::fs::remove_file(&journal_path);
        return Ok(());
    };
    validate_staged_filename(&journal.staged_key_file, ".vault.key.next.")?;
    validate_staged_filename(&journal.staged_db_file, ".vault.enc.next.")?;

    let staged_key = dir.join(&journal.staged_key_file);
    let staged_db = dir.join(&journal.staged_db_file);
    let key_path = dir.join("vault.key");
    let db_path = dir.join("vault.enc");

    let staged_key_exists = verify_optional_regular_owner_only(&staged_key, "staged vault key")?;
    let staged_db_exists = verify_optional_regular_owner_only(&staged_db, "staged vault db")?;
    let _ = verify_optional_regular_owner_only(&key_path, "vault key")?;
    let _ = verify_optional_regular_owner_only(&db_path, "vault db")?;

    // If both staged files exist, complete the rotation atomically (key then db);
    // if only staged_db remains (crash after key rename), finish renaming staged_db;
    // otherwise clean up any leftover staged files.
    if staged_key_exists && staged_db_exists {
        std::fs::rename(&staged_key, &key_path)?;
        protect_path_owner_only(&key_path)?;
        std::fs::rename(&staged_db, &db_path)?;
        protect_path_owner_only(&db_path)?;
    } else if !staged_key_exists && staged_db_exists {
        std::fs::rename(&staged_db, &db_path)?;
        protect_path_owner_only(&db_path)?;
    } else {
        if staged_key_exists {
            let _ = std::fs::remove_file(&staged_key);
        }
        if staged_db_exists {
            let _ = std::fs::remove_file(&staged_db);
        }
    }
    let _ = std::fs::remove_file(&journal_path);
    Ok(())
}

impl VaultStore {
    pub fn open(dir: &Path) -> Result<Self, VaultError> {
        std::fs::create_dir_all(dir)?;
        protect_path_owner_only(dir)?;
        let _flock = acquire_vault_lock(dir)?;
        recover_pending_rotation(dir)?;

        let key_path = dir.join("vault.key");
        let (master_key, disk_hash) = if verify_optional_regular_owner_only(&key_path, "vault key")?
        {
            let dpapi_blob =
                read_bounded_owner_only_file(&key_path, MAX_VAULT_KEY_BYTES, "vault key")?;
            let hash = *blake3::hash(&dpapi_blob).as_bytes();
            let unsealed = dpapi_unprotect(&dpapi_blob, MASTER_ENTROPY)?;
            if unsealed.as_bytes().len() != 32 {
                return Err(VaultError::Crypto("invalid master key length".into()));
            }
            (unsealed, hash)
        } else {
            let mut raw = vec![0u8; 32];
            OsRng.fill_bytes(&mut raw);
            let sk = SecretBytes::new(raw);
            let sealed = dpapi_protect(sk.as_bytes(), MASTER_ENTROPY)?;
            let hash = *blake3::hash(&sealed).as_bytes();
            write_owner_only_atomic(&key_path, &sealed)?;
            (sk, hash)
        };

        let db_path = dir.join("vault.enc");
        if !verify_optional_regular_owner_only(&db_path, "vault db")? {
            let init = VaultFile {
                version: 2,
                entries: BTreeMap::new(),
            };
            let encoded =
                serde_json::to_vec_pretty(&init).map_err(|e| VaultError::Crypto(e.to_string()))?;
            write_owner_only_atomic(&db_path, &encoded)?;
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            master_key: RwLock::new(MasterKeyState {
                key: master_key,
                disk_hash,
            }),
            io_lock: RwLock::new(()),
            scrub_cache: Mutex::new(None),
        })
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join("vault.key")
    }

    fn db_path(&self) -> PathBuf {
        self.dir.join("vault.enc")
    }

    fn read_io(&self) -> Result<RwLockReadGuard<'_, ()>, VaultError> {
        self.io_lock
            .read()
            .map_err(|_| VaultError::Crypto("vault io lock poisoned".into()))
    }

    fn write_io(&self) -> Result<RwLockWriteGuard<'_, ()>, VaultError> {
        self.io_lock
            .write()
            .map_err(|_| VaultError::Crypto("vault io lock poisoned".into()))
    }

    fn has_pending_rotation(&self) -> bool {
        self.dir.join(".rotate.pending").symlink_metadata().is_ok()
    }

    fn recover_if_pending_locked(&self) -> Result<(), VaultError> {
        if self.has_pending_rotation() {
            recover_pending_rotation(&self.dir)?;
        }
        Ok(())
    }

    /// Acquires shared in-process `io_lock` + shared `.vault.lock` for concurrent read-only
    /// operations. If a crashed rotation journal (`.rotate.pending`) is present on disk, drops
    /// the shared locks and recovers under exclusive locks before continuing.
    fn lock_for_read(&self) -> Result<VaultIoGuard<'_>, VaultError> {
        let io_guard = self.read_io()?;
        let flock = acquire_vault_lock_shared(&self.dir)?;
        if !self.has_pending_rotation() {
            return Ok(VaultIoGuard::Read(flock, io_guard));
        }
        drop(flock);
        drop(io_guard);

        let io_guard = self.write_io()?;
        let flock = acquire_vault_lock(&self.dir)?;
        self.recover_if_pending_locked()?;
        Ok(VaultIoGuard::Write(flock, io_guard))
    }

    /// Checks whether `vault.key` on disk changed (e.g. rotated by another process) and reloads
    /// the in-memory master key + invalidates `scrub_cache` when out of date.
    /// Caller MUST hold `io_lock` and `.vault.lock` (shared or exclusive, after recovery).
    fn sync_master_key_after_recovery(&self) -> Result<[u8; 32], VaultError> {
        let dpapi_blob =
            read_bounded_owner_only_file(&self.key_path(), MAX_VAULT_KEY_BYTES, "vault key")?;
        let disk_hash = *blake3::hash(&dpapi_blob).as_bytes();
        {
            let mk = self
                .master_key
                .read()
                .map_err(|_| VaultError::Crypto("vault master_key lock poisoned".into()))?;
            if mk.disk_hash == disk_hash {
                return Ok(disk_hash);
            }
        }
        let unsealed = dpapi_unprotect(&dpapi_blob, MASTER_ENTROPY)?;
        if unsealed.as_bytes().len() != 32 {
            return Err(VaultError::Crypto("invalid master key length".into()));
        }
        let updated = {
            let mut guard = self
                .master_key
                .write()
                .map_err(|_| VaultError::Crypto("vault master_key lock poisoned".into()))?;
            if guard.disk_hash != disk_hash {
                guard.key = unsealed;
                guard.disk_hash = disk_hash;
                true
            } else {
                false
            }
        };
        if updated {
            self.clear_scrub_cache();
        }
        Ok(disk_hash)
    }

    /// Exclusive-lock helper that recovers any pending rotation journal before syncing the
    /// in-memory master key. Caller MUST hold exclusive `io_lock` and exclusive `.vault.lock`.
    fn sync_master_key_locked(&self) -> Result<[u8; 32], VaultError> {
        self.recover_if_pending_locked()?;
        self.sync_master_key_after_recovery()
    }

    fn reload_master_key_from_disk_locked(&self) -> Result<(), VaultError> {
        let dpapi_blob =
            read_bounded_owner_only_file(&self.key_path(), MAX_VAULT_KEY_BYTES, "vault key")?;
        let disk_hash = *blake3::hash(&dpapi_blob).as_bytes();
        let unsealed = dpapi_unprotect(&dpapi_blob, MASTER_ENTROPY)?;
        if unsealed.as_bytes().len() != 32 {
            return Err(VaultError::Crypto("invalid master key length".into()));
        }
        {
            let mut guard = self
                .master_key
                .write()
                .map_err(|_| VaultError::Crypto("vault master_key lock poisoned".into()))?;
            guard.key = unsealed;
            guard.disk_hash = disk_hash;
        }
        self.clear_scrub_cache();
        Ok(())
    }

    fn load_file(&self) -> Result<VaultFile, VaultError> {
        let bytes = read_bounded_owner_only_file(&self.db_path(), MAX_VAULT_DB_BYTES, "vault db")?;
        serde_json::from_slice(&bytes).map_err(|e| VaultError::Crypto(e.to_string()))
    }

    fn save_file(&self, vf: &VaultFile) -> Result<(), VaultError> {
        let json = serde_json::to_vec_pretty(vf).map_err(|e| VaultError::Crypto(e.to_string()))?;
        write_owner_only_atomic(&self.db_path(), &json)
    }

    fn entry_aad_v1(grant_id: &str) -> Vec<u8> {
        let mut aad = Vec::from(&b"wardline.vault.entry.v1\0"[..]);
        aad.extend_from_slice(grant_id.as_bytes());
        aad
    }

    /// Full-scope canonical AEAD AAD binding every grant restriction field so tampering with
    /// `vault.enc` metadata (host, path, methods, header, prefix, expiry) breaks authentication.
    fn entry_aad_v2(grant: &SecretGrant) -> Vec<u8> {
        let mut aad = Vec::with_capacity(128);
        aad.extend_from_slice(b"wardline.vault.entry.v2\0");
        for field in [
            grant.grant_id.as_str(),
            grant.host_pattern.as_str(),
            grant.path_prefix.as_str(),
            grant.header_name.as_str(),
            grant.value_prefix.as_str(),
        ] {
            aad.extend_from_slice(&(field.len() as u32).to_le_bytes());
            aad.extend_from_slice(field.as_bytes());
        }
        let mut methods_norm: Vec<String> = grant
            .methods
            .iter()
            .map(|m| m.trim().to_ascii_uppercase())
            .collect();
        methods_norm.sort();
        aad.extend_from_slice(&(methods_norm.len() as u32).to_le_bytes());
        for m in &methods_norm {
            aad.extend_from_slice(&(m.len() as u32).to_le_bytes());
            aad.extend_from_slice(m.as_bytes());
        }
        match grant.expires_at_unix {
            Some(exp) => {
                aad.push(1);
                aad.extend_from_slice(&exp.to_le_bytes());
            }
            None => aad.push(0),
        }
        aad
    }

    fn decrypt_entry(
        &self,
        grant_id: &str,
        entry: &EncryptedVaultEntry,
    ) -> Result<(SecretGrant, SecretBytes), VaultError> {
        if entry.grant.grant_id != grant_id {
            return Err(VaultError::Crypto(
                "vault entry key/grant_id mismatch (metadata tampered)".into(),
            ));
        }
        let nonce_raw = B64
            .decode(&entry.nonce_b64)
            .map_err(|e| VaultError::Crypto(e.to_string()))?;
        let ct_raw = B64
            .decode(&entry.ciphertext_b64)
            .map_err(|e| VaultError::Crypto(e.to_string()))?;
        if nonce_raw.len() != 12 {
            return Err(VaultError::Crypto("invalid AEAD nonce length".into()));
        }

        let mk = self
            .master_key
            .read()
            .map_err(|_| VaultError::Crypto("vault master_key lock poisoned".into()))?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(mk.key.as_bytes()));
        let aad = if entry.aad_version >= 2 {
            Self::entry_aad_v2(&entry.grant)
        } else {
            Self::entry_aad_v1(grant_id)
        };
        let mut pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce_raw),
                Payload {
                    msg: &ct_raw,
                    aad: &aad,
                },
            )
            .map_err(|e| VaultError::Crypto(format!("AEAD decrypt failed: {e}")))?;
        let secret = SecretBytes::new(pt.clone());
        pt.zeroize();
        Ok((entry.grant.clone(), secret))
    }

    pub fn store_secret(&self, grant: SecretGrant, secret_plain: &[u8]) -> Result<(), VaultError> {
        if secret_plain.is_empty() {
            return Err(VaultError::Crypto(
                "credential secret must not be empty".into(),
            ));
        }
        // Single canonical lock order: io_lock -> .vault.lock -> master_key
        let _io_guard = self.write_io()?;
        let _flock = acquire_vault_lock(&self.dir)?;
        self.sync_master_key_locked()?;

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let aad = Self::entry_aad_v2(&grant);
        let ct = {
            let mk = self
                .master_key
                .read()
                .map_err(|_| VaultError::Crypto("vault master_key lock poisoned".into()))?;
            let cipher = ChaCha20Poly1305::new(Key::from_slice(mk.key.as_bytes()));
            cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: secret_plain,
                        aad: &aad,
                    },
                )
                .map_err(|e| VaultError::Crypto(e.to_string()))?
        };

        let mut vf = self.load_file()?;
        vf.version = 2;
        let id = grant.grant_id.clone();
        vf.entries.insert(
            id,
            EncryptedVaultEntry {
                grant,
                nonce_b64: B64.encode(nonce_bytes),
                ciphertext_b64: B64.encode(ct),
                aad_version: 2,
            },
        );
        self.save_file(&vf)?;
        self.clear_scrub_cache();
        Ok(())
    }

    pub fn revoke_secret(&self, grant_id: &str) -> Result<bool, VaultError> {
        let _io_guard = self.write_io()?;
        let _flock = acquire_vault_lock(&self.dir)?;
        self.recover_if_pending_locked()?;
        let mut vf = self.load_file()?;
        let removed = vf.entries.remove(grant_id).is_some();
        if removed {
            self.save_file(&vf)?;
            self.clear_scrub_cache();
        }
        Ok(removed)
    }

    pub fn clear_scrub_cache(&self) {
        if let Ok(mut cache) = self.scrub_cache.lock() {
            *cache = None;
        }
    }

    pub fn unseal_secret(&self, grant_id: &str) -> Result<(SecretGrant, SecretBytes), VaultError> {
        let _io_guard = self.lock_for_read()?;
        self.sync_master_key_after_recovery()?;
        let vf = self.load_file()?;
        let entry = vf
            .entries
            .get(grant_id)
            .ok_or_else(|| VaultError::NotFound(grant_id.to_string()))?;
        self.decrypt_entry(grant_id, entry)
    }

    pub fn list_grants(&self) -> Result<Vec<SecretGrant>, VaultError> {
        let _io_guard = self.lock_for_read()?;
        let vf = self.load_file()?;
        Ok(vf.entries.into_values().map(|e| e.grant).collect())
    }

    pub fn all_secrets_for_scrubbing(&self) -> Result<Vec<(String, SecretBytes)>, VaultError> {
        let _io_guard = self.lock_for_read()?;
        let key_hash = self.sync_master_key_after_recovery()?;
        let db_bytes =
            read_bounded_owner_only_file(&self.db_path(), MAX_VAULT_DB_BYTES, "vault db")?;
        let db_hash = *blake3::hash(&db_bytes).as_bytes();

        if let Ok(cache) = self.scrub_cache.lock() {
            if let Some((cached_key_hash, cached_db_hash, ref entries)) = *cache {
                if cached_key_hash == key_hash && cached_db_hash == db_hash {
                    return Ok(entries
                        .iter()
                        .map(|(gid, sb)| (gid.clone(), SecretBytes::new(sb.as_bytes().to_vec())))
                        .collect());
                }
            }
        }

        let vf: VaultFile =
            serde_json::from_slice(&db_bytes).map_err(|e| VaultError::Crypto(e.to_string()))?;
        let mut fresh_raw = Vec::with_capacity(vf.entries.len());
        for (grant_id, entry) in &vf.entries {
            let (_, secret) = self.decrypt_entry(grant_id, entry)?;
            fresh_raw.push((grant_id.clone(), secret));
        }
        let fresh = expand_secret_scrub_variants(fresh_raw);

        let result = fresh
            .iter()
            .map(|(gid, sb)| (gid.clone(), SecretBytes::new(sb.as_bytes().to_vec())))
            .collect();
        if let Ok(mut cache) = self.scrub_cache.lock() {
            *cache = Some((key_hash, db_hash, fresh));
        }
        Ok(result)
    }

    pub fn store_secret_from_file(
        &self,
        grant: SecretGrant,
        secret_file: &Path,
    ) -> Result<(), VaultError> {
        let mut raw =
            read_bounded_owner_only_file(secret_file, MAX_SECRET_FILE_BYTES, "secret file")?;
        while matches!(raw.last(), Some(b'\n' | b'\r')) {
            raw.pop();
        }
        self.store_secret(grant, &raw)
    }

    /// Generates a fresh 256-bit master key, seals it under host custody, re-encrypts all vault
    /// entries with v2 full-scope AEAD AAD and fresh nonces, and commits crash-safely via a
    /// recoverable rotation journal.
    pub fn rotate_master_key(&self) -> Result<usize, VaultError> {
        let _io_guard = self.write_io()?;
        let _flock = acquire_vault_lock(&self.dir)?;
        self.sync_master_key_locked()?;

        let old_vf = self.load_file()?;
        let mut decrypted = Vec::with_capacity(old_vf.entries.len());
        for (grant_id, entry) in &old_vf.entries {
            decrypted.push(self.decrypt_entry(grant_id, entry)?);
        }

        let mut raw_new = vec![0u8; 32];
        OsRng.fill_bytes(&mut raw_new);
        let new_mk = SecretBytes::new(raw_new);
        let sealed = dpapi_protect(new_mk.as_bytes(), MASTER_ENTROPY)?;
        let new_disk_hash = *blake3::hash(&sealed).as_bytes();
        let new_cipher = ChaCha20Poly1305::new(Key::from_slice(new_mk.as_bytes()));

        let mut new_entries = BTreeMap::new();
        for (grant, secret) in decrypted {
            let mut nonce_bytes = [0u8; 12];
            OsRng.fill_bytes(&mut nonce_bytes);
            let aad = Self::entry_aad_v2(&grant);
            let ct = new_cipher
                .encrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: secret.as_bytes(),
                        aad: &aad,
                    },
                )
                .map_err(|e| VaultError::Crypto(e.to_string()))?;
            let id = grant.grant_id.clone();
            new_entries.insert(
                id,
                EncryptedVaultEntry {
                    grant,
                    nonce_b64: B64.encode(nonce_bytes),
                    ciphertext_b64: B64.encode(ct),
                    aad_version: 2,
                },
            );
        }

        let count = new_entries.len();
        let new_vf = VaultFile {
            version: 2,
            entries: new_entries,
        };
        let new_db_json =
            serde_json::to_vec_pretty(&new_vf).map_err(|e| VaultError::Crypto(e.to_string()))?;

        let tx_id = Uuid::new_v4();
        let staged_key_name = format!(".vault.key.next.{tx_id}");
        let staged_db_name = format!(".vault.enc.next.{tx_id}");
        let staged_key = write_staged_file(&self.dir, &staged_key_name, &sealed)?;
        let staged_db = match write_staged_file(&self.dir, &staged_db_name, &new_db_json) {
            Ok(p) => p,
            Err(e) => {
                let _ = std::fs::remove_file(&staged_key);
                return Err(e);
            }
        };

        let journal = RotationJournal {
            staged_key_file: staged_key_name,
            staged_db_file: staged_db_name,
        };
        let journal_bytes =
            serde_json::to_vec(&journal).map_err(|e| VaultError::Crypto(e.to_string()))?;
        let journal_path = self.dir.join(".rotate.pending");
        if let Err(e) = write_owner_only_atomic(&journal_path, &journal_bytes) {
            let _ = std::fs::remove_file(&staged_key);
            let _ = std::fs::remove_file(&staged_db);
            return Err(e);
        }

        let key_path = self.key_path();
        let db_path = self.db_path();
        if let Err(e) = verify_optional_regular_owner_only(&key_path, "vault key")
            .and_then(|_| verify_optional_regular_owner_only(&db_path, "vault db"))
        {
            let _ = std::fs::remove_file(&journal_path);
            let _ = std::fs::remove_file(&staged_key);
            let _ = std::fs::remove_file(&staged_db);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&staged_key, &key_path) {
            let _ = std::fs::remove_file(&journal_path);
            let _ = std::fs::remove_file(&staged_key);
            let _ = std::fs::remove_file(&staged_db);
            return Err(VaultError::Io(e));
        }

        // `vault.key` has now switched on disk; if any subsequent step fails, immediately reload
        // `self.master_key` from disk and clear `scrub_cache` so in-memory state matches disk.
        let finish_res: Result<(), VaultError> = (|| {
            protect_path_owner_only(&key_path)?;
            std::fs::rename(&staged_db, &db_path)?;
            protect_path_owner_only(&db_path)?;
            let _ = std::fs::remove_file(&journal_path);
            Ok(())
        })();
        if let Err(err) = finish_res {
            let _ = self.reload_master_key_from_disk_locked();
            self.clear_scrub_cache();
            return Err(err);
        }

        {
            let mut guard = self
                .master_key
                .write()
                .map_err(|_| VaultError::Crypto("vault master_key lock poisoned".into()))?;
            guard.key = new_mk;
            guard.disk_hash = new_disk_hash;
        }
        self.clear_scrub_cache();
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::current_user_sid_string;

    fn sample_grant(id: &str) -> SecretGrant {
        SecretGrant {
            grant_id: id.into(),
            host_pattern: "api.github.com".into(),
            path_prefix: "/repos".into(),
            header_name: "Authorization".into(),
            value_prefix: "Bearer ".into(),
            methods: vec!["GET".into()],
            expires_at_unix: None,
        }
    }

    #[test]
    fn dpapi_master_key_persists_across_reopen_with_protected_dacl() {
        let dir = std::env::temp_dir().join(format!("wardline_vault_test_{}", Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);

        let sid = current_user_sid_string().unwrap();
        assert!(sid.starts_with("S-1-") || sid.starts_with("uid:"));

        {
            let vault = VaultStore::open(&dir).unwrap();
            vault
                .store_secret(sample_grant("github_ro"), b"ghp_TestSecretXYZ")
                .unwrap();
        }

        let reopened = VaultStore::open(&dir).unwrap();
        let (grant, secret) = reopened.unseal_secret("github_ro").unwrap();
        assert_eq!(grant.host_pattern, "api.github.com");
        assert_eq!(secret.as_bytes(), b"ghp_TestSecretXYZ");

        let dbg_vault = format!("{reopened:?}");
        let dbg_secret = format!("{secret:?}");
        assert!(!dbg_vault.contains("ghp_TestSecretXYZ"));
        assert!(dbg_vault.contains("REDACTED"));
        assert!(!dbg_secret.contains("ghp_TestSecretXYZ"));
        assert!(dbg_secret.contains("REDACTED"));

        assert_eq!(reopened.rotate_master_key().unwrap(), 1);
        let reopened2 = VaultStore::open(&dir).unwrap();
        let (_, secret2) = reopened2.unseal_secret("github_ro").unwrap();
        assert_eq!(secret2.as_bytes(), b"ghp_TestSecretXYZ");

        assert!(reopened2.revoke_secret("github_ro").unwrap());
        assert!(!reopened2.revoke_secret("github_ro").unwrap());
        assert!(matches!(
            reopened2.unseal_secret("github_ro"),
            Err(VaultError::NotFound(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_scope_aead_aad_detects_grant_metadata_tampering() {
        let dir = std::env::temp_dir().join(format!("wardline_vault_aad_{}", Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);

        let vault = VaultStore::open(&dir).unwrap();
        vault
            .store_secret(sample_grant("gh_aad"), b"ghp_BoundToGithub")
            .unwrap();

        // Tamper host_pattern in vault.enc JSON from api.github.com -> evil.example
        let enc_path = dir.join("vault.enc");
        let tampered = std::fs::read_to_string(&enc_path)
            .unwrap()
            .replace("api.github.com", "evil.example");
        std::fs::write(&enc_path, tampered).unwrap();

        let err = vault.unseal_secret("gh_aad").unwrap_err();
        assert!(matches!(err, VaultError::Crypto(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_safe_rotation_journal_recovers_interrupted_rotation() {
        let dir = std::env::temp_dir().join(format!("wardline_vault_rec_{}", Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);

        let vault = VaultStore::open(&dir).unwrap();
        vault
            .store_secret(sample_grant("k1"), b"secret_val_recover")
            .unwrap();

        // Simulate crash right after staging new key + db and writing `.rotate.pending`.
        let mut raw_new = vec![0x77u8; 32];
        let new_mk = SecretBytes::new(raw_new.clone());
        raw_new.zeroize();
        let sealed_new = dpapi_protect(new_mk.as_bytes(), MASTER_ENTROPY).unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(new_mk.as_bytes()));
        let grant = sample_grant("k1");
        let nonce = [0x11u8; 12];
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: b"secret_val_recover",
                    aad: &VaultStore::entry_aad_v2(&grant),
                },
            )
            .unwrap();
        let mut entries = BTreeMap::new();
        entries.insert(
            "k1".to_string(),
            EncryptedVaultEntry {
                grant,
                nonce_b64: B64.encode(nonce),
                ciphertext_b64: B64.encode(ct),
                aad_version: 2,
            },
        );
        let new_vf = VaultFile {
            version: 2,
            entries,
        };
        write_staged_file(&dir, ".vault.key.next.sim", &sealed_new).unwrap();
        write_staged_file(
            &dir,
            ".vault.enc.next.sim",
            &serde_json::to_vec_pretty(&new_vf).unwrap(),
        )
        .unwrap();
        let journal = RotationJournal {
            staged_key_file: ".vault.key.next.sim".into(),
            staged_db_file: ".vault.enc.next.sim".into(),
        };
        write_owner_only_atomic(
            &dir.join(".rotate.pending"),
            &serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();

        let recovered = VaultStore::open(&dir).unwrap();
        let (_, sec) = recovered.unseal_secret("k1").unwrap();
        assert_eq!(sec.as_bytes(), b"secret_val_recover");
        assert!(!dir.join(".rotate.pending").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_empty_secret_in_store_and_from_file() {
        let dir = std::env::temp_dir().join(format!("wardline_vault_empty_{}", Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);

        let vault = VaultStore::open(&dir).unwrap();
        let err = vault
            .store_secret(sample_grant("empty_direct"), b"")
            .unwrap_err();
        assert!(matches!(err, VaultError::Crypto(ref m) if m.contains("must not be empty")));

        let empty_file = dir.join("empty_secret.txt");
        std::fs::write(&empty_file, b"\r\n").unwrap();
        protect_path_owner_only(&empty_file).unwrap();
        let file_err = vault
            .store_secret_from_file(sample_grant("empty_file"), &empty_file)
            .unwrap_err();
        assert!(matches!(file_err, VaultError::Crypto(ref m) if m.contains("must not be empty")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_readers_and_writers_operate_safely_with_rwlock_and_shared_flock() {
        use std::sync::{Arc, Barrier};

        let dir = std::env::temp_dir().join(format!("wardline_vault_conc_{}", Uuid::new_v4()));
        let _ = std::fs::remove_dir_all(&dir);

        let vault = Arc::new(VaultStore::open(&dir).unwrap());
        let shared_secret = concat!("wl_test_", "ConcurrentReadToken99").as_bytes();
        let dyn_secret = concat!("wl_test_", "DynamicWriteToken42").as_bytes();
        vault
            .store_secret(sample_grant("shared_key"), shared_secret)
            .unwrap();

        let thread_count = 12usize;
        let barrier = Arc::new(Barrier::new(thread_count));
        let mut handles = Vec::with_capacity(thread_count);

        for tid in 0..thread_count {
            let v = Arc::clone(&vault);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for iter in 0..8usize {
                    if tid == 0 && iter.is_multiple_of(4) {
                        let gid = format!("dyn_{iter}");
                        v.store_secret(sample_grant(&gid), dyn_secret)
                            .expect("writer store_secret");
                    } else {
                        let (_, sec) = v.unseal_secret("shared_key").expect("reader unseal");
                        assert_eq!(sec.as_bytes(), shared_secret);
                        let grants = v.list_grants().expect("reader list_grants");
                        assert!(grants.iter().any(|g| g.grant_id == "shared_key"));
                        let all = v
                            .all_secrets_for_scrubbing()
                            .expect("reader all_secrets_for_scrubbing");
                        assert!(
                            all.iter()
                                .any(|(gid, sb)| gid == "shared_key"
                                    && sb.as_bytes() == shared_secret)
                        );
                    }
                }
            }));
        }

        for h in handles {
            h.join().expect("vault worker thread panicked");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
