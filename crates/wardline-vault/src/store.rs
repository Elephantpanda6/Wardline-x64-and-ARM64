use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::acl::{protect_path_owner_only, verify_owner_only_file};
use crate::dpapi::{dpapi_protect, dpapi_unprotect, SecretBytes};
use crate::VaultError;

const MASTER_ENTROPY: &[u8] = b"wardline.vault.master.v1";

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

type CachedSecrets = (u64, Option<SystemTime>, Vec<(String, SecretBytes)>);

pub struct VaultStore {
    dir: PathBuf,
    master_key: RwLock<SecretBytes>,
    io_lock: Mutex<()>,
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

fn write_owner_only_atomic(dir: &Path, target: &Path, data: &[u8]) -> Result<(), VaultError> {
    let tmp_name = format!(
        ".{}.tmp.{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vault"),
        Uuid::new_v4()
    );
    let tmp_path = dir.join(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f: File = opts.open(&tmp_path)?;
    let write_res = f.write_all(data).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(VaultError::Io(e));
    }
    if let Err(e) = protect_path_owner_only(&tmp_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    std::fs::rename(&tmp_path, target)?;
    protect_path_owner_only(target)?;
    Ok(())
}

fn write_staged_file(dir: &Path, file_name: &str, data: &[u8]) -> Result<PathBuf, VaultError> {
    let path = dir.join(file_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path)?;
    let write_res = f.write_all(data).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&path);
        return Err(VaultError::Io(e));
    }
    protect_path_owner_only(&path)?;
    Ok(path)
}

fn recover_pending_rotation(dir: &Path) -> Result<(), VaultError> {
    let journal_path = dir.join(".rotate.pending");
    if !journal_path.exists() {
        return Ok(());
    }
    let raw = std::fs::read(&journal_path)?;
    let Ok(journal) = serde_json::from_slice::<RotationJournal>(&raw) else {
        let _ = std::fs::remove_file(&journal_path);
        return Ok(());
    };
    let staged_key = dir.join(&journal.staged_key_file);
    let staged_db = dir.join(&journal.staged_db_file);
    let key_path = dir.join("vault.key");
    let db_path = dir.join("vault.enc");

    // If both staged files exist, complete the rotation atomically (key then db);
    // if only staged_db remains (crash after key rename), finish renaming staged_db;
    // otherwise clean up any leftover staged files.
    if staged_key.exists() && staged_db.exists() {
        std::fs::rename(&staged_key, &key_path)?;
        protect_path_owner_only(&key_path)?;
        std::fs::rename(&staged_db, &db_path)?;
        protect_path_owner_only(&db_path)?;
    } else if !staged_key.exists() && staged_db.exists() {
        std::fs::rename(&staged_db, &db_path)?;
        protect_path_owner_only(&db_path)?;
    } else {
        let _ = std::fs::remove_file(&staged_key);
        let _ = std::fs::remove_file(&staged_db);
    }
    let _ = std::fs::remove_file(&journal_path);
    Ok(())
}

impl VaultStore {
    pub fn open(dir: &Path) -> Result<Self, VaultError> {
        std::fs::create_dir_all(dir)?;
        protect_path_owner_only(dir)?;
        recover_pending_rotation(dir)?;

        let key_path = dir.join("vault.key");
        let master_key = if key_path.exists() {
            let dpapi_blob = std::fs::read(&key_path)?;
            let unsealed = dpapi_unprotect(&dpapi_blob, MASTER_ENTROPY)?;
            if unsealed.as_bytes().len() != 32 {
                return Err(VaultError::Crypto("invalid master key length".into()));
            }
            unsealed
        } else {
            let mut raw = vec![0u8; 32];
            OsRng.fill_bytes(&mut raw);
            let sk = SecretBytes::new(raw);
            let sealed = dpapi_protect(sk.as_bytes(), MASTER_ENTROPY)?;
            write_owner_only_atomic(dir, &key_path, &sealed)?;
            sk
        };

        let db_path = dir.join("vault.enc");
        if !db_path.exists() {
            let init = VaultFile {
                version: 2,
                entries: BTreeMap::new(),
            };
            let encoded =
                serde_json::to_vec_pretty(&init).map_err(|e| VaultError::Crypto(e.to_string()))?;
            write_owner_only_atomic(dir, &db_path, &encoded)?;
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            master_key: RwLock::new(master_key),
            io_lock: Mutex::new(()),
            scrub_cache: Mutex::new(None),
        })
    }

    fn db_path(&self) -> PathBuf {
        self.dir.join("vault.enc")
    }

    fn load_file(&self) -> Result<VaultFile, VaultError> {
        let bytes = std::fs::read(self.db_path())?;
        serde_json::from_slice(&bytes).map_err(|e| VaultError::Crypto(e.to_string()))
    }

    fn save_file(&self, vf: &VaultFile) -> Result<(), VaultError> {
        let json = serde_json::to_vec_pretty(vf).map_err(|e| VaultError::Crypto(e.to_string()))?;
        write_owner_only_atomic(&self.dir, &self.db_path(), &json)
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
        let cipher = ChaCha20Poly1305::new(Key::from_slice(mk.as_bytes()));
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
        let mk = self
            .master_key
            .read()
            .map_err(|_| VaultError::Crypto("vault master_key lock poisoned".into()))?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(mk.as_bytes()));
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let aad = Self::entry_aad_v2(&grant);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: secret_plain,
                    aad: &aad,
                },
            )
            .map_err(|e| VaultError::Crypto(e.to_string()))?;

        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|_| VaultError::Crypto("vault io lock poisoned".into()))?;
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
        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|_| VaultError::Crypto("vault io lock poisoned".into()))?;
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
        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|_| VaultError::Crypto("vault io lock poisoned".into()))?;
        let vf = self.load_file()?;
        let entry = vf
            .entries
            .get(grant_id)
            .ok_or_else(|| VaultError::NotFound(grant_id.to_string()))?;
        self.decrypt_entry(grant_id, entry)
    }

    pub fn list_grants(&self) -> Result<Vec<SecretGrant>, VaultError> {
        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|_| VaultError::Crypto("vault io lock poisoned".into()))?;
        let vf = self.load_file()?;
        Ok(vf.entries.into_values().map(|e| e.grant).collect())
    }

    pub fn all_secrets_for_scrubbing(&self) -> Result<Vec<(String, SecretBytes)>, VaultError> {
        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|_| VaultError::Crypto("vault io lock poisoned".into()))?;
        let meta = std::fs::metadata(self.db_path())?;
        let file_len = meta.len();
        let modified = meta.modified().ok();

        if let Ok(cache) = self.scrub_cache.lock() {
            if let Some((cached_len, cached_mod, ref entries)) = *cache {
                if cached_len == file_len && cached_mod == modified {
                    return Ok(entries
                        .iter()
                        .map(|(gid, sb)| (gid.clone(), SecretBytes::new(sb.as_bytes().to_vec())))
                        .collect());
                }
            }
        }

        let vf = self.load_file()?;
        let mut fresh = Vec::with_capacity(vf.entries.len());
        for (grant_id, entry) in &vf.entries {
            let (_, secret) = self.decrypt_entry(grant_id, entry)?;
            fresh.push((grant_id.clone(), secret));
        }

        let result = fresh
            .iter()
            .map(|(gid, sb)| (gid.clone(), SecretBytes::new(sb.as_bytes().to_vec())))
            .collect();
        if let Ok(mut cache) = self.scrub_cache.lock() {
            *cache = Some((file_len, modified, fresh));
        }
        Ok(result)
    }

    pub fn store_secret_from_file(
        &self,
        grant: SecretGrant,
        secret_file: &Path,
    ) -> Result<(), VaultError> {
        verify_owner_only_file(secret_file)?;
        let mut raw = std::fs::read(secret_file)?;
        while matches!(raw.last(), Some(b'\n' | b'\r')) {
            raw.pop();
        }
        let res = self.store_secret(grant, &raw);
        raw.zeroize();
        res
    }

    /// Generates a fresh 256-bit master key, seals it under host custody, re-encrypts all vault
    /// entries with v2 full-scope AEAD AAD and fresh nonces, and commits crash-safely via a
    /// recoverable rotation journal.
    pub fn rotate_master_key(&self) -> Result<usize, VaultError> {
        let _io_guard = self
            .io_lock
            .lock()
            .map_err(|_| VaultError::Crypto("vault io lock poisoned".into()))?;
        let old_vf = self.load_file()?;
        let mut decrypted = Vec::with_capacity(old_vf.entries.len());
        for (grant_id, entry) in &old_vf.entries {
            decrypted.push(self.decrypt_entry(grant_id, entry)?);
        }

        let mut raw_new = vec![0u8; 32];
        OsRng.fill_bytes(&mut raw_new);
        let new_mk = SecretBytes::new(raw_new);
        let sealed = dpapi_protect(new_mk.as_bytes(), MASTER_ENTROPY)?;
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
        write_owner_only_atomic(&self.dir, &journal_path, &journal_bytes)?;

        let key_path = self.dir.join("vault.key");
        let db_path = self.db_path();
        std::fs::rename(&staged_key, &key_path)?;
        protect_path_owner_only(&key_path)?;
        std::fs::rename(&staged_db, &db_path)?;
        protect_path_owner_only(&db_path)?;
        let _ = std::fs::remove_file(&journal_path);

        {
            let mut guard = self
                .master_key
                .write()
                .map_err(|_| VaultError::Crypto("vault master_key lock poisoned".into()))?;
            *guard = new_mk;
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
        std::fs::write(
            dir.join(".rotate.pending"),
            serde_json::to_vec(&journal).unwrap(),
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
}
