#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wardline_platform::acl::protect_path_owner_only;

use crate::CertError;

const REVOKED_CERTS_TABLE: TableDefinition<&[u8; 16], &[u8]> =
    TableDefinition::new("revoked_certs");
const REVOKED_PREFIXES_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("revoked_prefixes");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrlEntry {
    pub cert_id: Uuid,
    pub revoked_at_unix: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixRevocationEntry {
    pub prefix: String,
    pub revoked_at_unix: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    #[serde(default)]
    pub revoked_ids: Vec<Uuid>,
    #[serde(default)]
    pub revoked_prefixes: Vec<String>,
}

impl RevocationList {
    pub fn from_json_file(path: &Path) -> Result<Self, CertError> {
        let raw = std::fs::read(path).map_err(|e| CertError::Storage(e.to_string()))?;
        serde_json::from_slice(&raw).map_err(|e| CertError::Encoding(e.to_string()))
    }

    pub fn save_json_file(&self, path: &Path) -> Result<(), CertError> {
        let raw =
            serde_json::to_vec_pretty(self).map_err(|e| CertError::Encoding(e.to_string()))?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| CertError::Storage(e.to_string()))?;
            }
        }
        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("revocations"),
            Uuid::new_v4()
        );
        let tmp_path = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| CertError::Storage(e.to_string()))?;
        let write_res = f.write_all(&raw).and_then(|_| f.sync_all());
        drop(f);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CertError::Storage(e.to_string()));
        }
        let _ = protect_path_owner_only(&tmp_path);
        std::fs::rename(&tmp_path, path).map_err(|e| CertError::Storage(e.to_string()))?;
        let _ = protect_path_owner_only(path);
        Ok(())
    }

    pub fn add(&mut self, id: Uuid) {
        if !self.revoked_ids.contains(&id) {
            self.revoked_ids.push(id);
        }
    }

    pub fn is_revoked(&self, id: Uuid) -> bool {
        self.revoked_ids.contains(&id)
    }

    pub fn add_prefix(&mut self, prefix: impl Into<String>) {
        let normalized = prefix.into().trim().trim_matches('/').trim().to_string();
        if !normalized.is_empty() && !self.revoked_prefixes.contains(&normalized) {
            self.revoked_prefixes.push(normalized);
        }
    }

    pub fn is_subject_revoked(&self, subject: &str) -> bool {
        self.revoked_prefixes
            .iter()
            .any(|p| crate::cert::subject_matches_prefix(subject, p))
    }
}

pub struct CrlStore {
    path: PathBuf,
}

impl CrlStore {
    fn open_db(&self) -> Result<Database, CertError> {
        let mut last_err = None;
        for attempt in 0..25 {
            match Database::create(&self.path) {
                Ok(db) => return Ok(db),
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 24 {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        }
        Err(CertError::Storage(
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "failed to open CRL database".into()),
        ))
    }

    pub fn open(path: &Path) -> Result<Self, CertError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| CertError::Storage(e.to_string()))?;
            }
        }
        let store = Self {
            path: path.to_path_buf(),
        };
        let db = store.open_db()?;
        let tx = db
            .begin_write()
            .map_err(|e| CertError::Storage(e.to_string()))?;
        {
            let _ = tx
                .open_table(REVOKED_CERTS_TABLE)
                .map_err(|e| CertError::Storage(e.to_string()))?;
            let _ = tx
                .open_table(REVOKED_PREFIXES_TABLE)
                .map_err(|e| CertError::Storage(e.to_string()))?;
        }
        tx.commit().map_err(|e| CertError::Storage(e.to_string()))?;
        Ok(store)
    }

    pub fn revoke(
        &self,
        cert_id: Uuid,
        revoked_at_unix: u64,
        reason: impl Into<String>,
    ) -> Result<(), CertError> {
        let entry = CrlEntry {
            cert_id,
            revoked_at_unix,
            reason: reason.into(),
        };
        let mut encoded = Vec::new();
        ciborium::into_writer(&entry, &mut encoded)
            .map_err(|e| CertError::Encoding(e.to_string()))?;

        let db = self.open_db()?;
        let tx = db
            .begin_write()
            .map_err(|e| CertError::Storage(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(REVOKED_CERTS_TABLE)
                .map_err(|e| CertError::Storage(e.to_string()))?;
            tbl.insert(cert_id.as_bytes(), encoded.as_slice())
                .map_err(|e| CertError::Storage(e.to_string()))?;
        }
        tx.commit().map_err(|e| CertError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_revoked(&self, cert_id: Uuid) -> Result<bool, CertError> {
        let db = self.open_db()?;
        let tx = db
            .begin_read()
            .map_err(|e| CertError::Storage(e.to_string()))?;
        let tbl = tx
            .open_table(REVOKED_CERTS_TABLE)
            .map_err(|e| CertError::Storage(e.to_string()))?;
        Ok(tbl
            .get(cert_id.as_bytes())
            .map_err(|e| CertError::Storage(e.to_string()))?
            .is_some())
    }

    pub fn list_revoked(&self) -> Result<Vec<CrlEntry>, CertError> {
        let db = self.open_db()?;
        let tx = db
            .begin_read()
            .map_err(|e| CertError::Storage(e.to_string()))?;
        let tbl = tx
            .open_table(REVOKED_CERTS_TABLE)
            .map_err(|e| CertError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl.iter().map_err(|e| CertError::Storage(e.to_string()))? {
            let (_, val) = item.map_err(|e| CertError::Storage(e.to_string()))?;
            let entry: CrlEntry = ciborium::from_reader(val.value())
                .map_err(|e| CertError::Encoding(e.to_string()))?;
            out.push(entry);
        }
        out.sort_by_key(|e| (e.revoked_at_unix, e.cert_id));
        Ok(out)
    }

    pub fn revoke_prefix(
        &self,
        prefix: &str,
        revoked_at_unix: u64,
        reason: impl Into<String>,
    ) -> Result<(), CertError> {
        let normalized = prefix.trim().trim_matches('/').trim();
        if normalized.is_empty() {
            return Err(CertError::AttenuationViolation(
                "revocation subject prefix cannot be empty".into(),
            ));
        }
        let entry = PrefixRevocationEntry {
            prefix: normalized.to_string(),
            revoked_at_unix,
            reason: reason.into(),
        };
        let mut encoded = Vec::new();
        ciborium::into_writer(&entry, &mut encoded)
            .map_err(|e| CertError::Encoding(e.to_string()))?;

        let db = self.open_db()?;
        let tx = db
            .begin_write()
            .map_err(|e| CertError::Storage(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(REVOKED_PREFIXES_TABLE)
                .map_err(|e| CertError::Storage(e.to_string()))?;
            tbl.insert(normalized, encoded.as_slice())
                .map_err(|e| CertError::Storage(e.to_string()))?;
        }
        tx.commit().map_err(|e| CertError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_subject_revoked(&self, subject: &str) -> Result<bool, CertError> {
        let normalized_subject = subject.trim().trim_matches('/').trim();
        if normalized_subject.is_empty() {
            return Ok(false);
        }
        let db = self.open_db()?;
        let tx = db
            .begin_read()
            .map_err(|e| CertError::Storage(e.to_string()))?;
        let tbl = tx
            .open_table(REVOKED_PREFIXES_TABLE)
            .map_err(|e| CertError::Storage(e.to_string()))?;
        for item in tbl.iter().map_err(|e| CertError::Storage(e.to_string()))? {
            let (key, _) = item.map_err(|e| CertError::Storage(e.to_string()))?;
            if crate::cert::subject_matches_prefix(normalized_subject, key.value()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn list_revoked_prefixes(&self) -> Result<Vec<PrefixRevocationEntry>, CertError> {
        let db = self.open_db()?;
        let tx = db
            .begin_read()
            .map_err(|e| CertError::Storage(e.to_string()))?;
        let tbl = tx
            .open_table(REVOKED_PREFIXES_TABLE)
            .map_err(|e| CertError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl.iter().map_err(|e| CertError::Storage(e.to_string()))? {
            let (_, val) = item.map_err(|e| CertError::Storage(e.to_string()))?;
            let entry: PrefixRevocationEntry = ciborium::from_reader(val.value())
                .map_err(|e| CertError::Encoding(e.to_string()))?;
            out.push(entry);
        }
        out.sort_by(|a, b| {
            a.revoked_at_unix
                .cmp(&b.revoked_at_unix)
                .then_with(|| a.prefix.cmp(&b.prefix))
        });
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{verify_cert_chain, CertAuthority};
    use wardline_core::capability::CapabilityScope;
    use wardline_core::{IsolationLevel, TargetArch};

    fn unique_db(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("wardline_cert_test_{name}_{}.redb", Uuid::new_v4()))
    }

    #[test]
    fn asymmetric_chain_attenuation_and_persistent_crl() {
        let root = CertAuthority::generate();
        let worker = CertAuthority::generate();
        let leaf = CertAuthority::generate();

        let root_chain = root
            .issue_root(
                "orchestrator",
                worker.public_key_bytes(),
                1000,
                2000,
                IsolationLevel::L1,
                Some(TargetArch::Arm64),
                2,
                vec![
                    CapabilityScope::FsRead {
                        root: r"C:\work\repo".into(),
                    },
                    CapabilityScope::Net {
                        host_pattern: "*.github.com".into(),
                        path_prefix: "/repos".into(),
                        methods: vec![],
                    },
                ],
            )
            .unwrap();

        let child_chain = worker
            .delegate(
                &root_chain,
                "agent-step",
                leaf.public_key_bytes(),
                1100,
                1500,
                IsolationLevel::L1,
                Some(TargetArch::Arm64),
                vec![CapabilityScope::FsRead {
                    root: r"C:\work\repo\src".into(),
                }],
            )
            .unwrap();

        let crl_path = unique_db("crl");
        {
            let crl = CrlStore::open(&crl_path).unwrap();
            let verified =
                verify_cert_chain(&root.public_key_bytes(), &child_chain, Some(&crl), 1200)
                    .unwrap();
            assert_eq!(verified.subject, "agent-step");

            let bad = worker.delegate(
                &root_chain,
                "evil",
                leaf.public_key_bytes(),
                1100,
                2500,
                IsolationLevel::L1,
                Some(TargetArch::Arm64),
                vec![],
            );
            assert!(matches!(bad, Err(CertError::AttenuationViolation(_))));

            crl.revoke(root_chain.nodes[0].claim.cert_id, 1250, "session ended")
                .unwrap();
        }

        let crl_reopened = CrlStore::open(&crl_path).unwrap();
        let res = verify_cert_chain(
            &root.public_key_bytes(),
            &child_chain,
            Some(&crl_reopened),
            1300,
        );
        assert!(matches!(res, Err(CertError::Revoked(_))));
        let _ = std::fs::remove_file(crl_path);
    }

    #[test]
    fn simultaneous_crl_instances_do_not_hold_persistent_lock() {
        let crl_path = unique_db("concurrent_crl");
        let daemon_crl = CrlStore::open(&crl_path).unwrap();
        let cli_crl = CrlStore::open(&crl_path).unwrap();

        let id = Uuid::new_v4();
        assert!(!daemon_crl.is_revoked(id).unwrap());
        cli_crl
            .revoke(id, 1500, "live operator revocation")
            .unwrap();
        assert!(daemon_crl.is_revoked(id).unwrap());

        let _ = std::fs::remove_file(crl_path);
    }

    #[test]
    fn hierarchical_prefix_revocation_in_crl_store_and_revocation_list() {
        use crate::cert::verify_cert_chain_with_revocations;

        let crl_path = unique_db("prefix_crl");
        let crl = CrlStore::open(&crl_path).unwrap();

        // Empty/whitespace/slash-only prefixes must be rejected.
        assert!(crl.revoke_prefix("", 1000, "empty").is_err());
        assert!(crl.revoke_prefix("   ", 1000, "spaces").is_err());
        assert!(crl.revoke_prefix("///", 1000, "slashes").is_err());

        crl.revoke_prefix("org/team-a", 1500, "team-a offboarded")
            .unwrap();
        assert!(crl.is_subject_revoked("org/team-a").unwrap());
        assert!(crl.is_subject_revoked("org/team-a/sub/worker").unwrap());
        assert!(!crl.is_subject_revoked("org/team-ab").unwrap());
        assert!(!crl.is_subject_revoked("org/other").unwrap());

        let reopened = CrlStore::open(&crl_path).unwrap();
        let listed = reopened.list_revoked_prefixes().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].prefix, "org/team-a");
        assert_eq!(listed[0].revoked_at_unix, 1500);
        assert_eq!(listed[0].reason, "team-a offboarded");

        let root = CertAuthority::generate();
        let holder = CertAuthority::generate();
        let make_chain = |subject: &str| {
            root.issue_root(
                subject,
                holder.public_key_bytes(),
                1000,
                3000,
                IsolationLevel::L1,
                None,
                1,
                vec![],
            )
            .unwrap()
        };

        let c_exact = make_chain("org/team-a");
        let c_child = make_chain("org/team-a/sub/worker");
        let c_prefix_collision = make_chain("org/team-ab");
        let c_other = make_chain("org/other");

        // CrlStore prefix checks in verify_cert_chain_with_revocations
        assert!(matches!(
            verify_cert_chain_with_revocations(
                &root.public_key_bytes(),
                &c_exact,
                Some(&reopened),
                None,
                1600,
            ),
            Err(CertError::Revoked(id)) if id == c_exact.nodes[0].claim.cert_id
        ));
        assert!(matches!(
            verify_cert_chain_with_revocations(
                &root.public_key_bytes(),
                &c_child,
                Some(&reopened),
                None,
                1600,
            ),
            Err(CertError::Revoked(id)) if id == c_child.nodes[0].claim.cert_id
        ));
        assert!(verify_cert_chain_with_revocations(
            &root.public_key_bytes(),
            &c_prefix_collision,
            Some(&reopened),
            None,
            1600,
        )
        .is_ok());
        assert!(verify_cert_chain_with_revocations(
            &root.public_key_bytes(),
            &c_other,
            Some(&reopened),
            None,
            1600,
        )
        .is_ok());

        // RevocationList prefix checks + JSON roundtrip
        let rev_path =
            std::env::temp_dir().join(format!("wardline_prefix_rev_{}.json", Uuid::new_v4()));
        let mut rev = RevocationList::default();
        rev.add_prefix("/org/team-a/");
        rev.add_prefix("org/team-a"); // deduped
        assert_eq!(rev.revoked_prefixes, vec!["org/team-a".to_string()]);
        rev.save_json_file(&rev_path).unwrap();
        let loaded = RevocationList::from_json_file(&rev_path).unwrap();

        assert!(loaded.is_subject_revoked("org/team-a"));
        assert!(loaded.is_subject_revoked("org/team-a/sub/worker"));
        assert!(!loaded.is_subject_revoked("org/team-ab"));
        assert!(!loaded.is_subject_revoked("org/other"));

        assert!(matches!(
            verify_cert_chain_with_revocations(
                &root.public_key_bytes(),
                &c_exact,
                None,
                Some(&loaded),
                1600,
            ),
            Err(CertError::Revoked(_))
        ));
        assert!(matches!(
            verify_cert_chain_with_revocations(
                &root.public_key_bytes(),
                &c_child,
                None,
                Some(&loaded),
                1600,
            ),
            Err(CertError::Revoked(_))
        ));
        assert!(verify_cert_chain_with_revocations(
            &root.public_key_bytes(),
            &c_prefix_collision,
            None,
            Some(&loaded),
            1600,
        )
        .is_ok());
        assert!(verify_cert_chain_with_revocations(
            &root.public_key_bytes(),
            &c_other,
            None,
            Some(&loaded),
            1600,
        )
        .is_ok());

        let _ = std::fs::remove_file(crl_path);
        let _ = std::fs::remove_file(rev_path);
    }
}
