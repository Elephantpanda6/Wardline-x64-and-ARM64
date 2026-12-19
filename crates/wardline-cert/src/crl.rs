#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wardline_platform::acl::{protect_path_owner_only, write_secret_file_owner_only};

use crate::CertError;

const MAX_REVOCATION_FILE_BYTES: usize = 4 * 1024 * 1024;

const REVOKED_CERTS_TABLE: TableDefinition<&[u8; 16], &[u8]> =
    TableDefinition::new("revoked_certs");
const REVOKED_PREFIXES_TABLE: TableDefinition<&str, &[u8]> =
    TableDefinition::new("revoked_prefixes");

fn normalize_revocation_prefix(raw: &str) -> String {
    raw.trim_matches(|c: char| c.is_whitespace() || c == '/')
        .to_ascii_lowercase()
}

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
        let raw = crate::read_regular_file_bounded(path, MAX_REVOCATION_FILE_BYTES)?;
        let parsed: Self =
            serde_json::from_slice(&raw).map_err(|e| CertError::Encoding(e.to_string()))?;

        let mut seen_ids = HashSet::with_capacity(parsed.revoked_ids.len());
        let mut revoked_ids = Vec::with_capacity(parsed.revoked_ids.len());
        for id in parsed.revoked_ids {
            if seen_ids.insert(id) {
                revoked_ids.push(id);
            }
        }

        let mut seen_prefixes = HashSet::with_capacity(parsed.revoked_prefixes.len());
        let mut revoked_prefixes = Vec::with_capacity(parsed.revoked_prefixes.len());
        for prefix in parsed.revoked_prefixes {
            let normalized = normalize_revocation_prefix(&prefix);
            crate::cert::validate_subject(&normalized)?;
            if seen_prefixes.insert(normalized.clone()) {
                revoked_prefixes.push(normalized);
            }
        }

        Ok(Self {
            revoked_ids,
            revoked_prefixes,
        })
    }

    pub fn save_json_file(&self, path: &Path) -> Result<(), CertError> {
        let raw =
            serde_json::to_vec_pretty(self).map_err(|e| CertError::Encoding(e.to_string()))?;
        crate::reject_non_regular_existing_path(path, "revocation list")?;
        write_secret_file_owner_only(path, &raw).map_err(|e| CertError::Storage(e.to_string()))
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
        let normalized = normalize_revocation_prefix(&prefix.into());
        if crate::cert::validate_subject(&normalized).is_ok()
            && !self.revoked_prefixes.contains(&normalized)
        {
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
    io_lock: Mutex<()>,
}

impl CrlStore {
    fn lock_io(&self) -> Result<MutexGuard<'_, ()>, CertError> {
        self.io_lock
            .lock()
            .map_err(|_| CertError::Storage("CRL store io_lock poisoned".into()))
    }

    fn open_db(&self, _io_guard: &MutexGuard<'_, ()>) -> Result<Database, CertError> {
        crate::reject_non_regular_existing_path(&self.path, "CRL database")?;
        for attempt in 0..25 {
            match Database::create(&self.path) {
                Ok(db) => return Ok(db),
                Err(redb::DatabaseError::DatabaseAlreadyOpen) if attempt < 24 => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(CertError::Storage(e.to_string())),
            }
        }
        Err(CertError::Storage(
            "failed to open CRL database: database already open".into(),
        ))
    }

    pub fn open(path: &Path) -> Result<Self, CertError> {
        crate::reject_non_regular_existing_path(path, "CRL database")?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| CertError::Storage(e.to_string()))?;
        }
        let store = Self {
            path: path.to_path_buf(),
            io_lock: Mutex::new(()),
        };
        {
            let io_guard = store.lock_io()?;
            let db = store.open_db(&io_guard)?;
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
            drop(db);
            protect_path_owner_only(path).map_err(|e| CertError::Storage(e.to_string()))?;
        }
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

        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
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
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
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
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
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
        let normalized = normalize_revocation_prefix(prefix);
        crate::cert::validate_subject(&normalized)?;
        let entry = PrefixRevocationEntry {
            prefix: normalized.clone(),
            revoked_at_unix,
            reason: reason.into(),
        };
        let mut encoded = Vec::new();
        ciborium::into_writer(&entry, &mut encoded)
            .map_err(|e| CertError::Encoding(e.to_string()))?;

        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
        let tx = db
            .begin_write()
            .map_err(|e| CertError::Storage(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(REVOKED_PREFIXES_TABLE)
                .map_err(|e| CertError::Storage(e.to_string()))?;
            tbl.insert(normalized.as_str(), encoded.as_slice())
                .map_err(|e| CertError::Storage(e.to_string()))?;
        }
        tx.commit().map_err(|e| CertError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn is_subject_revoked(&self, subject: &str) -> Result<bool, CertError> {
        let normalized_subject = normalize_revocation_prefix(subject);
        if normalized_subject.is_empty() {
            return Ok(false);
        }
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
        let tx = db
            .begin_read()
            .map_err(|e| CertError::Storage(e.to_string()))?;
        let tbl = tx
            .open_table(REVOKED_PREFIXES_TABLE)
            .map_err(|e| CertError::Storage(e.to_string()))?;
        for item in tbl.iter().map_err(|e| CertError::Storage(e.to_string()))? {
            let (key, _) = item.map_err(|e| CertError::Storage(e.to_string()))?;
            if crate::cert::subject_matches_prefix(&normalized_subject, key.value()) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Checks every `(cert_id, subject)` node in a chain against a single consistent
    /// read snapshot of the CRL database (1 open + 1 read transaction).
    pub fn find_revoked_in_chain(&self, nodes: &[(Uuid, &str)]) -> Result<Option<Uuid>, CertError> {
        if nodes.is_empty() {
            return Ok(None);
        }
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
        let tx = db
            .begin_read()
            .map_err(|e| CertError::Storage(e.to_string()))?;
        let certs_tbl = tx
            .open_table(REVOKED_CERTS_TABLE)
            .map_err(|e| CertError::Storage(e.to_string()))?;
        let prefixes_tbl = tx
            .open_table(REVOKED_PREFIXES_TABLE)
            .map_err(|e| CertError::Storage(e.to_string()))?;

        let mut revoked_prefixes = Vec::new();
        for item in prefixes_tbl
            .iter()
            .map_err(|e| CertError::Storage(e.to_string()))?
        {
            let (key, _) = item.map_err(|e| CertError::Storage(e.to_string()))?;
            revoked_prefixes.push(key.value().to_string());
        }

        for &(cert_id, subject) in nodes {
            if certs_tbl
                .get(cert_id.as_bytes())
                .map_err(|e| CertError::Storage(e.to_string()))?
                .is_some()
            {
                return Ok(Some(cert_id));
            }
            let normalized_subject = normalize_revocation_prefix(subject);
            if !normalized_subject.is_empty()
                && revoked_prefixes
                    .iter()
                    .any(|p| crate::cert::subject_matches_prefix(&normalized_subject, p))
            {
                return Ok(Some(cert_id));
            }
        }
        Ok(None)
    }

    pub fn list_revoked_prefixes(&self) -> Result<Vec<PrefixRevocationEntry>, CertError> {
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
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

    #[test]
    fn concurrent_16_threads_serialize_cleanly_without_database_already_open() {
        use std::sync::{Arc, Barrier};

        let crl_path = unique_db("mt16_crl");
        let store = Arc::new(CrlStore::open(&crl_path).expect("open crl store"));
        let thread_count = 16usize;
        let barrier = Arc::new(Barrier::new(thread_count));
        let mut handles = Vec::with_capacity(thread_count);

        for tid in 0..thread_count {
            let s = Arc::clone(&store);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let id = Uuid::new_v4();
                let prefix = format!("org/team-{tid}");
                b.wait();
                s.revoke(id, 2000 + tid as u64, "concurrent test")
                    .expect("revoke");
                assert!(s.is_revoked(id).expect("is_revoked"));
                s.revoke_prefix(&prefix, 2100 + tid as u64, "prefix test")
                    .expect("revoke_prefix");
                assert!(s
                    .is_subject_revoked(&format!("{prefix}/worker"))
                    .expect("is_subject_revoked"));
                assert_eq!(
                    s.find_revoked_in_chain(&[(id, "org/clean")])
                        .expect("find_revoked_in_chain"),
                    Some(id)
                );
                let _ = s.list_revoked().expect("list_revoked");
                let _ = s.list_revoked_prefixes().expect("list_revoked_prefixes");
            }));
        }

        for h in handles {
            h.join().expect("crl worker thread panicked");
        }

        assert_eq!(
            store.list_revoked().expect("final list").len(),
            thread_count
        );
        assert_eq!(
            store.list_revoked_prefixes().expect("final prefixes").len(),
            thread_count
        );
        let _ = std::fs::remove_file(crl_path);
    }
}
