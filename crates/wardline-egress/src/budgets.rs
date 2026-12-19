#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{File, Metadata, OpenOptions};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use redb::{Database, ReadableTable, TableDefinition};
use wardline_vault::{protect_path_owner_only, verify_owner_only_file};

use crate::EgressError;

const BUDGET_TABLE: TableDefinition<&str, (u64, u64)> = TableDefinition::new("egress_budgets_v1");
pub const GLOBAL_BUDGET_KEY: &str = "__global__";
pub(crate) const IN_FLIGHT_QUANTUM: u64 = 32 * 1024;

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
const fn unix_no_follow_cloexec_flags() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000 | 0o2000000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000 | 0o2000000
    }
    #[cfg(target_os = "macos")]
    {
        0x0100 | 0x0100_0000
    }
    #[cfg(target_os = "freebsd")]
    {
        0x0100 | 0x0010_0000
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        0
    }
}

fn open_regular_rw_no_follow(db_path: &Path) -> Result<File, EgressError> {
    match std::fs::symlink_metadata(db_path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(EgressError::Transport(format!(
                    "budget db '{}' must not be a symlink or reparse point",
                    db_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(EgressError::Transport(format!(
                    "budget db '{}' must be a regular file",
                    db_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(EgressError::Transport(format!(
                "budget db metadata error: {e}"
            )));
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(unix_no_follow_cloexec_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts
        .open(db_path)
        .map_err(|e| EgressError::Transport(format!("budget db safe open failed: {e}")))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| EgressError::Transport(format!("budget db post-open metadata error: {e}")))?;
    if is_symlink_or_reparse(&opened_meta) {
        return Err(EgressError::Transport(format!(
            "budget db '{}' must not be a symlink or reparse point",
            db_path.display()
        )));
    }
    if !opened_meta.is_file() {
        return Err(EgressError::Transport(format!(
            "budget db '{}' must be a regular file",
            db_path.display()
        )));
    }
    Ok(file)
}

fn open_redb_safe(db_path: &Path) -> Result<Database, EgressError> {
    const MAX_ATTEMPTS: usize = 25;
    const MAX_TOTAL_WAIT: Duration = Duration::from_secs(2);
    let start = Instant::now();
    let mut backoff_ms = 5u64;

    for attempt in 0..MAX_ATTEMPTS {
        let file = open_regular_rw_no_follow(db_path)?;
        match Database::builder().create_file(file) {
            Ok(db) => return Ok(db),
            Err(redb::DatabaseError::DatabaseAlreadyOpen) if attempt + 1 < MAX_ATTEMPTS => {
                let elapsed = start.elapsed();
                if elapsed >= MAX_TOTAL_WAIT {
                    return Err(EgressError::Transport(
                        "budget redb open failed: database already open".into(),
                    ));
                }
                let remaining = MAX_TOTAL_WAIT.saturating_sub(elapsed);
                std::thread::sleep(Duration::from_millis(backoff_ms).min(remaining));
                backoff_ms = backoff_ms.saturating_mul(2).min(100);
            }
            Err(e) => {
                return Err(EgressError::Transport(format!(
                    "budget redb open failed: {e}"
                )));
            }
        }
    }

    Err(EgressError::Transport(
        "budget redb open failed: database already open".into(),
    ))
}

struct DedupBudgetEntry<'a> {
    key: &'a str,
    outgoing_bytes: u64,
    max_bytes_total: Option<u64>,
    max_requests: Option<u64>,
}

fn dedup_budget_entries<'a>(
    entries: &[(&'a str, u64, Option<u64>, Option<u64>)],
) -> Vec<DedupBudgetEntry<'a>> {
    let mut deduped: Vec<DedupBudgetEntry<'a>> = Vec::with_capacity(entries.len());
    for &(key, outgoing_bytes, max_bytes_total, max_requests) in entries {
        if let Some(existing) = deduped.iter_mut().find(|e| e.key == key) {
            existing.outgoing_bytes = existing.outgoing_bytes.max(outgoing_bytes);
            existing.max_bytes_total = match (existing.max_bytes_total, max_bytes_total) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            existing.max_requests = match (existing.max_requests, max_requests) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        } else {
            deduped.push(DedupBudgetEntry {
                key,
                outgoing_bytes,
                max_bytes_total,
                max_requests,
            });
        }
    }
    deduped
}

#[derive(Debug)]
pub struct BudgetStore {
    db_path: PathBuf,
    io_lock: Mutex<()>,
    in_flight_bytes: Mutex<HashMap<String, u64>>,
}

impl BudgetStore {
    pub fn open(db_path: impl Into<PathBuf>) -> Result<Self, EgressError> {
        let db_path = db_path.into();
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                let parent_existed = match std::fs::symlink_metadata(parent) {
                    Ok(_) => true,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Err(e) => return Err(EgressError::Transport(format!("budget dir error: {e}"))),
                };
                if !parent_existed {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| EgressError::Transport(format!("budget dir error: {e}")))?;
                    protect_path_owner_only(parent).map_err(|e| {
                        EgressError::Transport(format!("budget dir ACL protection failed: {e}"))
                    })?;
                }
            }
        }
        let existed = match std::fs::symlink_metadata(&db_path) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(EgressError::Transport(format!(
                        "budget db '{}' must not be a symlink or reparse point",
                        db_path.display()
                    )));
                }
                if !meta.is_file() {
                    return Err(EgressError::Transport(format!(
                        "budget db '{}' must be a regular file",
                        db_path.display()
                    )));
                }
                verify_owner_only_file(&db_path).map_err(|e| {
                    EgressError::Transport(format!("budget db ACL verification failed: {e}"))
                })?;
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(EgressError::Transport(format!(
                    "budget db metadata error: {e}"
                )));
            }
        };
        {
            let db = open_redb_safe(&db_path)?;
            let wtx = db
                .begin_write()
                .map_err(|e| EgressError::Transport(format!("budget tx error: {e}")))?;
            {
                let _ = wtx
                    .open_table(BUDGET_TABLE)
                    .map_err(|e| EgressError::Transport(format!("budget table init: {e}")))?;
            }
            wtx.commit()
                .map_err(|e| EgressError::Transport(format!("budget commit error: {e}")))?;
        }
        if !existed {
            protect_path_owner_only(&db_path).map_err(|e| {
                EgressError::Transport(format!("budget db ACL protection failed: {e}"))
            })?;
        }
        Ok(Self {
            db_path,
            io_lock: Mutex::new(()),
            in_flight_bytes: Mutex::new(HashMap::new()),
        })
    }

    fn read_durable_unlocked(&self, key: &str) -> Result<(u64, u64), EgressError> {
        let db = open_redb_safe(&self.db_path)?;
        let rtx = db
            .begin_read()
            .map_err(|e| EgressError::Transport(format!("budget read tx: {e}")))?;
        let table = rtx
            .open_table(BUDGET_TABLE)
            .map_err(|e| EgressError::Transport(format!("budget table open: {e}")))?;
        Ok(table
            .get(key)
            .map_err(|e| EgressError::Transport(format!("budget read: {e}")))?
            .map(|v| v.value())
            .unwrap_or((0, 0)))
    }

    fn in_flight_for(&self, key: &str) -> Result<u64, EgressError> {
        let map = self
            .in_flight_bytes
            .lock()
            .map_err(|_| EgressError::Transport("budget in-flight lock poisoned".into()))?;
        Ok(map.get(key).copied().unwrap_or(0))
    }

    pub fn snapshot(&self, key: &str) -> Result<(u64, u64), EgressError> {
        let _g = self
            .io_lock
            .lock()
            .map_err(|_| EgressError::Transport("budget lock poisoned".into()))?;
        self.read_durable_unlocked(key)
    }

    /// Returns the remaining byte allowance for `key` given `max_bytes_total`, subtracting both
    /// durably recorded bytes and active in-flight stream reservations, or `None` if unlimited.
    pub fn remaining_bytes(
        &self,
        key: &str,
        max_bytes_total: Option<u64>,
    ) -> Result<Option<u64>, EgressError> {
        let Some(cap) = max_bytes_total else {
            return Ok(None);
        };
        let _g = self
            .io_lock
            .lock()
            .map_err(|_| EgressError::Transport("budget lock poisoned".into()))?;
        let (used, _) = self.read_durable_unlocked(key)?;
        let in_flight = self.in_flight_for(key)?;
        Ok(Some(cap.saturating_sub(used.saturating_add(in_flight))))
    }

    /// Reserves up to `bytes` of in-flight byte allowance against `max_bytes`, returning the
    /// number of bytes reserved (or `Err(EgressError::ByteBudgetExceeded)` when exhausted).
    /// Active reservations are subtracted from `remaining_bytes` and `check_and_reserve_request`
    /// so concurrent streams/tunnels cannot amplify past configured caps.
    pub fn reserve_in_flight(
        &self,
        key: &str,
        bytes: u64,
        max_bytes: Option<u64>,
    ) -> Result<u64, EgressError> {
        if bytes == 0 {
            return Ok(0);
        }
        let Some(cap) = max_bytes else {
            let mut map = self
                .in_flight_bytes
                .lock()
                .map_err(|_| EgressError::Transport("budget in-flight lock poisoned".into()))?;
            let entry = map.entry(key.to_string()).or_insert(0);
            *entry = entry.saturating_add(bytes);
            return Ok(bytes);
        };
        let _g = self
            .io_lock
            .lock()
            .map_err(|_| EgressError::Transport("budget lock poisoned".into()))?;
        let (cur_bytes, _) = self.read_durable_unlocked(key)?;
        let mut map = self
            .in_flight_bytes
            .lock()
            .map_err(|_| EgressError::Transport("budget in-flight lock poisoned".into()))?;
        let cur_in_flight = map.get(key).copied().unwrap_or(0);
        let remaining = cap.saturating_sub(cur_bytes.saturating_add(cur_in_flight));
        if remaining == 0 {
            return Err(EgressError::ByteBudgetExceeded(cap));
        }
        let grant = bytes.min(remaining);
        let entry = map.entry(key.to_string()).or_insert(0);
        *entry = entry.saturating_add(grant);
        Ok(grant)
    }

    /// Releases previously reserved in-flight bytes for `key`.
    pub fn release_in_flight(&self, key: &str, bytes: u64) {
        if bytes == 0 {
            return;
        }
        if let Ok(mut map) = self.in_flight_bytes.lock() {
            if let Some(cur) = map.get_mut(key) {
                *cur = cur.saturating_sub(bytes);
                if *cur == 0 {
                    map.remove(key);
                }
            }
        }
    }

    /// Read-only multi-bucket cap check incorporating live `in_flight_bytes` without mutating
    /// durable counters. Repeated keys are deduplicated using the tightest caps and largest charge.
    pub fn precheck_request_many(
        &self,
        entries: &[(&str, u64, Option<u64>, Option<u64>)],
    ) -> Result<(), EgressError> {
        let deduped = dedup_budget_entries(entries);
        if deduped.is_empty() {
            return Ok(());
        }
        let _g = self
            .io_lock
            .lock()
            .map_err(|_| EgressError::Transport("budget lock poisoned".into()))?;
        let db = open_redb_safe(&self.db_path)?;
        let rtx = db
            .begin_read()
            .map_err(|e| EgressError::Transport(format!("budget read tx: {e}")))?;
        let table = rtx
            .open_table(BUDGET_TABLE)
            .map_err(|e| EgressError::Transport(format!("budget table open: {e}")))?;
        let in_flight_map = self
            .in_flight_bytes
            .lock()
            .map_err(|_| EgressError::Transport("budget in-flight lock poisoned".into()))?;
        for entry in &deduped {
            let (cur_bytes, cur_reqs) = table
                .get(entry.key)
                .map_err(|e| EgressError::Transport(format!("budget read: {e}")))?
                .map(|v| v.value())
                .unwrap_or((0, 0));
            if let Some(cap_reqs) = entry.max_requests {
                if cur_reqs.saturating_add(1) > cap_reqs {
                    return Err(EgressError::ByteBudgetExceeded(cap_reqs));
                }
            }
            let in_flight = in_flight_map.get(entry.key).copied().unwrap_or(0);
            if let Some(cap_bytes) = entry.max_bytes_total {
                if cur_bytes
                    .saturating_add(in_flight)
                    .saturating_add(entry.outgoing_bytes)
                    > cap_bytes
                {
                    return Err(EgressError::ByteBudgetExceeded(cap_bytes));
                }
            }
        }
        Ok(())
    }

    /// Atomically checks ALL deduplicated keys (including live `in_flight_bytes`) inside one
    /// `redb` write transaction before updating and committing any key.
    pub fn check_and_reserve_many(
        &self,
        entries: &[(&str, u64, Option<u64>, Option<u64>)],
    ) -> Result<(), EgressError> {
        let deduped = dedup_budget_entries(entries);
        if deduped.is_empty() {
            return Ok(());
        }
        let _g = self
            .io_lock
            .lock()
            .map_err(|_| EgressError::Transport("budget lock poisoned".into()))?;
        let db = open_redb_safe(&self.db_path)?;
        let wtx = db
            .begin_write()
            .map_err(|e| EgressError::Transport(format!("budget write tx: {e}")))?;
        {
            let mut tbl = wtx
                .open_table(BUDGET_TABLE)
                .map_err(|e| EgressError::Transport(format!("budget table open: {e}")))?;
            let in_flight_map = self
                .in_flight_bytes
                .lock()
                .map_err(|_| EgressError::Transport("budget in-flight lock poisoned".into()))?;

            let mut updates: Vec<(&str, (u64, u64))> = Vec::with_capacity(deduped.len());
            for entry in &deduped {
                let (cur_bytes, cur_reqs) = tbl
                    .get(entry.key)
                    .map_err(|e| EgressError::Transport(format!("budget get: {e}")))?
                    .map(|v| v.value())
                    .unwrap_or((0, 0));
                if let Some(cap_reqs) = entry.max_requests {
                    if cur_reqs.saturating_add(1) > cap_reqs {
                        return Err(EgressError::ByteBudgetExceeded(cap_reqs));
                    }
                }
                let in_flight = in_flight_map.get(entry.key).copied().unwrap_or(0);
                if let Some(cap_bytes) = entry.max_bytes_total {
                    if cur_bytes
                        .saturating_add(in_flight)
                        .saturating_add(entry.outgoing_bytes)
                        > cap_bytes
                    {
                        return Err(EgressError::ByteBudgetExceeded(cap_bytes));
                    }
                }
                updates.push((
                    entry.key,
                    (
                        cur_bytes.saturating_add(entry.outgoing_bytes),
                        cur_reqs.saturating_add(1),
                    ),
                ));
            }
            drop(in_flight_map);

            for (key, next_val) in updates {
                tbl.insert(key, next_val)
                    .map_err(|e| EgressError::Transport(format!("budget insert: {e}")))?;
            }
        }
        wtx.commit()
            .map_err(|e| EgressError::Transport(format!("budget commit: {e}")))?;
        Ok(())
    }

    /// Checks caps BEFORE dispatching a request and durably reserves 1 request slot (`max_requests`)
    /// plus checks remaining byte allowance (`max_bytes_total`) accounting for live in-flight bytes.
    pub fn check_and_reserve_request(
        &self,
        key: &str,
        outgoing_bytes: u64,
        max_bytes_total: Option<u64>,
        max_requests: Option<u64>,
    ) -> Result<(), EgressError> {
        self.check_and_reserve_many(&[(key, outgoing_bytes, max_bytes_total, max_requests)])
    }

    /// Durably records received bytes against `max_bytes_total` EVEN when the cap is exceeded,
    /// preventing repeated over-budget fetches from evading accounting.
    pub fn record_received_bytes(
        &self,
        key: &str,
        received_bytes: u64,
        max_bytes_total: Option<u64>,
    ) -> Result<(), EgressError> {
        let _g = self
            .io_lock
            .lock()
            .map_err(|_| EgressError::Transport("budget lock poisoned".into()))?;
        let db = open_redb_safe(&self.db_path)?;
        let wtx = db
            .begin_write()
            .map_err(|e| EgressError::Transport(format!("budget write tx: {e}")))?;
        let exceeded_cap: Option<u64>;
        {
            let mut tbl = wtx
                .open_table(BUDGET_TABLE)
                .map_err(|e| EgressError::Transport(format!("budget table open: {e}")))?;
            let (cur_bytes, cur_reqs) = tbl
                .get(key)
                .map_err(|e| EgressError::Transport(format!("budget get: {e}")))?
                .map(|v| v.value())
                .unwrap_or((0, 0));
            let next_bytes = cur_bytes.saturating_add(received_bytes);
            exceeded_cap = max_bytes_total.filter(|&cap| next_bytes > cap);
            tbl.insert(key, (next_bytes, cur_reqs))
                .map_err(|e| EgressError::Transport(format!("budget insert: {e}")))?;
        }
        wtx.commit()
            .map_err(|e| EgressError::Transport(format!("budget commit: {e}")))?;
        if let Some(cap) = exceeded_cap {
            return Err(EgressError::ByteBudgetExceeded(cap));
        }
        Ok(())
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}

struct InFlightBucket {
    key: String,
    cap: u64,
    reserved: u64,
}

/// RAII tracker that incrementally reserves in-flight byte quotas (in 32 KiB quanta) across one
/// or more capped budget buckets and releases all active reservations on explicit release or drop.
pub(crate) struct InFlightBudgetGuard<B: Deref<Target = BudgetStore>> {
    store: Option<B>,
    buckets: Vec<InFlightBucket>,
    consumed: u64,
    credit: u64,
}

impl<B: Deref<Target = BudgetStore>> InFlightBudgetGuard<B> {
    pub(crate) fn new(store: Option<B>, candidates: &[(&str, Option<u64>)]) -> Self {
        let mut buckets: Vec<InFlightBucket> = Vec::new();
        if store.is_some() {
            for &(key, max_opt) in candidates {
                let Some(cap) = max_opt else {
                    continue;
                };
                if let Some(existing) = buckets.iter_mut().find(|b| b.key == key) {
                    existing.cap = existing.cap.min(cap);
                } else {
                    buckets.push(InFlightBucket {
                        key: key.to_string(),
                        cap,
                        reserved: 0,
                    });
                }
            }
        }
        Self {
            store,
            buckets,
            consumed: 0,
            credit: 0,
        }
    }

    pub(crate) fn consume(&mut self, bytes: u64) -> Result<(), EgressError> {
        if bytes == 0 || self.buckets.is_empty() {
            return Ok(());
        }
        let Some(store) = self.store.as_deref() else {
            return Ok(());
        };
        let next_consumed = self.consumed.saturating_add(bytes);
        if next_consumed <= self.credit {
            self.consumed = next_consumed;
            return Ok(());
        }
        let needed = next_consumed.saturating_sub(self.credit);
        let want = needed.max(IN_FLIGHT_QUANTUM);

        let mut acquired: Vec<(usize, u64)> = Vec::with_capacity(self.buckets.len());
        let mut granted = want;
        let mut tightest_cap = u64::MAX;

        for (idx, bucket) in self.buckets.iter().enumerate() {
            match store.reserve_in_flight(&bucket.key, granted, Some(bucket.cap)) {
                Ok(got) => {
                    acquired.push((idx, got));
                    if got < granted {
                        granted = got;
                        tightest_cap = tightest_cap.min(bucket.cap);
                    }
                }
                Err(err) => {
                    for (prev_idx, prev_got) in acquired {
                        store.release_in_flight(&self.buckets[prev_idx].key, prev_got);
                    }
                    return Err(err);
                }
            }
        }

        for (idx, got) in acquired {
            if got > granted {
                store.release_in_flight(&self.buckets[idx].key, got - granted);
            }
            self.buckets[idx].reserved = self.buckets[idx].reserved.saturating_add(granted);
        }

        self.credit = self.credit.saturating_add(granted);
        if next_consumed > self.credit {
            return Err(EgressError::ByteBudgetExceeded(tightest_cap));
        }
        self.consumed = next_consumed;
        Ok(())
    }

    pub(crate) fn release_all(&mut self) {
        let Some(store) = self.store.as_deref() else {
            return;
        };
        for bucket in &mut self.buckets {
            if bucket.reserved > 0 {
                store.release_in_flight(&bucket.key, bucket.reserved);
                bucket.reserved = 0;
            }
        }
        self.credit = 0;
        self.consumed = 0;
    }
}

impl<B: Deref<Target = BudgetStore>> Drop for InFlightBudgetGuard<B> {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redb_budget_store_persists_across_reopen_and_enforces_caps() {
        let path =
            std::env::temp_dir().join(format!("wardline_budget_t_{}.redb", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let s = BudgetStore::open(&path).unwrap();
            s.check_and_reserve_request("github", 100, Some(500), Some(2))
                .unwrap();
            s.record_received_bytes("github", 150, Some(500)).unwrap();
            assert_eq!(s.remaining_bytes("github", Some(500)).unwrap(), Some(250));
        }
        let s2 = BudgetStore::open(&path).unwrap();
        assert_eq!(s2.snapshot("github").unwrap(), (250, 1));
        assert!(matches!(
            s2.check_and_reserve_request("github", 300, Some(500), Some(2)),
            Err(EgressError::ByteBudgetExceeded(500))
        ));
        s2.check_and_reserve_request("github", 50, Some(500), Some(2))
            .unwrap();
        assert!(matches!(
            s2.check_and_reserve_request("github", 10, Some(500), Some(2)),
            Err(EgressError::ByteBudgetExceeded(2))
        ));
        // Over-cap received bytes must STILL be durably recorded!
        assert!(matches!(
            s2.record_received_bytes("github", 300, Some(500)),
            Err(EgressError::ByteBudgetExceeded(500))
        ));
        assert_eq!(s2.snapshot("github").unwrap(), (600, 2));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn in_flight_reservations_prevent_concurrent_budget_amplification() {
        let path = std::env::temp_dir().join(format!(
            "wardline_budget_inflight_{}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store = BudgetStore::open(&path).unwrap();
        let cap = Some(80_000u64);

        let g1 = store
            .reserve_in_flight("svc", IN_FLIGHT_QUANTUM, cap)
            .unwrap();
        assert_eq!(g1, IN_FLIGHT_QUANTUM);
        assert_eq!(
            store.remaining_bytes("svc", cap).unwrap(),
            Some(80_000 - IN_FLIGHT_QUANTUM)
        );

        let g2 = store
            .reserve_in_flight("svc", IN_FLIGHT_QUANTUM, cap)
            .unwrap();
        assert_eq!(g2, IN_FLIGHT_QUANTUM);
        // Third reservation only gets the remaining 14_464 bytes.
        let g3 = store
            .reserve_in_flight("svc", IN_FLIGHT_QUANTUM, cap)
            .unwrap();
        assert_eq!(g3, 80_000 - 2 * IN_FLIGHT_QUANTUM);
        assert_eq!(store.remaining_bytes("svc", cap).unwrap(), Some(0));

        // Fourth concurrent stream fails closed immediately!
        assert!(matches!(
            store.reserve_in_flight("svc", IN_FLIGHT_QUANTUM, cap),
            Err(EgressError::ByteBudgetExceeded(80_000))
        ));
        assert!(matches!(
            store.check_and_reserve_request("svc", 1, cap, None),
            Err(EgressError::ByteBudgetExceeded(80_000))
        ));

        store.release_in_flight("svc", g1 + g2 + g3);
        assert_eq!(store.remaining_bytes("svc", cap).unwrap(), cap);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn s4a_h4_atomic_multi_bucket_check_and_reserve_rolls_back_and_dedups() {
        let path = std::env::temp_dir().join(format!(
            "wardline_budget_atomic_{}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store = BudgetStore::open(&path).unwrap();

        // Exhaust the global bucket first (1 request cap).
        store
            .check_and_reserve_request(GLOBAL_BUDGET_KEY, 50, Some(1000), Some(1))
            .unwrap();

        // Precheck across (host, global) fails without mutating host.
        assert!(matches!(
            store.precheck_request_many(&[
                ("host_a", 100, Some(500), Some(5)),
                (GLOBAL_BUDGET_KEY, 100, Some(1000), Some(1)),
            ]),
            Err(EgressError::ByteBudgetExceeded(1))
        ));
        assert_eq!(store.snapshot("host_a").unwrap(), (0, 0));

        // Atomic check_and_reserve_many fails on second key and MUST NOT mutate host_a!
        assert!(matches!(
            store.check_and_reserve_many(&[
                ("host_a", 100, Some(500), Some(5)),
                (GLOBAL_BUDGET_KEY, 100, Some(1000), Some(1)),
            ]),
            Err(EgressError::ByteBudgetExceeded(1))
        ));
        assert_eq!(store.snapshot("host_a").unwrap(), (0, 0));

        // Duplicate keys in one call take tightest cap and charge ONCE (1 req, max outgoing).
        assert!(matches!(
            store.check_and_reserve_many(&[
                ("dup_key", 100, Some(500), Some(5)),
                ("dup_key", 150, Some(120), Some(2)),
            ]),
            Err(EgressError::ByteBudgetExceeded(120))
        ));
        assert_eq!(store.snapshot("dup_key").unwrap(), (0, 0));

        store
            .check_and_reserve_many(&[
                ("dup_key", 100, Some(500), Some(5)),
                ("dup_key", 120, Some(200), Some(1)),
            ])
            .unwrap();
        assert_eq!(store.snapshot("dup_key").unwrap(), (120, 1));

        // In-flight bytes are accounted for in precheck_request_many too.
        let held = store.reserve_in_flight("dup_key", 80, Some(200)).unwrap();
        assert_eq!(held, 80);
        assert!(matches!(
            store.precheck_request_many(&[("dup_key", 1, Some(200), None)]),
            Err(EgressError::ByteBudgetExceeded(200))
        ));
        store.release_in_flight("dup_key", held);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn s4a_h3_open_rejects_directory_and_retries_contended_db() {
        let dir =
            std::env::temp_dir().join(format!("wardline_budget_dir_check_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(BudgetStore::open(&dir).is_err());

        let db_path = dir.join("contended.redb");
        let store = BudgetStore::open(&db_path).unwrap();

        // Hold an exclusive redb handle briefly on a background thread; store.snapshot must retry
        // on DatabaseAlreadyOpen and succeed once released.
        let holder_path = db_path.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let db = open_redb_safe(&holder_path).unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(80));
            drop(db);
        });
        rx.recv().unwrap();
        assert_eq!(store.snapshot("k").unwrap(), (0, 0));
        holder.join().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
