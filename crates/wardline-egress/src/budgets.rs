#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{File, Metadata, OpenOptions};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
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

struct DedupInFlightEntry<'a> {
    key: &'a str,
    want_bytes: u64,
    max_bytes: Option<u64>,
}

fn dedup_in_flight_entries<'a>(
    entries: &[(&'a str, u64, Option<u64>)],
) -> Vec<DedupInFlightEntry<'a>> {
    let mut deduped: Vec<DedupInFlightEntry<'a>> = Vec::with_capacity(entries.len());
    for &(key, want_bytes, max_bytes) in entries {
        if let Some(existing) = deduped.iter_mut().find(|e| e.key == key) {
            existing.want_bytes = existing.want_bytes.max(want_bytes);
            existing.max_bytes = match (existing.max_bytes, max_bytes) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        } else {
            deduped.push(DedupInFlightEntry {
                key,
                want_bytes,
                max_bytes,
            });
        }
    }
    deduped
}

struct DedupRecordReleaseEntry<'a> {
    key: &'a str,
    received_bytes: u64,
    release_in_flight_bytes: u64,
    max_bytes_total: Option<u64>,
}

fn dedup_record_release_entries<'a>(
    entries: &[(&'a str, u64, u64, Option<u64>)],
) -> Vec<DedupRecordReleaseEntry<'a>> {
    let mut deduped: Vec<DedupRecordReleaseEntry<'a>> = Vec::with_capacity(entries.len());
    for &(key, received_bytes, release_in_flight_bytes, max_bytes_total) in entries {
        if let Some(existing) = deduped.iter_mut().find(|e| e.key == key) {
            existing.received_bytes = existing.received_bytes.max(received_bytes);
            existing.release_in_flight_bytes = existing
                .release_in_flight_bytes
                .max(release_in_flight_bytes);
            existing.max_bytes_total = match (existing.max_bytes_total, max_bytes_total) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        } else {
            deduped.push(DedupRecordReleaseEntry {
                key,
                received_bytes,
                release_in_flight_bytes,
                max_bytes_total,
            });
        }
    }
    deduped
}

/// Holds an open `redb::Database` paired with `BudgetStore::io_lock`.
/// Field order guarantees `db` drops (closing the exclusive `redb` file lock) BEFORE `_io_guard`
/// releases `io_lock`, preventing spurious in-process `DatabaseAlreadyOpen` collisions.
struct LockedBudgetDb<'a> {
    db: Database,
    _io_guard: MutexGuard<'a, ()>,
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

    /// Acquires `io_lock` and opens `redb`, dropping `io_lock` BEFORE sleeping on cross-process
    /// `DatabaseAlreadyOpen` contention so peer threads are not serialized behind backoff waits.
    fn lock_and_open_redb(&self) -> Result<LockedBudgetDb<'_>, EgressError> {
        const MAX_ATTEMPTS: usize = 25;
        const MAX_TOTAL_WAIT: Duration = Duration::from_secs(2);
        let start = Instant::now();
        let mut backoff_ms = 5u64;

        for attempt in 0..MAX_ATTEMPTS {
            let guard = self
                .io_lock
                .lock()
                .map_err(|_| EgressError::Transport("budget lock poisoned".into()))?;
            let file = open_regular_rw_no_follow(&self.db_path)?;
            match Database::builder().create_file(file) {
                Ok(db) => {
                    return Ok(LockedBudgetDb {
                        db,
                        _io_guard: guard,
                    });
                }
                Err(redb::DatabaseError::DatabaseAlreadyOpen) if attempt + 1 < MAX_ATTEMPTS => {
                    drop(guard);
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

    fn read_durable_from_db(db: &Database, key: &str) -> Result<(u64, u64), EgressError> {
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

    fn write_received_to_db(
        db: &Database,
        deduped: &[DedupRecordReleaseEntry<'_>],
    ) -> Result<Option<u64>, EgressError> {
        let wtx = db
            .begin_write()
            .map_err(|e| EgressError::Transport(format!("budget write tx: {e}")))?;
        let mut exceeded_cap: Option<u64> = None;
        {
            let mut tbl = wtx
                .open_table(BUDGET_TABLE)
                .map_err(|e| EgressError::Transport(format!("budget table open: {e}")))?;
            for entry in deduped {
                if entry.received_bytes == 0 {
                    continue;
                }
                let (cur_bytes, cur_reqs) = tbl
                    .get(entry.key)
                    .map_err(|e| EgressError::Transport(format!("budget get: {e}")))?
                    .map(|v| v.value())
                    .unwrap_or((0, 0));
                let next_bytes = cur_bytes.saturating_add(entry.received_bytes);
                if exceeded_cap.is_none() {
                    exceeded_cap = entry.max_bytes_total.filter(|&cap| next_bytes > cap);
                }
                tbl.insert(entry.key, (next_bytes, cur_reqs))
                    .map_err(|e| EgressError::Transport(format!("budget insert: {e}")))?;
            }
        }
        wtx.commit()
            .map_err(|e| EgressError::Transport(format!("budget commit: {e}")))?;
        Ok(exceeded_cap)
    }

    fn release_in_flight_entries(&self, entries: &[DedupRecordReleaseEntry<'_>]) {
        if entries.iter().all(|e| e.release_in_flight_bytes == 0) {
            return;
        }
        if let Ok(mut map) = self.in_flight_bytes.lock() {
            for entry in entries {
                if entry.release_in_flight_bytes == 0 {
                    continue;
                }
                if let Some(cur) = map.get_mut(entry.key) {
                    *cur = cur.saturating_sub(entry.release_in_flight_bytes);
                    if *cur == 0 {
                        map.remove(entry.key);
                    }
                }
            }
        }
    }

    fn in_flight_for(&self, key: &str) -> Result<u64, EgressError> {
        let map = self
            .in_flight_bytes
            .lock()
            .map_err(|_| EgressError::Transport("budget in-flight lock poisoned".into()))?;
        Ok(map.get(key).copied().unwrap_or(0))
    }

    pub fn snapshot(&self, key: &str) -> Result<(u64, u64), EgressError> {
        let locked = self.lock_and_open_redb()?;
        Self::read_durable_from_db(&locked.db, key)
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
        let locked = self.lock_and_open_redb()?;
        let (used, _) = Self::read_durable_from_db(&locked.db, key)?;
        let in_flight = self.in_flight_for(key)?;
        Ok(Some(cap.saturating_sub(used.saturating_add(in_flight))))
    }

    fn reserve_in_flight_many_with_min(
        &self,
        buckets: &[(&str, u64, Option<u64>)],
        min_bytes: u64,
    ) -> Result<u64, EgressError> {
        let deduped = dedup_in_flight_entries(buckets);
        if deduped.is_empty() {
            return Ok(0);
        }
        let mut grant = deduped.iter().map(|e| e.want_bytes).min().unwrap_or(0);
        if grant == 0 {
            return Ok(0);
        }
        let effective_min = min_bytes.clamp(1, grant);

        let has_capped = deduped.iter().any(|e| e.max_bytes.is_some());
        if !has_capped {
            let mut map = self
                .in_flight_bytes
                .lock()
                .map_err(|_| EgressError::Transport("budget in-flight lock poisoned".into()))?;
            for entry in &deduped {
                let slot = map.entry(entry.key.to_string()).or_insert(0);
                *slot = slot.saturating_add(grant);
            }
            return Ok(grant);
        }

        let locked = self.lock_and_open_redb()?;
        let rtx = locked
            .db
            .begin_read()
            .map_err(|e| EgressError::Transport(format!("budget read tx: {e}")))?;
        let table = rtx
            .open_table(BUDGET_TABLE)
            .map_err(|e| EgressError::Transport(format!("budget table open: {e}")))?;
        let mut map = self
            .in_flight_bytes
            .lock()
            .map_err(|_| EgressError::Transport("budget in-flight lock poisoned".into()))?;

        // Verify ALL capped buckets before mutating `in_flight_bytes` (atomic all-or-nothing).
        for entry in &deduped {
            let Some(cap) = entry.max_bytes else {
                continue;
            };
            let (cur_bytes, _) = table
                .get(entry.key)
                .map_err(|e| EgressError::Transport(format!("budget read: {e}")))?
                .map(|v| v.value())
                .unwrap_or((0, 0));
            let cur_in_flight = map.get(entry.key).copied().unwrap_or(0);
            let remaining = cap.saturating_sub(cur_bytes.saturating_add(cur_in_flight));
            if remaining < effective_min {
                return Err(EgressError::ByteBudgetExceeded(cap));
            }
            grant = grant.min(remaining);
        }

        for entry in &deduped {
            let slot = map.entry(entry.key.to_string()).or_insert(0);
            *slot = slot.saturating_add(grant);
        }
        Ok(grant)
    }

    /// Atomically reserves up to the requested in-flight byte allowance across ALL deduplicated
    /// `(key, bytes, max_bytes)` buckets using a single `io_lock` acquisition and single `redb`
    /// read transaction. Every bucket receives the same tightest positive allowance, or
    /// `Err(EgressError::ByteBudgetExceeded)` is returned with zero mutations on failure.
    pub fn reserve_in_flight_many(
        &self,
        buckets: &[(&str, u64, Option<u64>)],
    ) -> Result<u64, EgressError> {
        self.reserve_in_flight_many_with_min(buckets, 1)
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
        self.reserve_in_flight_many(&[(key, bytes, max_bytes)])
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
        let locked = self.lock_and_open_redb()?;
        let rtx = locked
            .db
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
    /// `redb` write transaction before updating and committing any key, returning each input
    /// entry's post-commit remaining byte allowance (`None` if unlimited) in input order.
    pub fn check_and_reserve_many_with_remaining(
        &self,
        entries: &[(&str, u64, Option<u64>, Option<u64>)],
    ) -> Result<Vec<Option<u64>>, EgressError> {
        let deduped = dedup_budget_entries(entries);
        if deduped.is_empty() {
            return Ok(Vec::new());
        }
        let locked = self.lock_and_open_redb()?;
        let wtx = locked
            .db
            .begin_write()
            .map_err(|e| EgressError::Transport(format!("budget write tx: {e}")))?;
        let mut dedup_remaining: Vec<(&str, Option<u64>)> = Vec::with_capacity(deduped.len());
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
                let next_bytes = cur_bytes.saturating_add(entry.outgoing_bytes);
                if let Some(cap_bytes) = entry.max_bytes_total {
                    if next_bytes.saturating_add(in_flight) > cap_bytes {
                        return Err(EgressError::ByteBudgetExceeded(cap_bytes));
                    }
                }
                let remaining = entry
                    .max_bytes_total
                    .map(|cap| cap.saturating_sub(next_bytes.saturating_add(in_flight)));
                dedup_remaining.push((entry.key, remaining));
                updates.push((entry.key, (next_bytes, cur_reqs.saturating_add(1))));
            }
            drop(in_flight_map);

            for (key, next_val) in updates {
                tbl.insert(key, next_val)
                    .map_err(|e| EgressError::Transport(format!("budget insert: {e}")))?;
            }
        }
        wtx.commit()
            .map_err(|e| EgressError::Transport(format!("budget commit: {e}")))?;
        drop(locked);

        let result = entries
            .iter()
            .map(|(key, _, _, _)| {
                dedup_remaining
                    .iter()
                    .find(|(k, _)| k == key)
                    .and_then(|(_, rem)| *rem)
            })
            .collect();
        Ok(result)
    }

    /// Atomically checks ALL deduplicated keys (including live `in_flight_bytes`) inside one
    /// `redb` write transaction before updating and committing any key.
    pub fn check_and_reserve_many(
        &self,
        entries: &[(&str, u64, Option<u64>, Option<u64>)],
    ) -> Result<(), EgressError> {
        self.check_and_reserve_many_with_remaining(entries)
            .map(|_| ())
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

    /// Atomically commits durable received bytes to `redb` AND releases in-flight reserved bytes
    /// across ALL deduplicated buckets inside a single `io_lock` acquisition and a single `redb`
    /// write transaction.
    ///
    /// Each entry is `(key, received_bytes, release_in_flight_bytes, max_bytes_total)`.
    /// Decrementing `in_flight_bytes` before releasing `io_lock` closes the double-counting race
    /// window where peer threads could otherwise observe both durable and in-flight bytes at once.
    /// Over-cap bytes are still durably recorded before returning `Err(EgressError::ByteBudgetExceeded)`.
    pub fn record_received_and_release_many(
        &self,
        entries: &[(&str, u64, u64, Option<u64>)],
    ) -> Result<(), EgressError> {
        let deduped = dedup_record_release_entries(entries);
        if deduped.is_empty() {
            return Ok(());
        }

        let any_received = deduped.iter().any(|e| e.received_bytes > 0);
        if !any_received {
            let _io_guard = self
                .io_lock
                .lock()
                .map_err(|_| EgressError::Transport("budget lock poisoned".into()))?;
            self.release_in_flight_entries(&deduped);
            return Ok(());
        }

        let locked = match self.lock_and_open_redb() {
            Ok(l) => l,
            Err(err) => {
                self.release_in_flight_entries(&deduped);
                return Err(err);
            }
        };

        let commit_res = Self::write_received_to_db(&locked.db, &deduped);
        // Release in-flight bytes BEFORE dropping `locked` (and releasing `io_lock`).
        self.release_in_flight_entries(&deduped);
        drop(locked);

        let exceeded_cap = commit_res?;
        if let Some(cap) = exceeded_cap {
            return Err(EgressError::ByteBudgetExceeded(cap));
        }
        Ok(())
    }

    /// Durably records received bytes against `max_bytes_total` EVEN when the cap is exceeded,
    /// preventing repeated over-budget fetches from evading accounting.
    pub fn record_received_bytes(
        &self,
        key: &str,
        received_bytes: u64,
        max_bytes_total: Option<u64>,
    ) -> Result<(), EgressError> {
        self.record_received_and_release_many(&[(key, received_bytes, 0, max_bytes_total)])
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }
}

struct InFlightBucket {
    key: String,
    cap: Option<u64>,
    reserved: u64,
}

/// RAII tracker that incrementally reserves in-flight byte quotas (in 32 KiB quanta) across one
/// or more budget buckets and atomically commits durable bytes while releasing active reservations
/// on [`InFlightBudgetGuard::commit_and_release`] (or releases remaining reservations on drop).
pub(crate) struct InFlightBudgetGuard<B: Deref<Target = BudgetStore>> {
    store: Option<B>,
    buckets: Vec<InFlightBucket>,
    consumed: u64,
    credit: u64,
    released: bool,
}

impl<B: Deref<Target = BudgetStore>> InFlightBudgetGuard<B> {
    pub(crate) fn new(store: Option<B>, candidates: &[(&str, Option<u64>)]) -> Self {
        let mut buckets: Vec<InFlightBucket> = Vec::new();
        if store.is_some() {
            for &(key, max_opt) in candidates {
                if let Some(existing) = buckets.iter_mut().find(|b| b.key == key) {
                    existing.cap = match (existing.cap, max_opt) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                } else {
                    buckets.push(InFlightBucket {
                        key: key.to_string(),
                        cap: max_opt,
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
            released: false,
        }
    }

    pub(crate) fn consume(&mut self, bytes: u64) -> Result<(), EgressError> {
        if bytes == 0 || self.released || self.buckets.is_empty() {
            return Ok(());
        }
        let Some(store) = self.store.as_deref() else {
            return Ok(());
        };
        if !self.buckets.iter().any(|b| b.cap.is_some()) {
            return Ok(());
        }
        let next_consumed = self.consumed.saturating_add(bytes);
        if next_consumed <= self.credit {
            self.consumed = next_consumed;
            return Ok(());
        }
        let needed = next_consumed.saturating_sub(self.credit);
        let want = needed.max(IN_FLIGHT_QUANTUM);

        let capped: Vec<(&str, u64, Option<u64>)> = self
            .buckets
            .iter()
            .filter_map(|b| b.cap.map(|cap| (b.key.as_str(), want, Some(cap))))
            .collect();

        let granted = store.reserve_in_flight_many_with_min(&capped, needed)?;

        for bucket in &mut self.buckets {
            if bucket.cap.is_some() {
                bucket.reserved = bucket.reserved.saturating_add(granted);
            }
        }
        self.credit = self.credit.saturating_add(granted);
        self.consumed = next_consumed;
        Ok(())
    }

    /// Atomically commits `actual_bytes` to `redb` and releases all active in-flight reservations
    /// in a single `io_lock` + `redb` write transaction, marking the guard released so `Drop`
    /// will not double-release.
    pub(crate) fn commit_and_release_in_place(
        &mut self,
        actual_bytes: u64,
    ) -> Result<(), EgressError> {
        if self.released {
            return Ok(());
        }
        self.released = true;
        let Some(store) = self.store.as_deref() else {
            self.credit = 0;
            self.consumed = 0;
            return Ok(());
        };
        if self.buckets.is_empty() {
            self.credit = 0;
            self.consumed = 0;
            return Ok(());
        }

        let entries: Vec<(&str, u64, u64, Option<u64>)> = self
            .buckets
            .iter()
            .map(|b| (b.key.as_str(), actual_bytes, b.reserved, b.cap))
            .collect();
        let res = store.record_received_and_release_many(&entries);
        for bucket in &mut self.buckets {
            bucket.reserved = 0;
        }
        self.credit = 0;
        self.consumed = 0;
        res
    }

    /// Consumes the guard, atomically committing `actual_bytes` to `redb` and releasing all
    /// active in-flight reservations without exposing a double-counting window.
    pub(crate) fn commit_and_release(mut self, actual_bytes: u64) -> Result<(), EgressError> {
        self.commit_and_release_in_place(actual_bytes)
    }

    fn release_all(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let Some(store) = self.store.as_deref() else {
            return;
        };
        let to_release: Vec<DedupRecordReleaseEntry<'_>> = self
            .buckets
            .iter()
            .filter(|b| b.reserved > 0)
            .map(|b| DedupRecordReleaseEntry {
                key: b.key.as_str(),
                received_bytes: 0,
                release_in_flight_bytes: b.reserved,
                max_bytes_total: b.cap,
            })
            .collect();
        store.release_in_flight_entries(&to_release);
        for bucket in &mut self.buckets {
            bucket.reserved = 0;
        }
        self.credit = 0;
        self.consumed = 0;
    }
}

impl<B: Deref<Target = BudgetStore>> Drop for InFlightBudgetGuard<B> {
    fn drop(&mut self) {
        if !self.released {
            self.release_all();
        }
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

    #[test]
    fn i4_egr_1_concurrent_reserve_and_commit_never_double_counts() {
        use std::sync::{Arc, Barrier};

        let path =
            std::env::temp_dir().join(format!("wardline_budget_nodbl_{}.redb", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Arc::new(BudgetStore::open(&path).unwrap());

        // 1. Direct reserve_in_flight_many + record_received_and_release_many with ZERO slack:
        //    8 threads * 15 rounds * 4096 bytes = 491_520 bytes == cap.
        const DIRECT_THREADS: usize = 8;
        const DIRECT_ITERS: usize = 15;
        const DIRECT_CHUNK: u64 = 4096;
        const DIRECT_CAP: u64 = (DIRECT_THREADS * DIRECT_ITERS) as u64 * DIRECT_CHUNK;

        let barrier = Arc::new(Barrier::new(DIRECT_THREADS));
        let mut handles = Vec::with_capacity(DIRECT_THREADS);
        for _ in 0..DIRECT_THREADS {
            let s = Arc::clone(&store);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                for _ in 0..DIRECT_ITERS {
                    let granted = s
                        .reserve_in_flight_many(&[
                            ("host_a", DIRECT_CHUNK, Some(DIRECT_CAP)),
                            (GLOBAL_BUDGET_KEY, DIRECT_CHUNK, Some(DIRECT_CAP)),
                        ])
                        .expect("exact-cap reserve_in_flight_many must not false-fail");
                    assert_eq!(granted, DIRECT_CHUNK);
                    s.record_received_and_release_many(&[
                        ("host_a", DIRECT_CHUNK, granted, Some(DIRECT_CAP)),
                        (GLOBAL_BUDGET_KEY, DIRECT_CHUNK, granted, Some(DIRECT_CAP)),
                    ])
                    .expect("atomic commit+release must not exceed exact cap");
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(store.snapshot("host_a").unwrap(), (DIRECT_CAP, 0));
        assert_eq!(store.snapshot(GLOBAL_BUDGET_KEY).unwrap(), (DIRECT_CAP, 0));
        assert_eq!(
            store.remaining_bytes("host_a", Some(DIRECT_CAP)).unwrap(),
            Some(0)
        );
        assert_eq!(
            store
                .remaining_bytes(GLOBAL_BUDGET_KEY, Some(DIRECT_CAP))
                .unwrap(),
            Some(0)
        );

        // 2. InFlightBudgetGuard::consume + commit_and_release with ZERO slack across exact
        //    32 KiB quanta: 4 threads * 6 rounds * 32_768 = 786_432 == cap.
        const GUARD_THREADS: usize = 4;
        const GUARD_ITERS: usize = 6;
        const GUARD_CAP: u64 = (GUARD_THREADS * GUARD_ITERS) as u64 * IN_FLIGHT_QUANTUM;
        const GLOBAL_GUARD_CAP: u64 = DIRECT_CAP + GUARD_CAP;

        let g_barrier = Arc::new(Barrier::new(GUARD_THREADS));
        let mut g_handles = Vec::with_capacity(GUARD_THREADS);
        for _ in 0..GUARD_THREADS {
            let s = Arc::clone(&store);
            let b = Arc::clone(&g_barrier);
            g_handles.push(std::thread::spawn(move || {
                b.wait();
                for _ in 0..GUARD_ITERS {
                    let mut guard = InFlightBudgetGuard::new(
                        Some(Arc::clone(&s)),
                        &[
                            ("guard_host", Some(GUARD_CAP)),
                            (GLOBAL_BUDGET_KEY, Some(GLOBAL_GUARD_CAP)),
                        ],
                    );
                    for _ in 0..4 {
                        guard
                            .consume(IN_FLIGHT_QUANTUM / 4)
                            .expect("quantum consume must never hit double-counting false cap");
                    }
                    guard
                        .commit_and_release(IN_FLIGHT_QUANTUM)
                        .expect("atomic commit_and_release must succeed");
                }
            }));
        }
        for h in g_handles {
            h.join().unwrap();
        }
        assert_eq!(store.snapshot("guard_host").unwrap(), (GUARD_CAP, 0));
        assert_eq!(
            store.snapshot(GLOBAL_BUDGET_KEY).unwrap(),
            (GLOBAL_GUARD_CAP, 0)
        );
        assert_eq!(
            store
                .remaining_bytes("guard_host", Some(GUARD_CAP))
                .unwrap(),
            Some(0)
        );

        // 3. Atomic rollback on reserve_in_flight_many: second bucket exhausted leaves first untouched.
        assert!(matches!(
            store.reserve_in_flight_many(&[
                ("fresh_bucket", 1024, Some(4096)),
                ("guard_host", 1024, Some(GUARD_CAP)),
            ]),
            Err(EgressError::ByteBudgetExceeded(GUARD_CAP))
        ));
        assert_eq!(
            store.remaining_bytes("fresh_bucket", Some(4096)).unwrap(),
            Some(4096)
        );

        // 4. check_and_reserve_many_with_remaining returns accurate post-commit remaining allowances.
        let rem = store
            .check_and_reserve_many_with_remaining(&[
                ("rem_host", 120, Some(500), Some(2)),
                ("rem_unlimited", 120, None, Some(2)),
            ])
            .unwrap();
        assert_eq!(rem, vec![Some(380), None]);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn i6_p1_contended_redb_does_not_serialize_peer_threads_on_io_lock() {
        use std::sync::{Arc, Barrier};

        let path = std::env::temp_dir().join(format!(
            "wardline_budget_contend_par_{}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store = Arc::new(BudgetStore::open(&path).unwrap());

        // Hold an exclusive redb handle longer than MAX_TOTAL_WAIT (2s) while 4 peer threads
        // concurrently attempt `snapshot`. Because `io_lock` is dropped before sleeping, all 4
        // back off in parallel (~2s total) instead of serializing for 4 * 2s = 8s.
        let holder_path = path.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let db = open_redb_safe(&holder_path).unwrap();
            tx.send(()).unwrap();
            let _ = done_rx.recv_timeout(Duration::from_secs(6));
            drop(db);
        });
        rx.recv().unwrap();

        let barrier = Arc::new(Barrier::new(4));
        let start = Instant::now();
        let mut workers = Vec::with_capacity(4);
        for _ in 0..4 {
            let s = Arc::clone(&store);
            let b = Arc::clone(&barrier);
            workers.push(std::thread::spawn(move || {
                b.wait();
                s.snapshot("k")
            }));
        }
        for w in workers {
            assert!(w.join().unwrap().is_err());
        }
        let elapsed = start.elapsed();
        let _ = done_tx.send(());
        holder.join().unwrap();

        assert!(
            elapsed < Duration::from_secs(5),
            "peer threads serialized behind io_lock during redb backoff: elapsed={elapsed:?}"
        );
        let _ = std::fs::remove_file(&path);
    }
}
