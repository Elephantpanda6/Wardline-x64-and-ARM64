#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use redb::{Database, ReadableTable, TableDefinition};
use wardline_vault::protect_path_owner_only;

use crate::EgressError;

const BUDGET_TABLE: TableDefinition<&str, (u64, u64)> = TableDefinition::new("egress_budgets_v1");
pub const GLOBAL_BUDGET_KEY: &str = "__global__";
pub(crate) const IN_FLIGHT_QUANTUM: u64 = 32 * 1024;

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
                std::fs::create_dir_all(parent)
                    .map_err(|e| EgressError::Transport(format!("budget dir error: {e}")))?;
            }
        }
        {
            let db = Database::create(&db_path)
                .map_err(|e| EgressError::Transport(format!("budget redb open failed: {e}")))?;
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
        let _ = protect_path_owner_only(&db_path);
        Ok(Self {
            db_path,
            io_lock: Mutex::new(()),
            in_flight_bytes: Mutex::new(HashMap::new()),
        })
    }

    fn read_durable_unlocked(&self, key: &str) -> Result<(u64, u64), EgressError> {
        let db = Database::create(&self.db_path)
            .map_err(|e| EgressError::Transport(format!("budget redb open failed: {e}")))?;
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

    /// Checks caps BEFORE dispatching a request and durably reserves 1 request slot (`max_requests`)
    /// plus checks remaining byte allowance (`max_bytes_total`) accounting for live in-flight bytes.
    pub fn check_and_reserve_request(
        &self,
        key: &str,
        outgoing_bytes: u64,
        max_bytes_total: Option<u64>,
        max_requests: Option<u64>,
    ) -> Result<(), EgressError> {
        let _g = self
            .io_lock
            .lock()
            .map_err(|_| EgressError::Transport("budget lock poisoned".into()))?;
        let db = Database::create(&self.db_path)
            .map_err(|e| EgressError::Transport(format!("budget redb open failed: {e}")))?;
        let wtx = db
            .begin_write()
            .map_err(|e| EgressError::Transport(format!("budget write tx: {e}")))?;
        {
            let mut tbl = wtx
                .open_table(BUDGET_TABLE)
                .map_err(|e| EgressError::Transport(format!("budget table open: {e}")))?;
            let (cur_bytes, cur_reqs) = tbl
                .get(key)
                .map_err(|e| EgressError::Transport(format!("budget get: {e}")))?
                .map(|v| v.value())
                .unwrap_or((0, 0));

            if let Some(cap_reqs) = max_requests {
                if cur_reqs.saturating_add(1) > cap_reqs {
                    return Err(EgressError::ByteBudgetExceeded(cap_reqs));
                }
            }
            let in_flight = self.in_flight_for(key)?;
            if let Some(cap_bytes) = max_bytes_total {
                if cur_bytes
                    .saturating_add(in_flight)
                    .saturating_add(outgoing_bytes)
                    > cap_bytes
                {
                    return Err(EgressError::ByteBudgetExceeded(cap_bytes));
                }
            }

            tbl.insert(
                key,
                (
                    cur_bytes.saturating_add(outgoing_bytes),
                    cur_reqs.saturating_add(1),
                ),
            )
            .map_err(|e| EgressError::Transport(format!("budget insert: {e}")))?;
        }
        wtx.commit()
            .map_err(|e| EgressError::Transport(format!("budget commit: {e}")))?;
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
        let _g = self
            .io_lock
            .lock()
            .map_err(|_| EgressError::Transport("budget lock poisoned".into()))?;
        let db = Database::create(&self.db_path)
            .map_err(|e| EgressError::Transport(format!("budget redb open failed: {e}")))?;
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
}
