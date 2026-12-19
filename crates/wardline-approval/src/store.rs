#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wardline_core::ActionRequest;
use wardline_platform::acl::{
    protect_path_owner_only, verify_owner_only_file, write_secret_file_owner_only,
};

use crate::ApprovalError;

const TICKETS_TABLE: TableDefinition<&[u8; 16], &str> = TableDefinition::new("approval_tickets");
const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
const OPEN_DB_MAX_WAIT: Duration = Duration::from_secs(2);

pub const MAX_PENDING_TICKETS: usize = 1024;
pub const MAX_TOTAL_TICKETS: usize = 4096;
pub const TERMINAL_RETENTION_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Consumed,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalTicket {
    pub ticket_id: Uuid,
    pub action_digest_hex: String,
    pub scope_key: String,
    pub reason: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub decided_by: Option<String>,
    pub decided_at_unix: Option<u64>,
    pub status: ApprovalStatus,
}

pub fn compute_bound_action_digest(
    action: &ActionRequest,
    policy_name: &str,
    scope_key: &str,
    payload_binding: &[u8],
) -> Result<[u8; 32], ApprovalError> {
    let payload = serde_json::to_vec(&(policy_name, scope_key, action))
        .map_err(|e| ApprovalError::Storage(e.to_string()))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wardline.approval.v1\0");
    hasher.update(&payload);
    hasher.update(b"\0");
    hasher.update(payload_binding);
    Ok(*hasher.finalize().as_bytes())
}

pub fn compute_action_digest(
    action: &ActionRequest,
    policy_name: &str,
    scope_key: &str,
) -> Result<[u8; 32], ApprovalError> {
    compute_bound_action_digest(action, policy_name, scope_key, b"")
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

fn verify_existing_db_path(path: &Path) -> Result<bool, ApprovalError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(ApprovalError::Storage(format!(
                    "approval database path '{}' must not be a symlink or reparse point",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(ApprovalError::Storage(format!(
                    "approval database path '{}' must be a regular file",
                    path.display()
                )));
            }
            verify_owner_only_file(path).map_err(|e| ApprovalError::Storage(e.to_string()))?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ApprovalError::Storage(e.to_string())),
    }
}

fn read_bounded_owner_only_snapshot(path: &Path) -> Result<Vec<u8>, ApprovalError> {
    let file =
        open_regular_file_no_follow(path).map_err(|e| ApprovalError::Storage(e.to_string()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| ApprovalError::Storage(e.to_string()))?;
    if is_symlink_or_reparse(&opened_meta) {
        return Err(ApprovalError::Storage(format!(
            "approval snapshot '{}' must not be a symlink or reparse point",
            path.display()
        )));
    }
    if !opened_meta.is_file() {
        return Err(ApprovalError::Storage(format!(
            "approval snapshot '{}' must be a regular file",
            path.display()
        )));
    }
    if opened_meta.len() > MAX_SNAPSHOT_BYTES as u64 {
        return Err(ApprovalError::Storage(format!(
            "approval snapshot '{}' exceeds maximum size of {MAX_SNAPSHOT_BYTES} bytes",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = opened_meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(ApprovalError::Storage(format!(
                "approval snapshot '{}' has insecure permissions (mode {mode:o})",
                path.display()
            )));
        }
        let path_meta =
            std::fs::symlink_metadata(path).map_err(|e| ApprovalError::Storage(e.to_string()))?;
        if is_symlink_or_reparse(&path_meta)
            || path_meta.dev() != opened_meta.dev()
            || path_meta.ino() != opened_meta.ino()
        {
            return Err(ApprovalError::Storage(format!(
                "approval snapshot '{}' changed identity during open",
                path.display()
            )));
        }
    }
    verify_owner_only_file(path).map_err(|e| ApprovalError::Storage(e.to_string()))?;
    let _ = wardline_platform::flock::file_identity(&file)
        .map_err(|e| ApprovalError::Storage(e.to_string()))?;

    let mut raw = Vec::new();
    file.take((MAX_SNAPSHOT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| ApprovalError::Storage(e.to_string()))?;
    if raw.len() > MAX_SNAPSHOT_BYTES {
        return Err(ApprovalError::Storage(format!(
            "approval snapshot '{}' exceeds maximum size of {MAX_SNAPSHOT_BYTES} bytes",
            path.display()
        )));
    }
    Ok(raw)
}

fn is_terminal_status(status: ApprovalStatus) -> bool {
    matches!(
        status,
        ApprovalStatus::Consumed | ApprovalStatus::Denied | ApprovalStatus::Expired
    )
}

fn is_valid_digest_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug)]
pub struct ApprovalStore {
    path: PathBuf,
    io_lock: Mutex<()>,
}

impl ApprovalStore {
    fn lock_io(&self) -> Result<MutexGuard<'_, ()>, ApprovalError> {
        self.io_lock
            .lock()
            .map_err(|_| ApprovalError::Storage("approval store io_lock poisoned".into()))
    }

    fn open_db_inner(
        &self,
        _io_guard: &MutexGuard<'_, ()>,
        protect_if_created: bool,
    ) -> Result<Database, ApprovalError> {
        let existed = verify_existing_db_path(&self.path)?;
        let start = Instant::now();
        let mut backoff_ms = 5u64;
        loop {
            match Database::create(&self.path) {
                Ok(db) => {
                    if protect_if_created && !existed {
                        protect_path_owner_only(&self.path)
                            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                    }
                    return Ok(db);
                }
                Err(redb::DatabaseError::DatabaseAlreadyOpen) => {
                    let elapsed = start.elapsed();
                    if elapsed >= OPEN_DB_MAX_WAIT {
                        return Err(ApprovalError::Storage(
                            "failed to open approval database: database already open".into(),
                        ));
                    }
                    let remaining = OPEN_DB_MAX_WAIT.saturating_sub(elapsed);
                    std::thread::sleep(Duration::from_millis(backoff_ms).min(remaining));
                    backoff_ms = backoff_ms.saturating_mul(2).min(100);
                }
                Err(e) => return Err(ApprovalError::Storage(e.to_string())),
            }
        }
    }

    fn open_db(&self, io_guard: &MutexGuard<'_, ()>) -> Result<Database, ApprovalError> {
        self.open_db_inner(io_guard, true)
    }

    pub fn open(path: &Path) -> Result<Self, ApprovalError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let parent_existed = match std::fs::symlink_metadata(parent) {
                    Ok(_) => true,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => false,
                    Err(e) => return Err(ApprovalError::Storage(e.to_string())),
                };
                if !parent_existed {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                    protect_path_owner_only(parent)
                        .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                }
            }
        }
        let existed = verify_existing_db_path(path)?;
        let store = Self {
            path: path.to_path_buf(),
            io_lock: Mutex::new(()),
        };
        {
            let io_guard = store.lock_io()?;
            let db = store.open_db_inner(&io_guard, false)?;
            let tx = db
                .begin_write()
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            {
                let _ = tx
                    .open_table(TICKETS_TABLE)
                    .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            }
            tx.commit()
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            drop(db);
            if !existed {
                protect_path_owner_only(path).map_err(|e| ApprovalError::Storage(e.to_string()))?;
            }
        }
        Ok(store)
    }

    pub fn submit_request(
        &self,
        action_digest: [u8; 32],
        scope_key: impl Into<String>,
        reason: impl Into<String>,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<ApprovalTicket, ApprovalError> {
        let ticket = ApprovalTicket {
            ticket_id: Uuid::new_v4(),
            action_digest_hex: hex_encode(&action_digest),
            scope_key: scope_key.into(),
            reason: reason.into(),
            created_at_unix: now_unix,
            expires_at_unix: now_unix.saturating_add(ttl_secs.max(1)),
            decided_by: None,
            decided_at_unix: None,
            status: ApprovalStatus::Pending,
        };
        let json =
            serde_json::to_string(&ticket).map_err(|e| ApprovalError::Storage(e.to_string()))?;
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
        let tx = db
            .begin_write()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(TICKETS_TABLE)
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            let current_len =
                tbl.len()
                    .map_err(|e| ApprovalError::Storage(e.to_string()))? as usize;

            if current_len >= MAX_PENDING_TICKETS {
                let mut pending_count = 0usize;
                let mut expired_updates: Vec<(Uuid, ApprovalTicket)> = Vec::new();
                // (priority: 0=Expired, 1=Consumed/Denied; timestamp; ticket_id)
                let mut terminal_tickets: Vec<(u8, u64, Uuid)> = Vec::new();

                {
                    let iter = tbl
                        .iter()
                        .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                    for item in iter {
                        let (k, val) = item.map_err(|e| ApprovalError::Storage(e.to_string()))?;
                        let id = Uuid::from_bytes(*k.value());
                        let mut existing: ApprovalTicket = serde_json::from_str(val.value())
                            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                        if matches!(
                            existing.status,
                            ApprovalStatus::Pending | ApprovalStatus::Approved
                        ) && now_unix >= existing.expires_at_unix
                        {
                            existing.status = ApprovalStatus::Expired;
                            terminal_tickets.push((0, existing.expires_at_unix, id));
                            expired_updates.push((id, existing));
                        } else if existing.status == ApprovalStatus::Pending {
                            pending_count += 1;
                        } else if is_terminal_status(existing.status) {
                            let prio = if existing.status == ApprovalStatus::Expired {
                                0
                            } else {
                                1
                            };
                            let ts = existing.decided_at_unix.unwrap_or(existing.expires_at_unix);
                            terminal_tickets.push((prio, ts, id));
                        }
                    }
                }

                if pending_count >= MAX_PENDING_TICKETS {
                    return Err(ApprovalError::Storage(format!(
                        "pending approval ticket limit ({MAX_PENDING_TICKETS}) reached"
                    )));
                }

                let mut pruned_ids: HashSet<Uuid> = HashSet::new();
                if current_len >= MAX_TOTAL_TICKETS {
                    let need_to_free = (current_len + 1).saturating_sub(MAX_TOTAL_TICKETS);
                    terminal_tickets.sort_unstable();
                    if terminal_tickets.len() < need_to_free {
                        return Err(ApprovalError::Storage(format!(
                            "total approval ticket limit ({MAX_TOTAL_TICKETS}) reached"
                        )));
                    }
                    for (_, _, id) in terminal_tickets.into_iter().take(need_to_free) {
                        tbl.remove(id.as_bytes())
                            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                        pruned_ids.insert(id);
                    }
                }

                for (id, expired_ticket) in expired_updates {
                    if pruned_ids.contains(&id) {
                        continue;
                    }
                    let encoded = serde_json::to_string(&expired_ticket)
                        .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                    tbl.insert(id.as_bytes(), encoded.as_str())
                        .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                }
            }

            tbl.insert(ticket.ticket_id.as_bytes(), json.as_str())
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        Ok(ticket)
    }

    pub fn get(&self, ticket_id: Uuid) -> Result<ApprovalTicket, ApprovalError> {
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
        let tx = db
            .begin_read()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        let tbl = tx
            .open_table(TICKETS_TABLE)
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        let val = tbl
            .get(ticket_id.as_bytes())
            .map_err(|e| ApprovalError::Storage(e.to_string()))?
            .ok_or(ApprovalError::NotFound(ticket_id))?;
        serde_json::from_str(val.value()).map_err(|e| ApprovalError::Storage(e.to_string()))
    }

    pub fn approve(
        &self,
        ticket_id: Uuid,
        approver: impl Into<String>,
        now_unix: u64,
        ttl_override_secs: Option<u64>,
    ) -> Result<ApprovalTicket, ApprovalError> {
        self.transition(ticket_id, now_unix, |ticket| {
            if ticket.status != ApprovalStatus::Pending {
                return Err(ApprovalError::InvalidState(ticket_id, ticket.status));
            }
            if now_unix >= ticket.expires_at_unix {
                ticket.status = ApprovalStatus::Expired;
                return Err(ApprovalError::Expired(ticket_id));
            }
            if let Some(ttl) = ttl_override_secs {
                ticket.expires_at_unix = now_unix.saturating_add(ttl.max(1));
            }
            ticket.decided_by = Some(approver.into());
            ticket.decided_at_unix = Some(now_unix);
            ticket.status = ApprovalStatus::Approved;
            Ok(())
        })
    }

    pub fn deny(
        &self,
        ticket_id: Uuid,
        approver: impl Into<String>,
        now_unix: u64,
    ) -> Result<ApprovalTicket, ApprovalError> {
        self.transition(ticket_id, now_unix, |ticket| {
            if !matches!(
                ticket.status,
                ApprovalStatus::Pending | ApprovalStatus::Approved
            ) {
                return Err(ApprovalError::InvalidState(ticket_id, ticket.status));
            }
            ticket.decided_by = Some(approver.into());
            ticket.decided_at_unix = Some(now_unix);
            ticket.status = ApprovalStatus::Denied;
            Ok(())
        })
    }

    pub fn consume(
        &self,
        ticket_id: Uuid,
        expected_digest: [u8; 32],
        now_unix: u64,
    ) -> Result<ApprovalTicket, ApprovalError> {
        let expected_hex = hex_encode(&expected_digest);
        self.transition(ticket_id, now_unix, |ticket| {
            if ticket.status != ApprovalStatus::Approved {
                return Err(ApprovalError::InvalidState(ticket_id, ticket.status));
            }
            if now_unix >= ticket.expires_at_unix {
                ticket.status = ApprovalStatus::Expired;
                return Err(ApprovalError::Expired(ticket_id));
            }
            if ticket.action_digest_hex != expected_hex {
                return Err(ApprovalError::DigestMismatch(ticket_id));
            }
            ticket.status = ApprovalStatus::Consumed;
            Ok(())
        })
    }

    pub fn list_pending(&self, now_unix: u64) -> Result<Vec<ApprovalTicket>, ApprovalError> {
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
        let tx = db
            .begin_read()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        let tbl = tx
            .open_table(TICKETS_TABLE)
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl
            .iter()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| ApprovalError::Storage(e.to_string()))?;
            let ticket: ApprovalTicket = serde_json::from_str(val.value())
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            if ticket.status == ApprovalStatus::Pending && now_unix < ticket.expires_at_unix {
                out.push(ticket);
            }
        }
        Ok(out)
    }

    pub fn list_tickets(
        &self,
        status_filter: Option<ApprovalStatus>,
    ) -> Result<Vec<ApprovalTicket>, ApprovalError> {
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
        let tx = db
            .begin_read()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        let tbl = tx
            .open_table(TICKETS_TABLE)
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for item in tbl
            .iter()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?
        {
            let (_, val) = item.map_err(|e| ApprovalError::Storage(e.to_string()))?;
            let ticket: ApprovalTicket = serde_json::from_str(val.value())
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            if status_filter.is_none_or(|want| ticket.status == want) {
                out.push(ticket);
            }
        }
        out.sort_by_key(|t| (t.created_at_unix, t.ticket_id));
        Ok(out)
    }

    pub fn save_snapshot_json(&self, path: &Path) -> Result<usize, ApprovalError> {
        let tickets = self.list_tickets(None)?;
        let json = serde_json::to_vec_pretty(&tickets)
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        write_secret_file_owner_only(path, &json)
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        Ok(tickets.len())
    }

    pub fn load_snapshot_json(&self, path: &Path) -> Result<usize, ApprovalError> {
        let raw = read_bounded_owner_only_snapshot(path)?;
        let tickets: Vec<ApprovalTicket> =
            serde_json::from_slice(&raw).map_err(|e| ApprovalError::Storage(e.to_string()))?;
        if tickets.len() > MAX_TOTAL_TICKETS {
            return Err(ApprovalError::Storage(format!(
                "approval snapshot contains {} tickets, exceeding maximum of {MAX_TOTAL_TICKETS}",
                tickets.len()
            )));
        }
        for ticket in &tickets {
            if !is_valid_digest_hex(&ticket.action_digest_hex) {
                return Err(ApprovalError::Storage(format!(
                    "invalid action_digest_hex for ticket {}",
                    ticket.ticket_id
                )));
            }
            if ticket.expires_at_unix < ticket.created_at_unix {
                return Err(ApprovalError::Storage(format!(
                    "invalid timestamps for ticket {}: expires_at_unix < created_at_unix",
                    ticket.ticket_id
                )));
            }
        }

        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
        let tx = db
            .begin_write()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(TICKETS_TABLE)
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            for ticket in &tickets {
                let existing_status = tbl
                    .get(ticket.ticket_id.as_bytes())
                    .map_err(|e| ApprovalError::Storage(e.to_string()))?
                    .map(|guard| {
                        serde_json::from_str::<ApprovalTicket>(guard.value())
                            .map(|t| t.status)
                            .map_err(|e| ApprovalError::Storage(e.to_string()))
                    })
                    .transpose()?;
                if let Some(prev_status) = existing_status {
                    if is_terminal_status(prev_status) && !is_terminal_status(ticket.status) {
                        return Err(ApprovalError::InvalidState(ticket.ticket_id, prev_status));
                    }
                }
                let encoded = serde_json::to_string(ticket)
                    .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                tbl.insert(ticket.ticket_id.as_bytes(), encoded.as_str())
                    .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            }
        }
        tx.commit()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        Ok(tickets.len())
    }

    pub fn sweep_expired(&self, now_unix: u64) -> Result<usize, ApprovalError> {
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
        let tx = db
            .begin_write()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        let mut newly_expired: Vec<(Uuid, ApprovalTicket)> = Vec::new();
        let mut to_delete: HashSet<Uuid> = HashSet::new();
        let mut surviving_terminal: Vec<(u64, Uuid)> = Vec::new();
        let mut total_count = 0usize;

        {
            let tbl = tx
                .open_table(TICKETS_TABLE)
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            for item in tbl
                .iter()
                .map_err(|e| ApprovalError::Storage(e.to_string()))?
            {
                let (k, val) = item.map_err(|e| ApprovalError::Storage(e.to_string()))?;
                let id = Uuid::from_bytes(*k.value());
                let mut ticket: ApprovalTicket = serde_json::from_str(val.value())
                    .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                total_count += 1;

                let mut became_expired = false;
                if matches!(
                    ticket.status,
                    ApprovalStatus::Pending | ApprovalStatus::Approved
                ) && now_unix >= ticket.expires_at_unix
                {
                    ticket.status = ApprovalStatus::Expired;
                    became_expired = true;
                }

                if is_terminal_status(ticket.status) {
                    let terminal_ts = ticket.decided_at_unix.unwrap_or(ticket.expires_at_unix);
                    if now_unix >= terminal_ts.saturating_add(TERMINAL_RETENTION_SECS) {
                        to_delete.insert(id);
                    } else {
                        surviving_terminal.push((terminal_ts, id));
                        if became_expired {
                            newly_expired.push((id, ticket));
                        }
                    }
                }
            }
        }

        let remaining_after_retention = total_count.saturating_sub(to_delete.len());
        if remaining_after_retention > MAX_TOTAL_TICKETS {
            let excess = remaining_after_retention - MAX_TOTAL_TICKETS;
            surviving_terminal.sort_unstable();
            for (_, id) in surviving_terminal.into_iter().take(excess) {
                to_delete.insert(id);
            }
        }

        let mut updated_count = 0usize;
        let deleted_count = to_delete.len();
        if !to_delete.is_empty() || !newly_expired.is_empty() {
            let mut tbl = tx
                .open_table(TICKETS_TABLE)
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            for id in &to_delete {
                tbl.remove(id.as_bytes())
                    .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            }
            for (id, ticket) in newly_expired {
                if to_delete.contains(&id) {
                    continue;
                }
                let json = serde_json::to_string(&ticket)
                    .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                tbl.insert(id.as_bytes(), json.as_str())
                    .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                updated_count += 1;
            }
        }
        let total_swept = updated_count + deleted_count;
        if total_swept > 0 {
            tx.commit()
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        } else {
            drop(tx);
        }
        Ok(total_swept)
    }

    fn transition<F>(
        &self,
        ticket_id: Uuid,
        _now_unix: u64,
        f: F,
    ) -> Result<ApprovalTicket, ApprovalError>
    where
        F: FnOnce(&mut ApprovalTicket) -> Result<(), ApprovalError>,
    {
        let io_guard = self.lock_io()?;
        let db = self.open_db(&io_guard)?;
        let tx = db
            .begin_write()
            .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        let (mutated, result) = {
            let mut tbl = tx
                .open_table(TICKETS_TABLE)
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            let existing = tbl
                .get(ticket_id.as_bytes())
                .map_err(|e| ApprovalError::Storage(e.to_string()))?
                .ok_or(ApprovalError::NotFound(ticket_id))?
                .value()
                .to_string();
            let original_ticket: ApprovalTicket = serde_json::from_str(&existing)
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            let mut ticket = original_ticket.clone();
            let outcome = f(&mut ticket);
            let changed = ticket != original_ticket;
            if changed {
                let encoded = serde_json::to_string(&ticket)
                    .map_err(|e| ApprovalError::Storage(e.to_string()))?;
                tbl.insert(ticket_id.as_bytes(), encoded.as_str())
                    .map_err(|e| ApprovalError::Storage(e.to_string()))?;
            }
            (changed, outcome.map(|_| ticket))
        };
        if mutated {
            tx.commit()
                .map_err(|e| ApprovalError::Storage(e.to_string()))?;
        } else {
            drop(tx);
        }
        result
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("wardline_appr_test_{name}_{}.redb", Uuid::new_v4()))
    }

    #[test]
    fn persists_across_restart_and_prevents_replay_or_wrong_digest() {
        let db_path = temp_db("replay");
        let write_a = ActionRequest::FsWrite {
            path: r"C:\work\repo\a.txt".into(),
        };
        let write_b = ActionRequest::FsWrite {
            path: r"C:\work\repo\b.txt".into(),
        };
        let digest_a = compute_action_digest(&write_a, "p1", "fs_write:a").unwrap();
        let digest_b = compute_action_digest(&write_b, "p1", "fs_write:b").unwrap();

        let id = {
            let store = ApprovalStore::open(&db_path).unwrap();
            let t = store
                .submit_request(digest_a, "fs_write:a", "modify a", 1000, 300)
                .unwrap();
            store.approve(t.ticket_id, "admin", 1005, None).unwrap();
            t.ticket_id
        };

        let store2 = ApprovalStore::open(&db_path).unwrap();
        assert!(matches!(
            store2.consume(id, digest_b, 1010),
            Err(ApprovalError::DigestMismatch(_))
        ));
        store2.consume(id, digest_a, 1011).unwrap();
        assert!(matches!(
            store2.consume(id, digest_a, 1012),
            Err(ApprovalError::InvalidState(_, ApprovalStatus::Consumed))
        ));
        let _ = std::fs::remove_file(db_path);
    }

    #[test]
    fn simultaneous_store_instances_do_not_hold_persistent_lock() {
        let db_path = temp_db("concurrent_instances");
        let write_a = ActionRequest::FsWrite {
            path: r"C:\work\repo\live.txt".into(),
        };
        let digest_a = compute_action_digest(&write_a, "p1", "fs_write:live").unwrap();

        let daemon_store = ApprovalStore::open(&db_path).unwrap();
        let cli_store = ApprovalStore::open(&db_path).unwrap();

        let ticket = daemon_store
            .submit_request(digest_a, "fs_write:live", "needs approval", 2000, 300)
            .unwrap();
        let pending = cli_store.list_pending(2001).unwrap();
        assert_eq!(pending.len(), 1);
        cli_store
            .approve(ticket.ticket_id, "operator", 2002, None)
            .unwrap();
        let consumed = daemon_store
            .consume(ticket.ticket_id, digest_a, 2003)
            .unwrap();
        assert_eq!(consumed.status, ApprovalStatus::Consumed);

        let snap_path = temp_db("snapshot.json");
        let count = daemon_store.save_snapshot_json(&snap_path).unwrap();
        assert_eq!(count, 1);

        let restored_db = temp_db("restored");
        let restored = ApprovalStore::open(&restored_db).unwrap();
        assert_eq!(restored.load_snapshot_json(&snap_path).unwrap(), 1);
        assert_eq!(
            restored
                .list_tickets(Some(ApprovalStatus::Consumed))
                .unwrap()
                .len(),
            1
        );

        let _ = std::fs::remove_file(snap_path);
        let _ = std::fs::remove_file(restored_db);
        let _ = std::fs::remove_file(db_path);
    }

    #[test]
    fn s3b_h6_enforces_owner_only_acl_and_rejects_non_regular_and_symlinks() {
        let root = std::env::temp_dir().join(format!("wardline_appr_h6_{}", Uuid::new_v4()));
        let nested_dir = root.join("nested_state");
        let db_path = nested_dir.join("approvals.redb");

        let store = ApprovalStore::open(&db_path).expect("open creates protected parent & db");
        verify_owner_only_file(&db_path).expect("db file must be owner-only");

        // Passing a directory as DB path must fail closed.
        assert!(matches!(
            ApprovalStore::open(&nested_dir),
            Err(ApprovalError::Storage(_))
        ));

        // Snapshot saved via save_snapshot_json must be owner-only.
        let snap_path = nested_dir.join("snap.json");
        assert_eq!(store.save_snapshot_json(&snap_path).expect("save snap"), 0);
        verify_owner_only_file(&snap_path).expect("snapshot must be owner-only");

        // Loading a directory as snapshot must fail closed.
        assert!(matches!(
            store.load_snapshot_json(&nested_dir),
            Err(ApprovalError::Storage(_))
        ));

        // Symlink DB path & symlink snapshot path must both be rejected.
        let sym_db = nested_dir.join("sym_db.redb");
        let sym_snap = nested_dir.join("sym_snap.json");
        #[cfg(unix)]
        let sym_ok = std::os::unix::fs::symlink(&db_path, &sym_db).is_ok()
            && std::os::unix::fs::symlink(&snap_path, &sym_snap).is_ok();
        #[cfg(windows)]
        let sym_ok = std::os::windows::fs::symlink_file(&db_path, &sym_db).is_ok()
            && std::os::windows::fs::symlink_file(&snap_path, &sym_snap).is_ok();
        if sym_ok {
            assert!(matches!(
                ApprovalStore::open(&sym_db),
                Err(ApprovalError::Storage(_))
            ));
            assert!(matches!(
                store.load_snapshot_json(&sym_snap),
                Err(ApprovalError::Storage(_))
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let loose_snap = nested_dir.join("loose_snap.json");
            std::fs::write(&loose_snap, b"[]").expect("write loose snap");
            std::fs::set_permissions(&loose_snap, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 644");
            assert!(matches!(
                store.load_snapshot_json(&loose_snap),
                Err(ApprovalError::Storage(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn s3b_m1_terminal_consumed_and_denied_tickets_never_overwritten_to_expired() {
        let db_path = temp_db("s3b_m1_terminal");
        let store = ApprovalStore::open(&db_path).expect("open");
        let digest = [0xab_u8; 32];

        let t_consumed = store
            .submit_request(digest, "scope:a", "r1", 1000, 60)
            .expect("submit a");
        store
            .approve(t_consumed.ticket_id, "admin", 1005, None)
            .expect("approve a");
        store
            .consume(t_consumed.ticket_id, digest, 1010)
            .expect("consume a");

        // Replaying AFTER expires_at_unix MUST return InvalidState(Consumed) and NEVER overwrite
        // the status to Expired.
        assert!(matches!(
            store.consume(t_consumed.ticket_id, digest, 5000),
            Err(ApprovalError::InvalidState(_, ApprovalStatus::Consumed))
        ));
        assert_eq!(
            store.get(t_consumed.ticket_id).expect("get a").status,
            ApprovalStatus::Consumed
        );

        let t_denied = store
            .submit_request(digest, "scope:b", "r2", 1000, 60)
            .expect("submit b");
        store
            .deny(t_denied.ticket_id, "admin", 1005)
            .expect("deny b");
        assert!(matches!(
            store.consume(t_denied.ticket_id, digest, 5000),
            Err(ApprovalError::InvalidState(_, ApprovalStatus::Denied))
        ));
        assert_eq!(
            store.get(t_denied.ticket_id).expect("get b").status,
            ApprovalStatus::Denied
        );

        let _ = std::fs::remove_file(db_path);
    }

    #[test]
    fn s3b_m2_load_snapshot_validates_fields_and_blocks_terminal_state_rollback() {
        let db_path = temp_db("s3b_m2_snap");
        let snap_path = temp_db("s3b_m2_snap.json");
        let store = ApprovalStore::open(&db_path).expect("open");
        let digest = [0x12_u8; 32];

        let t_cons = store
            .submit_request(digest, "s:cons", "r", 1000, 60)
            .expect("submit cons");
        store
            .approve(t_cons.ticket_id, "op", 1005, None)
            .expect("approve cons");
        store
            .consume(t_cons.ticket_id, digest, 1010)
            .expect("consume cons");

        let t_den = store
            .submit_request(digest, "s:den", "r", 1000, 60)
            .expect("submit den");
        store.deny(t_den.ticket_id, "op", 1005).expect("deny");

        // 1. Invalid action_digest_hex (uppercase / wrong length) rejected.
        let mut bad_hex = t_cons.clone();
        bad_hex.ticket_id = Uuid::new_v4();
        bad_hex.action_digest_hex = "AB".repeat(32);
        write_secret_file_owner_only(&snap_path, &serde_json::to_vec(&[bad_hex]).expect("json"))
            .expect("write snap");
        assert!(matches!(
            store.load_snapshot_json(&snap_path),
            Err(ApprovalError::Storage(_))
        ));

        // 2. expires_at_unix < created_at_unix rejected.
        let mut bad_ts = t_cons.clone();
        bad_ts.ticket_id = Uuid::new_v4();
        bad_ts.created_at_unix = 2000;
        bad_ts.expires_at_unix = 1999;
        write_secret_file_owner_only(&snap_path, &serde_json::to_vec(&[bad_ts]).expect("json"))
            .expect("write snap");
        assert!(matches!(
            store.load_snapshot_json(&snap_path),
            Err(ApprovalError::Storage(_))
        ));

        // 3. Attempting to roll back Consumed -> Approved or Denied -> Pending rejected.
        let mut rollback_cons = store.get(t_cons.ticket_id).expect("get cons");
        rollback_cons.status = ApprovalStatus::Approved;
        write_secret_file_owner_only(
            &snap_path,
            &serde_json::to_vec(&[rollback_cons]).expect("json"),
        )
        .expect("write snap");
        assert!(matches!(
            store.load_snapshot_json(&snap_path),
            Err(ApprovalError::InvalidState(_, ApprovalStatus::Consumed))
        ));
        assert_eq!(
            store.get(t_cons.ticket_id).expect("still consumed").status,
            ApprovalStatus::Consumed
        );

        let mut rollback_den = store.get(t_den.ticket_id).expect("get den");
        rollback_den.status = ApprovalStatus::Pending;
        write_secret_file_owner_only(
            &snap_path,
            &serde_json::to_vec(&[rollback_den]).expect("json"),
        )
        .expect("write snap");
        assert!(matches!(
            store.load_snapshot_json(&snap_path),
            Err(ApprovalError::InvalidState(_, ApprovalStatus::Denied))
        ));
        assert_eq!(
            store.get(t_den.ticket_id).expect("still denied").status,
            ApprovalStatus::Denied
        );

        let _ = std::fs::remove_file(snap_path);
        let _ = std::fs::remove_file(db_path);
    }

    #[test]
    fn s3b_m3_enforces_pending_cap_auto_prunes_total_cap_and_sweeps_retention() {
        let db_path = temp_db("s3b_m3_caps");
        let snap_path = temp_db("s3b_m3_seed.json");
        let store = ApprovalStore::open(&db_path).expect("open");
        let digest = [0x34_u8; 32];
        let digest_hex = hex_encode(&digest);

        // Seed MAX_PENDING_TICKETS live Pending tickets in one fast transaction.
        let pending_seed: Vec<ApprovalTicket> = (0..MAX_PENDING_TICKETS)
            .map(|i| ApprovalTicket {
                ticket_id: Uuid::new_v4(),
                action_digest_hex: digest_hex.clone(),
                scope_key: format!("s:{i}"),
                reason: "seed".into(),
                created_at_unix: 1000,
                expires_at_unix: 2000,
                decided_by: None,
                decided_at_unix: None,
                status: ApprovalStatus::Pending,
            })
            .collect();
        write_secret_file_owner_only(
            &snap_path,
            &serde_json::to_vec(&pending_seed).expect("json"),
        )
        .expect("write seed");
        assert_eq!(
            store.load_snapshot_json(&snap_path).expect("load seed"),
            MAX_PENDING_TICKETS
        );

        // Submitting while all MAX_PENDING_TICKETS are live MUST fail closed.
        assert!(matches!(
            store.submit_request(digest, "overflow", "blocked", 1500, 60),
            Err(ApprovalError::Storage(ref m)) if m.contains("pending approval ticket limit")
        ));

        // Once those pending tickets expire (at 2000 >= 2000), submit_request auto-expires them
        // and succeeds.
        let fresh = store
            .submit_request(digest, "after_exp", "ok", 2000, 60)
            .expect("submit after expiry");
        assert_eq!(fresh.status, ApprovalStatus::Pending);

        // Test MAX_TOTAL_TICKETS auto-pruning of oldest terminal tickets on submit_request.
        let db_total = temp_db("s3b_m3_total");
        let store_total = ApprovalStore::open(&db_total).expect("open total");
        let terminal_seed: Vec<ApprovalTicket> = (0..MAX_TOTAL_TICKETS)
            .map(|i| ApprovalTicket {
                ticket_id: Uuid::new_v4(),
                action_digest_hex: digest_hex.clone(),
                scope_key: format!("t:{i}"),
                reason: "done".into(),
                created_at_unix: 100 + i as u64,
                expires_at_unix: 200 + i as u64,
                decided_by: Some("op".into()),
                decided_at_unix: Some(150 + i as u64),
                status: ApprovalStatus::Consumed,
            })
            .collect();
        let oldest_id = terminal_seed[0].ticket_id;
        write_secret_file_owner_only(
            &snap_path,
            &serde_json::to_vec(&terminal_seed).expect("json"),
        )
        .expect("write total seed");
        assert_eq!(
            store_total
                .load_snapshot_json(&snap_path)
                .expect("load total seed"),
            MAX_TOTAL_TICKETS
        );

        store_total
            .submit_request(digest, "new_after_full", "prune oldest", 10_000, 60)
            .expect("auto-prune oldest terminal ticket");
        assert_eq!(
            store_total.list_tickets(None).expect("list total").len(),
            MAX_TOTAL_TICKETS
        );
        assert!(matches!(
            store_total.get(oldest_id),
            Err(ApprovalError::NotFound(_))
        ));

        // Test sweep_expired retention-window deletion.
        let db_sweep = temp_db("s3b_m3_sweep");
        let store_sweep = ApprovalStore::open(&db_sweep).expect("open sweep");
        let t1 = store_sweep
            .submit_request(digest, "sw:1", "r", 1000, 60)
            .expect("submit t1");
        let t2 = store_sweep
            .submit_request(digest, "sw:2", "r", 1000, 60)
            .expect("submit t2");
        assert_eq!(store_sweep.sweep_expired(1060).expect("sweep expire"), 2);
        assert_eq!(
            store_sweep.get(t1.ticket_id).expect("t1 expired").status,
            ApprovalStatus::Expired
        );
        assert_eq!(
            store_sweep.get(t2.ticket_id).expect("t2 expired").status,
            ApprovalStatus::Expired
        );
        assert_eq!(
            store_sweep
                .sweep_expired(1060 + TERMINAL_RETENTION_SECS)
                .expect("sweep delete past retention"),
            2
        );
        assert!(store_sweep
            .list_tickets(None)
            .expect("list empty")
            .is_empty());

        let _ = std::fs::remove_file(snap_path);
        let _ = std::fs::remove_file(db_path);
        let _ = std::fs::remove_file(db_total);
        let _ = std::fs::remove_file(db_sweep);
    }

    #[test]
    fn s3b_l1_exact_expiry_boundary_uses_gte_and_list_pending_uses_lt() {
        let db_path = temp_db("s3b_l1_boundary");
        let store = ApprovalStore::open(&db_path).expect("open");
        let digest = [0x56_u8; 32];

        let t_pending = store
            .submit_request(digest, "b:1", "r", 1000, 60)
            .expect("submit pending");
        assert_eq!(t_pending.expires_at_unix, 1060);
        assert_eq!(store.list_pending(1059).expect("before boundary").len(), 1);
        assert!(store.list_pending(1060).expect("at boundary").is_empty());
        assert!(matches!(
            store.approve(t_pending.ticket_id, "op", 1060, None),
            Err(ApprovalError::Expired(id)) if id == t_pending.ticket_id
        ));

        let t_approved = store
            .submit_request(digest, "b:2", "r", 1000, 60)
            .expect("submit approved");
        store
            .approve(t_approved.ticket_id, "op", 1010, None)
            .expect("approve");
        assert!(matches!(
            store.consume(t_approved.ticket_id, digest, 1060),
            Err(ApprovalError::Expired(id)) if id == t_approved.ticket_id
        ));
        assert_eq!(
            store.get(t_approved.ticket_id).expect("get").status,
            ApprovalStatus::Expired
        );

        let _ = std::fs::remove_file(db_path);
    }

    #[test]
    fn s3b_l2_open_db_fails_fast_on_permanent_error_and_retries_only_already_open() {
        // 1. Corrupt DB file MUST fail immediately without sleeping through 2s retry backoff.
        let corrupt_path = temp_db("s3b_l2_corrupt");
        write_secret_file_owner_only(&corrupt_path, b"not a valid redb database header")
            .expect("write corrupt db");
        let start = Instant::now();
        let err = ApprovalStore::open(&corrupt_path).unwrap_err();
        assert!(matches!(err, ApprovalError::Storage(_)));
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "permanent DB error should fail fast, took {:?}",
            start.elapsed()
        );
        let _ = std::fs::remove_file(corrupt_path);

        // 2. Contended DatabaseAlreadyOpen MUST retry and succeed once released.
        let contended_path = temp_db("s3b_l2_contended");
        let store = ApprovalStore::open(&contended_path).expect("create db");
        let (tx, rx) = std::sync::mpsc::channel();
        let path_clone = contended_path.clone();
        let holder = std::thread::spawn(move || {
            let db = Database::create(&path_clone).expect("hold db lock");
            tx.send(()).expect("signal locked");
            std::thread::sleep(Duration::from_millis(80));
            drop(db);
        });
        rx.recv().expect("wait for holder");
        assert!(store
            .list_pending(1000)
            .expect("retry succeeds after lock release")
            .is_empty());
        holder.join().expect("holder thread");
        let _ = std::fs::remove_file(contended_path);
    }

    #[test]
    fn concurrent_16_threads_serialize_cleanly_without_database_already_open() {
        use std::sync::{Arc, Barrier};

        let db_path = temp_db("mt16_approval");
        let store = Arc::new(ApprovalStore::open(&db_path).expect("open approval store"));
        let thread_count = 16usize;
        let barrier = Arc::new(Barrier::new(thread_count));
        let mut handles = Vec::with_capacity(thread_count);

        for tid in 0..thread_count {
            let s = Arc::clone(&store);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let mut digest = [0u8; 32];
                digest[0] = tid as u8;
                b.wait();
                let ticket = s
                    .submit_request(
                        digest,
                        format!("scope:{tid}"),
                        "concurrent approval test",
                        3000,
                        300,
                    )
                    .expect("submit_request");
                let fetched = s.get(ticket.ticket_id).expect("get");
                assert_eq!(fetched.status, ApprovalStatus::Pending);
                let _ = s.list_pending(3005).expect("list_pending");
                let approved = s
                    .approve(ticket.ticket_id, format!("op-{tid}"), 3010, None)
                    .expect("approve");
                assert_eq!(approved.status, ApprovalStatus::Approved);
                let consumed = s.consume(ticket.ticket_id, digest, 3020).expect("consume");
                assert_eq!(consumed.status, ApprovalStatus::Consumed);
            }));
        }

        for h in handles {
            h.join().expect("approval worker thread panicked");
        }

        assert_eq!(
            store
                .list_tickets(Some(ApprovalStatus::Consumed))
                .expect("list consumed")
                .len(),
            thread_count
        );
        let _ = std::fs::remove_file(db_path);
    }
}
