#![forbid(unsafe_code)]

use std::collections::HashMap;

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use wardline_core::capability::{host_matches_pattern, parse_canonical_destination};
use wardline_core::{
    extract_opaque_handles, is_valid_opaque_handle, ProvenanceLabel, OPAQUE_HANDLE_PREFIX,
};
use wardline_platform::cow::ShadowWorkspace;
use wardline_vault::SecretBytes;
use zeroize::Zeroizing;

pub const MAX_OPAQUE_HANDLES: usize = 4096;
pub const MAX_OPAQUE_TOTAL_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_OPAQUE_TTL_SECS: u64 = 3600;
pub const MIN_SCRUB_SECRET_BYTES: usize = 8;

pub type HttpDerefResult = (Vec<u8>, Vec<(String, SecretBytes)>, Vec<String>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueHandleMetadata {
    pub handle: String,
    pub byte_len: usize,
    pub label: ProvenanceLabel,
    pub allowed_hosts: Vec<String>,
    pub allow_fs_write: bool,
    pub expires_at_secs: u64,
}

struct OpaqueHandleEntry {
    payload: Zeroizing<Vec<u8>>,
    label: ProvenanceLabel,
    allowed_hosts: Vec<String>,
    allow_fs_write: bool,
    expires_at_secs: u64,
}

impl OpaqueHandleEntry {
    fn metadata(&self, handle: &str) -> OpaqueHandleMetadata {
        OpaqueHandleMetadata {
            handle: handle.to_string(),
            byte_len: self.payload.len(),
            label: self.label.clone(),
            allowed_hosts: self.allowed_hosts.clone(),
            allow_fs_write: self.allow_fs_write,
            expires_at_secs: self.expires_at_secs,
        }
    }
}

pub struct OpaqueHandleRegistry {
    session_key: Zeroizing<[u8; 32]>,
    counter: u64,
    entries: HashMap<String, OpaqueHandleEntry>,
    total_bytes: usize,
}

impl Default for OpaqueHandleRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for OpaqueHandleRegistry {
    fn drop(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }
}

fn host_pattern_permits(host: &str, pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains("://") {
        if let Ok((_, pat_host, _, _)) = parse_canonical_destination(trimmed) {
            return host_matches_pattern(host, &pat_host);
        }
        return false;
    }
    host_matches_pattern(host, trimmed)
}

fn substitute_handles_single_pass(
    bytes: &[u8],
    entries: &HashMap<String, OpaqueHandleEntry>,
) -> Vec<u8> {
    let prefix = OPAQUE_HANDLE_PREFIX.as_bytes();
    let token_len = prefix.len() + 32;
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + token_len <= bytes.len() && &bytes[i..i + prefix.len()] == prefix {
            let hex_part = &bytes[i + prefix.len()..i + token_len];
            if hex_part
                .iter()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                if let Ok(tok) = std::str::from_utf8(&bytes[i..i + token_len]) {
                    if let Some(entry) = entries.get(tok) {
                        out.extend_from_slice(entry.payload.as_slice());
                        i += token_len;
                        continue;
                    }
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

impl OpaqueHandleRegistry {
    pub fn new() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut key[..]);
        Self {
            session_key: key,
            counter: 0,
            entries: HashMap::new(),
            total_bytes: 0,
        }
    }

    pub fn active_len(&self) -> usize {
        self.entries.len()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn sweep_expired(&mut self, now_secs: u64) {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, v)| now_secs > v.expires_at_secs)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            if let Some(removed) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.payload.len());
            }
        }
    }

    pub fn mint(
        &mut self,
        payload: Vec<u8>,
        label: ProvenanceLabel,
        allowed_hosts: Vec<String>,
        allow_fs_write: bool,
        now_secs: u64,
        ttl_secs: Option<u64>,
    ) -> Result<OpaqueHandleMetadata, String> {
        let z_payload = Zeroizing::new(payload);
        self.sweep_expired(now_secs);

        if self.entries.len() >= MAX_OPAQUE_HANDLES {
            return Err(format!(
                "opaque handle registry full (max {MAX_OPAQUE_HANDLES} active handles)"
            ));
        }
        let new_total = self
            .total_bytes
            .checked_add(z_payload.len())
            .ok_or_else(|| "opaque handle byte counter overflow".to_string())?;
        if new_total > MAX_OPAQUE_TOTAL_BYTES {
            return Err(format!(
                "opaque handle aggregate byte cap ({MAX_OPAQUE_TOTAL_BYTES} bytes) exceeded"
            ));
        }

        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let payload_hash = blake3::hash(&z_payload);
        let mut mac_input = Vec::with_capacity(8 + 16 + 32);
        mac_input.extend_from_slice(&self.counter.to_le_bytes());
        mac_input.extend_from_slice(&nonce);
        mac_input.extend_from_slice(payload_hash.as_bytes());
        let mac = blake3::keyed_hash(&self.session_key, &mac_input);
        let handle = format!(
            "{}{}",
            OPAQUE_HANDLE_PREFIX,
            hex::encode(&mac.as_bytes()[..16])
        );

        self.counter = self.counter.wrapping_add(1);
        let expires_at_secs =
            now_secs.saturating_add(ttl_secs.unwrap_or(DEFAULT_OPAQUE_TTL_SECS).max(1));
        let clean_hosts: Vec<String> = allowed_hosts
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();

        let entry = OpaqueHandleEntry {
            payload: z_payload,
            label,
            allowed_hosts: clean_hosts,
            allow_fs_write,
            expires_at_secs,
        };
        let meta = entry.metadata(&handle);
        self.total_bytes = new_total;
        self.entries.insert(handle, entry);
        Ok(meta)
    }

    pub fn inspect(&mut self, handle: &str, now_secs: u64) -> Result<OpaqueHandleMetadata, String> {
        if !is_valid_opaque_handle(handle) {
            return Err(format!("malformed opaque handle '{handle}'"));
        }
        let Some(entry) = self.entries.get(handle) else {
            return Err(format!("unknown or forged opaque handle '{handle}'"));
        };
        if now_secs > entry.expires_at_secs {
            if let Some(removed) = self.entries.remove(handle) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.payload.len());
            }
            return Err(format!("opaque handle '{handle}' has expired"));
        }
        Ok(entry.metadata(handle))
    }

    pub fn dereference_for_fs_write(
        &mut self,
        bytes: &[u8],
        now_secs: u64,
    ) -> Result<(Vec<u8>, Vec<String>), String> {
        let handles = extract_opaque_handles(bytes);
        if handles.is_empty() {
            return Ok((bytes.to_vec(), Vec::new()));
        }
        for h in &handles {
            let Some(entry) = self.entries.get(h) else {
                return Err(format!("unknown or forged opaque handle '{h}'"));
            };
            if now_secs > entry.expires_at_secs {
                if let Some(removed) = self.entries.remove(h) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.payload.len());
                }
                return Err(format!("opaque handle '{h}' has expired"));
            }
            if !entry.allow_fs_write {
                return Err(format!(
                    "opaque handle '{h}' is denied for fs_write sink (allow_fs_write=false)"
                ));
            }
        }
        let out = substitute_handles_single_pass(bytes, &self.entries);
        Ok((out, handles))
    }

    pub fn dereference_for_http_host(
        &mut self,
        bytes: &[u8],
        host: &str,
        now_secs: u64,
    ) -> Result<HttpDerefResult, String> {
        let handles = extract_opaque_handles(bytes);
        if handles.is_empty() {
            return Ok((bytes.to_vec(), Vec::new(), Vec::new()));
        }
        let mut scrub_secrets = Vec::new();
        for h in &handles {
            let Some(entry) = self.entries.get(h) else {
                return Err(format!("unknown or forged opaque handle '{h}'"));
            };
            if now_secs > entry.expires_at_secs {
                if let Some(removed) = self.entries.remove(h) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.payload.len());
                }
                return Err(format!("opaque handle '{h}' has expired"));
            }
            if entry.allowed_hosts.is_empty()
                || !entry
                    .allowed_hosts
                    .iter()
                    .any(|pat| host_pattern_permits(host, pat))
            {
                return Err(format!(
                    "opaque handle '{h}' is confined to {:?}, refused HTTP sink '{host}'",
                    entry.allowed_hosts
                ));
            }
            if entry.payload.len() >= MIN_SCRUB_SECRET_BYTES {
                scrub_secrets.push((h.clone(), SecretBytes::new(entry.payload.to_vec())));
            }
        }
        let out = substitute_handles_single_pass(bytes, &self.entries);
        Ok((out, scrub_secrets, handles))
    }
}

pub struct ActiveEscrow {
    pub tx_id: String,
    pub label: Option<String>,
    pub shadow: ShadowWorkspace,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_inspect_expiry_and_sink_confinement() {
        let mut reg = OpaqueHandleRegistry::new();
        let meta = reg
            .mint(
                b"super-secret-api-key-999".to_vec(),
                ProvenanceLabel::new_trusted(),
                vec!["api.github.com".into()],
                false,
                1000,
                Some(60),
            )
            .unwrap();
        assert!(is_valid_opaque_handle(&meta.handle));
        assert_eq!(meta.byte_len, 24);
        assert_eq!(reg.active_len(), 1);
        assert_eq!(reg.total_bytes(), 24);

        let inspected = reg.inspect(&meta.handle, 1020).unwrap();
        assert_eq!(inspected.handle, meta.handle);
        assert!(!inspected.allow_fs_write);

        // fs_write sink denied because allow_fs_write == false
        let body = format!("secret={}", meta.handle);
        assert!(reg.dereference_for_fs_write(body.as_bytes(), 1020).is_err());

        // Wrong HTTP host denied
        assert!(reg
            .dereference_for_http_host(body.as_bytes(), "evil.example", 1020)
            .is_err());

        // Forged handle denied
        let forged = "wl://cap/00000000000000000000000000000000";
        assert!(reg
            .dereference_for_http_host(forged.as_bytes(), "api.github.com", 1020)
            .is_err());

        // Allowed HTTP host succeeds and returns scrub secret
        let (deref, scrub, handles) = reg
            .dereference_for_http_host(body.as_bytes(), "api.github.com", 1020)
            .unwrap();
        assert_eq!(deref, b"secret=super-secret-api-key-999");
        assert_eq!(scrub.len(), 1);
        assert_eq!(scrub[0].1.as_bytes(), b"super-secret-api-key-999");
        assert_eq!(handles, vec![meta.handle.clone()]);

        // Expiration purges and rejects handle
        assert!(reg
            .dereference_for_http_host(body.as_bytes(), "api.github.com", 1061)
            .is_err());
        assert_eq!(reg.active_len(), 0);
        assert_eq!(reg.total_bytes(), 0);
    }

    #[test]
    fn enforces_capacity_limits() {
        let mut reg = OpaqueHandleRegistry::new();
        // Exceeding 64 MiB fails cleanly.
        let err = reg
            .mint(
                vec![0x41u8; MAX_OPAQUE_TOTAL_BYTES + 1],
                ProvenanceLabel::new_trusted(),
                vec![],
                true,
                100,
                None,
            )
            .unwrap_err();
        assert!(err.contains("exceeded"));
        assert_eq!(reg.total_bytes(), 0);
    }
}
