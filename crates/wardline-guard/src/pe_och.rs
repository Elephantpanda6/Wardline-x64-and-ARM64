#![forbid(unsafe_code)]

use std::collections::HashMap;

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wardline_core::capability::{host_matches_pattern, parse_canonical_destination};
use wardline_core::{
    extract_opaque_handles, is_valid_opaque_handle, ConfidentialityLevel, ProvenanceLabel,
    OPAQUE_HANDLE_PREFIX,
};
use wardline_platform::cow::ShadowWorkspace;
use wardline_vault::SecretBytes;
use zeroize::Zeroizing;

use crate::protocol::MAX_IPC_FRAME_BYTES;

pub const MAX_OPAQUE_HANDLES: usize = 4096;
pub const MAX_OPAQUE_TOTAL_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_OPAQUE_TTL_SECS: u64 = 3600;
pub const MAX_OPAQUE_TTL_SECS: u64 = 86_400;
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
    owner_cert_id: Option<Uuid>,
    dereferenced: bool,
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
    generation: u64,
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

fn truncate_handle_for_error(handle: &str) -> String {
    const MAX_ECHO_BYTES: usize = 128;
    if handle.len() <= MAX_ECHO_BYTES {
        return handle.to_string();
    }
    let mut end = MAX_ECHO_BYTES;
    while end > 0 && !handle.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &handle[..end])
}

fn caller_owns_entry(
    entry: &OpaqueHandleEntry,
    caller_cert_id: Option<Uuid>,
    is_admin: bool,
) -> bool {
    if is_admin {
        return true;
    }
    match entry.owner_cert_id {
        None => true,
        Some(owner) => caller_cert_id == Some(owner),
    }
}

fn url_pattern_permits(target_url: &str, target_host: &str, pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains("://") {
        let Ok((t_scheme, t_host, t_port, t_path)) = parse_canonical_destination(target_url) else {
            return false;
        };
        let Ok((p_scheme, p_host, p_port, p_raw_path)) = parse_canonical_destination(trimmed)
        else {
            return false;
        };
        if t_scheme != p_scheme || t_port != p_port {
            return false;
        }
        if !host_matches_pattern(&t_host, &p_host) {
            return false;
        }
        if !target_host.is_empty() && !host_matches_pattern(target_host, &p_host) {
            return false;
        }
        let p_base = if let Some(stripped) = p_raw_path.strip_suffix("/**") {
            if stripped.is_empty() {
                "/"
            } else {
                stripped
            }
        } else {
            p_raw_path.trim_end_matches('/')
        };
        if p_base.is_empty() || p_base == "/" {
            return true;
        }
        return t_path == p_base || t_path.starts_with(&format!("{p_base}/"));
    }
    if !target_url.is_empty() {
        if let Ok((_, t_host, _, _)) = parse_canonical_destination(target_url) {
            return host_matches_pattern(&t_host, trimmed)
                && (target_host.is_empty() || host_matches_pattern(target_host, trimmed));
        }
    }
    host_matches_pattern(target_host, trimmed)
}

fn substitute_handles_single_pass(
    bytes: &[u8],
    entries: &HashMap<String, OpaqueHandleEntry>,
    max_output_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let prefix = OPAQUE_HANDLE_PREFIX.as_bytes();
    let token_len = prefix.len() + 32;

    // Pass 1: Pre-compute exact expanded byte length with checked arithmetic before allocating.
    let mut expanded_len = 0usize;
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
                        expanded_len =
                            expanded_len
                                .checked_add(entry.payload.len())
                                .ok_or_else(|| {
                                    "opaque handle expansion size overflowed usize".to_string()
                                })?;
                        if expanded_len > max_output_bytes {
                            return Err(format!(
                                "opaque handle expansion exceeds maximum output size ({max_output_bytes} bytes)"
                            ));
                        }
                        i += token_len;
                        continue;
                    }
                }
            }
        }
        expanded_len = expanded_len
            .checked_add(1)
            .ok_or_else(|| "opaque handle expansion size overflowed usize".to_string())?;
        if expanded_len > max_output_bytes {
            return Err(format!(
                "opaque handle expansion exceeds maximum output size ({max_output_bytes} bytes)"
            ));
        }
        i += 1;
    }

    // Pass 2: Single exact-capacity Zeroizing allocation (no unzeroized intermediate reallocs).
    let mut out = Zeroizing::new(Vec::with_capacity(expanded_len));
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
    Ok(out)
}

impl OpaqueHandleRegistry {
    pub fn new() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut key[..]);
        Self {
            session_key: key,
            counter: 0,
            generation: 0,
            entries: HashMap::new(),
            total_bytes: 0,
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn active_len(&self) -> usize {
        self.entries.len()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn active_secret_payloads_for_scrubbing(
        &self,
        now_secs: u64,
    ) -> Vec<(String, SecretBytes)> {
        let mut out = Vec::new();
        for (handle, entry) in &self.entries {
            if now_secs > entry.expires_at_secs {
                continue;
            }
            if entry.payload.len() < MIN_SCRUB_SECRET_BYTES {
                continue;
            }
            if entry.label.confidentiality == ConfidentialityLevel::VaultSecret
                || entry.dereferenced
            {
                out.push((
                    format!("opaque:{handle}"),
                    SecretBytes::new(entry.payload.to_vec()),
                ));
            }
        }
        out
    }

    pub fn sweep_expired(&mut self, now_secs: u64) {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, v)| now_secs > v.expires_at_secs)
            .map(|(k, _)| k.clone())
            .collect();
        let mut removed_any = false;
        for key in expired {
            if let Some(removed) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.payload.len());
                removed_any = true;
            }
        }
        if removed_any {
            self.generation = self.generation.wrapping_add(1);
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
        self.mint_with_owner(
            payload,
            label,
            allowed_hosts,
            allow_fs_write,
            now_secs,
            ttl_secs,
            None,
            MAX_OPAQUE_TOTAL_BYTES,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mint_with_owner(
        &mut self,
        payload: Vec<u8>,
        label: ProvenanceLabel,
        allowed_hosts: Vec<String>,
        allow_fs_write: bool,
        now_secs: u64,
        ttl_secs: Option<u64>,
        owner_cert_id: Option<Uuid>,
        max_additional_bytes: usize,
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
        if z_payload.len() > max_additional_bytes {
            return Err(format!(
                "opaque handle aggregate session byte cap exceeded ({} bytes > remaining allowance {max_additional_bytes} bytes)",
                z_payload.len()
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
        let clamped_ttl = ttl_secs
            .unwrap_or(DEFAULT_OPAQUE_TTL_SECS)
            .clamp(1, MAX_OPAQUE_TTL_SECS);
        let expires_at_secs = now_secs.saturating_add(clamped_ttl);
        let clean_hosts: Vec<String> = allowed_hosts
            .into_iter()
            .map(|h| {
                let trimmed = h.trim();
                if trimmed.contains("://") {
                    trimmed.to_string()
                } else {
                    trimmed.to_ascii_lowercase()
                }
            })
            .filter(|h| !h.is_empty())
            .collect();

        let entry = OpaqueHandleEntry {
            payload: z_payload,
            label,
            allowed_hosts: clean_hosts,
            allow_fs_write,
            expires_at_secs,
            owner_cert_id,
            dereferenced: false,
        };
        let meta = entry.metadata(&handle);
        self.total_bytes = new_total;
        self.entries.insert(handle, entry);
        self.generation = self.generation.wrapping_add(1);
        Ok(meta)
    }

    pub fn inspect(&mut self, handle: &str, now_secs: u64) -> Result<OpaqueHandleMetadata, String> {
        self.inspect_for_caller(handle, now_secs, None, true)
    }

    pub fn inspect_for_caller(
        &mut self,
        handle: &str,
        now_secs: u64,
        caller_cert_id: Option<Uuid>,
        is_admin: bool,
    ) -> Result<OpaqueHandleMetadata, String> {
        if !is_valid_opaque_handle(handle) {
            return Err(format!(
                "malformed opaque handle '{}'",
                truncate_handle_for_error(handle)
            ));
        }
        let Some(entry) = self.entries.get(handle) else {
            return Err(format!("unknown or forged opaque handle '{handle}'"));
        };
        if now_secs > entry.expires_at_secs {
            if let Some(removed) = self.entries.remove(handle) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.payload.len());
                self.generation = self.generation.wrapping_add(1);
            }
            return Err(format!("opaque handle '{handle}' has expired"));
        }
        if !caller_owns_entry(entry, caller_cert_id, is_admin) {
            return Err(format!(
                "opaque handle '{handle}' is owned by another certificate principal"
            ));
        }
        Ok(entry.metadata(handle))
    }

    pub fn dereference_for_fs_write(
        &mut self,
        bytes: &[u8],
        now_secs: u64,
    ) -> Result<(Vec<u8>, Vec<String>), String> {
        self.dereference_for_fs_write_for_caller(bytes, now_secs, None, true, MAX_IPC_FRAME_BYTES)
    }

    pub fn dereference_for_fs_write_for_caller(
        &mut self,
        bytes: &[u8],
        now_secs: u64,
        caller_cert_id: Option<Uuid>,
        is_admin: bool,
        max_output_bytes: usize,
    ) -> Result<(Vec<u8>, Vec<String>), String> {
        let handles = extract_opaque_handles(bytes);
        if handles.is_empty() {
            if bytes.len() > max_output_bytes {
                return Err(format!(
                    "fs_write payload exceeds maximum output size ({max_output_bytes} bytes)"
                ));
            }
            return Ok((bytes.to_vec(), Vec::new()));
        }
        for h in &handles {
            let Some(entry) = self.entries.get(h) else {
                return Err(format!("unknown or forged opaque handle '{h}'"));
            };
            if now_secs > entry.expires_at_secs {
                if let Some(removed) = self.entries.remove(h) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.payload.len());
                    self.generation = self.generation.wrapping_add(1);
                }
                return Err(format!("opaque handle '{h}' has expired"));
            }
            if !caller_owns_entry(entry, caller_cert_id, is_admin) {
                return Err(format!(
                    "opaque handle '{h}' is owned by another certificate principal"
                ));
            }
            if !entry.allow_fs_write {
                return Err(format!(
                    "opaque handle '{h}' is denied for fs_write sink (allow_fs_write=false)"
                ));
            }
        }
        let mut out = substitute_handles_single_pass(bytes, &self.entries, max_output_bytes)?;
        let mut newly_deref = false;
        for h in &handles {
            if let Some(entry) = self.entries.get_mut(h).filter(|e| !e.dereferenced) {
                entry.dereferenced = true;
                newly_deref = true;
            }
        }
        if newly_deref {
            self.generation = self.generation.wrapping_add(1);
        }
        Ok((std::mem::take(&mut *out), handles))
    }

    pub fn dereference_for_http_host(
        &mut self,
        bytes: &[u8],
        host: &str,
        now_secs: u64,
    ) -> Result<HttpDerefResult, String> {
        self.dereference_for_http_url_for_caller(
            bytes,
            "",
            host,
            now_secs,
            None,
            true,
            MAX_IPC_FRAME_BYTES,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn dereference_for_http_url_for_caller(
        &mut self,
        bytes: &[u8],
        target_url: &str,
        target_host: &str,
        now_secs: u64,
        caller_cert_id: Option<Uuid>,
        is_admin: bool,
        max_output_bytes: usize,
    ) -> Result<HttpDerefResult, String> {
        let handles = extract_opaque_handles(bytes);
        if handles.is_empty() {
            if bytes.len() > max_output_bytes {
                return Err(format!(
                    "HTTP payload exceeds maximum output size ({max_output_bytes} bytes)"
                ));
            }
            return Ok((bytes.to_vec(), Vec::new(), Vec::new()));
        }
        let sink_desc = if target_url.is_empty() {
            target_host
        } else {
            target_url
        };
        let mut scrub_secrets = Vec::new();
        for h in &handles {
            let Some(entry) = self.entries.get(h) else {
                return Err(format!("unknown or forged opaque handle '{h}'"));
            };
            if now_secs > entry.expires_at_secs {
                if let Some(removed) = self.entries.remove(h) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.payload.len());
                    self.generation = self.generation.wrapping_add(1);
                }
                return Err(format!("opaque handle '{h}' has expired"));
            }
            if !caller_owns_entry(entry, caller_cert_id, is_admin) {
                return Err(format!(
                    "opaque handle '{h}' is owned by another certificate principal"
                ));
            }
            if entry.allowed_hosts.is_empty()
                || !entry
                    .allowed_hosts
                    .iter()
                    .any(|pat| url_pattern_permits(target_url, target_host, pat))
            {
                return Err(format!(
                    "opaque handle '{h}' is confined to {:?}, refused HTTP sink '{sink_desc}'",
                    entry.allowed_hosts
                ));
            }
            if entry.payload.len() >= MIN_SCRUB_SECRET_BYTES {
                scrub_secrets.push((h.clone(), SecretBytes::new(entry.payload.to_vec())));
            }
        }
        let mut out = substitute_handles_single_pass(bytes, &self.entries, max_output_bytes)?;
        let mut newly_deref = false;
        for h in &handles {
            if let Some(entry) = self.entries.get_mut(h).filter(|e| !e.dereferenced) {
                entry.dereferenced = true;
                newly_deref = true;
            }
        }
        if newly_deref {
            self.generation = self.generation.wrapping_add(1);
        }
        Ok((std::mem::take(&mut *out), scrub_secrets, handles))
    }
}

pub struct ActiveEscrow {
    pub tx_id: String,
    pub label: Option<String>,
    pub shadow: ShadowWorkspace,
    pub in_flight_execs: usize,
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

    #[test]
    fn s4c_h4_bounded_expansion_ttl_clamp_and_malformed_handle_truncation() {
        let mut reg = OpaqueHandleRegistry::new();
        // TTL is clamped to MAX_OPAQUE_TTL_SECS (86_400).
        let meta = reg
            .mint(
                vec![b'X'; 4096],
                ProvenanceLabel::new_trusted(),
                vec!["api.example.com".into()],
                true,
                1000,
                Some(u64::MAX),
            )
            .unwrap();
        assert_eq!(meta.expires_at_secs, 1000 + MAX_OPAQUE_TTL_SECS);

        // Repeating handle 100 times expands to 409_600 bytes -> rejected when max_output_bytes = 65_536.
        let repeated = meta.handle.repeat(100);
        let err = reg
            .dereference_for_fs_write_for_caller(repeated.as_bytes(), 1001, None, true, 65_536)
            .unwrap_err();
        assert!(err.contains("maximum output size"));

        // Exact-fit expansion succeeds.
        let twice = meta.handle.repeat(2);
        let (expanded, _) = reg
            .dereference_for_fs_write_for_caller(twice.as_bytes(), 1001, None, true, 8192)
            .unwrap();
        assert_eq!(expanded.len(), 8192);

        // Oversized malformed handle echo is truncated cleanly.
        let huge_bad = "wl://cap/".to_string() + &"Z".repeat(2048);
        let bad_err = reg.inspect(&huge_bad, 1001).unwrap_err();
        assert!(bad_err.len() < 256);
        assert!(bad_err.contains("[truncated]"));
    }

    #[test]
    fn s4c_m2_owner_binding_url_scheme_port_path_validation_and_scrub_payloads() {
        let mut reg = OpaqueHandleRegistry::new();
        let owner_a = Uuid::new_v4();
        let owner_b = Uuid::new_v4();

        let mut vault_lbl = ProvenanceLabel::new_trusted();
        vault_lbl.confidentiality = ConfidentialityLevel::VaultSecret;
        let meta = reg
            .mint_with_owner(
                b"vault-secret-token-12345".to_vec(),
                vault_lbl,
                vec!["https://api.example.com:8443/v1/submit/**".into()],
                true,
                1000,
                Some(300),
                Some(owner_a),
                1024,
            )
            .unwrap();

        // VaultSecret handle is immediately eligible for active_secret_payloads_for_scrubbing.
        let scrub_before = reg.active_secret_payloads_for_scrubbing(1010);
        assert_eq!(scrub_before.len(), 1);
        assert_eq!(scrub_before[0].0, format!("opaque:{}", meta.handle));
        assert_eq!(scrub_before[0].1.as_bytes(), b"vault-secret-token-12345");

        // Owner mismatch denied for inspect, fs_write, and http_url; admin and owner allowed.
        assert!(reg
            .inspect_for_caller(&meta.handle, 1010, Some(owner_b), false)
            .is_err());
        assert!(reg
            .inspect_for_caller(&meta.handle, 1010, None, false)
            .is_err());
        assert!(reg
            .inspect_for_caller(&meta.handle, 1010, Some(owner_a), false)
            .is_ok());
        assert!(reg
            .inspect_for_caller(&meta.handle, 1010, Some(owner_b), true)
            .is_ok());

        // URL pattern validation rejects HTTP downgrade, wrong port, and path escape!
        assert!(reg
            .dereference_for_http_url_for_caller(
                meta.handle.as_bytes(),
                "http://api.example.com:8443/v1/submit/job",
                "api.example.com",
                1010,
                Some(owner_a),
                false,
                4096,
            )
            .is_err());
        assert!(reg
            .dereference_for_http_url_for_caller(
                meta.handle.as_bytes(),
                "https://api.example.com/v1/submit/job",
                "api.example.com",
                1010,
                Some(owner_a),
                false,
                4096,
            )
            .is_err());
        assert!(reg
            .dereference_for_http_url_for_caller(
                meta.handle.as_bytes(),
                "https://api.example.com:8443/v1/other",
                "api.example.com",
                1010,
                Some(owner_a),
                false,
                4096,
            )
            .is_err());
        assert!(reg
            .dereference_for_http_url_for_caller(
                meta.handle.as_bytes(),
                "https://api.example.com:8443/v1/submit2",
                "api.example.com",
                1010,
                Some(owner_a),
                false,
                4096,
            )
            .is_err());

        // Exact matching scheme + host + port + subpath succeeds for owner_a, denied for owner_b.
        assert!(reg
            .dereference_for_http_url_for_caller(
                meta.handle.as_bytes(),
                "https://api.example.com:8443/v1/submit/job",
                "api.example.com",
                1010,
                Some(owner_b),
                false,
                4096,
            )
            .is_err());
        let (out, _, _) = reg
            .dereference_for_http_url_for_caller(
                meta.handle.as_bytes(),
                "https://api.example.com:8443/v1/submit/job",
                "api.example.com",
                1010,
                Some(owner_a),
                false,
                4096,
            )
            .unwrap();
        assert_eq!(out, b"vault-secret-token-12345");

        // Workspace-confidential handle is included in active_secret_payloads_for_scrubbing once dereferenced.
        let mut ws_lbl = ProvenanceLabel::new_trusted();
        ws_lbl.confidentiality = ConfidentialityLevel::WorkspaceConfidential;
        let ws_meta = reg
            .mint_with_owner(
                b"workspace-confidential-123".to_vec(),
                ws_lbl,
                vec![],
                true,
                1000,
                Some(300),
                None,
                1024,
            )
            .unwrap();
        assert_eq!(reg.active_secret_payloads_for_scrubbing(1010).len(), 1);
        let _ = reg
            .dereference_for_fs_write_for_caller(ws_meta.handle.as_bytes(), 1010, None, false, 4096)
            .unwrap();
        assert_eq!(reg.active_secret_payloads_for_scrubbing(1010).len(), 2);

        // Session-wide remaining byte cap enforcement.
        assert!(reg
            .mint_with_owner(
                vec![b'A'; 100],
                ProvenanceLabel::new_trusted(),
                vec![],
                true,
                1010,
                Some(60),
                None,
                50,
            )
            .is_err());
    }
}
