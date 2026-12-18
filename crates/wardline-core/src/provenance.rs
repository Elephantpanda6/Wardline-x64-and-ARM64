#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

pub const MAX_PROVENANCE_SOURCES: usize = 32;
pub const PROVENANCE_OVERFLOW_SENTINEL: &str = "__overflow__";
pub const OPAQUE_HANDLE_PREFIX: &str = "wl://cap/";
const PROVENANCE_DIGEST_DOMAIN: &[u8] = b"wardline.pe_och.prov.v1\0";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityLevel {
    #[default]
    Trusted,
    Untrusted,
}

impl IntegrityLevel {
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Trusted, Self::Trusted) => Self::Trusted,
            _ => Self::Untrusted,
        }
    }

    pub const fn tag(self) -> u8 {
        match self {
            Self::Trusted => 0,
            Self::Untrusted => 1,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Untrusted => "untrusted",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ConfidentialityLevel {
    #[default]
    Public,
    WorkspaceConfidential,
    VaultSecret,
}

impl ConfidentialityLevel {
    pub const fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::VaultSecret, _) | (_, Self::VaultSecret) => Self::VaultSecret,
            (Self::WorkspaceConfidential, _) | (_, Self::WorkspaceConfidential) => {
                Self::WorkspaceConfidential
            }
            (Self::Public, Self::Public) => Self::Public,
        }
    }

    pub const fn tag(self) -> u8 {
        match self {
            Self::Public => 0,
            Self::WorkspaceConfidential => 1,
            Self::VaultSecret => 2,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::WorkspaceConfidential => "workspace_confidential",
            Self::VaultSecret => "vault_secret",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProvenanceLabel {
    pub integrity: IntegrityLevel,
    pub confidentiality: ConfidentialityLevel,
    pub sources: BTreeSet<String>,
}

impl ProvenanceLabel {
    pub fn new_trusted() -> Self {
        Self {
            integrity: IntegrityLevel::Trusted,
            confidentiality: ConfidentialityLevel::Public,
            sources: BTreeSet::new(),
        }
    }

    pub fn join(&mut self, other: &ProvenanceLabel) {
        self.integrity = self.integrity.join(other.integrity);
        self.confidentiality = self.confidentiality.join(other.confidentiality);
        for src in &other.sources {
            self.record_source(src.as_str());
        }
    }

    pub fn record_source(&mut self, src: impl Into<String>) {
        let s = src.into();
        if s == PROVENANCE_OVERFLOW_SENTINEL {
            self.sources.insert(s);
            return;
        }
        if self.sources.contains(&s) {
            return;
        }
        let non_overflow =
            self.sources.len() - usize::from(self.sources.contains(PROVENANCE_OVERFLOW_SENTINEL));
        if non_overflow < MAX_PROVENANCE_SOURCES {
            self.sources.insert(s);
        } else {
            self.sources
                .insert(PROVENANCE_OVERFLOW_SENTINEL.to_string());
        }
    }

    pub fn digest_hex(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(PROVENANCE_DIGEST_DOMAIN);
        h.update(&[self.integrity.tag()]);
        h.update(&[self.confidentiality.tag()]);
        h.update(&(self.sources.len() as u64).to_le_bytes());
        for src in &self.sources {
            h.update(&(src.len() as u64).to_le_bytes());
            h.update(src.as_bytes());
        }
        hex::encode(h.finalize().as_bytes())
    }
}

pub fn is_valid_opaque_handle(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix(OPAQUE_HANDLE_PREFIX) else {
        return false;
    };
    hex_part.len() == 32
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn extract_opaque_handles(bytes: &[u8]) -> Vec<String> {
    let prefix = OPAQUE_HANDLE_PREFIX.as_bytes();
    let token_len = prefix.len() + 32;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut i = 0usize;
    while i + token_len <= bytes.len() {
        if &bytes[i..i + prefix.len()] == prefix {
            let hex_part = &bytes[i + prefix.len()..i + token_len];
            if hex_part
                .iter()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                if let Ok(tok) = std::str::from_utf8(&bytes[i..i + token_len]) {
                    if seen.insert(tok.to_string()) {
                        out.push(tok.to_string());
                    }
                }
                i += token_len;
                continue;
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lattice_join_is_monotonic_and_idempotent() {
        let mut a = ProvenanceLabel::new_trusted();
        assert_eq!(a.integrity, IntegrityLevel::Trusted);
        assert_eq!(a.confidentiality, ConfidentialityLevel::Public);

        let mut b = ProvenanceLabel::new_trusted();
        b.integrity = IntegrityLevel::Untrusted;
        b.confidentiality = ConfidentialityLevel::WorkspaceConfidential;
        b.record_source("http:untrusted.example");

        let d_trusted = a.digest_hex();
        a.join(&b);
        assert_eq!(a.integrity, IntegrityLevel::Untrusted);
        assert_eq!(
            a.confidentiality,
            ConfidentialityLevel::WorkspaceConfidential
        );
        assert!(a.sources.contains("http:untrusted.example"));
        let d_tainted = a.digest_hex();
        assert_ne!(d_trusted, d_tainted);

        // Joining back with Trusted/Public cannot downgrade Untrusted or WorkspaceConfidential.
        let clean = ProvenanceLabel::new_trusted();
        a.join(&clean);
        assert_eq!(a.integrity, IntegrityLevel::Untrusted);
        assert_eq!(
            a.confidentiality,
            ConfidentialityLevel::WorkspaceConfidential
        );
        assert_eq!(a.digest_hex(), d_tainted);

        // VaultSecret dominates WorkspaceConfidential.
        let mut c = ProvenanceLabel::new_trusted();
        c.confidentiality = ConfidentialityLevel::VaultSecret;
        a.join(&c);
        assert_eq!(a.confidentiality, ConfidentialityLevel::VaultSecret);
    }

    #[test]
    fn source_overflow_caps_at_max_and_inserts_sentinel() {
        let mut lbl = ProvenanceLabel::new_trusted();
        for i in 0..MAX_PROVENANCE_SOURCES {
            lbl.record_source(format!("src-{i:02}"));
        }
        assert_eq!(lbl.sources.len(), MAX_PROVENANCE_SOURCES);
        assert!(!lbl.sources.contains(PROVENANCE_OVERFLOW_SENTINEL));

        // Duplicate source does not trigger overflow.
        lbl.record_source("src-00");
        assert!(!lbl.sources.contains(PROVENANCE_OVERFLOW_SENTINEL));

        // 33rd distinct source triggers sentinel and stops unbounded growth.
        lbl.record_source("src-overflow-1");
        lbl.record_source("src-overflow-2");
        assert!(lbl.sources.contains(PROVENANCE_OVERFLOW_SENTINEL));
        assert_eq!(lbl.sources.len(), MAX_PROVENANCE_SOURCES + 1);
    }

    #[test]
    fn digest_is_deterministic_across_insertion_order() {
        let mut l1 = ProvenanceLabel::new_trusted();
        l1.record_source("zeta");
        l1.record_source("alpha");

        let mut l2 = ProvenanceLabel::new_trusted();
        l2.record_source("alpha");
        l2.record_source("zeta");

        assert_eq!(l1.digest_hex(), l2.digest_hex());
        assert_eq!(l1.digest_hex().len(), 64);
    }

    #[test]
    fn opaque_handle_validation_and_extraction() {
        let h1 = "wl://cap/0123456789abcdef0123456789abcdef";
        let h2 = "wl://cap/fedcba9876543210fedcba9876543210";
        assert!(is_valid_opaque_handle(h1));
        assert!(!is_valid_opaque_handle(
            "wl://cap/0123456789ABCDEF0123456789abcdef"
        ));
        assert!(!is_valid_opaque_handle(
            "wl://cap/0123456789abcdef0123456789abcde"
        ));
        assert!(!is_valid_opaque_handle(
            "wl://cap/0123456789abcdef0123456789abcdef0"
        ));
        assert!(!is_valid_opaque_handle(
            "http://cap/0123456789abcdef0123456789abcdef"
        ));

        let mut blob = Vec::new();
        blob.extend_from_slice(b"\xff\x00header:");
        blob.extend_from_slice(h1.as_bytes());
        blob.extend_from_slice(b";dup=");
        blob.extend_from_slice(h1.as_bytes());
        blob.extend_from_slice(b";bad=wl://cap/UPPERCASE00000000000000000000000;second=");
        blob.extend_from_slice(h2.as_bytes());
        blob.extend_from_slice(b";short=wl://cap/1234");

        let extracted = extract_opaque_handles(&blob);
        assert_eq!(extracted, vec![h1.to_string(), h2.to_string()]);
    }
}
