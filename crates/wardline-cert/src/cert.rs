#![forbid(unsafe_code)]

use std::collections::HashSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use wardline_core::capability::{host_matches_pattern, CapabilityScope};
use wardline_core::path::{is_host_prefix_match, normalize_host_lexical_path};
use wardline_core::{IsolationLevel, TargetArch};
use zeroize::ZeroizeOnDrop;

use crate::crl::{CrlStore, RevocationList};
use crate::CertError;

const CERT_SIG_DOMAIN: &[u8] = b"wardline.cert.v1\0";
const POP_SIG_DOMAIN: &[u8] = b"wardline.pop.v1\0";
pub const MAX_CHAIN_DEPTH: usize = 8;
pub const MAX_SCOPES_PER_CERT: usize = 256;
pub const MAX_SCOPE_STR_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityClaim {
    pub cert_id: Uuid,
    pub parent_id: Option<Uuid>,
    #[serde(default)]
    pub lineage: Vec<Uuid>,
    pub subject: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub min_isolation: IsolationLevel,
    pub arch_constraint: Option<TargetArch>,
    pub delegation_depth_remaining: u8,
    pub holder_pubkey: [u8; 32],
    #[serde(default)]
    pub budget_bytes: Option<u64>,
    pub scopes: Vec<CapabilityScope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardCertNode {
    pub claim: CapabilityClaim,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WardCertChain {
    pub nodes: Vec<WardCertNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertProof {
    pub nonce: [u8; 16],
    pub timestamp_unix: u64,
    pub signature: Vec<u8>,
}

#[derive(ZeroizeOnDrop)]
pub struct CertAuthority {
    signing_key: SigningKey,
}

impl CertAuthority {
    pub fn generate() -> Self {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut OsRng, &mut *seed);
        let signing_key = SigningKey::from_bytes(&seed);
        Self { signing_key }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let seed = zeroize::Zeroizing::new(seed);
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn sign_request_proof(
        &self,
        leaf_cert_id: Uuid,
        request_digest: &[u8; 32],
        timestamp_unix: u64,
    ) -> CertProof {
        let mut nonce = [0u8; 16];
        rand::RngCore::fill_bytes(&mut OsRng, &mut nonce);
        let msg = encode_pop_message(leaf_cert_id, timestamp_unix, &nonce, request_digest);
        let signature = self.signing_key.sign(&msg).to_bytes().to_vec();
        CertProof {
            nonce,
            timestamp_unix,
            signature,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_root(
        &self,
        subject: impl Into<String>,
        holder_pubkey: [u8; 32],
        issued_at_unix: u64,
        expires_at_unix: u64,
        min_isolation: IsolationLevel,
        arch_constraint: Option<TargetArch>,
        delegation_depth: u8,
        scopes: Vec<CapabilityScope>,
    ) -> Result<WardCertChain, CertError> {
        let subject = subject.into();
        validate_subject(&subject)?;
        validate_scopes(&scopes)?;
        if expires_at_unix <= issued_at_unix {
            return Err(CertError::AttenuationViolation(
                "expires_at_unix must be strictly greater than issued_at_unix".into(),
            ));
        }
        let claim = CapabilityClaim {
            cert_id: Uuid::new_v4(),
            parent_id: None,
            lineage: Vec::new(),
            subject,
            issued_at_unix,
            expires_at_unix,
            min_isolation,
            arch_constraint,
            delegation_depth_remaining: delegation_depth,
            holder_pubkey,
            budget_bytes: None,
            scopes,
        };
        let sig = sign_claim(&self.signing_key, &claim)?;
        Ok(WardCertChain {
            nodes: vec![WardCertNode {
                claim,
                signature: sig,
            }],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_root_with_budget(
        &self,
        subject: impl Into<String>,
        holder_pubkey: [u8; 32],
        issued_at_unix: u64,
        expires_at_unix: u64,
        min_isolation: IsolationLevel,
        arch_constraint: Option<TargetArch>,
        delegation_depth: u8,
        budget_bytes: Option<u64>,
        scopes: Vec<CapabilityScope>,
    ) -> Result<WardCertChain, CertError> {
        let subject = subject.into();
        validate_subject(&subject)?;
        validate_scopes(&scopes)?;
        if expires_at_unix <= issued_at_unix {
            return Err(CertError::AttenuationViolation(
                "expires_at_unix must be strictly greater than issued_at_unix".into(),
            ));
        }
        let claim = CapabilityClaim {
            cert_id: Uuid::new_v4(),
            parent_id: None,
            lineage: Vec::new(),
            subject,
            issued_at_unix,
            expires_at_unix,
            min_isolation,
            arch_constraint,
            delegation_depth_remaining: delegation_depth,
            holder_pubkey,
            budget_bytes,
            scopes,
        };
        let sig = sign_claim(&self.signing_key, &claim)?;
        Ok(WardCertChain {
            nodes: vec![WardCertNode {
                claim,
                signature: sig,
            }],
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn delegate(
        &self,
        parent: &WardCertChain,
        next_subject: impl Into<String>,
        next_holder_pubkey: [u8; 32],
        issued_at_unix: u64,
        expires_at_unix: u64,
        min_isolation: IsolationLevel,
        arch_constraint: Option<TargetArch>,
        scopes: Vec<CapabilityScope>,
    ) -> Result<WardCertChain, CertError> {
        let next_subject = next_subject.into();
        validate_subject(&next_subject)?;
        self.delegate_with_budget(
            parent,
            next_subject,
            next_holder_pubkey,
            issued_at_unix,
            expires_at_unix,
            min_isolation,
            arch_constraint,
            parent.nodes.last().and_then(|n| n.claim.budget_bytes),
            scopes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn delegate_with_budget(
        &self,
        parent: &WardCertChain,
        next_subject: impl Into<String>,
        next_holder_pubkey: [u8; 32],
        issued_at_unix: u64,
        expires_at_unix: u64,
        min_isolation: IsolationLevel,
        arch_constraint: Option<TargetArch>,
        budget_bytes: Option<u64>,
        scopes: Vec<CapabilityScope>,
    ) -> Result<WardCertChain, CertError> {
        let next_subject = next_subject.into();
        validate_subject(&next_subject)?;
        validate_scopes(&scopes)?;
        let leaf = parent.nodes.last().ok_or(CertError::EmptyChain)?;
        validate_scopes(&leaf.claim.scopes)?;
        if self.public_key_bytes() != leaf.claim.holder_pubkey {
            return Err(CertError::InvalidSignature);
        }
        if leaf.claim.delegation_depth_remaining == 0 {
            return Err(CertError::AttenuationViolation(
                "parent delegation_depth_remaining is exhausted".into(),
            ));
        }
        if parent.nodes.len() >= MAX_CHAIN_DEPTH {
            return Err(CertError::AttenuationViolation(format!(
                "delegation chain exceeds MAX_CHAIN_DEPTH={MAX_CHAIN_DEPTH}"
            )));
        }
        let mut lineage = leaf.claim.lineage.clone();
        lineage.push(leaf.claim.cert_id);
        let child_claim = CapabilityClaim {
            cert_id: Uuid::new_v4(),
            parent_id: Some(leaf.claim.cert_id),
            lineage,
            subject: next_subject,
            issued_at_unix,
            expires_at_unix,
            min_isolation,
            arch_constraint,
            delegation_depth_remaining: leaf.claim.delegation_depth_remaining - 1,
            holder_pubkey: next_holder_pubkey,
            budget_bytes,
            scopes,
        };
        validate_monotonic_attenuation(&leaf.claim, &child_claim)?;
        let sig = sign_claim(&self.signing_key, &child_claim)?;
        let mut nodes = parent.nodes.clone();
        nodes.push(WardCertNode {
            claim: child_claim,
            signature: sig,
        });
        Ok(WardCertChain { nodes })
    }
}

fn encode_signing_payload(claim: &CapabilityClaim) -> Result<Vec<u8>, CertError> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(CERT_SIG_DOMAIN);
    ciborium::into_writer(claim, &mut buf).map_err(|e| CertError::Encoding(e.to_string()))?;
    Ok(buf)
}

fn encode_pop_message(
    leaf_cert_id: Uuid,
    timestamp_unix: u64,
    nonce: &[u8; 16],
    request_digest: &[u8; 32],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(POP_SIG_DOMAIN.len() + 16 + 8 + 16 + 32);
    msg.extend_from_slice(POP_SIG_DOMAIN);
    msg.extend_from_slice(leaf_cert_id.as_bytes());
    msg.extend_from_slice(&timestamp_unix.to_le_bytes());
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(request_digest);
    msg
}

pub fn verify_request_proof(
    holder_pubkey: &[u8; 32],
    leaf_cert_id: Uuid,
    request_digest: &[u8; 32],
    proof: &CertProof,
    now_unix: u64,
    max_skew_secs: u64,
) -> Result<(), CertError> {
    if now_unix.abs_diff(proof.timestamp_unix) > max_skew_secs {
        if proof.timestamp_unix < now_unix {
            return Err(CertError::Expired {
                expired_at: proof.timestamp_unix.saturating_add(max_skew_secs),
                now: now_unix,
            });
        } else {
            return Err(CertError::NotYetValid {
                not_before: proof.timestamp_unix.saturating_sub(max_skew_secs),
                now: now_unix,
            });
        }
    }
    let vk = VerifyingKey::from_bytes(holder_pubkey).map_err(|_| CertError::InvalidSignature)?;
    let sig_arr: [u8; 64] = proof
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| CertError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = encode_pop_message(
        leaf_cert_id,
        proof.timestamp_unix,
        &proof.nonce,
        request_digest,
    );
    vk.verify_strict(&msg, &sig)
        .map_err(|_| CertError::InvalidSignature)
}

pub fn chain_budget_constraints(chain: &WardCertChain) -> Vec<(Uuid, u64)> {
    chain
        .nodes
        .iter()
        .filter_map(|node| node.claim.budget_bytes.map(|b| (node.claim.cert_id, b)))
        .collect()
}

/// Validates that a certificate `subject` is canonical: 1..=128 ASCII chars in `[A-Za-z0-9._/-]`,
/// no leading or trailing `/`, no empty segments (`//`), no `.` or `..` segments, and no
/// whitespace or control characters.
pub fn validate_subject(subject: &str) -> Result<(), CertError> {
    if subject.is_empty() || subject.len() > 128 {
        return Err(CertError::AttenuationViolation(format!(
            "subject length {} must be between 1 and 128 ASCII characters",
            subject.len()
        )));
    }
    if subject.starts_with('/') || subject.ends_with('/') {
        return Err(CertError::AttenuationViolation(
            "subject must not have a leading or trailing '/'".into(),
        ));
    }
    if !subject
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return Err(CertError::AttenuationViolation(
            "subject must contain only canonical ASCII characters [A-Za-z0-9._/-] without whitespace or control chars".into(),
        ));
    }
    for seg in subject.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(CertError::AttenuationViolation(
                "subject must not contain empty ('//'), '.', or '..' segments".into(),
            ));
        }
    }
    Ok(())
}

fn validate_scope_str_len(field: &str, value: &str) -> Result<(), CertError> {
    if value.len() > MAX_SCOPE_STR_BYTES {
        return Err(CertError::AttenuationViolation(format!(
            "scope {field} length {} exceeds MAX_SCOPE_STR_BYTES={MAX_SCOPE_STR_BYTES}",
            value.len()
        )));
    }
    Ok(())
}

fn validate_scopes(scopes: &[CapabilityScope]) -> Result<(), CertError> {
    if scopes.len() > MAX_SCOPES_PER_CERT {
        return Err(CertError::AttenuationViolation(format!(
            "scope count {} exceeds MAX_SCOPES_PER_CERT={MAX_SCOPES_PER_CERT}",
            scopes.len()
        )));
    }
    for scope in scopes {
        match scope {
            CapabilityScope::FsRead { root }
            | CapabilityScope::FsWrite { root }
            | CapabilityScope::FsDelete { root } => validate_scope_str_len("root", root)?,
            CapabilityScope::Exec { binary } => validate_scope_str_len("binary", binary)?,
            CapabilityScope::Net {
                host_pattern,
                path_prefix,
                methods,
            } => {
                validate_scope_str_len("host_pattern", host_pattern)?;
                validate_scope_str_len("path_prefix", path_prefix)?;
                if methods.len() > MAX_SCOPES_PER_CERT {
                    return Err(CertError::AttenuationViolation(format!(
                        "net scope methods count {} exceeds MAX_SCOPES_PER_CERT={MAX_SCOPES_PER_CERT}",
                        methods.len()
                    )));
                }
            }
            CapabilityScope::VaultGrant { grant_id } => {
                validate_scope_str_len("grant_id", grant_id)?;
            }
            CapabilityScope::OperatorAdmin => {}
        }
    }
    Ok(())
}

pub fn subject_matches_prefix(subject: &str, prefix: &str) -> bool {
    let s = subject.trim_matches(|c: char| c.is_whitespace() || c == '/');
    let p = prefix.trim_matches(|c: char| c.is_whitespace() || c == '/');
    if p.is_empty() || s.is_empty() {
        return false;
    }
    s.eq_ignore_ascii_case(p)
        || (s.len() > p.len()
            && s.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes())
            && s.as_bytes()[p.len()] == b'/')
}

fn sign_claim(signing_key: &SigningKey, claim: &CapabilityClaim) -> Result<Vec<u8>, CertError> {
    let payload = encode_signing_payload(claim)?;
    Ok(signing_key.sign(&payload).to_bytes().to_vec())
}

fn verify_sig(
    pubkey_bytes: &[u8; 32],
    claim: &CapabilityClaim,
    sig_bytes: &[u8],
) -> Result<(), CertError> {
    let vk = VerifyingKey::from_bytes(pubkey_bytes).map_err(|_| CertError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| CertError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = encode_signing_payload(claim)?;
    vk.verify_strict(&payload, &sig)
        .map_err(|_| CertError::InvalidSignature)
}

fn is_clean_url_prefix(p: &str) -> bool {
    if !p.starts_with('/') || p.contains(['\\', '?', '#']) {
        return false;
    }
    let lc = p.to_ascii_lowercase();
    if lc.contains("%2e") || lc.contains("%2f") || lc.contains("%5c") {
        return false;
    }
    p.split('/').all(|s| s != "." && s != "..")
}

fn strip_exe_suffix_ascii(s: &str) -> String {
    let lc = s.to_ascii_lowercase();
    lc.strip_suffix(".exe").unwrap_or(&lc).to_string()
}

fn scope_subsumed_by(child: &CapabilityScope, parent: &CapabilityScope) -> bool {
    match (child, parent) {
        (CapabilityScope::FsRead { root: c }, CapabilityScope::FsRead { root: p })
        | (CapabilityScope::FsWrite { root: c }, CapabilityScope::FsWrite { root: p })
        | (CapabilityScope::FsDelete { root: c }, CapabilityScope::FsDelete { root: p }) => {
            is_host_prefix_match(c, p)
        }
        (CapabilityScope::FsRead { root: c }, CapabilityScope::FsWrite { root: p }) => {
            is_host_prefix_match(c, p)
        }
        (CapabilityScope::Exec { binary: c }, CapabilityScope::Exec { binary: p }) => {
            if p == "*" {
                !c.is_empty()
            } else {
                let c_is_path = c.contains(['\\', '/', ':']);
                let p_is_path = p.contains(['\\', '/', ':']);
                if c_is_path != p_is_path {
                    false
                } else if !c_is_path {
                    !c.is_empty() && strip_exe_suffix_ascii(c) == strip_exe_suffix_ascii(p)
                } else {
                    matches!(
                        (
                            normalize_host_lexical_path(c),
                            normalize_host_lexical_path(p)
                        ),
                        (Ok(cn), Ok(pn)) if cn.eq_ignore_ascii_case(&pn)
                    )
                }
            }
        }
        (
            CapabilityScope::Net {
                host_pattern: ch,
                path_prefix: cp,
                methods: cm,
            },
            CapabilityScope::Net {
                host_pattern: ph,
                path_prefix: pp,
                methods: pm,
            },
        ) => {
            let host_ok = if ch.eq_ignore_ascii_case(ph) {
                true
            } else if let Some(stripped) = ch.strip_prefix("*.") {
                ph.starts_with("*.")
                    && !stripped.is_empty()
                    && !stripped.starts_with('.')
                    && !stripped.contains('*')
                    && host_matches_pattern(stripped, ph)
            } else if !ch.starts_with('*') {
                !ch.is_empty()
                    && !ch.starts_with('.')
                    && !ch.contains('*')
                    && host_matches_pattern(ch, ph)
            } else {
                false
            };
            let pp_trim = pp.trim_end_matches('/');
            let cp_trim = cp.trim_end_matches('/');
            let path_ok = is_clean_url_prefix(cp)
                && is_clean_url_prefix(pp)
                && (cp == pp
                    || pp == "/"
                    || cp_trim == pp_trim
                    || cp_trim.starts_with(&format!("{pp_trim}/")));
            // Empty parent methods = all methods allowed; non-empty parent methods require
            // non-empty child methods that are a strict subset of parent methods.
            let methods_ok = if pm.is_empty() {
                true
            } else {
                !cm.is_empty() && cm.iter().all(|m| pm.contains(m))
            };
            host_ok && path_ok && methods_ok
        }
        (
            CapabilityScope::VaultGrant { grant_id: c },
            CapabilityScope::VaultGrant { grant_id: p },
        ) => c == p,
        (CapabilityScope::OperatorAdmin, CapabilityScope::OperatorAdmin) => true,
        _ => false,
    }
}

fn validate_monotonic_attenuation(
    parent: &CapabilityClaim,
    child: &CapabilityClaim,
) -> Result<(), CertError> {
    if child.parent_id != Some(parent.cert_id) {
        return Err(CertError::AttenuationViolation(
            "child parent_id does not match parent cert_id".into(),
        ));
    }
    if child.issued_at_unix < parent.issued_at_unix {
        return Err(CertError::AttenuationViolation(
            "child issued_at_unix predates parent".into(),
        ));
    }
    if child.expires_at_unix > parent.expires_at_unix {
        return Err(CertError::AttenuationViolation(
            "child cannot extend expiry beyond parent".into(),
        ));
    }
    if child.expires_at_unix <= child.issued_at_unix {
        return Err(CertError::AttenuationViolation(
            "child expires_at_unix must exceed issued_at_unix".into(),
        ));
    }
    if child.min_isolation < parent.min_isolation {
        return Err(CertError::AttenuationViolation(
            "child cannot weaken isolation requirement below parent".into(),
        ));
    }
    if parent.delegation_depth_remaining == 0
        || child.delegation_depth_remaining >= parent.delegation_depth_remaining
    {
        return Err(CertError::AttenuationViolation(
            "child must strictly decrement delegation depth".into(),
        ));
    }
    if let Some(p_arch) = parent.arch_constraint {
        if child.arch_constraint != Some(p_arch) {
            return Err(CertError::AttenuationViolation(
                "child cannot widen or switch architecture constraint".into(),
            ));
        }
    }
    if let Some(p_budget) = parent.budget_bytes {
        match child.budget_bytes {
            Some(c_budget) if c_budget <= p_budget => {}
            _ => {
                return Err(CertError::AttenuationViolation(format!(
                    "child budget_bytes {:?} exceeds parent cap {p_budget}",
                    child.budget_bytes
                )));
            }
        }
    }
    for scope in &child.scopes {
        if !parent.scopes.iter().any(|p| scope_subsumed_by(scope, p)) {
            return Err(CertError::AttenuationViolation(format!(
                "child scope {scope:?} exceeds parent caveats"
            )));
        }
    }
    Ok(())
}

pub fn verify_cert_chain<'a>(
    root_pubkey: &[u8; 32],
    chain: &'a WardCertChain,
    crl: Option<&CrlStore>,
    now_unix: u64,
) -> Result<&'a CapabilityClaim, CertError> {
    verify_cert_chain_with_revocations(root_pubkey, chain, crl, None, now_unix)
}

pub fn verify_cert_chain_with_revocations<'a>(
    root_pubkey: &[u8; 32],
    chain: &'a WardCertChain,
    crl: Option<&CrlStore>,
    revocations: Option<&RevocationList>,
    now_unix: u64,
) -> Result<&'a CapabilityClaim, CertError> {
    if chain.nodes.is_empty() {
        return Err(CertError::EmptyChain);
    }
    if chain.nodes.len() > MAX_CHAIN_DEPTH {
        return Err(CertError::AttenuationViolation(format!(
            "certificate chain length {} exceeds MAX_CHAIN_DEPTH={MAX_CHAIN_DEPTH}",
            chain.nodes.len()
        )));
    }
    let first = &chain.nodes[0];
    if first.claim.parent_id.is_some() || !first.claim.lineage.is_empty() {
        return Err(CertError::AttenuationViolation(
            "root certificate cannot declare parent_id or lineage".into(),
        ));
    }

    let mut signer_pubkey = *root_pubkey;
    let mut prev_claim: Option<&CapabilityClaim> = None;
    let mut expected_lineage: Vec<Uuid> = Vec::with_capacity(chain.nodes.len());
    let mut visited: HashSet<Uuid> = HashSet::with_capacity(chain.nodes.len());
    let mut node_checks: Vec<(Uuid, &str)> = Vec::with_capacity(chain.nodes.len());

    for node in &chain.nodes {
        validate_scopes(&node.claim.scopes)?;
        validate_subject(&node.claim.subject)?;
        if node.claim.lineage.len() > MAX_CHAIN_DEPTH {
            return Err(CertError::AttenuationViolation(format!(
                "certificate lineage length {} exceeds maximum {MAX_CHAIN_DEPTH}",
                node.claim.lineage.len()
            )));
        }
        verify_sig(&signer_pubkey, &node.claim, &node.signature)?;

        if node.claim.lineage != expected_lineage {
            return Err(CertError::AttenuationViolation(
                "signed lineage ancestry does not match chain hierarchy".into(),
            ));
        }

        if !visited.insert(node.claim.cert_id) {
            return Err(CertError::AttenuationViolation(
                "cyclic certificate ID detected in delegation chain".into(),
            ));
        }
        if node.claim.expires_at_unix <= node.claim.issued_at_unix {
            return Err(CertError::AttenuationViolation(
                "certificate expires_at_unix must be strictly greater than issued_at_unix".into(),
            ));
        }

        if now_unix < node.claim.issued_at_unix {
            return Err(CertError::NotYetValid {
                not_before: node.claim.issued_at_unix,
                now: now_unix,
            });
        }
        if now_unix > node.claim.expires_at_unix {
            return Err(CertError::Expired {
                expired_at: node.claim.expires_at_unix,
                now: now_unix,
            });
        }

        if let Some(parent) = prev_claim {
            validate_monotonic_attenuation(parent, &node.claim)?;
        }

        node_checks.push((node.claim.cert_id, node.claim.subject.as_str()));
        expected_lineage.push(node.claim.cert_id);
        signer_pubkey = node.claim.holder_pubkey;
        prev_claim = Some(&node.claim);
    }

    if let Some(store) = crl {
        if let Some(revoked_id) = store.find_revoked_in_chain(&node_checks)? {
            return Err(CertError::Revoked(revoked_id));
        }
    }
    if let Some(list) = revocations {
        for &(cert_id, subject) in &node_checks {
            if list.is_revoked(cert_id) || list.is_subject_revoked(subject) {
                return Err(CertError::Revoked(cert_id));
            }
        }
    }

    Ok(&chain.nodes.last().expect("non-empty chain").claim)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_exec_and_subdomain_net_attenuate_monotonically() {
        let root = CertAuthority::generate();
        let worker = CertAuthority::generate();
        let leaf = CertAuthority::generate();

        let parent = root
            .issue_root(
                "orchestrator",
                worker.public_key_bytes(),
                1000,
                2000,
                IsolationLevel::L1,
                None,
                2,
                vec![
                    CapabilityScope::Exec { binary: "*".into() },
                    CapabilityScope::Net {
                        host_pattern: "*.github.com".into(),
                        path_prefix: "/".into(),
                        methods: vec![],
                    },
                ],
            )
            .unwrap();

        let child = worker
            .delegate(
                &parent,
                "worker-step",
                leaf.public_key_bytes(),
                1100,
                1500,
                IsolationLevel::L1,
                None,
                vec![
                    CapabilityScope::Exec {
                        binary: "whoami.exe".into(),
                    },
                    CapabilityScope::Net {
                        host_pattern: "*.api.github.com".into(),
                        path_prefix: "/repos".into(),
                        methods: vec![],
                    },
                ],
            )
            .unwrap();

        let claim = verify_cert_chain(&root.public_key_bytes(), &child, None, 1200).unwrap();
        assert_eq!(claim.subject, "worker-step");

        let exact_parent = root
            .issue_root(
                "exact-host",
                worker.public_key_bytes(),
                1000,
                2000,
                IsolationLevel::L1,
                None,
                2,
                vec![CapabilityScope::Net {
                    host_pattern: "api.github.com".into(),
                    path_prefix: "/".into(),
                    methods: vec![],
                }],
            )
            .unwrap();
        let widened = worker.delegate(
            &exact_parent,
            "widened-sub",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: "*.api.github.com".into(),
                path_prefix: "/".into(),
                methods: vec![],
            }],
        );
        assert!(widened.is_err());
    }

    #[test]
    fn lineage_subtree_revocation_and_max_depth() {
        let root = CertAuthority::generate();
        let a1 = CertAuthority::generate();
        let a2 = CertAuthority::generate();
        let a3 = CertAuthority::generate();

        let root_chain = root
            .issue_root(
                "root",
                a1.public_key_bytes(),
                1000,
                5000,
                IsolationLevel::L1,
                None,
                8,
                vec![CapabilityScope::FsRead { root: ".".into() }],
            )
            .unwrap();
        let child_a = a1
            .delegate(
                &root_chain,
                "branch-a",
                a2.public_key_bytes(),
                1001,
                4000,
                IsolationLevel::L1,
                None,
                vec![CapabilityScope::FsRead { root: ".".into() }],
            )
            .unwrap();
        let grandchild = a2
            .delegate(
                &child_a,
                "leaf-a",
                a3.public_key_bytes(),
                1002,
                3000,
                IsolationLevel::L1,
                None,
                vec![CapabilityScope::FsRead { root: ".".into() }],
            )
            .unwrap();
        let child_b = a1
            .delegate(
                &root_chain,
                "branch-b",
                a3.public_key_bytes(),
                1001,
                4000,
                IsolationLevel::L1,
                None,
                vec![CapabilityScope::FsRead { root: ".".into() }],
            )
            .unwrap();

        let rev_path = std::env::temp_dir().join(format!("wardline_rev_t_{}.json", Uuid::new_v4()));
        let mut rev = RevocationList::default();
        // Revoke intermediate branch-a -> grandchild subtree fails, sibling branch-b stays valid
        rev.add(child_a.nodes[1].claim.cert_id);
        rev.save_json_file(&rev_path).unwrap();
        let loaded = RevocationList::from_json_file(&rev_path).unwrap();

        assert!(matches!(
            verify_cert_chain_with_revocations(
                &root.public_key_bytes(),
                &grandchild,
                None,
                Some(&loaded),
                1200,
            ),
            Err(CertError::Revoked(id)) if id == child_a.nodes[1].claim.cert_id
        ));
        assert!(verify_cert_chain_with_revocations(
            &root.public_key_bytes(),
            &child_b,
            None,
            Some(&loaded),
            1200,
        )
        .is_ok());

        let _ = std::fs::remove_file(rev_path);
    }

    #[test]
    fn request_proof_of_possession_verification_and_failure_modes() {
        let holder = CertAuthority::generate();
        let impostor = CertAuthority::generate();
        let leaf_id = Uuid::new_v4();
        let digest = [0x5Au8; 32];

        let proof = holder.sign_request_proof(leaf_id, &digest, 1_700_000_000);
        // Valid within skew window (exact, +skew, -skew).
        assert!(verify_request_proof(
            &holder.public_key_bytes(),
            leaf_id,
            &digest,
            &proof,
            1_700_000_000,
            60
        )
        .is_ok());
        assert!(verify_request_proof(
            &holder.public_key_bytes(),
            leaf_id,
            &digest,
            &proof,
            1_700_000_060,
            60
        )
        .is_ok());
        assert!(verify_request_proof(
            &holder.public_key_bytes(),
            leaf_id,
            &digest,
            &proof,
            1_699_999_940,
            60
        )
        .is_ok());

        // Wrong holder public key fails.
        assert!(matches!(
            verify_request_proof(
                &impostor.public_key_bytes(),
                leaf_id,
                &digest,
                &proof,
                1_700_000_000,
                60
            ),
            Err(CertError::InvalidSignature)
        ));

        // Tampered request digest fails.
        let mut tampered_digest = digest;
        tampered_digest[0] ^= 0x01;
        assert!(matches!(
            verify_request_proof(
                &holder.public_key_bytes(),
                leaf_id,
                &tampered_digest,
                &proof,
                1_700_000_000,
                60
            ),
            Err(CertError::InvalidSignature)
        ));

        // Wrong cert_id fails.
        assert!(matches!(
            verify_request_proof(
                &holder.public_key_bytes(),
                Uuid::new_v4(),
                &digest,
                &proof,
                1_700_000_000,
                60
            ),
            Err(CertError::InvalidSignature)
        ));

        // Expired past max_skew_secs fails.
        assert!(matches!(
            verify_request_proof(
                &holder.public_key_bytes(),
                leaf_id,
                &digest,
                &proof,
                1_700_000_061,
                60
            ),
            Err(CertError::Expired { .. })
        ));

        // Too far in future fails.
        assert!(matches!(
            verify_request_proof(
                &holder.public_key_bytes(),
                leaf_id,
                &digest,
                &proof,
                1_699_999_939,
                60
            ),
            Err(CertError::NotYetValid { .. })
        ));
    }

    #[test]
    fn chain_budget_constraints_collects_every_capped_node() {
        let root = CertAuthority::generate();
        let mid = CertAuthority::generate();
        let leaf = CertAuthority::generate();
        let holder = CertAuthority::generate();

        let c0 = root
            .issue_root_with_budget(
                "org/root",
                mid.public_key_bytes(),
                1000,
                5000,
                IsolationLevel::L1,
                None,
                3,
                Some(10_000),
                vec![],
            )
            .unwrap();
        let c1 = mid
            .delegate_with_budget(
                &c0,
                "org/mid",
                leaf.public_key_bytes(),
                1100,
                4000,
                IsolationLevel::L1,
                None,
                Some(4_000),
                vec![],
            )
            .unwrap();
        let c2 = leaf
            .delegate_with_budget(
                &c1,
                "org/mid/leaf",
                holder.public_key_bytes(),
                1200,
                3000,
                IsolationLevel::L1,
                None,
                Some(1_000),
                vec![],
            )
            .unwrap();

        let budgets = chain_budget_constraints(&c2);
        assert_eq!(
            budgets,
            vec![
                (c2.nodes[0].claim.cert_id, 10_000),
                (c2.nodes[1].claim.cert_id, 4_000),
                (c2.nodes[2].claim.cert_id, 1_000),
            ]
        );

        // Unbounded root -> capped child returns only the capped node.
        let u0 = root
            .issue_root(
                "org/unbounded",
                mid.public_key_bytes(),
                1000,
                5000,
                IsolationLevel::L1,
                None,
                2,
                vec![],
            )
            .unwrap();
        let u1 = mid
            .delegate_with_budget(
                &u0,
                "org/unbounded/capped",
                leaf.public_key_bytes(),
                1100,
                4000,
                IsolationLevel::L1,
                None,
                Some(2_048),
                vec![],
            )
            .unwrap();
        assert_eq!(
            chain_budget_constraints(&u1),
            vec![(u1.nodes[1].claim.cert_id, 2_048)]
        );
    }

    #[test]
    fn subject_prefix_matching_is_segment_aware() {
        assert!(subject_matches_prefix("org/team-a", "org/team-a"));
        assert!(subject_matches_prefix("/org/team-a/", "org/team-a"));
        assert!(subject_matches_prefix("org/team-a", "/org/team-a/"));
        assert!(subject_matches_prefix("org/team-a/worker-1", "org/team-a"));
        assert!(subject_matches_prefix(
            "org/team-a/sub/worker",
            "org/team-a"
        ));
        assert!(!subject_matches_prefix("org/team-ab", "org/team-a"));
        assert!(!subject_matches_prefix("org/other", "org/team-a"));
        assert!(!subject_matches_prefix("org/team-a", ""));
        assert!(!subject_matches_prefix("org/team-a", "/"));
        assert!(!subject_matches_prefix("", "org/team-a"));
    }

    #[test]
    fn canonical_subject_validation_enforced_at_issue_delegate_and_verify() {
        for good in [
            "orchestrator",
            "org/audit/reader",
            "agent-1",
            "svc_v1.2/worker.01",
            &"a".repeat(128),
        ] {
            assert!(
                validate_subject(good).is_ok(),
                "expected canonical subject '{good}' to pass"
            );
        }

        let too_long = "a".repeat(129);
        for bad in [
            "",
            too_long.as_str(),
            "/org/team-a",
            "org/team-a/",
            "org//team-a/x",
            "org/team-a /x",
            "org\nfoo",
            "org\rfoo",
            "org\tfoo",
            "org/../team-a",
            "org\\team-a",
            "org/team:1",
        ] {
            assert!(
                validate_subject(bad).is_err(),
                "expected malformed subject '{bad:?}' to be rejected"
            );
        }

        let root = CertAuthority::generate();
        let mid = CertAuthority::generate();
        let leaf = CertAuthority::generate();

        for bad in ["org//team-a/x", "org/team-a /x", "org\nfoo"] {
            assert!(root
                .issue_root(
                    bad,
                    mid.public_key_bytes(),
                    1000,
                    2000,
                    IsolationLevel::L1,
                    None,
                    2,
                    vec![],
                )
                .is_err());
            assert!(root
                .issue_root_with_budget(
                    bad,
                    mid.public_key_bytes(),
                    1000,
                    2000,
                    IsolationLevel::L1,
                    None,
                    2,
                    Some(1024),
                    vec![],
                )
                .is_err());
        }

        let valid_parent = root
            .issue_root(
                "org/team-a",
                mid.public_key_bytes(),
                1000,
                3000,
                IsolationLevel::L1,
                None,
                2,
                vec![],
            )
            .unwrap();
        for bad in ["org//team-a/x", "org/team-a /x", "org\nfoo"] {
            assert!(mid
                .delegate(
                    &valid_parent,
                    bad,
                    leaf.public_key_bytes(),
                    1100,
                    2000,
                    IsolationLevel::L1,
                    None,
                    vec![],
                )
                .is_err());
            assert!(mid
                .delegate_with_budget(
                    &valid_parent,
                    bad,
                    leaf.public_key_bytes(),
                    1100,
                    2000,
                    IsolationLevel::L1,
                    None,
                    Some(512),
                    vec![],
                )
                .is_err());
        }

        // Even a pre-signed chain carrying a non-canonical subject must fail verification.
        let crafted_claim = CapabilityClaim {
            cert_id: Uuid::new_v4(),
            parent_id: None,
            lineage: Vec::new(),
            subject: "org//team-a/x".into(),
            issued_at_unix: 1000,
            expires_at_unix: 3000,
            min_isolation: IsolationLevel::L1,
            arch_constraint: None,
            delegation_depth_remaining: 1,
            holder_pubkey: mid.public_key_bytes(),
            budget_bytes: None,
            scopes: vec![],
        };
        let sig = sign_claim(&root.signing_key, &crafted_claim).unwrap();
        let forged_chain = WardCertChain {
            nodes: vec![WardCertNode {
                claim: crafted_claim,
                signature: sig,
            }],
        };
        assert!(matches!(
            verify_cert_chain_with_revocations(
                &root.public_key_bytes(),
                &forged_chain,
                None,
                None,
                1500,
            ),
            Err(CertError::AttenuationViolation(_))
        ));
    }

    #[test]
    fn operator_admin_scope_delegates_strictly_without_widening() {
        let root = CertAuthority::generate();
        let ops_lead = CertAuthority::generate();
        let ops_delegate = CertAuthority::generate();
        let agent = CertAuthority::generate();

        // JSON serialization & alias deserialization round-trip.
        let json_str = serde_json::to_string(&CapabilityScope::OperatorAdmin).unwrap();
        assert_eq!(json_str, r#"{"kind":"operator_admin"}"#);
        let parsed_snake: CapabilityScope = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed_snake, CapabilityScope::OperatorAdmin);
        let parsed_alias: CapabilityScope =
            serde_json::from_str(r#"{"kind":"operator:admin"}"#).unwrap();
        assert_eq!(parsed_alias, CapabilityScope::OperatorAdmin);

        // Root with OperatorAdmin can delegate OperatorAdmin cleanly (including CBOR signature).
        let ops_root_chain = root
            .issue_root(
                "org/ops/lead",
                ops_lead.public_key_bytes(),
                1000,
                3000,
                IsolationLevel::L1,
                None,
                2,
                vec![CapabilityScope::OperatorAdmin],
            )
            .unwrap();
        let ops_child_chain = ops_lead
            .delegate(
                &ops_root_chain,
                "org/ops/oncall",
                ops_delegate.public_key_bytes(),
                1100,
                2500,
                IsolationLevel::L1,
                None,
                vec![CapabilityScope::OperatorAdmin],
            )
            .unwrap();
        let verified =
            verify_cert_chain(&root.public_key_bytes(), &ops_child_chain, None, 1500).unwrap();
        assert_eq!(verified.subject, "org/ops/oncall");
        assert_eq!(verified.scopes, vec![CapabilityScope::OperatorAdmin]);

        // OperatorAdmin MUST NOT widen into arbitrary agent FS/Exec/Net scopes.
        assert!(ops_lead
            .delegate(
                &ops_root_chain,
                "org/ops/widened-fs",
                ops_delegate.public_key_bytes(),
                1100,
                2500,
                IsolationLevel::L1,
                None,
                vec![CapabilityScope::FsWrite { root: ".".into() }],
            )
            .is_err());

        // Non-admin agent scopes (FsRead, FsWrite, FsDelete, Exec *, Net, VaultGrant)
        // MUST NEVER widen into OperatorAdmin!
        let broad_agent_chain = root
            .issue_root(
                "org/agents/broad",
                agent.public_key_bytes(),
                1000,
                3000,
                IsolationLevel::L1,
                None,
                2,
                vec![
                    CapabilityScope::FsRead { root: ".".into() },
                    CapabilityScope::FsWrite { root: ".".into() },
                    CapabilityScope::FsDelete { root: ".".into() },
                    CapabilityScope::Exec { binary: "*".into() },
                    CapabilityScope::Net {
                        host_pattern: "*.github.com".into(),
                        path_prefix: "/".into(),
                        methods: vec![],
                    },
                    CapabilityScope::VaultGrant {
                        grant_id: "g1".into(),
                    },
                ],
            )
            .unwrap();
        let widened_admin = agent.delegate(
            &broad_agent_chain,
            "org/agents/escalated",
            ops_delegate.public_key_bytes(),
            1100,
            2500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::OperatorAdmin],
        );
        assert!(
            matches!(widened_admin, Err(CertError::AttenuationViolation(_))),
            "non-admin scopes must never widen into OperatorAdmin, got {widened_admin:?}"
        );
    }

    #[test]
    fn verify_fast_rejects_invalid_subject_and_lineage_before_signature_verification() {
        let root = CertAuthority::generate();
        let mid = CertAuthority::generate();
        let leaf = CertAuthority::generate();

        let parent = root
            .issue_root(
                "org/team-a",
                mid.public_key_bytes(),
                1000,
                3000,
                IsolationLevel::L1,
                None,
                2,
                vec![],
            )
            .unwrap();
        let child = mid
            .delegate(
                &parent,
                "org/team-a/worker",
                leaf.public_key_bytes(),
                1100,
                2500,
                IsolationLevel::L1,
                None,
                vec![],
            )
            .unwrap();

        // Bad subject + bogus signature must fast-reject with AttenuationViolation before verify_sig.
        let mut bad_subject = child.clone();
        bad_subject.nodes[1].claim.subject = "org//bad-subject".into();
        bad_subject.nodes[1].signature = vec![0u8; 64];
        assert!(matches!(
            verify_cert_chain(&root.public_key_bytes(), &bad_subject, None, 1500),
            Err(CertError::AttenuationViolation(_))
        ));

        // Oversized lineage (> MAX_CHAIN_DEPTH) + bogus signature must fast-reject with
        // AttenuationViolation before CBOR encoding / verify_sig.
        let mut huge_lineage = child.clone();
        huge_lineage.nodes[1].claim.lineage = vec![Uuid::new_v4(); MAX_CHAIN_DEPTH + 1];
        huge_lineage.nodes[1].signature = vec![0u8; 64];
        assert!(matches!(
            verify_cert_chain(&root.public_key_bytes(), &huge_lineage, None, 1500),
            Err(CertError::AttenuationViolation(_))
        ));

        // Tampered lineage within length bounds must fail cryptographic signature verification.
        let mut tampered_lineage = child;
        tampered_lineage.nodes[1].claim.lineage = vec![Uuid::new_v4()];
        assert!(matches!(
            verify_cert_chain(&root.public_key_bytes(), &tampered_lineage, None, 1500),
            Err(CertError::InvalidSignature)
        ));
    }
}
