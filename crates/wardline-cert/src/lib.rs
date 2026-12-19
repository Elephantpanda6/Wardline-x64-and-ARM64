#![forbid(unsafe_code)]

pub mod cert;
pub mod crl;
pub mod policy_sig;

pub use cert::{
    chain_budget_constraints, subject_matches_prefix, verify_cert_chain,
    verify_cert_chain_with_revocations, verify_request_proof, CapabilityClaim, CertAuthority,
    CertProof, WardCertChain, WardCertNode, MAX_CHAIN_DEPTH,
};
pub use crl::{CrlEntry, CrlStore, PrefixRevocationEntry, RevocationList};
pub use policy_sig::{
    compute_policy_blake3_hex, default_policy_sig_path, read_policy_envelope, sign_policy_bytes,
    verify_policy_bytes, write_policy_envelope, SignedPolicyEnvelope, VerifiedPolicySignature,
    SIGNED_POLICY_FORMAT_VERSION,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CertError {
    #[error("certificate chain cannot be empty")]
    EmptyChain,
    #[error("certificate signature verification failed")]
    InvalidSignature,
    #[error("certificate expired at {expired_at}, now is {now}")]
    Expired { expired_at: u64, now: u64 },
    #[error("certificate not valid before {not_before}, now is {now}")]
    NotYetValid { not_before: u64, now: u64 },
    #[error("certificate {0} has been revoked")]
    Revoked(uuid::Uuid),
    #[error("monotonic attenuation violated: {0}")]
    AttenuationViolation(String),
    #[error("serialization failure: {0}")]
    Encoding(String),
    #[error("CRL database error: {0}")]
    Storage(String),
}
