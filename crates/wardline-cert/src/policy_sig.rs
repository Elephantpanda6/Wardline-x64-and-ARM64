#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::hint::black_box;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::CertError;

/// Current wire/file format version for [`SignedPolicyEnvelope`].
pub const SIGNED_POLICY_FORMAT_VERSION: u32 = 1;

const POLICY_SIGNATURE_DOMAIN: &[u8] = b"wardline.policy.sig.v1\0";
const MAX_SIGNER_SUBJECT_CHARS: usize = 128;
const MAX_ISSUED_FUTURE_SKEW_SECS: u64 = 60;
const MAX_ENVELOPE_FILE_BYTES: usize = 64 * 1024;

/// Detached Ed25519 signature envelope binding a policy TOML file (and optional
/// companion Cedar policy file) to a trusted signer identity and validity window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyEnvelope {
    pub format_version: u32,
    pub policy_blake3_hex: String,
    #[serde(default)]
    pub cedar_blake3_hex: Option<String>,
    pub signer_subject: String,
    pub issued_unix_s: u64,
    #[serde(default)]
    pub expires_unix_s: Option<u64>,
    pub signer_pubkey_hex: String,
    pub signature_hex: String,
}

/// Verified metadata returned after [`verify_policy_bytes`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedPolicySignature {
    pub policy_blake3_hex: String,
    pub cedar_blake3_hex: Option<String>,
    pub signer_subject: String,
    pub signer_pubkey_hex: String,
    pub issued_unix_s: u64,
    pub expires_unix_s: Option<u64>,
}

/// Computes the canonical 64-character lowercase hex BLAKE3 digest of `bytes`.
pub fn compute_policy_blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn validate_signer_subject(subject: &str) -> Result<(), CertError> {
    if subject.trim().is_empty() {
        return Err(CertError::Encoding(
            "signer_subject cannot be empty or whitespace-only".into(),
        ));
    }
    let char_count = subject.chars().count();
    if char_count > MAX_SIGNER_SUBJECT_CHARS {
        return Err(CertError::Encoding(format!(
            "signer_subject length {char_count} exceeds maximum of {MAX_SIGNER_SUBJECT_CHARS} characters"
        )));
    }
    if subject.chars().any(char::is_control) {
        return Err(CertError::Encoding(
            "signer_subject must not contain control characters".into(),
        ));
    }
    Ok(())
}

fn ct_eq_bytes<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut diff = 0u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    black_box(diff) == 0
}

fn decode_hex_fixed<const N: usize>(hex_str: &str, field_name: &str) -> Result<[u8; N], CertError> {
    if hex_str.len() != N * 2 {
        return Err(CertError::Encoding(format!(
            "{field_name} must be exactly {} hex characters (got {})",
            N * 2,
            hex_str.len()
        )));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(hex_str, &mut out)
        .map_err(|e| CertError::Encoding(format!("invalid hex in {field_name}: {e}")))?;
    Ok(out)
}

/// Builds the unambiguous, length-prefixed, domain-separated binary signing payload:
/// `POLICY_SIGNATURE_DOMAIN || version_le || policy_blake3_32 || has_cedar_u8 ||
/// cedar_blake3_32_if_present || subject_len_le || subject_bytes || issued_le ||
/// has_exp_u8 || exp_le_if_present`.
fn encode_policy_signing_message(
    format_version: u32,
    policy_blake3: &[u8; 32],
    cedar_blake3: Option<&[u8; 32]>,
    signer_subject: &str,
    issued_unix_s: u64,
    expires_unix_s: Option<u64>,
) -> Result<Vec<u8>, CertError> {
    let subject_bytes = signer_subject.as_bytes();
    let subject_len = u32::try_from(subject_bytes.len()).map_err(|_| {
        CertError::Encoding("signer_subject byte length exceeds u32 maximum".into())
    })?;

    let capacity = POLICY_SIGNATURE_DOMAIN.len()
        + 4
        + 32
        + 1
        + cedar_blake3.map_or(0, |_| 32)
        + 4
        + subject_bytes.len()
        + 8
        + 1
        + expires_unix_s.map_or(0, |_| 8);

    let mut msg = Vec::with_capacity(capacity);
    msg.extend_from_slice(POLICY_SIGNATURE_DOMAIN);
    msg.extend_from_slice(&format_version.to_le_bytes());
    msg.extend_from_slice(policy_blake3);
    match cedar_blake3 {
        Some(cedar_digest) => {
            msg.push(1u8);
            msg.extend_from_slice(cedar_digest);
        }
        None => {
            msg.push(0u8);
        }
    }
    msg.extend_from_slice(&subject_len.to_le_bytes());
    msg.extend_from_slice(subject_bytes);
    msg.extend_from_slice(&issued_unix_s.to_le_bytes());
    match expires_unix_s {
        Some(exp) => {
            msg.push(1u8);
            msg.extend_from_slice(&exp.to_le_bytes());
        }
        None => {
            msg.push(0u8);
        }
    }
    Ok(msg)
}

/// Signs raw policy TOML bytes (and optional companion Cedar policy bytes) with an
/// Ed25519 signing seed, returning a detached [`SignedPolicyEnvelope`].
pub fn sign_policy_bytes(
    policy_bytes: &[u8],
    cedar_bytes: Option<&[u8]>,
    signer_seed: [u8; 32],
    signer_subject: impl Into<String>,
    issued_unix_s: u64,
    expires_unix_s: Option<u64>,
) -> Result<SignedPolicyEnvelope, CertError> {
    let signer_seed = Zeroizing::new(signer_seed);
    if policy_bytes.is_empty() {
        return Err(CertError::Encoding("policy_bytes cannot be empty".into()));
    }
    let signer_subject = signer_subject.into();
    validate_signer_subject(&signer_subject)?;
    if let Some(exp) = expires_unix_s.filter(|&exp| exp <= issued_unix_s) {
        return Err(CertError::Encoding(format!(
            "expires_unix_s ({exp}) must be strictly greater than issued_unix_s ({issued_unix_s})"
        )));
    }

    let policy_digest: [u8; 32] = *blake3::hash(policy_bytes).as_bytes();
    let cedar_digest: Option<[u8; 32]> = cedar_bytes.map(|b| *blake3::hash(b).as_bytes());

    let signing_msg = encode_policy_signing_message(
        SIGNED_POLICY_FORMAT_VERSION,
        &policy_digest,
        cedar_digest.as_ref(),
        &signer_subject,
        issued_unix_s,
        expires_unix_s,
    )?;

    let signing_key = SigningKey::from_bytes(&signer_seed);
    let verifying_key_bytes = signing_key.verifying_key().to_bytes();
    let signature_bytes = signing_key.sign(&signing_msg).to_bytes();

    Ok(SignedPolicyEnvelope {
        format_version: SIGNED_POLICY_FORMAT_VERSION,
        policy_blake3_hex: hex::encode(policy_digest),
        cedar_blake3_hex: cedar_digest.map(hex::encode),
        signer_subject,
        issued_unix_s,
        expires_unix_s,
        signer_pubkey_hex: hex::encode(verifying_key_bytes),
        signature_hex: hex::encode(signature_bytes),
    })
}

/// Strictly verifies a [`SignedPolicyEnvelope`] against exact policy bytes, optional
/// companion Cedar bytes, a pinned trusted Ed25519 public key, and current Unix time.
pub fn verify_policy_bytes(
    policy_bytes: &[u8],
    cedar_bytes: Option<&[u8]>,
    envelope: &SignedPolicyEnvelope,
    trusted_pubkey_bytes: &[u8; 32],
    now_unix_s: u64,
) -> Result<VerifiedPolicySignature, CertError> {
    if envelope.format_version != SIGNED_POLICY_FORMAT_VERSION {
        return Err(CertError::Encoding(format!(
            "unsupported signed policy format_version {} (expected {SIGNED_POLICY_FORMAT_VERSION})",
            envelope.format_version
        )));
    }
    if policy_bytes.is_empty() {
        return Err(CertError::Encoding("policy_bytes cannot be empty".into()));
    }
    validate_signer_subject(&envelope.signer_subject)?;
    if let Some(exp) = envelope
        .expires_unix_s
        .filter(|&exp| exp <= envelope.issued_unix_s)
    {
        return Err(CertError::Encoding(format!(
            "envelope expires_unix_s ({exp}) must be strictly greater than issued_unix_s ({})",
            envelope.issued_unix_s
        )));
    }

    let env_pubkey = decode_hex_fixed::<32>(&envelope.signer_pubkey_hex, "signer_pubkey_hex")
        .map_err(|_| CertError::InvalidSignature)?;
    if !ct_eq_bytes(&env_pubkey, trusted_pubkey_bytes) {
        return Err(CertError::InvalidSignature);
    }

    let env_policy_digest =
        decode_hex_fixed::<32>(&envelope.policy_blake3_hex, "policy_blake3_hex")?;
    let actual_policy_digest: [u8; 32] = *blake3::hash(policy_bytes).as_bytes();
    if !ct_eq_bytes(&env_policy_digest, &actual_policy_digest) {
        return Err(CertError::InvalidSignature);
    }

    let actual_cedar_digest: Option<[u8; 32]> = match (&envelope.cedar_blake3_hex, cedar_bytes) {
        (Some(env_cedar_hex), Some(c_bytes)) => {
            let env_cedar_digest = decode_hex_fixed::<32>(env_cedar_hex, "cedar_blake3_hex")?;
            let computed: [u8; 32] = *blake3::hash(c_bytes).as_bytes();
            if !ct_eq_bytes(&env_cedar_digest, &computed) {
                return Err(CertError::InvalidSignature);
            }
            Some(computed)
        }
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => {
            return Err(CertError::InvalidSignature);
        }
    };

    let sig_bytes = decode_hex_fixed::<64>(&envelope.signature_hex, "signature_hex")
        .map_err(|_| CertError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let vk =
        VerifyingKey::from_bytes(trusted_pubkey_bytes).map_err(|_| CertError::InvalidSignature)?;

    let signing_msg = encode_policy_signing_message(
        envelope.format_version,
        &actual_policy_digest,
        actual_cedar_digest.as_ref(),
        &envelope.signer_subject,
        envelope.issued_unix_s,
        envelope.expires_unix_s,
    )?;

    vk.verify_strict(&signing_msg, &sig)
        .map_err(|_| CertError::InvalidSignature)?;

    let not_before = envelope
        .issued_unix_s
        .saturating_sub(MAX_ISSUED_FUTURE_SKEW_SECS);
    if now_unix_s < not_before {
        return Err(CertError::NotYetValid {
            not_before,
            now: now_unix_s,
        });
    }
    if let Some(exp) = envelope.expires_unix_s.filter(|&exp| now_unix_s >= exp) {
        return Err(CertError::Expired {
            expired_at: exp,
            now: now_unix_s,
        });
    }

    Ok(VerifiedPolicySignature {
        policy_blake3_hex: hex::encode(actual_policy_digest),
        cedar_blake3_hex: actual_cedar_digest.map(hex::encode),
        signer_subject: envelope.signer_subject.clone(),
        signer_pubkey_hex: hex::encode(trusted_pubkey_bytes),
        issued_unix_s: envelope.issued_unix_s,
        expires_unix_s: envelope.expires_unix_s,
    })
}

/// Returns the default sidecar signature path `<policy_path>.sig.json`.
pub fn default_policy_sig_path(policy_path: &Path) -> PathBuf {
    let mut os = policy_path.as_os_str().to_os_string();
    os.push(".sig.json");
    PathBuf::from(os)
}

/// Atomically writes a [`SignedPolicyEnvelope`] as pretty-printed JSON to `path`.
pub fn write_policy_envelope(
    path: &Path,
    envelope: &SignedPolicyEnvelope,
) -> Result<(), CertError> {
    let mut raw =
        serde_json::to_vec_pretty(envelope).map_err(|e| CertError::Encoding(e.to_string()))?;
    raw.push(b'\n');

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CertError::Storage(format!(
                "refusing to overwrite symlink policy envelope '{}'",
                path.display()
            )));
        }
        if meta.is_dir() {
            return Err(CertError::Storage(format!(
                "policy envelope target '{}' is a directory",
                path.display()
            )));
        }
    }

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| CertError::Storage(e.to_string()))?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("policy.sig.json");
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_path = parent_dir.join(format!(".{file_name}.tmp.{}", Uuid::new_v4()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| CertError::Storage(e.to_string()))?;
    let write_res = f.write_all(&raw).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CertError::Storage(e.to_string()));
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(tmp_path);
        return Err(CertError::Storage(e.to_string()));
    }
    Ok(())
}

/// Reads and deserializes a [`SignedPolicyEnvelope`] from a JSON file on disk.
pub fn read_policy_envelope(path: &Path) -> Result<SignedPolicyEnvelope, CertError> {
    let file = File::open(path).map_err(|e| CertError::Storage(e.to_string()))?;
    let mut raw = Vec::new();
    file.take((MAX_ENVELOPE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| CertError::Storage(e.to_string()))?;
    if raw.len() > MAX_ENVELOPE_FILE_BYTES {
        return Err(CertError::Encoding(format!(
            "policy envelope file exceeds maximum size of {MAX_ENVELOPE_FILE_BYTES} bytes"
        )));
    }
    serde_json::from_slice(&raw).map_err(|e| CertError::Encoding(e.to_string()))
}
