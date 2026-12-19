#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wardline_cert::{
    compute_policy_blake3_hex, default_policy_sig_path, read_policy_envelope, sign_policy_bytes,
    verify_policy_bytes, write_policy_envelope, CertAuthority, CertError, SignedPolicyEnvelope,
    VerifiedPolicySignature, SIGNED_POLICY_FORMAT_VERSION,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-policy-sig-test-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp policy sig dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const SAMPLE_POLICY_TOML: &[u8] = br#"
[policy]
name = "prod-readonly"
default_action = "deny"

[[rules]]
action = "fs.read"
allow = ["/workspace/**"]
"#;

const SAMPLE_CEDAR_POLICY: &[u8] = br#"
permit(
  principal,
  action == Action::"fs.read",
  resource
);
"#;

fn test_keypair(seed_byte: u8) -> ([u8; 32], [u8; 32]) {
    let seed = [seed_byte; 32];
    let pubkey = CertAuthority::from_seed(seed).public_key_bytes();
    (seed, pubkey)
}

#[test]
fn sign_and_verify_round_trip_without_cedar() {
    let (seed, pubkey) = test_keypair(0x11);
    let envelope = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        None,
        seed,
        "secops/release-signer@acme.example",
        1_700_000_000,
        Some(1_700_086_400),
    )
    .expect("sign policy without cedar");

    assert_eq!(envelope.format_version, SIGNED_POLICY_FORMAT_VERSION);
    assert_eq!(
        envelope.policy_blake3_hex,
        compute_policy_blake3_hex(SAMPLE_POLICY_TOML)
    );
    assert_eq!(envelope.policy_blake3_hex.len(), 64);
    assert!(envelope.cedar_blake3_hex.is_none());
    assert_eq!(
        envelope.signer_subject,
        "secops/release-signer@acme.example"
    );
    assert_eq!(envelope.issued_unix_s, 1_700_000_000);
    assert_eq!(envelope.expires_unix_s, Some(1_700_086_400));
    assert_eq!(envelope.signer_pubkey_hex, hex::encode(pubkey));
    assert_eq!(envelope.signature_hex.len(), 128);

    let verified = verify_policy_bytes(SAMPLE_POLICY_TOML, None, &envelope, &pubkey, 1_700_010_000)
        .expect("verify policy without cedar");

    assert_eq!(
        verified,
        VerifiedPolicySignature {
            policy_blake3_hex: compute_policy_blake3_hex(SAMPLE_POLICY_TOML),
            cedar_blake3_hex: None,
            signer_subject: "secops/release-signer@acme.example".into(),
            signer_pubkey_hex: hex::encode(pubkey),
            issued_unix_s: 1_700_000_000,
            expires_unix_s: Some(1_700_086_400),
        }
    );

    // Non-expiring policy envelope remains valid indefinitely after issuance.
    let permanent = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        None,
        seed,
        "org/root-policy-signer",
        1_700_000_000,
        None,
    )
    .expect("sign non-expiring policy");
    let verified_perm =
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &permanent, &pubkey, 9_999_999_999)
            .expect("verify non-expiring policy");
    assert_eq!(verified_perm.expires_unix_s, None);
}

#[test]
fn sign_and_verify_round_trip_with_cedar() {
    let (seed, pubkey) = test_keypair(0x22);
    let envelope = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        Some(SAMPLE_CEDAR_POLICY),
        seed,
        "secops-cedar-signer",
        2_000,
        Some(4_000),
    )
    .expect("sign policy with cedar");

    assert_eq!(
        envelope.cedar_blake3_hex.as_deref(),
        Some(compute_policy_blake3_hex(SAMPLE_CEDAR_POLICY).as_str())
    );

    let verified = verify_policy_bytes(
        SAMPLE_POLICY_TOML,
        Some(SAMPLE_CEDAR_POLICY),
        &envelope,
        &pubkey,
        3_000,
    )
    .expect("verify policy with cedar");

    assert_eq!(
        verified.cedar_blake3_hex,
        Some(compute_policy_blake3_hex(SAMPLE_CEDAR_POLICY))
    );

    // Empty companion Cedar bytes are distinct from absent Cedar (`None`).
    let empty_cedar_env = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        Some(b""),
        seed,
        "secops-empty-cedar",
        2_000,
        None,
    )
    .expect("sign policy with empty cedar bytes");
    assert!(empty_cedar_env.cedar_blake3_hex.is_some());
    assert!(verify_policy_bytes(
        SAMPLE_POLICY_TOML,
        Some(b""),
        &empty_cedar_env,
        &pubkey,
        2_500,
    )
    .is_ok());
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &empty_cedar_env, &pubkey, 2_500),
        Err(CertError::InvalidSignature)
    ));
}

#[test]
fn sign_rejects_empty_policy_bad_subject_and_invalid_expiry() {
    let (seed, pubkey) = test_keypair(0x33);

    // Empty policy bytes rejected.
    assert!(matches!(
        sign_policy_bytes(b"", None, seed, "valid-signer", 1_000, Some(2_000)),
        Err(CertError::Encoding(_))
    ));

    // Empty and whitespace-only subjects rejected.
    assert!(matches!(
        sign_policy_bytes(SAMPLE_POLICY_TOML, None, seed, "", 1_000, Some(2_000)),
        Err(CertError::Encoding(_))
    ));
    assert!(matches!(
        sign_policy_bytes(SAMPLE_POLICY_TOML, None, seed, "   ", 1_000, Some(2_000)),
        Err(CertError::Encoding(_))
    ));

    // Control characters rejected.
    for bad_subject in [
        "line\nbreak",
        "carriage\rreturn",
        "tab\tchar",
        "null\0byte",
        "ansi\x1besc",
        "del\x7fchar",
        "c1\u{0085}nel",
    ] {
        assert!(
            matches!(
                sign_policy_bytes(
                    SAMPLE_POLICY_TOML,
                    None,
                    seed,
                    bad_subject,
                    1_000,
                    Some(2_000)
                ),
                Err(CertError::Encoding(_))
            ),
            "expected control-char subject {bad_subject:?} to be rejected"
        );
    }

    // Subject length boundary: 128 chars allowed, 129 chars rejected.
    let max_subject = "s".repeat(128);
    let ok_env = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        None,
        seed,
        max_subject.clone(),
        1_000,
        Some(2_000),
    )
    .expect("128-char subject must succeed");
    let verified =
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &ok_env, &pubkey, 1_500).expect("verify ok");
    assert_eq!(verified.signer_subject, max_subject);

    let oversized = "s".repeat(129);
    assert!(matches!(
        sign_policy_bytes(
            SAMPLE_POLICY_TOML,
            None,
            seed,
            oversized,
            1_000,
            Some(2_000)
        ),
        Err(CertError::Encoding(_))
    ));

    // expires_unix_s <= issued_unix_s rejected.
    assert!(matches!(
        sign_policy_bytes(
            SAMPLE_POLICY_TOML,
            None,
            seed,
            "valid-signer",
            1_000,
            Some(1_000)
        ),
        Err(CertError::Encoding(_))
    ));
    assert!(matches!(
        sign_policy_bytes(
            SAMPLE_POLICY_TOML,
            None,
            seed,
            "valid-signer",
            1_000,
            Some(999)
        ),
        Err(CertError::Encoding(_))
    ));
}

#[test]
fn tampered_policy_bytes_fail_closed() {
    let (seed, pubkey) = test_keypair(0x44);
    let envelope = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        Some(SAMPLE_CEDAR_POLICY),
        seed,
        "policy-signer",
        1_000,
        Some(5_000),
    )
    .expect("sign");

    // Flip a single byte in policy TOML.
    let mut modified_policy = SAMPLE_POLICY_TOML.to_vec();
    modified_policy[5] ^= 0x01;
    assert!(matches!(
        verify_policy_bytes(
            &modified_policy,
            Some(SAMPLE_CEDAR_POLICY),
            &envelope,
            &pubkey,
            2_000,
        ),
        Err(CertError::InvalidSignature)
    ));

    // Appending a single trailing newline fails closed.
    let mut padded_policy = SAMPLE_POLICY_TOML.to_vec();
    padded_policy.push(b'\n');
    assert!(matches!(
        verify_policy_bytes(
            &padded_policy,
            Some(SAMPLE_CEDAR_POLICY),
            &envelope,
            &pubkey,
            2_000,
        ),
        Err(CertError::InvalidSignature)
    ));

    // Updating both policy bytes and envelope digest without the private key still fails strict sig check.
    let mut forged_env = envelope;
    forged_env.policy_blake3_hex = compute_policy_blake3_hex(&modified_policy);
    assert!(matches!(
        verify_policy_bytes(
            &modified_policy,
            Some(SAMPLE_CEDAR_POLICY),
            &forged_env,
            &pubkey,
            2_000,
        ),
        Err(CertError::InvalidSignature)
    ));
}

#[test]
fn tampered_stripped_and_injected_cedar_fail_closed() {
    let (seed, pubkey) = test_keypair(0x55);

    // 1. Envelope signed WITH Cedar.
    let with_cedar_env = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        Some(SAMPLE_CEDAR_POLICY),
        seed,
        "cedar-signer",
        1_000,
        Some(5_000),
    )
    .expect("sign with cedar");

    // Tampered Cedar byte fails closed.
    let mut tampered_cedar = SAMPLE_CEDAR_POLICY.to_vec();
    tampered_cedar[3] ^= 0x01;
    assert!(matches!(
        verify_policy_bytes(
            SAMPLE_POLICY_TOML,
            Some(&tampered_cedar),
            &with_cedar_env,
            &pubkey,
            2_000,
        ),
        Err(CertError::InvalidSignature)
    ));

    // Stripped Cedar file (`None` when envelope expects `Some`) fails closed.
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &with_cedar_env, &pubkey, 2_000),
        Err(CertError::InvalidSignature)
    ));

    // Stripping BOTH Cedar bytes and `envelope.cedar_blake3_hex` without re-signing fails closed.
    let mut stripped_env = with_cedar_env.clone();
    stripped_env.cedar_blake3_hex = None;
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &stripped_env, &pubkey, 2_000),
        Err(CertError::InvalidSignature)
    ));

    // Updating BOTH Cedar bytes and `envelope.cedar_blake3_hex` without re-signing fails closed.
    let mut swapped_cedar_env = with_cedar_env;
    swapped_cedar_env.cedar_blake3_hex = Some(compute_policy_blake3_hex(&tampered_cedar));
    assert!(matches!(
        verify_policy_bytes(
            SAMPLE_POLICY_TOML,
            Some(&tampered_cedar),
            &swapped_cedar_env,
            &pubkey,
            2_000,
        ),
        Err(CertError::InvalidSignature)
    ));

    // 2. Envelope signed WITHOUT Cedar.
    let without_cedar_env = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        None,
        seed,
        "toml-only-signer",
        1_000,
        Some(5_000),
    )
    .expect("sign without cedar");

    // Injecting an unsigned Cedar file fails closed.
    assert!(matches!(
        verify_policy_bytes(
            SAMPLE_POLICY_TOML,
            Some(SAMPLE_CEDAR_POLICY),
            &without_cedar_env,
            &pubkey,
            2_000,
        ),
        Err(CertError::InvalidSignature)
    ));

    // Injecting BOTH Cedar bytes and `envelope.cedar_blake3_hex` without re-signing fails closed.
    let mut injected_env = without_cedar_env;
    injected_env.cedar_blake3_hex = Some(compute_policy_blake3_hex(SAMPLE_CEDAR_POLICY));
    assert!(matches!(
        verify_policy_bytes(
            SAMPLE_POLICY_TOML,
            Some(SAMPLE_CEDAR_POLICY),
            &injected_env,
            &pubkey,
            2_000,
        ),
        Err(CertError::InvalidSignature)
    ));
}

#[test]
fn wrong_trusted_pubkey_fails_closed() {
    let (signer_seed, _signer_pubkey) = test_keypair(0x66);
    let (_other_seed, other_pubkey) = test_keypair(0x77);

    let envelope = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        None,
        signer_seed,
        "untrusted-signer",
        1_000,
        Some(5_000),
    )
    .expect("sign");

    // Verifying with a different trusted pubkey fails closed.
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &envelope, &other_pubkey, 2_000),
        Err(CertError::InvalidSignature)
    ));

    // Spoofing `envelope.signer_pubkey_hex` to match trusted pubkey still fails strict signature check.
    let mut spoofed = envelope.clone();
    spoofed.signer_pubkey_hex = hex::encode(other_pubkey);
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &spoofed, &other_pubkey, 2_000),
        Err(CertError::InvalidSignature)
    ));

    // Malformed `signer_pubkey_hex` fails closed.
    let mut malformed = envelope;
    malformed.signer_pubkey_hex = "not-a-valid-pubkey".into();
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &malformed, &other_pubkey, 2_000),
        Err(CertError::InvalidSignature)
    ));
}

#[test]
fn expired_and_future_dated_envelopes_fail_closed() {
    let (seed, pubkey) = test_keypair(0x88);
    let envelope = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        None,
        seed,
        "windowed-signer",
        10_000,
        Some(20_000),
    )
    .expect("sign");

    // 60-second clock skew tolerance before `issued_unix_s` is accepted; 61s fails closed.
    assert!(verify_policy_bytes(SAMPLE_POLICY_TOML, None, &envelope, &pubkey, 9_940).is_ok());
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &envelope, &pubkey, 9_939),
        Err(CertError::NotYetValid {
            not_before: 9_940,
            now: 9_939
        })
    ));

    // Exact expiry boundary (`now_unix_s >= expires_unix_s`) fails closed; 1s before succeeds.
    assert!(verify_policy_bytes(SAMPLE_POLICY_TOML, None, &envelope, &pubkey, 19_999).is_ok());
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &envelope, &pubkey, 20_000),
        Err(CertError::Expired {
            expired_at: 20_000,
            now: 20_000
        })
    ));
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &envelope, &pubkey, 25_000),
        Err(CertError::Expired {
            expired_at: 20_000,
            now: 25_000
        })
    ));

    // Small `issued_unix_s` near Unix epoch 0 saturates cleanly without underflow.
    let early_env = sign_policy_bytes(SAMPLE_POLICY_TOML, None, seed, "early-epoch", 30, Some(500))
        .expect("sign early epoch");
    assert!(verify_policy_bytes(SAMPLE_POLICY_TOML, None, &early_env, &pubkey, 0).is_ok());
}

#[test]
fn tampered_metadata_version_and_signature_fail_closed() {
    let (seed, pubkey) = test_keypair(0x99);
    let envelope = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        None,
        seed,
        "prod-policy-signer",
        10_000,
        Some(20_000),
    )
    .expect("sign");

    // Tampered subject fails signature check.
    let mut bad_subject = envelope.clone();
    bad_subject.signer_subject = "attacker-signer".into();
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &bad_subject, &pubkey, 15_000),
        Err(CertError::InvalidSignature)
    ));

    // Tampered `issued_unix_s` fails signature check (even within valid clock window).
    let mut bad_issued = envelope.clone();
    bad_issued.issued_unix_s = 10_001;
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &bad_issued, &pubkey, 15_000),
        Err(CertError::InvalidSignature)
    ));

    // Tampered `expires_unix_s` (extending expiry or removing expiry) fails signature check.
    let mut extended_exp = envelope.clone();
    extended_exp.expires_unix_s = Some(99_999);
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &extended_exp, &pubkey, 15_000),
        Err(CertError::InvalidSignature)
    ));

    let mut removed_exp = envelope.clone();
    removed_exp.expires_unix_s = None;
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &removed_exp, &pubkey, 15_000),
        Err(CertError::InvalidSignature)
    ));

    // Unsupported format_version fails closed.
    for bad_ver in [0u32, 2u32, u32::MAX] {
        let mut bad_ver_env = envelope.clone();
        bad_ver_env.format_version = bad_ver;
        assert!(matches!(
            verify_policy_bytes(SAMPLE_POLICY_TOML, None, &bad_ver_env, &pubkey, 15_000),
            Err(CertError::Encoding(_))
        ));
    }

    // Flipped signature bit fails closed.
    let mut raw_sig = hex::decode(&envelope.signature_hex).expect("decode sig");
    raw_sig[0] ^= 0x80;
    let mut flipped_sig_env = envelope.clone();
    flipped_sig_env.signature_hex = hex::encode(raw_sig);
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &flipped_sig_env, &pubkey, 15_000),
        Err(CertError::InvalidSignature)
    ));

    // Truncated signature fails closed.
    let mut trunc_sig_env = envelope.clone();
    trunc_sig_env.signature_hex.truncate(64);
    assert!(matches!(
        verify_policy_bytes(SAMPLE_POLICY_TOML, None, &trunc_sig_env, &pubkey, 15_000),
        Err(CertError::InvalidSignature)
    ));

    // Non-canonical Ed25519 signature (`S` component all 0xFF >= L) rejected by `verify_strict`.
    let mut non_canonical = hex::decode(&envelope.signature_hex).expect("decode sig");
    non_canonical[32..64].fill(0xFF);
    let mut non_canonical_env = envelope;
    non_canonical_env.signature_hex = hex::encode(non_canonical);
    assert!(matches!(
        verify_policy_bytes(
            SAMPLE_POLICY_TOML,
            None,
            &non_canonical_env,
            &pubkey,
            15_000
        ),
        Err(CertError::InvalidSignature)
    ));
}

#[test]
fn disk_save_load_and_default_path_round_trip() {
    let tmp = TempDirGuard::new("disk_roundtrip");

    // `default_policy_sig_path` appends `.sig.json` without stripping `.toml`.
    assert_eq!(
        default_policy_sig_path(Path::new("wardline.toml")),
        PathBuf::from("wardline.toml.sig.json")
    );
    let policy_path = tmp.path.join("nested").join("policies").join("prod.toml");
    let sig_path = default_policy_sig_path(&policy_path);
    assert_eq!(
        sig_path,
        tmp.path
            .join("nested")
            .join("policies")
            .join("prod.toml.sig.json")
    );

    let (seed, pubkey) = test_keypair(0xAA);
    let envelope_v1 = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        Some(SAMPLE_CEDAR_POLICY),
        seed,
        "disk-roundtrip-v1",
        5_000,
        Some(9_000),
    )
    .expect("sign v1");

    write_policy_envelope(&sig_path, &envelope_v1).expect("write envelope v1");
    let loaded_v1: SignedPolicyEnvelope = read_policy_envelope(&sig_path).expect("read v1");
    assert_eq!(loaded_v1, envelope_v1);

    let verified_v1 = verify_policy_bytes(
        SAMPLE_POLICY_TOML,
        Some(SAMPLE_CEDAR_POLICY),
        &loaded_v1,
        &pubkey,
        6_000,
    )
    .expect("verify loaded v1");
    assert_eq!(verified_v1.signer_subject, "disk-roundtrip-v1");

    // Atomic overwrite replaces the file cleanly with v2 and leaves no temp artifacts.
    let envelope_v2 = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        None,
        seed,
        "disk-roundtrip-v2",
        7_000,
        None,
    )
    .expect("sign v2");
    write_policy_envelope(&sig_path, &envelope_v2).expect("overwrite with v2");
    let loaded_v2 = read_policy_envelope(&sig_path).expect("read v2");
    assert_eq!(loaded_v2, envelope_v2);
    assert!(verify_policy_bytes(SAMPLE_POLICY_TOML, None, &loaded_v2, &pubkey, 8_000).is_ok());

    let parent_entries: Vec<_> = fs::read_dir(sig_path.parent().expect("parent"))
        .expect("list parent dir")
        .map(|entry| entry.expect("dir entry").file_name())
        .collect();
    assert_eq!(parent_entries.len(), 1);
    assert_eq!(parent_entries[0], "prod.toml.sig.json");

    // Missing file fails with Storage error.
    let missing = tmp.path.join("does-not-exist.toml.sig.json");
    assert!(matches!(
        read_policy_envelope(&missing),
        Err(CertError::Storage(_))
    ));

    // Corrupt JSON fails with Encoding error.
    let corrupt_path = tmp.path.join("corrupt.toml.sig.json");
    fs::write(&corrupt_path, b"{ not valid json").expect("write corrupt");
    assert!(matches!(
        read_policy_envelope(&corrupt_path),
        Err(CertError::Encoding(_))
    ));

    // Oversized file (> 64 KiB) fails closed with Encoding error.
    let oversized_path = tmp.path.join("oversized.toml.sig.json");
    fs::write(&oversized_path, vec![b' '; 70 * 1024]).expect("write oversized");
    assert!(matches!(
        read_policy_envelope(&oversized_path),
        Err(CertError::Encoding(_))
    ));

    // Writing over an existing directory fails closed with Storage error.
    let dir_target = tmp.path.join("already-a-dir");
    fs::create_dir_all(&dir_target).expect("create dir target");
    assert!(matches!(
        write_policy_envelope(&dir_target, &envelope_v2),
        Err(CertError::Storage(_))
    ));
}

#[test]
fn policy_envelope_io_enforces_owner_only_acl_and_blocks_symlinks_reparse_and_special_files() {
    let tmp = TempDirGuard::new("s3a_envelope_io");
    let (seed, _pubkey) = test_keypair(0xBB);
    let envelope = sign_policy_bytes(
        SAMPLE_POLICY_TOML,
        None,
        seed,
        "acl-hardened-signer",
        10_000,
        Some(20_000),
    )
    .expect("sign");

    let sig_path = tmp.path.join("nested").join("policy.toml.sig.json");
    write_policy_envelope(&sig_path, &envelope).expect("write owner-only envelope");
    wardline_platform::acl::verify_owner_only_file(&sig_path)
        .expect("policy envelope file must have owner-only ACL/mode");

    // Reading a directory fails closed with Storage error.
    let dir_target = tmp.path.join("dir_envelope");
    fs::create_dir_all(&dir_target).expect("create dir");
    assert!(matches!(
        read_policy_envelope(&dir_target),
        Err(CertError::Storage(_))
    ));

    #[cfg(unix)]
    {
        let real_target = tmp.path.join("real.sig.json");
        write_policy_envelope(&real_target, &envelope).expect("write real target");
        let original = fs::read(&real_target).expect("read original");

        let link_path = tmp.path.join("link.sig.json");
        std::os::unix::fs::symlink(&real_target, &link_path).expect("create symlink");
        assert!(matches!(
            read_policy_envelope(&link_path),
            Err(CertError::Storage(_))
        ));
        assert!(matches!(
            write_policy_envelope(&link_path, &envelope),
            Err(CertError::Storage(_))
        ));
        assert_eq!(fs::read(&real_target).expect("read after"), original);

        let fifo_path = tmp.path.join("envelope.fifo");
        if std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .is_ok_and(|s| s.success())
        {
            assert!(matches!(
                read_policy_envelope(&fifo_path),
                Err(CertError::Storage(_))
            ));
            assert!(matches!(
                write_policy_envelope(&fifo_path, &envelope),
                Err(CertError::Storage(_))
            ));
        }
    }

    #[cfg(windows)]
    {
        let junction_target = tmp.path.join("env_jtarget");
        let junction = tmp.path.join("env_junction.sig.json");
        fs::create_dir_all(&junction_target).expect("create junction target");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &junction_target.to_string_lossy(),
            ])
            .status()
            .expect("mklink /J");
        assert!(status.success(), "mklink /J failed");
        assert!(matches!(
            read_policy_envelope(&junction),
            Err(CertError::Storage(_))
        ));
        assert!(matches!(
            write_policy_envelope(&junction, &envelope),
            Err(CertError::Storage(_))
        ));
        let _ = fs::remove_dir(&junction);

        let real_target = tmp.path.join("real.sig.json");
        write_policy_envelope(&real_target, &envelope).expect("write real target");
        let original = fs::read(&real_target).expect("read original");

        let link_path = tmp.path.join("link.sig.json");
        if std::os::windows::fs::symlink_file(&real_target, &link_path).is_ok() {
            assert!(matches!(
                read_policy_envelope(&link_path),
                Err(CertError::Storage(_))
            ));
            assert!(matches!(
                write_policy_envelope(&link_path, &envelope),
                Err(CertError::Storage(_))
            ));
            assert_eq!(fs::read(&real_target).expect("read after"), original);
        }
    }
}
