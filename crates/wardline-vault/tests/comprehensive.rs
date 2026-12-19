#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde_json::{json, Value};
use wardline_vault::{
    current_user_sid_string, dpapi_protect, dpapi_unprotect, protect_path_owner_only, SecretBytes,
    SecretGrant, StreamingScrubber, VaultError, VaultStore,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-vault-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp vault dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_grant(id: &str) -> SecretGrant {
    SecretGrant {
        grant_id: id.into(),
        host_pattern: "api.github.com".into(),
        path_prefix: "/repos".into(),
        header_name: "Authorization".into(),
        value_prefix: "Bearer ".into(),
        methods: vec!["GET".into(), "POST".into()],
        expires_at_unix: Some(1_900_000_000),
    }
}

fn mutate_vault_json(dir: &TempDirGuard, f: impl FnOnce(&mut Value)) {
    let enc_path = dir.path.join("vault.enc");
    let raw = fs::read_to_string(&enc_path).expect("read vault.enc");
    let mut doc: Value = serde_json::from_str(&raw).expect("parse vault.enc json");
    f(&mut doc);
    fs::write(
        &enc_path,
        serde_json::to_vec_pretty(&doc).expect("serialize tampered vault.enc"),
    )
    .expect("write tampered vault.enc");
}

fn scrub_in_chunks(scrubber: &mut StreamingScrubber, data: &[u8], chunk_size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for ch in data.chunks(chunk_size) {
        out.extend_from_slice(&scrubber.push_chunk(ch));
    }
    out.extend_from_slice(&scrubber.finish());
    out
}

// =========================================================================
// 1. VaultStore CRUD, persistence, DPAPI, and Debug redaction
// =========================================================================

#[test]
fn vault_store_and_unseal_roundtrip_persists_across_reopen() {
    let dir = TempDirGuard::new("roundtrip");
    let grant = sample_grant("gh_main");
    {
        let store = VaultStore::open(&dir.path).expect("open vault");
        store
            .store_secret(grant.clone(), b"ghp_RoundTripSecret001")
            .expect("store secret");
    }

    let reopened = VaultStore::open(&dir.path).expect("reopen vault");
    let (got_grant, got_secret) = reopened.unseal_secret("gh_main").expect("unseal");
    assert_eq!(got_grant, grant);
    assert_eq!(got_secret.as_bytes(), b"ghp_RoundTripSecret001");
}

#[test]
fn vault_list_grants_overwrite_and_missing_not_found() {
    let dir = TempDirGuard::new("list-overwrite");
    let store = VaultStore::open(&dir.path).expect("open vault");
    assert!(store.list_grants().expect("empty list").is_empty());
    assert!(matches!(
        store.unseal_secret("does_not_exist"),
        Err(VaultError::NotFound(_))
    ));

    store
        .store_secret(sample_grant("a_grant"), b"secret_a_1")
        .expect("store a");
    store
        .store_secret(sample_grant("b_grant"), b"secret_b_1")
        .expect("store b");
    assert_eq!(store.list_grants().expect("list").len(), 2);

    // Overwriting an existing grant updates the ciphertext.
    store
        .store_secret(sample_grant("a_grant"), b"secret_a_updated")
        .expect("overwrite a");
    let (_, updated) = store.unseal_secret("a_grant").expect("unseal updated");
    assert_eq!(updated.as_bytes(), b"secret_a_updated");
}

#[test]
fn vault_debug_never_leaks_plaintext_or_master_key() {
    let dir = TempDirGuard::new("debug-redact");
    let store = VaultStore::open(&dir.path).expect("open vault");
    store
        .store_secret(sample_grant("dbg"), b"SUPER_SECRET_DEBUG_VALUE")
        .expect("store");
    let (_, secret) = store.unseal_secret("dbg").expect("unseal");

    let store_dbg = format!("{store:?}");
    let sec_dbg = format!("{secret:?}");
    assert!(store_dbg.contains("REDACTED"));
    assert!(!store_dbg.contains("SUPER_SECRET_DEBUG_VALUE"));
    assert!(sec_dbg.contains("REDACTED"));
    assert!(!sec_dbg.contains("SUPER_SECRET_DEBUG_VALUE"));
}

#[test]
fn vault_store_secret_from_file_strips_trailing_newlines() {
    let dir = TempDirGuard::new("from-file");
    let store = VaultStore::open(&dir.path).expect("open vault");
    let secret_file = dir.path.join("token.txt");
    fs::write(&secret_file, b"tok_FromFileSecret\r\n").expect("write secret file");
    protect_path_owner_only(&secret_file).expect("protect secret file");

    store
        .store_secret_from_file(sample_grant("file_grant"), &secret_file)
        .expect("store from file");
    let (_, sec) = store.unseal_secret("file_grant").expect("unseal");
    assert_eq!(sec.as_bytes(), b"tok_FromFileSecret");
}

#[test]
fn dpapi_protect_and_unprotect_roundtrip_and_entropy_binding() {
    let sid = current_user_sid_string().expect("current user sid");
    assert!(sid.starts_with("S-1-") || sid.starts_with("uid:"));

    let sealed = dpapi_protect(b"host-sealed-payload", b"entropy-A").expect("protect");
    assert_ne!(sealed.as_slice(), b"host-sealed-payload");

    let plain = dpapi_unprotect(&sealed, b"entropy-A").expect("unprotect");
    assert_eq!(plain.as_bytes(), b"host-sealed-payload");

    // Wrong entropy must fail authentication/unsealing.
    assert!(dpapi_unprotect(&sealed, b"entropy-B").is_err());
}

// =========================================================================
// 2. ChaCha20-Poly1305 v2 AEAD AAD tamper detection
// =========================================================================

#[test]
fn v2_aead_aad_detects_tampered_grant_id() {
    let dir = TempDirGuard::new("tamper-grant-id");
    let store = VaultStore::open(&dir.path).expect("open");
    store
        .store_secret(sample_grant("g1"), b"secret_val")
        .expect("store");

    mutate_vault_json(&dir, |doc| {
        doc["entries"]["g1"]["grant"]["grant_id"] = json!("g_hijacked");
    });
    assert!(matches!(
        store.unseal_secret("g1"),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn v2_aead_aad_detects_tampered_host_pattern() {
    let dir = TempDirGuard::new("tamper-host");
    let store = VaultStore::open(&dir.path).expect("open");
    store
        .store_secret(sample_grant("g1"), b"secret_val")
        .expect("store");

    mutate_vault_json(&dir, |doc| {
        doc["entries"]["g1"]["grant"]["host_pattern"] = json!("attacker.example");
    });
    assert!(matches!(
        store.unseal_secret("g1"),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn v2_aead_aad_detects_tampered_path_prefix() {
    let dir = TempDirGuard::new("tamper-path");
    let store = VaultStore::open(&dir.path).expect("open");
    store
        .store_secret(sample_grant("g1"), b"secret_val")
        .expect("store");

    mutate_vault_json(&dir, |doc| {
        doc["entries"]["g1"]["grant"]["path_prefix"] = json!("/");
    });
    assert!(matches!(
        store.unseal_secret("g1"),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn v2_aead_aad_detects_tampered_methods() {
    let dir = TempDirGuard::new("tamper-methods");
    let store = VaultStore::open(&dir.path).expect("open");
    store
        .store_secret(sample_grant("g1"), b"secret_val")
        .expect("store");

    mutate_vault_json(&dir, |doc| {
        doc["entries"]["g1"]["grant"]["methods"] = json!(["GET", "POST", "DELETE"]);
    });
    assert!(matches!(
        store.unseal_secret("g1"),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn v2_aead_aad_detects_tampered_expiry() {
    let dir = TempDirGuard::new("tamper-expiry");
    let store = VaultStore::open(&dir.path).expect("open");
    store
        .store_secret(sample_grant("g1"), b"secret_val")
        .expect("store");

    mutate_vault_json(&dir, |doc| {
        doc["entries"]["g1"]["grant"]["expires_at_unix"] = Value::Null;
    });
    assert!(matches!(
        store.unseal_secret("g1"),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn v2_aead_aad_detects_tampered_header_name_value_prefix_and_aad_version_downgrade() {
    let dir = TempDirGuard::new("tamper-hdr");
    let store = VaultStore::open(&dir.path).expect("open");
    store
        .store_secret(sample_grant("g1"), b"secret_val")
        .expect("store");

    mutate_vault_json(&dir, |doc| {
        doc["entries"]["g1"]["grant"]["header_name"] = json!("X-Evil-Header");
    });
    assert!(matches!(
        store.unseal_secret("g1"),
        Err(VaultError::Crypto(_))
    ));

    // Re-store fresh and attempt aad_version downgrade from 2 -> 1.
    store
        .store_secret(sample_grant("g2"), b"secret_val_2")
        .expect("store g2");
    mutate_vault_json(&dir, |doc| {
        doc["entries"]["g2"]["aad_version"] = json!(1);
    });
    assert!(matches!(
        store.unseal_secret("g2"),
        Err(VaultError::Crypto(_))
    ));
}

#[test]
fn v2_aead_detects_ciphertext_bit_flip_and_bad_nonce_length() {
    let dir = TempDirGuard::new("tamper-ct");
    let store = VaultStore::open(&dir.path).expect("open");
    store
        .store_secret(sample_grant("g1"), b"secret_val")
        .expect("store");

    mutate_vault_json(&dir, |doc| {
        let ct_b64 = doc["entries"]["g1"]["ciphertext_b64"]
            .as_str()
            .expect("ct string");
        let mut ct = B64.decode(ct_b64).expect("decode ct");
        ct[0] ^= 0x01;
        doc["entries"]["g1"]["ciphertext_b64"] = json!(B64.encode(ct));
    });
    assert!(matches!(
        store.unseal_secret("g1"),
        Err(VaultError::Crypto(_))
    ));

    store
        .store_secret(sample_grant("g2"), b"secret_val_2")
        .expect("store g2");
    mutate_vault_json(&dir, |doc| {
        doc["entries"]["g2"]["nonce_b64"] = json!(B64.encode([1u8, 2, 3]));
    });
    assert!(matches!(
        store.unseal_secret("g2"),
        Err(VaultError::Crypto(_))
    ));
}

// =========================================================================
// 3. SecretGrant metadata persistence (methods / expires_at_unix)
// =========================================================================

#[test]
fn secret_grant_empty_methods_and_no_expiry_roundtrip() {
    let dir = TempDirGuard::new("grant-empty-methods");
    let store = VaultStore::open(&dir.path).expect("open");
    let grant = SecretGrant {
        grant_id: "any_method".into(),
        host_pattern: "*.example.com".into(),
        path_prefix: "/".into(),
        header_name: "X-Api-Key".into(),
        value_prefix: String::new(),
        methods: Vec::new(),
        expires_at_unix: None,
    };
    store
        .store_secret(grant.clone(), b"key_12345")
        .expect("store");
    let (loaded, sec) = store.unseal_secret("any_method").expect("unseal");
    assert!(loaded.methods.is_empty());
    assert!(loaded.expires_at_unix.is_none());
    assert_eq!(loaded, grant);
    assert_eq!(sec.as_bytes(), b"key_12345");
}

#[test]
fn secret_grant_restricted_methods_and_expiry_preserved_after_rotation() {
    let dir = TempDirGuard::new("grant-restricted");
    let store = VaultStore::open(&dir.path).expect("open");
    let grant = SecretGrant {
        grant_id: "strict_grant".into(),
        host_pattern: "api.example.com".into(),
        path_prefix: "/v1".into(),
        header_name: "Authorization".into(),
        value_prefix: "Bearer ".into(),
        methods: vec!["GET".into(), "HEAD".into()],
        expires_at_unix: Some(1_800_000_000),
    };
    store
        .store_secret(grant.clone(), b"secret_strict")
        .expect("store");
    assert_eq!(store.rotate_master_key().expect("rotate"), 1);

    let (loaded, sec) = store.unseal_secret("strict_grant").expect("unseal");
    assert_eq!(loaded, grant);
    assert_eq!(sec.as_bytes(), b"secret_strict");
}

// =========================================================================
// 4. Revocation & scrub cache invalidation
// =========================================================================

#[test]
fn revoke_secret_deletes_entry_and_clears_scrub_cache() {
    let dir = TempDirGuard::new("revoke-cache");
    let store = VaultStore::open(&dir.path).expect("open");
    store
        .store_secret(sample_grant("s1"), b"secret_one_value")
        .expect("store s1");
    store
        .store_secret(sample_grant("s2"), b"secret_two_value")
        .expect("store s2");

    // Populate scrub cache (includes raw secrets + automatically derived encoded variants).
    let cached = store.all_secrets_for_scrubbing().expect("scrub load");
    assert!(cached
        .iter()
        .any(|(gid, sb)| gid == "s1" && sb.as_bytes() == b"secret_one_value"));
    assert!(cached
        .iter()
        .any(|(gid, sb)| gid == "s2" && sb.as_bytes() == b"secret_two_value"));
    let s1_b64 = B64.encode(b"secret_one_value");
    assert!(cached
        .iter()
        .any(|(gid, sb)| gid == "s1" && sb.as_bytes() == s1_b64.as_bytes()));

    // Revoke s1 -> returns true, second revoke returns false.
    assert!(store.revoke_secret("s1").expect("revoke s1"));
    assert!(!store.revoke_secret("s1").expect("revoke s1 again"));
    assert!(matches!(
        store.unseal_secret("s1"),
        Err(VaultError::NotFound(_))
    ));

    // Scrub cache MUST no longer contain s1 (neither raw nor encoded variants).
    let after = store
        .all_secrets_for_scrubbing()
        .expect("scrub after revoke");
    assert!(after.iter().all(|(gid, _)| gid == "s2"));
    assert!(after
        .iter()
        .any(|(gid, sb)| gid == "s2" && sb.as_bytes() == b"secret_two_value"));
}

#[test]
fn clear_scrub_cache_forces_fresh_disk_reload() {
    let dir = TempDirGuard::new("clear-cache");
    let store = VaultStore::open(&dir.path).expect("open");
    store
        .store_secret(sample_grant("s1"), b"secret_cached")
        .expect("store");

    let first = store.all_secrets_for_scrubbing().expect("first load");
    assert!(first
        .iter()
        .any(|(gid, sb)| gid == "s1" && sb.as_bytes() == b"secret_cached"));

    store.clear_scrub_cache();

    // Tamper vault.enc while cache is cleared; next all_secrets_for_scrubbing MUST hit disk and fail!
    mutate_vault_json(&dir, |doc| {
        doc["entries"]["s1"]["grant"]["host_pattern"] = json!("tampered.example");
    });
    assert!(store.all_secrets_for_scrubbing().is_err());
}

// =========================================================================
// 5. Crash-safe master key rotation & journal recovery
// =========================================================================

#[test]
fn rotate_master_key_reencrypts_multiple_entries_with_fresh_nonces() {
    let dir = TempDirGuard::new("rotate-multi");
    let store = VaultStore::open(&dir.path).expect("open");
    for i in 0..5 {
        store
            .store_secret(
                sample_grant(&format!("grant_{i}")),
                format!("secret_payload_{i}").as_bytes(),
            )
            .expect("store entry");
    }

    let before_json: Value =
        serde_json::from_str(&fs::read_to_string(dir.path.join("vault.enc")).expect("read before"))
            .expect("parse before");
    let before_key = fs::read(dir.path.join("vault.key")).expect("read old key");

    let rotated = store.rotate_master_key().expect("rotate");
    assert_eq!(rotated, 5);
    assert!(!dir.path.join(".rotate.pending").exists());

    let after_json: Value =
        serde_json::from_str(&fs::read_to_string(dir.path.join("vault.enc")).expect("read after"))
            .expect("parse after");
    let after_key = fs::read(dir.path.join("vault.key")).expect("read new key");
    assert_ne!(before_key, after_key);

    for i in 0..5 {
        let gid = format!("grant_{i}");
        assert_ne!(
            before_json["entries"][&gid]["nonce_b64"],
            after_json["entries"][&gid]["nonce_b64"]
        );
        let (_, sec) = store.unseal_secret(&gid).expect("unseal after rotate");
        assert_eq!(sec.as_bytes(), format!("secret_payload_{i}").as_bytes());
    }

    // Reopen from disk to confirm persisted new master key decrypts all entries.
    let reopened = VaultStore::open(&dir.path).expect("reopen after rotate");
    for i in 0..5 {
        let gid = format!("grant_{i}");
        let (_, sec) = reopened.unseal_secret(&gid).expect("unseal reopened");
        assert_eq!(sec.as_bytes(), format!("secret_payload_{i}").as_bytes());
    }
}

#[test]
fn rotate_recovery_cleans_corrupt_or_orphaned_pending_journal() {
    let dir = TempDirGuard::new("rotate-corrupt-journal");
    {
        let store = VaultStore::open(&dir.path).expect("open");
        store
            .store_secret(sample_grant("keep"), b"keep_me_safe")
            .expect("store");
    }

    // Case 1: corrupt JSON in `.rotate.pending` is removed without losing existing secrets.
    let pending_path = dir.path.join(".rotate.pending");
    fs::write(&pending_path, b"{corrupt json").expect("write corrupt journal");
    protect_path_owner_only(&pending_path).expect("protect corrupt journal");
    let reopened = VaultStore::open(&dir.path).expect("recover corrupt journal");
    assert!(!pending_path.exists());
    let (_, sec) = reopened.unseal_secret("keep").expect("secret intact");
    assert_eq!(sec.as_bytes(), b"keep_me_safe");

    // Case 2: journal references nonexistent staged files -> cleaned up safely.
    fs::write(
        &pending_path,
        br#"{"staged_key_file":".vault.key.next.missing","staged_db_file":".vault.enc.next.missing"}"#,
    )
    .expect("write orphan journal");
    protect_path_owner_only(&pending_path).expect("protect orphan journal");
    let reopened2 = VaultStore::open(&dir.path).expect("recover orphan journal");
    assert!(!pending_path.exists());
    assert_eq!(
        reopened2
            .unseal_secret("keep")
            .expect("still intact")
            .1
            .as_bytes(),
        b"keep_me_safe"
    );
}

#[test]
fn rotate_recovery_completes_half_committed_staged_db_journal() {
    let dir = TempDirGuard::new("rotate-half");
    {
        let store = VaultStore::open(&dir.path).expect("open");
        store
            .store_secret(sample_grant("k1"), b"before_crash")
            .expect("store");
    }

    // Simulate a crash AFTER vault.key was renamed to the new key, BEFORE vault.enc was renamed.
    let new_mk = [0x42u8; 32];
    let sealed_new = dpapi_protect(&new_mk, b"wardline.vault.master.v1").expect("seal new mk");
    fs::write(dir.path.join("vault.key"), &sealed_new).expect("replace key");

    let grant = SecretGrant {
        grant_id: "k1".into(),
        host_pattern: "api.github.com".into(),
        path_prefix: "/repos".into(),
        header_name: "Authorization".into(),
        value_prefix: "Bearer ".into(),
        methods: Vec::new(),
        expires_at_unix: None,
    };
    let nonce = [0x22u8; 12];
    let mut aad = Vec::from(&b"wardline.vault.entry.v1\0"[..]);
    aad.extend_from_slice(b"k1");
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&new_mk));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: b"after_crash_recovered",
                aad: &aad,
            },
        )
        .expect("encrypt");

    let staged_doc = json!({
        "version": 2,
        "entries": {
            "k1": {
                "grant": grant,
                "nonce_b64": B64.encode(nonce),
                "ciphertext_b64": B64.encode(ct),
                "aad_version": 1
            }
        }
    });
    let staged_db_path = dir.path.join(".vault.enc.next.half");
    fs::write(
        &staged_db_path,
        serde_json::to_vec_pretty(&staged_doc).expect("serialize"),
    )
    .expect("write staged db");
    protect_path_owner_only(&staged_db_path).expect("protect staged db");
    let journal_path = dir.path.join(".rotate.pending");
    fs::write(
        &journal_path,
        br#"{"staged_key_file":".vault.key.next.already_moved","staged_db_file":".vault.enc.next.half"}"#,
    )
    .expect("write journal");
    protect_path_owner_only(&journal_path).expect("protect journal");

    let recovered = VaultStore::open(&dir.path).expect("recover half-committed rotation");
    assert!(!dir.path.join(".rotate.pending").exists());
    assert!(!dir.path.join(".vault.enc.next.half").exists());
    let (_, sec) = recovered.unseal_secret("k1").expect("unseal recovered");
    assert_eq!(sec.as_bytes(), b"after_crash_recovered");
}

// =========================================================================
// 6. StreamingScrubber comprehensive tests
// =========================================================================

#[test]
fn scrubber_single_secret_full_and_empty_inputs() {
    let mut s = StreamingScrubber::new(vec![("tok".into(), b"SECRET_123".to_vec())]);
    assert!(s.push_chunk(b"").is_empty());
    let out = scrub_in_chunks(&mut s, b"hello SECRET_123 world", 64);
    assert_eq!(out, b"hello [WARDLINE_REDACTED:tok] world");
    // Second finish after drain returns empty.
    assert!(s.finish().is_empty());
}

#[test]
fn scrubber_no_secrets_and_empty_secret_entries_passthrough() {
    let mut s = StreamingScrubber::new(vec![("empty".into(), Vec::new())]);
    let out = scrub_in_chunks(&mut s, b"unchanged payload 12345", 4);
    assert_eq!(out, b"unchanged payload 12345");
}

#[test]
fn scrubber_single_secret_one_byte_and_two_byte_streaming_chunks() {
    for chunk_size in [1usize, 2, 3, 5] {
        let mut s = StreamingScrubber::new(vec![("gh".into(), b"ghp_AlphaBeta99".to_vec())]);
        let input = b"start ghp_AlphaBeta99 mid ghp_AlphaBeta99 end";
        let out = scrub_in_chunks(&mut s, input, chunk_size);
        assert_eq!(
            String::from_utf8(out).expect("utf8"),
            "start [WARDLINE_REDACTED:gh] mid [WARDLINE_REDACTED:gh] end",
            "failed at chunk_size={chunk_size}"
        );
    }
}

#[test]
fn scrubber_multiple_distinct_secrets_across_chunk_boundaries() {
    let mut s = StreamingScrubber::new(vec![
        ("aws".into(), b"AKIAIOSFODNN7EXAMPLE".to_vec()),
        ("gh".into(), b"ghp_1234567890abcdef".to_vec()),
        ("short".into(), b"XYZ".to_vec()),
    ]);
    let input = b"a=AKIAIOSFODNN7EXAMPLE&b=ghp_1234567890abcdef&c=XYZ";
    for chunk_size in [1usize, 2, 7] {
        let mut sc = StreamingScrubber::new(vec![
            ("aws".into(), b"AKIAIOSFODNN7EXAMPLE".to_vec()),
            ("gh".into(), b"ghp_1234567890abcdef".to_vec()),
            ("short".into(), b"XYZ".to_vec()),
        ]);
        let out = String::from_utf8(scrub_in_chunks(&mut sc, input, chunk_size)).expect("utf8");
        assert_eq!(
            out,
            "a=[WARDLINE_REDACTED:aws]&b=[WARDLINE_REDACTED:gh]&c=[WARDLINE_REDACTED:short]"
        );
    }
    // Also check from_secret_bytes constructor.
    let _ = s.finish();
    let mut sb = StreamingScrubber::from_secret_bytes(vec![(
        "sb".into(),
        SecretBytes::new(b"TOKEN_SB".to_vec()),
    )]);
    assert_eq!(
        scrub_in_chunks(&mut sb, b"x=TOKEN_SB!", 2),
        b"x=[WARDLINE_REDACTED:sb]!"
    );
}

#[test]
fn scrubber_overlapping_secrets_abcde_and_cdefg_never_leak_tail() {
    for chunk_size in [1usize, 2, 3, 4, 16] {
        let mut s = StreamingScrubber::new(vec![
            ("s1".into(), b"abcde".to_vec()),
            ("s2".into(), b"cdefg".to_vec()),
        ]);
        let out = String::from_utf8(scrub_in_chunks(&mut s, b"pre abcdefg post", chunk_size))
            .expect("utf8");
        assert!(
            !out.contains("abcde"),
            "leaked s1 at chunk={chunk_size}: {out}"
        );
        assert!(
            !out.contains("cdefg"),
            "leaked s2 at chunk={chunk_size}: {out}"
        );
        assert!(
            !out.contains("fg"),
            "leaked tail 'fg' at chunk={chunk_size}: {out}"
        );
        assert!(out.starts_with("pre [WARDLINE_REDACTED:"));
        assert!(out.ends_with("] post"));
    }
}

#[test]
fn scrubber_self_overlapping_secret_aaaa_merges_without_leaking_remainder() {
    for chunk_size in [1usize, 2, 3, 10] {
        let mut s = StreamingScrubber::new(vec![("rep".into(), b"aaaa".to_vec())]);
        // 6 'a's contain self-overlapping matches at 0..4, 1..5, 2..6 -> merged to 0..6!
        let out =
            String::from_utf8(scrub_in_chunks(&mut s, b"x aaaaaa y", chunk_size)).expect("utf8");
        assert_eq!(
            out, "x [WARDLINE_REDACTED:rep] y",
            "self-overlap leaked at chunk_size={chunk_size}"
        );
    }
}

#[test]
fn scrubber_hold_back_tail_only_emitted_on_finish() {
    let mut s = StreamingScrubber::new(vec![("k".into(), b"123456".to_vec())]);
    // 5 bytes is < max_len (hold_back = 5), so push_chunk emits nothing yet.
    let partial = s.push_chunk(b"12345");
    assert!(partial.is_empty());
    // Calling finish() emits the non-matching tail cleanly.
    let tail = s.finish();
    assert_eq!(tail, b"12345");
}

#[test]
fn scrubber_secret_at_very_end_of_stream_redacted_on_finish() {
    let mut s = StreamingScrubber::new(vec![("end".into(), b"TAIL_SECRET".to_vec())]);
    let mut out = Vec::new();
    out.extend_from_slice(&s.push_chunk(b"prefix:"));
    out.extend_from_slice(&s.push_chunk(b"TAIL_"));
    out.extend_from_slice(&s.push_chunk(b"SECRET"));
    out.extend_from_slice(&s.finish());
    assert_eq!(out, b"prefix:[WARDLINE_REDACTED:end]");
}

#[test]
fn scrubber_base64_and_url_encoded_secret_variants_redacted_across_chunks() {
    let raw_secret = b"tok+slash/eq=99";
    let b64_variant = B64.encode(raw_secret).into_bytes();
    let url_variant = b"tok%2Bslash%2Feq%3D99".to_vec();

    let payload = format!(
        "raw=tok+slash/eq=99;b64={};url=tok%2Bslash%2Feq%3D99;done",
        B64.encode(raw_secret)
    );

    for chunk_size in [1usize, 2, 4] {
        let mut s = StreamingScrubber::new(vec![
            ("raw".into(), raw_secret.to_vec()),
            ("b64".into(), b64_variant.clone()),
            ("url".into(), url_variant.clone()),
        ]);
        let out = String::from_utf8(scrub_in_chunks(&mut s, payload.as_bytes(), chunk_size))
            .expect("utf8");
        assert!(!out.contains("tok+slash/eq=99"));
        assert!(!out.contains(&B64.encode(raw_secret)));
        assert!(!out.contains("tok%2Bslash%2Feq%3D99"));
        assert_eq!(
            out,
            "raw=[WARDLINE_REDACTED:raw];b64=[WARDLINE_REDACTED:b64];url=[WARDLINE_REDACTED:url];done"
        );
    }
}

#[test]
fn scrubber_handles_binary_non_utf8_bytes_around_secrets() {
    let mut s = StreamingScrubber::new(vec![("bin".into(), vec![0xDE, 0xAD, 0xBE, 0xEF])]);
    let input = vec![0x00, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0x01];
    let out = scrub_in_chunks(&mut s, &input, 1);
    let mut expected = vec![0x00, 0xFF];
    expected.extend_from_slice(b"[WARDLINE_REDACTED:bin]");
    expected.extend_from_slice(&[0xFE, 0x01]);
    assert_eq!(out, expected);
}

#[test]
fn scrubber_prefix_contained_secret_prefers_longer_match() {
    let mut s = StreamingScrubber::new(vec![
        ("short".into(), b"SECRET".to_vec()),
        ("long".into(), b"SECRET_EXTENDED".to_vec()),
    ]);
    let out = String::from_utf8(scrub_in_chunks(&mut s, b"a SECRET_EXTENDED b", 2)).expect("utf8");
    assert_eq!(out, "a [WARDLINE_REDACTED:long] b");
}

#[test]
fn scrubber_multiple_adjacent_occurrences_with_no_separator() {
    let mut s = StreamingScrubber::new(vec![("k".into(), b"ABCD".to_vec())]);
    let out = String::from_utf8(scrub_in_chunks(&mut s, b"ABCDABCDABCD", 1)).expect("utf8");
    assert_eq!(
        out,
        "[WARDLINE_REDACTED:k][WARDLINE_REDACTED:k][WARDLINE_REDACTED:k]"
    );
}

// =========================================================================
// 7. Session 3 Hardening Regressions (S3B-H2, H3, H4, M4, L3, L4)
// =========================================================================

#[test]
fn s3b_h2_concurrent_store_and_rotate_never_deadlocks() {
    use std::sync::Arc;
    use std::thread;

    let dir = TempDirGuard::new("s3b-h2-deadlock");
    let store = Arc::new(VaultStore::open(&dir.path).expect("open vault"));
    store
        .store_secret(sample_grant("seed"), b"seed_secret_value_00")
        .expect("store seed");

    let s_writer = Arc::clone(&store);
    let writer = thread::spawn(move || {
        for i in 0..12 {
            s_writer
                .store_secret(
                    sample_grant(&format!("k_{i}")),
                    format!("concurrent_secret_val_{i:02}").as_bytes(),
                )
                .expect("concurrent store_secret");
        }
    });

    let s_rotator = Arc::clone(&store);
    let rotator = thread::spawn(move || {
        for _ in 0..6 {
            let _ = s_rotator
                .rotate_master_key()
                .expect("concurrent rotate_master_key");
        }
    });

    writer.join().expect("writer thread completed");
    rotator.join().expect("rotator thread completed");

    for i in 0..12 {
        let (_, sec) = store
            .unseal_secret(&format!("k_{i}"))
            .expect("unseal after concurrent store/rotate");
        assert_eq!(
            sec.as_bytes(),
            format!("concurrent_secret_val_{i:02}").as_bytes()
        );
    }
}

#[test]
fn s3b_h3_live_vault_instance_reloads_master_key_after_external_rotation() {
    let dir = TempDirGuard::new("s3b-h3-live-reload");
    let daemon_vault = VaultStore::open(&dir.path).expect("open daemon vault");
    let cli_vault = VaultStore::open(&dir.path).expect("open cli vault");

    daemon_vault
        .store_secret(sample_grant("live_tok"), b"live_secret_before_rotate")
        .expect("daemon store");
    let pre = daemon_vault
        .all_secrets_for_scrubbing()
        .expect("daemon scrub pre");
    assert!(pre
        .iter()
        .any(|(gid, sb)| gid == "live_tok" && sb.as_bytes() == b"live_secret_before_rotate"));

    // Simulate separate CLI process rotating the master key while daemon stays open.
    assert_eq!(cli_vault.rotate_master_key().expect("cli rotate"), 1);

    // Live daemon MUST reload master_key seamlessly for unseal, scrub, and store.
    let (_, unsealed) = daemon_vault
        .unseal_secret("live_tok")
        .expect("daemon unseal after external rotate");
    assert_eq!(unsealed.as_bytes(), b"live_secret_before_rotate");

    let post = daemon_vault
        .all_secrets_for_scrubbing()
        .expect("daemon scrub post");
    assert!(post
        .iter()
        .any(|(gid, sb)| gid == "live_tok" && sb.as_bytes() == b"live_secret_before_rotate"));

    daemon_vault
        .store_secret(sample_grant("after_rot"), b"stored_with_reloaded_key")
        .expect("daemon store after external rotate");
    let (_, cli_read) = cli_vault
        .unseal_secret("after_rot")
        .expect("cli reads daemon write");
    assert_eq!(cli_read.as_bytes(), b"stored_with_reloaded_key");
}

#[test]
fn s3b_h4_rejects_forged_rotation_journal_traversal_and_bad_prefixes() {
    let parent = TempDirGuard::new("s3b-h4-journal");
    let vault_dir = parent.path.join("vault");
    let victim = parent.path.join("victim.txt");
    fs::write(&victim, b"do_not_touch_me").expect("write victim");

    {
        let store = VaultStore::open(&vault_dir).expect("open vault");
        store
            .store_secret(sample_grant("safe"), b"vault_safe_secret")
            .expect("store");
    }

    let pending = vault_dir.join(".rotate.pending");
    let forged_journals = [
        r#"{"staged_key_file":"../victim.txt","staged_db_file":".vault.enc.next.ok"}"#,
        r#"{"staged_key_file":".vault.key.next.ok","staged_db_file":"../victim.txt"}"#,
        r#"{"staged_key_file":".vault.key.next.ok/sub","staged_db_file":".vault.enc.next.ok"}"#,
        r#"{"staged_key_file":".vault.key.next.ok:ads","staged_db_file":".vault.enc.next.ok"}"#,
        r#"{"staged_key_file":".missing.key","staged_db_file":".missing.enc"}"#,
    ];

    for payload in forged_journals {
        fs::write(&pending, payload).expect("write forged journal");
        protect_path_owner_only(&pending).expect("protect forged journal");
        let err = VaultStore::open(&vault_dir).unwrap_err();
        assert!(
            matches!(err, VaultError::Crypto(_)),
            "forged journal `{payload}` was not rejected: {err:?}"
        );
        assert_eq!(
            fs::read(&victim).expect("victim intact"),
            b"do_not_touch_me"
        );
    }

    let _ = fs::remove_file(&pending);
    let reopened = VaultStore::open(&vault_dir).expect("reopen after clearing forged journal");
    assert_eq!(
        reopened.unseal_secret("safe").expect("unseal").1.as_bytes(),
        b"vault_safe_secret"
    );
}

#[test]
fn s3b_m4_blake3_scrub_cache_invalidates_on_same_length_same_tick_update() {
    let dir = TempDirGuard::new("s3b-m4-cache");
    let reader_vault = VaultStore::open(&dir.path).expect("open reader vault");
    let writer_vault = VaultStore::open(&dir.path).expect("open writer vault");

    let secret_v1 = ["tok_", "same_", "length_", "AAA1"].concat();
    let secret_v2 = ["tok_", "same_", "length_", "BBB2"].concat();
    assert_eq!(secret_v1.len(), secret_v2.len());

    writer_vault
        .store_secret(sample_grant("rot_tok"), secret_v1.as_bytes())
        .expect("store v1");
    let first = reader_vault
        .all_secrets_for_scrubbing()
        .expect("populate scrub cache");
    assert!(first
        .iter()
        .any(|(gid, sb)| gid == "rot_tok" && sb.as_bytes() == secret_v1.as_bytes()));

    // Overwrite with an exact same-length secret in the same filesystem mtime tick via another
    // VaultStore handle (so reader_vault's cache was NOT cleared directly).
    writer_vault
        .store_secret(sample_grant("rot_tok"), secret_v2.as_bytes())
        .expect("store v2");

    let second = reader_vault
        .all_secrets_for_scrubbing()
        .expect("reload scrub cache via blake3 change");
    assert!(second
        .iter()
        .any(|(gid, sb)| gid == "rot_tok" && sb.as_bytes() == secret_v2.as_bytes()));
    assert!(!second
        .iter()
        .any(|(_, sb)| sb.as_bytes() == secret_v1.as_bytes()));
}

#[test]
fn s3b_l3_store_secret_from_file_enforces_size_cap_and_rejects_symlinks() {
    let dir = TempDirGuard::new("s3b-l3-from-file");
    let store = VaultStore::open(&dir.path).expect("open vault");

    let oversized = dir.path.join("huge_secret.txt");
    fs::write(&oversized, vec![b'X'; 1024 * 1024 + 16]).expect("write oversized secret");
    protect_path_owner_only(&oversized).expect("protect oversized secret");
    let err = store
        .store_secret_from_file(sample_grant("too_big"), &oversized)
        .unwrap_err();
    assert!(
        matches!(err, VaultError::Crypto(ref m) if m.contains("exceeds maximum size")),
        "expected size cap error, got {err:?}"
    );

    let real = dir.path.join("real_secret.txt");
    fs::write(&real, b"valid_file_secret_99").expect("write real secret");
    protect_path_owner_only(&real).expect("protect real secret");
    let link = dir.path.join("link_secret.txt");
    #[cfg(unix)]
    let link_created = std::os::unix::fs::symlink(&real, &link).is_ok();
    #[cfg(windows)]
    let link_created = std::os::windows::fs::symlink_file(&real, &link).is_ok();
    if link_created {
        assert!(
            store
                .store_secret_from_file(sample_grant("sym_tok"), &link)
                .is_err(),
            "symlink secret file must be rejected"
        );
    }
}

#[test]
fn s3b_l4_all_secrets_for_scrubbing_auto_redacts_base64_and_url_encoded_leaks() {
    use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

    let dir = TempDirGuard::new("s3b-l4-variants");
    let store = VaultStore::open(&dir.path).expect("open vault");
    let raw = b">?~???+a/b=c!";
    store
        .store_secret(sample_grant("enc_tok"), raw)
        .expect("store secret");

    let pairs = store
        .all_secrets_for_scrubbing()
        .expect("load expanded scrub pairs");
    let mut scrubber = StreamingScrubber::from_secret_bytes(pairs);

    let std_pad = B64.encode(raw);
    let std_nopad = STANDARD_NO_PAD.encode(raw);
    let url_pad = URL_SAFE.encode(raw);
    let url_nopad = URL_SAFE_NO_PAD.encode(raw);
    let pct_upper = "%3E%3F~%3F%3F%3F%2Ba%2Fb%3Dc%21";
    let pct_lower = "%3e%3f~%3f%3f%3f%2ba%2fb%3dc%21";

    let leak_stream = format!(
        "r={}|sp={std_pad}|sn={std_nopad}|up={url_pad}|un={url_nopad}|pu={pct_upper}|pl={pct_lower}",
        String::from_utf8_lossy(raw)
    );
    let out =
        String::from_utf8(scrub_in_chunks(&mut scrubber, leak_stream.as_bytes(), 3)).expect("utf8");
    assert_eq!(
        out,
        "r=[WARDLINE_REDACTED:enc_tok]|sp=[WARDLINE_REDACTED:enc_tok]|sn=[WARDLINE_REDACTED:enc_tok]|up=[WARDLINE_REDACTED:enc_tok]|un=[WARDLINE_REDACTED:enc_tok]|pu=[WARDLINE_REDACTED:enc_tok]|pl=[WARDLINE_REDACTED:enc_tok]"
    );
}
