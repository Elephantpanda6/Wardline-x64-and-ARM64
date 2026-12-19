#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_cert::{
    compute_policy_blake3_hex, sign_policy_bytes, verify_cert_chain_with_revocations,
    verify_policy_bytes, verify_request_proof, CertAuthority, CertProof, RevocationList,
    SignedPolicyEnvelope, WardCertChain,
};
use wardline_core::{CapabilityScope, IsolationLevel};

fuzz_target!(|data: &[u8]| {
    let ca = CertAuthority::from_seed([0x44u8; 32]);
    let ca_pk = ca.public_key_bytes();
    let other_pk = [0x55u8; 32];
    let now_unix: u64 = 1_750_000_100;

    // 1. Fuzz JSON WardCertChain deserialization + verification.
    if let Ok(chain) = serde_json::from_slice::<WardCertChain>(data) {
        let _ = verify_cert_chain_with_revocations(&ca_pk, &chain, None, None, now_unix);
    }

    // 2. Fuzz JSON SignedPolicyEnvelope deserialization + verification.
    if let Ok(env) = serde_json::from_slice::<SignedPolicyEnvelope>(data) {
        let _ = verify_policy_bytes(b"version = 1\n", None, &env, &ca_pk, now_unix);
        let _ = verify_policy_bytes(data, Some(data), &env, &ca_pk, now_unix);
    }

    // 3. Structure-aware sign -> JSON roundtrip -> verify -> tamper fail-closed checks.
    if !data.is_empty() {
        let split = data.len() / 2;
        let (policy_bytes, cedar_opt) = if split > 0 && (data[0] & 1) != 0 {
            (&data[..split], Some(&data[split..]))
        } else {
            (data, None)
        };
        let env = sign_policy_bytes(
            policy_bytes,
            cedar_opt,
            [0x44u8; 32],
            "secops/release",
            1_750_000_000,
            Some(1_750_003_600),
        )
        .expect("sign_policy_bytes must succeed on non-empty policy_bytes");

        let json_bytes = serde_json::to_vec(&env).expect("serialize SignedPolicyEnvelope");
        let decoded_env: SignedPolicyEnvelope =
            serde_json::from_slice(&json_bytes).expect("deserialize SignedPolicyEnvelope");
        assert_eq!(decoded_env, env);

        let verified = verify_policy_bytes(policy_bytes, cedar_opt, &decoded_env, &ca_pk, now_unix)
            .expect("freshly signed policy envelope must verify");
        assert_eq!(
            verified.policy_blake3_hex,
            compute_policy_blake3_hex(policy_bytes)
        );

        // Tampered policy bytes must fail verification.
        let mut tampered = policy_bytes.to_vec();
        tampered[0] ^= 0x01;
        assert!(verify_policy_bytes(&tampered, cedar_opt, &decoded_env, &ca_pk, now_unix).is_err());

        // Wrong pinned public key must fail verification.
        assert!(
            verify_policy_bytes(policy_bytes, cedar_opt, &decoded_env, &other_pk, now_unix)
                .is_err()
        );

        // Expired timestamp must fail verification.
        assert!(
            verify_policy_bytes(policy_bytes, cedar_opt, &decoded_env, &ca_pk, 1_750_003_600,)
                .is_err()
        );
    }

    // 4. Fuzz CertProof JSON + holder Proof-of-Possession verification + RevocationList JSON.
    let holder = CertAuthority::from_seed([0x66u8; 32]);
    let chain = ca
        .issue_root(
            "org/team/worker",
            holder.public_key_bytes(),
            1_750_000_000,
            1_750_003_600,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::FsRead {
                root: ".".to_string(),
            }],
        )
        .expect("issue deterministic test root chain");
    let leaf_id = chain.nodes[0].claim.cert_id;

    let mut digest = [0x33u8; 32];
    for (slot, &b) in digest.iter_mut().zip(data.iter()) {
        *slot ^= b;
    }

    if let Ok(fuzz_proof) = serde_json::from_slice::<CertProof>(data) {
        let _ = verify_request_proof(
            &holder.public_key_bytes(),
            leaf_id,
            &digest,
            &fuzz_proof,
            now_unix,
            300,
        );
    }

    let valid_proof = holder.sign_request_proof(leaf_id, &digest, now_unix);
    verify_request_proof(
        &holder.public_key_bytes(),
        leaf_id,
        &digest,
        &valid_proof,
        now_unix + 5,
        300,
    )
    .expect("freshly signed CertProof must verify");

    let mut bad_digest = digest;
    bad_digest[0] ^= 0x80;
    assert!(verify_request_proof(
        &holder.public_key_bytes(),
        leaf_id,
        &bad_digest,
        &valid_proof,
        now_unix + 5,
        300,
    )
    .is_err());
    assert!(verify_request_proof(
        &holder.public_key_bytes(),
        leaf_id,
        &digest,
        &valid_proof,
        now_unix + 301,
        300,
    )
    .is_err());

    if let Ok(rev_list) = serde_json::from_slice::<RevocationList>(data) {
        let _ = rev_list.is_revoked(leaf_id);
        let _ = rev_list.is_subject_revoked("org/team/worker");
        let _ = verify_cert_chain_with_revocations(&ca_pk, &chain, None, Some(&rev_list), now_unix);
    }
});
