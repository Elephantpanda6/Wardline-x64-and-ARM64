#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_cert::cert::validate_subject;
use wardline_cert::{
    chain_budget_constraints, subject_matches_prefix, verify_cert_chain_with_revocations,
    CertAuthority, RevocationList, WardCertChain,
};
use wardline_core::{CapabilityScope, IsolationLevel, TargetArch};

fn pick_isolation(b: u8) -> IsolationLevel {
    match b % 5 {
        0 => IsolationLevel::Unisolated,
        1 => IsolationLevel::L0,
        2 => IsolationLevel::L1,
        3 => IsolationLevel::L1_5,
        _ => IsolationLevel::L2,
    }
}

fn pick_arch(b: u8) -> Option<TargetArch> {
    match b % 3 {
        0 => None,
        1 => Some(TargetArch::X64),
        _ => Some(TargetArch::Arm64),
    }
}

fuzz_target!(|data: &[u8]| {
    // 1. Raw CBOR WardCertChain decoding and verification.
    if let Ok(chain) = ciborium::from_reader::<WardCertChain, _>(data) {
        let root_pk = [0x11u8; 32];
        let _ = verify_cert_chain_with_revocations(&root_pk, &chain, None, None, 1_750_000_000);
        let _ = chain_budget_constraints(&chain);
    }

    // 2. Fuzz validate_subject, subject_matches_prefix, and RevocationList prefix logic.
    if let Ok(raw_str) = std::str::from_utf8(data) {
        if validate_subject(raw_str).is_ok() {
            assert!(!raw_str.is_empty() && raw_str.len() <= 128);
            assert!(!raw_str.starts_with('/') && !raw_str.ends_with('/'));
            assert!(
                subject_matches_prefix(raw_str, raw_str),
                "valid subject must match itself as prefix"
            );
        }

        let (subj, prefix) = match raw_str.split_once('\0') {
            Some(pair) => pair,
            None => {
                let mut mid = raw_str.len() / 2;
                while mid > 0 && !raw_str.is_char_boundary(mid) {
                    mid -= 1;
                }
                raw_str.split_at(mid)
            }
        };
        let _ = validate_subject(subj);
        let _ = validate_subject(prefix);
        let _ = subject_matches_prefix(subj, prefix);

        let mut rev = RevocationList::default();
        rev.add_prefix(prefix);
        let _ = rev.is_subject_revoked(subj);
    }

    // 3. Structure-aware deterministic signed chain issuance, CBOR roundtrip, delegation, and revocation.
    let root_ca = CertAuthority::from_seed([0xA1u8; 32]);
    let worker_ca = CertAuthority::from_seed([0xB2u8; 32]);
    let leaf_ca = CertAuthority::from_seed([0xC3u8; 32]);

    let b0 = data.first().copied().unwrap_or(0);
    let b1 = data.get(1).copied().unwrap_or(1);
    let b2 = data.get(2).copied().unwrap_or(2);
    let b3 = data.get(3).copied().unwrap_or(3);

    let root_subject = std::str::from_utf8(data.get(4..20).unwrap_or(b"org/team"))
        .ok()
        .filter(|s| validate_subject(s).is_ok())
        .unwrap_or("org/team");
    let child_subject = std::str::from_utf8(data.get(20..36).unwrap_or(b"org/team/worker"))
        .ok()
        .filter(|s| validate_subject(s).is_ok())
        .unwrap_or("org/team/worker");

    let issued: u64 = 1_750_000_000;
    let expires: u64 = issued + 1000 + u64::from(b0) * 10;
    let now: u64 = issued + u64::from(b1) * 8;
    let root_iso = pick_isolation(b0);
    let child_iso = pick_isolation(b1);
    let root_arch = pick_arch(b2);
    let child_arch = pick_arch(b3);

    let parsed_scope = std::str::from_utf8(data.get(36..).unwrap_or(b""))
        .ok()
        .and_then(|s| s.parse::<CapabilityScope>().ok());
    let root_scopes = match parsed_scope.clone() {
        Some(sc) => vec![sc],
        None => vec![
            CapabilityScope::FsRead {
                root: "/workspace".to_string(),
            },
            CapabilityScope::Net {
                host_pattern: "*.github.com".to_string(),
                path_prefix: "/repos".to_string(),
                methods: Vec::new(),
            },
        ],
    };

    if let Ok(root_chain) = root_ca.issue_root_with_budget(
        root_subject,
        worker_ca.public_key_bytes(),
        issued,
        expires,
        root_iso,
        root_arch,
        2,
        Some(10_000),
        root_scopes,
    ) {
        let mut cbor_buf = Vec::new();
        ciborium::into_writer(&root_chain, &mut cbor_buf).expect("CBOR encode chain");
        let decoded: WardCertChain =
            ciborium::from_reader(cbor_buf.as_slice()).expect("CBOR decode chain");
        assert_eq!(decoded, root_chain);

        let verified = verify_cert_chain_with_revocations(
            &root_ca.public_key_bytes(),
            &decoded,
            None,
            None,
            now,
        );
        if now >= issued && now <= expires {
            assert!(
                verified.is_ok(),
                "valid freshly signed root chain must verify"
            );
        }

        // Revoking the root cert ID must always fail closed.
        let mut rl = RevocationList::default();
        rl.add(root_chain.nodes[0].claim.cert_id);
        assert!(verify_cert_chain_with_revocations(
            &root_ca.public_key_bytes(),
            &decoded,
            None,
            Some(&rl),
            issued + 1,
        )
        .is_err());

        // Revoking the subject prefix must also fail closed.
        let mut prefix_rl = RevocationList::default();
        prefix_rl.add_prefix(root_subject);
        assert!(verify_cert_chain_with_revocations(
            &root_ca.public_key_bytes(),
            &decoded,
            None,
            Some(&prefix_rl),
            issued + 1,
        )
        .is_err());

        // Exercise monotonic attenuation checks on child delegation with fuzzed parameters.
        let child_exp = issued + 500 + u64::from(b2) * 10;
        let child_budget = Some(u64::from(b3) * 100);
        let child_scopes = match parsed_scope {
            Some(sc) => vec![sc],
            None => vec![CapabilityScope::FsRead {
                root: "/workspace/sub".to_string(),
            }],
        };
        if let Ok(child_chain) = worker_ca.delegate_with_budget(
            &root_chain,
            child_subject,
            leaf_ca.public_key_bytes(),
            issued + 1,
            child_exp,
            child_iso,
            child_arch,
            child_budget,
            child_scopes,
        ) {
            let _ = verify_cert_chain_with_revocations(
                &root_ca.public_key_bytes(),
                &child_chain,
                None,
                None,
                issued + 2,
            );
            let _ = chain_budget_constraints(&child_chain);
        }
    }
});
