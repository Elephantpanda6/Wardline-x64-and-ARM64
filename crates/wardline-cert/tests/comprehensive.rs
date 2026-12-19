#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signer, SigningKey};
use uuid::Uuid;
use wardline_cert::{
    chain_budget_constraints, subject_matches_prefix, verify_cert_chain,
    verify_cert_chain_with_revocations, verify_request_proof, CapabilityClaim, CertAuthority,
    CertError, CertProof, CrlStore, PrefixRevocationEntry, RevocationList, WardCertChain,
    WardCertNode, MAX_CHAIN_DEPTH, MAX_SCOPES_PER_CERT, MAX_SCOPE_STR_BYTES,
};
use wardline_core::capability::{CapabilityScope, NetMethod};
use wardline_core::{IsolationLevel, TargetArch};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-cert-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp cert dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn default_scopes() -> Vec<CapabilityScope> {
    vec![
        CapabilityScope::FsRead {
            root: r"C:\work\repo".into(),
        },
        CapabilityScope::FsWrite {
            root: r"C:\work\repo\out".into(),
        },
        CapabilityScope::FsDelete {
            root: r"C:\work\repo\tmp".into(),
        },
        CapabilityScope::Exec { binary: "*".into() },
        CapabilityScope::Net {
            host_pattern: "*.github.com".into(),
            path_prefix: "/repos".into(),
            methods: vec![NetMethod::Get, NetMethod::Post],
        },
        CapabilityScope::VaultGrant {
            grant_id: "gh_ro".into(),
        },
    ]
}

// =========================================================================
// 1. Root issue, multi-hop delegation & verification
// =========================================================================

#[test]
fn issue_root_and_verify_single_hop_chain() {
    let root = CertAuthority::from_seed([0x11; 32]);
    let worker = CertAuthority::from_seed([0x22; 32]);

    let chain = root
        .issue_root(
            "worker-1",
            worker.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            Some(TargetArch::X64),
            3,
            default_scopes(),
        )
        .expect("issue root");

    let leaf = verify_cert_chain(&root.public_key_bytes(), &chain, None, 1500).expect("verify ok");
    assert_eq!(leaf.subject, "worker-1");
    assert_eq!(leaf.min_isolation, IsolationLevel::L1);
    assert_eq!(leaf.arch_constraint, Some(TargetArch::X64));
    assert!(leaf.parent_id.is_none());
    assert!(leaf.lineage.is_empty());
}

#[test]
fn multi_hop_delegation_attenuates_scopes_isolation_and_budget() {
    let root = CertAuthority::generate();
    let hop1 = CertAuthority::generate();
    let hop2 = CertAuthority::generate();
    let leaf_holder = CertAuthority::generate();

    let c0 = root
        .issue_root_with_budget(
            "orch",
            hop1.public_key_bytes(),
            1000,
            5000,
            IsolationLevel::L1,
            None,
            4,
            Some(10_000),
            default_scopes(),
        )
        .expect("root");

    let c1 = hop1
        .delegate_with_budget(
            &c0,
            "sub-agent",
            hop2.public_key_bytes(),
            1100,
            4000,
            IsolationLevel::L1_5,
            Some(TargetArch::X64),
            Some(5_000),
            vec![
                CapabilityScope::FsRead {
                    root: r"C:\work\repo\src".into(),
                },
                CapabilityScope::Net {
                    host_pattern: "api.github.com".into(),
                    path_prefix: "/repos/acme".into(),
                    methods: vec![NetMethod::Get],
                },
                CapabilityScope::Exec {
                    binary: "cargo.exe".into(),
                },
            ],
        )
        .expect("hop 1");

    let c2 = hop2
        .delegate_with_budget(
            &c1,
            "leaf-task",
            leaf_holder.public_key_bytes(),
            1200,
            3000,
            IsolationLevel::L2,
            Some(TargetArch::X64),
            Some(2_000),
            vec![
                CapabilityScope::FsRead {
                    root: r"C:\work\repo\src\core".into(),
                },
                CapabilityScope::Exec {
                    binary: "cargo".into(),
                },
            ],
        )
        .expect("hop 2");

    let verified =
        verify_cert_chain(&root.public_key_bytes(), &c2, None, 2000).expect("valid 3-hop");
    assert_eq!(verified.subject, "leaf-task");
    assert_eq!(verified.min_isolation, IsolationLevel::L2);
    assert_eq!(verified.budget_bytes, Some(2_000));
    assert_eq!(verified.delegation_depth_remaining, 2);
    assert_eq!(verified.lineage.len(), 2);
    assert_eq!(verified.lineage[0], c0.nodes[0].claim.cert_id);
    assert_eq!(verified.lineage[1], c1.nodes[1].claim.cert_id);
}

#[test]
fn verify_rejects_empty_chain() {
    let root = CertAuthority::generate();
    let empty = WardCertChain { nodes: Vec::new() };
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &empty, None, 1500),
        Err(CertError::EmptyChain)
    ));
}

#[test]
fn issue_root_rejects_non_positive_validity_window() {
    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    assert!(matches!(
        root.issue_root(
            "bad-window",
            holder.public_key_bytes(),
            2000,
            2000,
            IsolationLevel::L1,
            None,
            1,
            vec![]
        ),
        Err(CertError::AttenuationViolation(_))
    ));
    assert!(matches!(
        root.issue_root_with_budget(
            "inverted-window",
            holder.public_key_bytes(),
            3000,
            2000,
            IsolationLevel::L1,
            None,
            1,
            Some(100),
            vec![]
        ),
        Err(CertError::AttenuationViolation(_))
    ));
}

// =========================================================================
// 2. Cryptographic signature & tamper detection
// =========================================================================

#[test]
fn verify_rejects_wrong_root_pubkey() {
    let root = CertAuthority::generate();
    let impostor = CertAuthority::generate();
    let holder = CertAuthority::generate();

    let chain = root
        .issue_root(
            "subj",
            holder.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            1,
            vec![],
        )
        .expect("issue");

    assert!(matches!(
        verify_cert_chain(&impostor.public_key_bytes(), &chain, None, 1500),
        Err(CertError::InvalidSignature)
    ));
}

#[test]
fn verify_rejects_tampered_claim_field_and_flipped_signature_byte() {
    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let chain = root
        .issue_root(
            "subj",
            holder.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            default_scopes(),
        )
        .expect("issue");

    let mut tampered_claim = chain.clone();
    tampered_claim.nodes[0].claim.subject = "evil".into();
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &tampered_claim, None, 1500),
        Err(CertError::InvalidSignature)
    ));

    let mut tampered_sig = chain.clone();
    tampered_sig.nodes[0].signature[0] ^= 0x01;
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &tampered_sig, None, 1500),
        Err(CertError::InvalidSignature)
    ));

    let mut truncated_sig = chain;
    truncated_sig.nodes[0].signature.truncate(32);
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &truncated_sig, None, 1500),
        Err(CertError::InvalidSignature)
    ));
}

#[test]
fn verify_rejects_non_canonical_ed25519_signature_via_verify_strict() {
    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let mut chain = root
        .issue_root(
            "strict-sig",
            holder.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            1,
            vec![],
        )
        .expect("issue");

    // Set S component to all 0xFF (non-canonical >= L), guaranteed rejected by verify_strict.
    for b in &mut chain.nodes[0].signature[32..64] {
        *b = 0xFF;
    }
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &chain, None, 1500),
        Err(CertError::InvalidSignature)
    ));
}

#[test]
fn delegate_rejects_wrong_holder_signing_key() {
    let root = CertAuthority::generate();
    let real_holder = CertAuthority::generate();
    let attacker = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    let parent = root
        .issue_root(
            "p",
            real_holder.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            vec![],
        )
        .expect("root");

    assert!(matches!(
        attacker.delegate(
            &parent,
            "forged",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![]
        ),
        Err(CertError::InvalidSignature)
    ));
}

// =========================================================================
// 3. Time bounds, depth limits & monotonic attenuation checks
// =========================================================================

#[test]
fn verify_enforces_not_yet_valid_and_expired_boundaries() {
    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    let chain = root
        .issue_root(
            "timed",
            holder.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            1,
            vec![],
        )
        .expect("root");

    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &chain, None, 999),
        Err(CertError::NotYetValid {
            not_before: 1000,
            now: 999
        })
    ));
    assert!(verify_cert_chain(&root.public_key_bytes(), &chain, None, 1000).is_ok());
    assert!(verify_cert_chain(&root.public_key_bytes(), &chain, None, 2000).is_ok());
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &chain, None, 2001),
        Err(CertError::Expired {
            expired_at: 2000,
            now: 2001
        })
    ));
}

#[test]
fn delegate_rejects_zero_remaining_depth_and_max_chain_depth() {
    let root = CertAuthority::generate();
    let h1 = CertAuthority::generate();
    let h2 = CertAuthority::generate();

    let zero_depth = root
        .issue_root(
            "leaf-only",
            h1.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            0,
            vec![],
        )
        .expect("root depth 0");

    assert!(matches!(
        h1.delegate(
            &zero_depth,
            "illegal-child",
            h2.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![]
        ),
        Err(CertError::AttenuationViolation(_))
    ));

    // Build up to MAX_CHAIN_DEPTH nodes, then confirm one more fails.
    let mut keys: Vec<CertAuthority> = (0..=MAX_CHAIN_DEPTH + 1)
        .map(|_| CertAuthority::generate())
        .collect();
    let mut chain = keys[0]
        .issue_root(
            "n0",
            keys[1].public_key_bytes(),
            1000,
            9000,
            IsolationLevel::L1,
            None,
            20,
            vec![],
        )
        .expect("root");
    for depth in 1..MAX_CHAIN_DEPTH {
        chain = keys[depth]
            .delegate(
                &chain,
                format!("n{depth}"),
                keys[depth + 1].public_key_bytes(),
                1000 + depth as u64,
                8000,
                IsolationLevel::L1,
                None,
                vec![],
            )
            .expect("within MAX_CHAIN_DEPTH");
    }
    assert_eq!(chain.nodes.len(), MAX_CHAIN_DEPTH);
    assert!(verify_cert_chain(&keys[0].public_key_bytes(), &chain, None, 1500).is_ok());

    let extra_holder = keys.pop().expect("extra key");
    let last_signer = keys.last().expect("last signer");
    assert!(matches!(
        last_signer.delegate(
            &chain,
            "too-deep",
            extra_holder.public_key_bytes(),
            1500,
            2000,
            IsolationLevel::L1,
            None,
            vec![]
        ),
        Err(CertError::AttenuationViolation(_))
    ));
}

#[test]
fn delegate_rejects_isolation_downgrade() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    let parent = root
        .issue_root(
            "strict",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L2,
            None,
            2,
            vec![],
        )
        .expect("root L2");

    for weaker in [
        IsolationLevel::L1_5,
        IsolationLevel::L1,
        IsolationLevel::L0,
        IsolationLevel::Unisolated,
    ] {
        assert!(matches!(
            w.delegate(
                &parent,
                "downgrade",
                leaf.public_key_bytes(),
                1100,
                1500,
                weaker,
                None,
                vec![]
            ),
            Err(CertError::AttenuationViolation(_))
        ));
    }
}

#[test]
fn delegate_rejects_budget_bytes_escalation_or_removal() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    let parent = root
        .issue_root_with_budget(
            "capped",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            Some(1024),
            vec![],
        )
        .expect("root capped");

    // Higher cap rejected.
    assert!(matches!(
        w.delegate_with_budget(
            &parent,
            "more-bytes",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            Some(2048),
            vec![]
        ),
        Err(CertError::AttenuationViolation(_))
    ));
    // Removing cap (None) rejected.
    assert!(matches!(
        w.delegate_with_budget(
            &parent,
            "unbounded",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            None,
            vec![]
        ),
        Err(CertError::AttenuationViolation(_))
    ));
    // Equal or smaller cap accepted.
    assert!(w
        .delegate_with_budget(
            &parent,
            "tighter",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            Some(512),
            vec![]
        )
        .is_ok());
}

#[test]
fn delegate_rejects_arch_constraint_widening_or_switching() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    let parent = root
        .issue_root(
            "arm-only",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            Some(TargetArch::Arm64),
            2,
            vec![],
        )
        .expect("root");

    // Widening to None fails.
    assert!(matches!(
        w.delegate(
            &parent,
            "widen-none",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![]
        ),
        Err(CertError::AttenuationViolation(_))
    ));
    // Switching Arm64 -> X64 fails.
    assert!(matches!(
        w.delegate(
            &parent,
            "switch-x64",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            Some(TargetArch::X64),
            vec![]
        ),
        Err(CertError::AttenuationViolation(_))
    ));
}

#[test]
fn delegate_rejects_net_methods_widening_and_empty_wildcard_escalation() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    let parent = root
        .issue_root(
            "net-get",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Net {
                host_pattern: "api.github.com".into(),
                path_prefix: "/repos".into(),
                methods: vec![NetMethod::Get],
            }],
        )
        .expect("root");

    // Adding POST fails.
    assert!(matches!(
        w.delegate(
            &parent,
            "add-post",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: "api.github.com".into(),
                path_prefix: "/repos".into(),
                methods: vec![NetMethod::Get, NetMethod::Post],
            }]
        ),
        Err(CertError::AttenuationViolation(_))
    ));

    // Trying to widen to empty (all methods) fails!
    assert!(matches!(
        w.delegate(
            &parent,
            "widen-empty",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: "api.github.com".into(),
                path_prefix: "/repos".into(),
                methods: vec![],
            }]
        ),
        Err(CertError::AttenuationViolation(_))
    ));
}

#[test]
fn delegate_rejects_fs_read_and_fs_write_scope_widening_but_allows_rw_to_ro_attenuation() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    let parent = root
        .issue_root(
            "fs-parent",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            vec![
                CapabilityScope::FsRead {
                    root: r"C:\work\repo\src".into(),
                },
                CapabilityScope::FsWrite {
                    root: r"C:\work\repo\out".into(),
                },
            ],
        )
        .expect("root");

    // Widening FsRead to parent directory fails.
    assert!(matches!(
        w.delegate(
            &parent,
            "widen-read",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsRead {
                root: r"C:\work\repo".into(),
            }]
        ),
        Err(CertError::AttenuationViolation(_))
    ));

    // Escalating FsRead -> FsWrite fails.
    assert!(matches!(
        w.delegate(
            &parent,
            "ro-to-rw",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsWrite {
                root: r"C:\work\repo\src".into(),
            }]
        ),
        Err(CertError::AttenuationViolation(_))
    ));

    // Widening FsWrite to sibling directory fails.
    assert!(matches!(
        w.delegate(
            &parent,
            "widen-write",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsWrite {
                root: r"C:\work\repo\out2".into(),
            }]
        ),
        Err(CertError::AttenuationViolation(_))
    ));

    // Attenuating FsWrite -> FsRead on subpath succeeds!
    assert!(w
        .delegate(
            &parent,
            "rw-to-ro",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsRead {
                root: r"C:\work\repo\out\reports".into(),
            }]
        )
        .is_ok());
}

#[test]
fn delegate_rejects_net_path_traversal_and_host_widening() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    let parent = root
        .issue_root(
            "net-p",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Net {
                host_pattern: "*.github.com".into(),
                path_prefix: "/repos/acme".into(),
                methods: vec![],
            }],
        )
        .expect("root");

    // Path traversal /repos/acme/../other rejected.
    assert!(w
        .delegate(
            &parent,
            "trav",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: "api.github.com".into(),
                path_prefix: "/repos/acme/../other".into(),
                methods: vec![],
            }]
        )
        .is_err());

    // Prefix confusion /repos/acme2 rejected.
    assert!(w
        .delegate(
            &parent,
            "prefix-confusion",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: "api.github.com".into(),
                path_prefix: "/repos/acme2".into(),
                methods: vec![],
            }]
        )
        .is_err());

    // Unrelated host rejected.
    assert!(w
        .delegate(
            &parent,
            "bad-host",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: "evil.example".into(),
                path_prefix: "/repos/acme".into(),
                methods: vec![],
            }]
        )
        .is_err());
}

#[test]
fn delegate_rejects_predating_parent_or_extending_expiry() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    let parent = root
        .issue_root(
            "p",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            vec![],
        )
        .expect("root");

    assert!(w
        .delegate(
            &parent,
            "predate",
            leaf.public_key_bytes(),
            999,
            1500,
            IsolationLevel::L1,
            None,
            vec![]
        )
        .is_err());

    assert!(w
        .delegate(
            &parent,
            "extend",
            leaf.public_key_bytes(),
            1100,
            2001,
            IsolationLevel::L1,
            None,
            vec![]
        )
        .is_err());
}

#[test]
fn delegate_rejects_vault_grant_substitution_and_exec_substitution() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    let parent = root
        .issue_root(
            "p",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            vec![
                CapabilityScope::VaultGrant {
                    grant_id: "gh_ro".into(),
                },
                CapabilityScope::Exec {
                    binary: "cargo".into(),
                },
            ],
        )
        .expect("root");

    assert!(w
        .delegate(
            &parent,
            "wrong-grant",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::VaultGrant {
                grant_id: "admin_rw".into(),
            }]
        )
        .is_err());

    assert!(w
        .delegate(
            &parent,
            "wrong-exec",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Exec {
                binary: "curl".into(),
            }]
        )
        .is_err());

    // Exact match (including .exe tolerance) succeeds.
    assert!(w
        .delegate(
            &parent,
            "same-grant-and-exec",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![
                CapabilityScope::VaultGrant {
                    grant_id: "gh_ro".into(),
                },
                CapabilityScope::Exec {
                    binary: "cargo.exe".into(),
                },
            ]
        )
        .is_ok());
}

// =========================================================================
// 4. CrlStore & RevocationList tests
// =========================================================================

#[test]
fn crl_store_revoke_is_revoked_list_and_persists_across_reopen() {
    let dir = TempDirGuard::new("crl-persist");
    let db = dir.path.join("crl.redb");
    let id1 = Uuid::new_v4();
    let id2 = Uuid::new_v4();
    let id_unrevoked = Uuid::new_v4();

    {
        let crl = CrlStore::open(&db).expect("open crl");
        assert!(!crl.is_revoked(id1).expect("not revoked yet"));
        assert!(crl.list_revoked().expect("empty list").is_empty());

        crl.revoke(id2, 2000, "second").expect("revoke id2");
        crl.revoke(id1, 1000, "first").expect("revoke id1");
        assert!(crl.is_revoked(id1).expect("id1 revoked"));
        assert!(crl.is_revoked(id2).expect("id2 revoked"));
        assert!(!crl.is_revoked(id_unrevoked).expect("unrevoked"));
    }

    let reopened = CrlStore::open(&db).expect("reopen crl");
    assert!(reopened.is_revoked(id1).expect("persisted id1"));
    assert!(reopened.is_revoked(id2).expect("persisted id2"));
    let listed = reopened.list_revoked().expect("list persisted");
    assert_eq!(listed.len(), 2);
    // Sorted by (revoked_at_unix, cert_id)
    assert_eq!(listed[0].cert_id, id1);
    assert_eq!(listed[0].reason, "first");
    assert_eq!(listed[1].cert_id, id2);
    assert_eq!(listed[1].reason, "second");
}

#[test]
fn crl_store_subtree_revocation_blocks_child_when_parent_revoked() {
    let dir = TempDirGuard::new("crl-subtree");
    let crl = CrlStore::open(&dir.path.join("crl.redb")).expect("open crl");

    let root = CertAuthority::generate();
    let parent_key = CertAuthority::generate();
    let child_key = CertAuthority::generate();
    let leaf_key = CertAuthority::generate();

    let c_root = root
        .issue_root(
            "root-agent",
            parent_key.public_key_bytes(),
            1000,
            5000,
            IsolationLevel::L1,
            None,
            3,
            vec![],
        )
        .expect("root");
    let c_mid = parent_key
        .delegate(
            &c_root,
            "mid-agent",
            child_key.public_key_bytes(),
            1100,
            4000,
            IsolationLevel::L1,
            None,
            vec![],
        )
        .expect("mid");
    let c_leaf = child_key
        .delegate(
            &c_mid,
            "leaf-agent",
            leaf_key.public_key_bytes(),
            1200,
            3000,
            IsolationLevel::L1,
            None,
            vec![],
        )
        .expect("leaf");

    assert!(verify_cert_chain(&root.public_key_bytes(), &c_leaf, Some(&crl), 1500).is_ok());

    let mid_id = c_mid.nodes[1].claim.cert_id;
    crl.revoke(mid_id, 1600, "compromised subagent")
        .expect("revoke mid");

    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &c_leaf, Some(&crl), 1700),
        Err(CertError::Revoked(id)) if id == mid_id
    ));
}

#[test]
fn revocation_list_add_dedup_is_revoked_and_atomic_json_roundtrip() {
    let dir = TempDirGuard::new("rev-list");
    let file = dir.path.join("revocations.json");

    let mut list = RevocationList::default();
    let id1 = Uuid::new_v4();
    let id2 = Uuid::new_v4();
    assert!(!list.is_revoked(id1));

    list.add(id1);
    list.add(id1); // duplicate ignored
    list.add(id2);
    assert_eq!(list.revoked_ids.len(), 2);
    assert!(list.is_revoked(id1));
    assert!(list.is_revoked(id2));

    list.save_json_file(&file).expect("save json");
    let loaded = RevocationList::from_json_file(&file).expect("load json");
    assert_eq!(loaded, list);
}

#[test]
fn verify_cert_chain_with_revocations_blocks_revoked_leaf_and_allows_unrevoked_sibling() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let l1 = CertAuthority::generate();
    let l2 = CertAuthority::generate();

    let parent = root
        .issue_root(
            "orch",
            w.public_key_bytes(),
            1000,
            5000,
            IsolationLevel::L1,
            None,
            2,
            vec![],
        )
        .expect("root");
    let leaf1 = w
        .delegate(
            &parent,
            "leaf-1",
            l1.public_key_bytes(),
            1100,
            3000,
            IsolationLevel::L1,
            None,
            vec![],
        )
        .expect("leaf1");
    let leaf2 = w
        .delegate(
            &parent,
            "leaf-2",
            l2.public_key_bytes(),
            1100,
            3000,
            IsolationLevel::L1,
            None,
            vec![],
        )
        .expect("leaf2");

    let mut rev = RevocationList::default();
    let revoked_id = leaf1.nodes[1].claim.cert_id;
    rev.add(revoked_id);

    assert!(matches!(
        verify_cert_chain_with_revocations(
            &root.public_key_bytes(),
            &leaf1,
            None,
            Some(&rev),
            1500
        ),
        Err(CertError::Revoked(id)) if id == revoked_id
    ));
    assert!(verify_cert_chain_with_revocations(
        &root.public_key_bytes(),
        &leaf2,
        None,
        Some(&rev),
        1500
    )
    .is_ok());
}

#[test]
fn verify_cert_chain_checks_both_crl_store_and_revocation_list_together() {
    let dir = TempDirGuard::new("both-rev");
    let crl = CrlStore::open(&dir.path.join("crl.redb")).expect("open crl");

    let root = CertAuthority::generate();
    let h = CertAuthority::generate();
    let c1 = root
        .issue_root(
            "c1",
            h.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            1,
            vec![],
        )
        .expect("c1");
    let c2 = root
        .issue_root(
            "c2",
            h.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            1,
            vec![],
        )
        .expect("c2");

    crl.revoke(c1.nodes[0].claim.cert_id, 1200, "in crl")
        .expect("revoke c1");
    let mut rev = RevocationList::default();
    rev.add(c2.nodes[0].claim.cert_id);

    assert!(matches!(
        verify_cert_chain_with_revocations(
            &root.public_key_bytes(),
            &c1,
            Some(&crl),
            Some(&rev),
            1500
        ),
        Err(CertError::Revoked(_))
    ));
    assert!(matches!(
        verify_cert_chain_with_revocations(
            &root.public_key_bytes(),
            &c2,
            Some(&crl),
            Some(&rev),
            1500
        ),
        Err(CertError::Revoked(_))
    ));
}

#[test]
fn verify_rejects_chain_with_forged_root_parent_id_or_lineage() {
    let root = CertAuthority::generate();
    let h = CertAuthority::generate();
    let mut chain = root
        .issue_root(
            "root",
            h.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            1,
            vec![],
        )
        .expect("root");
    chain.nodes[0].claim.parent_id = Some(Uuid::new_v4());
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &chain, None, 1500),
        Err(CertError::AttenuationViolation(_))
    ));
}

#[test]
fn cert_chain_serde_json_roundtrip_preserves_verification() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let l = CertAuthority::generate();

    let c0 = root
        .issue_root_with_budget(
            "r",
            w.public_key_bytes(),
            1000,
            5000,
            IsolationLevel::L1,
            Some(TargetArch::X64),
            2,
            Some(4096),
            default_scopes(),
        )
        .expect("root");
    let c1 = w
        .delegate_with_budget(
            &c0,
            "w",
            l.public_key_bytes(),
            1100,
            3000,
            IsolationLevel::L1_5,
            Some(TargetArch::X64),
            Some(2048),
            vec![CapabilityScope::FsRead {
                root: r"C:\work\repo\src".into(),
            }],
        )
        .expect("child");

    let json = serde_json::to_string(&c1).expect("serialize chain");
    let decoded: WardCertChain = serde_json::from_str(&json).expect("deserialize chain");
    assert_eq!(decoded, c1);
    let verified =
        verify_cert_chain(&root.public_key_bytes(), &decoded, None, 2000).expect("verify");
    assert_eq!(verified.budget_bytes, Some(2048));
}

#[test]
fn delegate_permits_parent_unbounded_budget_to_child_capped_budget() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let l = CertAuthority::generate();

    let parent = root
        .issue_root_with_budget(
            "unbounded",
            w.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            2,
            None,
            vec![],
        )
        .expect("root");
    let child = w
        .delegate_with_budget(
            &parent,
            "capped",
            l.public_key_bytes(),
            1100,
            2000,
            IsolationLevel::L1,
            None,
            Some(65536),
            vec![],
        )
        .expect("child can add budget cap");
    let claim = verify_cert_chain(&root.public_key_bytes(), &child, None, 1500).expect("valid");
    assert_eq!(claim.budget_bytes, Some(65536));
}

#[test]
fn delegate_permits_parent_empty_net_methods_to_narrow_child_methods() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let l = CertAuthority::generate();

    let parent = root
        .issue_root(
            "any-net",
            w.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Net {
                host_pattern: "*.example.com".into(),
                path_prefix: "/".into(),
                methods: vec![],
            }],
        )
        .expect("root");
    let child = w
        .delegate(
            &parent,
            "narrow-net",
            l.public_key_bytes(),
            1100,
            2000,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: "api.example.com".into(),
                path_prefix: "/v1/read".into(),
                methods: vec![NetMethod::Get, NetMethod::Head],
            }],
        )
        .expect("narrow net");
    assert!(verify_cert_chain(&root.public_key_bytes(), &child, None, 1500).is_ok());
}

#[test]
fn delegate_permits_subdomain_wildcard_attenuation_under_parent_wildcard() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let l = CertAuthority::generate();

    let parent = root
        .issue_root(
            "wild",
            w.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Net {
                host_pattern: "*.example.com".into(),
                path_prefix: "/".into(),
                methods: vec![],
            }],
        )
        .expect("root");

    assert!(w
        .delegate(
            &parent,
            "sub-wild",
            l.public_key_bytes(),
            1100,
            2000,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: "*.api.example.com".into(),
                path_prefix: "/v1".into(),
                methods: vec![],
            }]
        )
        .is_ok());

    // Bare wildcard `*` or `*.com` must be rejected.
    assert!(w
        .delegate(
            &parent,
            "bare-wild",
            l.public_key_bytes(),
            1100,
            2000,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: "*".into(),
                path_prefix: "/".into(),
                methods: vec![],
            }]
        )
        .is_err());
}

#[test]
fn delegate_fs_delete_attenuates_to_subpath_and_blocks_widening() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let l = CertAuthority::generate();

    let parent = root
        .issue_root(
            "del",
            w.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::FsDelete {
                root: r"C:\work\tmp".into(),
            }],
        )
        .expect("root");

    assert!(w
        .delegate(
            &parent,
            "narrow-del",
            l.public_key_bytes(),
            1100,
            2000,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsDelete {
                root: r"C:\work\tmp\cache".into(),
            }]
        )
        .is_ok());

    assert!(w
        .delegate(
            &parent,
            "wide-del",
            l.public_key_bytes(),
            1100,
            2000,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsDelete {
                root: r"C:\work".into(),
            }]
        )
        .is_err());
}

#[test]
fn revocation_list_from_nonexistent_file_returns_storage_error() {
    let dir = TempDirGuard::new("rev-missing");
    let res = RevocationList::from_json_file(&dir.path.join("does_not_exist.json"));
    assert!(matches!(res, Err(CertError::Storage(_))));
}

#[test]
fn cert_authority_from_seed_is_deterministic() {
    let a = CertAuthority::from_seed([0xAB; 32]);
    let b = CertAuthority::from_seed([0xAB; 32]);
    let c = CertAuthority::from_seed([0xCD; 32]);
    assert_eq!(a.public_key_bytes(), b.public_key_bytes());
    assert_ne!(a.public_key_bytes(), c.public_key_bytes());
}

#[test]
fn end_to_end_pop_chain_budgets_and_ancestor_prefix_revocation() {
    let dir = TempDirGuard::new("pop-prefix");
    let crl = CrlStore::open(&dir.path.join("crl.redb")).expect("open crl");

    let root = CertAuthority::generate();
    let mid = CertAuthority::generate();
    let leaf = CertAuthority::generate();
    let other = CertAuthority::generate();

    let c0 = root
        .issue_root_with_budget(
            "org/team-a",
            mid.public_key_bytes(),
            1000,
            5000,
            IsolationLevel::L1,
            None,
            3,
            Some(8192),
            default_scopes(),
        )
        .expect("root");
    let c1 = mid
        .delegate_with_budget(
            &c0,
            "org/team-a/worker",
            leaf.public_key_bytes(),
            1100,
            4000,
            IsolationLevel::L1,
            None,
            Some(2048),
            vec![CapabilityScope::FsRead {
                root: r"C:\work\repo\src".into(),
            }],
        )
        .expect("mid");

    // Cumulative chain budgets include both root and leaf caps.
    let budgets = chain_budget_constraints(&c1);
    assert_eq!(
        budgets,
        vec![
            (c1.nodes[0].claim.cert_id, 8192),
            (c1.nodes[1].claim.cert_id, 2048),
        ]
    );

    // Leaf holder produces valid PoP over request digest; JSON roundtrip preserves verification.
    let verified_leaf =
        verify_cert_chain(&root.public_key_bytes(), &c1, Some(&crl), 1500).expect("valid chain");
    let req_digest = [0x42u8; 32];
    let proof = leaf.sign_request_proof(verified_leaf.cert_id, &req_digest, 1500);
    let proof_json = serde_json::to_string(&proof).expect("serialize proof");
    let decoded_proof: CertProof = serde_json::from_str(&proof_json).expect("deserialize proof");
    verify_request_proof(
        &verified_leaf.holder_pubkey,
        verified_leaf.cert_id,
        &req_digest,
        &decoded_proof,
        1520,
        30,
    )
    .expect("valid PoP");

    assert!(verify_request_proof(
        &other.public_key_bytes(),
        verified_leaf.cert_id,
        &req_digest,
        &decoded_proof,
        1520,
        30,
    )
    .is_err());

    // Prefix matching & ancestor revocation via CrlStore.
    assert!(subject_matches_prefix("org/team-a/worker", "org/team-a"));
    assert!(!subject_matches_prefix("org/team-ab/worker", "org/team-a"));

    crl.revoke_prefix("org/team-a", 1600, "team revoked")
        .expect("revoke prefix");
    let prefixes: Vec<PrefixRevocationEntry> = crl.list_revoked_prefixes().expect("list prefixes");
    assert_eq!(prefixes.len(), 1);
    assert_eq!(prefixes[0].prefix, "org/team-a");

    // Delegated child under revoked ancestor subject is rejected.
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &c1, Some(&crl), 1700),
        Err(CertError::Revoked(_))
    ));
}

// =========================================================================
// 5. Session 3 security regression tests (S3A-H1..H5, M1..M4, L1..L2)
// =========================================================================

fn sign_raw_claim_for_test(seed: [u8; 32], claim: &CapabilityClaim) -> Vec<u8> {
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(b"wardline.cert.v1\0");
    ciborium::into_writer(claim, &mut payload).expect("encode claim CBOR");
    let signing_key = SigningKey::from_bytes(&seed);
    signing_key.sign(&payload).to_bytes().to_vec()
}

#[test]
fn exec_scope_blocks_bare_stem_vs_relative_path_and_unnormalized_bypass() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    // Bare-stem parent ("git") MUST NOT delegate to relative or ADS path forms.
    let bare_parent = root
        .issue_root(
            "exec-bare",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Exec {
                binary: "git".into(),
            }],
        )
        .expect("bare parent");

    for bypass in ["./git", r".\git", r".\git.exe", "./git.exe", "git:ads", ""] {
        assert!(
            matches!(
                w.delegate(
                    &bare_parent,
                    "bypass-child",
                    leaf.public_key_bytes(),
                    1100,
                    1500,
                    IsolationLevel::L1,
                    None,
                    vec![CapabilityScope::Exec {
                        binary: bypass.into(),
                    }],
                ),
                Err(CertError::AttenuationViolation(_))
            ),
            "bare-stem parent 'git' must reject child exec '{bypass}'"
        );
    }

    // Bare-stem parent still allows case/.exe-equivalent bare stem.
    assert!(w
        .delegate(
            &bare_parent,
            "same-stem",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Exec {
                binary: "GIT.EXE".into(),
            }],
        )
        .is_ok());

    // Relative-path parent ("./helper", ".\helper.exe") MUST NOT delegate to bare stem ("helper").
    for rel_parent_bin in ["./helper", r".\helper.exe"] {
        let rel_parent = root
            .issue_root(
                "exec-rel",
                w.public_key_bytes(),
                1000,
                2000,
                IsolationLevel::L1,
                None,
                2,
                vec![CapabilityScope::Exec {
                    binary: rel_parent_bin.into(),
                }],
            )
            .expect("rel parent");
        assert!(
            matches!(
                w.delegate(
                    &rel_parent,
                    "bare-child",
                    leaf.public_key_bytes(),
                    1100,
                    1500,
                    IsolationLevel::L1,
                    None,
                    vec![CapabilityScope::Exec {
                        binary: "helper".into(),
                    }],
                ),
                Err(CertError::AttenuationViolation(_))
            ),
            "relative parent '{rel_parent_bin}' must reject bare child 'helper'"
        );
    }

    // Wildcard parent ("*") MUST reject empty child binary.
    let wild_parent = root
        .issue_root(
            "exec-wild",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Exec { binary: "*".into() }],
        )
        .expect("wild parent");
    assert!(matches!(
        w.delegate(
            &wild_parent,
            "empty-child",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Exec {
                binary: String::new(),
            }],
        ),
        Err(CertError::AttenuationViolation(_))
    ));

    // Unvalidated unsafe paths MUST NOT pass via a pre-normalization eq_ignore_ascii_case shortcut.
    for unsafe_bin in [r"\\?\C:\Windows\System32\cmd.exe", "../evil"] {
        let unsafe_parent = root
            .issue_root(
                "exec-unsafe",
                w.public_key_bytes(),
                1000,
                2000,
                IsolationLevel::L1,
                None,
                2,
                vec![CapabilityScope::Exec {
                    binary: unsafe_bin.into(),
                }],
            )
            .expect("unsafe parent");
        assert!(
            matches!(
                w.delegate(
                    &unsafe_parent,
                    "unsafe-child",
                    leaf.public_key_bytes(),
                    1100,
                    1500,
                    IsolationLevel::L1,
                    None,
                    vec![CapabilityScope::Exec {
                        binary: unsafe_bin.into(),
                    }],
                ),
                Err(CertError::AttenuationViolation(_))
            ),
            "unsafe path '{unsafe_bin}' must not pass via pre-normalization equality"
        );
    }

    // Normalized matching paths succeed (drive path works on both Windows & Unix).
    let win_path_parent = root
        .issue_root(
            "exec-win-path",
            w.public_key_bytes(),
            1000,
            2000,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Exec {
                binary: r"C:\tools\bin\git.exe".into(),
            }],
        )
        .expect("win path parent");
    assert!(w
        .delegate(
            &win_path_parent,
            "win-path-child",
            leaf.public_key_bytes(),
            1100,
            1500,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Exec {
                binary: r"c:/tools/bin/./git.exe".into(),
            }],
        )
        .is_ok());

    #[cfg(unix)]
    {
        let posix_parent = root
            .issue_root(
                "exec-posix-path",
                w.public_key_bytes(),
                1000,
                2000,
                IsolationLevel::L1,
                None,
                2,
                vec![CapabilityScope::Exec {
                    binary: "/usr/bin/git".into(),
                }],
            )
            .expect("posix path parent");
        assert!(w
            .delegate(
                &posix_parent,
                "posix-path-child",
                leaf.public_key_bytes(),
                1100,
                1500,
                IsolationLevel::L1,
                None,
                vec![CapabilityScope::Exec {
                    binary: "/usr/bin/./git".into(),
                }],
            )
            .is_ok());
    }
}

#[test]
fn subject_validation_and_prefix_revocation_close_dot_case_and_slash_bypasses() {
    // S3A-H2: validate_subject rejects single-dot segments as well as double-dot and empty.
    for bad in [
        ".",
        "./org/team-a",
        "org/./team-a",
        "org/team-a/.",
        "org/../team-a",
        "org//team-a",
    ] {
        assert!(
            wardline_cert::cert::validate_subject(bad).is_err(),
            "validate_subject must reject '{bad}'"
        );
    }

    // subject_matches_prefix: ASCII case-insensitive + alternating whitespace/slash trimming.
    assert!(subject_matches_prefix("Org/Team-A", "org/team-a"));
    assert!(subject_matches_prefix("ORG/TEAM-A/Worker-1", "org/team-a"));
    assert!(subject_matches_prefix("org/team-a/worker", "ORG/Team-A"));
    assert!(subject_matches_prefix(
        " / / Org/Team-A/worker / / ",
        " / / ORG/TEAM-A / / "
    ));
    assert!(!subject_matches_prefix("Org/Team-AB", "org/team-a"));
    assert!(!subject_matches_prefix(" / / ", "org/team-a"));
    assert!(!subject_matches_prefix("org/team-a", " / / "));

    let dir = TempDirGuard::new("s3a-h2-prefix");
    let crl = CrlStore::open(&dir.path.join("crl.redb")).expect("open crl");

    // CrlStore::revoke_prefix rejects malformed dot/empty/space prefixes.
    for bad in [
        "",
        " / / ",
        ".",
        "./org/team-a",
        "org/./team-a",
        "org/../team-a",
        "org//team-a",
        "org/team a",
    ] {
        assert!(
            crl.revoke_prefix(bad, 1500, "malformed").is_err(),
            "revoke_prefix must reject '{bad}'"
        );
    }

    // Case + alternating slash/whitespace normalization deduplicates in CrlStore.
    crl.revoke_prefix(" / / ORG/Team-A / / ", 1500, "first")
        .expect("revoke mixed-case prefix");
    crl.revoke_prefix("org/team-a", 1600, "second")
        .expect("dedup canonical prefix");
    let listed = crl.list_revoked_prefixes().expect("list prefixes");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].prefix, "org/team-a");
    assert!(crl.is_subject_revoked("Org/Team-A").expect("exact case"));
    assert!(crl
        .is_subject_revoked(" / ORG/TEAM-A/Worker-9 / ")
        .expect("child case"));
    assert!(!crl
        .is_subject_revoked("ORG/TEAM-AB")
        .expect("sibling prefix"));

    let root = CertAuthority::generate();
    let holder = CertAuthority::generate();
    assert!(root
        .issue_root(
            "./org/team-a",
            holder.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            1,
            vec![],
        )
        .is_err());

    let mixed_case_chain = root
        .issue_root(
            "Org/Team-A/Worker-1",
            holder.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            1,
            vec![],
        )
        .expect("mixed-case canonical subject");
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &mixed_case_chain, Some(&crl), 1700),
        Err(CertError::Revoked(id)) if id == mixed_case_chain.nodes[0].claim.cert_id
    ));

    // RevocationList normalizes/deduplicates prefixes & rejects malformed entries on JSON load.
    let mut rev = RevocationList::default();
    rev.add_prefix(" / / ORG/Team-A / / ");
    rev.add_prefix("org/team-a");
    rev.add_prefix("org/./team-a");
    rev.add_prefix("org/../team-a");
    assert_eq!(rev.revoked_prefixes, vec!["org/team-a".to_string()]);
    assert!(rev.is_subject_revoked("Org/Team-A/Worker-1"));
    assert!(matches!(
        verify_cert_chain_with_revocations(
            &root.public_key_bytes(),
            &mixed_case_chain,
            None,
            Some(&rev),
            1700,
        ),
        Err(CertError::Revoked(_))
    ));

    // JSON deserialization deduplicates UUIDs and normalizes/deduplicates prefixes.
    let dup_id = Uuid::new_v4();
    let raw_json_path = dir.path.join("raw_revocations.json");
    let raw_json = serde_json::json!({
        "revoked_ids": [dup_id, dup_id],
        "revoked_prefixes": [" / / ORG/Team-A / / ", "org/team-a", "Org/Team-B"]
    });
    fs::write(
        &raw_json_path,
        serde_json::to_vec(&raw_json).expect("serialize raw json"),
    )
    .expect("write raw json");
    let loaded = RevocationList::from_json_file(&raw_json_path).expect("load normalized json");
    assert_eq!(loaded.revoked_ids, vec![dup_id]);
    assert_eq!(
        loaded.revoked_prefixes,
        vec!["org/team-a".to_string(), "org/team-b".to_string()]
    );

    // JSON load rejects malformed prefixes (dot segments, traversal, empty, slash-only).
    for bad_prefix in ["org/./team-a", "org/../team-a", "org//team-a", "", "///"] {
        let bad_path = dir.path.join("bad_revocations.json");
        let payload = serde_json::json!({
            "revoked_ids": [],
            "revoked_prefixes": [bad_prefix]
        });
        fs::write(&bad_path, serde_json::to_vec(&payload).expect("json")).expect("write bad json");
        assert!(
            RevocationList::from_json_file(&bad_path).is_err(),
            "from_json_file must reject malformed prefix '{bad_prefix}'"
        );
    }
}

#[test]
fn revocation_list_file_io_bounds_size_enforces_owner_only_and_blocks_special_files() {
    let dir = TempDirGuard::new("s3a-rev-io");
    let rev_path = dir.path.join("nested").join("revocations.json");

    let mut list = RevocationList::default();
    list.add(Uuid::new_v4());
    list.add_prefix("org/team-a");
    list.save_json_file(&rev_path)
        .expect("save revocation list");

    wardline_platform::acl::verify_owner_only_file(&rev_path)
        .expect("revocation list file must have owner-only ACL/mode");

    // No temp files leaked in parent directory.
    let entries: Vec<_> = fs::read_dir(rev_path.parent().expect("parent"))
        .expect("read parent")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], "revocations.json");

    // Oversized JSON (> 4 MiB) fails closed with CertError::Encoding.
    let oversized_path = dir.path.join("oversized.json");
    fs::write(&oversized_path, vec![b' '; 4 * 1024 * 1024 + 64]).expect("write oversized");
    assert!(matches!(
        RevocationList::from_json_file(&oversized_path),
        Err(CertError::Encoding(_))
    ));

    // Directory target rejected on both read and write.
    let dir_target = dir.path.join("a-dir");
    fs::create_dir_all(&dir_target).expect("create dir");
    assert!(matches!(
        RevocationList::from_json_file(&dir_target),
        Err(CertError::Storage(_))
    ));
    assert!(matches!(
        list.save_json_file(&dir_target),
        Err(CertError::Storage(_))
    ));

    #[cfg(unix)]
    {
        let real_target = dir.path.join("real.json");
        fs::write(
            &real_target,
            b"{\"revoked_ids\":[],\"revoked_prefixes\":[]}",
        )
        .expect("write target");
        let link_path = dir.path.join("link.json");
        std::os::unix::fs::symlink(&real_target, &link_path).expect("create symlink");
        assert!(matches!(
            RevocationList::from_json_file(&link_path),
            Err(CertError::Storage(_))
        ));
        assert!(matches!(
            list.save_json_file(&link_path),
            Err(CertError::Storage(_))
        ));
        assert_eq!(
            fs::read(&real_target).expect("read target"),
            b"{\"revoked_ids\":[],\"revoked_prefixes\":[]}"
        );

        let fifo_path = dir.path.join("rev.fifo");
        if std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .is_ok_and(|s| s.success())
        {
            assert!(matches!(
                RevocationList::from_json_file(&fifo_path),
                Err(CertError::Storage(_))
            ));
            assert!(matches!(
                list.save_json_file(&fifo_path),
                Err(CertError::Storage(_))
            ));
        }
    }

    #[cfg(windows)]
    {
        let junction_target = dir.path.join("junction_target");
        let junction = dir.path.join("rev_junction");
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
            RevocationList::from_json_file(&junction),
            Err(CertError::Storage(_))
        ));
        assert!(matches!(
            list.save_json_file(&junction),
            Err(CertError::Storage(_))
        ));
        let _ = fs::remove_dir(&junction);

        let real_target = dir.path.join("real.json");
        fs::write(
            &real_target,
            b"{\"revoked_ids\":[],\"revoked_prefixes\":[]}",
        )
        .expect("write target");
        let link_path = dir.path.join("link.json");
        if std::os::windows::fs::symlink_file(&real_target, &link_path).is_ok() {
            assert!(matches!(
                RevocationList::from_json_file(&link_path),
                Err(CertError::Storage(_))
            ));
            assert!(matches!(
                list.save_json_file(&link_path),
                Err(CertError::Storage(_))
            ));
            assert_eq!(
                fs::read(&real_target).expect("read target"),
                b"{\"revoked_ids\":[],\"revoked_prefixes\":[]}"
            );
        }
    }
}

#[test]
fn cert_scope_count_and_string_length_bounds_enforced_at_issue_delegate_and_verify() {
    let root = CertAuthority::generate();
    let w = CertAuthority::generate();
    let leaf = CertAuthority::generate();

    // Exact MAX_SCOPES_PER_CERT scopes and MAX_SCOPE_STR_BYTES string are permitted.
    let exact_scopes: Vec<CapabilityScope> = (0..MAX_SCOPES_PER_CERT)
        .map(|i| CapabilityScope::VaultGrant {
            grant_id: format!("g-{i}"),
        })
        .collect();
    let ok_chain = root
        .issue_root(
            "exact-max-scopes",
            w.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            2,
            exact_scopes,
        )
        .expect("MAX_SCOPES_PER_CERT allowed");
    assert!(verify_cert_chain(&root.public_key_bytes(), &ok_chain, None, 1500).is_ok());

    let exact_str = "a".repeat(MAX_SCOPE_STR_BYTES);
    let ok_str_chain = root
        .issue_root(
            "exact-max-str",
            w.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::VaultGrant {
                grant_id: exact_str,
            }],
        )
        .expect("MAX_SCOPE_STR_BYTES allowed");
    assert!(verify_cert_chain(&root.public_key_bytes(), &ok_str_chain, None, 1500).is_ok());

    // MAX_SCOPES_PER_CERT + 1 rejected at issue_root, issue_root_with_budget, delegate,
    // delegate_with_budget, and verify (BEFORE signature verification!).
    let too_many_scopes: Vec<CapabilityScope> = (0..=MAX_SCOPES_PER_CERT)
        .map(|i| CapabilityScope::VaultGrant {
            grant_id: format!("g-{i}"),
        })
        .collect();
    assert!(matches!(
        root.issue_root(
            "too-many",
            w.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            2,
            too_many_scopes.clone(),
        ),
        Err(CertError::AttenuationViolation(_))
    ));
    assert!(matches!(
        root.issue_root_with_budget(
            "too-many-budget",
            w.public_key_bytes(),
            1000,
            3000,
            IsolationLevel::L1,
            None,
            2,
            Some(1024),
            too_many_scopes.clone(),
        ),
        Err(CertError::AttenuationViolation(_))
    ));
    assert!(matches!(
        w.delegate(
            &ok_chain,
            "too-many-delegate",
            leaf.public_key_bytes(),
            1100,
            2500,
            IsolationLevel::L1,
            None,
            too_many_scopes.clone(),
        ),
        Err(CertError::AttenuationViolation(_))
    ));
    assert!(matches!(
        w.delegate_with_budget(
            &ok_chain,
            "too-many-delegate-budget",
            leaf.public_key_bytes(),
            1100,
            2500,
            IsolationLevel::L1,
            None,
            Some(512),
            too_many_scopes.clone(),
        ),
        Err(CertError::AttenuationViolation(_))
    ));

    // Crafted unsigned chain with too many scopes must fail with AttenuationViolation BEFORE verify_sig.
    let crafted_too_many = WardCertChain {
        nodes: vec![WardCertNode {
            claim: CapabilityClaim {
                cert_id: Uuid::new_v4(),
                parent_id: None,
                lineage: Vec::new(),
                subject: "dos-scopes".into(),
                issued_at_unix: 1000,
                expires_at_unix: 3000,
                min_isolation: IsolationLevel::L1,
                arch_constraint: None,
                delegation_depth_remaining: 1,
                holder_pubkey: w.public_key_bytes(),
                budget_bytes: None,
                scopes: too_many_scopes,
            },
            signature: vec![0u8; 64],
        }],
    };
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &crafted_too_many, None, 1500),
        Err(CertError::AttenuationViolation(_))
    ));

    // Oversized scope string (> MAX_SCOPE_STR_BYTES) rejected across every scope variant.
    let too_long = "x".repeat(MAX_SCOPE_STR_BYTES + 1);
    let oversized_variants = [
        CapabilityScope::FsRead {
            root: too_long.clone(),
        },
        CapabilityScope::FsWrite {
            root: too_long.clone(),
        },
        CapabilityScope::FsDelete {
            root: too_long.clone(),
        },
        CapabilityScope::Exec {
            binary: too_long.clone(),
        },
        CapabilityScope::Net {
            host_pattern: too_long.clone(),
            path_prefix: "/".into(),
            methods: vec![],
        },
        CapabilityScope::Net {
            host_pattern: "api.example.com".into(),
            path_prefix: format!("/{too_long}"),
            methods: vec![],
        },
        CapabilityScope::VaultGrant { grant_id: too_long },
    ];
    for scope in oversized_variants {
        assert!(matches!(
            root.issue_root(
                "oversized-str",
                w.public_key_bytes(),
                1000,
                3000,
                IsolationLevel::L1,
                None,
                1,
                vec![scope.clone()],
            ),
            Err(CertError::AttenuationViolation(_))
        ));
        let crafted = WardCertChain {
            nodes: vec![WardCertNode {
                claim: CapabilityClaim {
                    cert_id: Uuid::new_v4(),
                    parent_id: None,
                    lineage: Vec::new(),
                    subject: "dos-str".into(),
                    issued_at_unix: 1000,
                    expires_at_unix: 3000,
                    min_isolation: IsolationLevel::L1,
                    arch_constraint: None,
                    delegation_depth_remaining: 1,
                    holder_pubkey: w.public_key_bytes(),
                    budget_bytes: None,
                    scopes: vec![scope],
                },
                signature: vec![0u8; 64],
            }],
        };
        assert!(matches!(
            verify_cert_chain(&root.public_key_bytes(), &crafted, None, 1500),
            Err(CertError::AttenuationViolation(_))
        ));
    }
}

#[test]
fn crl_store_hardens_acl_blocks_special_files_and_checks_chain_in_single_snapshot() {
    let dir = TempDirGuard::new("s3a-crl-harden");
    let db_path = dir.path.join("crl.redb");
    let crl = CrlStore::open(&db_path).expect("open crl");

    wardline_platform::acl::verify_owner_only_file(&db_path)
        .expect("CRL database file must have owner-only ACL/mode");

    // Existing directory rejected by CrlStore::open.
    let dir_target = dir.path.join("not-a-db-dir");
    fs::create_dir_all(&dir_target).expect("create dir");
    assert!(matches!(
        CrlStore::open(&dir_target),
        Err(CertError::Storage(_))
    ));

    // Corrupted non-redb file fails fast with CertError::Storage.
    let corrupt_path = dir.path.join("corrupt.redb");
    fs::write(&corrupt_path, b"not a valid redb database file").expect("write corrupt");
    assert!(matches!(
        CrlStore::open(&corrupt_path),
        Err(CertError::Storage(_))
    ));

    #[cfg(unix)]
    {
        let link_path = dir.path.join("crl_link.redb");
        std::os::unix::fs::symlink(&db_path, &link_path).expect("create symlink");
        assert!(matches!(
            CrlStore::open(&link_path),
            Err(CertError::Storage(_))
        ));

        let fifo_path = dir.path.join("crl.fifo");
        if std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .is_ok_and(|s| s.success())
        {
            assert!(matches!(
                CrlStore::open(&fifo_path),
                Err(CertError::Storage(_))
            ));
        }
    }

    #[cfg(windows)]
    {
        let junction_target = dir.path.join("crl_jtarget");
        let junction = dir.path.join("crl_junction.redb");
        fs::create_dir_all(&junction_target).expect("create target");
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
            CrlStore::open(&junction),
            Err(CertError::Storage(_))
        ));
        let _ = fs::remove_dir(&junction);

        let link_path = dir.path.join("crl_link.redb");
        if std::os::windows::fs::symlink_file(&db_path, &link_path).is_ok() {
            assert!(matches!(
                CrlStore::open(&link_path),
                Err(CertError::Storage(_))
            ));
        }
    }

    // Build a full MAX_CHAIN_DEPTH chain and test single-snapshot find_revoked_in_chain.
    let keys: Vec<CertAuthority> = (0..=MAX_CHAIN_DEPTH)
        .map(|_| CertAuthority::generate())
        .collect();
    let mut chain = keys[0]
        .issue_root(
            "org/root",
            keys[1].public_key_bytes(),
            1000,
            9000,
            IsolationLevel::L1,
            None,
            16,
            vec![],
        )
        .expect("root");
    for depth in 1..MAX_CHAIN_DEPTH {
        chain = keys[depth]
            .delegate(
                &chain,
                format!("org/dept-{depth}/node-{depth}"),
                keys[depth + 1].public_key_bytes(),
                1000 + depth as u64,
                8000,
                IsolationLevel::L1,
                None,
                vec![],
            )
            .expect("delegate depth");
    }
    assert_eq!(chain.nodes.len(), MAX_CHAIN_DEPTH);

    let checks: Vec<(Uuid, &str)> = chain
        .nodes
        .iter()
        .map(|n| (n.claim.cert_id, n.claim.subject.as_str()))
        .collect();
    assert_eq!(
        crl.find_revoked_in_chain(&checks).expect("snapshot ok"),
        None
    );
    assert!(verify_cert_chain(&keys[0].public_key_bytes(), &chain, Some(&crl), 2000).is_ok());

    // Revoke middle node by cert_id -> both find_revoked_in_chain and verify_cert_chain return it.
    let mid_id = chain.nodes[4].claim.cert_id;
    crl.revoke(mid_id, 1900, "compromised mid")
        .expect("revoke mid");
    assert_eq!(
        crl.find_revoked_in_chain(&checks).expect("snapshot mid"),
        Some(mid_id)
    );
    assert!(matches!(
        verify_cert_chain(&keys[0].public_key_bytes(), &chain, Some(&crl), 2000),
        Err(CertError::Revoked(id)) if id == mid_id
    ));

    // Revoke an earlier ancestor's subject prefix (case-insensitive) -> earlier ancestor takes precedence!
    let ancestor2_id = chain.nodes[2].claim.cert_id;
    crl.revoke_prefix("ORG/DEPT-2", 1950, "dept-2 offboarded")
        .expect("revoke prefix");
    assert_eq!(
        crl.find_revoked_in_chain(&checks)
            .expect("snapshot ancestor prefix"),
        Some(ancestor2_id)
    );
    assert!(matches!(
        verify_cert_chain(&keys[0].public_key_bytes(), &chain, Some(&crl), 2000),
        Err(CertError::Revoked(id)) if id == ancestor2_id
    ));
}

#[test]
fn verify_rejects_forged_root_with_zero_or_inverted_validity_window() {
    let root_seed = [0x42u8; 32];
    let root = CertAuthority::from_seed(root_seed);
    let holder = CertAuthority::generate();

    // S3A-L2: zero-width root window (issued == expires == now) must fail closed.
    let zero_claim = CapabilityClaim {
        cert_id: Uuid::new_v4(),
        parent_id: None,
        lineage: Vec::new(),
        subject: "org/zero-window".into(),
        issued_at_unix: 1500,
        expires_at_unix: 1500,
        min_isolation: IsolationLevel::L1,
        arch_constraint: None,
        delegation_depth_remaining: 1,
        holder_pubkey: holder.public_key_bytes(),
        budget_bytes: None,
        scopes: vec![],
    };
    let zero_sig = sign_raw_claim_for_test(root_seed, &zero_claim);
    let zero_chain = WardCertChain {
        nodes: vec![WardCertNode {
            claim: zero_claim,
            signature: zero_sig,
        }],
    };
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &zero_chain, None, 1500),
        Err(CertError::AttenuationViolation(_))
    ));

    // Inverted root window (expires < issued) must also fail with AttenuationViolation.
    let inverted_claim = CapabilityClaim {
        cert_id: Uuid::new_v4(),
        parent_id: None,
        lineage: Vec::new(),
        subject: "org/inverted-window".into(),
        issued_at_unix: 2000,
        expires_at_unix: 1000,
        min_isolation: IsolationLevel::L1,
        arch_constraint: None,
        delegation_depth_remaining: 1,
        holder_pubkey: holder.public_key_bytes(),
        budget_bytes: None,
        scopes: vec![],
    };
    let inverted_sig = sign_raw_claim_for_test(root_seed, &inverted_claim);
    let inverted_chain = WardCertChain {
        nodes: vec![WardCertNode {
            claim: inverted_claim,
            signature: inverted_sig,
        }],
    };
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &inverted_chain, None, 1500),
        Err(CertError::AttenuationViolation(_))
    ));
}
