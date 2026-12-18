#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use uuid::Uuid;
use wardline_cert::{
    chain_budget_constraints, subject_matches_prefix, verify_cert_chain,
    verify_cert_chain_with_revocations, verify_request_proof, CertAuthority, CertError, CertProof,
    CrlStore, PrefixRevocationEntry, RevocationList, WardCertChain, MAX_CHAIN_DEPTH,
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
