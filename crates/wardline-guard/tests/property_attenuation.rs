use std::path::PathBuf;

use uuid::Uuid;
use wardline_cert::{
    verify_cert_chain, verify_cert_chain_with_revocations, CertAuthority, CertError, CrlStore,
    RevocationList, WardCertChain, MAX_CHAIN_DEPTH,
};
use wardline_core::capability::CapabilityScope;
use wardline_core::{IsolationLevel, NetMethod, TargetArch};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wardline_prop_{tag}_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Deterministic SplitMix64 PRNG so every property seed is 100% reproducible across OSes.
struct SeededRng(u64);

impl SeededRng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_seed32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        out
    }

    fn next_authority(&mut self) -> CertAuthority {
        CertAuthority::from_seed(self.next_seed32())
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let idx = (self.next_u64() as usize) % items.len();
        &items[idx]
    }

    fn range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        let span = hi_inclusive - lo + 1;
        lo + (self.next_u64() % span)
    }
}

fn host_path(segments: &[&str]) -> String {
    if cfg!(windows) {
        format!(r"C:\wardline\{}", segments.join(r"\"))
    } else {
        format!("/wardline/{}", segments.join("/"))
    }
}

fn host_parent_path(root_seg: &str) -> String {
    if cfg!(windows) {
        format!(r"C:\{root_seg}")
    } else {
        format!("/{root_seg}")
    }
}

fn host_traversal_escape(seg: &str) -> String {
    if cfg!(windows) {
        format!(r"C:\wardline\{seg}\..\..\etc\shadow")
    } else {
        format!("/wardline/{seg}/../../etc/shadow")
    }
}

const SEGMENTS: &[&str] = &[
    "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta", "iota", "kappa",
];
const SUBDIRS: &[&str] = &[
    "src", "tests", "docs", "assets", "build", "config", "data", "out", "pkg", "tmp",
];
const ALLOWED_BINS: &[&str] = &[
    "cargo", "rustc", "git", "rg", "fd", "jq", "cmake", "ninja", "clang", "lld",
];
const LOLBINS_AND_WRAPPERS: &[&str] = &[
    "powershell",
    "cmd",
    "sh",
    "bash",
    "curl",
    "wget",
    "python",
    "env",
    "sudo",
    "busybox",
];
const BASE_DOMAINS: &[&str] = &[
    "github.com",
    "gitlab.com",
    "crates.io",
    "example.org",
    "pypi.org",
    "npmjs.org",
    "rust-lang.org",
    "wardline.dev",
];
const SUB_LABELS: &[&str] = &["api", "cdn", "raw", "uploads", "v2", "edge", "hooks", "pkg"];
const URL_SEGMENTS: &[&str] = &[
    "repos",
    "packages",
    "v1",
    "v2",
    "artifacts",
    "releases",
    "issues",
    "search",
];
const ALL_METHODS: &[NetMethod] = &[
    NetMethod::Get,
    NetMethod::Head,
    NetMethod::Post,
    NetMethod::Put,
    NetMethod::Patch,
    NetMethod::Delete,
];
const ALL_ISOLATIONS: &[IsolationLevel] = &[
    IsolationLevel::L0,
    IsolationLevel::L1,
    IsolationLevel::L1_5,
    IsolationLevel::L2,
];

fn run_fs_read_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let base = *rng.pick(SEGMENTS);
    let sub = *rng.pick(SUBDIRS);
    let sibling = format!("{base}_sibling");
    let now = 1_750_000_000 + rng.range_u64(0, 10_000);

    let parent_root = host_path(&[base]);
    let child_sub = host_path(&[base, sub]);
    let sibling_path = host_path(&[sibling.as_str()]);
    let parent_escape = host_parent_path("wardline");
    let traversal = host_traversal_escape(base);

    let parent = root_ca
        .issue_root(
            "root-fs-read",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            3,
            vec![CapabilityScope::FsRead {
                root: parent_root.clone(),
            }],
        )
        .unwrap();

    // Subpath attenuation must succeed and verify strictly.
    let valid = mid_ca
        .delegate(
            &parent,
            "child-fs-read",
            leaf_ca.public_key_bytes(),
            now + 10,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsRead { root: child_sub }],
        )
        .unwrap();
    let claim = verify_cert_chain(&root_ca.public_key_bytes(), &valid, None, now + 50).unwrap();
    assert_eq!(claim.subject, "child-fs-read");

    // Sibling, parent, traversal escape, and escalation to FsWrite must fail.
    for bad_scope in [
        CapabilityScope::FsRead { root: sibling_path },
        CapabilityScope::FsRead {
            root: parent_escape,
        },
        CapabilityScope::FsRead { root: traversal },
        CapabilityScope::FsWrite { root: parent_root },
    ] {
        let res = mid_ca.delegate(
            &parent,
            "bad-fs-read",
            leaf_ca.public_key_bytes(),
            now + 10,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![bad_scope],
        );
        assert!(matches!(res, Err(CertError::AttenuationViolation(_))));
    }
}

fn run_fs_write_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let base = *rng.pick(SEGMENTS);
    let sub = *rng.pick(SUBDIRS);
    let sibling = format!("{base}2");
    let now = 1_750_100_000 + rng.range_u64(0, 10_000);

    let parent_root = host_path(&[base]);
    let child_sub = host_path(&[base, sub]);
    let sibling_path = host_path(&[sibling.as_str()]);
    let parent_escape = host_parent_path("wardline");
    let traversal = host_traversal_escape(base);

    let parent = root_ca
        .issue_root(
            "root-fs-write",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            3,
            vec![CapabilityScope::FsWrite {
                root: parent_root.clone(),
            }],
        )
        .unwrap();

    // Narrowing FsWrite -> FsWrite(sub) and downgrading FsWrite -> FsRead(sub) must succeed.
    let valid = mid_ca
        .delegate(
            &parent,
            "child-fs-write",
            leaf_ca.public_key_bytes(),
            now + 5,
            now + 400,
            IsolationLevel::L1,
            None,
            vec![
                CapabilityScope::FsWrite {
                    root: child_sub.clone(),
                },
                CapabilityScope::FsRead { root: child_sub },
            ],
        )
        .unwrap();
    assert!(verify_cert_chain(&root_ca.public_key_bytes(), &valid, None, now + 50).is_ok());

    // Sibling prefix collision, parent escape, traversal, and FsDelete escalation must fail.
    for bad_scope in [
        CapabilityScope::FsWrite { root: sibling_path },
        CapabilityScope::FsWrite {
            root: parent_escape,
        },
        CapabilityScope::FsWrite { root: traversal },
        CapabilityScope::FsDelete { root: parent_root },
    ] {
        let res = mid_ca.delegate(
            &parent,
            "bad-fs-write",
            leaf_ca.public_key_bytes(),
            now + 5,
            now + 400,
            IsolationLevel::L1,
            None,
            vec![bad_scope],
        );
        assert!(matches!(res, Err(CertError::AttenuationViolation(_))));
    }
}

fn run_fs_delete_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let base = *rng.pick(SEGMENTS);
    let sub = *rng.pick(SUBDIRS);
    let sibling = format!("{base}_other");
    let now = 1_750_200_000 + rng.range_u64(0, 10_000);

    let parent_root = host_path(&[base]);
    let child_sub = host_path(&[base, sub]);
    let sibling_path = host_path(&[sibling.as_str()]);
    let parent_escape = host_parent_path("wardline");
    let traversal = host_traversal_escape(base);

    let parent = root_ca
        .issue_root(
            "root-fs-delete",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            3,
            vec![CapabilityScope::FsDelete {
                root: parent_root.clone(),
            }],
        )
        .unwrap();

    let valid = mid_ca
        .delegate(
            &parent,
            "child-fs-delete",
            leaf_ca.public_key_bytes(),
            now + 5,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsDelete { root: child_sub }],
        )
        .unwrap();
    assert!(verify_cert_chain(&root_ca.public_key_bytes(), &valid, None, now + 50).is_ok());

    for bad_scope in [
        CapabilityScope::FsDelete { root: sibling_path },
        CapabilityScope::FsDelete {
            root: parent_escape,
        },
        CapabilityScope::FsDelete { root: traversal },
        CapabilityScope::FsWrite { root: parent_root },
    ] {
        let res = mid_ca.delegate(
            &parent,
            "bad-fs-delete",
            leaf_ca.public_key_bytes(),
            now + 5,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![bad_scope],
        );
        assert!(matches!(res, Err(CertError::AttenuationViolation(_))));
    }
}

fn run_exec_valid_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let bin = *rng.pick(ALLOWED_BINS);
    let now = 1_750_300_000 + rng.range_u64(0, 10_000);

    // Exact binary (including bare .exe suffix equivalence) succeeds.
    let exact_parent = root_ca
        .issue_root(
            "exec-exact",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Exec {
                binary: bin.to_string(),
            }],
        )
        .unwrap();
    let child_same = mid_ca
        .delegate(
            &exact_parent,
            "exec-same",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Exec {
                binary: format!("{bin}.exe"),
            }],
        )
        .unwrap();
    assert!(verify_cert_chain(&root_ca.public_key_bytes(), &child_same, None, now + 10).is_ok());

    // Wildcard '*' parent narrows to specific binary cleanly.
    let wildcard_parent = root_ca
        .issue_root(
            "exec-wild",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Exec {
                binary: "*".to_string(),
            }],
        )
        .unwrap();
    let narrowed = mid_ca
        .delegate(
            &wildcard_parent,
            "exec-narrowed",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Exec {
                binary: bin.to_string(),
            }],
        )
        .unwrap();
    assert!(verify_cert_chain(&root_ca.public_key_bytes(), &narrowed, None, now + 10).is_ok());
}

fn run_exec_reject_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let idx = (rng.next_u64() as usize) % ALLOWED_BINS.len();
    let allowed = ALLOWED_BINS[idx];
    let other_allowed = ALLOWED_BINS[(idx + 1) % ALLOWED_BINS.len()];
    let lolbin = *rng.pick(LOLBINS_AND_WRAPPERS);
    let now = 1_750_350_000 + rng.range_u64(0, 10_000);

    let parent = root_ca
        .issue_root(
            "exec-scoped",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Exec {
                binary: allowed.to_string(),
            }],
        )
        .unwrap();

    for forbidden in [
        other_allowed.to_string(),
        lolbin.to_string(),
        format!("{lolbin}.exe"),
        "*".to_string(),
        host_path(&["rogue", allowed]),
    ] {
        let res = mid_ca.delegate(
            &parent,
            "exec-escalate",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Exec { binary: forbidden }],
        );
        assert!(matches!(res, Err(CertError::AttenuationViolation(_))));
    }
}

fn run_net_host_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let idx = (rng.next_u64() as usize) % BASE_DOMAINS.len();
    let domain = BASE_DOMAINS[idx];
    let other_domain = BASE_DOMAINS[(idx + 1) % BASE_DOMAINS.len()];
    let sub = *rng.pick(SUB_LABELS);
    let now = 1_750_400_000 + rng.range_u64(0, 10_000);

    let parent_wild = root_ca
        .issue_root(
            "net-wild",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            3,
            vec![CapabilityScope::Net {
                host_pattern: format!("*.{domain}"),
                path_prefix: "/".into(),
                methods: vec![],
            }],
        )
        .unwrap();

    // Narrow wildcard -> concrete subdomain and narrower wildcard subdomain.
    for valid_host in [format!("{sub}.{domain}"), format!("*.{sub}.{domain}")] {
        let ok = mid_ca
            .delegate(
                &parent_wild,
                "net-sub",
                leaf_ca.public_key_bytes(),
                now + 1,
                now + 300,
                IsolationLevel::L1,
                None,
                vec![CapabilityScope::Net {
                    host_pattern: valid_host,
                    path_prefix: "/".into(),
                    methods: vec![],
                }],
            )
            .unwrap();
        assert!(verify_cert_chain(&root_ca.public_key_bytes(), &ok, None, now + 10).is_ok());
    }

    // Widening to other domain, suffix-spoofed domain, or bare '*' must fail.
    for bad_host in [
        other_domain.to_string(),
        format!("*.{other_domain}"),
        format!("evil{domain}"),
        "*".to_string(),
    ] {
        let res = mid_ca.delegate(
            &parent_wild,
            "net-bad-host",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: bad_host,
                path_prefix: "/".into(),
                methods: vec![],
            }],
        );
        assert!(matches!(res, Err(CertError::AttenuationViolation(_))));
    }

    // Exact host parent cannot widen to wildcard subdomain.
    let parent_exact = root_ca
        .issue_root(
            "net-exact",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::Net {
                host_pattern: format!("{sub}.{domain}"),
                path_prefix: "/".into(),
                methods: vec![],
            }],
        )
        .unwrap();
    let widen = mid_ca.delegate(
        &parent_exact,
        "net-widen",
        leaf_ca.public_key_bytes(),
        now + 1,
        now + 300,
        IsolationLevel::L1,
        None,
        vec![CapabilityScope::Net {
            host_pattern: format!("*.{domain}"),
            path_prefix: "/".into(),
            methods: vec![],
        }],
    );
    assert!(matches!(widen, Err(CertError::AttenuationViolation(_))));
}

fn run_net_path_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let domain = *rng.pick(BASE_DOMAINS);
    let seg1 = *rng.pick(URL_SEGMENTS);
    let seg2 = *rng.pick(SUBDIRS);
    let now = 1_750_450_000 + rng.range_u64(0, 10_000);

    let parent = root_ca
        .issue_root(
            "net-path-parent",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            3,
            vec![CapabilityScope::Net {
                host_pattern: domain.to_string(),
                path_prefix: format!("/{seg1}"),
                methods: vec![NetMethod::Get],
            }],
        )
        .unwrap();

    let valid = mid_ca
        .delegate(
            &parent,
            "net-path-child",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: domain.to_string(),
                path_prefix: format!("/{seg1}/{seg2}"),
                methods: vec![NetMethod::Get],
            }],
        )
        .unwrap();
    assert!(verify_cert_chain(&root_ca.public_key_bytes(), &valid, None, now + 10).is_ok());

    for bad_path in [
        "/".to_string(),
        format!("/{seg1}2"),
        format!("/{seg1}/../admin"),
        format!("/{seg1}/%2e%2e/secret"),
        format!("/{seg1}?inject=1"),
    ] {
        let res = mid_ca.delegate(
            &parent,
            "net-path-bad",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: domain.to_string(),
                path_prefix: bad_path,
                methods: vec![NetMethod::Get],
            }],
        );
        assert!(matches!(res, Err(CertError::AttenuationViolation(_))));
    }
}

fn run_net_methods_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let domain = *rng.pick(BASE_DOMAINS);
    let idx = (rng.next_u64() as usize) % ALL_METHODS.len();
    let m1 = ALL_METHODS[idx];
    let m2 = ALL_METHODS[(idx + 1) % ALL_METHODS.len()];
    let m_disallowed = ALL_METHODS[(idx + 2) % ALL_METHODS.len()];
    let now = 1_750_500_000 + rng.range_u64(0, 10_000);

    // Empty parent methods permit narrowing to any subset.
    let open_parent = root_ca
        .issue_root(
            "net-methods-open",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            3,
            vec![CapabilityScope::Net {
                host_pattern: domain.to_string(),
                path_prefix: "/".into(),
                methods: vec![],
            }],
        )
        .unwrap();
    let narrowed_from_open = mid_ca
        .delegate(
            &open_parent,
            "net-methods-subset",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: domain.to_string(),
                path_prefix: "/".into(),
                methods: vec![m1, m2],
            }],
        )
        .unwrap();
    assert!(verify_cert_chain(
        &root_ca.public_key_bytes(),
        &narrowed_from_open,
        None,
        now + 10
    )
    .is_ok());

    // Non-empty parent restricts child to non-empty subset; widening to [] or adding m_disallowed fails.
    let restricted_parent = root_ca
        .issue_root(
            "net-methods-restricted",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            3,
            vec![CapabilityScope::Net {
                host_pattern: domain.to_string(),
                path_prefix: "/".into(),
                methods: vec![m1, m2],
            }],
        )
        .unwrap();
    let ok_sub = mid_ca
        .delegate(
            &restricted_parent,
            "net-methods-ok",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: domain.to_string(),
                path_prefix: "/".into(),
                methods: vec![m1],
            }],
        )
        .unwrap();
    assert!(verify_cert_chain(&root_ca.public_key_bytes(), &ok_sub, None, now + 10).is_ok());

    for bad_methods in [vec![], vec![m_disallowed], vec![m1, m_disallowed]] {
        let res = mid_ca.delegate(
            &restricted_parent,
            "net-methods-bad",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::Net {
                host_pattern: domain.to_string(),
                path_prefix: "/".into(),
                methods: bad_methods,
            }],
        );
        assert!(matches!(res, Err(CertError::AttenuationViolation(_))));
    }
}

fn run_vault_grant_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let g1 = format!("grant_{}_{}", *rng.pick(SEGMENTS), seed);
    let g2 = format!("grant_{}_{}", *rng.pick(SUBDIRS), seed);
    let unknown = format!("grant_unknown_{seed}");
    let now = 1_750_550_000 + rng.range_u64(0, 10_000);

    let parent = root_ca
        .issue_root(
            "vault-parent",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            vec![
                CapabilityScope::VaultGrant {
                    grant_id: g1.clone(),
                },
                CapabilityScope::VaultGrant {
                    grant_id: g2.clone(),
                },
            ],
        )
        .unwrap();

    // Proper subset & empty scope list succeed.
    let child_sub = mid_ca
        .delegate(
            &parent,
            "vault-sub",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::VaultGrant {
                grant_id: g1.clone(),
            }],
        )
        .unwrap();
    assert!(verify_cert_chain(&root_ca.public_key_bytes(), &child_sub, None, now + 10).is_ok());

    // Adding an unknown grant must fail.
    let bad = mid_ca.delegate(
        &parent,
        "vault-escalate",
        leaf_ca.public_key_bytes(),
        now + 1,
        now + 300,
        IsolationLevel::L1,
        None,
        vec![
            CapabilityScope::VaultGrant { grant_id: g1 },
            CapabilityScope::VaultGrant { grant_id: unknown },
        ],
    );
    assert!(matches!(bad, Err(CertError::AttenuationViolation(_))));
}

fn run_min_isolation_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let p_idx = (rng.next_u64() as usize) % ALL_ISOLATIONS.len();
    let parent_iso = ALL_ISOLATIONS[p_idx];
    let now = 1_750_600_000 + rng.range_u64(0, 10_000);

    let parent = root_ca
        .issue_root(
            "iso-parent",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            parent_iso,
            None,
            2,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();

    for child_iso in [
        IsolationLevel::Unisolated,
        IsolationLevel::L0,
        IsolationLevel::L1,
        IsolationLevel::L1_5,
        IsolationLevel::L2,
    ] {
        let res = mid_ca.delegate(
            &parent,
            "iso-child",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            child_iso,
            None,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        );
        if child_iso >= parent_iso {
            let chain = res.unwrap();
            assert!(verify_cert_chain(&root_ca.public_key_bytes(), &chain, None, now + 10).is_ok());
        } else {
            assert!(matches!(res, Err(CertError::AttenuationViolation(_))));
        }
    }
}

fn run_expiry_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let issued = 1_750_650_000 + rng.range_u64(100, 10_000);
    let ttl = rng.range_u64(120, 3600);
    let expires = issued + ttl;

    let parent = root_ca
        .issue_root(
            "exp-parent",
            mid_ca.public_key_bytes(),
            issued,
            expires,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();

    // Equal or shorter expiry within [issued, expires] succeeds.
    let child_issued = issued + rng.range_u64(0, ttl / 4);
    let child_exp_ok = expires - rng.range_u64(0, ttl / 4);
    let ok = mid_ca
        .delegate(
            &parent,
            "exp-child-ok",
            leaf_ca.public_key_bytes(),
            child_issued,
            child_exp_ok,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    assert!(verify_cert_chain(&root_ca.public_key_bytes(), &ok, None, child_issued).is_ok());

    // Extending expiry beyond parent fails.
    let extend_delta = rng.range_u64(1, 500);
    let bad_ext = mid_ca.delegate(
        &parent,
        "exp-child-ext",
        leaf_ca.public_key_bytes(),
        issued,
        expires + extend_delta,
        IsolationLevel::L1,
        None,
        vec![CapabilityScope::FsRead { root: ".".into() }],
    );
    assert!(matches!(bad_ext, Err(CertError::AttenuationViolation(_))));

    // Predating parent issued_at fails.
    let bad_predate = mid_ca.delegate(
        &parent,
        "exp-child-predate",
        leaf_ca.public_key_bytes(),
        issued - 1,
        expires,
        IsolationLevel::L1,
        None,
        vec![CapabilityScope::FsRead { root: ".".into() }],
    );
    assert!(matches!(
        bad_predate,
        Err(CertError::AttenuationViolation(_))
    ));

    // Zero or negative lifetime (expires <= issued) fails.
    let bad_inverted = mid_ca.delegate(
        &parent,
        "exp-child-inv",
        leaf_ca.public_key_bytes(),
        issued + 50,
        issued + 50,
        IsolationLevel::L1,
        None,
        vec![CapabilityScope::FsRead { root: ".".into() }],
    );
    assert!(matches!(
        bad_inverted,
        Err(CertError::AttenuationViolation(_))
    ));
}

fn run_delegation_depth_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let depth = rng.range_u64(1, 5) as u8;
    let now = 1_750_700_000 + rng.range_u64(0, 10_000);
    let mut authorities = Vec::new();
    for _ in 0..=(depth as usize + 2) {
        authorities.push(rng.next_authority());
    }

    let mut chain = authorities[0]
        .issue_root(
            "depth-0",
            authorities[1].public_key_bytes(),
            now,
            now + 1000,
            IsolationLevel::L1,
            None,
            depth,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();

    for hop in 1..=(depth as usize) {
        let prev_remaining = chain.nodes.last().unwrap().claim.delegation_depth_remaining;
        chain = authorities[hop]
            .delegate(
                &chain,
                format!("depth-{hop}"),
                authorities[hop + 1].public_key_bytes(),
                now + hop as u64,
                now + 1000 - hop as u64,
                IsolationLevel::L1,
                None,
                vec![CapabilityScope::FsRead { root: ".".into() }],
            )
            .unwrap();
        let next_remaining = chain.nodes.last().unwrap().claim.delegation_depth_remaining;
        assert_eq!(next_remaining, prev_remaining - 1);
    }

    assert_eq!(
        chain.nodes.last().unwrap().claim.delegation_depth_remaining,
        0
    );
    assert!(verify_cert_chain(&authorities[0].public_key_bytes(), &chain, None, now + 10).is_ok());

    // Delegating at depth 0 must be rejected.
    let exhausted = authorities[depth as usize + 1].delegate(
        &chain,
        "depth-exhausted",
        authorities[depth as usize + 2].public_key_bytes(),
        now + 10,
        now + 500,
        IsolationLevel::L1,
        None,
        vec![CapabilityScope::FsRead { root: ".".into() }],
    );
    assert!(matches!(exhausted, Err(CertError::AttenuationViolation(_))));
}

fn run_arch_constraint_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let now = 1_750_750_000 + rng.range_u64(0, 10_000);
    let pinned = if (seed & 1) == 0 {
        TargetArch::X64
    } else {
        TargetArch::Arm64
    };
    let opposite = if pinned == TargetArch::X64 {
        TargetArch::Arm64
    } else {
        TargetArch::X64
    };

    // Unconstrained parent (None) can narrow to Some(pinned) or stay None.
    let open = root_ca
        .issue_root(
            "arch-open",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let narrowed = mid_ca
        .delegate(
            &open,
            "arch-narrow",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            Some(pinned),
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let claim = verify_cert_chain(&root_ca.public_key_bytes(), &narrowed, None, now + 10).unwrap();
    assert_eq!(claim.arch_constraint, Some(pinned));

    // Pinned parent preserves Some(pinned), rejects None (widening) and Some(opposite) (switching).
    let fixed = root_ca
        .issue_root(
            "arch-fixed",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            Some(pinned),
            2,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let same = mid_ca
        .delegate(
            &fixed,
            "arch-same",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            Some(pinned),
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    assert!(verify_cert_chain(&root_ca.public_key_bytes(), &same, None, now + 10).is_ok());

    for bad_arch in [None, Some(opposite)] {
        let res = mid_ca.delegate(
            &fixed,
            "arch-bad",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            bad_arch,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        );
        assert!(matches!(res, Err(CertError::AttenuationViolation(_))));
    }
}

fn run_budget_bytes_property(seed: u64) {
    let mut rng = SeededRng::new(seed);
    let root_ca = rng.next_authority();
    let mid_ca = rng.next_authority();
    let leaf_ca = rng.next_authority();
    let now = 1_750_800_000 + rng.range_u64(0, 10_000);
    let parent_cap = rng.range_u64(4096, 1_048_576);
    let child_cap = rng.range_u64(1, parent_cap);
    let over_cap = parent_cap + rng.range_u64(1, 65_536);

    // Unbounded parent can introduce a cap.
    let unbounded = root_ca
        .issue_root_with_budget(
            "budget-open",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            None,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let capped = mid_ca
        .delegate_with_budget(
            &unbounded,
            "budget-capped",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            Some(parent_cap),
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    assert_eq!(
        verify_cert_chain(&root_ca.public_key_bytes(), &capped, None, now + 10)
            .unwrap()
            .budget_bytes,
        Some(parent_cap)
    );

    // Bounded parent allows <= cap, rejects None (removing cap) and > cap.
    let bounded = root_ca
        .issue_root_with_budget(
            "budget-bounded",
            mid_ca.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            Some(parent_cap),
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let narrower = mid_ca
        .delegate_with_budget(
            &bounded,
            "budget-narrow",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            Some(child_cap),
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    assert!(verify_cert_chain(&root_ca.public_key_bytes(), &narrower, None, now + 10).is_ok());

    for bad_budget in [None, Some(over_cap)] {
        let res = mid_ca.delegate_with_budget(
            &bounded,
            "budget-bad",
            leaf_ca.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            bad_budget,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        );
        assert!(matches!(res, Err(CertError::AttenuationViolation(_))));
    }
}

macro_rules! seeded_property_tests {
    ($fn_name:ident => $( $test_name:ident : $seed:expr ),+ $(,)?) => {
        $(
            #[test]
            fn $test_name() {
                $fn_name($seed);
            }
        )+
    };
}

// 10 FsRead seeded property tests
seeded_property_tests!(run_fs_read_property =>
    prop_fs_read_attenuation_seed_01: 0x1001,
    prop_fs_read_attenuation_seed_02: 0x1002,
    prop_fs_read_attenuation_seed_03: 0x1003,
    prop_fs_read_attenuation_seed_04: 0x1004,
    prop_fs_read_attenuation_seed_05: 0x1005,
    prop_fs_read_attenuation_seed_06: 0x1006,
    prop_fs_read_attenuation_seed_07: 0x1007,
    prop_fs_read_attenuation_seed_08: 0x1008,
    prop_fs_read_attenuation_seed_09: 0x1009,
    prop_fs_read_attenuation_seed_10: 0x100A,
);

// 10 FsWrite seeded property tests
seeded_property_tests!(run_fs_write_property =>
    prop_fs_write_attenuation_seed_01: 0x2001,
    prop_fs_write_attenuation_seed_02: 0x2002,
    prop_fs_write_attenuation_seed_03: 0x2003,
    prop_fs_write_attenuation_seed_04: 0x2004,
    prop_fs_write_attenuation_seed_05: 0x2005,
    prop_fs_write_attenuation_seed_06: 0x2006,
    prop_fs_write_attenuation_seed_07: 0x2007,
    prop_fs_write_attenuation_seed_08: 0x2008,
    prop_fs_write_attenuation_seed_09: 0x2009,
    prop_fs_write_attenuation_seed_10: 0x200A,
);

// 10 FsDelete seeded property tests
seeded_property_tests!(run_fs_delete_property =>
    prop_fs_delete_attenuation_seed_01: 0x3001,
    prop_fs_delete_attenuation_seed_02: 0x3002,
    prop_fs_delete_attenuation_seed_03: 0x3003,
    prop_fs_delete_attenuation_seed_04: 0x3004,
    prop_fs_delete_attenuation_seed_05: 0x3005,
    prop_fs_delete_attenuation_seed_06: 0x3006,
    prop_fs_delete_attenuation_seed_07: 0x3007,
    prop_fs_delete_attenuation_seed_08: 0x3008,
    prop_fs_delete_attenuation_seed_09: 0x3009,
    prop_fs_delete_attenuation_seed_10: 0x300A,
);

// 16 Exec seeded property tests (8 valid + 8 reject)
seeded_property_tests!(run_exec_valid_property =>
    prop_exec_same_binary_and_wildcard_seed_01: 0x4001,
    prop_exec_same_binary_and_wildcard_seed_02: 0x4002,
    prop_exec_same_binary_and_wildcard_seed_03: 0x4003,
    prop_exec_same_binary_and_wildcard_seed_04: 0x4004,
    prop_exec_same_binary_and_wildcard_seed_05: 0x4005,
    prop_exec_same_binary_and_wildcard_seed_06: 0x4006,
    prop_exec_same_binary_and_wildcard_seed_07: 0x4007,
    prop_exec_same_binary_and_wildcard_seed_08: 0x4008,
);

seeded_property_tests!(run_exec_reject_property =>
    prop_exec_reject_different_and_lolbin_seed_01: 0x4101,
    prop_exec_reject_different_and_lolbin_seed_02: 0x4102,
    prop_exec_reject_different_and_lolbin_seed_03: 0x4103,
    prop_exec_reject_different_and_lolbin_seed_04: 0x4104,
    prop_exec_reject_different_and_lolbin_seed_05: 0x4105,
    prop_exec_reject_different_and_lolbin_seed_06: 0x4106,
    prop_exec_reject_different_and_lolbin_seed_07: 0x4107,
    prop_exec_reject_different_and_lolbin_seed_08: 0x4108,
);

// 24 Net seeded property tests (8 host + 8 path + 8 methods)
seeded_property_tests!(run_net_host_property =>
    prop_net_host_wildcard_narrowing_seed_01: 0x5001,
    prop_net_host_wildcard_narrowing_seed_02: 0x5002,
    prop_net_host_wildcard_narrowing_seed_03: 0x5003,
    prop_net_host_wildcard_narrowing_seed_04: 0x5004,
    prop_net_host_wildcard_narrowing_seed_05: 0x5005,
    prop_net_host_wildcard_narrowing_seed_06: 0x5006,
    prop_net_host_wildcard_narrowing_seed_07: 0x5007,
    prop_net_host_wildcard_narrowing_seed_08: 0x5008,
);

seeded_property_tests!(run_net_path_property =>
    prop_net_path_prefix_narrowing_seed_01: 0x5101,
    prop_net_path_prefix_narrowing_seed_02: 0x5102,
    prop_net_path_prefix_narrowing_seed_03: 0x5103,
    prop_net_path_prefix_narrowing_seed_04: 0x5104,
    prop_net_path_prefix_narrowing_seed_05: 0x5105,
    prop_net_path_prefix_narrowing_seed_06: 0x5106,
    prop_net_path_prefix_narrowing_seed_07: 0x5107,
    prop_net_path_prefix_narrowing_seed_08: 0x5108,
);

seeded_property_tests!(run_net_methods_property =>
    prop_net_methods_narrowing_seed_01: 0x5201,
    prop_net_methods_narrowing_seed_02: 0x5202,
    prop_net_methods_narrowing_seed_03: 0x5203,
    prop_net_methods_narrowing_seed_04: 0x5204,
    prop_net_methods_narrowing_seed_05: 0x5205,
    prop_net_methods_narrowing_seed_06: 0x5206,
    prop_net_methods_narrowing_seed_07: 0x5207,
    prop_net_methods_narrowing_seed_08: 0x5208,
);

// 10 VaultGrant seeded property tests
seeded_property_tests!(run_vault_grant_property =>
    prop_vault_grant_subset_seed_01: 0x6001,
    prop_vault_grant_subset_seed_02: 0x6002,
    prop_vault_grant_subset_seed_03: 0x6003,
    prop_vault_grant_subset_seed_04: 0x6004,
    prop_vault_grant_subset_seed_05: 0x6005,
    prop_vault_grant_subset_seed_06: 0x6006,
    prop_vault_grant_subset_seed_07: 0x6007,
    prop_vault_grant_subset_seed_08: 0x6008,
    prop_vault_grant_subset_seed_09: 0x6009,
    prop_vault_grant_subset_seed_10: 0x600A,
);

// 10 min_isolation seeded property tests
seeded_property_tests!(run_min_isolation_property =>
    prop_min_isolation_monotonic_seed_01: 0x7001,
    prop_min_isolation_monotonic_seed_02: 0x7002,
    prop_min_isolation_monotonic_seed_03: 0x7003,
    prop_min_isolation_monotonic_seed_04: 0x7004,
    prop_min_isolation_monotonic_seed_05: 0x7005,
    prop_min_isolation_monotonic_seed_06: 0x7006,
    prop_min_isolation_monotonic_seed_07: 0x7007,
    prop_min_isolation_monotonic_seed_08: 0x7008,
    prop_min_isolation_monotonic_seed_09: 0x7009,
    prop_min_isolation_monotonic_seed_10: 0x700A,
);

// 10 expiry & not-before seeded property tests
seeded_property_tests!(run_expiry_property =>
    prop_expiry_and_not_before_seed_01: 0x8001,
    prop_expiry_and_not_before_seed_02: 0x8002,
    prop_expiry_and_not_before_seed_03: 0x8003,
    prop_expiry_and_not_before_seed_04: 0x8004,
    prop_expiry_and_not_before_seed_05: 0x8005,
    prop_expiry_and_not_before_seed_06: 0x8006,
    prop_expiry_and_not_before_seed_07: 0x8007,
    prop_expiry_and_not_before_seed_08: 0x8008,
    prop_expiry_and_not_before_seed_09: 0x8009,
    prop_expiry_and_not_before_seed_10: 0x800A,
);

// 8 delegation_depth_remaining seeded property tests
seeded_property_tests!(run_delegation_depth_property =>
    prop_delegation_depth_seed_01: 0x9001,
    prop_delegation_depth_seed_02: 0x9002,
    prop_delegation_depth_seed_03: 0x9003,
    prop_delegation_depth_seed_04: 0x9004,
    prop_delegation_depth_seed_05: 0x9005,
    prop_delegation_depth_seed_06: 0x9006,
    prop_delegation_depth_seed_07: 0x9007,
    prop_delegation_depth_seed_08: 0x9008,
);

// 8 arch_constraint seeded property tests
seeded_property_tests!(run_arch_constraint_property =>
    prop_arch_constraint_seed_01: 0xA001,
    prop_arch_constraint_seed_02: 0xA002,
    prop_arch_constraint_seed_03: 0xA003,
    prop_arch_constraint_seed_04: 0xA004,
    prop_arch_constraint_seed_05: 0xA005,
    prop_arch_constraint_seed_06: 0xA006,
    prop_arch_constraint_seed_07: 0xA007,
    prop_arch_constraint_seed_08: 0xA008,
);

// 8 budget_bytes seeded property tests
seeded_property_tests!(run_budget_bytes_property =>
    prop_budget_bytes_seed_01: 0xB001,
    prop_budget_bytes_seed_02: 0xB002,
    prop_budget_bytes_seed_03: 0xB003,
    prop_budget_bytes_seed_04: 0xB004,
    prop_budget_bytes_seed_05: 0xB005,
    prop_budget_bytes_seed_06: 0xB006,
    prop_budget_bytes_seed_07: 0xB007,
    prop_budget_bytes_seed_08: 0xB008,
);

// ---- Bespoke Multi-Hop, Subtree Revocation & Strict Verification Tests (20 tests) ----

struct FourLevelTree {
    root_pk: [u8; 32],
    leaf_a: WardCertChain,
    sibling_b: WardCertChain,
    now: u64,
}

fn build_four_level_tree(seed: u64) -> FourLevelTree {
    let mut rng = SeededRng::new(seed);
    let root = rng.next_authority();
    let l1_a = rng.next_authority();
    let l2_a = rng.next_authority();
    let l3_a = rng.next_authority();
    let l4_a = rng.next_authority();
    let l2_b = rng.next_authority();
    let now = 1_760_000_000;

    let c0 = root
        .issue_root_with_budget(
            "root-org",
            l1_a.public_key_bytes(),
            now,
            now + 3600,
            IsolationLevel::L0,
            None,
            5,
            Some(1_000_000),
            vec![
                CapabilityScope::FsWrite {
                    root: host_path(&["repo"]),
                },
                CapabilityScope::Net {
                    host_pattern: "*.github.com".into(),
                    path_prefix: "/".into(),
                    methods: vec![NetMethod::Get, NetMethod::Post],
                },
            ],
        )
        .unwrap();

    let c1_a = l1_a
        .delegate_with_budget(
            &c0,
            "team-a",
            l2_a.public_key_bytes(),
            now + 10,
            now + 2400,
            IsolationLevel::L1,
            Some(TargetArch::X64),
            Some(500_000),
            vec![
                CapabilityScope::FsWrite {
                    root: host_path(&["repo", "src"]),
                },
                CapabilityScope::Net {
                    host_pattern: "api.github.com".into(),
                    path_prefix: "/repos".into(),
                    methods: vec![NetMethod::Get, NetMethod::Post],
                },
            ],
        )
        .unwrap();

    let c2_a = l2_a
        .delegate_with_budget(
            &c1_a,
            "worker-a",
            l3_a.public_key_bytes(),
            now + 20,
            now + 1200,
            IsolationLevel::L1_5,
            Some(TargetArch::X64),
            Some(100_000),
            vec![
                CapabilityScope::FsRead {
                    root: host_path(&["repo", "src", "core"]),
                },
                CapabilityScope::Net {
                    host_pattern: "api.github.com".into(),
                    path_prefix: "/repos/wardline".into(),
                    methods: vec![NetMethod::Get],
                },
            ],
        )
        .unwrap();

    let leaf_a = l3_a
        .delegate_with_budget(
            &c2_a,
            "step-leaf-a",
            l4_a.public_key_bytes(),
            now + 30,
            now + 600,
            IsolationLevel::L2,
            Some(TargetArch::X64),
            Some(16_384),
            vec![CapabilityScope::Net {
                host_pattern: "api.github.com".into(),
                path_prefix: "/repos/wardline/releases".into(),
                methods: vec![NetMethod::Get],
            }],
        )
        .unwrap();

    let sibling_b = l1_a
        .delegate_with_budget(
            &c0,
            "team-b-sibling",
            l2_b.public_key_bytes(),
            now + 10,
            now + 2000,
            IsolationLevel::L1,
            None,
            Some(250_000),
            vec![CapabilityScope::FsRead {
                root: host_path(&["repo", "docs"]),
            }],
        )
        .unwrap();

    FourLevelTree {
        root_pk: root.public_key_bytes(),
        leaf_a,
        sibling_b,
        now: now + 100,
    }
}

#[test]
fn multihop_3level_valid_chain_verifies() {
    let mut rng = SeededRng::new(0xC001);
    let root = rng.next_authority();
    let mid = rng.next_authority();
    let sub = rng.next_authority();
    let leaf = rng.next_authority();
    let now = 1_760_000_000;

    let c0 = root
        .issue_root(
            "l0",
            mid.public_key_bytes(),
            now,
            now + 900,
            IsolationLevel::L0,
            None,
            4,
            vec![CapabilityScope::FsWrite {
                root: host_path(&["ws"]),
            }],
        )
        .unwrap();
    let c1 = mid
        .delegate(
            &c0,
            "l1",
            sub.public_key_bytes(),
            now + 5,
            now + 600,
            IsolationLevel::L1,
            Some(TargetArch::X64),
            vec![CapabilityScope::FsWrite {
                root: host_path(&["ws", "sub"]),
            }],
        )
        .unwrap();
    let c2 = sub
        .delegate(
            &c1,
            "l2",
            leaf.public_key_bytes(),
            now + 10,
            now + 300,
            IsolationLevel::L1_5,
            Some(TargetArch::X64),
            vec![CapabilityScope::FsRead {
                root: host_path(&["ws", "sub", "deep"]),
            }],
        )
        .unwrap();

    assert_eq!(c2.nodes.len(), 3);
    let claim = verify_cert_chain(&root.public_key_bytes(), &c2, None, now + 50).unwrap();
    assert_eq!(claim.subject, "l2");
    assert_eq!(claim.lineage.len(), 2);
    assert_eq!(claim.min_isolation, IsolationLevel::L1_5);
}

#[test]
fn multihop_4level_valid_chain_verifies() {
    let tree = build_four_level_tree(0xC002);
    assert_eq!(tree.leaf_a.nodes.len(), 4);
    let claim = verify_cert_chain(&tree.root_pk, &tree.leaf_a, None, tree.now).unwrap();
    assert_eq!(claim.subject, "step-leaf-a");
    assert_eq!(claim.min_isolation, IsolationLevel::L2);
    assert_eq!(claim.budget_bytes, Some(16_384));
    assert_eq!(claim.lineage.len(), 3);
}

#[test]
fn multihop_4level_crl_revoke_root_invalidates_leaf() {
    let tmp = TempDirGuard::new("crl_root");
    let tree = build_four_level_tree(0xC003);
    let crl = CrlStore::open(&tmp.path().join("crl.redb")).unwrap();
    let root_id = tree.leaf_a.nodes[0].claim.cert_id;
    crl.revoke(root_id, tree.now, "root compromised").unwrap();

    let err = verify_cert_chain(&tree.root_pk, &tree.leaf_a, Some(&crl), tree.now).unwrap_err();
    assert!(matches!(err, CertError::Revoked(id) if id == root_id));
}

#[test]
fn multihop_4level_crl_revoke_level1_invalidates_leaf() {
    let tmp = TempDirGuard::new("crl_l1");
    let tree = build_four_level_tree(0xC004);
    let crl = CrlStore::open(&tmp.path().join("crl.redb")).unwrap();
    let l1_id = tree.leaf_a.nodes[1].claim.cert_id;
    crl.revoke(l1_id, tree.now, "team-a revoked").unwrap();

    let err = verify_cert_chain(&tree.root_pk, &tree.leaf_a, Some(&crl), tree.now).unwrap_err();
    assert!(matches!(err, CertError::Revoked(id) if id == l1_id));
}

#[test]
fn multihop_4level_crl_revoke_level2_invalidates_leaf() {
    let tmp = TempDirGuard::new("crl_l2");
    let tree = build_four_level_tree(0xC005);
    let crl = CrlStore::open(&tmp.path().join("crl.redb")).unwrap();
    let l2_id = tree.leaf_a.nodes[2].claim.cert_id;
    crl.revoke(l2_id, tree.now, "worker-a revoked").unwrap();

    let err = verify_cert_chain(&tree.root_pk, &tree.leaf_a, Some(&crl), tree.now).unwrap_err();
    assert!(matches!(err, CertError::Revoked(id) if id == l2_id));
}

#[test]
fn multihop_4level_crl_revoke_leaf_invalidates_leaf() {
    let tmp = TempDirGuard::new("crl_leaf");
    let tree = build_four_level_tree(0xC006);
    let crl = CrlStore::open(&tmp.path().join("crl.redb")).unwrap();
    let leaf_id = tree.leaf_a.nodes[3].claim.cert_id;
    crl.revoke(leaf_id, tree.now, "leaf revoked").unwrap();

    let err = verify_cert_chain(&tree.root_pk, &tree.leaf_a, Some(&crl), tree.now).unwrap_err();
    assert!(matches!(err, CertError::Revoked(id) if id == leaf_id));
}

#[test]
fn multihop_4level_crl_revoke_sibling_keeps_other_branch_valid() {
    let tmp = TempDirGuard::new("crl_sib");
    let tree = build_four_level_tree(0xC007);
    let crl = CrlStore::open(&tmp.path().join("crl.redb")).unwrap();
    let sib_id = tree.sibling_b.nodes[1].claim.cert_id;
    crl.revoke(sib_id, tree.now, "sibling-b revoked").unwrap();

    assert!(verify_cert_chain(&tree.root_pk, &tree.leaf_a, Some(&crl), tree.now).is_ok());
    let err = verify_cert_chain(&tree.root_pk, &tree.sibling_b, Some(&crl), tree.now).unwrap_err();
    assert!(matches!(err, CertError::Revoked(id) if id == sib_id));
}

#[test]
fn multihop_4level_json_revocation_root_invalidates_leaf() {
    let tmp = TempDirGuard::new("json_root");
    let tree = build_four_level_tree(0xC008);
    let json_path = tmp.path().join("revocations.json");
    let root_id = tree.leaf_a.nodes[0].claim.cert_id;

    let mut rev = RevocationList::default();
    rev.add(root_id);
    rev.save_json_file(&json_path).unwrap();
    let loaded = RevocationList::from_json_file(&json_path).unwrap();

    let err = verify_cert_chain_with_revocations(
        &tree.root_pk,
        &tree.leaf_a,
        None,
        Some(&loaded),
        tree.now,
    )
    .unwrap_err();
    assert!(matches!(err, CertError::Revoked(id) if id == root_id));
}

#[test]
fn multihop_4level_json_revocation_intermediate_invalidates_leaf() {
    let tmp = TempDirGuard::new("json_mid");
    let tree = build_four_level_tree(0xC009);
    let json_path = tmp.path().join("revocations.json");
    let mid_id = tree.leaf_a.nodes[1].claim.cert_id;

    let mut rev = RevocationList::default();
    rev.add(mid_id);
    rev.save_json_file(&json_path).unwrap();
    let loaded = RevocationList::from_json_file(&json_path).unwrap();

    let err = verify_cert_chain_with_revocations(
        &tree.root_pk,
        &tree.leaf_a,
        None,
        Some(&loaded),
        tree.now,
    )
    .unwrap_err();
    assert!(matches!(err, CertError::Revoked(id) if id == mid_id));
}

#[test]
fn multihop_4level_json_revocation_sibling_preserves_other_branch() {
    let tmp = TempDirGuard::new("json_sib");
    let tree = build_four_level_tree(0xC00A);
    let json_path = tmp.path().join("revocations.json");
    let l1_a_id = tree.leaf_a.nodes[1].claim.cert_id;

    let mut rev = RevocationList::default();
    rev.add(l1_a_id);
    rev.save_json_file(&json_path).unwrap();
    let loaded = RevocationList::from_json_file(&json_path).unwrap();

    assert!(verify_cert_chain_with_revocations(
        &tree.root_pk,
        &tree.leaf_a,
        None,
        Some(&loaded),
        tree.now,
    )
    .is_err());
    assert!(verify_cert_chain_with_revocations(
        &tree.root_pk,
        &tree.sibling_b,
        None,
        Some(&loaded),
        tree.now,
    )
    .is_ok());
}

#[test]
fn multihop_max_chain_depth_exact_boundary_and_overflow() {
    let mut rng = SeededRng::new(0xC00B);
    let now = 1_760_000_000;
    let mut auths = Vec::new();
    for _ in 0..=(MAX_CHAIN_DEPTH + 1) {
        auths.push(rng.next_authority());
    }

    let mut chain = auths[0]
        .issue_root(
            "hop-0",
            auths[1].public_key_bytes(),
            now,
            now + 3600,
            IsolationLevel::L0,
            None,
            (MAX_CHAIN_DEPTH + 5) as u8,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();

    for i in 1..MAX_CHAIN_DEPTH {
        chain = auths[i]
            .delegate(
                &chain,
                format!("hop-{i}"),
                auths[i + 1].public_key_bytes(),
                now + i as u64,
                now + 3600,
                IsolationLevel::L0,
                None,
                vec![CapabilityScope::FsRead { root: ".".into() }],
            )
            .unwrap();
    }
    assert_eq!(chain.nodes.len(), MAX_CHAIN_DEPTH);
    assert!(verify_cert_chain(&auths[0].public_key_bytes(), &chain, None, now + 20).is_ok());

    // Delegating past MAX_CHAIN_DEPTH fails, and artificially oversized chain fails verify.
    assert!(matches!(
        auths[MAX_CHAIN_DEPTH].delegate(
            &chain,
            "too-deep",
            auths[MAX_CHAIN_DEPTH + 1].public_key_bytes(),
            now + 20,
            now + 3600,
            IsolationLevel::L0,
            None,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        ),
        Err(CertError::AttenuationViolation(_))
    ));
    let mut oversized = chain.clone();
    oversized.nodes.push(chain.nodes[0].clone());
    assert!(matches!(
        verify_cert_chain(&auths[0].public_key_bytes(), &oversized, None, now + 20),
        Err(CertError::AttenuationViolation(_))
    ));
}

#[test]
fn verify_strict_rejects_empty_chain() {
    let root = CertAuthority::from_seed([0x11; 32]);
    let empty = WardCertChain { nodes: Vec::new() };
    let err = verify_cert_chain(&root.public_key_bytes(), &empty, None, 1_760_000_000).unwrap_err();
    assert!(matches!(err, CertError::EmptyChain));
}

#[test]
fn verify_strict_rejects_forged_root_signature_bitflip() {
    let tree = build_four_level_tree(0xC00D);
    let mut forged = tree.leaf_a.clone();
    forged.nodes[0].signature[0] ^= 0x01;
    let err = verify_cert_chain(&tree.root_pk, &forged, None, tree.now).unwrap_err();
    assert!(matches!(err, CertError::InvalidSignature));
}

#[test]
fn verify_strict_rejects_forged_leaf_signature_bitflip() {
    let tree = build_four_level_tree(0xC00E);
    let mut forged = tree.leaf_a.clone();
    let last = forged.nodes.last_mut().unwrap();
    last.signature[63] ^= 0x80;
    let err = verify_cert_chain(&tree.root_pk, &forged, None, tree.now).unwrap_err();
    assert!(matches!(err, CertError::InvalidSignature));
}

#[test]
fn verify_strict_rejects_truncated_signature() {
    let tree = build_four_level_tree(0xC00F);
    let mut forged = tree.leaf_a.clone();
    forged.nodes[1].signature.truncate(32);
    let err = verify_cert_chain(&tree.root_pk, &forged, None, tree.now).unwrap_err();
    assert!(matches!(err, CertError::InvalidSignature));
}

#[test]
fn verify_strict_rejects_wrong_root_authority_pubkey() {
    let tree = build_four_level_tree(0xC010);
    let rogue = CertAuthority::from_seed([0xEE; 32]);
    let err =
        verify_cert_chain(&rogue.public_key_bytes(), &tree.leaf_a, None, tree.now).unwrap_err();
    assert!(matches!(err, CertError::InvalidSignature));
}

#[test]
fn verify_strict_rejects_mismatched_holder_pubkey_on_delegate() {
    let mut rng = SeededRng::new(0xC011);
    let root = rng.next_authority();
    let real_holder = rng.next_authority();
    let impostor = rng.next_authority();
    let leaf = rng.next_authority();
    let now = 1_760_000_000;

    let parent = root
        .issue_root(
            "root",
            real_holder.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            2,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();

    let err = impostor
        .delegate(
            &parent,
            "forged-delegate",
            leaf.public_key_bytes(),
            now + 1,
            now + 300,
            IsolationLevel::L1,
            None,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap_err();
    assert!(matches!(err, CertError::InvalidSignature));
}

#[test]
fn verify_strict_rejects_expired_and_not_yet_valid_certs() {
    let mut rng = SeededRng::new(0xC012);
    let root = rng.next_authority();
    let holder = rng.next_authority();
    let issued = 1_760_001_000;
    let expires = 1_760_002_000;

    let chain = root
        .issue_root(
            "bounded-time",
            holder.public_key_bytes(),
            issued,
            expires,
            IsolationLevel::L1,
            None,
            1,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();

    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &chain, None, issued - 1),
        Err(CertError::NotYetValid { .. })
    ));
    assert!(verify_cert_chain(&root.public_key_bytes(), &chain, None, issued).is_ok());
    assert!(verify_cert_chain(&root.public_key_bytes(), &chain, None, expires).is_ok());
    assert!(matches!(
        verify_cert_chain(&root.public_key_bytes(), &chain, None, expires + 1),
        Err(CertError::Expired { .. })
    ));
}

#[test]
fn verify_strict_rejects_duplicate_cert_id_cycle() {
    let root = CertAuthority::from_seed([0x42; 32]);
    let now = 1_760_000_000;
    // Self-held root allows replaying node[0] as node[1] with a valid Ed25519 signature,
    // exercising the cyclic cert_id detection directly after verify_sig succeeds.
    let self_held = root
        .issue_root(
            "self-held",
            root.public_key_bytes(),
            now,
            now + 600,
            IsolationLevel::L1,
            None,
            3,
            vec![CapabilityScope::FsRead { root: ".".into() }],
        )
        .unwrap();
    let cyclic = WardCertChain {
        nodes: vec![self_held.nodes[0].clone(), self_held.nodes[0].clone()],
    };
    let err = verify_cert_chain(&root.public_key_bytes(), &cyclic, None, now + 10).unwrap_err();
    assert!(matches!(err, CertError::AttenuationViolation(_)));
}

#[test]
fn verify_strict_rejects_tampered_claim_and_corrupted_lineage() {
    let tree = build_four_level_tree(0xC014);

    // Mutating root parent_id hits structural root check immediately.
    let mut bad_root = tree.leaf_a.clone();
    bad_root.nodes[0].claim.parent_id = Some(Uuid::new_v4());
    assert!(matches!(
        verify_cert_chain(&tree.root_pk, &bad_root, None, tree.now),
        Err(CertError::AttenuationViolation(_))
    ));

    // Mutating intermediate lineage or scope breaks Ed25519 signature.
    let mut bad_lineage = tree.leaf_a.clone();
    bad_lineage.nodes[2].claim.lineage.clear();
    assert!(matches!(
        verify_cert_chain(&tree.root_pk, &bad_lineage, None, tree.now),
        Err(CertError::InvalidSignature)
    ));

    let mut bad_scope = tree.leaf_a.clone();
    bad_scope.nodes[3]
        .claim
        .scopes
        .push(CapabilityScope::Exec { binary: "*".into() });
    assert!(matches!(
        verify_cert_chain(&tree.root_pk, &bad_scope, None, tree.now),
        Err(CertError::InvalidSignature)
    ));
}
