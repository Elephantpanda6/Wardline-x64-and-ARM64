#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use wardline_core::{
    classify_executable_for_os, classify_executable_name, extract_opaque_handles,
    inspect_binary_bytes, inspect_pe_bytes, is_valid_opaque_handle, normalize_host_lexical_path,
    normalize_posix_lexical_path, normalize_windows_lexical_path, validate_safe_host_path,
    validate_safe_posix_path, validate_safe_windows_path, TargetOs,
};

const EXPECTED_CORPUS_TARGETS: &[&str] = &[
    "fuzz_argv_shield",
    "fuzz_cert_chain_cbor",
    "fuzz_egress_http_response",
    "fuzz_guard_ipc_frame",
    "fuzz_guest_agent_protocol",
    "fuzz_http_destination",
    "fuzz_mcp_http_parser",
    "fuzz_mcp_jsonrpc",
    "fuzz_mcp_tool_poisoning",
    "fuzz_path_normalize",
    "fuzz_pe_och_handles",
    "fuzz_policy_toml",
    "fuzz_secret_detector",
    "fuzz_sse_parser",
    "fuzz_wal_frames",
];

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .join("fuzz")
        .join("corpus")
}

fn load_seed_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed reading corpus dir '{}': {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    entries.sort();

    entries
        .into_iter()
        .map(|path| {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let bytes = fs::read(&path)
                .unwrap_or_else(|e| panic!("failed reading seed '{}': {e}", path.display()));
            (name, bytes)
        })
        .collect()
}

fn exercise_core_parsers(bytes: &[u8]) {
    let extracted = extract_opaque_handles(bytes);
    let mut unique = BTreeSet::new();
    for handle in &extracted {
        assert!(
            is_valid_opaque_handle(handle),
            "extract_opaque_handles produced invalid handle: {handle}"
        );
        assert!(
            unique.insert(handle.clone()),
            "extract_opaque_handles returned duplicate handle: {handle}"
        );
    }

    let _ = inspect_binary_bytes(bytes);
    let _ = inspect_pe_bytes(bytes);

    let lossy = String::from_utf8_lossy(bytes);
    let _ = validate_safe_host_path(&lossy);
    let _ = normalize_host_lexical_path(&lossy);
    let _ = validate_safe_windows_path(&lossy);
    let _ = normalize_windows_lexical_path(&lossy);
    let _ = validate_safe_posix_path(&lossy);
    let _ = normalize_posix_lexical_path(&lossy);
    let _ = is_valid_opaque_handle(&lossy);
    let _ = classify_executable_name(&lossy);
    let _ = classify_executable_for_os(&lossy, TargetOs::Windows);
    let _ = classify_executable_for_os(&lossy, TargetOs::Linux);
    let _ = classify_executable_for_os(&lossy, TargetOs::MacOs);

    if let Ok(raw) = std::str::from_utf8(bytes) {
        let _ = validate_safe_host_path(raw);
        let _ = normalize_host_lexical_path(raw);
        let _ = is_valid_opaque_handle(raw);
        let _ = classify_executable_name(raw);
    }
}

#[test]
fn all_fifteen_fuzz_corpus_directories_exist_with_minimum_seeds() {
    let root = corpus_root();
    assert!(
        root.is_dir(),
        "expected fuzz/corpus directory at '{}'",
        root.display()
    );
    assert_eq!(
        EXPECTED_CORPUS_TARGETS.len(),
        15,
        "expected 15 fuzz corpus targets"
    );

    let mut total_seeds = 0usize;
    for target in EXPECTED_CORPUS_TARGETS {
        let dir = root.join(target);
        assert!(
            dir.is_dir(),
            "missing fuzz corpus directory '{}'",
            dir.display()
        );
        let seeds = load_seed_files(&dir);
        assert!(
            seeds.len() >= 5,
            "fuzz corpus '{}' must contain at least 5 seeds, found {}",
            target,
            seeds.len()
        );
        for (name, bytes) in &seeds {
            assert!(
                !bytes.is_empty(),
                "fuzz corpus seed '{target}/{name}' must not be empty"
            );
        }
        total_seeds += seeds.len();
    }
    assert!(
        total_seeds >= 75,
        "expected at least 75 total fuzz corpus seeds across 15 targets, found {total_seeds}"
    );
}

#[test]
fn path_normalize_and_pe_och_corpus_seeds_never_panic() {
    let root = corpus_root();

    for target in ["fuzz_path_normalize", "fuzz_pe_och_handles"] {
        let seeds = load_seed_files(&root.join(target));
        assert!(
            seeds.len() >= 3,
            "expected >= 3 seeds in {target}, got {}",
            seeds.len()
        );
        for (_name, bytes) in &seeds {
            exercise_core_parsers(bytes);
        }
    }

    // Also sweep all 15 corpus directories through wardline-core parsers for zero-panic coverage.
    for target in EXPECTED_CORPUS_TARGETS {
        for (_name, bytes) in load_seed_files(&root.join(target)) {
            exercise_core_parsers(&bytes);
        }
    }
}

#[test]
fn adversarial_path_and_handle_seeds_enforce_security_invariants() {
    let root = corpus_root();

    // Every adversarial seed in fuzz_path_normalize represents an unsafe path and must fail closed.
    for (name, bytes) in load_seed_files(&root.join("fuzz_path_normalize")) {
        let raw = String::from_utf8_lossy(&bytes);
        assert!(
            normalize_windows_lexical_path(&raw).is_err(),
            "expected adversarial path seed 'fuzz_path_normalize/{name}' ({raw:?}) to fail Windows normalization"
        );
    }

    // fuzz_pe_och_handles/seed2 contains two valid lowercase handles and one invalid uppercase handle.
    let seed2 = fs::read(root.join("fuzz_pe_och_handles").join("seed2"))
        .expect("missing fuzz_pe_och_handles/seed2");
    let handles = extract_opaque_handles(&seed2);
    assert_eq!(
        handles,
        vec![
            "wl://cap/0123456789abcdef0123456789abcdef".to_string(),
            "wl://cap/deadbeefdeadbeefdeadbeefdeadbeef".to_string(),
        ]
    );
}
