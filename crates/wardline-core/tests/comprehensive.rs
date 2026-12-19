#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use wardline_core::binary::{
    inspect_binary_bytes, inspect_binary_file, validate_binary_policy, BinaryArch, BinaryFormat,
};
use wardline_core::capability::{
    host_matches_pattern, parse_canonical_destination, CapabilityScope, NetMethod,
};
use wardline_core::lolbin::{classify_executable_for_os, ExecutableRisk};
use wardline_core::path::{
    is_host_prefix_match, is_lexical_prefix_match, normalize_host_lexical_path,
    normalize_posix_lexical_path, normalize_windows_lexical_path, path_matches_glob,
    validate_safe_host_path, validate_safe_posix_path, validate_safe_windows_path,
};
use wardline_core::pe::{
    inspect_pe_bytes, inspect_pe_file, PeClass, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_FILE_MACHINE_ARM64EC, IMAGE_FILE_MACHINE_I386,
};
use wardline_core::provenance::{
    extract_opaque_handles, is_valid_opaque_handle, ConfidentialityLevel, IntegrityLevel,
    ProvenanceLabel, MAX_PROVENANCE_SOURCES, OPAQUE_HANDLE_PREFIX, PROVENANCE_OVERFLOW_SENTINEL,
};
use wardline_core::{ArchExecutionMode, IsolationLevel, TargetArch, TargetOs};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wardline-core-test-{}-{}-{}",
            label,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp test directory");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn synthetic_pe(machine: u16, is_pe32_plus: bool, dll_chars: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    buf[0] = b'M';
    buf[1] = b'Z';
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    buf[0x80..0x84].copy_from_slice(b"PE\0\0");
    buf[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    let opt_size: u16 = if is_pe32_plus { 240 } else { 224 };
    buf[0x80 + 20..0x80 + 22].copy_from_slice(&opt_size.to_le_bytes());
    let opt = 0x80 + 24;
    let opt_magic: u16 = if is_pe32_plus { 0x020B } else { 0x010B };
    buf[opt..opt + 2].copy_from_slice(&opt_magic.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    buf[opt + 70..opt + 72].copy_from_slice(&dll_chars.to_le_bytes());
    buf
}

fn synthetic_elf64(machine: u16, prop_type: u32, prop_flags: u32, exec_stack: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1;
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum

    let p0 = 64;
    buf[p0..p0 + 4].copy_from_slice(&0x6474_E551u32.to_le_bytes()); // PT_GNU_STACK
    let stack_flags: u32 = if exec_stack { 7 } else { 6 };
    buf[p0 + 4..p0 + 8].copy_from_slice(&stack_flags.to_le_bytes());

    let p1 = 64 + 56;
    buf[p1..p1 + 4].copy_from_slice(&0x6474_E552u32.to_le_bytes()); // PT_GNU_RELRO
    buf[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());

    let p2 = 64 + 112;
    buf[p2..p2 + 4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
    buf[p2 + 8..p2 + 16].copy_from_slice(&256u64.to_le_bytes());
    buf[p2 + 32..p2 + 40].copy_from_slice(&32u64.to_le_bytes());

    let n = 256;
    buf[n..n + 4].copy_from_slice(&4u32.to_le_bytes());
    buf[n + 4..n + 8].copy_from_slice(&16u32.to_le_bytes());
    buf[n + 8..n + 12].copy_from_slice(&5u32.to_le_bytes());
    buf[n + 12..n + 16].copy_from_slice(b"GNU\0");
    buf[n + 16..n + 20].copy_from_slice(&prop_type.to_le_bytes());
    buf[n + 20..n + 24].copy_from_slice(&4u32.to_le_bytes());
    buf[n + 24..n + 28].copy_from_slice(&prop_flags.to_le_bytes());
    buf
}

fn synthetic_macho64(cputype: u32, flags: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]); // MH_MAGIC_64 LE
    buf[4..8].copy_from_slice(&cputype.to_le_bytes());
    buf[24..28].copy_from_slice(&flags.to_le_bytes());
    buf
}

fn synthetic_macho_fat(cputypes: &[u32]) -> Vec<u8> {
    let stride = 4096usize;
    let mut buf = vec![0u8; 4096 + cputypes.len() * stride];
    buf[0..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    buf[4..8].copy_from_slice(&(cputypes.len() as u32).to_be_bytes());
    for (i, &cpu) in cputypes.iter().enumerate() {
        let off = 8 + i * 20;
        let slice_off = 4096 + i * stride;
        buf[off..off + 4].copy_from_slice(&cpu.to_be_bytes());
        buf[off + 8..off + 12].copy_from_slice(&(slice_off as u32).to_be_bytes());
        buf[off + 12..off + 16].copy_from_slice(&1024u32.to_be_bytes());
        buf[off + 16..off + 20].copy_from_slice(&12u32.to_be_bytes());

        buf[slice_off..slice_off + 4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        buf[slice_off + 4..slice_off + 8].copy_from_slice(&cpu.to_le_bytes());
        buf[slice_off + 24..slice_off + 28].copy_from_slice(&0x0020_0000u32.to_le_bytes());
    }
    buf
}

// =========================================================================
// 1. Path validation & lexical normalization
// =========================================================================

#[test]
fn validate_safe_host_path_blocks_nt_device_prefixes_and_unc() {
    assert!(validate_safe_host_path(r"\\?\C:\Windows\System32\cmd.exe").is_err());
    assert!(validate_safe_host_path(r"\\.\PhysicalDrive0").is_err());
    assert!(validate_safe_host_path(r"\??\C:\secret.txt").is_err());
    assert!(validate_safe_host_path(r"\\fileserver\share\payload.dll").is_err());
    assert!(validate_safe_host_path(r"//fileserver/share/payload.dll").is_err());
}

#[test]
fn validate_safe_host_path_blocks_null_bytes_and_empty() {
    assert!(validate_safe_host_path("").is_err());
    assert!(validate_safe_host_path("work\0evil.txt").is_err());
    assert!(validate_safe_windows_path("C:\\work\\a\0b.txt").is_err());
    assert!(validate_safe_posix_path("/work/a\0b.txt").is_err());
    assert!(validate_safe_posix_path("/work/line\nbreak").is_err());
    assert!(validate_safe_posix_path("/work/cr\rbreak").is_err());
}

#[test]
fn validate_safe_host_path_blocks_ntfs_ads_and_drive_relative() {
    assert!(validate_safe_host_path(r"C:\workspace\file.txt:Zone.Identifier").is_err());
    assert!(validate_safe_host_path(r"C:\workspace\file.txt::$DATA").is_err());
    assert!(validate_safe_host_path(r"D:relative\path.txt").is_err());
    assert!(validate_safe_host_path("D:").is_err());
    assert!(validate_safe_windows_path(r"\drive_root_relative\file.txt").is_err());
}

#[test]
fn validate_safe_windows_path_blocks_reserved_dos_devices_and_triple_dots() {
    for bad in [
        r"C:\work\CON",
        r"C:\work\con.txt",
        r"C:\work\PRN.log",
        r"C:\work\AUX ",
        r"C:\work\nul.",
        r"C:\work\COM1.bin",
        r"C:\work\LPT9.dat",
        r"C:\work\evil...",
    ] {
        assert!(
            validate_safe_windows_path(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }
}

#[test]
fn normalize_windows_lexical_path_normalizes_drive_slashes_and_dot_segments() {
    assert_eq!(
        normalize_windows_lexical_path("c:/Work//Repo/./src/../Cargo.toml")
            .expect("valid windows path"),
        r"C:\Work\Repo\Cargo.toml"
    );
    assert_eq!(
        normalize_windows_lexical_path(r"d:\a\b\..\..\..\c").expect("clamps at drive root"),
        r"D:\c"
    );
    assert!(normalize_windows_lexical_path(r"a\..\..\escape.txt").is_err());
    assert!(normalize_windows_lexical_path(r"C:\work\...\file.txt").is_err());
}

#[test]
fn normalize_posix_lexical_path_handles_slashes_dots_and_traversal() {
    assert_eq!(
        normalize_posix_lexical_path("/var//log/./app/../sys.log").expect("valid posix path"),
        "/var/log/sys.log"
    );
    assert_eq!(
        normalize_posix_lexical_path("/../../etc/passwd").expect("abs clamps at root"),
        "/etc/passwd"
    );
    assert_eq!(
        normalize_posix_lexical_path("a/b/../c/./d").expect("valid relative posix"),
        "a/c/d"
    );
    assert_eq!(
        normalize_posix_lexical_path(".").expect("dot normalizes to dot"),
        "."
    );
    assert!(normalize_posix_lexical_path("../outside").is_err());
    assert!(normalize_posix_lexical_path("a/../../outside").is_err());
}

#[test]
fn normalize_host_lexical_path_handles_windows_and_relative_paths() {
    // Explicit Windows drive paths normalize as Windows paths on all platforms.
    assert_eq!(
        normalize_host_lexical_path("c:/Users/dev/./proj/../app/main.rs")
            .expect("windows drive path on any OS"),
        r"C:\Users\dev\app\main.rs"
    );
    // Relative paths use the host separator.
    let rel = normalize_host_lexical_path("src/sub/../lib.rs").expect("relative path");
    if cfg!(windows) {
        assert_eq!(rel, r"src\lib.rs");
    } else {
        assert_eq!(rel, "src/lib.rs");
    }
    assert!(normalize_host_lexical_path("sub/../../escape").is_err());
}

#[test]
fn prefix_matching_enforces_segment_boundaries() {
    assert!(is_lexical_prefix_match(
        r"c:\Work\Repo\src\lib.rs",
        r"C:\work\repo"
    ));
    assert!(is_lexical_prefix_match(r"C:\work\repo", r"C:\work\repo"));
    assert!(!is_lexical_prefix_match(
        r"C:\work\repo-evil\lib.rs",
        r"C:\work\repo"
    ));
    assert!(is_host_prefix_match(
        r"c:/Work/Repo/file.txt",
        r"C:\work\repo"
    ));
    assert!(!is_host_prefix_match(
        r"c:/Work/Repo2/file.txt",
        r"C:\work\repo"
    ));
}

// =========================================================================
// 2. Glob matching
// =========================================================================

#[test]
fn path_matches_glob_single_star_does_not_cross_slash() {
    assert!(path_matches_glob("src/main.rs", "src/*.rs"));
    assert!(!path_matches_glob("src/nested/main.rs", "src/*.rs"));
    assert!(path_matches_glob("a/b/c.txt", "a/*/c.txt"));
    assert!(!path_matches_glob("a/b/d/c.txt", "a/*/c.txt"));
}

#[test]
fn path_matches_glob_double_star_crosses_zero_and_many_segments() {
    assert!(path_matches_glob("src/main.rs", "src/**/*.rs"));
    assert!(path_matches_glob("src/a/b/c/main.rs", "src/**/*.rs"));
    assert!(path_matches_glob("a/b/c", "**"));
    assert!(path_matches_glob(
        "workspace/secrets/key.pem",
        "**/secrets/**"
    ));
    assert!(!path_matches_glob("workspace/public/key.txt", "**/*.pem"));
}

#[test]
fn path_matches_glob_question_mark_matches_single_non_separator() {
    assert!(path_matches_glob("file1.rs", "file?.rs"));
    assert!(!path_matches_glob("file12.rs", "file?.rs"));
    assert!(!path_matches_glob("file/.rs", "file?.rs"));
}

#[test]
fn path_matches_glob_windows_backslashes_case_and_trailing_slash() {
    assert!(path_matches_glob(
        r"C:\Users\Dev\Repo\SRC\Main.RS",
        r"c:/users/dev/repo/**/*.rs"
    ));
    // Bare prefix without wildcards respects segment boundary and trailing slash.
    assert!(path_matches_glob("/etc/ssh/sshd_config", "/etc/ssh/"));
    assert!(path_matches_glob("/etc/ssh", "/etc/ssh/"));
    assert!(!path_matches_glob("/etc/ssh2/config", "/etc/ssh/"));
    assert!(!path_matches_glob("", "*"));
    assert!(!path_matches_glob("foo.rs", ""));
}

#[test]
fn path_matches_glob_linux_posix_case_sensitivity_and_windows_case_insensitivity() {
    // Explicit Windows drive paths are always matched case-insensitively across OSes.
    assert!(path_matches_glob(
        r"C:\Repo\README.md",
        r"C:\repo\readme.md"
    ));
    // Pure POSIX paths are case-insensitive on Windows/macOS and case-sensitive on Linux.
    let mixed = path_matches_glob("/work/Src/Main.rs", "/work/src/*.rs");
    if cfg!(any(windows, target_os = "macos")) {
        assert!(mixed);
    } else {
        assert!(!mixed);
    }
}

// =========================================================================
// 3. Canonical destination parsing & host pattern matching
// =========================================================================

#[test]
fn parse_canonical_destination_ipv4_and_default_ports() {
    let (scheme, host, port, path) =
        parse_canonical_destination("https://192.0.2.10/v1/items?a=1#frag").expect("valid https");
    assert_eq!(scheme, "https");
    assert_eq!(host, "192.0.2.10");
    assert_eq!(port, 443);
    assert_eq!(path, "/v1/items");

    let (scheme_http, host_http, port_http, path_http) =
        parse_canonical_destination("HTTP://192.0.2.10").expect("valid http default port");
    assert_eq!(scheme_http, "http");
    assert_eq!(host_http, "192.0.2.10");
    assert_eq!(port_http, 80);
    assert_eq!(path_http, "/");
}

#[test]
fn parse_canonical_destination_ipv6_literals_with_and_without_ports() {
    let (s1, h1, p1, path1) =
        parse_canonical_destination("https://[::1]:8443/health").expect("ipv6 loopback with port");
    assert_eq!(s1, "https");
    assert_eq!(h1, "::1");
    assert_eq!(p1, 8443);
    assert_eq!(path1, "/health");

    let (s2, h2, p2, path2) =
        parse_canonical_destination("https://[2001:DB8::1]/api/v2?k=v#top").expect("ipv6 default");
    assert_eq!(s2, "https");
    assert_eq!(h2, "2001:db8::1");
    assert_eq!(p2, 443);
    assert_eq!(path2, "/api/v2");

    let (_, h3, p3, path3) =
        parse_canonical_destination("http://[2001:db8::2]?only_query=1").expect("ipv6 query root");
    assert_eq!(h3, "2001:db8::2");
    assert_eq!(p3, 80);
    assert_eq!(path3, "/");
}

#[test]
fn parse_canonical_destination_rejects_malformed_ipv6_and_ports() {
    assert!(parse_canonical_destination("https://[::1/health").is_err());
    assert!(parse_canonical_destination("https://[not-an-ipv6]/health").is_err());
    assert!(parse_canonical_destination("https://[::1]junk/health").is_err());
    assert!(parse_canonical_destination("https://[::1]:0/health").is_err());
    assert!(parse_canonical_destination("https://[::1]:99999/health").is_err());
    assert!(parse_canonical_destination("https://example.com:abc/").is_err());
    assert!(parse_canonical_destination("https://example.com:0/").is_err());
}

#[test]
fn parse_canonical_destination_rejects_userinfo_bad_schemes_and_traversal() {
    for bad in [
        "https://user:pass@api.github.com/repos",
        "https://user@api.github.com/repos",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript://alert(1)",
        "api.github.com/no-scheme",
        "https:///empty-host",
        "https://.leadingdot.com/",
        "https://example.com/a/../b",
        "https://example.com/a/./b",
        "https://example.com/a/%2e%2e/b",
        "https://example.com/a/%2F/b",
        "https://example.com/a/%5c/b",
        "https://example.com/a\\b",
        "https://example.com/a\r\nX-Injected: 1",
        "https://example.com/has space",
    ] {
        assert!(
            parse_canonical_destination(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }
}

#[test]
fn parse_canonical_destination_collapses_duplicate_slashes_and_strips_query_fragment() {
    let (_, host, _, path) =
        parse_canonical_destination("https://API.Example.COM///v1//users#section")
            .expect("valid url with extra slashes");
    assert_eq!(host, "api.example.com");
    assert_eq!(path, "/v1/users");

    let (_, _, _, root_q) =
        parse_canonical_destination("https://example.com?foo=bar").expect("query on root");
    assert_eq!(root_q, "/");

    let (_, _, _, root_f) =
        parse_canonical_destination("https://example.com#anchor").expect("fragment on root");
    assert_eq!(root_f, "/");
}

#[test]
fn host_matches_pattern_exact_wildcard_and_safety_boundaries() {
    assert!(host_matches_pattern("api.github.com", "api.github.com"));
    assert!(host_matches_pattern("API.GitHub.COM", "api.github.com"));
    assert!(host_matches_pattern("sub.example.com", "*.example.com"));
    assert!(host_matches_pattern(
        "deep.sub.example.com",
        "*.example.com"
    ));
    // Apex does not match wildcard subdomain.
    assert!(!host_matches_pattern("example.com", "*.example.com"));
    assert!(!host_matches_pattern("notexample.com", "*.example.com"));
    // Bare wildcard / malformed patterns do not match arbitrary hosts.
    assert!(!host_matches_pattern("evil.com", "*"));
    assert!(!host_matches_pattern("evil.com", "*."));
    assert!(!host_matches_pattern("evil.com", "*..com"));
    assert!(!host_matches_pattern(".evil.com", "*.evil.com"));
    assert!(!host_matches_pattern("", "*"));
}

// =========================================================================
// 4. Binary inspection & architecture validation
// =========================================================================

#[test]
fn inspect_binary_bytes_parses_pe_x64_arm64_arm64ec_and_x86() {
    let flags = 0x0020 | 0x0040 | 0x0100 | 0x4000;

    let pe_x64 = inspect_binary_bytes(&synthetic_pe(IMAGE_FILE_MACHINE_AMD64, true, flags));
    assert_eq!(pe_x64.format, BinaryFormat::Pe);
    assert_eq!(pe_x64.arches, vec![BinaryArch::X64]);
    assert!(pe_x64.is_64bit);
    assert!(pe_x64.has_pie_or_aslr);
    assert!(pe_x64.has_nx_stack);
    assert!(pe_x64.has_cfg_or_relro);
    assert_eq!(pe_x64.to_pe_class(), PeClass::Amd64);

    let pe_arm64 = inspect_binary_bytes(&synthetic_pe(IMAGE_FILE_MACHINE_ARM64, true, flags));
    assert_eq!(pe_arm64.arches, vec![BinaryArch::Arm64]);
    assert_eq!(pe_arm64.to_pe_class(), PeClass::Arm64);

    let pe_ec = inspect_binary_bytes(&synthetic_pe(IMAGE_FILE_MACHINE_ARM64EC, true, flags));
    assert_eq!(pe_ec.arches, vec![BinaryArch::Arm64Ec]);
    assert_eq!(pe_ec.to_pe_class(), PeClass::Arm64Ec);

    let pe_x86 = inspect_binary_bytes(&synthetic_pe(IMAGE_FILE_MACHINE_I386, false, 0x0100));
    assert_eq!(pe_x86.arches, vec![BinaryArch::X86]);
    assert!(!pe_x86.is_64bit);
    assert!(pe_x86.has_nx_stack);
    assert!(!pe_x86.has_pie_or_aslr);
    assert_eq!(pe_x86.to_pe_class(), PeClass::I386);
}

#[test]
fn inspect_binary_bytes_parses_elf_x64_and_arm64_hardening_notes() {
    let elf_x64 = inspect_binary_bytes(&synthetic_elf64(62, 0xC000_0002, 0x3, false));
    assert_eq!(elf_x64.format, BinaryFormat::Elf);
    assert_eq!(elf_x64.arches, vec![BinaryArch::X64]);
    assert!(elf_x64.is_64bit);
    assert!(elf_x64.has_pie_or_aslr);
    assert!(elf_x64.has_nx_stack);
    assert!(elf_x64.has_cfg_or_relro);
    assert!(elf_x64.has_cet_ibt);
    assert!(elf_x64.has_cet_shstk);
    assert!(!elf_x64.has_bti);
    assert!(!elf_x64.has_pac);

    let elf_arm64 = inspect_binary_bytes(&synthetic_elf64(183, 0xC000_0000, 0x3, true));
    assert_eq!(elf_arm64.format, BinaryFormat::Elf);
    assert_eq!(elf_arm64.arches, vec![BinaryArch::Arm64]);
    assert!(!elf_arm64.has_nx_stack); // executable stack bit set
    assert!(elf_arm64.has_bti);
    assert!(elf_arm64.has_pac);
}

#[test]
fn inspect_binary_bytes_parses_macho_single_and_universal_fat() {
    let m_x64 = inspect_binary_bytes(&synthetic_macho64(0x0100_0007, 0x0020_0000));
    assert_eq!(m_x64.format, BinaryFormat::MachO);
    assert_eq!(m_x64.arches, vec![BinaryArch::X64]);
    assert!(m_x64.is_64bit);
    assert!(m_x64.has_pie_or_aslr);
    assert!(m_x64.has_nx_stack);

    let m_arm64_exec_stack = inspect_binary_bytes(&synthetic_macho64(0x0100_000C, 0x0002_0000));
    assert_eq!(m_arm64_exec_stack.format, BinaryFormat::MachO);
    assert_eq!(m_arm64_exec_stack.arches, vec![BinaryArch::Arm64]);
    assert!(!m_arm64_exec_stack.has_pie_or_aslr);
    assert!(!m_arm64_exec_stack.has_nx_stack);

    let fat = inspect_binary_bytes(&synthetic_macho_fat(&[0x0100_0007, 0x0100_000C]));
    assert_eq!(fat.format, BinaryFormat::MachOUniversal);
    assert!(fat.is_64bit);
    assert_eq!(fat.arches, vec![BinaryArch::X64, BinaryArch::Arm64]);
}

#[test]
fn inspect_binary_bytes_classifies_scripts_and_truncated_or_corrupt_headers() {
    assert_eq!(
        inspect_binary_bytes(b"#!/bin/sh\necho hi\n").format,
        BinaryFormat::ScriptOrRaw
    );
    assert_eq!(
        inspect_binary_bytes(b"#!/usr/bin/env python3\nprint(1)\n").format,
        BinaryFormat::ScriptOrRaw
    );
    assert_eq!(inspect_binary_bytes(b"").format, BinaryFormat::ScriptOrRaw);
    assert_eq!(
        inspect_binary_bytes(b"MZ").format,
        BinaryFormat::ScriptOrRaw
    );
    assert_eq!(
        inspect_binary_bytes(b"\x7fELF\x02\x01").format,
        BinaryFormat::ScriptOrRaw
    );
    assert_eq!(
        inspect_binary_bytes(&[0xCF, 0xFA, 0xED, 0xFE, 0, 0]).format,
        BinaryFormat::ScriptOrRaw
    );
    // Java class file shares 0xCAFEBABE magic but has invalid nfat/cputype -> rejected as ScriptOrRaw.
    let java_class = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x41, 0, 1, 2, 3];
    assert_eq!(
        inspect_binary_bytes(&java_class).format,
        BinaryFormat::ScriptOrRaw
    );

    // Corrupt PE offset past end of buffer.
    let mut bad_pe = vec![0u8; 128];
    bad_pe[0] = b'M';
    bad_pe[1] = b'Z';
    bad_pe[0x3C..0x40].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
    assert_eq!(inspect_pe_bytes(&bad_pe).class, PeClass::NotPe);
    assert_eq!(
        inspect_binary_bytes(&bad_pe).format,
        BinaryFormat::ScriptOrRaw
    );
}

#[test]
fn inspect_binary_file_reads_synthetic_pe_from_disk() {
    let dir = TempDirGuard::new("pe-file");
    let file_path = dir.path.join("sample.exe");
    fs::write(
        &file_path,
        synthetic_pe(IMAGE_FILE_MACHINE_AMD64, true, 0x0140),
    )
    .expect("write synthetic pe");

    let info = inspect_binary_file(&file_path).expect("inspect file");
    assert_eq!(info.format, BinaryFormat::Pe);
    assert_eq!(info.arches, vec![BinaryArch::X64]);
    assert!(info.has_aslr_or_pie());
}

trait BinaryInfoExt {
    fn has_aslr_or_pie(&self) -> bool;
}

impl BinaryInfoExt for wardline_core::BinaryInfo {
    fn has_aslr_or_pie(&self) -> bool {
        self.has_pie_or_aslr
    }
}

#[test]
fn validate_binary_policy_enforces_cross_os_and_arch_gates() {
    let pe_x64 = inspect_binary_bytes(&synthetic_pe(IMAGE_FILE_MACHINE_AMD64, true, 0x0140));
    let pe_ec = inspect_binary_bytes(&synthetic_pe(IMAGE_FILE_MACHINE_ARM64EC, true, 0x0140));
    let elf_x64 = inspect_binary_bytes(&synthetic_elf64(62, 0xC000_0002, 0x3, false));
    let script = inspect_binary_bytes(b"#!/bin/bash\nid\n");

    assert!(
        validate_binary_policy(
            &pe_x64,
            TargetOs::Windows,
            TargetArch::X64,
            ArchExecutionMode::StrictNative
        )
        .allowed
    );
    assert!(
        !validate_binary_policy(
            &elf_x64,
            TargetOs::Windows,
            TargetArch::X64,
            ArchExecutionMode::StrictNative
        )
        .allowed
    );
    assert!(
        !validate_binary_policy(
            &pe_x64,
            TargetOs::Linux,
            TargetArch::X64,
            ArchExecutionMode::StrictNative
        )
        .allowed
    );
    assert!(
        validate_binary_policy(
            &elf_x64,
            TargetOs::Linux,
            TargetArch::X64,
            ArchExecutionMode::StrictNative
        )
        .allowed
    );
    assert!(
        !validate_binary_policy(
            &pe_ec,
            TargetOs::Windows,
            TargetArch::Arm64,
            ArchExecutionMode::StrictNative
        )
        .allowed
    );
    assert!(
        validate_binary_policy(
            &pe_ec,
            TargetOs::Windows,
            TargetArch::Arm64,
            ArchExecutionMode::AllowArm64Ec
        )
        .allowed
    );
    assert!(
        !validate_binary_policy(
            &script,
            TargetOs::Linux,
            TargetArch::X64,
            ArchExecutionMode::AllowPrismX64
        )
        .allowed
    );
}

// =========================================================================
// 5. Provenance lattice & opaque handle extraction
// =========================================================================

#[test]
fn provenance_integrity_and_confidentiality_joins_are_monotonic_and_commutative() {
    assert_eq!(
        IntegrityLevel::Trusted.join(IntegrityLevel::Trusted),
        IntegrityLevel::Trusted
    );
    assert_eq!(
        IntegrityLevel::Trusted.join(IntegrityLevel::Untrusted),
        IntegrityLevel::Untrusted
    );
    assert_eq!(
        IntegrityLevel::Untrusted.join(IntegrityLevel::Trusted),
        IntegrityLevel::Untrusted
    );

    let levels = [
        ConfidentialityLevel::Public,
        ConfidentialityLevel::WorkspaceConfidential,
        ConfidentialityLevel::VaultSecret,
    ];
    for &a in &levels {
        for &b in &levels {
            let ab = a.join(b);
            let ba = b.join(a);
            assert_eq!(ab, ba);
            assert!(ab >= a);
            assert!(ab >= b);
        }
    }
}

#[test]
fn provenance_label_join_cannot_downgrade_and_preserves_sources() {
    let mut lbl = ProvenanceLabel::new_trusted();
    let d0 = lbl.digest_hex();

    let mut taint = ProvenanceLabel::new_trusted();
    taint.integrity = IntegrityLevel::Untrusted;
    taint.confidentiality = ConfidentialityLevel::WorkspaceConfidential;
    taint.record_source("egress:example.com");

    lbl.join(&taint);
    assert_eq!(lbl.integrity, IntegrityLevel::Untrusted);
    assert_eq!(
        lbl.confidentiality,
        ConfidentialityLevel::WorkspaceConfidential
    );
    assert!(lbl.sources.contains("egress:example.com"));
    let d1 = lbl.digest_hex();
    assert_ne!(d0, d1);

    // Joining clean label never downgrades.
    lbl.join(&ProvenanceLabel::new_trusted());
    assert_eq!(lbl.digest_hex(), d1);

    // Joining VaultSecret escalates confidentiality monotonically.
    let mut secret = ProvenanceLabel::new_trusted();
    secret.confidentiality = ConfidentialityLevel::VaultSecret;
    secret.record_source("vault:api_key");
    lbl.join(&secret);
    assert_eq!(lbl.confidentiality, ConfidentialityLevel::VaultSecret);
    assert_eq!(lbl.integrity, IntegrityLevel::Untrusted);
    assert!(lbl.sources.contains("vault:api_key"));
}

#[test]
fn provenance_label_source_overflow_caps_and_digest_order_independent() {
    let mut a = ProvenanceLabel::new_trusted();
    for i in 0..(MAX_PROVENANCE_SOURCES + 10) {
        a.record_source(format!("source-{i:03}"));
    }
    assert!(a.sources.contains(PROVENANCE_OVERFLOW_SENTINEL));
    assert_eq!(a.sources.len(), MAX_PROVENANCE_SOURCES + 1);

    let mut l1 = ProvenanceLabel::new_trusted();
    l1.record_source("z");
    l1.record_source("a");
    let mut l2 = ProvenanceLabel::new_trusted();
    l2.record_source("a");
    l2.record_source("z");
    assert_eq!(l1.digest_hex(), l2.digest_hex());
    assert_eq!(l1.digest_hex().len(), 64);
}

#[test]
fn extract_opaque_handles_handles_edge_cases_and_deduplication() {
    let h1 = format!("{OPAQUE_HANDLE_PREFIX}0123456789abcdef0123456789abcdef");
    let h2 = format!("{OPAQUE_HANDLE_PREFIX}aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    let h3 = format!("{OPAQUE_HANDLE_PREFIX}ffffffffffffffffffffffffffffffff");

    assert!(is_valid_opaque_handle(&h1));
    assert!(!is_valid_opaque_handle(""));
    assert!(!is_valid_opaque_handle(OPAQUE_HANDLE_PREFIX));
    assert!(!is_valid_opaque_handle(
        "wl://cap/0123456789ABCDEF0123456789abcdef"
    ));
    assert!(!is_valid_opaque_handle(
        "wl://cap/0123456789abcdef0123456789abcde"
    ));
    assert!(!is_valid_opaque_handle(
        "wl://cap/0123456789abcdef0123456789abcdef0"
    ));

    // Empty and short slices.
    assert!(extract_opaque_handles(b"").is_empty());
    assert!(extract_opaque_handles(b"wl://cap/1234").is_empty());

    // Adjacent handles, duplicates, invalid UTF-8 surrounding bytes, and truncated tail.
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0xFF, 0xFE, 0x00]);
    buf.extend_from_slice(h1.as_bytes());
    buf.extend_from_slice(h2.as_bytes()); // directly adjacent with no delimiter
    buf.extend_from_slice(b" repeat=");
    buf.extend_from_slice(h1.as_bytes());
    buf.extend_from_slice(b" upper=wl://cap/ABCDEF0123456789ABCDEF0123456789 ");
    buf.extend_from_slice(h3.as_bytes());
    buf.extend_from_slice(b"wl://cap/0123456789abcdef"); // truncated at EOF

    let extracted = extract_opaque_handles(&buf);
    assert_eq!(extracted, vec![h1, h2, h3]);
}

// =========================================================================
// 6. LOLBin classification, IsolationLevel & NetMethod helpers
// =========================================================================

#[test]
fn lolbin_classification_covers_windows_and_unix_evasion() {
    assert!(matches!(
        classify_executable_for_os(r"C:\Windows\System32\PowerShell.EXE. ", TargetOs::Windows),
        ExecutableRisk::LolBin(_)
    ));
    assert!(matches!(
        classify_executable_for_os(r"C:\tools\run.ps1.", TargetOs::Windows),
        ExecutableRisk::ScriptExtension(_)
    ));
    assert_eq!(
        classify_executable_for_os(r"C:\tools\cargo.exe", TargetOs::Windows),
        ExecutableRisk::Clean
    );
    assert!(matches!(
        classify_executable_for_os("/usr/bin/env", TargetOs::Linux),
        ExecutableRisk::LolBin(_)
    ));
    assert!(matches!(
        classify_executable_for_os("/opt/run.sh", TargetOs::MacOs),
        ExecutableRisk::ScriptExtension(_)
    ));
    assert_eq!(
        classify_executable_for_os("/usr/bin/git", TargetOs::Linux),
        ExecutableRisk::Clean
    );
}

#[test]
fn isolation_level_ordering_and_net_method_mutating_flags() {
    assert!(IsolationLevel::Unisolated < IsolationLevel::L0);
    assert!(IsolationLevel::L0 < IsolationLevel::L1);
    assert!(IsolationLevel::L1 < IsolationLevel::L1_5);
    assert!(IsolationLevel::L1_5 < IsolationLevel::L2);
    assert_eq!(IsolationLevel::L1_5.as_str(), "L1.5");
    assert_eq!(IsolationLevel::L2.abi_code(), 4);

    assert!(!NetMethod::Get.is_mutating());
    assert!(!NetMethod::Head.is_mutating());
    assert!(NetMethod::Post.is_mutating());
    assert!(NetMethod::Put.is_mutating());
    assert!(NetMethod::Patch.is_mutating());
    assert!(NetMethod::Delete.is_mutating());
}

#[test]
fn normalize_windows_dot_segment_and_trailing_space_handling() {
    assert_eq!(
        normalize_windows_lexical_path(r"C:\Work\folder \file.txt ")
            .expect("strips trailing spaces"),
        r"C:\Work\folder\file.txt"
    );
    assert_eq!(
        normalize_windows_lexical_path(r"C:\Work\file.txt.").expect("strips trailing dot"),
        r"C:\Work\file.txt"
    );
    assert_eq!(
        normalize_windows_lexical_path(r".").expect("dot relative"),
        "."
    );
}

#[test]
fn path_matches_glob_multiple_stars_and_nested_wildcards() {
    assert!(path_matches_glob("a/b/c/d.txt", "a/**/c/*.txt"));
    assert!(path_matches_glob("a/c/d.txt", "a/**/c/*.txt"));
    assert!(!path_matches_glob("a/c/x/d.txt", "a/**/c/*.txt"));
    assert!(path_matches_glob("foo.tar.gz", "*.tar.*"));
    assert!(path_matches_glob("dir/sub/file.test.rs", "**/*.test.rs"));
}

#[test]
fn parse_canonical_destination_custom_ports_and_edge_paths() {
    let (scheme, host, port, path) =
        parse_canonical_destination("http://service.internal:8080/api/v1/status")
            .expect("valid custom port");
    assert_eq!(scheme, "http");
    assert_eq!(host, "service.internal");
    assert_eq!(port, 8080);
    assert_eq!(path, "/api/v1/status");

    let (_, _, port2, path2) =
        parse_canonical_destination("https://example.com:65535/").expect("max u16 port");
    assert_eq!(port2, 65535);
    assert_eq!(path2, "/");
}

#[test]
fn inspect_binary_bytes_parses_elf32_and_big_endian_elf64() {
    let mut elf32 = vec![0u8; 64];
    elf32[0..4].copy_from_slice(b"\x7fELF");
    elf32[4] = 1; // ELFCLASS32
    elf32[5] = 1; // ELFDATA2LSB
    elf32[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf32[18..20].copy_from_slice(&3u16.to_le_bytes()); // EM_386
    let info32 = inspect_binary_bytes(&elf32);
    assert_eq!(info32.format, BinaryFormat::Elf);
    assert_eq!(info32.arches, vec![BinaryArch::X86]);
    assert!(!info32.is_64bit);
    assert!(!info32.has_pie_or_aslr);

    let mut elf64_be = vec![0u8; 64];
    elf64_be[0..4].copy_from_slice(b"\x7fELF");
    elf64_be[4] = 2; // ELFCLASS64
    elf64_be[5] = 2; // ELFDATA2MSB
    elf64_be[16..18].copy_from_slice(&3u16.to_be_bytes()); // ET_DYN
    elf64_be[18..20].copy_from_slice(&243u16.to_be_bytes()); // EM_RISCV
    let info_be = inspect_binary_bytes(&elf64_be);
    assert_eq!(info_be.format, BinaryFormat::Elf);
    assert_eq!(info_be.arches, vec![BinaryArch::RiscV64]);
    assert!(info_be.is_64bit);
    assert!(info_be.has_pie_or_aslr);
}

#[test]
fn inspect_binary_bytes_macho_fat64_and_invalid_fat_alignment() {
    let mut fat64 = vec![0u8; 128];
    fat64[0..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBF]); // FAT_MAGIC_64 BE
    fat64[4..8].copy_from_slice(&1u32.to_be_bytes());
    fat64[8..12].copy_from_slice(&0x0100_000Cu32.to_be_bytes()); // ARM64
    fat64[16..24].copy_from_slice(&64u64.to_be_bytes()); // offset = 64
    fat64[24..32].copy_from_slice(&64u64.to_be_bytes()); // size = 64
    fat64[32..36].copy_from_slice(&14u32.to_be_bytes()); // align = 14
                                                         // Real 32-byte ARM64 Mach-O header at offset 64.
    fat64[64..68].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
    fat64[68..72].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
    fat64[88..92].copy_from_slice(&0x0020_0000u32.to_le_bytes()); // MH_PIE
    let info = inspect_binary_bytes(&fat64);
    assert_eq!(info.format, BinaryFormat::MachOUniversal);
    assert_eq!(info.arches, vec![BinaryArch::Arm64]);
    assert!(info.is_64bit);
    assert!(info.has_pie_or_aslr);
    assert!(info.has_nx_stack);

    // Alignment > 30 must be rejected as non-Mach-O.
    fat64[32..36].copy_from_slice(&31u32.to_be_bytes());
    assert_eq!(
        inspect_binary_bytes(&fat64).format,
        BinaryFormat::ScriptOrRaw
    );
}

#[test]
fn provenance_label_source_dedup_and_overflow_sentinel_direct() {
    let mut lbl = ProvenanceLabel::new_trusted();
    for _ in 0..5 {
        lbl.record_source("same-source");
    }
    assert_eq!(lbl.sources.len(), 1);
    lbl.record_source(PROVENANCE_OVERFLOW_SENTINEL);
    assert!(lbl.sources.contains(PROVENANCE_OVERFLOW_SENTINEL));
    assert_eq!(lbl.sources.len(), 2);
}

#[test]
fn target_arch_and_os_helpers_are_consistent() {
    let host_os = TargetOs::host();
    let host_arch = TargetArch::host();
    assert!(!host_os.as_str().is_empty());
    assert!(!host_arch.distro_tag().is_empty());
    if cfg!(windows) {
        assert!(!host_os.is_unix());
    } else {
        assert!(host_os.is_unix());
    }
}

// =========================================================================
// 7. Session 2 security hardening regressions (S2A / S2B)
// =========================================================================

#[test]
fn s2a_h1_m2_windows_path_control_chars_active_dos_devices_and_dot_space_traversal() {
    for bad in [
        "C:\\work\\line\nbreak.txt",
        "C:\\work\\cr\rbreak.txt",
        "C:\\work\\ctrl\x1f.txt",
        r"C:\work\CONIN$",
        r"C:\work\CONOUT$.log",
        "C:\\work\\COM\u{00b9}.txt",
        "C:\\work\\COM\u{00b2}.txt",
        "C:\\work\\COM\u{00b3}.txt",
        "C:\\work\\LPT\u{00b9}.txt",
        "C:\\work\\LPT\u{00b2}.txt",
        "C:\\work\\LPT\u{00b3}.txt",
        r"C:\work\CON .txt",
        r"C:\work\NUL .txt",
        r"C:\work\.. \secret.txt",
        r"C:\work\.. .\secret.txt",
        r"C:\work\. .\secret.txt",
        r"C:\work\   \secret.txt",
    ] {
        assert!(
            validate_safe_windows_path(bad).is_err(),
            "expected '{bad:?}' to be rejected by validate_safe_windows_path"
        );
        assert!(
            normalize_windows_lexical_path(bad).is_err(),
            "expected '{bad:?}' to be rejected by normalize_windows_lexical_path"
        );
    }

    assert_eq!(
        normalize_windows_lexical_path(r"C:\Work\dir. . \note.txt. . ").unwrap(),
        r"C:\Work\dir\note.txt"
    );
}

#[test]
fn s2a_h2_l1_s2b_m3_glob_segment_exact_double_star_unicode_and_trailing_prefix() {
    assert!(!path_matches_glob(
        "/workspace/nonpublic/secret.txt",
        "/workspace/**/public/**"
    ));
    assert!(!path_matches_glob("work/notsecrets/key", "**/secrets/**"));
    assert!(path_matches_glob(
        "/workspace/public/secret.txt",
        "/workspace/**/public/**"
    ));
    assert!(path_matches_glob(
        "/workspace/a/b/public/secret.txt",
        "/workspace/**/public/**"
    ));
    assert!(path_matches_glob("caf\u{00e9}.txt", "caf?.txt"));
    assert!(path_matches_glob("/v1/admin", "/v1/admin/**"));
    assert!(path_matches_glob("/v1/admin/", "/v1/admin/**"));
    assert!(path_matches_glob("/v1/admin/users", "/v1/admin/**"));
    assert!(!path_matches_glob("/v1/admin2", "/v1/admin/**"));
}

#[test]
fn s2a_h3_lolbin_versioned_interpreters_cross_os_and_basename_hardening() {
    for unix_bin in [
        "/usr/bin/python3.12",
        "python3.11",
        "perl5.38",
        "ruby3.2",
        "php8.3",
        "lua5.4",
        "pwsh",
        "pwsh7",
        " /bin/bash5/ ",
    ] {
        assert!(
            matches!(
                classify_executable_for_os(unix_bin, TargetOs::Linux),
                ExecutableRisk::LolBin(_)
            ),
            "expected '{unix_bin}' to be classified as Unix LolBin"
        );
    }

    for win_bin in [
        r"C:\Windows\System32\cmd.exe\",
        r"C:\Windows\System32\cmd.exe::$DATA",
        r"C:\tools\python.exe",
        r"C:\tools\python3.12.exe",
        r"C:\tools\sh.exe",
        r"C:\tools\perl.exe",
        r"C:\tools\ruby.exe",
        r"C:\tools\php.exe",
        r"C:\tools\lua.exe",
        r"C:\tools\pwsh7.exe",
    ] {
        assert!(
            matches!(
                classify_executable_for_os(win_bin, TargetOs::Windows),
                ExecutableRisk::LolBin(_)
            ),
            "expected '{win_bin}' to be classified as Windows LolBin"
        );
    }
}

#[test]
fn s2a_h4_m3_url_canonicalization_host_matching_and_ipv6_capability_scope() {
    let (_, ipv6_host, _, _) =
        parse_canonical_destination("https://[0::1]/status").expect("canonical ipv6");
    assert_eq!(ipv6_host, "::1");

    for bad_url in [
        "https://example.com/ok\r\n",
        "https://example.com:+443/ok",
        "https://foo:bar:443/ok",
        "https://evil.com./ok",
        "https://evil%2f.com/ok",
        "https://evil\u{3002}com/ok",
        "https://evil].com/ok",
        "https://a..b.com/ok",
    ] {
        assert!(
            parse_canonical_destination(bad_url).is_err(),
            "expected '{bad_url:?}' to be rejected"
        );
    }

    assert!(host_matches_pattern("evil.com.", "evil.com"));
    assert!(host_matches_pattern("sub.evil.com.", "*.evil.com"));
    assert!(!host_matches_pattern("evil.com..", "evil.com"));
    assert!(!host_matches_pattern("evil%2f.com", "evil%2f.com"));

    let scope: CapabilityScope = "net:GET:[2001:db8::1]:/api".parse().unwrap();
    assert_eq!(scope.to_string(), "net:GET:[2001:db8::1]:/api");
    assert_eq!(
        "net:[2001:db8::1]:/api"
            .parse::<CapabilityScope>()
            .unwrap()
            .to_string(),
        "net:[2001:db8::1]:/api"
    );
    assert!("net:INVALID:api.github.com:/repos"
        .parse::<CapabilityScope>()
        .is_err());
    assert!("net:GET,INVALID:api.github.com:/repos"
        .parse::<CapabilityScope>()
        .is_err());
    assert!("net:api.github.com:".parse::<CapabilityScope>().is_err());
    assert!("net:api.github.com:no-slash"
        .parse::<CapabilityScope>()
        .is_err());
    assert!("net:bad,host:/api".parse::<CapabilityScope>().is_err());
    assert!("net:bad/host:/api".parse::<CapabilityScope>().is_err());
}

#[test]
fn s2a_h5_m1_pe_large_lfanew_and_macho_universal_file_verification() {
    let dir = TempDirGuard::new("s2a-h5-m1");

    // Large e_lfanew PE file past 16 KiB buffer.
    let pe_off = 0x5000usize;
    let mut large_pe = vec![0u8; pe_off + 256];
    large_pe[0] = b'M';
    large_pe[1] = b'Z';
    large_pe[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    large_pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    large_pe[pe_off + 4..pe_off + 6].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    large_pe[pe_off + 20..pe_off + 22].copy_from_slice(&240u16.to_le_bytes());
    let opt = pe_off + 24;
    large_pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    large_pe[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    large_pe[opt + 70..opt + 72].copy_from_slice(&0x0140u16.to_le_bytes());

    let pe_file = dir.path.join("large_lfanew.exe");
    fs::write(&pe_file, &large_pe).expect("write large lfanew pe");

    let pe_info = inspect_pe_file(&pe_file).expect("inspect_pe_file large lfanew");
    assert_eq!(pe_info.class, PeClass::Amd64);
    assert!(pe_info.has_aslr);
    assert!(pe_info.has_dep_nx);

    let bin_info = inspect_binary_file(&pe_file).expect("inspect_binary_file large lfanew");
    assert_eq!(bin_info.format, BinaryFormat::Pe);
    assert_eq!(bin_info.arches, vec![BinaryArch::X64]);
    assert!(bin_info.has_pie_or_aslr);
    assert!(bin_info.has_nx_stack);

    // Universal Mach-O on disk with slice past 16 KiB and mismatched cputype rejected.
    let mut spoofed_fat = vec![0u8; 0x6400];
    spoofed_fat[0..4].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
    spoofed_fat[4..8].copy_from_slice(&1u32.to_be_bytes());
    spoofed_fat[8..12].copy_from_slice(&0x0100_000Cu32.to_be_bytes()); // claims ARM64
    spoofed_fat[16..20].copy_from_slice(&0x6000u32.to_be_bytes()); // offset 24 KiB
    spoofed_fat[20..24].copy_from_slice(&1024u32.to_be_bytes());
    spoofed_fat[24..28].copy_from_slice(&12u32.to_be_bytes());
    // Actual slice at 0x6000 is X64 (mismatch!).
    spoofed_fat[0x6000..0x6004].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
    spoofed_fat[0x6004..0x6008].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    spoofed_fat[0x6018..0x601C].copy_from_slice(&0x0020_0000u32.to_le_bytes());

    let fat_file = dir.path.join("spoofed_universal.macho");
    fs::write(&fat_file, &spoofed_fat).expect("write spoofed universal");
    assert_eq!(
        inspect_binary_file(&fat_file)
            .expect("inspect spoofed fat")
            .format,
        BinaryFormat::ScriptOrRaw
    );

    // Fix inner slice cputype to ARM64 -> accepted via seek past 16 KiB.
    spoofed_fat[0x6004..0x6008].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
    fs::write(&fat_file, &spoofed_fat).expect("write valid universal");
    let valid_fat = inspect_binary_file(&fat_file).expect("inspect valid fat");
    assert_eq!(valid_fat.format, BinaryFormat::MachOUniversal);
    assert_eq!(valid_fat.arches, vec![BinaryArch::Arm64]);
    assert!(valid_fat.has_pie_or_aslr);
    assert!(valid_fat.has_nx_stack);
}
