#![forbid(unsafe_code)]

use std::cmp::Reverse;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

const WARDLINE_REDACTED_PREFIX: &[u8] = b"[WARDLINE_REDACTED";
const WARDLINE_PATTERN_REDACTED_PREFIX: &[u8] = b"[WARDLINE_PATTERN_REDACTED:";
const OPAQUE_HANDLE_PREFIX: &[u8] = b"wl://cap/";
const OPAQUE_HANDLE_HEX_LEN: usize = 32;
const MAX_MARKER_TAG_LEN: usize = 128;

const PEM_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
const PEM_END_PREFIX: &[u8] = b"-----END ";
const PEM_PRIVATE_KEY_SUFFIX: &[u8] = b"PRIVATE KEY-----";
const MAX_PEM_HEADER_LEN: usize = 96;

const MAX_STRUCTURED_TOKEN_BODY_LEN: usize = 512;
const MAX_ASSIGNMENT_VALUE_LEN: usize = 512;
const MAX_UNQUOTED_SCAN_LEN: usize = 4096;
const MIN_HIGH_ENTROPY_LEN: usize = 20;
const MIN_HIGH_ENTROPY_BITS: f64 = 3.8;

const MAX_SCAN_DEPTH: usize = 64;

const SKIPPED_WORKSPACE_DIRS: &[&str] =
    &[".git", "target", "node_modules", ".zig-cache", "zig-out"];

const AUTH_SCHEMES: &[&[u8]] = &[b"bearer ", b"token ", b"basic "];

const SECRET_KEY_SUFFIXES: &[&[u8]] = &[
    b"secret_access_key",
    b"secret-access-key",
    b"private_key",
    b"private-key",
    b"privatekey",
    b"secret_key",
    b"secret-key",
    b"secretkey",
    b"api_key",
    b"api-key",
    b"apikey",
    b"password",
    b"passwd",
    b"secret",
    b"token",
];

const PLACEHOLDER_SUBSTRINGS: &[&[u8]] = &[
    b"example",
    b"changeme",
    b"change_me",
    b"change-me",
    b"your_token",
    b"your-token",
    b"your_secret",
    b"your-secret",
    b"your_api_key",
    b"your-api-key",
    b"your_apikey",
    b"your_password",
    b"your-password",
    b"placeholder",
    b"replace_me",
    b"replace-me",
    b"replaceme",
    b"replace_with",
    b"replace-with",
    b"insert_here",
    b"insert-here",
    b"redacted",
];

const NON_SECRET_PREFIXES: &[&[u8]] = &[
    b"http://",
    b"https://",
    b"ftp://",
    b"ssh://",
    b"ws://",
    b"wss://",
    b"file://",
    b"process.env.",
    b"os.environ",
    b"std::",
    b"crate::",
    b"self.",
    b"this.",
];

/// High-precision secret and private-key categories detected by the deterministic byte scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    AwsAccessKeyId,
    #[serde(rename = "github_token")]
    GitHubToken,
    StripeSecretKey,
    AnthropicApiKey,
    #[serde(rename = "openai_api_key")]
    OpenAiApiKey,
    SlackToken,
    GoogleApiKey,
    NpmToken,
    #[serde(rename = "pypi_token")]
    PyPiToken,
    PemPrivateKey,
    JwtToken,
    HighEntropyAssignment,
}

impl SecretKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwsAccessKeyId => "aws_access_key_id",
            Self::GitHubToken => "github_token",
            Self::StripeSecretKey => "stripe_secret_key",
            Self::AnthropicApiKey => "anthropic_api_key",
            Self::OpenAiApiKey => "openai_api_key",
            Self::SlackToken => "slack_token",
            Self::GoogleApiKey => "google_api_key",
            Self::NpmToken => "npm_token",
            Self::PyPiToken => "pypi_token",
            Self::PemPrivateKey => "pem_private_key",
            Self::JwtToken => "jwt_token",
            Self::HighEntropyAssignment => "high_entropy_assignment",
        }
    }

    const fn priority(self) -> u8 {
        match self {
            Self::PemPrivateKey => 0,
            Self::HighEntropyAssignment => 2,
            _ => 1,
        }
    }
}

const ALL_SECRET_KIND_TAGS: [&[u8]; 12] = [
    SecretKind::AwsAccessKeyId.as_str().as_bytes(),
    SecretKind::GitHubToken.as_str().as_bytes(),
    SecretKind::StripeSecretKey.as_str().as_bytes(),
    SecretKind::AnthropicApiKey.as_str().as_bytes(),
    SecretKind::OpenAiApiKey.as_str().as_bytes(),
    SecretKind::SlackToken.as_str().as_bytes(),
    SecretKind::GoogleApiKey.as_str().as_bytes(),
    SecretKind::NpmToken.as_str().as_bytes(),
    SecretKind::PyPiToken.as_str().as_bytes(),
    SecretKind::PemPrivateKey.as_str().as_bytes(),
    SecretKind::JwtToken.as_str().as_bytes(),
    SecretKind::HighEntropyAssignment.as_str().as_bytes(),
];

fn is_valid_pattern_redacted_tag(tag: &[u8]) -> bool {
    ALL_SECRET_KIND_TAGS.contains(&tag)
}

impl fmt::Display for SecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single non-overlapping secret finding with a redacted preview (never the raw secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    pub kind: SecretKind,
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub redacted_preview: String,
}

/// A workspace scan finding scoped to a normalized relative file path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSecretFinding {
    pub rel_path: String,
    pub finding: SecretFinding,
}

/// Aggregated summary returned by [`scan_workspace_dir`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceScanReport {
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub findings: Vec<FileSecretFinding>,
}

#[derive(Debug, Clone, Copy)]
struct RawFinding {
    kind: SecretKind,
    start: usize,
    end: usize,
}

/// Computes Shannon entropy in bits per byte over `bytes`.
pub fn shannon_entropy_bits(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for count in counts {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Scans `input` using a pure O(N) deterministic byte scanner and returns merged,
/// non-overlapping [`SecretFinding`] spans sorted by byte offset.
pub fn scan_bytes(input: &[u8]) -> Vec<SecretFinding> {
    if input.is_empty() {
        return Vec::new();
    }

    let protected = collect_protected_spans(input);
    let mut candidates = Vec::new();
    scan_structured_patterns(input, &mut candidates);
    scan_high_entropy_assignments(input, &mut candidates);

    candidates.retain(|c| {
        !(c.kind == SecretKind::HighEntropyAssignment
            && exact_match_in_any(&protected, c.start, c.end))
    });
    if candidates.is_empty() {
        return Vec::new();
    }

    candidates.sort_by_key(|c| (c.start, c.kind.priority(), Reverse(c.end)));

    let mut merged: Vec<RawFinding> = Vec::with_capacity(candidates.len());
    for cand in candidates {
        match merged.last_mut() {
            Some(last) if cand.start < last.end => {
                if cand.kind.priority() < last.kind.priority() {
                    last.kind = cand.kind;
                }
                if cand.end > last.end {
                    last.end = cand.end;
                }
            }
            _ => merged.push(cand),
        }
    }

    let mut newlines = Vec::new();
    for (idx, &b) in input.iter().enumerate() {
        if b == b'\n' {
            newlines.push(idx);
        }
    }

    merged
        .into_iter()
        .map(|raw| {
            let line = newlines.partition_point(|&nl| nl < raw.start) + 1;
            let redacted_preview = make_redacted_preview(raw.kind, &input[raw.start..raw.end]);
            SecretFinding {
                kind: raw.kind,
                start: raw.start,
                end: raw.end,
                line,
                redacted_preview,
            }
        })
        .collect()
}

/// Scans `input` and replaces every non-overlapping finding span `[start..end)` with
/// `[WARDLINE_PATTERN_REDACTED:<kind>]`.
pub fn redact_detected_secrets(input: &[u8]) -> (Vec<u8>, Vec<SecretFinding>) {
    let findings = scan_bytes(input);
    if findings.is_empty() {
        return (input.to_vec(), findings);
    }

    let mut out = Vec::with_capacity(input.len());
    let mut cursor = 0usize;
    for finding in &findings {
        if finding.start > cursor {
            out.extend_from_slice(&input[cursor..finding.start]);
        }
        let marker = format!("[WARDLINE_PATTERN_REDACTED:{}]", finding.kind.as_str());
        out.extend_from_slice(marker.as_bytes());
        cursor = finding.end.max(cursor);
    }
    if cursor < input.len() {
        out.extend_from_slice(&input[cursor..]);
    }
    (out, findings)
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(unix)]
const fn unix_safe_open_flags() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000 | 0o4000 | 0o2000000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000 | 0o4000 | 0o2000000
    }
    #[cfg(target_os = "macos")]
    {
        0x0100 | 0x0004 | 0x1000000
    }
    #[cfg(target_os = "freebsd")]
    {
        0x0100 | 0x0004 | 0x100000
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        0
    }
}

fn open_regular_file_no_follow(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_safe_open_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// Safely walks `root` without following symlinks or reparse points, bounds directory depth and
/// traversal count, skips build/VCS directories and binary files containing NUL bytes, and scans
/// regular text files up to `max_file_bytes` (capped at `max_files`).
pub fn scan_workspace_dir(
    root: &Path,
    max_files: usize,
    max_file_bytes: usize,
) -> Result<WorkspaceScanReport, std::io::Error> {
    let root_meta = fs::symlink_metadata(root)?;
    if is_symlink_or_reparse(&root_meta) {
        return Ok(WorkspaceScanReport {
            files_scanned: 0,
            files_skipped: 1,
            findings: Vec::new(),
        });
    }
    if !root_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace scan root is not a directory",
        ));
    }

    let mut report = WorkspaceScanReport::default();
    if max_files == 0 {
        return Ok(report);
    }

    let max_dirs = max_files.saturating_mul(4).max(1024);
    let mut dirs_visited = 0usize;
    #[cfg(unix)]
    let mut visited_dirs: std::collections::HashSet<(u64, u64)> = {
        use std::os::unix::fs::MetadataExt;
        let mut set = std::collections::HashSet::new();
        set.insert((root_meta.dev(), root_meta.ino()));
        set
    };

    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if report.files_scanned >= max_files {
            break;
        }
        if dirs_visited >= max_dirs {
            report.files_skipped += 1;
            continue;
        }
        dirs_visited += 1;

        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) if dir.as_path() == root => return Err(err),
            Err(_) => {
                report.files_skipped += 1;
                continue;
            }
        };

        let mut entries: Vec<(OsString, PathBuf)> = Vec::new();
        for entry_res in read_dir {
            match entry_res {
                Ok(entry) => entries.push((entry.file_name(), entry.path())),
                Err(_) => report.files_skipped += 1,
            }
        }
        entries.sort();

        let mut child_dirs = Vec::new();
        for (name, path) in entries {
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => {
                    report.files_skipped += 1;
                    continue;
                }
            };
            if is_symlink_or_reparse(&meta) {
                report.files_skipped += 1;
                continue;
            }
            if meta.is_dir() {
                if name
                    .to_str()
                    .is_some_and(|s| SKIPPED_WORKSPACE_DIRS.contains(&s))
                {
                    continue;
                }
                if depth >= MAX_SCAN_DEPTH {
                    report.files_skipped += 1;
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if !visited_dirs.insert((meta.dev(), meta.ino())) {
                        report.files_skipped += 1;
                        continue;
                    }
                }
                child_dirs.push((path, depth + 1));
                continue;
            }
            if !meta.is_file() {
                report.files_skipped += 1;
                continue;
            }
            if report.files_scanned >= max_files {
                report.files_skipped += 1;
                continue;
            }
            if meta.len() > max_file_bytes as u64 {
                report.files_skipped += 1;
                continue;
            }

            let file = match open_regular_file_no_follow(&path) {
                Ok(f) => f,
                Err(_) => {
                    report.files_skipped += 1;
                    continue;
                }
            };
            let opened_meta = match file.metadata() {
                Ok(m) => m,
                Err(_) => {
                    report.files_skipped += 1;
                    continue;
                }
            };
            if is_symlink_or_reparse(&opened_meta)
                || !opened_meta.is_file()
                || opened_meta.len() > max_file_bytes as u64
            {
                report.files_skipped += 1;
                continue;
            }
            let opened_id = match wardline_platform::flock::file_identity(&file) {
                Ok(id) => id,
                Err(_) => {
                    report.files_skipped += 1;
                    continue;
                }
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if (meta.dev(), meta.ino()) != opened_id {
                    report.files_skipped += 1;
                    continue;
                }
            }
            #[cfg(not(unix))]
            {
                let _ = opened_id;
                match fs::symlink_metadata(&path) {
                    Ok(post_meta) if !is_symlink_or_reparse(&post_meta) && post_meta.is_file() => {}
                    _ => {
                        report.files_skipped += 1;
                        continue;
                    }
                }
            }
            let initial_cap = usize::try_from(opened_meta.len())
                .unwrap_or(max_file_bytes)
                .min(max_file_bytes)
                .min(64 * 1024);
            let mut buf = Vec::with_capacity(initial_cap);
            let read_limit = (max_file_bytes as u64).saturating_add(1);
            if file.take(read_limit).read_to_end(&mut buf).is_err() {
                buf.zeroize();
                report.files_skipped += 1;
                continue;
            }
            if buf.len() > max_file_bytes || buf.contains(&0u8) {
                buf.zeroize();
                report.files_skipped += 1;
                continue;
            }

            report.files_scanned += 1;
            let file_findings = scan_bytes(&buf);
            buf.zeroize();

            if !file_findings.is_empty() {
                let rel = path.strip_prefix(root).unwrap_or(&path);
                let rel_path = normalize_rel_path(rel);
                for finding in file_findings {
                    report.findings.push(FileSecretFinding {
                        rel_path: rel_path.clone(),
                        finding,
                    });
                }
            }
        }

        stack.extend(child_dirs.into_iter().rev());
    }

    Ok(report)
}

#[inline]
const fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
const fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
const fn is_base64url_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
const fn is_upper_alnum(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

#[inline]
const fn is_ascii_alnum_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[inline]
const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
const fn is_marker_tag_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
}

#[inline]
const fn is_lower_hex_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

#[inline]
const fn is_unquoted_value_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || b.is_ascii_control()
        || matches!(
            b,
            b'"' | b'\''
                | b'`'
                | b','
                | b';'
                | b'&'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'<'
                | b'>'
                | b'#'
                | b'|'
        )
}

#[inline]
fn has_left_word_boundary(input: &[u8], pos: usize) -> bool {
    pos == 0 || !is_word_byte(input[pos - 1])
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let len = needle.len();
    if len > haystack.len() {
        return None;
    }
    let last_start = haystack.len() - len;
    let mut i = 0usize;
    while i <= last_start {
        if haystack[i] == first && &haystack[i..i + len] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn unique_byte_count(bytes: &[u8]) -> usize {
    let mut seen = [false; 256];
    let mut unique = 0usize;
    for &b in bytes {
        let slot = &mut seen[usize::from(b)];
        if !*slot {
            *slot = true;
            unique += 1;
        }
    }
    unique
}

fn is_low_entropy_dummy(body: &[u8]) -> bool {
    if body.is_empty() {
        return true;
    }
    let mut counts = [0usize; 256];
    for &b in body {
        counts[usize::from(b)] += 1;
    }
    let mut unique = 0usize;
    let mut max_count = 0usize;
    for count in counts {
        if count > 0 {
            unique += 1;
            if count > max_count {
                max_count = count;
            }
        }
    }
    if unique < 6 || max_count.saturating_mul(10) >= body.len().saturating_mul(6) {
        return true;
    }
    shannon_entropy_bits(body) < 2.5
}

fn make_redacted_preview(kind: SecretKind, secret_bytes: &[u8]) -> String {
    if kind == SecretKind::PemPrivateKey {
        return "[PEM_PRIVATE_KEY]".to_string();
    }
    if secret_bytes.len() <= 4 {
        return "...".to_string();
    }
    let lossy = String::from_utf8_lossy(secret_bytes);
    let prefix: String = lossy
        .chars()
        .take(4)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    format!("{prefix}...")
}

fn exact_match_in_any(spans: &[(usize, usize)], start: usize, end: usize) -> bool {
    spans.binary_search(&(start, end)).is_ok()
}

fn collect_protected_spans(input: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let len = input.len();
    let mut i = 0usize;

    while i < len {
        match input[i] {
            b'[' => {
                if input[i..].starts_with(WARDLINE_PATTERN_REDACTED_PREFIX) {
                    let body_start = i + WARDLINE_PATTERN_REDACTED_PREFIX.len();
                    let limit = (body_start + MAX_MARKER_TAG_LEN).min(len);
                    let mut j = body_start;
                    while j < limit && is_marker_tag_byte(input[j]) {
                        j += 1;
                    }
                    if j > body_start
                        && j < len
                        && input[j] == b']'
                        && is_valid_pattern_redacted_tag(&input[body_start..j])
                    {
                        spans.push((i, j + 1));
                        i = j + 1;
                        continue;
                    }
                } else if input[i..].starts_with(WARDLINE_REDACTED_PREFIX) {
                    let after = i + WARDLINE_REDACTED_PREFIX.len();
                    if after < len && input[after] == b']' {
                        spans.push((i, after + 1));
                        i = after + 1;
                        continue;
                    }
                    if after < len && input[after] == b':' {
                        let body_start = after + 1;
                        let limit = (body_start + MAX_MARKER_TAG_LEN).min(len);
                        let mut j = body_start;
                        while j < limit && is_marker_tag_byte(input[j]) {
                            j += 1;
                        }
                        if j > body_start && j < len && input[j] == b']' {
                            spans.push((i, j + 1));
                            i = j + 1;
                            continue;
                        }
                    }
                }
            }
            b'w' if input[i..].starts_with(OPAQUE_HANDLE_PREFIX)
                && has_left_word_boundary(input, i) =>
            {
                let body_start = i + OPAQUE_HANDLE_PREFIX.len();
                let body_end = body_start + OPAQUE_HANDLE_HEX_LEN;
                if body_end <= len
                    && input[body_start..body_end]
                        .iter()
                        .all(|&b| is_lower_hex_byte(b))
                    && (body_end == len || !is_word_byte(input[body_end]))
                {
                    spans.push((i, body_end));
                    i = body_end;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }

    spans
}

#[inline]
fn token_char_run_end(input: &[u8], start: usize, cached_run: &mut (usize, usize)) -> usize {
    if start >= cached_run.0 && start < cached_run.1 {
        return cached_run.1;
    }
    let mut end = start;
    while end < input.len() && is_token_char(input[end]) {
        end += 1;
    }
    *cached_run = (start, end);
    end
}

fn scan_structured_patterns(input: &[u8], out: &mut Vec<RawFinding>) {
    let len = input.len();
    let mut i = 0usize;
    let mut token_run_cache = (0usize, 0usize);

    while i < len {
        let matched = match input[i] {
            b'-' => try_pem_private_key(input, i).map(|end| (SecretKind::PemPrivateKey, end)),
            b'A' => try_aws_access_key_id(input, i)
                .map(|end| (SecretKind::AwsAccessKeyId, end))
                .or_else(|| {
                    try_google_api_key(input, i).map(|end| (SecretKind::GoogleApiKey, end))
                }),
            b'g' => try_github_token(input, i, &mut token_run_cache)
                .map(|end| (SecretKind::GitHubToken, end)),
            b's' => {
                if let Some(end) = try_prefixed_token(
                    input,
                    i,
                    b"sk_live_",
                    24,
                    is_token_char,
                    false,
                    Some(&mut token_run_cache),
                ) {
                    Some((SecretKind::StripeSecretKey, end))
                } else if let Some(end) = try_prefixed_token(
                    input,
                    i,
                    b"sk-ant-",
                    24,
                    is_token_char,
                    false,
                    Some(&mut token_run_cache),
                ) {
                    Some((SecretKind::AnthropicApiKey, end))
                } else {
                    try_prefixed_token(
                        input,
                        i,
                        b"sk-proj-",
                        24,
                        is_token_char,
                        false,
                        Some(&mut token_run_cache),
                    )
                    .map(|end| (SecretKind::OpenAiApiKey, end))
                }
            }
            b'r' => try_prefixed_token(
                input,
                i,
                b"rk_live_",
                24,
                is_token_char,
                false,
                Some(&mut token_run_cache),
            )
            .map(|end| (SecretKind::StripeSecretKey, end)),
            b'x' => try_slack_token(input, i, &mut token_run_cache)
                .map(|end| (SecretKind::SlackToken, end)),
            b'n' => try_prefixed_token(input, i, b"npm_", 32, is_ascii_alnum_byte, true, None)
                .map(|end| (SecretKind::NpmToken, end)),
            b'p' => try_prefixed_token(
                input,
                i,
                b"pypi-AgEI",
                40,
                is_token_char,
                false,
                Some(&mut token_run_cache),
            )
            .map(|end| (SecretKind::PyPiToken, end)),
            b'e' => try_jwt_token(input, i).map(|end| (SecretKind::JwtToken, end)),
            _ => None,
        };

        if let Some((kind, end)) = matched {
            out.push(RawFinding {
                kind,
                start: i,
                end,
            });
            i = end;
        } else {
            i += 1;
        }
    }
}

fn try_prefixed_token(
    input: &[u8],
    pos: usize,
    prefix: &[u8],
    min_body_len: usize,
    body_pred: fn(u8) -> bool,
    require_right_word_boundary: bool,
    cached_token_run: Option<&mut (usize, usize)>,
) -> Option<usize> {
    if !has_left_word_boundary(input, pos) || !input[pos..].starts_with(prefix) {
        return None;
    }
    let body_start = pos + prefix.len();
    let end = if let Some(cache) = cached_token_run {
        token_char_run_end(input, body_start, cache)
    } else {
        let max_end = (body_start + MAX_STRUCTURED_TOKEN_BODY_LEN).min(input.len());
        let mut end = body_start;
        while end < max_end && body_pred(input[end]) {
            end += 1;
        }
        if end < input.len() && body_pred(input[end]) {
            return None;
        }
        end
    };
    let body_len = end - body_start;
    if body_len < min_body_len || body_len > MAX_STRUCTURED_TOKEN_BODY_LEN {
        return None;
    }
    if require_right_word_boundary && end < input.len() && is_word_byte(input[end]) {
        return None;
    }
    if is_low_entropy_dummy(&input[body_start..end]) {
        return None;
    }
    Some(end)
}

fn try_aws_access_key_id(input: &[u8], pos: usize) -> Option<usize> {
    if !has_left_word_boundary(input, pos) || pos + 20 > input.len() {
        return None;
    }
    let slice = &input[pos..pos + 20];
    if !slice.starts_with(b"AKIA") && !slice.starts_with(b"ASIA") {
        return None;
    }
    if pos + 20 < input.len() && is_word_byte(input[pos + 20]) {
        return None;
    }
    let body = &slice[4..20];
    if !body.iter().all(|&b| is_upper_alnum(b)) || is_low_entropy_dummy(body) {
        return None;
    }
    Some(pos + 20)
}

fn try_google_api_key(input: &[u8], pos: usize) -> Option<usize> {
    if !has_left_word_boundary(input, pos) || pos + 39 > input.len() {
        return None;
    }
    let slice = &input[pos..pos + 39];
    if !slice.starts_with(b"AIza") {
        return None;
    }
    if pos + 39 < input.len() && is_token_char(input[pos + 39]) {
        return None;
    }
    let body = &slice[4..39];
    if !body.iter().all(|&b| is_token_char(b)) || is_low_entropy_dummy(body) {
        return None;
    }
    Some(pos + 39)
}

fn try_github_token(
    input: &[u8],
    pos: usize,
    cached_token_run: &mut (usize, usize),
) -> Option<usize> {
    for prefix in [b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"] {
        if let Some(end) = try_prefixed_token(
            input,
            pos,
            prefix,
            36,
            is_token_char,
            false,
            Some(&mut *cached_token_run),
        ) {
            return Some(end);
        }
    }
    try_prefixed_token(
        input,
        pos,
        b"github_pat_",
        22,
        is_token_char,
        false,
        Some(cached_token_run),
    )
}

fn try_slack_token(
    input: &[u8],
    pos: usize,
    cached_token_run: &mut (usize, usize),
) -> Option<usize> {
    for prefix in [b"xoxb-", b"xoxp-", b"xoxa-", b"xoxr-"] {
        if let Some(end) = try_prefixed_token(
            input,
            pos,
            prefix,
            20,
            is_token_char,
            false,
            Some(&mut *cached_token_run),
        ) {
            return Some(end);
        }
    }
    None
}

fn try_pem_private_key(input: &[u8], pos: usize) -> Option<usize> {
    if pos > 0 && input[pos - 1] == b'-' {
        return None;
    }
    if !input[pos..].starts_with(PEM_BEGIN_PREFIX) {
        return None;
    }
    let label_start = pos + PEM_BEGIN_PREFIX.len();
    let search_limit = (pos + MAX_PEM_HEADER_LEN).min(input.len());
    let mut line_end = label_start;
    while line_end < search_limit && input[line_end] != b'\n' && input[line_end] != b'\r' {
        line_end += 1;
    }
    let line_slice = &input[label_start..line_end];
    let rel_suffix = find_subslice(line_slice, PEM_PRIVATE_KEY_SUFFIX)?;
    let mid = &line_slice[..rel_suffix];
    if !mid.is_empty()
        && (!mid.ends_with(b" ")
            || mid.windows(2).any(|w| w == b"--")
            || !mid
                .iter()
                .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'-'))
    {
        return None;
    }
    let header_end = label_start + rel_suffix + PEM_PRIVATE_KEY_SUFFIX.len();

    let mut expected_end =
        Vec::with_capacity(PEM_END_PREFIX.len() + mid.len() + PEM_PRIVATE_KEY_SUFFIX.len());
    expected_end.extend_from_slice(PEM_END_PREFIX);
    expected_end.extend_from_slice(mid);
    expected_end.extend_from_slice(PEM_PRIVATE_KEY_SUFFIX);

    let end = find_subslice(&input[header_end..], &expected_end).map_or(input.len(), |rel_end| {
        header_end + rel_end + expected_end.len()
    });
    Some(end)
}

fn try_jwt_token(input: &[u8], pos: usize) -> Option<usize> {
    if pos > 0 && (is_base64url_char(input[pos - 1]) || input[pos - 1] == b'.') {
        return None;
    }
    if !input[pos..].starts_with(b"eyJ") {
        return None;
    }
    let len = input.len();

    let mut seg1_end = pos + 3;
    while seg1_end < len && is_base64url_char(input[seg1_end]) {
        seg1_end += 1;
    }
    if seg1_end - pos < 10 || seg1_end >= len || input[seg1_end] != b'.' {
        return None;
    }

    let seg2_start = seg1_end + 1;
    let mut seg2_end = seg2_start;
    while seg2_end < len && is_base64url_char(input[seg2_end]) {
        seg2_end += 1;
    }
    if seg2_end - seg2_start < 10 || seg2_end >= len || input[seg2_end] != b'.' {
        return None;
    }

    let seg3_start = seg2_end + 1;
    let mut seg3_end = seg3_start;
    while seg3_end < len && is_base64url_char(input[seg3_end]) {
        seg3_end += 1;
    }
    let sig_len = seg3_end - seg3_start;
    let total_len = seg3_end - pos;
    if sig_len < 20 || total_len < 60 {
        return None;
    }
    if seg3_end + 1 < len && input[seg3_end] == b'.' && is_base64url_char(input[seg3_end + 1]) {
        return None;
    }

    let header = &input[pos..seg1_end];
    let payload = &input[seg2_start..seg2_end];
    let sig = &input[seg3_start..seg3_end];
    if unique_byte_count(header) < 5 || unique_byte_count(payload) < 4 || is_low_entropy_dummy(sig)
    {
        return None;
    }

    Some(seg3_end)
}

fn is_secret_key_identifier(ident: &[u8]) -> bool {
    let n = ident.len();
    if !(5..=96).contains(&n) {
        return false;
    }
    let mut lower = [0u8; 96];
    for (dst, &src) in lower[..n].iter_mut().zip(ident.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    let lower = &lower[..n];
    for &kw in SECRET_KEY_SUFFIXES {
        if n < kw.len() || !lower.ends_with(kw) {
            continue;
        }
        let prefix_len = n - kw.len();
        if prefix_len == 0 {
            return true;
        }
        let prev = ident[prefix_len - 1];
        let first_kw_orig = ident[prefix_len];
        if prev == b'_'
            || prev == b'-'
            || ((prev.is_ascii_lowercase() || prev.is_ascii_digit())
                && first_kw_orig.is_ascii_uppercase())
        {
            return true;
        }
    }
    false
}

fn has_long_repeated_run(val: &[u8], min_run: usize) -> bool {
    if val.len() < min_run {
        return false;
    }
    let mut run = 1usize;
    for w in val.windows(2) {
        if w[0] == w[1] {
            run += 1;
            if run >= min_run {
                return true;
            }
        } else {
            run = 1;
        }
    }
    false
}

fn is_placeholder_or_non_secret_value(val: &[u8]) -> bool {
    if val.is_empty() || val.len() > MAX_ASSIGNMENT_VALUE_LEN {
        return true;
    }
    if val
        .iter()
        .any(|&b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'\\')
    {
        return true;
    }
    if val.starts_with(b"$")
        || val.starts_with(b"/")
        || val.starts_with(b"./")
        || val.starts_with(b"../")
        || val.starts_with(b"~/")
        || (val.starts_with(b"<") && val.ends_with(b">"))
    {
        return true;
    }
    if val.len() >= 3 && val[0].is_ascii_alphabetic() && val[1] == b':' && val[2] == b'/' {
        return true;
    }
    if find_subslice(val, b"${").is_some()
        || find_subslice(val, b"{{").is_some()
        || find_subslice(val, b"}}").is_some()
        || find_subslice(val, b"$(").is_some()
        || find_subslice(val, b"::").is_some()
    {
        return true;
    }
    if has_long_repeated_run(val, 8) {
        return true;
    }

    let n = val.len();
    let mut lower = [0u8; MAX_ASSIGNMENT_VALUE_LEN];
    for (dst, &src) in lower[..n].iter_mut().zip(val.iter()) {
        *dst = src.to_ascii_lowercase();
    }
    let lower = &lower[..n];

    if NON_SECRET_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    if PLACEHOLDER_SUBSTRINGS
        .iter()
        .any(|needle| find_subslice(lower, needle).is_some())
    {
        return true;
    }
    if lower == b"abcdefghijklmnopqrstuvwxyz" || lower == b"zyxwvutsrqponmlkjihgfedcba" {
        return true;
    }

    false
}

fn is_auth_header_identifier(ident: &[u8]) -> bool {
    ident.eq_ignore_ascii_case(b"authorization")
        || ident.eq_ignore_ascii_case(b"proxy-authorization")
        || ident.eq_ignore_ascii_case(b"proxy_authorization")
}

fn scan_high_entropy_assignments(input: &[u8], out: &mut Vec<RawFinding>) {
    const MAX_REJECTED_PROBES_PER_UNQUOTED_RUN: u8 = 2;
    let len = input.len();
    let mut i = 0usize;
    // Cached enclosing delimiter-free unquoted run: (run_start, run_end, rejected_probe_count).
    let mut unquoted_run = (0usize, 0usize, 0u8);

    while i < len {
        if !is_word_byte(input[i]) {
            i += 1;
            continue;
        }
        let ident_start = i;
        while i < len && is_ident_byte(input[i]) {
            i += 1;
        }
        let ident_end = i;
        let ident = &input[ident_start..ident_end];
        let is_secret_key = is_secret_key_identifier(ident);
        let is_auth_header = !is_secret_key && is_auth_header_identifier(ident);
        if !is_secret_key && !is_auth_header {
            continue;
        }

        let mut cursor = ident_end;
        if ident_start > 0
            && matches!(input[ident_start - 1], b'"' | b'\'')
            && cursor < len
            && input[cursor] == input[ident_start - 1]
        {
            cursor += 1;
        }

        while cursor < len && matches!(input[cursor], b' ' | b'\t') {
            cursor += 1;
        }
        if cursor >= len {
            continue;
        }

        match input[cursor] {
            b'=' => {
                if cursor + 1 < len && matches!(input[cursor + 1], b'=' | b'>') {
                    continue;
                }
                cursor += 1;
            }
            b':' => {
                if cursor + 1 < len && input[cursor + 1] == b':' {
                    continue;
                }
                cursor += 1;
                if cursor < len && input[cursor] == b'=' {
                    cursor += 1;
                }
            }
            _ => continue,
        }

        while cursor < len && matches!(input[cursor], b' ' | b'\t') {
            cursor += 1;
        }
        if cursor >= len {
            continue;
        }

        let mut saw_auth_scheme = false;
        if !matches!(input[cursor], b'"' | b'\'' | b'`') {
            for &scheme in AUTH_SCHEMES {
                if input[cursor..].len() > scheme.len()
                    && input[cursor..cursor + scheme.len()].eq_ignore_ascii_case(scheme)
                {
                    cursor += scheme.len();
                    while cursor < len && matches!(input[cursor], b' ' | b'\t') {
                        cursor += 1;
                    }
                    saw_auth_scheme = true;
                    break;
                }
            }
            if cursor >= len {
                continue;
            }
        }

        let (is_unquoted, mut val_start, val_end) = if matches!(input[cursor], b'"' | b'\'' | b'`')
        {
            let quote = input[cursor];
            let start = cursor + 1;
            let limit = (start + MAX_UNQUOTED_SCAN_LEN).min(len);
            let mut end = start;
            let mut found_close = false;
            while end < limit && input[end] != b'\n' && input[end] != b'\r' {
                if input[end] == quote {
                    found_close = true;
                    break;
                }
                end += 1;
            }
            if !found_close {
                continue;
            }
            (false, start, end)
        } else {
            let start = cursor;
            if !(unquoted_run.0..unquoted_run.1).contains(&start) {
                let mut run_end = start;
                while run_end < len && !is_unquoted_value_delimiter(input[run_end]) {
                    run_end += 1;
                }
                unquoted_run = (start, run_end, 0);
            }
            let mut end = unquoted_run
                .1
                .min(start.saturating_add(MAX_UNQUOTED_SCAN_LEN));
            while end > start && input[end - 1] == b'.' {
                end -= 1;
            }
            (true, start, end)
        };

        if !saw_auth_scheme {
            let raw_val = &input[val_start..val_end];
            for &scheme in AUTH_SCHEMES {
                if raw_val.len() > scheme.len()
                    && raw_val[..scheme.len()].eq_ignore_ascii_case(scheme)
                {
                    val_start += scheme.len();
                    while val_start < val_end && matches!(input[val_start], b' ' | b'\t') {
                        val_start += 1;
                    }
                    saw_auth_scheme = true;
                    break;
                }
            }
        }

        let val = &input[val_start..val_end];
        let accepted =
            (!is_auth_header || saw_auth_scheme) && val.len() >= MIN_HIGH_ENTROPY_LEN && {
                let eval_slice = &val[..val.len().min(MAX_ASSIGNMENT_VALUE_LEN)];
                !is_placeholder_or_non_secret_value(eval_slice)
                    && shannon_entropy_bits(eval_slice) >= MIN_HIGH_ENTROPY_BITS
            };
        if !accepted {
            if is_unquoted {
                unquoted_run.2 = unquoted_run.2.saturating_add(1);
                if unquoted_run.2 >= MAX_REJECTED_PROBES_PER_UNQUOTED_RUN {
                    i = i.max(unquoted_run.1);
                }
            }
            continue;
        }

        out.push(RawFinding {
            kind: SecretKind::HighEntropyAssignment,
            start: val_start,
            end: val_end,
        });
        i = i.max(val_end);
    }
}

fn normalize_rel_path(rel: &Path) -> String {
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn open_regular_file_no_follow_rejects_symlinks_without_following() {
        let dir = std::env::temp_dir().join(format!("wardline_det_nofollow_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let target = dir.join("target.txt");
        fs::write(&target, b"hello").expect("write target");
        let link = dir.join("link.txt");

        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_file(&target, &link).is_ok();

        if created {
            match open_regular_file_no_follow(&link) {
                Err(_) => {
                    // On Unix, O_NOFOLLOW fails with ELOOP immediately.
                }
                Ok(file) => {
                    // On Windows, FILE_FLAG_OPEN_REPARSE_POINT opens the reparse point itself,
                    // so post-open metadata MUST identify it as a symlink/reparse point.
                    let meta = file.metadata().expect("metadata on open reparse point");
                    assert!(
                        is_symlink_or_reparse(&meta),
                        "expected reparse point attribute on opened symlink"
                    );
                }
            }
        }

        let reg = open_regular_file_no_follow(&target).expect("regular file opens cleanly");
        let reg_meta = reg.metadata().expect("regular file metadata");
        assert!(!is_symlink_or_reparse(&reg_meta));
        assert!(reg_meta.is_file());
        assert!(wardline_platform::flock::file_identity(&reg).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_file_no_follow_does_not_hang_on_unix_fifo() {
        let dir = std::env::temp_dir().join(format!("wardline_det_fifo_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let fifo = dir.join("stall.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed");

        // Must return immediately due to O_NONBLOCK and never hang waiting for a writer.
        if let Ok(file) = open_regular_file_no_follow(&fifo) {
            let meta = file.metadata().expect("fifo metadata");
            assert!(
                !meta.is_file(),
                "FIFO must not be reported as a regular file"
            );
        }

        let report = scan_workspace_dir(&dir, 10, 4096).expect("scan dir with fifo");
        assert_eq!(report.files_scanned, 0);
        assert!(report.files_skipped >= 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn high_entropy_assignment_scan_is_linear_on_adversarial_repeats_and_detects_real_secrets() {
        let low_entropy_bomb = "token=".repeat(10_000);
        let start = std::time::Instant::now();
        let low_findings = scan_bytes(low_entropy_bomb.as_bytes());
        assert!(low_findings.is_empty());
        assert!(
            start.elapsed() < std::time::Duration::from_millis(500),
            "repeated 'token=' scan took {:?}",
            start.elapsed()
        );

        let high_entropy_bomb = "token=A1b2C3d4E5f6G7h8:".repeat(2_000);
        let start = std::time::Instant::now();
        let high_findings = scan_bytes(high_entropy_bomb.as_bytes());
        assert!(!high_findings.is_empty());
        assert!(
            start.elapsed() < std::time::Duration::from_millis(500),
            "repeated high-entropy assignment scan took {:?}",
            start.elapsed()
        );

        // Real unquoted assignments and URL query parameters remain detected accurately.
        let real_assign = b"api_key=k9Xp2Qm7Zv4Rn8Lw1Ty5Bc3Df";
        let f_assign = scan_bytes(real_assign);
        assert_eq!(f_assign.len(), 1);
        assert_eq!(f_assign[0].kind, SecretKind::HighEntropyAssignment);
        assert_eq!(
            &real_assign[f_assign[0].start..f_assign[0].end],
            b"k9Xp2Qm7Zv4Rn8Lw1Ty5Bc3Df"
        );

        let url_assign =
            b"https://api.example.test/v1/items?token=k9Xp2Qm7Zv4Rn8Lw1Ty5Bc3Df&page=1";
        let f_url = scan_bytes(url_assign);
        assert_eq!(f_url.len(), 1);
        assert_eq!(f_url[0].kind, SecretKind::HighEntropyAssignment);
        assert_eq!(
            &url_assign[f_url[0].start..f_url[0].end],
            b"k9Xp2Qm7Zv4Rn8Lw1Ty5Bc3Df"
        );

        let nested_url =
            b"redirect_token=https://api.example.test/cb?api_key=k9Xp2Qm7Zv4Rn8Lw1Ty5Bc3Df";
        let f_nested = scan_bytes(nested_url);
        assert_eq!(f_nested.len(), 1);
        assert_eq!(f_nested[0].kind, SecretKind::HighEntropyAssignment);
        assert_eq!(
            &nested_url[f_nested[0].start..f_nested[0].end],
            b"k9Xp2Qm7Zv4Rn8Lw1Ty5Bc3Df"
        );
    }
}
