#![forbid(unsafe_code)]

use crate::CoreError;

const FORBIDDEN_PREFIXES: &[&str] = &[r"\\?\", r"\\.\", r"\??\"];
const RESERVED_DOS_NAMES: &[&str] = &[
    "con",
    "conin$",
    "conout$",
    "prn",
    "aux",
    "nul",
    "com1",
    "com2",
    "com3",
    "com4",
    "com5",
    "com6",
    "com7",
    "com8",
    "com9",
    "com\u{00b9}",
    "com\u{00b2}",
    "com\u{00b3}",
    "lpt1",
    "lpt2",
    "lpt3",
    "lpt4",
    "lpt5",
    "lpt6",
    "lpt7",
    "lpt8",
    "lpt9",
    "lpt\u{00b9}",
    "lpt\u{00b2}",
    "lpt\u{00b3}",
];

pub fn validate_safe_windows_path(raw: &str) -> Result<(), CoreError> {
    if raw.is_empty() {
        return Err(CoreError::UnsafeWindowsPath("empty path".to_string()));
    }
    if raw.contains('\0') {
        return Err(CoreError::UnsafeWindowsPath(
            "embedded NUL byte rejected".to_string(),
        ));
    }
    if raw.bytes().any(|b| b < 0x20) {
        return Err(CoreError::UnsafeWindowsPath(
            "ASCII control character rejected in path".to_string(),
        ));
    }
    let normalized_slashes = raw.replace('/', "\\");
    for prefix in FORBIDDEN_PREFIXES {
        if normalized_slashes.starts_with(prefix) {
            return Err(CoreError::UnsafeWindowsPath(format!(
                "kernel/device namespace prefix '{prefix}' rejected"
            )));
        }
    }
    if normalized_slashes.starts_with(r"\\") {
        return Err(CoreError::UnsafeWindowsPath(
            "UNC network share path rejected".to_string(),
        ));
    }
    if normalized_slashes.starts_with('\\') {
        return Err(CoreError::UnsafeWindowsPath(
            "drive-root-relative path starting with '\\' rejected".to_string(),
        ));
    }
    let bytes = normalized_slashes.as_bytes();
    let after_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.get(2) != Some(&b'\\') {
            return Err(CoreError::UnsafeWindowsPath(
                "drive-relative Windows path rejected".to_string(),
            ));
        }
        &normalized_slashes[2..]
    } else {
        normalized_slashes.as_str()
    };
    if after_drive.contains(':') {
        return Err(CoreError::UnsafeWindowsPath(
            "NTFS Alternate Data Stream / colon component rejected".to_string(),
        ));
    }
    if normalized_slashes.ends_with("...") {
        return Err(CoreError::UnsafeWindowsPath(
            "ambiguous dot component rejected".to_string(),
        ));
    }
    for seg in normalized_slashes.split('\\') {
        let trimmed = seg.trim_end_matches([' ', '.']);
        if !seg.is_empty() && seg != "." && seg != ".." && trimmed.is_empty() {
            return Err(CoreError::UnsafeWindowsPath(format!(
                "ambiguous dot/space path segment '{seg}' rejected"
            )));
        }
        let stem = trimmed
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end_matches(' ');
        if !stem.is_empty() && RESERVED_DOS_NAMES.contains(&stem.to_ascii_lowercase().as_str()) {
            return Err(CoreError::UnsafeWindowsPath(format!(
                "reserved Windows DOS device name '{seg}' rejected"
            )));
        }
    }
    Ok(())
}

pub fn normalize_windows_lexical_path(raw: &str) -> Result<String, CoreError> {
    validate_safe_windows_path(raw)?;
    let replaced = raw.replace('/', "\\");

    let (prefix, rest) = {
        let b = replaced.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            (
                format!("{}:\\", b[0].to_ascii_uppercase() as char),
                replaced[2..].trim_start_matches('\\'),
            )
        } else {
            (String::new(), replaced.as_str())
        }
    };

    let mut stack: Vec<&str> = Vec::new();
    for comp in rest.split('\\') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if stack.is_empty() {
                if prefix.is_empty() {
                    return Err(CoreError::UnsafeWindowsPath(
                        "relative path escapes root via '..'".to_string(),
                    ));
                }
            } else {
                stack.pop();
            }
            continue;
        }
        let cleaned = comp.trim_end_matches([' ', '.']);
        if cleaned.is_empty() {
            return Err(CoreError::UnsafeWindowsPath(
                "dot-only path segment rejected".to_string(),
            ));
        }
        stack.push(cleaned);
    }

    if prefix.is_empty() {
        Ok(if stack.is_empty() {
            ".".to_string()
        } else {
            stack.join("\\")
        })
    } else {
        Ok(format!("{prefix}{}", stack.join("\\")))
    }
}

pub fn is_lexical_prefix_match(candidate: &str, allowed_root: &str) -> bool {
    let Ok(cand_norm) = normalize_windows_lexical_path(candidate) else {
        return false;
    };
    let Ok(root_norm) = normalize_windows_lexical_path(allowed_root) else {
        return false;
    };
    let cand_lc = cand_norm.to_ascii_lowercase();
    let root_lc = root_norm.trim_end_matches('\\').to_ascii_lowercase();

    if root_lc.is_empty() || root_lc == "." {
        return !cand_lc.contains(':');
    }
    if cand_lc == root_lc {
        return true;
    }
    let prefix = format!("{root_lc}\\");
    cand_lc.starts_with(&prefix)
}

pub fn looks_like_windows_path(raw: &str) -> bool {
    let b = raw.as_bytes();
    raw.starts_with(r"\\")
        || raw.starts_with(r"\??\")
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

pub fn validate_safe_posix_path(raw: &str) -> Result<(), CoreError> {
    if raw.is_empty() {
        return Err(CoreError::UnsafeWindowsPath("empty path".to_string()));
    }
    if raw.contains('\0') {
        return Err(CoreError::UnsafeWindowsPath(
            "embedded NUL byte rejected".to_string(),
        ));
    }
    if raw.contains(['\r', '\n']) {
        return Err(CoreError::UnsafeWindowsPath(
            "ASCII control character rejected in path".to_string(),
        ));
    }
    if raw.starts_with("//") {
        return Err(CoreError::UnsafeWindowsPath(
            "leading '//' network/implementation-defined path rejected".to_string(),
        ));
    }
    let is_abs = raw.starts_with('/');
    if !is_abs {
        let mut depth: usize = 0;
        for comp in raw.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                if depth == 0 {
                    return Err(CoreError::UnsafeWindowsPath(
                        "relative path escapes root via '..'".to_string(),
                    ));
                }
                depth -= 1;
            } else {
                depth += 1;
            }
        }
    }
    Ok(())
}

pub fn normalize_posix_lexical_path(raw: &str) -> Result<String, CoreError> {
    validate_safe_posix_path(raw)?;
    let is_abs = raw.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for comp in raw.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            if stack.is_empty() {
                if !is_abs {
                    return Err(CoreError::UnsafeWindowsPath(
                        "relative path escapes root via '..'".to_string(),
                    ));
                }
            } else {
                stack.pop();
            }
            continue;
        }
        stack.push(comp);
    }
    if is_abs {
        if stack.is_empty() {
            Ok("/".to_string())
        } else {
            Ok(format!("/{}", stack.join("/")))
        }
    } else if stack.is_empty() {
        Ok(".".to_string())
    } else {
        Ok(stack.join("/"))
    }
}

pub fn validate_safe_host_path(raw: &str) -> Result<(), CoreError> {
    if cfg!(windows) || looks_like_windows_path(raw) {
        validate_safe_windows_path(raw)
    } else {
        validate_safe_posix_path(raw)
    }
}

pub fn normalize_host_lexical_path(raw: &str) -> Result<String, CoreError> {
    if cfg!(windows) || looks_like_windows_path(raw) {
        normalize_windows_lexical_path(raw)
    } else {
        normalize_posix_lexical_path(raw)
    }
}

pub fn is_host_prefix_match(candidate: &str, allowed_root: &str) -> bool {
    if cfg!(windows) || looks_like_windows_path(candidate) || looks_like_windows_path(allowed_root)
    {
        return is_lexical_prefix_match(candidate, allowed_root);
    }
    let Ok(cand_norm) = normalize_posix_lexical_path(candidate) else {
        return false;
    };
    let Ok(root_norm) = normalize_posix_lexical_path(allowed_root) else {
        return false;
    };

    let (cand_cmp, root_cmp) = if cfg!(target_os = "macos") {
        (
            cand_norm.to_ascii_lowercase(),
            root_norm.to_ascii_lowercase(),
        )
    } else {
        (cand_norm, root_norm)
    };

    if root_cmp == "." || root_cmp.is_empty() {
        return !cand_cmp.starts_with('/') && !cand_cmp.contains(':');
    }
    if root_cmp == "/" {
        return cand_cmp.starts_with('/');
    }
    let root_trim = root_cmp.trim_end_matches('/');
    if cand_cmp == root_trim {
        return true;
    }
    cand_cmp.starts_with(&format!("{root_trim}/"))
}

/// Cross-OS path glob matcher supporting `**` (cross-segment wildcard), `*` (single-segment
/// wildcard), and `?` (single non-separator character). Normalizes `\` to `/` and compares
/// case-insensitively on Windows/macOS.
pub fn path_matches_glob(path: &str, pattern: &str) -> bool {
    let p_norm = path.trim().replace('\\', "/");
    let g_norm = pattern.trim().replace('\\', "/");
    if p_norm.is_empty() || g_norm.is_empty() {
        return false;
    }
    let case_insensitive = cfg!(any(windows, target_os = "macos"))
        || looks_like_windows_path(path)
        || looks_like_windows_path(pattern);
    let p_str = if case_insensitive {
        p_norm.to_ascii_lowercase()
    } else {
        p_norm
    };
    let g_str = if case_insensitive {
        g_norm.to_ascii_lowercase()
    } else {
        g_norm
    };

    // Treat bare prefix without wildcards as segment-boundary prefix match too.
    if !g_str.contains(['*', '?']) {
        let gt = g_str.trim_end_matches('/');
        if gt.is_empty() || gt == "/" {
            return p_str.starts_with('/');
        }
        return p_str == gt || p_str.starts_with(&format!("{gt}/"));
    }

    if glob_match_chars(&p_str, &g_str) {
        return true;
    }

    // Trailing `/**` also matches the exact stripped prefix without a trailing slash
    // (e.g. `/v1/admin/**` matches `/v1/admin`). Strip all trailing `/**` segments first
    // so repeated `/**/**/...` patterns invoke `glob_match_chars` at most once.
    let mut trimmed = g_str.as_str();
    while let Some(stripped) = trimmed.strip_suffix("/**") {
        if stripped.is_empty() {
            break;
        }
        trimmed = stripped;
    }
    trimmed.len() < g_str.len() && glob_match_chars(&p_str, trimmed)
}

fn glob_match_chars(text: &str, pat: &str) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Tok {
        DoubleStar,
        DoubleStarSlashBoundary,
        DoubleStarSlashMid,
        SingleStar,
        Question,
        Lit(char),
    }

    let pat_chars: Vec<char> = pat.chars().collect();
    let mut tokens: Vec<Tok> = Vec::with_capacity(pat_chars.len());
    let mut i = 0usize;
    while i < pat_chars.len() {
        if pat_chars[i] == '*' {
            if i + 1 < pat_chars.len() && pat_chars[i + 1] == '*' {
                while i < pat_chars.len() && pat_chars[i] == '*' {
                    i += 1;
                }
                let at_seg_boundary = tokens.is_empty()
                    || matches!(tokens.last(), Some(Tok::Lit('/') | Tok::DoubleStarSlashMid));
                if at_seg_boundary && i < pat_chars.len() && pat_chars[i] == '/' {
                    i += 1; // consume the '/'
                    if tokens.last() != Some(&Tok::DoubleStarSlashMid) {
                        tokens.push(Tok::DoubleStarSlashBoundary);
                        tokens.push(Tok::DoubleStarSlashMid);
                    }
                } else if tokens.last() != Some(&Tok::DoubleStar) {
                    tokens.push(Tok::DoubleStar);
                }
            } else {
                i += 1;
                if tokens.last() != Some(&Tok::SingleStar)
                    && tokens.last() != Some(&Tok::DoubleStar)
                {
                    tokens.push(Tok::SingleStar);
                }
            }
        } else if pat_chars[i] == '?' {
            i += 1;
            tokens.push(Tok::Question);
        } else {
            tokens.push(Tok::Lit(pat_chars[i]));
            i += 1;
        }
    }

    let m = tokens.len();
    let mut cur = vec![false; m + 1];
    let mut next = vec![false; m + 1];

    let apply_epsilons = |states: &mut [bool]| {
        for idx in 0..m {
            if !states[idx] {
                continue;
            }
            match tokens[idx] {
                Tok::SingleStar | Tok::DoubleStar => {
                    states[idx + 1] = true;
                }
                Tok::DoubleStarSlashBoundary => {
                    states[idx + 2] = true;
                }
                Tok::DoubleStarSlashMid | Tok::Question | Tok::Lit(_) => {}
            }
        }
    };

    cur[0] = true;
    apply_epsilons(&mut cur);

    for ch in text.chars() {
        next.fill(false);
        for idx in 0..m {
            if !cur[idx] {
                continue;
            }
            match tokens[idx] {
                Tok::DoubleStar => {
                    next[idx] = true;
                }
                Tok::DoubleStarSlashBoundary => {
                    if ch == '/' {
                        next[idx] = true;
                    } else {
                        next[idx + 1] = true;
                    }
                }
                Tok::DoubleStarSlashMid => {
                    if ch == '/' {
                        next[idx - 1] = true;
                    } else {
                        next[idx] = true;
                    }
                }
                Tok::SingleStar => {
                    if ch != '/' {
                        next[idx] = true;
                    }
                }
                Tok::Question => {
                    if ch != '/' {
                        next[idx + 1] = true;
                    }
                }
                Tok::Lit(expected) => {
                    if ch == expected {
                        next[idx + 1] = true;
                    }
                }
            }
        }
        apply_epsilons(&mut next);
        std::mem::swap(&mut cur, &mut next);
    }

    cur[m]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_namespace_unc_and_ads() {
        assert!(validate_safe_windows_path(r"\\?\C:\Windows\System32\cmd.exe").is_err());
        assert!(validate_safe_windows_path(r"\\evil-smb\share\bin.exe").is_err());
        assert!(validate_safe_windows_path(r"C:\work\secret.txt:hidden").is_err());
        assert!(validate_safe_windows_path(r"C:\work\file::$DATA").is_err());
        assert!(validate_safe_windows_path(r"C:\work\CON.txt").is_err());
        assert!(validate_safe_windows_path(r"C:\work\nul").is_err());
        assert!(validate_safe_windows_path("C:foo.exe").is_err());
        assert!(validate_safe_windows_path("C:").is_err());
    }

    #[test]
    fn enforces_segment_boundary_case_insensitively() {
        assert!(is_lexical_prefix_match(
            r"c:/Work/Repo/src\main.rs",
            r"C:\work\repo"
        ));
        assert!(!is_lexical_prefix_match(
            r"C:\work\repo2\evil.txt",
            r"C:\work\repo"
        ));
    }

    #[test]
    fn posix_normalization_and_prefix_match() {
        assert_eq!(
            normalize_posix_lexical_path("/work//repo/./src/../Cargo.toml").unwrap(),
            "/work/repo/Cargo.toml"
        );
        assert!(validate_safe_posix_path("../outside").is_err());
        assert!(validate_safe_posix_path("a/\0b").is_err());
        if cfg!(not(windows)) {
            assert!(is_host_prefix_match("/work/repo/src/main.rs", "/work/repo"));
            assert!(!is_host_prefix_match("/work/repo2/evil.txt", "/work/repo"));
            assert!(is_host_prefix_match(
                r"c:/Work/Repo/src\main.rs",
                r"C:\work\repo"
            ));
        }
    }

    #[test]
    fn blocks_control_chars_active_dos_devices_and_dot_space_segments() {
        for bad in [
            "C:\\work\\a\r\nb.txt",
            "C:\\work\\tab\tfile.txt",
            "C:\\work\\ctrl\x07.txt",
            r"C:\work\CONIN$",
            r"C:\work\conout$.txt",
            "C:\\work\\COM\u{00b9}.txt",
            "C:\\work\\COM\u{00b2}",
            "C:\\work\\COM\u{00b3}.bin",
            "C:\\work\\LPT\u{00b9}.dat",
            "C:\\work\\LPT\u{00b2}",
            "C:\\work\\LPT\u{00b3}.log",
            r"C:\work\CON .txt",
            r"C:\work\NUL .txt",
            r"C:\work\.. \secret",
            r"C:\work\.. .\secret",
            r"C:\work\. .\secret",
            r"C:\work\   \secret",
            r"C:\work\...\secret",
        ] {
            assert!(
                validate_safe_windows_path(bad).is_err(),
                "expected '{bad:?}' to fail validate_safe_windows_path"
            );
            assert!(
                normalize_windows_lexical_path(bad).is_err(),
                "expected '{bad:?}' to fail normalize_windows_lexical_path"
            );
        }
        assert_eq!(
            normalize_windows_lexical_path(r"C:\Work\file.txt. . ").unwrap(),
            r"C:\Work\file.txt"
        );
    }

    #[test]
    fn glob_segment_exact_double_star_unicode_question_and_trailing_double_star() {
        // S2A-H2: segment-exact `**/` prevents substring prefix erasure.
        assert!(!path_matches_glob(
            "/workspace/nonpublic/secret.txt",
            "/workspace/**/public/**"
        ));
        assert!(!path_matches_glob("work/notsecrets/key", "**/secrets/**"));
        assert!(path_matches_glob(
            "/workspace/public/file.txt",
            "/workspace/**/public/**"
        ));
        assert!(path_matches_glob(
            "/workspace/a/b/public/file.txt",
            "/workspace/**/public/**"
        ));
        assert!(path_matches_glob("secrets/key", "**/secrets/**"));

        // S2A-L1: Unicode scalar `?` matching.
        assert!(path_matches_glob("caf\u{00e9}.txt", "caf?.txt"));
        assert!(!path_matches_glob("caf\u{00e9}\u{00e9}.txt", "caf?.txt"));

        // S2B-M3: trailing `/**` matches exact stripped prefix without trailing slash.
        assert!(path_matches_glob("/v1/admin", "/v1/admin/**"));
        assert!(path_matches_glob("/v1/admin/", "/v1/admin/**"));
        assert!(path_matches_glob("/v1/admin/users/42", "/v1/admin/**"));
        assert!(!path_matches_glob("/v1/administrator", "/v1/admin/**"));
        assert!(path_matches_glob("workspace/secrets", "**/secrets/**"));
    }

    #[test]
    fn repeated_trailing_double_star_avoids_quadratic_rescan() {
        let pat = format!("a{}", "/**".repeat(500));
        let start = std::time::Instant::now();
        assert!(!path_matches_glob("b/c/d/e/f/g/h/i/j", &pat));
        let budget = if cfg!(debug_assertions) {
            std::time::Duration::from_secs(1)
        } else {
            std::time::Duration::from_millis(200)
        };
        assert!(
            start.elapsed() < budget,
            "repeated trailing /** took {:?}",
            start.elapsed()
        );
        assert!(path_matches_glob("a", "a/**"));
        assert!(path_matches_glob("a/b/c", "a/**"));
        assert!(path_matches_glob("a", &pat));
        assert!(path_matches_glob("a/b/c", &pat));
    }
}
