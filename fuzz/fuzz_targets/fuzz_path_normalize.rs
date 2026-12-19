#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_core::path::{
    is_host_prefix_match, is_lexical_prefix_match, looks_like_windows_path,
    normalize_host_lexical_path, normalize_posix_lexical_path, normalize_windows_lexical_path,
    path_matches_glob, validate_safe_host_path, validate_safe_posix_path,
    validate_safe_windows_path,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        let _ = validate_safe_host_path(raw);
        let _ = validate_safe_windows_path(raw);
        let _ = validate_safe_posix_path(raw);

        if let Ok(win_norm) = normalize_windows_lexical_path(raw) {
            assert!(!win_norm.contains('\0'));
            assert!(
                !win_norm.split(['/', '\\']).any(|seg| seg == ".."),
                "uncollapsed '..' in normalized Windows path: {win_norm:?}"
            );
            assert_eq!(
                normalize_windows_lexical_path(&win_norm).ok().as_deref(),
                Some(win_norm.as_str()),
                "normalize_windows_lexical_path must be idempotent"
            );
        }

        if let Ok(posix_norm) = normalize_posix_lexical_path(raw) {
            assert!(!posix_norm.contains('\0'));
            assert!(
                !posix_norm.split('/').any(|seg| seg == ".."),
                "uncollapsed '..' in normalized POSIX path: {posix_norm:?}"
            );
            assert_eq!(
                normalize_posix_lexical_path(&posix_norm).ok().as_deref(),
                Some(posix_norm.as_str()),
                "normalize_posix_lexical_path must be idempotent"
            );
        }

        if let Ok(host_norm) = normalize_host_lexical_path(raw) {
            assert!(!host_norm.contains('\0'));
            let uses_win = cfg!(windows) || looks_like_windows_path(raw);
            if uses_win {
                assert!(
                    !host_norm.split(['/', '\\']).any(|seg| seg == ".."),
                    "uncollapsed '..' in normalized host path: {host_norm:?}"
                );
            } else {
                assert!(
                    !host_norm.split('/').any(|seg| seg == ".."),
                    "uncollapsed '..' in normalized host path: {host_norm:?}"
                );
            }
            if cfg!(windows) || looks_like_windows_path(raw) == looks_like_windows_path(&host_norm)
            {
                assert_eq!(
                    normalize_host_lexical_path(&host_norm).ok().as_deref(),
                    Some(host_norm.as_str()),
                    "normalize_host_lexical_path must be idempotent"
                );
            }
        }

        let (p, pat) = match raw.split_once('\0') {
            Some(pair) => pair,
            None => {
                let mut mid = raw.len() / 2;
                while mid > 0 && !raw.is_char_boundary(mid) {
                    mid -= 1;
                }
                raw.split_at(mid)
            }
        };
        let _ = path_matches_glob(p, pat);
        let _ = path_matches_glob(raw, "**/*");
        let _ = path_matches_glob(raw, raw);
        let _ = is_host_prefix_match(p, pat);
        let _ = is_lexical_prefix_match(p, pat);
    }
});
