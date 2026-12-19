#![no_main]
#![forbid(unsafe_code)]

use std::str::FromStr;

use libfuzzer_sys::fuzz_target;
use wardline_core::capability::{
    canonicalize_ip_host, host_matches_pattern, parse_canonical_destination, CapabilityScope,
};
use wardline_policy::{method_is_token, request_target_is_clean};

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Ok((scheme, host, port, path)) = parse_canonical_destination(raw) {
            assert!(
                scheme == "http" || scheme == "https",
                "unexpected canonical scheme: {scheme:?}"
            );
            assert!(port > 0, "canonical destination port must be > 0");
            assert!(
                !host.is_empty(),
                "canonical destination host must not be empty"
            );
            assert!(
                path.starts_with('/'),
                "canonical destination path must start with '/': {path:?}"
            );
            assert!(
                !host.bytes().any(|b| b < 0x20 || b == 0x7F),
                "canonical host contained control character: {host:?}"
            );
            assert!(
                !path.bytes().any(|b| b < 0x20 || b == 0x7F),
                "canonical path contained control character: {path:?}"
            );
            assert!(
                !path.split('/').any(|seg| seg == "." || seg == ".."),
                "canonical path contained dot segment: {path:?}"
            );
        }

        if let Ok(scope) = CapabilityScope::from_str(raw) {
            let rendered = scope.to_string();
            let reparsed = CapabilityScope::from_str(&rendered)
                .expect("CapabilityScope::to_string must always re-parse");
            assert_eq!(
                reparsed, scope,
                "CapabilityScope Display/FromStr roundtrip mismatch for {rendered:?}"
            );
        }

        let (host_part, pat_part) = match raw.split_once('\0') {
            Some(pair) => pair,
            None => {
                let mut mid = raw.len() / 2;
                while mid > 0 && !raw.is_char_boundary(mid) {
                    mid -= 1;
                }
                raw.split_at(mid)
            }
        };
        let _ = host_matches_pattern(host_part, pat_part);
        let _ = canonicalize_ip_host(host_part);

        let _ = method_is_token(raw);
        let _ = request_target_is_clean(raw);
    }
});
