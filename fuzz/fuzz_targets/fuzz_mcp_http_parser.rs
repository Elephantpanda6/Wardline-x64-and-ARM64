#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_mcp::http::parse_http_request_slice;

fuzz_target!(|data: &[u8]| {
    let max_body = 64 * 1024;
    if let Ok((method, _target, headers, body)) = parse_http_request_slice(data, max_body) {
        assert!(!method.is_empty(), "parsed HTTP method must not be empty");
        assert!(
            body.len() <= max_body,
            "parsed HTTP body {} exceeded max_body_bytes {}",
            body.len(),
            max_body
        );

        let mut has_cl = false;
        let mut has_te = false;
        for (name, val) in &headers {
            assert!(
                !name.is_empty(),
                "parsed HTTP header name must not be empty"
            );
            assert!(
                !val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
                "header value contained forbidden control byte"
            );
            if name.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
            }
        }
        assert!(
            !(has_cl && has_te),
            "HTTP parser must reject smuggled dual Content-Length + Transfer-Encoding"
        );
    }

    // Exercise tight body cap enforcement on arbitrary input.
    if let Ok((_method, _target, _headers, body)) = parse_http_request_slice(data, 64) {
        assert!(body.len() <= 64);
    }
});
