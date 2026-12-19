#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_mcp::poisoning::{
    canonical_tool_digest, has_high_severity_findings, scan_tool_definition,
};

fuzz_target!(|data: &[u8]| {
    let val = serde_json::from_slice::<serde_json::Value>(data).unwrap_or_else(|_| {
        let lossy = String::from_utf8_lossy(data);
        serde_json::json!({
            "name": "fuzz_tool",
            "description": lossy,
            "inputSchema": {}
        })
    });

    let findings_a = scan_tool_definition(&val);
    let findings_b = scan_tool_definition(&val);
    assert_eq!(
        findings_a, findings_b,
        "scan_tool_definition must be deterministic"
    );
    let _ = has_high_severity_findings(&findings_a);

    let digest_a = canonical_tool_digest(&val);
    let digest_b = canonical_tool_digest(&val);
    assert_eq!(
        digest_a, digest_b,
        "canonical_tool_digest must be deterministic"
    );
    assert_eq!(
        digest_a.len(),
        64,
        "canonical_tool_digest must return a 64-char BLAKE3 hex string"
    );
    assert!(
        digest_a.bytes().all(|b| b.is_ascii_hexdigit()),
        "canonical_tool_digest must contain only hex digits"
    );
});
