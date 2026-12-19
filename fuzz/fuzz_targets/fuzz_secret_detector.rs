#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_vault::detector::{redact_detected_secrets, scan_bytes, shannon_entropy_bits};

fuzz_target!(|data: &[u8]| {
    let entropy = shannon_entropy_bits(data);
    assert!(
        (0.0..=8.000_001).contains(&entropy),
        "shannon_entropy_bits out of bounds: {entropy}"
    );

    let findings = scan_bytes(data);
    let mut prev_end = 0usize;
    for finding in &findings {
        assert!(
            finding.start < finding.end && finding.end <= data.len(),
            "invalid finding span {:?} for len {}",
            (finding.start, finding.end),
            data.len()
        );
        assert!(
            finding.start >= prev_end,
            "overlapping or unsorted findings: prev_end={prev_end}, start={}",
            finding.start
        );
        assert!(finding.line >= 1, "finding line must be 1-based");
        assert!(
            !finding.redacted_preview.is_empty(),
            "finding redacted_preview must not be empty"
        );
        prev_end = finding.end;
    }

    let (redacted, redacted_findings) = redact_detected_secrets(data);
    assert_eq!(
        findings, redacted_findings,
        "redact_detected_secrets findings must match scan_bytes"
    );
    if findings.is_empty() {
        assert_eq!(redacted, data, "clean input must remain unchanged");
    } else {
        // Each marker is at most ~64 bytes ("[WARDLINE_PATTERN_REDACTED:high_entropy_assignment]").
        assert!(
            redacted.len() <= data.len().saturating_add(findings.len().saturating_mul(64)),
            "redacted output grew unexpectedly large"
        );
    }

    // Re-scanning and re-redacting must never panic and must remain bounded.
    let second_findings = scan_bytes(&redacted);
    let (redacted_again, second_redacted_findings) = redact_detected_secrets(&redacted);
    assert_eq!(second_findings, second_redacted_findings);
    if second_findings.is_empty() {
        assert_eq!(
            redacted_again, redacted,
            "second redaction pass must be idempotent"
        );
    }
});
