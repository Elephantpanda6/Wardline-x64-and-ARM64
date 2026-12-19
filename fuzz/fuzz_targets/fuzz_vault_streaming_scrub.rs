#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_vault::{expand_secret_scrub_variants, SecretBytes, StreamingScrubber};

const FIXED_VARIANT_SECRET: &[u8] = b">?~???+a/b=c!secret";
const OVERLAP_A: &[u8] = b"SECRET_OVERLAP";
const OVERLAP_B: &[u8] = b"OVERLAP_TAIL_999";

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn clone_pairs(pairs: &[(String, SecretBytes)]) -> Vec<(String, SecretBytes)> {
    pairs
        .iter()
        .map(|(k, v)| (k.clone(), SecretBytes::new(v.as_bytes().to_vec())))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let chunk_size = data.first().map_or(5, |&b| (usize::from(b) % 17) + 1);

    // 1. Expand fixed + fuzz-derived secrets across Base64 and RFC 3986 percent-encoded variants.
    let mut base_secrets: Vec<(String, SecretBytes)> = vec![
        (
            "fixed".to_string(),
            SecretBytes::new(FIXED_VARIANT_SECRET.to_vec()),
        ),
        ("ov_a".to_string(), SecretBytes::new(OVERLAP_A.to_vec())),
        ("ov_b".to_string(), SecretBytes::new(OVERLAP_B.to_vec())),
    ];

    if data.len() >= 10 {
        let dyn_len = (data.len() / 3).clamp(8, 48);
        let dyn_secret = data[1..1 + dyn_len].to_vec();
        base_secrets.push(("dyn".to_string(), SecretBytes::new(dyn_secret)));
    }

    let expanded = expand_secret_scrub_variants(base_secrets);
    assert!(!expanded.is_empty());

    // 2. Build a stream containing arbitrary fuzz data spliced with raw + encoded variants + overlap.
    let split = data.len() / 2;
    let mut stream = Vec::with_capacity(data.len() + 512);
    stream.extend_from_slice(&data[..split]);
    stream.extend_from_slice(b"|SECRET_OVERLAP_TAIL_999|");
    for (_, variant) in expanded.iter().take(8) {
        stream.extend_from_slice(variant.as_bytes());
        stream.push(b':');
    }
    stream.extend_from_slice(&data[split..]);

    // 3. Differential check: whole-buffer push vs small chunked push must match byte-for-byte.
    let mut whole_scrubber = StreamingScrubber::from_secret_bytes(clone_pairs(&expanded));
    let mut whole_out = whole_scrubber.push_chunk(&stream);
    whole_out.extend_from_slice(&whole_scrubber.finish());
    let whole_hits = whole_scrubber.scrubbed_hits();

    let mut chunked_scrubber = StreamingScrubber::from_secret_bytes(clone_pairs(&expanded));
    let mut chunked_out = Vec::with_capacity(stream.len());
    for chunk in stream.chunks(chunk_size) {
        chunked_out.extend_from_slice(&chunked_scrubber.push_chunk(chunk));
    }
    chunked_out.extend_from_slice(&chunked_scrubber.finish());
    let chunked_hits = chunked_scrubber.scrubbed_hits();

    assert_eq!(
        whole_out, chunked_out,
        "StreamingScrubber whole vs chunked output diverged (chunk_size={chunk_size})"
    );
    assert_eq!(
        whole_hits, chunked_hits,
        "StreamingScrubber whole vs chunked scrubbed_hits diverged"
    );
    assert!(
        whole_hits >= 1,
        "StreamingScrubber must redact spliced secrets"
    );

    // 4. Zero-leak invariant across ALL expanded variants (excluding any fuzz-derived secret
    //    that happens to be a substring of a static redaction marker) and merged overlap tail.
    const MARKERS: &[&[u8]] = &[
        b"[WARDLINE_REDACTED:fixed]",
        b"[WARDLINE_REDACTED:ov_a]",
        b"[WARDLINE_REDACTED:ov_b]",
        b"[WARDLINE_REDACTED:dyn]",
    ];
    for (_, variant) in &expanded {
        let v = variant.as_bytes();
        if !MARKERS.iter().any(|m| contains_subslice(m, v)) {
            assert!(
                !contains_subslice(&chunked_out, v),
                "StreamingScrubber leaked expanded secret variant across chunk boundaries"
            );
        }
    }
    assert!(
        !contains_subslice(&chunked_out, b"_TAIL_999"),
        "StreamingScrubber leaked tail of overlapping secret"
    );

    // 5. Self-overlapping repeating pattern check with 1-byte vs whole chunking.
    let mut rep_whole = StreamingScrubber::new(vec![("rep".into(), b"aaaa".to_vec())]);
    let mut rep_stream = b"aaaaaaa".to_vec();
    rep_stream.extend_from_slice(&data[..data.len().min(256)]);
    rep_stream.extend_from_slice(b"aaaaa");
    let mut rw_out = rep_whole.push_chunk(&rep_stream);
    rw_out.extend_from_slice(&rep_whole.finish());

    let mut rep_byte = StreamingScrubber::new(vec![("rep".into(), b"aaaa".to_vec())]);
    let mut rb_out = Vec::with_capacity(rep_stream.len());
    for ch in rep_stream.chunks(1) {
        rb_out.extend_from_slice(&rep_byte.push_chunk(ch));
    }
    rb_out.extend_from_slice(&rep_byte.finish());
    assert_eq!(rw_out, rb_out);
    assert_eq!(rep_whole.scrubbed_hits(), rep_byte.scrubbed_hits());
    assert!(!contains_subslice(&rb_out, b"aaaa"));
});
