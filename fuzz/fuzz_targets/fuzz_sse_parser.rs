#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_egress::{SseParser, StreamScrubber};

const FUZZ_SECRET: &[u8] = b"supersecret_token_for_fuzzing";

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fuzz_target!(|data: &[u8]| {
    // 1. Whole-slice SSE parsing with bounded line/event caps.
    let mut whole = SseParser::with_limits(4096, 16384);
    let _ = whole.try_feed(data);
    let _ = whole.try_finish();

    // 2. Chunked incremental SSE parsing across arbitrary slice boundaries.
    let chunk_size = data.first().map_or(7, |&b| (usize::from(b) % 19) + 1);
    let mut chunked = SseParser::with_limits(4096, 16384);
    for chunk in data.chunks(chunk_size) {
        if chunked.try_feed(chunk).is_err() {
            break;
        }
    }
    let _ = chunked.try_finish();

    // 3. Cross-chunk rolling-window secret scrubbing must never panic and never leak the secret.
    let mut scrubber = StreamScrubber::new([FUZZ_SECRET]);
    let mut scrubbed = Vec::with_capacity(data.len());
    for chunk in data.chunks(chunk_size) {
        scrubbed.extend_from_slice(&scrubber.push(chunk));
    }
    let (tail, _hits) = scrubber.finish_with_hits();
    scrubbed.extend_from_slice(&tail);
    assert!(
        !contains_subslice(&scrubbed, FUZZ_SECRET),
        "StreamScrubber leaked registered secret across chunk boundaries"
    );

    // 4. Spliced secret split across small chunks must always be redacted completely.
    let split = data.len() / 2;
    let mut spliced = Vec::with_capacity(data.len() + FUZZ_SECRET.len());
    spliced.extend_from_slice(&data[..split]);
    spliced.extend_from_slice(FUZZ_SECRET);
    spliced.extend_from_slice(&data[split..]);

    let small_chunk = chunk_size.min(7);
    let mut scrubber2 = StreamScrubber::new([FUZZ_SECRET]);
    let mut scrubbed2 = Vec::with_capacity(spliced.len());
    for chunk in spliced.chunks(small_chunk) {
        scrubbed2.extend_from_slice(&scrubber2.push(chunk));
    }
    let (tail2, hits2) = scrubber2.finish_with_hits();
    scrubbed2.extend_from_slice(&tail2);
    assert!(
        hits2 >= 1,
        "StreamScrubber must detect spliced secret at least once"
    );
    assert!(
        !contains_subslice(&scrubbed2, FUZZ_SECRET),
        "StreamScrubber leaked spliced secret across chunk boundaries"
    );
});
