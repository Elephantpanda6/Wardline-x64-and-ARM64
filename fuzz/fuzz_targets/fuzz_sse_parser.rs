#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_egress::{SseParser, StreamScrubber};

const FUZZ_SECRET: &[u8] = b"supersecret_token_for_fuzzing";
const OVERLAP_SECRET_A: &[u8] = b"SUPER_SECRET_OVERLAP";
const OVERLAP_SECRET_B: &[u8] = b"OVERLAP_SECOND_HALF_99";
const OVERLAP_SECRET_C: &[u8] = b"SECRET_OVERLAP_SEC";
const OVERLAP_MERGED: &[u8] = b"SUPER_SECRET_OVERLAP_SECOND_HALF_99";

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fuzz_target!(|data: &[u8]| {
    let chunk_size = data.first().map_or(7, |&b| (usize::from(b) % 19) + 1);

    // 1. Differential equivalence: whole-slice vs chunked try_feed/try_finish (events + overflow parity).
    let mut whole = SseParser::with_limits(4096, 16384);
    let mut whole_events = Vec::new();
    let mut whole_err = false;
    match whole.try_feed(data) {
        Ok(evs) => {
            whole_events.extend(evs);
            match whole.try_finish() {
                Ok(Some(ev)) => whole_events.push(ev),
                Ok(None) => {}
                Err(_) => whole_err = true,
            }
        }
        Err(_) => whole_err = true,
    }

    let mut chunked = SseParser::with_limits(4096, 16384);
    let mut chunked_events = Vec::new();
    let mut chunked_err = false;
    for chunk in data.chunks(chunk_size) {
        match chunked.try_feed(chunk) {
            Ok(evs) => chunked_events.extend(evs),
            Err(_) => {
                chunked_err = true;
                break;
            }
        }
    }
    if !chunked_err {
        match chunked.try_finish() {
            Ok(Some(ev)) => chunked_events.push(ev),
            Ok(None) => {}
            Err(_) => chunked_err = true,
        }
    }

    assert_eq!(
        whole_err, chunked_err,
        "SseParser try_feed/try_finish overflow parity mismatch"
    );
    assert_eq!(
        whole.overflow_error().is_some(),
        chunked.overflow_error().is_some(),
        "SseParser overflow_error() parity mismatch"
    );
    if !whole_err {
        assert_eq!(
            whole_events, chunked_events,
            "SseParser whole vs chunked differential event mismatch"
        );
        assert_eq!(whole.last_event_id(), chunked.last_event_id());
    }

    // 2. Non-throwing feed/finish differential equivalence holds even when overflow occurs mid-stream.
    let mut whole_lossy = SseParser::with_limits(4096, 16384);
    let mut whole_lossy_events = whole_lossy.feed(data);
    if let Some(ev) = whole_lossy.finish() {
        whole_lossy_events.push(ev);
    }

    let mut chunked_lossy = SseParser::with_limits(4096, 16384);
    let mut chunked_lossy_events = Vec::new();
    for chunk in data.chunks(chunk_size) {
        chunked_lossy_events.extend(chunked_lossy.feed(chunk));
    }
    if let Some(ev) = chunked_lossy.finish() {
        chunked_lossy_events.push(ev);
    }
    assert_eq!(
        whole_lossy_events, chunked_lossy_events,
        "SseParser feed/finish whole vs chunked event mismatch"
    );
    assert_eq!(
        whole_lossy.overflow_error().is_some(),
        chunked_lossy.overflow_error().is_some()
    );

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

    // 4. Multi-secret overlapping splice across small chunks must never leak any secret or tail.
    let split = data.len() / 2;
    let mut spliced = Vec::with_capacity(data.len() + OVERLAP_MERGED.len() + FUZZ_SECRET.len());
    spliced.extend_from_slice(&data[..split]);
    spliced.extend_from_slice(OVERLAP_MERGED);
    spliced.extend_from_slice(b"|");
    spliced.extend_from_slice(FUZZ_SECRET);
    spliced.extend_from_slice(&data[split..]);

    let secrets = [
        FUZZ_SECRET,
        OVERLAP_SECRET_A,
        OVERLAP_SECRET_B,
        OVERLAP_SECRET_C,
    ];
    let small_chunk = chunk_size.min(7);

    let mut whole_scrubber = StreamScrubber::new(secrets);
    let mut whole_scrubbed = whole_scrubber.push(&spliced);
    let (whole_tail, whole_hits) = whole_scrubber.finish_with_hits();
    whole_scrubbed.extend_from_slice(&whole_tail);

    let mut chunked_scrubber = StreamScrubber::new(secrets);
    let mut chunked_scrubbed = Vec::with_capacity(spliced.len());
    for chunk in spliced.chunks(small_chunk) {
        chunked_scrubbed.extend_from_slice(&chunked_scrubber.push(chunk));
    }
    let (chunked_tail, chunked_hits) = chunked_scrubber.finish_with_hits();
    chunked_scrubbed.extend_from_slice(&chunked_tail);

    assert!(whole_hits >= 2 && chunked_hits >= 2);
    assert_eq!(
        whole_scrubbed, chunked_scrubbed,
        "StreamScrubber whole vs chunked differential mismatch on overlapping secrets"
    );
    assert_eq!(whole_hits, chunked_hits);
    for secret in secrets {
        assert!(
            !contains_subslice(&chunked_scrubbed, secret),
            "StreamScrubber leaked overlapping secret across chunk boundaries"
        );
    }
    assert!(
        !contains_subslice(&chunked_scrubbed, b"_SECOND_HALF_99"),
        "StreamScrubber leaked unredacted tail of overlapping secret"
    );
});
