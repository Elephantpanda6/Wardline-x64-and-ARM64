#![no_main]
#![forbid(unsafe_code)]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use wardline_guard::protocol::{
    compute_request_pop_digest, encode_frame, read_frame, GuardRequest, GuardResponse,
};

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);
    let mut count = 0usize;
    while count < 64 {
        let Ok(req) = read_frame::<_, GuardRequest>(&mut cur) else {
            break;
        };
        count += 1;

        let digest_a = compute_request_pop_digest(&req);
        let digest_b = compute_request_pop_digest(&req);
        assert_eq!(
            digest_a, digest_b,
            "compute_request_pop_digest must be deterministic"
        );

        if let Ok(reencoded) = encode_frame(&req) {
            let mut roundtrip = Cursor::new(&reencoded);
            let decoded = read_frame::<_, GuardRequest>(&mut roundtrip)
                .expect("encode_frame output must decode via read_frame");
            let reencoded2 =
                encode_frame(&decoded).expect("roundtripped GuardRequest must re-encode cleanly");
            assert_eq!(
                reencoded, reencoded2,
                "GuardRequest IPC frame encode/decode roundtrip mismatch"
            );
            assert_eq!(
                digest_a,
                compute_request_pop_digest(&decoded),
                "GuardRequest PoP digest changed across IPC frame roundtrip"
            );
        }
    }

    let mut resp_cur = Cursor::new(data);
    if let Ok(resp) = read_frame::<_, GuardResponse>(&mut resp_cur) {
        if let Ok(reencoded) = encode_frame(&resp) {
            let mut roundtrip = Cursor::new(&reencoded);
            let decoded = read_frame::<_, GuardResponse>(&mut roundtrip)
                .expect("encode_frame GuardResponse output must decode cleanly");
            let reencoded2 =
                encode_frame(&decoded).expect("roundtripped GuardResponse must re-encode cleanly");
            assert_eq!(
                reencoded, reencoded2,
                "GuardResponse IPC frame encode/decode roundtrip mismatch"
            );
        }
    }
});
