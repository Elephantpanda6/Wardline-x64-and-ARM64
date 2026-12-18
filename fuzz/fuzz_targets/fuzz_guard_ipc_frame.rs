#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use wardline_guard::protocol::{encode_frame, read_frame, GuardRequest, GuardResponse};

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor::new(data);
    while let Ok(req) = read_frame::<_, GuardRequest>(&mut cur) {
        if let Ok(reencoded) = encode_frame(&req) {
            let mut roundtrip = Cursor::new(reencoded);
            let _ = read_frame::<_, GuardRequest>(&mut roundtrip);
        }
    }

    let mut resp_cur = Cursor::new(data);
    let _ = read_frame::<_, GuardResponse>(&mut resp_cur);
});
