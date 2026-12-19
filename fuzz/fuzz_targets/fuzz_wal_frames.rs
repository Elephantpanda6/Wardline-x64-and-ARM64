#![no_main]
#![forbid(unsafe_code)]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use wardline_log::{
    compute_frame_record_hash, verify_checkpoint_against_frames, verify_checkpoint_signature,
    AuditFrame, MerkleTree, SignedCheckpoint, WAL_MAGIC,
};

const MAX_WAL_FRAME_LEN: usize = 16 * 1024 * 1024;
const MAX_FUZZ_FRAMES: usize = 128;

fn parse_wlg1_framed_stream(data: &[u8]) -> Vec<AuditFrame> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset + 8 <= data.len() && frames.len() < MAX_FUZZ_FRAMES {
        if data[offset..offset + 4] != WAL_MAGIC {
            break;
        }
        let len_bytes: [u8; 4] = [
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
        ];
        let frame_len = u32::from_le_bytes(len_bytes) as usize;
        if frame_len == 0 || frame_len > MAX_WAL_FRAME_LEN {
            break;
        }
        let Some(body_end) = offset.checked_add(8).and_then(|v| v.checked_add(frame_len)) else {
            break;
        };
        if body_end > data.len() {
            break;
        }
        let payload = &data[offset + 8..body_end];
        let mut slice = payload;
        let Ok(frame) = ciborium::from_reader::<AuditFrame, _>(&mut slice) else {
            break;
        };
        if slice.is_empty() {
            let mut canonical = Vec::with_capacity(payload.len());
            if ciborium::into_writer(&frame, &mut canonical).is_ok() {
                let _ = canonical == payload;
            }
        }
        let _ = compute_frame_record_hash(
            frame.seq,
            &frame.prev_hash,
            frame.timestamp_unix_ms,
            frame.arch,
            &frame.event,
        );
        frames.push(frame);
        offset = body_end;
    }
    frames
}

fuzz_target!(|data: &[u8]| {
    // 1. Parse WLG1-framed WAL stream + canonical CBOR + record hash recomputation.
    let mut frames = parse_wlg1_framed_stream(data);

    // 2. Also decode raw CBOR AuditFrame stream directly for deeper CBOR parser coverage.
    let mut cur = Cursor::new(data);
    while frames.len() < MAX_FUZZ_FRAMES {
        let Ok(frame) = ciborium::from_reader::<AuditFrame, _>(&mut cur) else {
            break;
        };
        let _ = compute_frame_record_hash(
            frame.seq,
            &frame.prev_hash,
            frame.timestamp_unix_ms,
            frame.arch,
            &frame.event,
        );
        frames.push(frame);
    }

    // 3. Exercise MerkleTree construction and inclusion proof verification + tamper rejection.
    let hashes: Vec<[u8; 32]> = if !frames.is_empty() {
        frames.iter().map(|f| f.record_hash).collect()
    } else {
        data.chunks_exact(32)
            .take(MAX_FUZZ_FRAMES)
            .map(|c| {
                let mut h = [0u8; 32];
                h.copy_from_slice(c);
                h
            })
            .collect()
    };

    if !hashes.is_empty() {
        let tree = MerkleTree::from_record_hashes(&hashes);
        let root = tree.root();
        if !frames.is_empty() {
            assert_eq!(MerkleTree::from_frames(&frames).root(), root);
        }

        let probe_indices = [0usize, hashes.len() / 2, hashes.len() - 1];
        for idx in probe_indices {
            let proof = tree.prove(idx).expect("in-bounds leaf must produce proof");
            assert!(
                proof.verify_inclusion_for_size(&hashes[idx], &root, hashes.len()),
                "valid Merkle inclusion proof must verify"
            );
            let mut tampered = hashes[idx];
            tampered[0] ^= 0x01;
            assert!(
                !proof.verify_inclusion_for_size(&tampered, &root, hashes.len()),
                "tampered leaf hash must fail Merkle inclusion verification"
            );
            assert!(
                !proof.verify_inclusion_for_size(&hashes[idx], &root, hashes.len() + 1),
                "mismatched tree_size must fail Merkle inclusion verification"
            );
        }
    }

    // 4. Fuzz SignedCheckpoint JSON decoding and fail-closed verification.
    if let Ok(cp) = serde_json::from_slice::<SignedCheckpoint>(data) {
        let test_pk = [0x11u8; 32];
        let _ = verify_checkpoint_signature(&cp, &test_pk);
        let _ = verify_checkpoint_against_frames(&frames, &cp, &test_pk);
    }
});
