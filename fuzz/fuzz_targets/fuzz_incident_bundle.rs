#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use wardline_verify::{
    prove_and_verify_leaf_from_frames, verify_signed_incident_bundle, AuditFrame,
    IncidentBundlePayload, SignedIncidentBundle, INCIDENT_BUNDLE_FORMAT_VERSION,
};

fuzz_target!(|data: &[u8]| {
    // 1. Fuzz full SignedIncidentBundle JSON deserialization and offline verification.
    if let Ok(mut bundle) = serde_json::from_slice::<SignedIncidentBundle>(data) {
        let pinned_pk = "11".repeat(32);
        let _ = verify_signed_incident_bundle(&bundle, Some(&pinned_pk));
        let _ = verify_signed_incident_bundle(&bundle, Some(&bundle.signer_pubkey_hex));

        if let Ok(report) = verify_signed_incident_bundle(&bundle, None) {
            assert!(report.valid);
            assert_eq!(report.format_version, INCIDENT_BUNDLE_FORMAT_VERSION);
            assert_eq!(report.total_frames, bundle.payload.frames.len() as u64);

            // Tampering any frame hash or signature must always invalidate verification.
            if let Some(first) = bundle.payload.frames.first_mut() {
                first.record_hash[0] ^= 0x01;
                assert!(
                    verify_signed_incident_bundle(&bundle, None).is_err(),
                    "tampered incident bundle frame hash must fail verification"
                );
            }
        }
    }

    // 2. Fuzz IncidentBundlePayload JSON decoding wrapped in an unsigned envelope (must fail closed).
    if let Ok(payload) = serde_json::from_slice::<IncidentBundlePayload>(data) {
        let unsigned = SignedIncidentBundle {
            payload,
            payload_blake3_hex: "00".repeat(32),
            signer_pubkey_hex: "11".repeat(32),
            signature_hex: "22".repeat(64),
        };
        assert!(
            verify_signed_incident_bundle(&unsigned, None).is_err(),
            "forged zero-signature incident bundle must fail closed"
        );
    }

    // 3. Fuzz Merkle proof generation + self-check on arbitrary JSON AuditFrame arrays.
    if let Ok(frames) = serde_json::from_slice::<Vec<AuditFrame>>(data) {
        if !frames.is_empty() && frames.len() <= 128 {
            let idx = usize::from(data.first().copied().unwrap_or(0)) % frames.len();
            let proof = prove_and_verify_leaf_from_frames(&frames, idx)
                .expect("prove_and_verify_leaf_from_frames must succeed for in-bounds leaf");
            assert_eq!(proof.leaf_index, idx);
            assert_eq!(proof.tree_size, frames.len());
        }
    }
});
