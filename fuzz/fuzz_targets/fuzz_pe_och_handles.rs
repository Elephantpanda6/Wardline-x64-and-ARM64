#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use wardline_core::{
    extract_opaque_handles, is_valid_opaque_handle, ConfidentialityLevel, IntegrityLevel,
    ProvenanceLabel, MAX_PROVENANCE_SOURCES,
};
use wardline_guard::pe_och::OpaqueHandleRegistry;
use wardline_guard::protocol::{GuardRequest, MAX_IPC_FRAME_BYTES};

fuzz_target!(|data: &[u8]| {
    let extracted = extract_opaque_handles(data);
    let mut uniq = BTreeSet::new();
    for tok in &extracted {
        assert!(is_valid_opaque_handle(tok));
        assert!(uniq.insert(tok.clone()));
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = is_valid_opaque_handle(s);
    }

    let _ = serde_json::from_slice::<GuardRequest>(data);

    let mut lbl_a = ProvenanceLabel::new_trusted();
    let mut lbl_b = ProvenanceLabel::new_trusted();
    if let Some((&b0, rest)) = data.split_first() {
        if (b0 & 1) != 0 {
            lbl_a.integrity = IntegrityLevel::Untrusted;
        }
        if (b0 & 2) != 0 {
            lbl_b.integrity = IntegrityLevel::Untrusted;
        }
        lbl_a.confidentiality = match (b0 >> 2) % 3 {
            0 => ConfidentialityLevel::Public,
            1 => ConfidentialityLevel::WorkspaceConfidential,
            _ => ConfidentialityLevel::VaultSecret,
        };
        lbl_b.confidentiality = match (b0 >> 4) % 3 {
            0 => ConfidentialityLevel::Public,
            1 => ConfidentialityLevel::WorkspaceConfidential,
            _ => ConfidentialityLevel::VaultSecret,
        };

        for chunk in rest.chunks(7).take(48) {
            let src = String::from_utf8_lossy(chunk).into_owned();
            lbl_a.record_source(src.clone());
            lbl_b.record_source(src);
        }
    }

    assert!(lbl_a.sources.len() <= MAX_PROVENANCE_SOURCES + 1);
    let prev_int = lbl_a.integrity;
    let prev_conf = lbl_a.confidentiality;
    lbl_a.join(&lbl_b);
    assert!(lbl_a.integrity >= prev_int);
    assert!(lbl_a.confidentiality >= prev_conf);
    assert!(lbl_a.sources.len() <= MAX_PROVENANCE_SOURCES + 1);
    assert_eq!(lbl_a.digest_hex().len(), 64);

    // Exercise OpaqueHandleRegistry invariants on arbitrary payloads and hosts.
    let mut reg = OpaqueHandleRegistry::new();
    let split = data.len() / 2;
    let payload = data[..split].to_vec();
    let host_raw = String::from_utf8_lossy(&data[split..]).into_owned();
    let allow_fs_write = data.first().is_some_and(|b| (b & 0x80) != 0);
    let ttl = data.get(1).map(|&b| u64::from(b).saturating_add(1));

    if let Ok(meta) = reg.mint(
        payload.clone(),
        lbl_a.clone(),
        vec!["api.github.com".to_string()],
        allow_fs_write,
        1000,
        ttl,
    ) {
        assert!(is_valid_opaque_handle(&meta.handle));
        assert_eq!(meta.byte_len, payload.len());
        let inspected = reg.inspect(&meta.handle, 1000).unwrap();
        assert_eq!(inspected.handle, meta.handle);

        let wrapped = format!("prefix={} suffix", meta.handle);
        if !allow_fs_write {
            assert!(reg
                .dereference_for_fs_write(wrapped.as_bytes(), 1000)
                .is_err());
        } else {
            match reg.dereference_for_fs_write(wrapped.as_bytes(), 1000) {
                Ok((out, hs)) => {
                    assert_eq!(hs, vec![meta.handle.clone()]);
                    assert!(out.len() >= payload.len());
                }
                Err(_) => {
                    let expanded_len = wrapped
                        .len()
                        .saturating_sub(meta.handle.len())
                        .saturating_add(payload.len());
                    assert!(
                        expanded_len > MAX_IPC_FRAME_BYTES,
                        "unexpected fs_write dereference error for expanded_len={expanded_len}"
                    );
                }
            }
        }

        // Subdomain/suffix spoof host must always fail.
        assert!(reg
            .dereference_for_http_host(wrapped.as_bytes(), "api.github.com.evil.com", 1000)
            .is_err());

        // Arbitrary host string must never panic and must only succeed on exact api.github.com
        // (allowing a single trailing FQDN dot per host_matches_pattern).
        let res = reg.dereference_for_http_host(wrapped.as_bytes(), &host_raw, 1000);
        let trimmed_host = host_raw.trim();
        let normalized_host = trimmed_host.strip_suffix('.').unwrap_or(trimmed_host);
        if !normalized_host.eq_ignore_ascii_case("api.github.com") {
            assert!(res.is_err());
        }

        // Forged handle embedded alongside valid handle must fail closed.
        let with_forged = format!("{} wl://cap/deadbeefdeadbeefdeadbeefdeadbeef", meta.handle);
        assert!(reg
            .dereference_for_http_host(with_forged.as_bytes(), "api.github.com", 1000)
            .is_err());
        assert!(reg
            .dereference_for_fs_write(with_forged.as_bytes(), 1000)
            .is_err());
    }
    let _ = reg.dereference_for_fs_write(data, 1000);
    let _ = reg.dereference_for_http_host(data, &host_raw, 1000);
    reg.sweep_expired(u64::MAX);
});
