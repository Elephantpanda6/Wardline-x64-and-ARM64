#![no_main]
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libfuzzer_sys::fuzz_target;
use wardline_egress::ssrf::{validate_host_name, validate_ip_addr};
use wardline_egress::{decode_chunked_body, validate_response_encoding_headers};
use wardline_policy::NetworkConfig;

fn encode_chunked_single(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 24);
    if !body.is_empty() {
        out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn encode_chunked_split(body: &[u8], chunk_size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 64);
    for (idx, chunk) in body.chunks(chunk_size.max(1)).enumerate() {
        let hdr = match idx % 3 {
            0 => format!("{:x}\r\n", chunk.len()),
            1 => format!("{:X};ext=1\r\n", chunk.len()),
            _ => format!("{:x} ;foo=bar\r\n", chunk.len()),
        };
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fuzz_target!(|data: &[u8]| {
    // 1. Fuzz chunked transfer decoding on raw bytes.
    let _ = decode_chunked_body(data);

    // 2. Differential check: single-chunk vs multi-chunk split encoding must decode identically,
    //    and truncated chunked streams must always fail closed.
    let bounded = &data[..data.len().min(4096)];
    let chunk_size = data.first().map_or(5, |&b| (usize::from(b) % 17) + 1);
    let single_encoded = encode_chunked_single(bounded);
    let multi_encoded = encode_chunked_split(bounded, chunk_size);
    let decoded_single =
        decode_chunked_body(&single_encoded).expect("valid single chunked body must decode");
    let decoded_multi =
        decode_chunked_body(&multi_encoded).expect("valid multi-chunk body must decode");
    assert_eq!(decoded_single.as_slice(), bounded);
    assert_eq!(
        decoded_single.as_slice(),
        decoded_multi.as_slice(),
        "single-chunk vs multi-chunk decode differential mismatch"
    );
    let cut = data
        .get(1)
        .map_or(1, |&b| usize::from(b) % multi_encoded.len());
    assert!(
        decode_chunked_body(&multi_encoded[..cut]).is_err(),
        "truncated chunked body at offset {cut} must fail closed"
    );

    // 3. Fuzz HTTP response head parsing + transfer/content-encoding validation invariants.
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    if let Ok(httparse::Status::Complete(body_offset)) = resp.parse(data) {
        if let Ok(is_chunked) = validate_response_encoding_headers(resp.headers) {
            let mut has_cl = false;
            let mut has_te = false;
            for h in resp.headers.iter() {
                if h.name.eq_ignore_ascii_case("content-length") {
                    has_cl = true;
                } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                    has_te = true;
                }
            }
            assert!(
                !(has_cl && has_te),
                "validate_response_encoding_headers must reject dual CL + TE"
            );
            assert_eq!(is_chunked, has_te);
        }
        if body_offset <= data.len() {
            let _ = decode_chunked_body(&data[body_offset..]);
        }
    }

    // 4. Fuzz SSRF host and IP validation under strict default and private-IP-enabled configs.
    let strict_cfg = NetworkConfig::default();
    let private_cfg = NetworkConfig {
        allow_private_ips: true,
        allow_ipv6: true,
        allow_metadata_ips: false,
        ..NetworkConfig::default()
    };

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = validate_host_name(s, &strict_cfg);
        let _ = validate_host_name(s, &private_cfg);
        if let Ok(ip) = s.trim().parse::<IpAddr>() {
            let _ = validate_ip_addr(ip, &strict_cfg);
            let _ = validate_ip_addr(ip, &private_cfg);
        }
    }

    if data.len() >= 4 {
        let v4 = IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        let _ = validate_ip_addr(v4, &strict_cfg);
        let _ = validate_ip_addr(v4, &private_cfg);
    }
    if data.len() >= 16 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&data[..16]);
        let v6 = IpAddr::V6(Ipv6Addr::from(octets));
        let _ = validate_ip_addr(v6, &strict_cfg);
        let _ = validate_ip_addr(v6, &private_cfg);
    }
    // Cloud metadata IP must remain blocked even when allow_private_ips = true.
    assert!(validate_ip_addr(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), &private_cfg).is_err());
});
