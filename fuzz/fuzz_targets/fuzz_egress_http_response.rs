#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libfuzzer_sys::fuzz_target;
use wardline_egress::ssrf::{validate_host_name, validate_ip_addr};
use wardline_egress::{decode_chunked_body, validate_response_encoding_headers};
use wardline_policy::NetworkConfig;

fuzz_target!(|data: &[u8]| {
    // 1. Fuzz chunked transfer decoding on raw bytes.
    let _ = decode_chunked_body(data);

    // 2. Fuzz HTTP response head parsing + transfer/content-encoding validation.
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    if let Ok(httparse::Status::Complete(body_offset)) = resp.parse(data) {
        let _ = validate_response_encoding_headers(resp.headers);
        if body_offset <= data.len() {
            let _ = decode_chunked_body(&data[body_offset..]);
        }
    }

    // 3. Fuzz SSRF host and IP validation under strict default and private-IP-enabled configs.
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
});
