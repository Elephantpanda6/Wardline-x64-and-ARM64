#![no_main]
#![forbid(unsafe_code)]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use wardline_core::NetMethod;
use wardline_egress::ssrf::validate_host_name;
use wardline_egress::{
    decode_chunked_body, start_egress_proxy, validate_response_encoding_headers, EgressClient,
    EgressRequest, ProxyConfig, ProxyStatsSnapshot,
};
use wardline_policy::{method_is_token, request_target_is_clean, CompiledPolicy};

/// Policy allowing only private/loopback/metadata IP destinations while keeping
/// `allow_private_ips = false` and `allow_metadata_ips = false`, so `EgressClient::execute`
/// exercises full policy, URL differential, header CRLF, and SSRF validation purely in-memory
/// without ever performing DNS lookups or dialing TCP sockets.
fn offline_ssrf_policy() -> Arc<CompiledPolicy> {
    static POLICY: OnceLock<Arc<CompiledPolicy>> = OnceLock::new();
    Arc::clone(POLICY.get_or_init(|| {
        let toml_src = r#"
version = 1
name = "fuzz-egress-offline"

[execution]
isolation = "L1"
working_dir = "."

[network]
egress_mode = "allowlist"
allow_ipv6 = false
allow_private_ips = false
allow_metadata_ips = false
allowed_destinations = [
    "https://127.0.0.1/api/*",
    "http://127.0.0.1/api/*",
    "http://169.254.169.254/*",
    "https://10.0.0.1/*"
]

[approvals]
require_on_write = false
require_on_network_post = false
"#;
        Arc::new(CompiledPolicy::from_toml_str(toml_src).expect("compile offline egress policy"))
    }))
}

fn map_method(m: &str) -> NetMethod {
    match m.trim().to_ascii_uppercase().as_str() {
        "HEAD" => NetMethod::Head,
        "POST" => NetMethod::Post,
        "PUT" => NetMethod::Put,
        "PATCH" => NetMethod::Patch,
        "DELETE" => NetMethod::Delete,
        _ => NetMethod::Get,
    }
}

fuzz_target!(|data: &[u8]| {
    let policy = offline_ssrf_policy();

    // 1. Fuzz ProxyConfig & ProxyStatsSnapshot JSON deserialization + fail-closed config gates.
    if let Ok(mut cfg) = serde_json::from_slice::<ProxyConfig>(data) {
        if cfg.max_request_bytes == 0 || cfg.max_response_bytes == 0 {
            assert!(
                start_egress_proxy(Arc::clone(&policy), None, None, cfg.clone()).is_err(),
                "zero byte caps must fail closed before binding"
            );
        }
        if cfg
            .auth_token
            .as_deref()
            .is_some_and(|t| t.trim().is_empty())
        {
            assert!(
                start_egress_proxy(Arc::clone(&policy), None, None, cfg.clone()).is_err(),
                "blank auth_token must fail closed before binding"
            );
        }
        // Non-loopback bind without auth_token must always fail closed before socket bind.
        cfg.bind_addr = "0.0.0.0:0".to_string();
        cfg.auth_token = None;
        assert!(
            start_egress_proxy(Arc::clone(&policy), None, None, cfg).is_err(),
            "non-loopback bind without auth_token must fail closed"
        );
    }
    let _ = serde_json::from_slice::<ProxyStatsSnapshot>(data);

    // 2. Parse raw HTTP proxy request bytes via httparse and feed through EgressClient validation.
    let client = EgressClient::new(Arc::clone(&policy), None, None).with_approval_bypass(true);

    let mut req_headers = [httparse::EMPTY_HEADER; 64];
    let mut http_req = httparse::Request::new(&mut req_headers);
    if let Ok(httparse::Status::Complete(body_offset)) = http_req.parse(data) {
        let method_str = http_req.method.unwrap_or("GET");
        let path_str = http_req.path.unwrap_or("/");
        let _ = method_is_token(method_str);
        let _ = request_target_is_clean(path_str);
        let _ = validate_response_encoding_headers(http_req.headers);

        let headers: Vec<(String, String)> = http_req
            .headers
            .iter()
            .take(32)
            .map(|h| {
                (
                    h.name.to_string(),
                    String::from_utf8_lossy(h.value).into_owned(),
                )
            })
            .collect();
        let body = data.get(body_offset..).unwrap_or(&[]);
        let _ = decode_chunked_body(body);

        let url = if path_str.starts_with("http://") || path_str.starts_with("https://") {
            path_str.to_string()
        } else if path_str.starts_with('/') {
            format!("https://127.0.0.1{path_str}")
        } else {
            format!("https://127.0.0.1/{path_str}")
        };

        let egress_req = EgressRequest {
            method: map_method(method_str),
            url,
            headers,
            body: body[..body.len().min(1024)].to_vec(),
            grant_id: None,
            timeout_ms: 500,
        };
        assert!(
            client.execute(&egress_req).is_err(),
            "offline SSRF policy must never allow dialing loopback/private/blocked targets"
        );
    }

    // 3. Direct URL & header CRLF fuzzing against EgressClient + SSRF host validator.
    if let Ok(raw) = std::str::from_utf8(data) {
        let _ = validate_host_name(raw, &policy.manifest.network);
        let mut mid = raw.len() / 2;
        while mid > 0 && !raw.is_char_boundary(mid) {
            mid -= 1;
        }
        let (h_name, h_val) = raw.split_at(mid);
        let req = EgressRequest {
            method: NetMethod::Get,
            url: raw.to_string(),
            headers: vec![(h_name.to_string(), h_val.to_string())],
            body: Vec::new(),
            grant_id: None,
            timeout_ms: 500,
        };
        assert!(client.execute(&req).is_err());

        // Also force URL into the allowlisted loopback prefix to reach header CRLF validation.
        let req_hdr_only = EgressRequest {
            method: NetMethod::Get,
            url: "https://127.0.0.1/api/items".to_string(),
            headers: vec![(h_name.to_string(), h_val.to_string())],
            body: Vec::new(),
            grant_id: None,
            timeout_ms: 500,
        };
        assert!(client.execute(&req_hdr_only).is_err());
    }
});
