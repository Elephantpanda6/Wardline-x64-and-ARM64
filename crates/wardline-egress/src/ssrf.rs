#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use wardline_policy::NetworkConfig;

use crate::EgressError;

const BLOCKED_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
];

const BLOCKED_LOCAL_HOSTS: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
];

pub fn validate_host_name(host: &str, cfg: &NetworkConfig) -> Result<(), EgressError> {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        return Err(EgressError::BlockedDestination("empty hostname".into()));
    }
    // Cloud metadata hostnames are ALWAYS blocked unless `allow_metadata_ips = true`,
    // even when `allow_private_ips = true`.
    if !cfg.allow_metadata_ips && BLOCKED_METADATA_HOSTS.contains(&clean.as_str()) {
        return Err(EgressError::BlockedDestination(format!(
            "cloud metadata hostname '{clean}' blocked"
        )));
    }
    if !cfg.allow_private_ips
        && (BLOCKED_LOCAL_HOSTS.contains(&clean.as_str())
            || clean.ends_with(".local")
            || clean.ends_with(".localhost")
            || clean.ends_with(".internal"))
    {
        return Err(EgressError::BlockedDestination(format!(
            "internal/local hostname '{clean}' blocked"
        )));
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        validate_ip_addr(ip, cfg)?;
    }
    Ok(())
}

fn ipv4_from_segments(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

fn is_v4_special_or_private(ip: Ipv4Addr, cfg: &NetworkConfig) -> Option<&'static str> {
    let octets = ip.octets();
    if octets[0] == 0 {
        return Some("unspecified/this-host 0.0.0.0/8");
    }
    // Link-local / AWS / GCP / Azure IMDS 169.254.0.0/16 — never unlocked by allow_private_ips.
    if ip.is_link_local() && !cfg.allow_metadata_ips {
        return Some("link-local / cloud IMDS 169.254.0.0/16");
    }
    // Alibaba Cloud IMDS 100.100.100.200 — never unlocked by allow_private_ips.
    if octets == [100, 100, 100, 200] && !cfg.allow_metadata_ips {
        return Some("cloud IMDS 100.100.100.200");
    }
    if ip.is_loopback() && !cfg.allow_private_ips {
        return Some("loopback 127.0.0.0/8");
    }
    if ip.is_private() && !cfg.allow_private_ips {
        return Some("RFC1918 private network");
    }
    // CGNAT 100.64.0.0/10
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 && !cfg.allow_private_ips {
        return Some("CGNAT / carrier internal 100.64.0.0/10");
    }
    // Benchmarking 198.18.0.0/15
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) && !cfg.allow_private_ips {
        return Some("benchmark network 198.18.0.0/15");
    }
    // RFC 5737 / RFC 6890 / 6to4 special-use IPv4 blocks
    if !cfg.allow_private_ips
        && ((octets[0] == 192 && octets[1] == 0 && (octets[2] == 0 || octets[2] == 2))
            || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
            || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
            || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99))
    {
        return Some("RFC 5737/6890 special-purpose IPv4 block");
    }
    if ip.is_multicast() || ip.is_broadcast() || octets[0] >= 240 {
        return Some("multicast/broadcast/reserved IPv4");
    }
    None
}

fn is_v6_blocked(ip: Ipv6Addr, cfg: &NetworkConfig) -> Option<&'static str> {
    // Check IPv6 policy BEFORE unwrapping IPv4-mapped addresses so `::ffff:<public_v4>`
    // cannot bypass `allow_ipv6 = false`.
    if !cfg.allow_ipv6 {
        return Some("IPv6 egress disabled by policy");
    }
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_v4_special_or_private(mapped_v4, cfg);
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return Some("unspecified/multicast IPv6");
    }
    if ip.is_loopback() {
        return (!cfg.allow_private_ips).then_some("IPv6 loopback ::1");
    }

    let segs = ip.segments();

    // ALWAYS unwrap and inspect embedded IPv4 transition/translation prefixes BEFORE
    // `allow_private_ips` gating so cloud IMDS/link-local/reserved IPv4 addresses cannot hide
    // inside IPv6 prefixes when `allow_private_ips = true && allow_metadata_ips = false`.
    // 1. Deprecated IPv4-compatible IPv6 ::/96 (`::` and `::1` already handled above).
    if segs[..6] == [0; 6] {
        let embedded = ipv4_from_segments(segs[6], segs[7]);
        if let Some(reason) = is_v4_special_or_private(embedded, cfg) {
            return Some(reason);
        }
        if !cfg.allow_private_ips {
            return Some("deprecated IPv4-compatible IPv6 ::/96");
        }
    }
    // 2. IPv4-translated IPv6 ::ffff:0:0:0/96 (RFC 2765).
    if segs[..6] == [0, 0, 0, 0, 0xffff, 0] {
        let embedded = ipv4_from_segments(segs[6], segs[7]);
        if let Some(reason) = is_v4_special_or_private(embedded, cfg) {
            return Some(reason);
        }
        if !cfg.allow_private_ips {
            return Some("IPv4-translated IPv6 ::ffff:0:0:0/96");
        }
    }
    // 3. NAT64 well-known prefix 64:ff9b::/96 (RFC 6052).
    if segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        let embedded = ipv4_from_segments(segs[6], segs[7]);
        if let Some(reason) = is_v4_special_or_private(embedded, cfg) {
            return Some(reason);
        }
        if !cfg.allow_private_ips {
            return Some("NAT64 well-known prefix 64:ff9b::/96");
        }
    }
    // 4. NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215).
    if segs[..3] == [0x0064, 0xff9b, 0x0001] && (!cfg.allow_private_ips || !cfg.allow_metadata_ips)
    {
        return Some("NAT64 local-use prefix 64:ff9b:1::/48");
    }
    // 5. 6to4 2002::/16 (RFC 3056) — embedded IPv4 in segments 1..=2.
    if segs[0] == 0x2002 {
        let embedded = ipv4_from_segments(segs[1], segs[2]);
        if let Some(reason) = is_v4_special_or_private(embedded, cfg) {
            return Some(reason);
        }
        if !cfg.allow_private_ips {
            return Some("6to4 IPv6 transition block 2002::/16");
        }
    }
    // 6. Teredo 2001::/32 (RFC 4380) — server IPv4 in segs[2..=3] and inverted client IPv4 in !segs[6..=7].
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let server_v4 = ipv4_from_segments(segs[2], segs[3]);
        if let Some(reason) = is_v4_special_or_private(server_v4, cfg) {
            return Some(reason);
        }
        let client_v4 = ipv4_from_segments(!segs[6], !segs[7]);
        if let Some(reason) = is_v4_special_or_private(client_v4, cfg) {
            return Some(reason);
        }
        if !cfg.allow_private_ips {
            return Some("Teredo IPv6 transition block 2001::/32");
        }
    }

    // Link-local fe80::/10 — never unlocked by allow_private_ips.
    if (segs[0] & 0xFFC0) == 0xFE80 && !cfg.allow_metadata_ips {
        return Some("IPv6 link-local fe80::/10");
    }
    // AWS IPv6 IMDS fd00:ec2::254 — never unlocked by allow_metadata_ips = false.
    if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] && !cfg.allow_metadata_ips {
        return Some("IPv6 cloud IMDS fd00:ec2::254");
    }
    // Unique local fc00::/7
    if (segs[0] & 0xFE00) == 0xFC00 && !cfg.allow_private_ips {
        return Some("IPv6 unique-local fc00::/7");
    }
    // Deprecated site-local fec0::/10
    if (segs[0] & 0xFFC0) == 0xFEC0 && !cfg.allow_private_ips {
        return Some("IPv6 deprecated site-local fec0::/10");
    }
    // Remaining special-purpose blocks: reserved NAT64 (64:ff9b::/32), Discard-Only (100::/64),
    // ORCHID/ORCHIDv2 (2001:10::/28, 2001:20::/28), Documentation (2001:db8::/32),
    // Benchmarking (2001:2::/48)
    if !cfg.allow_private_ips
        && ((segs[0] == 0x0064 && segs[1] == 0xff9b)
            || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
            || (segs[0] == 0x2001
                && (matches!(segs[1] & 0xFFF0, 0x0010 | 0x0020)
                    || segs[1] == 0x0db8
                    || (segs[1] == 0x0002 && segs[2] == 0x0000))))
    {
        return Some("IPv6 transition/special-purpose block");
    }
    None
}

pub fn validate_ip_addr(ip: IpAddr, cfg: &NetworkConfig) -> Result<(), EgressError> {
    match ip {
        IpAddr::V4(v4) => {
            if let Some(reason) = is_v4_special_or_private(v4, cfg) {
                return Err(EgressError::BlockedDestination(format!("{v4}: {reason}")));
            }
        }
        IpAddr::V6(v6) => {
            if let Some(reason) = is_v6_blocked(v6, cfg) {
                return Err(EgressError::BlockedDestination(format!("{v6}: {reason}")));
            }
        }
    }
    Ok(())
}

pub(crate) fn filter_and_validate_resolved_addrs(
    host: &str,
    addrs: &[SocketAddr],
    cfg: &NetworkConfig,
) -> Result<Vec<SocketAddr>, EgressError> {
    if addrs.is_empty() {
        return Err(EgressError::Transport(format!(
            "DNS returned no addresses for {host}"
        )));
    }
    let mut safe = Vec::with_capacity(addrs.len());
    for addr in addrs {
        if !cfg.allow_ipv6 && addr.is_ipv6() {
            continue;
        }
        validate_ip_addr(addr.ip(), cfg)?;
        safe.push(*addr);
    }
    if safe.is_empty() {
        return Err(EgressError::BlockedDestination(format!(
            "{host}: resolved only to IPv6 addresses while allow_ipv6 = false"
        )));
    }
    Ok(safe)
}

pub fn resolve_and_pin_addresses(
    host: &str,
    port: u16,
    cfg: &NetworkConfig,
) -> Result<Vec<SocketAddr>, EgressError> {
    validate_host_name(host, cfg)?;
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| EgressError::Transport(format!("DNS lookup failed for {host}: {e}")))?
        .collect();
    filter_and_validate_resolved_addrs(host, &addrs, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_imds_private_cgnat_and_ipv6_mapped_v4() {
        let cfg = NetworkConfig::default();
        assert!(validate_ip_addr("169.254.169.254".parse().unwrap(), &cfg).is_err());
        assert!(validate_ip_addr("100.100.100.200".parse().unwrap(), &cfg).is_err());
        assert!(validate_ip_addr("10.0.0.5".parse().unwrap(), &cfg).is_err());
        assert!(validate_ip_addr("127.0.0.1".parse().unwrap(), &cfg).is_err());
        assert!(validate_ip_addr("::ffff:169.254.169.254".parse().unwrap(), &cfg).is_err());
        // Public IPv4-mapped IPv6 MUST still be blocked when allow_ipv6 = false!
        assert!(validate_ip_addr("::ffff:1.1.1.1".parse().unwrap(), &cfg).is_err());
        assert!(validate_ip_addr("fd00:ec2::254".parse().unwrap(), &cfg).is_err());
        assert!(validate_ip_addr("1.1.1.1".parse().unwrap(), &cfg).is_ok());
        assert!(validate_host_name("metadata.google.internal", &cfg).is_err());
    }

    #[test]
    fn allow_private_ips_never_unlocks_cloud_metadata_endpoints() {
        let cfg = NetworkConfig {
            allow_private_ips: true,
            allow_ipv6: true,
            allow_metadata_ips: false,
            ..NetworkConfig::default()
        };
        assert!(validate_ip_addr("127.0.0.1".parse().unwrap(), &cfg).is_ok());
        assert!(validate_ip_addr("10.0.0.5".parse().unwrap(), &cfg).is_ok());
        assert!(validate_ip_addr("::1".parse().unwrap(), &cfg).is_ok());
        assert!(validate_ip_addr("169.254.169.254".parse().unwrap(), &cfg).is_err());
        assert!(validate_ip_addr("100.100.100.200".parse().unwrap(), &cfg).is_err());
        assert!(validate_ip_addr("fd00:ec2::254".parse().unwrap(), &cfg).is_err());
        assert!(validate_ip_addr("fe80::1".parse().unwrap(), &cfg).is_err());
        assert!(validate_host_name("metadata.google.internal", &cfg).is_err());
        assert!(validate_host_name("instance-data", &cfg).is_err());
        assert!(validate_host_name("instance-data.ec2.internal", &cfg).is_err());
    }

    #[test]
    fn s4a_h1_blocks_ipv6_transition_embedded_imds_and_special_blocks() {
        let private_cfg = NetworkConfig {
            allow_private_ips: true,
            allow_ipv6: true,
            allow_metadata_ips: false,
            ..NetworkConfig::default()
        };
        // Embedded IMDS (169.254.169.254 = 0xa9fe:0xa9fe, inverted = 0x5601:0x5601) and Alibaba IMDS
        // (100.100.100.200 = 0x6464:0x64c8) MUST be blocked even when allow_private_ips = true.
        for addr in [
            "::169.254.169.254",
            "::100.100.100.200",
            "::ffff:0:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b::100.100.100.200",
            "64:ff9b:1::1",
            "2002:a9fe:a9fe::1",
            "2002:6464:64c8::1",
            "2001:0:a9fe:a9fe:0:ffff:fef0:fef0", // Teredo server = 169.254.169.254
            "2001:0:0101:0101:0:ffff:5601:5601", // Teredo client = !0x5601 = 169.254.169.254
        ] {
            assert!(
                validate_ip_addr(addr.parse().unwrap(), &private_cfg).is_err(),
                "expected embedded IMDS/local-NAT64 IPv6 '{addr}' to be blocked with allow_private_ips=true"
            );
        }

        // Strict public-only IPv6 policy blocks all transition prefixes, fec0::/10, ORCHID/ORCHIDv2,
        // and Discard-Only 100::/64 even when embedded IPv4 is public (1.1.1.1).
        let public_v6_cfg = NetworkConfig {
            allow_private_ips: false,
            allow_ipv6: true,
            allow_metadata_ips: false,
            ..NetworkConfig::default()
        };
        for addr in [
            "::1.1.1.1",
            "::ffff:0:1.1.1.1",
            "64:ff9b::1.1.1.1",
            "64:ff9b:1::1",
            "2002:0101:0101::1",
            "2001:0:0101:0101:0:ffff:fefe:fefe",
            "fec0::1",
            "feff::1",
            "2001:10::1",
            "2001:1f::1",
            "2001:20::1",
            "2001:2f::1",
            "100::1",
        ] {
            assert!(
                validate_ip_addr(addr.parse().unwrap(), &public_v6_cfg).is_err(),
                "expected special/transition IPv6 '{addr}' to be blocked when allow_private_ips=false"
            );
        }
        // Global unicast IPv6 remains allowed.
        assert!(validate_ip_addr("2606:4700:4700::1111".parse().unwrap(), &public_v6_cfg).is_ok());
    }

    #[test]
    fn s4a_m1_dual_stack_resolution_skips_v6_and_validates_all_v4_when_ipv6_disabled() {
        let cfg = NetworkConfig {
            allow_private_ips: false,
            allow_ipv6: false,
            allow_metadata_ips: false,
            ..NetworkConfig::default()
        };
        // Literal IPv6 still rejected directly.
        assert!(validate_host_name("2606:4700:4700::1111", &cfg).is_err());

        // Dual-stack [V6, public V4] succeeds with only the V4 pinned.
        let dual = [
            "[2606:4700:4700::1111]:443".parse::<SocketAddr>().unwrap(),
            "1.1.1.1:443".parse::<SocketAddr>().unwrap(),
        ];
        let pinned = filter_and_validate_resolved_addrs("dual.example", &dual, &cfg).unwrap();
        assert_eq!(pinned, vec!["1.1.1.1:443".parse::<SocketAddr>().unwrap()]);

        // Dual-stack [V6, public V4, private/IMDS V4] fails closed!
        let poisoned = [
            "[2606:4700:4700::1111]:443".parse::<SocketAddr>().unwrap(),
            "1.1.1.1:443".parse::<SocketAddr>().unwrap(),
            "169.254.169.254:443".parse::<SocketAddr>().unwrap(),
        ];
        assert!(matches!(
            filter_and_validate_resolved_addrs("poisoned.example", &poisoned, &cfg),
            Err(EgressError::BlockedDestination(_))
        ));

        // IPv6-only resolution fails closed with specific message.
        let v6_only = ["[2606:4700:4700::1111]:443".parse::<SocketAddr>().unwrap()];
        let err = filter_and_validate_resolved_addrs("v6only.example", &v6_only, &cfg).unwrap_err();
        assert!(matches!(
            err,
            EgressError::BlockedDestination(ref m)
                if m.contains("resolved only to IPv6 addresses while allow_ipv6 = false")
        ));
    }

    #[test]
    fn s4a_l2_blocks_ec2_metadata_ip6_loopback_and_dot_localhost() {
        let cfg = NetworkConfig::default();
        assert!(validate_host_name("instance-data.ec2.internal", &cfg).is_err());
        assert!(validate_host_name("instance-data.ec2.internal.", &cfg).is_err());
        assert!(validate_host_name("ip6-loopback", &cfg).is_err());
        assert!(validate_host_name("api.localhost", &cfg).is_err());
        assert!(validate_host_name("sub.api.localhost.", &cfg).is_err());
    }
}
