#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::CoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectKind {
    FileRead,
    FileWrite,
    FileDelete,
    ProcessExec,
    NetworkRequest,
    CredentialUse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum NetMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl NetMethod {
    pub const fn is_mutating(self) -> bool {
        !matches!(self, Self::Get | Self::Head)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

impl std::str::FromStr for NetMethod {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "PATCH" => Ok(Self::Patch),
            "DELETE" => Ok(Self::Delete),
            other => Err(CoreError::InvalidCapability(format!(
                "unsupported HTTP method '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapabilityScope {
    FsRead {
        root: String,
    },
    FsWrite {
        root: String,
    },
    FsDelete {
        root: String,
    },
    Exec {
        binary: String,
    },
    Net {
        host_pattern: String,
        path_prefix: String,
        #[serde(default)]
        methods: Vec<NetMethod>,
    },
    VaultGrant {
        grant_id: String,
    },
    #[serde(alias = "operator:admin")]
    OperatorAdmin,
}

impl std::fmt::Display for CapabilityScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FsRead { root } => write!(f, "fs-read:{root}"),
            Self::FsWrite { root } => write!(f, "fs-write:{root}"),
            Self::FsDelete { root } => write!(f, "fs-delete:{root}"),
            Self::Exec { binary } => write!(f, "exec:{binary}"),
            Self::Net {
                host_pattern,
                path_prefix,
                methods,
            } => {
                let formatted_host = if host_pattern.contains(':')
                    && !(host_pattern.starts_with('[') && host_pattern.ends_with(']'))
                {
                    format!("[{host_pattern}]")
                } else {
                    host_pattern.clone()
                };
                if methods.is_empty() {
                    write!(f, "net:{formatted_host}:{path_prefix}")
                } else {
                    let joined = methods
                        .iter()
                        .copied()
                        .map(NetMethod::as_str)
                        .collect::<Vec<_>>()
                        .join(",");
                    write!(f, "net:{joined}:{formatted_host}:{path_prefix}")
                }
            }
            Self::VaultGrant { grant_id } => write!(f, "vault:{grant_id}"),
            Self::OperatorAdmin => f.write_str("operator:admin"),
        }
    }
}

impl std::str::FromStr for CapabilityScope {
    type Err = CoreError;

    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        let trimmed = spec.trim();
        if trimmed.eq_ignore_ascii_case("operator:admin")
            || trimmed.eq_ignore_ascii_case("operator-admin")
            || trimmed.eq_ignore_ascii_case("operator_admin")
        {
            return Ok(Self::OperatorAdmin);
        }
        if let Some(root) = trimmed.strip_prefix("fs-read:") {
            if root.is_empty() {
                return Err(CoreError::InvalidCapability("empty fs-read root".into()));
            }
            return Ok(Self::FsRead {
                root: root.to_string(),
            });
        }
        if let Some(root) = trimmed.strip_prefix("fs-write:") {
            if root.is_empty() {
                return Err(CoreError::InvalidCapability("empty fs-write root".into()));
            }
            return Ok(Self::FsWrite {
                root: root.to_string(),
            });
        }
        if let Some(root) = trimmed.strip_prefix("fs-delete:") {
            if root.is_empty() {
                return Err(CoreError::InvalidCapability("empty fs-delete root".into()));
            }
            return Ok(Self::FsDelete {
                root: root.to_string(),
            });
        }
        if let Some(binary) = trimmed.strip_prefix("exec:") {
            if binary.is_empty() {
                return Err(CoreError::InvalidCapability("empty exec binary".into()));
            }
            return Ok(Self::Exec {
                binary: binary.to_string(),
            });
        }
        if let Some(grant_id) = trimmed.strip_prefix("vault:") {
            if grant_id.is_empty() {
                return Err(CoreError::InvalidCapability("empty vault grant_id".into()));
            }
            return Ok(Self::VaultGrant {
                grant_id: grant_id.to_string(),
            });
        }
        if let Some(rest) = trimmed.strip_prefix("net:") {
            if rest.is_empty() {
                return Err(CoreError::InvalidCapability("empty net scope".into()));
            }
            if rest.starts_with('[') {
                let (host_pattern, path_prefix) = parse_net_host_and_path(rest)?;
                return Ok(Self::Net {
                    host_pattern,
                    path_prefix,
                    methods: Vec::new(),
                });
            }
            if let Some((first, after)) = rest.split_once(':') {
                let has_method_prefix = first.contains(',')
                    || after.starts_with('[')
                    || (!after.starts_with('/') && after.contains(':'))
                    || (!first.contains('.') && !after.starts_with('/'));
                if has_method_prefix {
                    let methods = first
                        .split(',')
                        .map(|part| {
                            let p = part.trim();
                            if p.is_empty() {
                                return Err(CoreError::InvalidCapability(
                                    "empty HTTP method in net scope".into(),
                                ));
                            }
                            p.parse::<NetMethod>()
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    let (host_pattern, path_prefix) = parse_net_host_and_path(after)?;
                    return Ok(Self::Net {
                        host_pattern,
                        path_prefix,
                        methods,
                    });
                }
            }
            let (host_pattern, path_prefix) = parse_net_host_and_path(rest)?;
            return Ok(Self::Net {
                host_pattern,
                path_prefix,
                methods: Vec::new(),
            });
        }
        Err(CoreError::InvalidCapability(format!(
            "invalid capability scope '{trimmed}'; expected fs-read:..., fs-write:..., fs-delete:..., exec:..., net:..., vault:..., or operator:admin"
        )))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ActionRequest {
    FsRead {
        path: String,
    },
    FsWrite {
        path: String,
    },
    FsDelete {
        path: String,
    },
    ProcessExec {
        executable: String,
        args: Vec<String>,
    },
    NetworkRequest {
        method: NetMethod,
        url: String,
        grant_id: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny { reason: String },
    RequireApproval { reason: String, scope_key: String },
}

fn parse_net_host_and_path(input: &str) -> Result<(String, String), CoreError> {
    if input.is_empty() {
        return Err(CoreError::InvalidCapability("empty net host".into()));
    }
    if let Some(rest_v6) = input.strip_prefix('[') {
        let Some((addr_part, after_bracket)) = rest_v6.split_once(']') else {
            return Err(CoreError::InvalidCapability(format!(
                "malformed IPv6 bracket literal in net scope '{input}'"
            )));
        };
        let ipv6 = addr_part.parse::<std::net::Ipv6Addr>().map_err(|_| {
            CoreError::InvalidCapability(format!(
                "invalid IPv6 literal '[{addr_part}]' in net scope"
            ))
        })?;
        let path_prefix = if after_bracket.is_empty() {
            "/".to_string()
        } else if let Some(p) = after_bracket.strip_prefix(':') {
            if p.is_empty() || !p.starts_with('/') {
                return Err(CoreError::InvalidCapability(format!(
                    "net scope path_prefix '{p}' must be non-empty and start with '/'"
                )));
            }
            p.to_string()
        } else {
            return Err(CoreError::InvalidCapability(format!(
                "invalid trailing characters after IPv6 literal in net scope '{input}'"
            )));
        };
        return Ok((ipv6.to_string(), path_prefix));
    }

    let (host, path_prefix) = match input.split_once(':') {
        Some((h, p)) => {
            if p.is_empty() || !p.starts_with('/') {
                return Err(CoreError::InvalidCapability(format!(
                    "net scope path_prefix '{p}' must be non-empty and start with '/'"
                )));
            }
            (h, p.to_string())
        }
        None => (input, "/".to_string()),
    };
    if host.is_empty() {
        return Err(CoreError::InvalidCapability("empty net host".into()));
    }
    if host.contains(',') || host.contains('/') || host.contains(':') {
        return Err(CoreError::InvalidCapability(format!(
            "invalid net host '{host}'"
        )));
    }
    Ok((host.to_string(), path_prefix))
}

fn parse_strict_port(p_str: &str, authority: &str) -> Result<u16, CoreError> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::InvalidCapability(format!(
            "invalid port in URL authority '{authority}'"
        )));
    }
    p_str.parse::<u16>().map_err(|_| {
        CoreError::InvalidCapability(format!("invalid port in URL authority '{authority}'"))
    })
}

fn is_valid_host_chars(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b':' | b'-')
        })
}

pub fn parse_canonical_destination(
    url_str: &str,
) -> Result<(String, String, u16, String), CoreError> {
    if url_str.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(CoreError::InvalidCapability(
            "URL cannot contain ASCII control characters".to_string(),
        ));
    }
    let trimmed = url_str.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(CoreError::InvalidCapability(
            "URL cannot contain whitespace or ASCII control characters".to_string(),
        ));
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err(CoreError::InvalidCapability(format!(
            "URL missing scheme: {url_str}"
        )));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(CoreError::InvalidCapability(format!(
            "unsupported URL scheme '{scheme}'"
        )));
    }
    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            if rest.as_bytes()[idx] == b'/' {
                (&rest[..idx], &rest[idx..])
            } else {
                (&rest[..idx], "/")
            }
        }
        None => (rest, "/"),
    };
    if authority.contains('@') || authority.contains('\\') || authority.is_empty() {
        return Err(CoreError::InvalidCapability(
            "URL authority cannot contain userinfo, backslash, or be empty".to_string(),
        ));
    }
    let path_raw = path_and_query.split(['?', '#']).next().unwrap_or("/");
    let path_lc = path_raw.to_ascii_lowercase();
    if path_raw.contains('\\')
        || path_lc.contains("%2e")
        || path_lc.contains("%2f")
        || path_lc.contains("%5c")
    {
        return Err(CoreError::InvalidCapability(format!(
            "ambiguous path encoding rejected in URL '{url_str}'"
        )));
    }
    let mut path_only = String::with_capacity(path_raw.len());
    let mut prev_slash = false;
    for ch in path_raw.chars() {
        if ch == '/' {
            if !prev_slash {
                path_only.push('/');
                prev_slash = true;
            }
        } else {
            path_only.push(ch);
            prev_slash = false;
        }
    }
    if path_only.is_empty() {
        path_only.push('/');
    }
    for seg in path_only.split('/') {
        if seg == "." || seg == ".." {
            return Err(CoreError::InvalidCapability(format!(
                "dot-segment traversal rejected in URL '{url_str}'"
            )));
        }
    }
    let default_port: u16 = if scheme == "https" { 443 } else { 80 };
    let (host, port, is_ipv6) = if let Some(rest_v6) = authority.strip_prefix('[') {
        let Some((addr_part, after_bracket)) = rest_v6.split_once(']') else {
            return Err(CoreError::InvalidCapability(format!(
                "malformed IPv6 bracket literal in URL authority '{authority}'"
            )));
        };
        let ipv6 = addr_part.parse::<std::net::Ipv6Addr>().map_err(|_| {
            CoreError::InvalidCapability(format!("invalid IPv6 literal '[{addr_part}]'"))
        })?;
        let port = if after_bracket.is_empty() {
            default_port
        } else if let Some(p_str) = after_bracket.strip_prefix(':') {
            parse_strict_port(p_str, authority)?
        } else {
            return Err(CoreError::InvalidCapability(format!(
                "invalid trailing characters after IPv6 literal in '{authority}'"
            )));
        };
        (ipv6.to_string(), port, true)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(CoreError::InvalidCapability(format!(
                "unexpected ':' in non-IPv6 URL authority '{authority}'"
            )));
        }
        let port = parse_strict_port(p_str, authority)?;
        (h.to_ascii_lowercase(), port, false)
    } else {
        (authority.to_ascii_lowercase(), default_port, false)
    };
    if port == 0 {
        return Err(CoreError::InvalidCapability(
            "URL port cannot be 0".to_string(),
        ));
    }
    if !is_ipv6 {
        let check_host = host.strip_prefix("*.").unwrap_or(&host);
        if check_host.is_empty()
            || check_host.starts_with('.')
            || check_host.ends_with('.')
            || check_host.contains("..")
            || !check_host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err(CoreError::InvalidCapability(format!(
                "invalid URL host '{host}'"
            )));
        }
    }

    Ok((scheme, host, port, path_only))
}

fn canonical_ipv6_string(ipv6: std::net::Ipv6Addr) -> String {
    if let Some(v4) = ipv6.to_ipv4_mapped() {
        v4.to_string()
    } else {
        ipv6.to_string()
    }
}

pub fn canonicalize_ip_host(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if let Some(inner) = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        let ipv6 = inner.parse::<std::net::Ipv6Addr>().ok()?;
        return Some(canonical_ipv6_string(ipv6));
    }
    if let Ok(ipv4) = trimmed.parse::<std::net::Ipv4Addr>() {
        return Some(ipv4.to_string());
    }
    if let Ok(ipv6) = trimmed.parse::<std::net::Ipv6Addr>() {
        return Some(canonical_ipv6_string(ipv6));
    }
    None
}

pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let h_raw = host.trim().to_ascii_lowercase();
    let p_raw = pattern.trim().to_ascii_lowercase();
    if let Some(suffix) = p_raw.strip_prefix("*.") {
        let h = h_raw.strip_suffix('.').unwrap_or(&h_raw);
        let suffix = suffix.strip_suffix('.').unwrap_or(suffix);
        if !is_valid_host_chars(h) || !is_valid_host_chars(suffix) || suffix.contains(':') {
            return false;
        }
        h.ends_with(&format!(".{suffix}"))
    } else {
        if let (Some(ch), Some(cp)) = (canonicalize_ip_host(&h_raw), canonicalize_ip_host(&p_raw)) {
            return ch == cp;
        }
        let h = h_raw.strip_suffix('.').unwrap_or(&h_raw);
        let p = p_raw.strip_suffix('.').unwrap_or(&p_raw);
        if !is_valid_host_chars(h) || !is_valid_host_chars(p) {
            return false;
        }
        h == p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_parser_strips_query_and_rejects_userinfo() {
        let (scheme, host, port, path) =
            parse_canonical_destination("HTTPS://Api.GitHub.COM/repos/org/r?token=1").unwrap();
        assert_eq!(scheme, "https");
        assert_eq!(host, "api.github.com");
        assert_eq!(port, 443);
        assert_eq!(path, "/repos/org/r");
        assert!(parse_canonical_destination("https://user:pass@evil.com/").is_err());
        assert!(parse_canonical_destination("https://api.github.com/repos/../admin").is_err());
        assert!(parse_canonical_destination("https://api.github.com/repos/%2e%2e/admin").is_err());
        assert!(parse_canonical_destination("https://api.github.com/repos/\t.\t.\t/user").is_err());
        assert!(parse_canonical_destination("https://api.github.com:0/repos").is_err());
    }

    #[test]
    fn operator_admin_scope_display_and_parse() {
        assert_eq!(CapabilityScope::OperatorAdmin.to_string(), "operator:admin");
        assert_eq!(
            "operator:admin".parse::<CapabilityScope>().unwrap(),
            CapabilityScope::OperatorAdmin
        );
        assert_eq!(
            "operator_admin".parse::<CapabilityScope>().unwrap(),
            CapabilityScope::OperatorAdmin
        );
        assert_eq!(
            "operator-admin".parse::<CapabilityScope>().unwrap(),
            CapabilityScope::OperatorAdmin
        );
        assert_eq!(
            "fs-read:.".parse::<CapabilityScope>().unwrap(),
            CapabilityScope::FsRead { root: ".".into() }
        );
        assert!("unknown:scope".parse::<CapabilityScope>().is_err());
    }

    #[test]
    fn destination_parser_hardens_control_chars_ipv6_ports_and_hosts() {
        // Control chars rejected BEFORE trim.
        assert!(parse_canonical_destination("https://example.com/ok\r\n").is_err());
        assert!(parse_canonical_destination("\thttps://example.com/ok").is_err());
        assert!(parse_canonical_destination("https://example.com/ok\x7f").is_err());

        // RFC 5952 IPv6 canonicalization.
        let (_, host, port, path) = parse_canonical_destination("https://[0::1]:8443/api").unwrap();
        assert_eq!(host, "::1");
        assert_eq!(port, 8443);
        assert_eq!(path, "/api");

        let (_, host2, _, _) =
            parse_canonical_destination("https://[2001:0db8:0000:0000::1]/v1").unwrap();
        assert_eq!(host2, "2001:db8::1");

        // Strict port & non-IPv6 host syntax.
        for bad in [
            "https://example.com:+443/api",
            "https://[::1]:+443/api",
            "https://example.com:/api",
            "https://foo:bar:443/api",
            "https://evil.com./api",
            "https://a..b.com/api",
            "https://evil%2f.com/api",
            "https://evil\u{3002}com/api",
            "https://evil].com/api",
            "https://*/api",
            "https://*./api",
            "https://*..com/api",
        ] {
            assert!(
                parse_canonical_destination(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn host_matches_pattern_handles_trailing_fqdn_dot_and_rejects_bad_chars() {
        assert!(host_matches_pattern("evil.com.", "evil.com"));
        assert!(host_matches_pattern("evil.com", "evil.com."));
        assert!(host_matches_pattern("sub.evil.com.", "*.evil.com"));
        assert!(!host_matches_pattern("evil.com.", "*.evil.com"));
        assert!(!host_matches_pattern("evil.com..", "evil.com"));
        assert!(!host_matches_pattern("a..b.com", "a..b.com"));
        assert!(!host_matches_pattern("evil%2f.com", "evil%2f.com"));
        assert!(!host_matches_pattern("*.example.com", "*.example.com"));
        assert!(host_matches_pattern("2001:db8::1", "2001:DB8::1"));
    }

    #[test]
    fn r1_h1_canonicalizes_bracketed_ipv6_uncompressed_and_ipv4_mapped_hosts() {
        assert_eq!(canonicalize_ip_host("[::1]").as_deref(), Some("::1"));
        assert_eq!(
            canonicalize_ip_host("0:0:0:0:0:0:0:1").as_deref(),
            Some("::1")
        );
        assert_eq!(
            canonicalize_ip_host("[fd00:ec2::254]").as_deref(),
            Some("fd00:ec2::254")
        );
        assert_eq!(
            canonicalize_ip_host("::ffff:169.254.169.254").as_deref(),
            Some("169.254.169.254")
        );
        assert_eq!(
            canonicalize_ip_host("[::ffff:169.254.169.254]").as_deref(),
            Some("169.254.169.254")
        );
        assert_eq!(
            canonicalize_ip_host("169.254.169.254").as_deref(),
            Some("169.254.169.254")
        );
        assert_eq!(canonicalize_ip_host("[169.254.169.254]"), None);
        assert_eq!(canonicalize_ip_host("[[::1]]"), None);
        assert_eq!(canonicalize_ip_host("example.com"), None);

        // Equivalent IPv6 / bracketed / uncompressed / IPv4-mapped forms match.
        assert!(host_matches_pattern("::1", "[::1]"));
        assert!(host_matches_pattern("[::1]", "::1"));
        assert!(host_matches_pattern("::1", "0:0:0:0:0:0:0:1"));
        assert!(host_matches_pattern("0:0:0:0:0:0:0:1", "[::1]"));
        assert!(host_matches_pattern("fd00:ec2::254", "[fd00:ec2::254]"));
        assert!(host_matches_pattern("[FD00:EC2::254]", "fd00:ec2:0:0::254"));
        assert!(host_matches_pattern(
            "::ffff:169.254.169.254",
            "169.254.169.254"
        ));
        assert!(host_matches_pattern(
            "[::ffff:169.254.169.254]",
            "169.254.169.254"
        ));
        assert!(host_matches_pattern(
            "169.254.169.254",
            "::ffff:169.254.169.254"
        ));
        assert!(host_matches_pattern("::ffff:a9fe:a9fe", "169.254.169.254"));

        // Non-matching IPs and malformed bracket forms stay rejected.
        assert!(!host_matches_pattern(
            "::ffff:169.254.169.254",
            "169.254.169.253"
        ));
        assert!(!host_matches_pattern(
            "[169.254.169.254]",
            "169.254.169.254"
        ));
        assert!(!host_matches_pattern("[[::1]]", "::1"));
        assert!(!host_matches_pattern("::1", "*.1"));
    }

    #[test]
    fn net_capability_scope_ipv6_roundtrip_and_strict_method_path_validation() {
        let ipv6_scope = CapabilityScope::Net {
            host_pattern: "2001:db8::1".into(),
            path_prefix: "/api".into(),
            methods: vec![],
        };
        assert_eq!(ipv6_scope.to_string(), "net:[2001:db8::1]:/api");
        assert_eq!(
            "net:[2001:db8::1]:/api".parse::<CapabilityScope>().unwrap(),
            ipv6_scope
        );

        let ipv6_get = CapabilityScope::Net {
            host_pattern: "2001:db8::1".into(),
            path_prefix: "/api".into(),
            methods: vec![NetMethod::Get],
        };
        assert_eq!(ipv6_get.to_string(), "net:GET:[2001:db8::1]:/api");
        assert_eq!(
            "net:GET:[2001:db8::1]:/api"
                .parse::<CapabilityScope>()
                .unwrap(),
            ipv6_get
        );

        assert_eq!(
            "net:GET,POST:[0::1]:/v1"
                .parse::<CapabilityScope>()
                .unwrap(),
            CapabilityScope::Net {
                host_pattern: "::1".into(),
                path_prefix: "/v1".into(),
                methods: vec![NetMethod::Get, NetMethod::Post],
            }
        );

        for bad in [
            "net:BOGUS:api.github.com:/api",
            "net:GET,BOGUS:api.github.com:/api",
            "net:GET,BOGUS:api.github.com",
            "net:BOGUS:[2001:db8::1]:/api",
            "net:api.github.com:",
            "net:api.github.com:relative",
            "net:GET:api.github.com:",
            "net:GET:api.github.com:relative",
            "net:[2001:db8::1]:",
            "net:[2001:db8::1]:relative",
            "net:bad,host:/api",
            "net:bad/host:/api",
            "net:bad/host",
            "net:[not-ipv6]:/api",
            "net:2001:db8::1:/api",
        ] {
            assert!(
                bad.parse::<CapabilityScope>().is_err(),
                "expected net scope '{bad}' to fail parsing"
            );
        }
    }
}
