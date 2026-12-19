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
                if methods.is_empty() {
                    write!(f, "net:{host_pattern}:{path_prefix}")
                } else {
                    let joined = methods
                        .iter()
                        .copied()
                        .map(NetMethod::as_str)
                        .collect::<Vec<_>>()
                        .join(",");
                    write!(f, "net:{joined}:{host_pattern}:{path_prefix}")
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
            if let Some((first, after)) = rest.split_once(':') {
                if !first.contains('.')
                    && !after.starts_with('/')
                    && first
                        .split(',')
                        .all(|p| !p.trim().is_empty() && p.parse::<NetMethod>().is_ok())
                {
                    let methods = first
                        .split(',')
                        .map(str::parse::<NetMethod>)
                        .collect::<Result<Vec<_>, _>>()?;
                    let (host_pattern, path_prefix) = match after.split_once(':') {
                        Some((h, p)) => (h.to_string(), p.to_string()),
                        None => (after.to_string(), "/".to_string()),
                    };
                    if host_pattern.is_empty() {
                        return Err(CoreError::InvalidCapability("empty net host".into()));
                    }
                    return Ok(Self::Net {
                        host_pattern,
                        path_prefix,
                        methods,
                    });
                }
                if first.is_empty() {
                    return Err(CoreError::InvalidCapability("empty net host".into()));
                }
                return Ok(Self::Net {
                    host_pattern: first.to_string(),
                    path_prefix: after.to_string(),
                    methods: Vec::new(),
                });
            }
            return Ok(Self::Net {
                host_pattern: rest.to_string(),
                path_prefix: "/".to_string(),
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

pub fn parse_canonical_destination(
    url_str: &str,
) -> Result<(String, String, u16, String), CoreError> {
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
    let (host, port) = if let Some(rest_v6) = authority.strip_prefix('[') {
        let Some((addr_part, after_bracket)) = rest_v6.split_once(']') else {
            return Err(CoreError::InvalidCapability(format!(
                "malformed IPv6 bracket literal in URL authority '{authority}'"
            )));
        };
        if addr_part.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(CoreError::InvalidCapability(format!(
                "invalid IPv6 literal '[{addr_part}]'"
            )));
        }
        let port = if after_bracket.is_empty() {
            default_port
        } else if let Some(p_str) = after_bracket.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| {
                CoreError::InvalidCapability(format!("invalid port in URL authority '{authority}'"))
            })?
        } else {
            return Err(CoreError::InvalidCapability(format!(
                "invalid trailing characters after IPv6 literal in '{authority}'"
            )));
        };
        (addr_part.to_ascii_lowercase(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str.parse::<u16>().map_err(|_| {
            CoreError::InvalidCapability(format!("invalid port in URL authority '{authority}'"))
        })?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    if host.is_empty() || host.starts_with('.') || port == 0 {
        return Err(CoreError::InvalidCapability(
            "URL host cannot be empty or start with '.', and port cannot be 0".to_string(),
        ));
    }

    Ok((scheme, host, port, path_only))
}

pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let p = pattern.trim().to_ascii_lowercase();
    if h.is_empty() || h.starts_with('.') {
        return false;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        !suffix.is_empty() && !suffix.starts_with('.') && h.ends_with(&format!(".{suffix}"))
    } else {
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
}
