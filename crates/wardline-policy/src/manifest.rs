#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use wardline_core::capability::{host_matches_pattern, parse_canonical_destination};
use wardline_core::path::{looks_like_windows_path, normalize_host_lexical_path};
use wardline_core::{ArchExecutionMode, IsolationLevel};

use crate::sessions::{SessionConfig, SessionPhase};
use crate::PolicyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    Blocked,
    #[default]
    ProxyOnly,
    DirectAllowed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureConfig {
    #[serde(default)]
    pub mode: ArchExecutionMode,
}

impl Default for ArchitectureConfig {
    fn default() -> Self {
        Self {
            mode: ArchExecutionMode::StrictNative,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionConfig {
    #[serde(default)]
    pub isolation: IsolationLevel,
    #[serde(default = "default_dot")]
    pub working_dir: String,
    #[serde(default)]
    pub inherit_env: bool,
    #[serde(default)]
    pub allowed_env: Vec<String>,
    #[serde(default = "default_true")]
    pub deny_scripts: bool,
    #[serde(default = "default_true")]
    pub deny_lolbins: bool,
    #[serde(default)]
    pub allow_binaries: Vec<String>,
    #[serde(default)]
    pub allow_workspace_binaries: bool,
    #[serde(default)]
    pub allow_inline_shell: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default = "default_memory_mb")]
    pub max_memory_mb: u64,
    #[serde(default = "default_max_procs")]
    pub max_processes: u32,
    #[serde(default = "default_cpu_rate")]
    pub cpu_rate_percent: u32,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    #[serde(default = "default_true")]
    pub acg: bool,
    #[serde(default = "default_true")]
    pub cet_shadow_stack: bool,
    #[serde(default)]
    pub allow_degraded_linux_l1_without_userns: bool,
    #[serde(default)]
    pub l2_image_dir: Option<String>,
    #[serde(default)]
    pub l2_image_pubkey_hex: Option<String>,
    #[serde(default)]
    pub l2_vsock_port: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    #[default]
    InPlace,
    #[serde(rename = "session-copy", alias = "session_copy")]
    SessionCopy,
    #[serde(rename = "escrow")]
    Escrow,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemConfig {
    #[serde(default)]
    pub workspace_read: Vec<String>,
    #[serde(default)]
    pub workspace_write: Vec<String>,
    #[serde(default)]
    pub denied_prefixes: Vec<String>,
    #[serde(default)]
    pub workspace_mode: WorkspaceMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationAlias {
    pub alias: String,
    pub host: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub bind_grant: Option<String>,
    #[serde(default)]
    pub max_bytes_total: Option<u64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default)]
    pub trusted_source: bool,
    #[serde(default)]
    pub allow_confidential_egress: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default)]
    pub egress_mode: EgressMode,
    #[serde(default)]
    pub allow_ipv6: bool,
    #[serde(default)]
    pub allow_private_ips: bool,
    #[serde(default)]
    pub allow_metadata_ips: bool,
    #[serde(default)]
    pub allowed_destinations: Vec<String>,
    #[serde(default)]
    pub destinations: Vec<DestinationAlias>,
    #[serde(default)]
    pub max_bytes_total: Option<u64>,
    #[serde(default)]
    pub max_requests: Option<u64>,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_max_timeout_ms")]
    pub max_timeout_ms: u64,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            egress_mode: EgressMode::default(),
            allow_ipv6: false,
            allow_private_ips: false,
            allow_metadata_ips: false,
            allowed_destinations: Vec::new(),
            destinations: Vec::new(),
            max_bytes_total: None,
            max_requests: None,
            connect_timeout_ms: default_connect_timeout_ms(),
            max_timeout_ms: default_max_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialsConfig {
    #[serde(default)]
    pub allowed_grants: Vec<String>,
    #[serde(default = "default_max_bytes")]
    pub max_bytes_per_request: u64,
}

impl Default for CredentialsConfig {
    fn default() -> Self {
        Self {
            allowed_grants: Vec::new(),
            max_bytes_per_request: default_max_bytes(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRule {
    pub action: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub binaries: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalConfig {
    #[serde(default = "default_true")]
    pub require_on_write: bool,
    #[serde(default = "default_true")]
    pub require_on_network_post: bool,
    #[serde(default = "default_ttl_secs")]
    pub default_ttl_secs: u64,
    #[serde(default)]
    pub require_for: Vec<ApprovalRule>,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            require_on_write: true,
            require_on_network_post: true,
            default_ttl_secs: default_ttl_secs(),
            require_for: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorForbidConfig {
    #[serde(default)]
    pub binaries: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default = "default_log_path")]
    pub log_path: String,
    #[serde(default = "default_lock_mode")]
    pub lock_mode: String,
    #[serde(default = "default_seal_interval")]
    pub seal_interval_events: u64,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            log_path: default_log_path(),
            lock_mode: default_lock_mode(),
            seal_interval_events: default_seal_interval(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenancePolicyConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub taint_external_http: bool,
    #[serde(default = "default_true")]
    pub require_approval_when_tainted: bool,
    #[serde(default)]
    pub deny_mutating_when_tainted: bool,
    #[serde(default)]
    pub require_approval_on_escrow_commit: bool,
}

impl Default for ProvenancePolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            taint_external_http: true,
            require_approval_when_tainted: true,
            deny_mutating_when_tainted: false,
            require_approval_on_escrow_commit: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyManifest {
    pub version: u32,
    pub name: String,
    #[serde(default)]
    pub architecture: ArchitectureConfig,
    pub execution: ExecutionConfig,
    #[serde(default)]
    pub filesystem: FilesystemConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub credentials: CredentialsConfig,
    #[serde(default)]
    pub approvals: ApprovalConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub operator_forbid: OperatorForbidConfig,
    #[serde(default)]
    pub session: Option<SessionConfig>,
    #[serde(default)]
    pub provenance: ProvenancePolicyConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationRule {
    pub scheme: String,
    pub host_pattern: String,
    pub port: u16,
    pub path_prefix: String,
    pub allow_subpaths: bool,
    pub alias: Option<String>,
    pub methods: Vec<String>,
    pub bind_grant: Option<String>,
    pub max_bytes_total: Option<u64>,
    pub max_requests: Option<u64>,
    pub trusted_source: bool,
    pub allow_confidential_egress: bool,
}

impl DestinationRule {
    pub fn matches(&self, scheme: &str, host: &str, port: u16, path: &str) -> bool {
        if self.scheme != scheme || self.port != port {
            return false;
        }
        if !host_matches_pattern(host, &self.host_pattern) {
            return false;
        }
        if self.allow_subpaths {
            if self.path_prefix == "/" {
                return true;
            }
            path == self.path_prefix || path.starts_with(&format!("{}/", self.path_prefix))
        } else {
            path == self.path_prefix
        }
    }

    pub fn allows_method(&self, method: wardline_core::NetMethod) -> bool {
        if self.methods.is_empty() {
            return true;
        }
        let method_upper = format!("{method:?}").to_ascii_uppercase();
        self.methods
            .iter()
            .any(|m| m.trim().eq_ignore_ascii_case(&method_upper))
    }

    pub fn allows_grant(&self, grant_id: Option<&str>) -> bool {
        match (&self.bind_grant, grant_id) {
            (Some(expected), Some(gid)) => expected == gid,
            _ => true,
        }
    }

    pub(crate) fn specificity(&self) -> (bool, bool, usize, bool) {
        (
            self.alias.is_some(),
            !self.host_pattern.starts_with("*."),
            self.path_prefix.len(),
            !self.allow_subpaths,
        )
    }
}

#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub manifest: PolicyManifest,
    pub read_roots: Vec<String>,
    pub write_roots: Vec<String>,
    pub denied_prefixes_raw_lc: Vec<String>,
    pub destination_rules: Vec<DestinationRule>,
    /// Preserved snapshot of compiled `[[network.destinations]]` aliases so `[approvals.require_for]`
    /// alias references stay resolvable even after `with_session_phase` replaces phase destinations.
    pub known_destination_aliases: Vec<DestinationAlias>,
}

fn default_dot() -> String {
    ".".to_string()
}
const fn default_true() -> bool {
    true
}
const fn default_timeout_ms() -> u32 {
    30_000
}
const fn default_memory_mb() -> u64 {
    512
}
const fn default_max_procs() -> u32 {
    16
}
const fn default_cpu_rate() -> u32 {
    50
}
const fn default_max_bytes() -> u64 {
    1_048_576
}
const fn default_max_output_bytes() -> usize {
    1_048_576
}
const fn default_ttl_secs() -> u64 {
    300
}
fn default_log_path() -> String {
    ".wardline/audit.wlog".to_string()
}
fn default_lock_mode() -> String {
    "exclusive_blocking".to_string()
}
const fn default_seal_interval() -> u64 {
    64
}
const fn default_connect_timeout_ms() -> u64 {
    10_000
}
const fn default_max_timeout_ms() -> u64 {
    30_000
}

impl CompiledPolicy {
    pub fn from_toml_str(src: &str) -> Result<Self, PolicyError> {
        let manifest: PolicyManifest = toml::from_str(src)?;
        Self::compile(manifest)
    }

    pub fn compile(manifest: PolicyManifest) -> Result<Self, PolicyError> {
        if manifest.version != 1 {
            return Err(PolicyError::UnsupportedVersion(manifest.version));
        }
        if manifest.name.trim().is_empty() {
            return Err(PolicyError::Validation(
                "policy name cannot be empty".into(),
            ));
        }
        if manifest.execution.timeout_ms == 0 || manifest.execution.max_memory_mb == 0 {
            return Err(PolicyError::Validation(
                "timeout_ms and max_memory_mb must be greater than zero".into(),
            ));
        }
        if manifest.execution.max_processes == 0
            || manifest.execution.cpu_rate_percent == 0
            || manifest.execution.cpu_rate_percent > 100
        {
            return Err(PolicyError::Validation(
                "max_processes must be >= 1 and cpu_rate_percent in 1..=100".into(),
            ));
        }
        if manifest.execution.max_output_bytes == 0 {
            return Err(PolicyError::Validation(
                "execution.max_output_bytes must be >= 1".into(),
            ));
        }
        if manifest.execution.l2_vsock_port == Some(0) {
            return Err(PolicyError::Validation(
                "execution.l2_vsock_port must be >= 1".into(),
            ));
        }
        if manifest.network.max_bytes_total == Some(0) {
            return Err(PolicyError::Validation(
                "network.max_bytes_total must be >= 1".into(),
            ));
        }
        if manifest.network.max_requests == Some(0) {
            return Err(PolicyError::Validation(
                "network.max_requests must be >= 1".into(),
            ));
        }
        if manifest.network.connect_timeout_ms == 0 || manifest.network.max_timeout_ms == 0 {
            return Err(PolicyError::Validation(
                "network.connect_timeout_ms and network.max_timeout_ms must be >= 1".into(),
            ));
        }
        if manifest.credentials.max_bytes_per_request == 0 {
            return Err(PolicyError::Validation(
                "credentials.max_bytes_per_request must be >= 1".into(),
            ));
        }
        if manifest.approvals.default_ttl_secs == 0 {
            return Err(PolicyError::Validation(
                "approvals.default_ttl_secs must be >= 1".into(),
            ));
        }
        if manifest.audit.seal_interval_events == 0 {
            return Err(PolicyError::Validation(
                "audit.seal_interval_events must be >= 1".into(),
            ));
        }

        const VALID_APPROVAL_ACTIONS: &[&str] = &[
            "exec",
            "http",
            "fs_write",
            "fs.write",
            "fs_delete",
            "fs.delete",
        ];
        for (idx, rule) in manifest.approvals.require_for.iter().enumerate() {
            let act_lc = rule.action.trim().to_ascii_lowercase();
            if !VALID_APPROVAL_ACTIONS.contains(&act_lc.as_str()) {
                return Err(PolicyError::Validation(format!(
                    "approvals.require_for[{idx}].action '{}' is invalid; expected one of: exec, http, fs_write, fs.write, fs_delete, fs.delete",
                    rule.action
                )));
            }
        }

        let mut seen_aliases = BTreeSet::new();
        for (idx, dest) in manifest.network.destinations.iter().enumerate() {
            let alias_key = dest.alias.trim().to_ascii_lowercase();
            if alias_key.is_empty() {
                return Err(PolicyError::Validation(format!(
                    "network.destinations[{idx}].alias cannot be empty"
                )));
            }
            if !seen_aliases.insert(alias_key) {
                return Err(PolicyError::Validation(format!(
                    "duplicate destination alias '{}' in [[network.destinations]]",
                    dest.alias
                )));
            }
            // Note: `dest.max_bytes_total == Some(0)` is intentionally permitted as a hard
            // zero-byte cap that denies even zero-body GETs before dialing.
            if dest.max_requests == Some(0) {
                return Err(PolicyError::Validation(format!(
                    "network.destinations[{idx}].max_requests must be >= 1"
                )));
            }
        }

        let mut read_roots = Vec::with_capacity(manifest.filesystem.workspace_read.len());
        for raw in &manifest.filesystem.workspace_read {
            let norm = normalize_host_lexical_path(raw)
                .map_err(|e| PolicyError::Validation(format!("workspace_read '{raw}': {e}")))?;
            read_roots.push(norm);
        }

        let mut write_roots = Vec::with_capacity(manifest.filesystem.workspace_write.len());
        for raw in &manifest.filesystem.workspace_write {
            let norm = normalize_host_lexical_path(raw)
                .map_err(|e| PolicyError::Validation(format!("workspace_write '{raw}': {e}")))?;
            write_roots.push(norm);
        }

        let denied_prefixes_raw_lc = manifest
            .filesystem
            .denied_prefixes
            .iter()
            .map(|p| {
                normalize_host_lexical_path(p)
                    .unwrap_or_else(|_| {
                        if cfg!(windows) || looks_like_windows_path(p) {
                            p.replace('/', "\\")
                        } else {
                            p.replace('\\', "/")
                        }
                    })
                    .to_ascii_lowercase()
            })
            .collect();

        let destination_rules = compile_destination_rules(&manifest.network)?;
        let known_destination_aliases = manifest.network.destinations.clone();

        if let Some(ref session) = manifest.session {
            for phase_cfg in [&session.setup, &session.run].into_iter().flatten() {
                if let Some(ref dests) = phase_cfg.allowed_destinations {
                    for pat in dests {
                        let _ = parse_destination_rule(pat)?;
                    }
                }
            }
        }

        Ok(Self {
            manifest,
            read_roots,
            write_roots,
            denied_prefixes_raw_lc,
            destination_rules,
            known_destination_aliases,
        })
    }

    pub fn with_session_phase(&self, phase: SessionPhase) -> CompiledPolicy {
        let mut next = self.clone();
        let phase_cfg = match phase {
            SessionPhase::Setup => self
                .manifest
                .session
                .as_ref()
                .and_then(|s| s.setup.as_ref()),
            SessionPhase::Run => self.manifest.session.as_ref().and_then(|s| s.run.as_ref()),
        };
        let Some(cfg) = phase_cfg else {
            return next;
        };
        if let Some(mode) = cfg.egress_mode {
            next.manifest.network.egress_mode = mode;
        }
        if !cfg.allow_binaries.is_empty() {
            next.manifest.execution.allow_binaries = cfg.allow_binaries.clone();
        }
        if let Some(ref dests) = cfg.allowed_destinations {
            next.manifest.network.allowed_destinations = dests.clone();
            next.manifest.network.destinations.clear();
            match compile_destination_rules(&next.manifest.network) {
                Ok(rules) => next.destination_rules = rules,
                Err(_) => next.destination_rules.clear(),
            }
        }
        next
    }

    pub fn resolve_destination_alias(&self, alias_or_host: &str) -> Option<&DestinationAlias> {
        if let Some(exact_alias) = self
            .manifest
            .network
            .destinations
            .iter()
            .find(|d| d.alias.eq_ignore_ascii_case(alias_or_host))
        {
            return Some(exact_alias);
        }

        let query_host = extract_host_from_spec(alias_or_host);
        if let Some(exact_host) = self.manifest.network.destinations.iter().find(|d| {
            let pat = extract_host_from_spec(&d.host);
            !pat.starts_with("*.")
                && (d.host.eq_ignore_ascii_case(alias_or_host)
                    || (!query_host.is_empty() && pat.eq_ignore_ascii_case(query_host)))
        }) {
            return Some(exact_host);
        }

        if !query_host.is_empty() {
            return self.manifest.network.destinations.iter().find(|d| {
                let pat = extract_host_from_spec(&d.host);
                host_matches_pattern(query_host, pat)
            });
        }

        None
    }

    /// Resolves ONLY an exact destination alias name (case-insensitive) to its extracted host
    /// pattern, falling back to `known_destination_aliases` preserved before `with_session_phase`.
    /// Never widens a literal hostname into a wildcard destination alias.
    pub fn resolve_exact_alias_host(&self, alias_name: &str) -> Option<&str> {
        let query = alias_name.trim();
        self.manifest
            .network
            .destinations
            .iter()
            .chain(self.known_destination_aliases.iter())
            .find(|d| d.alias.trim().eq_ignore_ascii_case(query))
            .map(|d| extract_host_from_spec(&d.host))
    }

    pub(crate) fn most_specific_destination_rules(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        path: &str,
    ) -> Vec<&DestinationRule> {
        let mut max_spec: Option<(bool, bool, usize, bool)> = None;
        let mut matched: Vec<&DestinationRule> = Vec::new();
        for rule in &self.destination_rules {
            if !rule.matches(scheme, host, port, path) {
                continue;
            }
            let spec = rule.specificity();
            match max_spec {
                None => {
                    max_spec = Some(spec);
                    matched.push(rule);
                }
                Some(best) if spec > best => {
                    max_spec = Some(spec);
                    matched.clear();
                    matched.push(rule);
                }
                Some(best) if spec == best => {
                    matched.push(rule);
                }
                Some(_) => {}
            }
        }
        matched
    }

    pub fn matching_destination_rule(
        &self,
        method: wardline_core::NetMethod,
        scheme: &str,
        host: &str,
        port: u16,
        path: &str,
        grant_id: Option<&str>,
    ) -> Option<&DestinationRule> {
        let most_specific = self.most_specific_destination_rules(scheme, host, port, path);
        let mut best: Option<(&DestinationRule, (bool, bool))> = None;
        for rule in most_specific {
            if !rule.allows_method(method) || !rule.allows_grant(grant_id) {
                continue;
            }
            let tie_break = (
                rule.bind_grant.is_some() && grant_id.is_some(),
                !rule.methods.is_empty(),
            );
            let replace = match best {
                None => true,
                Some((_, best_tb)) => tie_break > best_tb,
            };
            if replace {
                best = Some((rule, tie_break));
            }
        }
        best.map(|(rule, _)| rule)
    }

    pub fn resolve_destination_for_url(&self, raw_url: &str) -> Option<&DestinationAlias> {
        let (scheme, host, port, path) = parse_canonical_destination(raw_url).ok()?;
        let mut wildcard_match: Option<&DestinationAlias> = None;
        for alias in &self.manifest.network.destinations {
            if alias_matches_destination(alias, &scheme, &host, port, &path) {
                if !extract_host_from_spec(&alias.host).starts_with("*.") {
                    return Some(alias);
                }
                if wildcard_match.is_none() {
                    wildcard_match = Some(alias);
                }
            }
        }
        wildcard_match
    }

    pub fn is_trusted_http_source(&self, raw_url: &str) -> bool {
        let Ok((scheme, host, port, path)) = parse_canonical_destination(raw_url) else {
            return false;
        };
        let mut any_matched = false;
        for rule in &self.destination_rules {
            if rule.alias.is_some() && rule.matches(&scheme, &host, port, &path) {
                any_matched = true;
                if !rule.trusted_source {
                    return false;
                }
            }
        }
        any_matched
    }
}

pub(crate) fn extract_host_from_spec(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_scheme = if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &trimmed[8..]
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &trimmed[7..]
    } else {
        trimmed
    };
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if let Some(rest_v6) = authority.strip_prefix('[') {
        rest_v6.split(']').next().unwrap_or(authority)
    } else if let Some((h, port_part)) = authority.rsplit_once(':') {
        if !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            authority
        }
    } else {
        authority
    }
}

fn alias_matches_destination(
    alias: &DestinationAlias,
    scheme: &str,
    host: &str,
    port: u16,
    path: &str,
) -> bool {
    let Ok(rules) = compile_alias_rules(alias) else {
        return false;
    };
    rules.iter().any(|r| r.matches(scheme, host, port, path))
}

fn compile_alias_rules(alias: &DestinationAlias) -> Result<Vec<DestinationRule>, PolicyError> {
    let base = if alias.host.contains("://") {
        alias.host.trim_end_matches('/').to_string()
    } else {
        format!("https://{}", alias.host.trim_end_matches('/'))
    };
    let mut rules = Vec::new();
    let attach = |mut rule: DestinationRule| -> DestinationRule {
        rule.alias = Some(alias.alias.clone());
        rule.methods = alias.methods.clone();
        rule.bind_grant = alias.bind_grant.clone();
        rule.max_bytes_total = alias.max_bytes_total;
        rule.max_requests = alias.max_requests;
        rule.trusted_source = alias.trusted_source;
        rule.allow_confidential_egress = alias.allow_confidential_egress;
        rule
    };
    if alias.paths.is_empty() {
        rules.push(attach(parse_destination_rule(&format!("{base}/**"))?));
    } else {
        for p in &alias.paths {
            let clean_p = if p.starts_with('/') {
                p.clone()
            } else {
                format!("/{p}")
            };
            rules.push(attach(parse_destination_rule(&format!("{base}{clean_p}"))?));
        }
    }
    Ok(rules)
}

fn parse_destination_rule(pat: &str) -> Result<DestinationRule, PolicyError> {
    let (scheme, host, port, raw_path) = parse_canonical_destination(pat)
        .map_err(|e| PolicyError::Validation(format!("allowed_destination '{pat}': {e}")))?;
    let (path_prefix, allow_subpaths) = if let Some(stripped) = raw_path.strip_suffix("/**") {
        (
            if stripped.is_empty() {
                "/".to_string()
            } else {
                stripped.to_string()
            },
            true,
        )
    } else {
        (raw_path, false)
    };
    Ok(DestinationRule {
        scheme,
        host_pattern: host,
        port,
        path_prefix,
        allow_subpaths,
        alias: None,
        methods: Vec::new(),
        bind_grant: None,
        max_bytes_total: None,
        max_requests: None,
        trusted_source: false,
        allow_confidential_egress: false,
    })
}

fn compile_destination_rules(network: &NetworkConfig) -> Result<Vec<DestinationRule>, PolicyError> {
    let mut destination_rules = Vec::with_capacity(network.allowed_destinations.len());
    for pat in &network.allowed_destinations {
        destination_rules.push(parse_destination_rule(pat)?);
    }
    for alias in &network.destinations {
        destination_rules.extend(compile_alias_rules(alias)?);
    }
    Ok(destination_rules)
}
