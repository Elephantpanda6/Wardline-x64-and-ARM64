#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use uuid::Uuid;
use wardline_approval::ApprovalStore;
use wardline_cert::{
    chain_budget_constraints, verify_cert_chain_with_revocations, verify_request_proof, CertProof,
    CrlStore, RevocationList, WardCertChain,
};
use wardline_core::capability::{
    host_matches_pattern, parse_canonical_destination, CapabilityScope,
};
use wardline_core::path::{
    is_host_prefix_match, normalize_host_lexical_path, validate_safe_host_path,
};
use wardline_core::{
    ActionRequest, ConfidentialityLevel, Decision, IntegrityLevel, IsolationLevel, ProvenanceLabel,
    TargetArch,
};
use wardline_egress::BudgetStore;
use wardline_log::{compute_argv_digest_hex, AuditEvent, WalWriter};
use wardline_policy::manifest::WorkspaceMode;
use wardline_policy::{
    AnomalyAction, BehavioralConfig, BehavioralGuard, BehavioralStatus, CompiledPolicy,
    SessionPhase, SessionState,
};
use wardline_sandbox::{engine_identity, probe_capabilities};
use wardline_vault::{expand_secret_scrub_variants, StreamingScrubber, VaultStore};
use zeroize::Zeroizing;

use crate::daemon_egress::{execute_http_fetch_phase2, PreparedHttpFetch};
use crate::daemon_escrow::canonicalize_path_or_ancestor;
use crate::daemon_exec::{execute_run_tool_phase2, PreparedRunTool};
#[cfg(windows)]
use crate::file_broker::canonicalize_existing_path_no_follow;
use crate::file_broker::{broker_read, broker_write_with_host_base, BrokerError};
use crate::pe_och::{ActiveEscrow, OpaqueHandleRegistry, MAX_OPAQUE_TOTAL_BYTES};
use crate::protocol::{
    compute_request_pop_digest, CapabilityLearnPayload, FileReadPayload, FileWritePayload,
    GuardRequest, GuardResponse, HealthPayload, ProvenanceStatusPayload, SubagentListPayload,
    SubagentRevokePayload, SubagentSpawnPayload, MAX_IPC_FRAME_BYTES,
};
use crate::reload::PolicyReloader;
use crate::subagents::{SubagentExecState, SubagentManager, ROOT_AGENT_ID};

const MAX_NON_OPAQUE_FILE_READ_BYTES: usize = 11 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CedarPathOp {
    Read,
    Write,
    Delete,
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) fn canonicalize_if_exists(path: PathBuf) -> Result<PathBuf, String> {
    if path.exists() || path.symlink_metadata().is_ok() {
        #[cfg(windows)]
        {
            canonicalize_existing_path_no_follow(&path).map_err(|e| e.to_string())
        }
        #[cfg(unix)]
        {
            std::fs::canonicalize(&path).map_err(|e| e.to_string())
        }
    } else {
        Ok(path)
    }
}

pub(crate) fn resolve_working_dir(
    base_dir: &Path,
    working_dir: Option<&str>,
    default_working_dir: &str,
) -> Result<PathBuf, String> {
    let raw = match working_dir {
        Some(w) => w,
        None => default_working_dir,
    };
    validate_safe_host_path(raw).map_err(|e| e.to_string())?;
    let p = Path::new(raw);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else if raw == "." {
        base_dir.to_path_buf()
    } else {
        base_dir.join(p)
    };
    canonicalize_if_exists(candidate)
}

fn fixed_system_path_dirs() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        vec![PathBuf::from(sys_root).join("System32")]
    }
    #[cfg(unix)]
    {
        let mut dirs = vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
        if cfg!(target_os = "macos") {
            dirs.push(PathBuf::from("/opt/homebrew/bin"));
        }
        dirs
    }
}

pub(crate) fn resolve_executable_with_origin(
    raw: &str,
    working_dir: &Path,
) -> Result<(PathBuf, bool), String> {
    validate_safe_host_path(raw).map_err(|e| e.to_string())?;
    let p = Path::new(raw);
    if p.is_absolute() {
        return Ok((canonicalize_if_exists(p.to_path_buf())?, false));
    }
    if raw.contains(['\\', '/']) {
        return Ok((canonicalize_if_exists(working_dir.join(p))?, true));
    }
    // Reject CWD binary shadowing of bare command names before searching fixed OS system PATH.
    let local = working_dir.join(p);
    if local.is_file() {
        return Ok((canonicalize_if_exists(local)?, true));
    }
    #[cfg(windows)]
    if p.extension().is_none() {
        let local_exe = working_dir.join(format!("{raw}.exe"));
        if local_exe.is_file() {
            return Ok((canonicalize_if_exists(local_exe)?, true));
        }
    }
    // Bare executable names resolve ONLY against fixed OS system directories
    // (never untrusted user PATH).
    for dir in fixed_system_path_dirs() {
        let direct = dir.join(raw);
        if direct.is_file() {
            return Ok((canonicalize_if_exists(direct)?, false));
        }
        #[cfg(windows)]
        if p.extension().is_none() {
            let with_exe = dir.join(format!("{raw}.exe"));
            if with_exe.is_file() {
                return Ok((canonicalize_if_exists(with_exe)?, false));
            }
        }
    }
    Err(format!(
        "bare executable '{raw}' not found in fixed OS system PATH (CWD & user PATH ignored)"
    ))
}

pub(crate) fn anchor_scope_path(raw: &str, base_dir: &Path) -> Result<String, String> {
    validate_safe_host_path(raw).map_err(|e| e.to_string())?;
    let norm = normalize_host_lexical_path(raw).map_err(|e| e.to_string())?;
    let p = Path::new(&norm);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else if norm == "." {
        base_dir.to_path_buf()
    } else {
        base_dir.join(p)
    };
    let lex = normalize_host_lexical_path(&joined.to_string_lossy()).map_err(|e| e.to_string())?;
    let mut cur = PathBuf::from(&lex);
    let mut tail = Vec::new();
    loop {
        if cur.exists() || cur.symlink_metadata().is_ok() {
            let mut resolved = canonicalize_if_exists(cur)?;
            for seg in tail.into_iter().rev() {
                resolved.push(seg);
            }
            return normalize_host_lexical_path(&resolved.to_string_lossy())
                .map_err(|e| e.to_string());
        }
        let Some(name) = cur.file_name().map(std::ffi::OsStr::to_os_string) else {
            break;
        };
        let Some(parent) = cur.parent().map(Path::to_path_buf) else {
            break;
        };
        if parent == cur {
            break;
        }
        tail.push(name);
        cur = parent;
    }
    Ok(lex)
}

pub(crate) fn cert_exec_scope_allows(
    scopes: &[CapabilityScope],
    raw_executable: &str,
    resolved_norm: &str,
    resolved_from_cwd: bool,
    base_dir: &Path,
    shadow_dir: Option<&Path>,
) -> Result<(), String> {
    let resolved_file = Path::new(resolved_norm)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let base_lex = normalize_host_lexical_path(&base_dir.to_string_lossy()).ok();
    let base_canon = canonicalize_if_exists(base_dir.to_path_buf())
        .ok()
        .and_then(|p| normalize_host_lexical_path(&p.to_string_lossy()).ok());

    let ok = scopes.iter().any(|s| match s {
        CapabilityScope::Exec { binary } => {
            if binary == "*" {
                true
            } else if binary.contains(['\\', '/', ':']) {
                let direct_match = anchor_scope_path(binary, base_dir)
                    .map(|b| b.eq_ignore_ascii_case(resolved_norm))
                    .unwrap_or(false);
                if direct_match {
                    return true;
                }
                if let Some(sdir) = shadow_dir {
                    let p = Path::new(binary);
                    if !p.is_absolute() {
                        if let Ok(sb) = anchor_scope_path(binary, sdir) {
                            if sb.eq_ignore_ascii_case(resolved_norm) {
                                return true;
                            }
                        }
                    } else if let Ok(bin_norm) = normalize_host_lexical_path(binary) {
                        for base in base_lex.iter().chain(base_canon.iter()) {
                            if is_host_prefix_match(&bin_norm, base) {
                                let base_trimmed = base.trim_end_matches(['\\', '/']);
                                let suffix = bin_norm
                                    .get(base_trimmed.len()..)
                                    .unwrap_or("")
                                    .trim_start_matches(['\\', '/']);
                                let remapped = if suffix.is_empty() {
                                    sdir.to_path_buf()
                                } else {
                                    sdir.join(suffix)
                                };
                                if let Ok(remapped_norm) =
                                    normalize_host_lexical_path(&remapped.to_string_lossy())
                                {
                                    if remapped_norm.eq_ignore_ascii_case(resolved_norm) {
                                        return true;
                                    }
                                }
                            }
                        }
                    }
                }
                false
            } else {
                let bare_match = binary.eq_ignore_ascii_case(&resolved_file)
                    || format!("{binary}.exe").eq_ignore_ascii_case(&resolved_file);
                let bare_executable = !raw_executable.contains(['\\', '/', ':']);
                bare_match && bare_executable && !resolved_from_cwd
            }
        }
        _ => false,
    });
    if ok {
        Ok(())
    } else {
        Err(format!("WardCert missing Exec scope for '{resolved_norm}'"))
    }
}

fn cert_net_scope_allows_opaque_target(scopes: &[CapabilityScope], raw_target: &str) -> bool {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains("://") {
        let Ok((_, parsed_host, _, raw_path)) = parse_canonical_destination(trimmed) else {
            return false;
        };
        let target_path = if let Some(stripped) = raw_path.strip_suffix("/**") {
            if stripped.is_empty() {
                "/"
            } else {
                stripped
            }
        } else {
            raw_path.as_str()
        };
        return scopes.iter().any(|s| match s {
            CapabilityScope::Net {
                host_pattern,
                path_prefix,
                ..
            } => {
                let host_ok = parsed_host.eq_ignore_ascii_case(host_pattern)
                    || host_matches_pattern(&parsed_host, host_pattern)
                    || parsed_host.strip_prefix("*.").is_some_and(|sub| {
                        host_pattern.starts_with("*.") && host_matches_pattern(sub, host_pattern)
                    });
                if !host_ok {
                    return false;
                }
                let clean_prefix = path_prefix.trim_end_matches('/');
                path_prefix == "/"
                    || clean_prefix.is_empty()
                    || target_path == clean_prefix
                    || target_path.starts_with(&format!("{clean_prefix}/"))
            }
            _ => false,
        });
    }
    scopes.iter().any(|s| match s {
        CapabilityScope::Net { host_pattern, .. } => {
            trimmed.eq_ignore_ascii_case(host_pattern)
                || host_matches_pattern(trimmed, host_pattern)
        }
        _ => false,
    })
}

#[cfg_attr(not(test), allow(dead_code))]
fn cert_scope_allows(
    scopes: &[CapabilityScope],
    req: &GuardRequest,
    base_dir: &Path,
    default_working_dir: &str,
) -> Result<(), String> {
    cert_scope_allows_with_shadow(scopes, req, base_dir, default_working_dir, None)
}

fn cert_scope_allows_with_shadow(
    scopes: &[CapabilityScope],
    req: &GuardRequest,
    base_dir: &Path,
    default_working_dir: &str,
    active_shadow_dir: Option<&Path>,
) -> Result<(), String> {
    match req {
        GuardRequest::Health
        | GuardRequest::CapabilityLearn
        | GuardRequest::ProvenanceStatus
        | GuardRequest::OpaqueInspect { .. }
        | GuardRequest::EscrowStatus => Ok(()),
        GuardRequest::SubagentSpawn { .. } | GuardRequest::SessionAdvancePhase { .. } => {
            if scopes.is_empty() {
                Err(
                    "WardCert has no capability scopes for session or subagent control operation"
                        .into(),
                )
            } else {
                Ok(())
            }
        }
        GuardRequest::ApprovalDecide { .. }
        | GuardRequest::PolicyReload { .. }
        | GuardRequest::SubagentRevoke { .. }
        | GuardRequest::SubagentList { .. }
        | GuardRequest::ConsoleSnapshot { .. }
        | GuardRequest::CertRevokeList { .. } => {
            if scopes
                .iter()
                .any(|s| matches!(s, CapabilityScope::OperatorAdmin))
            {
                Ok(())
            } else {
                Err(
                    "WardCert lacks required operator:admin scope for operator control operation"
                        .into(),
                )
            }
        }
        GuardRequest::EscrowRollback { .. } => {
            if scopes
                .iter()
                .any(|s| matches!(s, CapabilityScope::OperatorAdmin))
            {
                return Ok(());
            }
            let base_norm = anchor_scope_path(".", base_dir)?;
            let ok = scopes.iter().any(|s| match s {
                CapabilityScope::FsWrite { root } => anchor_scope_path(root, base_dir)
                    .map(|r| {
                        is_host_prefix_match(&r, &base_norm) || is_host_prefix_match(&base_norm, &r)
                    })
                    .unwrap_or(false),
                _ => false,
            });
            if ok {
                Ok(())
            } else {
                Err(format!(
                    "WardCert missing operator:admin or FsWrite scope covering workspace '{base_norm}' for EscrowRollback"
                ))
            }
        }
        GuardRequest::Scoped {
            agent_id: _,
            request,
        } => {
            if is_disallowed_scoped_inner(request) {
                return Err(
                    "nested Scoped, Authenticated, or operator-control requests are not allowed inside Scoped"
                        .into(),
                );
            }
            cert_scope_allows_with_shadow(
                scopes,
                request,
                base_dir,
                default_working_dir,
                active_shadow_dir,
            )
        }
        GuardRequest::Authenticated { .. } => {
            Err("nested Authenticated request wrapper is not allowed".into())
        }
        GuardRequest::OpaqueMint {
            allowed_hosts,
            allow_fs_write,
            ..
        } => {
            if allowed_hosts.is_empty() && !*allow_fs_write && scopes.is_empty() {
                return Err("WardCert has no scopes for OpaqueMint".into());
            }
            for host in allowed_hosts {
                if !cert_net_scope_allows_opaque_target(scopes, host) {
                    return Err(format!(
                        "WardCert missing Net scope for opaque host '{host}'"
                    ));
                }
            }
            if *allow_fs_write {
                let ok = scopes
                    .iter()
                    .any(|s| matches!(s, CapabilityScope::FsWrite { .. }));
                if !ok {
                    return Err("WardCert missing FsWrite scope for OpaqueMint".into());
                }
            }
            Ok(())
        }
        GuardRequest::EscrowBegin { .. } => {
            let base_norm = anchor_scope_path(".", base_dir)?;
            let ok = scopes.iter().any(|s| match s {
                CapabilityScope::FsWrite { root } => anchor_scope_path(root, base_dir)
                    .map(|r| {
                        is_host_prefix_match(&r, &base_norm) || is_host_prefix_match(&base_norm, &r)
                    })
                    .unwrap_or(false),
                _ => false,
            });
            if ok {
                Ok(())
            } else {
                Err(format!(
                    "WardCert missing FsWrite scope covering workspace '{base_norm}'"
                ))
            }
        }
        GuardRequest::EscrowCommit { .. } => {
            if scopes
                .iter()
                .any(|s| matches!(s, CapabilityScope::OperatorAdmin))
            {
                return Ok(());
            }
            let base_norm = anchor_scope_path(".", base_dir)?;
            let ok = scopes.iter().any(|s| match s {
                CapabilityScope::FsWrite { root } | CapabilityScope::FsDelete { root } => {
                    anchor_scope_path(root, base_dir)
                        .map(|r| {
                            is_host_prefix_match(&r, &base_norm)
                                || is_host_prefix_match(&base_norm, &r)
                        })
                        .unwrap_or(false)
                }
                _ => false,
            });
            if ok {
                Ok(())
            } else {
                Err(format!(
                    "WardCert missing FsWrite/FsDelete scope covering workspace '{base_norm}'"
                ))
            }
        }
        GuardRequest::BrokerFileRead {
            path,
            as_opaque_handle,
            allowed_hosts,
            allow_fs_write,
            ..
        } => {
            let anchored = anchor_scope_path(path, base_dir)?;
            let ok = scopes.iter().any(|s| match s {
                CapabilityScope::FsRead { root } | CapabilityScope::FsWrite { root } => {
                    anchor_scope_path(root, base_dir)
                        .map(|r| is_host_prefix_match(&anchored, &r))
                        .unwrap_or(false)
                }
                _ => false,
            });
            if !ok {
                return Err(format!("WardCert missing FsRead scope for '{anchored}'"));
            }
            if *as_opaque_handle {
                for host in allowed_hosts {
                    if !cert_net_scope_allows_opaque_target(scopes, host) {
                        return Err(format!(
                            "WardCert missing Net scope for opaque read host '{host}'"
                        ));
                    }
                }
                if allow_fs_write.unwrap_or(true) {
                    let write_ok = scopes
                        .iter()
                        .any(|s| matches!(s, CapabilityScope::FsWrite { .. }));
                    if !write_ok {
                        return Err(
                            "WardCert missing FsWrite scope for opaque BrokerFileRead (allow_fs_write=true)"
                                .into(),
                        );
                    }
                }
            }
            Ok(())
        }
        GuardRequest::BrokerFileWrite { path, .. } => {
            let anchored = anchor_scope_path(path, base_dir)?;
            let ok = scopes.iter().any(|s| match s {
                CapabilityScope::FsWrite { root } => anchor_scope_path(root, base_dir)
                    .map(|r| is_host_prefix_match(&anchored, &r))
                    .unwrap_or(false),
                _ => false,
            });
            if ok {
                Ok(())
            } else {
                Err(format!("WardCert missing FsWrite scope for '{anchored}'"))
            }
        }
        GuardRequest::RunTool {
            executable,
            working_dir,
            ..
        } => {
            let eff_base = active_shadow_dir.unwrap_or(base_dir);
            let remapped_wd: Option<String> = match (working_dir.as_deref(), active_shadow_dir) {
                (Some(wd), Some(sdir)) if Path::new(wd).is_absolute() => {
                    let mut remapped = wd.to_string();
                    if let Ok(wd_norm) = normalize_host_lexical_path(wd) {
                        let base_lex =
                            normalize_host_lexical_path(&base_dir.to_string_lossy()).ok();
                        let base_canon = canonicalize_if_exists(base_dir.to_path_buf())
                            .ok()
                            .and_then(|p| normalize_host_lexical_path(&p.to_string_lossy()).ok());
                        for base in base_lex.iter().chain(base_canon.iter()) {
                            if is_host_prefix_match(&wd_norm, base) {
                                let base_trimmed = base.trim_end_matches(['\\', '/']);
                                let suffix = wd_norm
                                    .get(base_trimmed.len()..)
                                    .unwrap_or("")
                                    .trim_start_matches(['\\', '/']);
                                let joined = if suffix.is_empty() {
                                    sdir.to_path_buf()
                                } else {
                                    sdir.join(suffix)
                                };
                                remapped = normalize_host_lexical_path(&joined.to_string_lossy())
                                    .unwrap_or_else(|_| joined.to_string_lossy().into_owned());
                                break;
                            }
                        }
                    }
                    Some(remapped)
                }
                (Some(wd), _) => Some(wd.to_string()),
                (None, _) => None,
            };
            let cwd = resolve_working_dir(eff_base, remapped_wd.as_deref(), default_working_dir)?;
            let (resolved_exe, resolved_from_cwd) =
                resolve_executable_with_origin(executable, &cwd)?;
            let resolved_norm = normalize_host_lexical_path(&resolved_exe.to_string_lossy())
                .map_err(|e| e.to_string())?;
            cert_exec_scope_allows(
                scopes,
                executable,
                &resolved_norm,
                resolved_from_cwd,
                base_dir,
                active_shadow_dir,
            )
        }
        GuardRequest::HttpFetch {
            method,
            url,
            grant_id,
            ..
        } => {
            let (_, host, _, path) = parse_canonical_destination(url).map_err(|e| e.to_string())?;
            let net_ok = scopes.iter().any(|s| match s {
                CapabilityScope::Net {
                    host_pattern,
                    path_prefix,
                    methods,
                } => {
                    let method_ok = methods.is_empty() || methods.contains(method);
                    method_ok
                        && host_matches_pattern(&host, host_pattern)
                        && (path_prefix == "/"
                            || path == path_prefix.trim_end_matches('/')
                            || path.starts_with(&format!("{}/", path_prefix.trim_end_matches('/'))))
                }
                _ => false,
            });
            if !net_ok {
                return Err(format!(
                    "WardCert missing Net scope for '{method:?} {host}{path}'"
                ));
            }
            if let Some(gid) = grant_id {
                let grant_ok = scopes.iter().any(|s| match s {
                    CapabilityScope::VaultGrant { grant_id: g } => g == gid,
                    _ => false,
                });
                if !grant_ok {
                    return Err(format!("WardCert missing VaultGrant scope for '{gid}'"));
                }
            }
            Ok(())
        }
    }
}

fn is_disallowed_scoped_inner(req: &GuardRequest) -> bool {
    matches!(
        req,
        GuardRequest::Scoped { .. }
            | GuardRequest::Authenticated { .. }
            | GuardRequest::PolicyReload { .. }
            | GuardRequest::ApprovalDecide { .. }
            | GuardRequest::SubagentRevoke { .. }
            | GuardRequest::ConsoleSnapshot { .. }
            | GuardRequest::CertRevokeList { .. }
            | GuardRequest::SubagentList { .. }
    )
}

fn extract_cert_chain(req: &GuardRequest) -> Option<&WardCertChain> {
    match req {
        GuardRequest::BrokerFileRead { cert_chain, .. }
        | GuardRequest::BrokerFileWrite { cert_chain, .. }
        | GuardRequest::RunTool { cert_chain, .. }
        | GuardRequest::HttpFetch { cert_chain, .. }
        | GuardRequest::OpaqueMint { cert_chain, .. }
        | GuardRequest::EscrowBegin { cert_chain, .. }
        | GuardRequest::EscrowCommit { cert_chain, .. }
        | GuardRequest::EscrowRollback { cert_chain }
        | GuardRequest::SessionAdvancePhase { cert_chain, .. }
        | GuardRequest::PolicyReload { cert_chain }
        | GuardRequest::ConsoleSnapshot { cert_chain }
        | GuardRequest::ApprovalDecide { cert_chain, .. }
        | GuardRequest::CertRevokeList { cert_chain }
        | GuardRequest::SubagentSpawn { cert_chain, .. }
        | GuardRequest::SubagentList { cert_chain }
        | GuardRequest::SubagentRevoke { cert_chain, .. } => cert_chain.as_ref(),
        GuardRequest::Scoped { request, .. } => {
            if is_disallowed_scoped_inner(request) {
                None
            } else {
                extract_cert_chain(request)
            }
        }
        GuardRequest::Health
        | GuardRequest::CapabilityLearn
        | GuardRequest::ProvenanceStatus
        | GuardRequest::OpaqueInspect { .. }
        | GuardRequest::EscrowStatus
        | GuardRequest::Authenticated { .. } => None,
    }
}

fn request_supports_cert(req: &GuardRequest) -> bool {
    match req {
        GuardRequest::BrokerFileRead { .. }
        | GuardRequest::BrokerFileWrite { .. }
        | GuardRequest::RunTool { .. }
        | GuardRequest::HttpFetch { .. }
        | GuardRequest::OpaqueMint { .. }
        | GuardRequest::EscrowBegin { .. }
        | GuardRequest::EscrowCommit { .. }
        | GuardRequest::EscrowRollback { .. }
        | GuardRequest::SessionAdvancePhase { .. }
        | GuardRequest::PolicyReload { .. }
        | GuardRequest::ConsoleSnapshot { .. }
        | GuardRequest::ApprovalDecide { .. }
        | GuardRequest::CertRevokeList { .. }
        | GuardRequest::SubagentSpawn { .. }
        | GuardRequest::SubagentList { .. }
        | GuardRequest::SubagentRevoke { .. } => true,
        GuardRequest::Scoped { request, .. } => {
            !is_disallowed_scoped_inner(request) && request_supports_cert(request)
        }
        GuardRequest::Health
        | GuardRequest::CapabilityLearn
        | GuardRequest::ProvenanceStatus
        | GuardRequest::OpaqueInspect { .. }
        | GuardRequest::EscrowStatus
        | GuardRequest::Authenticated { .. } => false,
    }
}

fn is_behavioral_gated_request(req: &GuardRequest) -> bool {
    matches!(
        req,
        GuardRequest::RunTool { .. }
            | GuardRequest::HttpFetch { .. }
            | GuardRequest::BrokerFileRead { .. }
            | GuardRequest::BrokerFileWrite { .. }
            | GuardRequest::OpaqueMint { .. }
            | GuardRequest::OpaqueInspect { .. }
            | GuardRequest::EscrowBegin { .. }
            | GuardRequest::EscrowCommit { .. }
            | GuardRequest::EscrowRollback { .. }
            | GuardRequest::SessionAdvancePhase { .. }
            | GuardRequest::SubagentSpawn { .. }
            | GuardRequest::Scoped { .. }
    )
}

fn is_operator_control_request(req: &GuardRequest) -> bool {
    matches!(
        req,
        GuardRequest::Health
            | GuardRequest::CapabilityLearn
            | GuardRequest::ProvenanceStatus
            | GuardRequest::EscrowStatus
            | GuardRequest::PolicyReload { .. }
            | GuardRequest::ConsoleSnapshot { .. }
            | GuardRequest::ApprovalDecide { .. }
            | GuardRequest::CertRevokeList { .. }
            | GuardRequest::SubagentList { .. }
            | GuardRequest::SubagentRevoke { .. }
    )
}

fn normalize_denied_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn action_key_and_host(req: &GuardRequest) -> (String, Option<String>) {
    match req {
        GuardRequest::RunTool { executable, .. } => {
            let norm_exe = executable.trim().to_ascii_lowercase();
            (format!("exec:{norm_exe}"), None)
        }
        GuardRequest::HttpFetch { method, url, .. } => {
            if let Ok((scheme, host, port, path)) = parse_canonical_destination(url) {
                let norm_host = normalize_denied_host(&host);
                let norm_path = path.to_ascii_lowercase();
                let host_opt = (!norm_host.is_empty()).then_some(norm_host.clone());
                (
                    format!("net:{method:?}:{scheme}://{norm_host}:{port}{norm_path}"),
                    host_opt,
                )
            } else if let Ok(u) = url::Url::parse(url.trim()) {
                let scheme = u.scheme().to_ascii_lowercase();
                let norm_host = u.host_str().map(normalize_denied_host).unwrap_or_default();
                let port = u.port_or_known_default().unwrap_or(0);
                let mut collapsed_path = String::with_capacity(u.path().len().max(1));
                let mut prev_slash = false;
                for ch in u.path().chars() {
                    let is_slash = ch == '/';
                    if is_slash && prev_slash {
                        continue;
                    }
                    collapsed_path.push(ch.to_ascii_lowercase());
                    prev_slash = is_slash;
                }
                if collapsed_path.is_empty() {
                    collapsed_path.push('/');
                }
                let host_opt = (!norm_host.is_empty()).then_some(norm_host.clone());
                (
                    format!("net:{method:?}:{scheme}://{norm_host}:{port}{collapsed_path}"),
                    host_opt,
                )
            } else {
                let stripped = url
                    .trim()
                    .split(['?', '#'])
                    .next()
                    .unwrap_or(url.trim())
                    .to_ascii_lowercase();
                (format!("net:{method:?}:{stripped}"), None)
            }
        }
        GuardRequest::BrokerFileRead { path, .. } => {
            let norm = normalize_host_lexical_path(path.trim())
                .unwrap_or_else(|_| path.trim().to_string())
                .to_ascii_lowercase();
            (format!("fs_read:{norm}"), None)
        }
        GuardRequest::BrokerFileWrite { path, .. } => {
            let norm = normalize_host_lexical_path(path.trim())
                .unwrap_or_else(|_| path.trim().to_string())
                .to_ascii_lowercase();
            (format!("fs_write:{norm}"), None)
        }
        GuardRequest::OpaqueMint { .. } => ("opaque_mint".into(), None),
        GuardRequest::OpaqueInspect { handle } => (format!("opaque_inspect:{handle}"), None),
        GuardRequest::EscrowBegin { .. } => ("escrow_begin".into(), None),
        GuardRequest::EscrowCommit { .. } => ("escrow_commit".into(), None),
        GuardRequest::EscrowRollback { .. } => ("escrow_rollback".into(), None),
        GuardRequest::SessionAdvancePhase { .. } => ("session_advance_phase".into(), None),
        GuardRequest::SubagentSpawn { label, .. } => (
            format!("subagent_spawn:{}", label.trim().to_ascii_lowercase()),
            None,
        ),
        GuardRequest::SubagentRevoke { agent_id, .. } => {
            (format!("subagent_revoke:{agent_id}"), None)
        }
        GuardRequest::Scoped { request, .. } => {
            if is_disallowed_scoped_inner(request) {
                ("scoped:disallowed".into(), None)
            } else {
                action_key_and_host(request)
            }
        }
        _ => ("control".into(), None),
    }
}

fn request_approval_ticket_slot(req: &mut GuardRequest) -> Option<&mut Option<Uuid>> {
    match req {
        GuardRequest::RunTool {
            approval_ticket_id, ..
        }
        | GuardRequest::HttpFetch {
            approval_ticket_id, ..
        }
        | GuardRequest::BrokerFileWrite {
            approval_ticket_id, ..
        }
        | GuardRequest::EscrowCommit {
            approval_ticket_id, ..
        } => Some(approval_ticket_id),
        GuardRequest::Scoped { request, .. } => {
            if is_disallowed_scoped_inner(request) {
                None
            } else {
                request_approval_ticket_slot(request)
            }
        }
        _ => None,
    }
}

fn strip_ticket_and_cert_for_anomaly_digest(req: &mut GuardRequest) {
    match req {
        GuardRequest::RunTool {
            cert_chain,
            approval_ticket_id,
            ..
        }
        | GuardRequest::HttpFetch {
            cert_chain,
            approval_ticket_id,
            ..
        }
        | GuardRequest::BrokerFileWrite {
            cert_chain,
            approval_ticket_id,
            ..
        }
        | GuardRequest::EscrowCommit {
            cert_chain,
            approval_ticket_id,
        } => {
            *cert_chain = None;
            *approval_ticket_id = None;
        }
        GuardRequest::BrokerFileRead { cert_chain, .. }
        | GuardRequest::OpaqueMint { cert_chain, .. }
        | GuardRequest::EscrowBegin { cert_chain, .. }
        | GuardRequest::EscrowRollback { cert_chain }
        | GuardRequest::SessionAdvancePhase { cert_chain, .. }
        | GuardRequest::PolicyReload { cert_chain }
        | GuardRequest::ConsoleSnapshot { cert_chain }
        | GuardRequest::ApprovalDecide { cert_chain, .. }
        | GuardRequest::CertRevokeList { cert_chain }
        | GuardRequest::SubagentSpawn { cert_chain, .. }
        | GuardRequest::SubagentList { cert_chain }
        | GuardRequest::SubagentRevoke { cert_chain, .. } => {
            *cert_chain = None;
        }
        GuardRequest::Scoped { request, .. } | GuardRequest::Authenticated { request, .. } => {
            strip_ticket_and_cert_for_anomaly_digest(request);
        }
        GuardRequest::Health
        | GuardRequest::CapabilityLearn
        | GuardRequest::ProvenanceStatus
        | GuardRequest::OpaqueInspect { .. }
        | GuardRequest::EscrowStatus => {}
    }
}

enum BehavioralGateOutcome {
    Allow {
        pending_clear_on_approval: Option<([u8; 32], u64)>,
    },
    Block(GuardResponse),
}

const ANOMALY_ESCALATION_DIGEST_DOMAIN: &[u8] = b"wardline.anomaly.escalate.v1\0";
const MAX_CLEARED_ANOMALY_DIGESTS: usize = 256;

pub(crate) struct RequestPostamble {
    pub(crate) action_key: String,
    pub(crate) denied_host: Option<String>,
    pub(crate) operator_control: bool,
    pub(crate) cert_required: bool,
    pub(crate) verified_cert: Option<VerifiedCertInfo>,
    pub(crate) pending_clear_on_approval: Option<([u8; 32], u64)>,
}

#[derive(Debug, Clone)]
pub(crate) struct InFlightLease {
    pub(crate) scoped_agent_id: Option<String>,
    pub(crate) escrow_tx_id: Option<String>,
    pub(crate) counted_host_exec: bool,
    pub(crate) counted_setup_op: bool,
}

pub(crate) enum InnerStep {
    Complete(GuardResponse, Box<RequestPostamble>),
    ExecuteRunTool(Box<PreparedRunTool>),
    ExecuteHttpFetch(Box<PreparedHttpFetch>),
}

pub(crate) enum RequestStep {
    Complete(GuardResponse),
    ExecuteRunTool(Box<PreparedRunTool>),
    ExecuteHttpFetch(Box<PreparedHttpFetch>),
}

pub(crate) trait GuardEngineSlot {
    fn as_engine_mut(&mut self) -> &mut GuardEngine;
}

impl GuardEngineSlot for GuardEngine {
    fn as_engine_mut(&mut self) -> &mut GuardEngine {
        self
    }
}

impl GuardEngineSlot for &mut GuardEngine {
    fn as_engine_mut(&mut self) -> &mut GuardEngine {
        self
    }
}

struct InFlightReleaseGuard<'a, S: GuardEngineSlot> {
    engine: &'a Mutex<S>,
    lease: Option<InFlightLease>,
}

impl<'a, S: GuardEngineSlot> InFlightReleaseGuard<'a, S> {
    fn new(engine: &'a Mutex<S>, lease: InFlightLease) -> Self {
        Self {
            engine,
            lease: Some(lease),
        }
    }

    fn disarm(&mut self) {
        self.lease = None;
    }
}

impl<S: GuardEngineSlot> Drop for InFlightReleaseGuard<'_, S> {
    fn drop(&mut self) {
        let Some(lease) = self.lease.take() else {
            return;
        };
        if let Ok(mut guard) = self.engine.lock() {
            guard.as_engine_mut().release_in_flight_lease(&lease);
        }
    }
}

struct SyncLeaseGuard<'a> {
    engine: &'a mut GuardEngine,
    lease: Option<InFlightLease>,
}

impl Drop for SyncLeaseGuard<'_> {
    fn drop(&mut self) {
        if let Some(lease) = self.lease.take() {
            self.engine.release_in_flight_lease(&lease);
        }
    }
}

pub(crate) fn handle_request_mutex<S: GuardEngineSlot>(
    engine: &Mutex<S>,
    req: GuardRequest,
) -> GuardResponse {
    let step = {
        let mut guard = match engine.lock() {
            Ok(g) => g,
            Err(_) => {
                return GuardResponse::Error {
                    code: "internal_lock_poisoned".into(),
                    message: "guard engine mutex is poisoned (fail-closed)".into(),
                };
            }
        };
        guard.as_engine_mut().begin_request(req)
    };

    match step {
        RequestStep::Complete(resp) => resp,
        RequestStep::ExecuteRunTool(mut prepared) => {
            let mut lease_guard = InFlightReleaseGuard::new(engine, prepared.lease.clone());
            let outcome = execute_run_tool_phase2(&mut prepared);
            let mut guard = match engine.lock() {
                Ok(g) => g,
                Err(_) => {
                    lease_guard.disarm();
                    return GuardResponse::Error {
                        code: "internal_lock_poisoned".into(),
                        message: "guard engine mutex is poisoned (fail-closed)".into(),
                    };
                }
            };
            lease_guard.disarm();
            guard.as_engine_mut().finish_run_tool(prepared, outcome)
        }
        RequestStep::ExecuteHttpFetch(mut prepared) => {
            let mut lease_guard = InFlightReleaseGuard::new(engine, prepared.lease.clone());
            let outcome = execute_http_fetch_phase2(&mut prepared);
            let mut guard = match engine.lock() {
                Ok(g) => g,
                Err(_) => {
                    lease_guard.disarm();
                    return GuardResponse::Error {
                        code: "internal_lock_poisoned".into(),
                        message: "guard engine mutex is poisoned (fail-closed)".into(),
                    };
                }
            };
            lease_guard.disarm();
            guard.as_engine_mut().finish_http_fetch(prepared, outcome)
        }
    }
}

/// Dispatches a [`GuardRequest`] against a shared `Mutex<GuardEngine>` using the
/// split-phase locking pipeline (short locked Phase 1, unlocked Phase 2 I/O, short locked Phase 3).
/// Fails closed with `internal_lock_poisoned` if the engine mutex is poisoned.
pub fn handle_request_shared(engine: &Mutex<GuardEngine>, req: GuardRequest) -> GuardResponse {
    handle_request_mutex(engine, req)
}

pub(crate) struct ScopedStateGuard<'a> {
    pub(crate) engine: &'a mut GuardEngine,
    agent_id: String,
    saved_session_state: Option<SessionState>,
    saved_provenance: Option<ProvenanceLabel>,
    saved_opaque_registry: Option<OpaqueHandleRegistry>,
    saved_active_escrow: Option<ActiveEscrow>,
    saved_in_flight_setup_ops: usize,
    prev_escrow_disallowed: bool,
    prev_saved_root_opaque_bytes: usize,
    prev_root_escrow_active_in_scope: bool,
    prev_active_scoped_agent_id: Option<String>,
}

impl<'a> ScopedStateGuard<'a> {
    pub(crate) fn enter(
        engine: &'a mut GuardEngine,
        agent_id: String,
        sub_state: SubagentExecState,
        isolated_escrow: bool,
    ) -> Self {
        let saved_session_state = engine.cfg.session_state.take();
        engine.cfg.session_state = Some(sub_state.session_state);
        let saved_provenance = Some(std::mem::replace(
            &mut engine.provenance,
            sub_state.provenance,
        ));
        let saved_opaque_registry = Some(std::mem::replace(
            &mut engine.opaque_registry,
            sub_state.opaque_registry,
        ));
        let saved_active_escrow =
            std::mem::replace(&mut engine.active_escrow, sub_state.active_escrow);
        let saved_in_flight_setup_ops = std::mem::replace(
            &mut engine.in_flight_setup_ops,
            sub_state.in_flight_setup_ops,
        );
        let prev_escrow_disallowed = engine.escrow_disallowed_in_scope;
        let prev_saved_root_opaque_bytes = engine.saved_root_opaque_bytes;
        let prev_root_escrow_active_in_scope = engine.root_escrow_active_in_scope;
        let prev_active_scoped_agent_id = engine.active_scoped_agent_id.replace(agent_id.clone());
        engine.escrow_disallowed_in_scope = !isolated_escrow;
        engine.saved_root_opaque_bytes = saved_opaque_registry
            .as_ref()
            .map_or(0, OpaqueHandleRegistry::total_bytes);
        engine.root_escrow_active_in_scope = saved_active_escrow.is_some();
        Self {
            engine,
            agent_id,
            saved_session_state,
            saved_provenance,
            saved_opaque_registry,
            saved_active_escrow,
            saved_in_flight_setup_ops,
            prev_escrow_disallowed,
            prev_saved_root_opaque_bytes,
            prev_root_escrow_active_in_scope,
            prev_active_scoped_agent_id,
        }
    }
}

impl Drop for ScopedStateGuard<'_> {
    fn drop(&mut self) {
        self.engine.escrow_disallowed_in_scope = self.prev_escrow_disallowed;
        self.engine.saved_root_opaque_bytes = self.prev_saved_root_opaque_bytes;
        self.engine.root_escrow_active_in_scope = self.prev_root_escrow_active_in_scope;
        self.engine.active_scoped_agent_id = self.prev_active_scoped_agent_id.take();
        let sub_in_flight_setup_ops = std::mem::replace(
            &mut self.engine.in_flight_setup_ops,
            self.saved_in_flight_setup_ops,
        );
        let sub_active_escrow = std::mem::replace(
            &mut self.engine.active_escrow,
            self.saved_active_escrow.take(),
        );
        let sub_opaque_registry = match self.saved_opaque_registry.take() {
            Some(root_reg) => std::mem::replace(&mut self.engine.opaque_registry, root_reg),
            None => return,
        };
        let sub_provenance = match self.saved_provenance.take() {
            Some(root_prov) => std::mem::replace(&mut self.engine.provenance, root_prov),
            None => return,
        };
        let sub_session_state = self
            .engine
            .cfg
            .session_state
            .take()
            .unwrap_or_else(|| SessionState::new(SessionPhase::Run));
        self.engine.cfg.session_state = self.saved_session_state.take();
        self.engine.subagents.restore_exec_state(
            &self.agent_id,
            SubagentExecState {
                session_state: sub_session_state,
                provenance: sub_provenance,
                opaque_registry: sub_opaque_registry,
                active_escrow: sub_active_escrow,
                in_flight_setup_ops: sub_in_flight_setup_ops,
            },
        );
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedCertInfo {
    pub leaf_cert_id: Uuid,
    pub subject: String,
    pub holder_pubkey: [u8; 32],
    pub effective_budget_bytes: Option<u64>,
    pub lineage_budgets: Vec<(Uuid, u64)>,
    pub scopes: Vec<CapabilityScope>,
    pub is_operator_admin: bool,
}

const MAX_POP_NONCES_PER_CERT: usize = 2_048;
const MAX_POP_CERTS: usize = 256;
const POP_MAX_SKEW_SECS: u64 = 60;
const POP_REPLAY_WINDOW_SECS: u64 = 120;

pub struct GuardRuntimeConfig {
    pub policy: CompiledPolicy,
    pub base_dir: PathBuf,
    pub vault: Option<VaultStore>,
    pub approvals: Option<ApprovalStore>,
    pub crl: Option<CrlStore>,
    pub revocation_list: Option<RevocationList>,
    pub budgets: Option<BudgetStore>,
    pub session_state: Option<SessionState>,
    pub wal: Option<WalWriter>,
    pub cert_root_pubkey: Option<[u8; 32]>,
    pub require_cert: bool,
}

pub struct GuardEngine {
    pub(crate) cfg: GuardRuntimeConfig,
    pub(crate) vault: Option<Arc<VaultStore>>,
    pub(crate) budgets: Option<Arc<BudgetStore>>,
    pub(crate) approvals: Option<Arc<ApprovalStore>>,
    pub(crate) crl: Option<Arc<CrlStore>>,
    pub(crate) wal: Option<Arc<WalWriter>>,
    pub(crate) workspace_rwlock: Arc<RwLock<()>>,
    pub(crate) session_id: String,
    pub(crate) session_counter: AtomicU64,
    pub(crate) provenance: ProvenanceLabel,
    pub(crate) opaque_registry: OpaqueHandleRegistry,
    pub(crate) active_escrow: Option<ActiveEscrow>,
    pub(crate) deferred_rollback_escrows: HashMap<String, ActiveEscrow>,
    pub(crate) in_flight_host_execs: usize,
    pub(crate) in_flight_setup_ops: usize,
    pub(crate) active_scoped_agent_id: Option<String>,
    pub(crate) reloader: Option<PolicyReloader>,
    pub(crate) deny_all_lockdown: bool,
    pub(crate) cedar: Option<wardline_policy::CedarEvaluator>,
    pub(crate) require_holder_pop: bool,
    pub(crate) allow_unauthenticated_ipc_approval_decide: bool,
    pub(crate) seen_pop_nonces: HashMap<Uuid, HashMap<[u8; 16], u64>>,
    pub(crate) subagents: SubagentManager,
    pub(crate) behavioral_guard: Option<BehavioralGuard>,
    pub(crate) cleared_anomaly_digests: HashMap<[u8; 32], u64>,
    pub(crate) redact_unregistered_secrets: bool,
    pub(crate) escrow_disallowed_in_scope: bool,
    pub(crate) saved_root_opaque_bytes: usize,
    pub(crate) root_escrow_active_in_scope: bool,
}

const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<GuardEngine>();
};

impl Drop for GuardEngine {
    fn drop(&mut self) {
        let subagent_rollbacks = self.subagents.rollback_all_escrows();
        for (agent_id, tx_id) in subagent_rollbacks {
            self.log_event(AuditEvent::EscrowRolledBack {
                session_id: self.session_id.clone(),
                tx_id,
                reason: format!("guard engine dropped before subagent '{agent_id}' escrow commit"),
            });
        }
        let deferred_escrows: Vec<(String, ActiveEscrow)> =
            self.deferred_rollback_escrows.drain().collect();
        for (tx_id, escrow) in deferred_escrows {
            let _ = escrow.shadow.rollback();
            self.log_event(AuditEvent::EscrowRolledBack {
                session_id: self.session_id.clone(),
                tx_id,
                reason: "guard engine dropped before deferred subagent escrow rollback".into(),
            });
        }
        if let Some(escrow) = self.active_escrow.take() {
            let tx_id = escrow.tx_id.clone();
            let _ = escrow.shadow.rollback();
            self.log_event(AuditEvent::EscrowRolledBack {
                session_id: self.session_id.clone(),
                tx_id,
                reason: "guard engine dropped before commit".into(),
            });
        }
        self.log_event(AuditEvent::Checkpoint);
    }
}

impl GuardEngine {
    pub fn new(mut cfg: GuardRuntimeConfig) -> Self {
        let vault = cfg.vault.take().map(Arc::new);
        let budgets = cfg.budgets.take().map(Arc::new);
        let approvals = cfg.approvals.take().map(Arc::new);
        let crl = cfg.crl.take().map(Arc::new);
        let wal = cfg.wal.take().map(Arc::new);
        let session_id = Uuid::new_v4().to_string();
        let engine = Self {
            cfg,
            vault,
            budgets,
            approvals,
            crl,
            wal,
            workspace_rwlock: Arc::new(RwLock::new(())),
            session_id: session_id.clone(),
            session_counter: AtomicU64::new(0),
            provenance: ProvenanceLabel::new_trusted(),
            opaque_registry: OpaqueHandleRegistry::new(),
            active_escrow: None,
            deferred_rollback_escrows: HashMap::new(),
            in_flight_host_execs: 0,
            in_flight_setup_ops: 0,
            active_scoped_agent_id: None,
            reloader: None,
            deny_all_lockdown: false,
            cedar: None,
            require_holder_pop: false,
            allow_unauthenticated_ipc_approval_decide: false,
            seen_pop_nonces: HashMap::new(),
            subagents: SubagentManager::new(),
            behavioral_guard: None,
            cleared_anomaly_digests: HashMap::new(),
            redact_unregistered_secrets: true,
            escrow_disallowed_in_scope: false,
            saved_root_opaque_bytes: 0,
            root_escrow_active_in_scope: false,
        };
        let (arch, _) = engine_identity();
        engine.log_event(AuditEvent::SessionStarted {
            session_id,
            policy_name: engine.cfg.policy.manifest.name.clone(),
            distro: arch.distro_tag().to_string(),
        });
        engine
    }

    pub fn with_reloader(mut self, reloader: PolicyReloader) -> Self {
        self.reloader = Some(reloader);
        self
    }

    pub fn with_cedar(mut self, cedar: wardline_policy::CedarEvaluator) -> Self {
        self.cedar = Some(cedar);
        self
    }

    pub fn with_require_holder_pop(mut self, require: bool) -> Self {
        self.require_holder_pop = require;
        self
    }

    /// Arms the sliding-window behavioral anomaly circuit breaker on this guard engine.
    pub fn with_behavioral_config(mut self, config: BehavioralConfig) -> Self {
        self.behavioral_guard = Some(BehavioralGuard::new(config));
        self
    }

    /// Configures whether unregistered high-precision secret patterns (AWS keys, GitHub/Stripe
    /// tokens, JWTs, PEM keys, etc.) are scrubbed in addition to registered vault secrets.
    /// Defaults to `true`.
    pub fn with_redact_unregistered_secrets(mut self, enabled: bool) -> Self {
        self.redact_unregistered_secrets = enabled;
        self
    }

    /// Returns the live behavioral anomaly circuit breaker status if armed.
    pub fn behavioral_status(&mut self) -> Option<BehavioralStatus> {
        let now = unix_now_secs();
        self.behavioral_guard.as_mut().map(|bg| bg.check_state(now))
    }

    /// Explicitly resets a tripped behavioral circuit breaker (operator recovery control).
    pub fn reset_behavioral_guard(&mut self) {
        if let Some(ref mut bg) = self.behavioral_guard {
            bg.reset();
        }
        self.cleared_anomaly_digests.clear();
    }

    /// Explicitly opt-in to allowing unauthenticated IPC `ApprovalDecide` requests when no
    /// `WardCert` root authority is armed (strictly for isolated dev/test harnesses; defaults
    /// to `false` fail-closed and still denies `approve=true` while session provenance is tainted).
    pub fn with_allow_unauthenticated_ipc_approval_decide(mut self, allow: bool) -> Self {
        self.allow_unauthenticated_ipc_approval_decide = allow;
        self
    }

    pub(crate) fn aggregate_opaque_bytes(&self) -> usize {
        self.opaque_registry
            .total_bytes()
            .saturating_add(self.saved_root_opaque_bytes)
            .saturating_add(self.subagents.total_opaque_bytes())
    }

    pub(crate) fn total_active_escrow_count(&self) -> usize {
        usize::from(self.active_escrow.is_some())
            .saturating_add(usize::from(self.root_escrow_active_in_scope))
            .saturating_add(self.subagents.active_escrow_count())
            .saturating_add(self.deferred_rollback_escrows.len())
    }

    pub(crate) fn release_in_flight_lease(&mut self, lease: &InFlightLease) {
        if let Some(ref tx_id) = lease.escrow_tx_id {
            let mut rolled_back_deferred = None;
            if let Some(deferred) = self.deferred_rollback_escrows.get_mut(tx_id) {
                deferred.in_flight_execs = deferred.in_flight_execs.saturating_sub(1);
                if deferred.in_flight_execs == 0 {
                    rolled_back_deferred = self.deferred_rollback_escrows.remove(tx_id);
                }
            } else if let Some(ref agent_id) = lease.scoped_agent_id {
                self.subagents.decrement_escrow_in_flight(agent_id, tx_id);
            } else if let Some(escrow) = self.active_escrow.as_mut().filter(|e| e.tx_id == *tx_id) {
                escrow.in_flight_execs = escrow.in_flight_execs.saturating_sub(1);
            }
            if let Some(escrow) = rolled_back_deferred {
                let deferred_tx_id = escrow.tx_id.clone();
                let _ = escrow.shadow.rollback();
                self.log_event(AuditEvent::EscrowRolledBack {
                    session_id: self.session_id.clone(),
                    tx_id: deferred_tx_id,
                    reason: "deferred rollback after subagent revocation".into(),
                });
            }
        }
        if lease.counted_host_exec {
            self.in_flight_host_execs = self.in_flight_host_execs.saturating_sub(1);
        }
        if lease.counted_setup_op {
            if let Some(ref agent_id) = lease.scoped_agent_id {
                self.subagents.decrement_in_flight_setup_ops(agent_id);
            } else {
                self.in_flight_setup_ops = self.in_flight_setup_ops.saturating_sub(1);
            }
        }
    }

    pub(crate) fn apply_request_postamble(
        &mut self,
        postamble: &RequestPostamble,
        resp: &GuardResponse,
    ) {
        if let Some((cleared_digest, exp)) = postamble
            .pending_clear_on_approval
            .filter(|_| matches!(resp, GuardResponse::ApprovalRequired { .. }))
        {
            if self.cleared_anomaly_digests.len() >= MAX_CLEARED_ANOMALY_DIGESTS {
                if let Some(oldest_key) = self
                    .cleared_anomaly_digests
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(k, _)| *k)
                {
                    self.cleared_anomaly_digests.remove(&oldest_key);
                }
            }
            self.cleared_anomaly_digests.insert(cleared_digest, exp);
        }

        if matches!(resp, GuardResponse::Denied { .. })
            && !postamble.operator_control
            && !(postamble.cert_required && postamble.verified_cert.is_none())
        {
            self.record_behavioral_deny(&postamble.action_key, postamble.denied_host.as_deref());
        }
    }

    fn build_cedar_context(&self, policy: &CompiledPolicy) -> wardline_policy::AbacContext {
        let phase_str = match self.current_session_phase() {
            SessionPhase::Setup => "setup",
            SessionPhase::Run => "run",
        };
        wardline_policy::AbacContext {
            principal: "agent".into(),
            session_phase: phase_str.into(),
            isolation_tier: policy.manifest.execution.isolation.as_str().into(),
            tainted: self.is_tainted(policy),
            host_os: std::env::consts::OS.into(),
            host_arch: std::env::consts::ARCH.into(),
        }
    }

    pub(crate) fn check_cedar_abac(
        &self,
        policy: &CompiledPolicy,
        action: &ActionRequest,
    ) -> Result<(), String> {
        let Some(ref cedar) = self.cedar else {
            return Ok(());
        };
        let ctx = self.build_cedar_context(policy);
        match cedar.evaluate(action, &ctx) {
            Decision::Allow => Ok(()),
            Decision::Deny { reason } | Decision::RequireApproval { reason, .. } => Err(reason),
        }
    }

    fn reconstruct_host_path_from_effective(
        &self,
        effective_canonical: &str,
        active_shadow_dir: Option<&Path>,
    ) -> String {
        let Some(sdir) = active_shadow_dir else {
            return effective_canonical.to_string();
        };
        let Ok(eff_norm) = normalize_host_lexical_path(effective_canonical) else {
            return effective_canonical.to_string();
        };
        let mut shadow_bases = Vec::new();
        if let Ok(lex) = normalize_host_lexical_path(&sdir.to_string_lossy()) {
            shadow_bases.push(lex);
        }
        if let Ok(canon) = canonicalize_if_exists(sdir.to_path_buf()) {
            if let Ok(cn) = normalize_host_lexical_path(&canon.to_string_lossy()) {
                if !shadow_bases.contains(&cn) {
                    shadow_bases.push(cn);
                }
            }
        }
        if let Ok(final_sdir) = wardline_platform::fs_safe::resolve_existing_final_path(sdir) {
            if let Ok(fnorm) = normalize_host_lexical_path(&final_sdir) {
                if !shadow_bases.contains(&fnorm) {
                    shadow_bases.push(fnorm);
                }
            }
        }
        for sbase in &shadow_bases {
            if is_host_prefix_match(&eff_norm, sbase) {
                let sbase_trimmed = sbase.trim_end_matches(['\\', '/']);
                let suffix = eff_norm
                    .get(sbase_trimmed.len()..)
                    .unwrap_or("")
                    .trim_start_matches(['\\', '/']);
                let host_pb = if suffix.is_empty() {
                    self.cfg.base_dir.clone()
                } else {
                    self.cfg.base_dir.join(suffix)
                };
                return normalize_host_lexical_path(&host_pb.to_string_lossy())
                    .unwrap_or_else(|_| host_pb.to_string_lossy().into_owned());
            }
        }
        effective_canonical.to_string()
    }

    /// Evaluates Cedar ABAC on host-relative, host-lexical, and host-canonical path candidates
    /// (never `shadow_dir`-remapped paths): denies immediately if ANY candidate triggers an
    /// explicit `forbid` or evaluation error, and requires at least one candidate to return
    /// `Decision::Allow`.
    pub(crate) fn check_cedar_host_path(
        &self,
        policy: &CompiledPolicy,
        op: CedarPathOp,
        raw_host_path: &str,
    ) -> Result<(), String> {
        let Some(ref cedar) = self.cedar else {
            return Ok(());
        };
        let push_unique = |vec: &mut Vec<String>, cand: String| {
            if !cand.is_empty() && !vec.contains(&cand) {
                vec.push(cand);
            }
        };

        let mut base_variants = Vec::new();
        if let Ok(b_lex) = normalize_host_lexical_path(&self.cfg.base_dir.to_string_lossy()) {
            push_unique(&mut base_variants, b_lex);
        }
        if let Ok(b_canon) = canonicalize_if_exists(self.cfg.base_dir.clone()) {
            if let Ok(bn) = normalize_host_lexical_path(&b_canon.to_string_lossy()) {
                push_unique(&mut base_variants, bn);
            }
        }
        if let Ok(b_final) =
            wardline_platform::fs_safe::resolve_existing_final_path(&self.cfg.base_dir)
        {
            if let Ok(bf) = normalize_host_lexical_path(&b_final) {
                push_unique(&mut base_variants, bf);
            }
        }

        let mut candidates = Vec::new();
        if let Ok(raw_norm) = normalize_host_lexical_path(raw_host_path) {
            push_unique(&mut candidates, raw_norm);
        } else {
            push_unique(&mut candidates, raw_host_path.to_string());
        }

        let p = Path::new(raw_host_path);
        let host_joined = if p.is_absolute() {
            p.to_path_buf()
        } else if raw_host_path == "." {
            self.cfg.base_dir.clone()
        } else {
            self.cfg.base_dir.join(p)
        };
        if let Ok(host_lex) = normalize_host_lexical_path(&host_joined.to_string_lossy()) {
            push_unique(&mut candidates, host_lex);
        }
        if !p.is_absolute() {
            for base in &base_variants {
                let joined_b = if raw_host_path == "." {
                    PathBuf::from(base)
                } else {
                    Path::new(base).join(p)
                };
                if let Ok(jn) = normalize_host_lexical_path(&joined_b.to_string_lossy()) {
                    push_unique(&mut candidates, jn);
                }
            }
        }
        if let Some(host_canon_pb) = canonicalize_path_or_ancestor(&host_joined) {
            if let Ok(hc_norm) = normalize_host_lexical_path(&host_canon_pb.to_string_lossy()) {
                push_unique(&mut candidates, hc_norm);
            }
        }
        if host_joined.exists() {
            if let Ok(final_p) =
                wardline_platform::fs_safe::resolve_existing_final_path(&host_joined)
            {
                if let Ok(fnorm) = normalize_host_lexical_path(&final_p) {
                    push_unique(&mut candidates, fnorm);
                }
            }
        }

        // Derive host-relative candidates from every absolute candidate under base_dir.
        let abs_snapshot = candidates.clone();
        for abs_cand in &abs_snapshot {
            for base in &base_variants {
                if is_host_prefix_match(abs_cand, base) {
                    let base_trimmed = base.trim_end_matches(['\\', '/']);
                    let suffix = abs_cand
                        .get(base_trimmed.len()..)
                        .unwrap_or("")
                        .trim_start_matches(['\\', '/']);
                    let rel = if suffix.is_empty() {
                        ".".to_string()
                    } else {
                        suffix.to_string()
                    };
                    if let Ok(rel_norm) = normalize_host_lexical_path(&rel) {
                        push_unique(&mut candidates, rel_norm);
                    }
                    push_unique(&mut candidates, rel.replace('\\', "/"));
                }
            }
        }

        let ctx = self.build_cedar_context(policy);
        let mut any_allow = false;
        let mut first_default_deny: Option<String> = None;

        for cand in candidates {
            let action = match op {
                CedarPathOp::Read => ActionRequest::FsRead { path: cand },
                CedarPathOp::Write => ActionRequest::FsWrite { path: cand },
                CedarPathOp::Delete => ActionRequest::FsDelete { path: cand },
            };
            match cedar.evaluate(&action, &ctx) {
                Decision::Allow => {
                    any_allow = true;
                }
                Decision::Deny { reason } => {
                    if !reason.contains("(default-deny)") {
                        return Err(reason);
                    }
                    if first_default_deny.is_none() {
                        first_default_deny = Some(reason);
                    }
                }
                Decision::RequireApproval { reason, .. } => {
                    return Err(reason);
                }
            }
        }

        if any_allow {
            Ok(())
        } else {
            Err(first_default_deny.unwrap_or_else(|| {
                "denied by secondary Cedar ABAC policy (default-deny)".to_string()
            }))
        }
    }

    pub fn policy(&self) -> &CompiledPolicy {
        &self.cfg.policy
    }

    pub fn effective_policy(&self) -> CompiledPolicy {
        match self.cfg.session_state.as_ref() {
            Some(state) if self.cfg.policy.manifest.session.is_some() => {
                self.cfg.policy.with_session_phase(state.current())
            }
            _ => self.cfg.policy.clone(),
        }
    }

    pub fn current_session_phase(&self) -> SessionPhase {
        self.cfg
            .session_state
            .as_ref()
            .map(SessionState::current)
            .unwrap_or(SessionPhase::Run)
    }

    pub fn provenance(&self) -> &ProvenanceLabel {
        &self.provenance
    }

    pub(crate) fn is_tainted(&self, policy: &CompiledPolicy) -> bool {
        policy.manifest.provenance.enabled && self.provenance.integrity == IntegrityLevel::Untrusted
    }

    pub(crate) fn provenance_digest_if_enabled(&self, policy: &CompiledPolicy) -> Option<String> {
        policy
            .manifest
            .provenance
            .enabled
            .then(|| self.provenance.digest_hex())
    }

    pub(crate) fn ratchet_provenance(
        &mut self,
        integrity: Option<IntegrityLevel>,
        confidentiality: Option<ConfidentialityLevel>,
        source: impl Into<String>,
    ) {
        let src = source.into();
        let prev_integrity = self.provenance.integrity;
        let prev_conf = self.provenance.confidentiality;
        let prev_digest = self.provenance.digest_hex();

        if let Some(i) = integrity {
            self.provenance.integrity = self.provenance.integrity.join(i);
        }
        if let Some(c) = confidentiality {
            self.provenance.confidentiality = self.provenance.confidentiality.join(c);
        }
        self.provenance.record_source(src.clone());
        let new_digest = self.provenance.digest_hex();
        if prev_integrity != self.provenance.integrity
            || prev_conf != self.provenance.confidentiality
            || prev_digest != new_digest
        {
            self.log_event(AuditEvent::ProvenanceRatcheted {
                session_id: self.session_id.clone(),
                integrity: self.provenance.integrity.as_str().to_string(),
                confidentiality: self.provenance.confidentiality.as_str().to_string(),
                source: src,
                provenance_digest_hex: new_digest,
            });
        }
    }

    pub fn set_isolation_override(&mut self, isolation: IsolationLevel) {
        self.cfg.policy.manifest.execution.isolation = isolation;
    }

    pub(crate) fn log_event(&self, event: AuditEvent) {
        if let Some(ref wal) = self.wal {
            if let Err(e) = wal.append(unix_now_ms(), event) {
                eprintln!("wardline-guard: WAL append failed: {e}");
            }
        }
    }

    /// Writes and fsyncs an `ActionIntent` frame BEFORE any OS, filesystem, or network side effect.
    /// Fails closed if the WAL is frozen/tainted or encounters an I/O error.
    pub(crate) fn record_intent(
        &self,
        action: &str,
        argv_digest_hex: &str,
        isolation: &str,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> Result<String, GuardResponse> {
        let action_id = Uuid::new_v4().to_string();
        if let Some(ref wal) = self.wal {
            if let Err(e) = wal.append(
                unix_now_ms(),
                AuditEvent::ActionIntent {
                    action_id: action_id.clone(),
                    session_id: self.session_id.clone(),
                    action: action.to_string(),
                    argv_digest_hex: argv_digest_hex.to_string(),
                    isolation: isolation.to_string(),
                    cert_id: verified_cert.map(|c| c.leaf_cert_id.to_string()),
                    cert_subject: verified_cert.map(|c| c.subject.clone()),
                },
            ) {
                return Err(GuardResponse::denied(
                    format!("audit WAL intent write failed (fail-closed): {e}"),
                    Some(
                        "Run 'wardline audit verify' or inspect '.tainted' killswitch marker."
                            .into(),
                    ),
                ));
            }
        }
        Ok(action_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_outcome(
        &self,
        action_id: String,
        action: &str,
        decision: &str,
        reason: &str,
        exit_code: Option<u32>,
        rule_id: Option<&str>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) {
        self.log_event(AuditEvent::ActionOutcome {
            action_id,
            session_id: self.session_id.clone(),
            action: action.to_string(),
            decision: decision.to_string(),
            reason: reason.to_string(),
            exit_code,
            rule_id: rule_id.map(ToOwned::to_owned),
            cert_id: verified_cert.map(|c| c.leaf_cert_id.to_string()),
        });
    }

    pub(crate) fn scrub_output_with_hits(&self, raw: &[u8]) -> (String, usize) {
        let mut total_hits = 0usize;
        let mut all_secrets = if let Some(ref vault) = self.vault {
            match vault.all_secrets_for_scrubbing() {
                Ok(all) => all,
                Err(_) => return ("[WARDLINE:OUTPUT_REDACTED_VAULT_ERROR]".to_string(), 1),
            }
        } else {
            Vec::new()
        };
        let active_opaque = self
            .opaque_registry
            .active_secret_payloads_for_scrubbing(unix_now_secs());
        if !active_opaque.is_empty() {
            all_secrets.extend(expand_secret_scrub_variants(active_opaque));
        }

        let scrubbed_bytes: Vec<u8> = if !all_secrets.is_empty() {
            let mut scrubber = StreamingScrubber::from_secret_bytes(all_secrets);
            let mut scrubbed = scrubber.push_chunk(raw);
            scrubbed.extend_from_slice(&scrubber.finish());
            total_hits = total_hits.saturating_add(scrubber.scrubbed_hits());
            scrubbed
        } else {
            raw.to_vec()
        };

        if self.redact_unregistered_secrets {
            let (pattern_scrubbed, findings) =
                wardline_vault::redact_detected_secrets(&scrubbed_bytes);
            let total_hits = total_hits.saturating_add(findings.len());
            (
                String::from_utf8_lossy(&pattern_scrubbed).into_owned(),
                total_hits,
            )
        } else {
            (
                String::from_utf8_lossy(&scrubbed_bytes).into_owned(),
                total_hits,
            )
        }
    }

    pub(crate) fn scrub_output_vault_and_patterns_hits(&self, raw: &[u8]) -> usize {
        let mut total_hits = 0usize;
        let all_secrets = if let Some(ref vault) = self.vault {
            match vault.all_secrets_for_scrubbing() {
                Ok(all) => all,
                Err(_) => return 1,
            }
        } else {
            Vec::new()
        };
        let scrubbed_bytes: Vec<u8> = if !all_secrets.is_empty() {
            let mut scrubber = StreamingScrubber::from_secret_bytes(all_secrets);
            let mut scrubbed = scrubber.push_chunk(raw);
            scrubbed.extend_from_slice(&scrubber.finish());
            total_hits = total_hits.saturating_add(scrubber.scrubbed_hits());
            scrubbed
        } else {
            raw.to_vec()
        };
        if self.redact_unregistered_secrets {
            let (_, findings) = wardline_vault::redact_detected_secrets(&scrubbed_bytes);
            total_hits = total_hits.saturating_add(findings.len());
        }
        total_hits
    }

    pub(crate) fn record_behavioral_deny(&mut self, action_key: &str, denied_host: Option<&str>) {
        let now = unix_now_secs();
        let newly_tripped = {
            let Some(ref mut bg) = self.behavioral_guard else {
                return;
            };
            let was_tripped = bg.check_state(now).tripped;
            let status = bg.record_deny(now, action_key, denied_host);
            (!was_tripped && status.tripped).then_some(status)
        };
        if let Some(status) = newly_tripped {
            let action_str = status
                .action
                .map(|a| a.to_string())
                .unwrap_or_else(|| "lockdown".to_string());
            let reason_str = status
                .reason
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "behavioral anomaly threshold exceeded".to_string());
            let cooldown_until = status.cooldown_until_unix_s.unwrap_or(now);
            self.log_event(AuditEvent::AnomalyTripped {
                session_id: self.session_id.clone(),
                action: action_str,
                reason: reason_str,
                cooldown_until_unix_s: cooldown_until,
            });
        }
    }

    pub(crate) fn record_behavioral_secret_scrub(&mut self, hits: usize) {
        if hits == 0 {
            return;
        }
        let now = unix_now_secs();
        let newly_tripped = {
            let Some(ref mut bg) = self.behavioral_guard else {
                return;
            };
            let was_tripped = bg.check_state(now).tripped;
            let status = bg.record_secret_scrub_hit(now, hits);
            (!was_tripped && status.tripped).then_some(status)
        };
        if let Some(status) = newly_tripped {
            let action_str = status
                .action
                .map(|a| a.to_string())
                .unwrap_or_else(|| "lockdown".to_string());
            let reason_str = status
                .reason
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "secret leak burst detected".to_string());
            let cooldown_until = status.cooldown_until_unix_s.unwrap_or(now);
            self.log_event(AuditEvent::AnomalyTripped {
                session_id: self.session_id.clone(),
                action: action_str,
                reason: reason_str,
                cooldown_until_unix_s: cooldown_until,
            });
        }
    }

    fn compute_anomaly_escalation_digest(
        &self,
        req: &GuardRequest,
        policy_name: &str,
        scope_key: &str,
    ) -> Result<[u8; 32], String> {
        let mut normalized = req.clone();
        strip_ticket_and_cert_for_anomaly_digest(&mut normalized);
        let mut cbor_bytes = Vec::with_capacity(256);
        ciborium::into_writer(&normalized, &mut cbor_bytes)
            .map_err(|e| format!("CBOR anomaly digest encode error: {e}"))?;

        let escrow_diff_digest: Option<String> = match req {
            GuardRequest::EscrowCommit { .. } => match self.active_escrow.as_ref() {
                Some(escrow) => {
                    let diff = escrow.shadow.diff().map_err(|e| e.to_string())?;
                    Some(format!("{}:{}", escrow.tx_id, diff.diff_digest_hex))
                }
                None => None,
            },
            GuardRequest::Scoped { agent_id, request }
                if matches!(**request, GuardRequest::EscrowCommit { .. }) =>
            {
                self.subagents.active_escrow_diff_digest_hex(agent_id)?
            }
            _ => None,
        };

        let mut hasher = blake3::Hasher::new();
        hasher.update(ANOMALY_ESCALATION_DIGEST_DOMAIN);
        hasher.update(&(policy_name.len() as u64).to_le_bytes());
        hasher.update(policy_name.as_bytes());
        hasher.update(&(scope_key.len() as u64).to_le_bytes());
        hasher.update(scope_key.as_bytes());
        hasher.update(&(cbor_bytes.len() as u64).to_le_bytes());
        hasher.update(&cbor_bytes);
        match escrow_diff_digest {
            Some(ref d) => {
                hasher.update(&[1u8]);
                hasher.update(&(d.len() as u64).to_le_bytes());
                hasher.update(d.as_bytes());
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
        Ok(*hasher.finalize().as_bytes())
    }

    fn check_behavioral_gate(
        &mut self,
        req: &mut GuardRequest,
        action_key: &str,
    ) -> BehavioralGateOutcome {
        let now = unix_now_secs();
        self.cleared_anomaly_digests.retain(|_, exp| *exp >= now);
        let status = match self.behavioral_guard.as_mut() {
            Some(bg) => bg.check_state(now),
            None => {
                return BehavioralGateOutcome::Allow {
                    pending_clear_on_approval: None,
                };
            }
        };
        if !status.tripped {
            return BehavioralGateOutcome::Allow {
                pending_clear_on_approval: None,
            };
        }
        let reason_detail = status
            .reason
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "behavioral anomaly threshold exceeded".to_string());
        let cooldown_until = status.cooldown_until_unix_s.unwrap_or(now);

        match status.action.unwrap_or(AnomalyAction::Lockdown) {
            AnomalyAction::Lockdown => BehavioralGateOutcome::Block(GuardResponse::denied(
                format!("behavioral anomaly circuit breaker tripped (lockdown): {reason_detail}"),
                Some(format!(
                    "Session locked down until unix timestamp {cooldown_until}; operator may reload policy or reset guard."
                )),
            )),
            AnomalyAction::EscalateToApproval => {
                if self.approvals.is_none() {
                    return BehavioralGateOutcome::Block(GuardResponse::denied(
                        format!(
                            "behavioral anomaly circuit breaker tripped (escalate_to_approval) without active ApprovalStore: {reason_detail}"
                        ),
                        Some(
                            "Configure ApprovalStore, wait for cooldown expiry, or reset behavioral guard."
                                .into(),
                        ),
                    ));
                }

                // Fail closed on ticketless operations instead of minting unredeemable tickets.
                if request_approval_ticket_slot(req).is_none() {
                    return BehavioralGateOutcome::Block(GuardResponse::denied(
                        format!(
                            "behavioral anomaly circuit breaker tripped (escalate_to_approval): operation cannot carry an approval ticket during escalation cooldown ({reason_detail})"
                        ),
                        Some(format!(
                            "Wait for cooldown expiry (unix timestamp {cooldown_until}) or ask an operator to reset the behavioral guard."
                        )),
                    ));
                }

                let policy_name = self.cfg.policy.manifest.name.clone();
                let ttl = self.cfg.policy.manifest.approvals.default_ttl_secs;
                let scope_key = format!("anomaly:{action_key}");
                let digest =
                    match self.compute_anomaly_escalation_digest(req, &policy_name, &scope_key) {
                        Ok(d) => d,
                        Err(e) => {
                            return BehavioralGateOutcome::Block(GuardResponse::denied(
                                format!(
                                    "behavioral anomaly escalation digest failed (fail-closed): {e}"
                                ),
                                None,
                            ));
                        }
                    };

                // Single-use bypass for retries carrying a downstream policy/taint approval ticket
                // after this exact normalized request already cleared the anomaly escalation gate.
                let has_ticket = request_approval_ticket_slot(req).is_some_and(|s| s.is_some());
                if has_ticket && self.cleared_anomaly_digests.remove(&digest).is_some() {
                    return BehavioralGateOutcome::Allow {
                        pending_clear_on_approval: None,
                    };
                }

                let store = self
                    .approvals
                    .as_deref()
                    .expect("approvals store checked above");

                if let Some(slot) = request_approval_ticket_slot(req) {
                    if let Some(tid) = *slot {
                        match store.consume(tid, digest, now) {
                            Ok(_) => {
                                *slot = None;
                                return BehavioralGateOutcome::Allow {
                                    pending_clear_on_approval: Some((digest, cooldown_until)),
                                };
                            }
                            Err(e) => {
                                return BehavioralGateOutcome::Block(GuardResponse::denied(
                                    format!("behavioral anomaly escalation approval invalid: {e}"),
                                    Some(
                                        "Obtain a fresh operator approval ticket for this exact action or wait for cooldown expiry."
                                            .into(),
                                    ),
                                ));
                            }
                        }
                    }
                }
                let reason = format!(
                    "behavioral anomaly circuit breaker tripped (escalate_to_approval): {reason_detail}"
                );
                match store.submit_request(digest, &scope_key, &reason, now, ttl) {
                    Ok(ticket) => BehavioralGateOutcome::Block(GuardResponse::ApprovalRequired {
                        ticket_id: ticket.ticket_id,
                        action_digest_hex: ticket.action_digest_hex,
                        scope_key,
                        reason,
                    }),
                    Err(e) => BehavioralGateOutcome::Block(GuardResponse::Error {
                        code: "approval_store_error".into(),
                        message: e.to_string(),
                    }),
                }
            }
        }
    }

    fn verify_request_cert(
        &mut self,
        cert_chain: Option<&WardCertChain>,
        cert_proof: Option<&CertProof>,
        req: &GuardRequest,
    ) -> Result<Option<VerifiedCertInfo>, (String, &'static str)> {
        let cert_mandatory = self.cfg.require_cert || self.cfg.cert_root_pubkey.is_some();
        let chain = match cert_chain {
            Some(c) => c,
            None => {
                if cert_mandatory {
                    return Err((
                        "policy requires a valid WardCert chain (root authority pubkey armed)"
                            .into(),
                        "cert.missing",
                    ));
                }
                if cert_proof.is_some() {
                    return Err((
                        "cert_proof presented without a WardCert chain".into(),
                        "cert.pop_missing_cert",
                    ));
                }
                return Ok(None);
            }
        };
        let root_pk = self.cfg.cert_root_pubkey.ok_or_else(|| {
            (
                "WardCert presented but guard has no root authority pubkey".to_string(),
                "cert.invalid",
            )
        })?;
        let now = unix_now_secs();
        let claim = verify_cert_chain_with_revocations(
            &root_pk,
            chain,
            self.crl.as_deref(),
            self.cfg.revocation_list.as_ref(),
            now,
        )
        .map_err(|e| (format!("WardCert verification failed: {e}"), "cert.invalid"))?;
        if self.effective_policy().manifest.execution.isolation < claim.min_isolation {
            return Err((
                format!(
                    "WardCert requires at least {:?} isolation, policy is {:?}",
                    claim.min_isolation,
                    self.effective_policy().manifest.execution.isolation
                ),
                "cert.min_isolation",
            ));
        }
        if let Some(required_arch) = claim.arch_constraint {
            if required_arch != TargetArch::host() {
                return Err((
                    format!(
                        "WardCert restricted to {required_arch:?}, host is {:?}",
                        TargetArch::host()
                    ),
                    "cert.arch_constraint",
                ));
            }
        }
        let active_sdir = match req {
            GuardRequest::Scoped { agent_id, .. } => self
                .subagents
                .active_escrow_shadow_dir(agent_id)
                .map(|sdir| {
                    canonicalize_if_exists(sdir.to_path_buf())
                        .unwrap_or_else(|_| sdir.to_path_buf())
                }),
            _ => self.active_escrow.as_ref().map(|e| {
                canonicalize_if_exists(e.shadow.shadow_dir().to_path_buf())
                    .unwrap_or_else(|_| e.shadow.shadow_dir().to_path_buf())
            }),
        };
        cert_scope_allows_with_shadow(
            &claim.scopes,
            req,
            &self.cfg.base_dir,
            &self.cfg.policy.manifest.execution.working_dir,
            active_sdir.as_deref(),
        )
        .map_err(|e| (e, "cert.scope_denied"))?;

        let leaf = chain
            .nodes
            .last()
            .ok_or_else(|| ("WardCert chain is empty".to_string(), "cert.invalid"))?;
        if let Some(proof) = cert_proof {
            let digest = compute_request_pop_digest(req).map_err(|e| {
                (
                    format!("failed computing request PoP digest: {e}"),
                    "cert.pop_invalid",
                )
            })?;
            verify_request_proof(
                &leaf.claim.holder_pubkey,
                leaf.claim.cert_id,
                &digest,
                proof,
                now,
                POP_MAX_SKEW_SECS,
            )
            .map_err(|e| {
                (
                    format!("holder Proof-of-Possession verification failed: {e}"),
                    "cert.pop_invalid",
                )
            })?;
            self.seen_pop_nonces.retain(|_, nonces| {
                nonces.retain(|_, ts| now.saturating_sub(*ts) <= POP_REPLAY_WINDOW_SECS);
                !nonces.is_empty()
            });
            if !self.seen_pop_nonces.contains_key(&leaf.claim.cert_id)
                && self.seen_pop_nonces.len() >= MAX_POP_CERTS
            {
                return Err((
                    format!(
                        "holder Proof-of-Possession replay cache full (max {MAX_POP_CERTS} active certificates within replay window)"
                    ),
                    "cert.pop_replay_cache_full",
                ));
            }
            let cert_nonces = self.seen_pop_nonces.entry(leaf.claim.cert_id).or_default();
            if cert_nonces.contains_key(&proof.nonce) {
                return Err((
                    "holder Proof-of-Possession nonce replay detected".into(),
                    "cert.pop_replay",
                ));
            }
            if cert_nonces.len() >= MAX_POP_NONCES_PER_CERT {
                return Err((
                    format!(
                        "holder Proof-of-Possession replay cache full for certificate {} (max {MAX_POP_NONCES_PER_CERT} unexpired nonces)",
                        leaf.claim.cert_id
                    ),
                    "cert.pop_replay_cache_full",
                ));
            }
            cert_nonces.insert(proof.nonce, now);
        } else if self.require_holder_pop {
            return Err((
                "policy requires holder Proof-of-Possession signature (cert_proof)".into(),
                "cert.pop_required",
            ));
        }

        Ok(Some(VerifiedCertInfo {
            leaf_cert_id: leaf.claim.cert_id,
            subject: leaf.claim.subject.clone(),
            holder_pubkey: leaf.claim.holder_pubkey,
            effective_budget_bytes: leaf.claim.budget_bytes,
            lineage_budgets: chain_budget_constraints(chain),
            scopes: claim.scopes.clone(),
            is_operator_admin: leaf
                .claim
                .scopes
                .iter()
                .any(|s| matches!(s, CapabilityScope::OperatorAdmin)),
        }))
    }

    pub fn handle_request_shared(engine: &Mutex<GuardEngine>, req: GuardRequest) -> GuardResponse {
        handle_request_shared(engine, req)
    }

    pub fn handle_request(&mut self, req: GuardRequest) -> GuardResponse {
        match self.begin_request(req) {
            RequestStep::Complete(resp) => resp,
            RequestStep::ExecuteRunTool(mut prepared) => {
                let lease = prepared.lease.clone();
                let mut sync_guard = SyncLeaseGuard {
                    engine: self,
                    lease: Some(lease),
                };
                let outcome = execute_run_tool_phase2(&mut prepared);
                sync_guard.lease = None;
                drop(sync_guard);
                self.finish_run_tool(prepared, outcome)
            }
            RequestStep::ExecuteHttpFetch(mut prepared) => {
                let lease = prepared.lease.clone();
                let mut sync_guard = SyncLeaseGuard {
                    engine: self,
                    lease: Some(lease),
                };
                let outcome = execute_http_fetch_phase2(&mut prepared);
                sync_guard.lease = None;
                drop(sync_guard);
                self.finish_http_fetch(prepared, outcome)
            }
        }
    }

    pub(crate) fn begin_request(&mut self, req: GuardRequest) -> RequestStep {
        // Unwrap single Authenticated envelope; reject nested Authenticated wrappers fail-closed.
        let (mut req, cert_proof) = match req {
            GuardRequest::Authenticated {
                request,
                cert_proof,
            } => {
                if matches!(*request, GuardRequest::Authenticated { .. }) {
                    let reason = "nested Authenticated request wrapper is not allowed".to_string();
                    self.log_event(AuditEvent::PolicyDecision {
                        action: "cert_check".into(),
                        decision: "deny".into(),
                        reason: reason.clone(),
                        rule_id: Some("cert.pop_invalid".into()),
                        cert_id: None,
                    });
                    return RequestStep::Complete(GuardResponse::denied(
                        reason,
                        Some(
                            "Wrap the inner GuardRequest in a single Authenticated envelope."
                                .into(),
                        ),
                    ));
                }
                (*request, Some(cert_proof))
            }
            other => (other, None),
        };

        // Reject nested Scoped, Authenticated, or operator-control requests inside Scoped immediately.
        if let GuardRequest::Scoped { ref request, .. } = req {
            if is_disallowed_scoped_inner(request) {
                let reason =
                    "nested Scoped, Authenticated, or operator-control requests are not allowed inside Scoped"
                        .to_string();
                self.log_event(AuditEvent::PolicyDecision {
                    action: "scoped_check".into(),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("subagent.disallowed_inner".into()),
                    cert_id: None,
                });
                return RequestStep::Complete(GuardResponse::denied(
                    reason,
                    Some(
                        "Issue operator-control requests directly against the root guard session."
                            .into(),
                    ),
                ));
            }
        }

        // Automatic fail-closed policy hot-reload check before evaluating any request.
        if !matches!(req, GuardRequest::PolicyReload { .. }) {
            let _ = self.maybe_reload_policy(false);
        }
        if self.deny_all_lockdown
            && !matches!(
                req,
                GuardRequest::Health
                    | GuardRequest::CapabilityLearn
                    | GuardRequest::ProvenanceStatus
                    | GuardRequest::PolicyReload { .. }
                    | GuardRequest::ConsoleSnapshot { .. }
                    | GuardRequest::CertRevokeList { .. }
                    | GuardRequest::SubagentList { .. }
                    | GuardRequest::SubagentRevoke { .. }
            )
        {
            let (act_key, _) = action_key_and_host(&req);
            let reason =
                "guard is in fail-closed deny-all lockdown after a strict policy reload failure";
            self.log_event(AuditEvent::PolicyDecision {
                action: act_key,
                decision: "deny".into(),
                reason: reason.to_string(),
                rule_id: Some("policy.deny_all_lockdown".into()),
                cert_id: None,
            });
            return RequestStep::Complete(GuardResponse::denied(
                reason,
                Some(
                    "Fix the policy file and invoke 'wardline policy reload' to restore operation."
                        .into(),
                ),
            ));
        }

        let (action_key, denied_host) = action_key_and_host(&req);
        let behavioral_gated = is_behavioral_gated_request(&req);
        let operator_control = is_operator_control_request(&req);
        let cert_required = self.cfg.require_cert || self.cfg.cert_root_pubkey.is_some();

        let verified_cert: Option<VerifiedCertInfo> = if matches!(
            req,
            GuardRequest::Authenticated { .. }
        ) {
            return RequestStep::Complete(GuardResponse::denied(
                "nested Authenticated request wrapper is not allowed",
                None,
            ));
        } else if request_supports_cert(&req) {
            let cert_chain = extract_cert_chain(&req).cloned();
            let claimed_cert_id = cert_chain
                .as_ref()
                .and_then(|c| c.nodes.last())
                .map(|n| n.claim.cert_id.to_string());
            match self.verify_request_cert(cert_chain.as_ref(), cert_proof.as_ref(), &req) {
                Ok(info) => info,
                Err((reason, rule_id)) => {
                    self.log_event(AuditEvent::PolicyDecision {
                        action: "cert_check".into(),
                        decision: "deny".into(),
                        reason: reason.clone(),
                        rule_id: Some(rule_id.to_string()),
                        cert_id: claimed_cert_id,
                    });
                    if behavioral_gated && !cert_required {
                        self.record_behavioral_deny(&action_key, denied_host.as_deref());
                    }
                    return RequestStep::Complete(GuardResponse::denied(
                        reason,
                        Some("Present a non-revoked WardCert chain signed by the configured authority.".into()),
                    ));
                }
            }
        } else {
            if cert_proof.is_some() {
                let reason = "cert_proof presented on request without a WardCert chain".to_string();
                self.log_event(AuditEvent::PolicyDecision {
                    action: "cert_check".into(),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("cert.pop_missing_cert".into()),
                    cert_id: None,
                });
                return RequestStep::Complete(GuardResponse::denied(
                    reason,
                    Some("Only cert-bearing requests may carry a holder cert_proof.".into()),
                ));
            }
            if cert_required
                && matches!(
                    req,
                    GuardRequest::Scoped { .. }
                        | GuardRequest::OpaqueInspect { .. }
                        | GuardRequest::CapabilityLearn
                )
            {
                let reason = "policy requires a valid WardCert chain (root authority pubkey armed)"
                    .to_string();
                self.log_event(AuditEvent::PolicyDecision {
                    action: action_key,
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("cert.missing".into()),
                    cert_id: None,
                });
                return RequestStep::Complete(GuardResponse::denied(
                    reason,
                    Some(
                        "Present a non-revoked WardCert chain signed by the configured authority."
                            .into(),
                    ),
                ));
            }
            None
        };

        // Sliding-window behavioral circuit breaker gate before action requests.
        let pending_clear_on_approval = if behavioral_gated {
            match self.check_behavioral_gate(&mut req, &action_key) {
                BehavioralGateOutcome::Allow {
                    pending_clear_on_approval,
                } => pending_clear_on_approval,
                BehavioralGateOutcome::Block(gate_resp) => {
                    match &gate_resp {
                        GuardResponse::Denied { reason, .. } => {
                            self.log_event(AuditEvent::PolicyDecision {
                                action: action_key.clone(),
                                decision: "deny".into(),
                                reason: reason.clone(),
                                rule_id: Some("behavioral.circuit_breaker".into()),
                                cert_id: verified_cert.as_ref().map(|c| c.leaf_cert_id.to_string()),
                            });
                        }
                        GuardResponse::ApprovalRequired { reason, .. } => {
                            self.log_event(AuditEvent::PolicyDecision {
                                action: action_key.clone(),
                                decision: "require_approval".into(),
                                reason: reason.clone(),
                                rule_id: Some("behavioral.escalate_to_approval".into()),
                                cert_id: verified_cert.as_ref().map(|c| c.leaf_cert_id.to_string()),
                            });
                        }
                        _ => {}
                    }
                    return RequestStep::Complete(gate_resp);
                }
            }
        } else {
            None
        };

        let postamble = Box::new(RequestPostamble {
            action_key,
            denied_host,
            operator_control,
            cert_required,
            verified_cert,
            pending_clear_on_approval,
        });

        let inner_step = match req {
            GuardRequest::SubagentSpawn {
                label,
                parent_agent_id,
                max_actions,
                initial_phase,
                isolated_escrow,
                ..
            } => {
                let resp = self.handle_subagent_spawn(
                    label,
                    parent_agent_id,
                    max_actions,
                    initial_phase,
                    isolated_escrow,
                    postamble.verified_cert.as_ref(),
                );
                InnerStep::Complete(resp, postamble)
            }
            GuardRequest::SubagentList { .. } => {
                let resp = self.handle_subagent_list(postamble.verified_cert.as_ref());
                InnerStep::Complete(resp, postamble)
            }
            GuardRequest::SubagentRevoke {
                agent_id, reason, ..
            } => {
                let resp =
                    self.handle_subagent_revoke(agent_id, reason, postamble.verified_cert.as_ref());
                InnerStep::Complete(resp, postamble)
            }
            GuardRequest::Scoped { agent_id, request } => {
                self.begin_scoped(agent_id, *request, postamble)
            }
            other => self.dispatch_inner_step(other, None, postamble),
        };

        match inner_step {
            InnerStep::Complete(resp, postamble) => {
                self.apply_request_postamble(&postamble, &resp);
                RequestStep::Complete(resp)
            }
            InnerStep::ExecuteRunTool(prepared) => RequestStep::ExecuteRunTool(prepared),
            InnerStep::ExecuteHttpFetch(prepared) => RequestStep::ExecuteHttpFetch(prepared),
        }
    }

    fn check_subagent_owner_and_revocation(
        &self,
        agent_id: &str,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> Result<(), (String, &'static str)> {
        let owners = self.subagents.ancestor_owners(agent_id);
        for (owner_cid, owner_sub) in &owners {
            if let Some(cid) = *owner_cid {
                if let Some(ref rev_list) = self.cfg.revocation_list {
                    if rev_list.is_revoked(cid) {
                        return Err((
                            format!(
                                "subagent '{agent_id}' blocked: owner certificate {cid} has been revoked"
                            ),
                            "cert.revoked",
                        ));
                    }
                }
                if let Some(ref crl) = self.crl {
                    match crl.is_revoked(cid) {
                        Ok(true) => {
                            return Err((
                                format!(
                                    "subagent '{agent_id}' blocked: owner certificate {cid} has been revoked in CRL"
                                ),
                                "cert.revoked",
                            ));
                        }
                        Ok(false) => {}
                        Err(e) => {
                            return Err((
                                format!(
                                    "subagent '{agent_id}' blocked: CRL lookup failed (fail-closed): {e}"
                                ),
                                "cert.crl_error",
                            ));
                        }
                    }
                }
            }
            if let Some(ref sub) = owner_sub {
                if let Some(ref rev_list) = self.cfg.revocation_list {
                    if rev_list.is_subject_revoked(sub) {
                        return Err((
                            format!(
                                "subagent '{agent_id}' blocked: owner subject '{sub}' has been revoked"
                            ),
                            "cert.revoked",
                        ));
                    }
                }
                if let Some(ref crl) = self.crl {
                    match crl.is_subject_revoked(sub) {
                        Ok(true) => {
                            return Err((
                                format!(
                                    "subagent '{agent_id}' blocked: owner subject '{sub}' has been revoked in CRL"
                                ),
                                "cert.revoked",
                            ));
                        }
                        Ok(false) => {}
                        Err(e) => {
                            return Err((
                                format!(
                                    "subagent '{agent_id}' blocked: CRL subject lookup failed (fail-closed): {e}"
                                ),
                                "cert.crl_error",
                            ));
                        }
                    }
                }
            }
        }

        let is_admin = verified_cert.is_some_and(|c| c.is_operator_admin);
        if !is_admin {
            let caller_cid = verified_cert.map(|c| c.leaf_cert_id);
            for (owner_cid, _) in &owners {
                if let Some(oid) = *owner_cid {
                    if caller_cid != Some(oid) {
                        return Err((
                            format!(
                                "subagent '{agent_id}' is owned by certificate {oid}; caller certificate does not match"
                            ),
                            "subagent.owner_mismatch",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_subagent_spawn(
        &mut self,
        label: String,
        parent_agent_id: Option<String>,
        max_actions: Option<u64>,
        initial_phase: Option<SessionPhase>,
        isolated_escrow: bool,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        if let Some(ref raw_parent) = parent_agent_id {
            let trimmed = raw_parent.trim();
            if !trimmed.is_empty() && trimmed != ROOT_AGENT_ID {
                if let Err((reason, rule_id)) =
                    self.check_subagent_owner_and_revocation(trimmed, verified_cert)
                {
                    self.log_event(AuditEvent::PolicyDecision {
                        action: format!("subagent_spawn:{trimmed}"),
                        decision: "deny".into(),
                        reason: reason.clone(),
                        rule_id: Some(rule_id.to_string()),
                        cert_id: verified_cert.map(|c| c.leaf_cert_id.to_string()),
                    });
                    return GuardResponse::denied(
                        reason,
                        Some(
                            "Spawn children only under non-revoked subagents owned by your certificate (or as operator:admin)."
                                .into(),
                        ),
                    );
                }
            }
        }
        let root_phase = self.current_session_phase();
        let now = unix_now_secs();
        match self.subagents.spawn_with_owner(
            label,
            parent_agent_id,
            max_actions,
            initial_phase,
            isolated_escrow,
            &self.provenance,
            root_phase,
            now,
            verified_cert.map(|c| c.leaf_cert_id),
            verified_cert.map(|c| c.subject.clone()),
        ) {
            Ok(summary) => {
                self.log_event(AuditEvent::SubagentSpawned {
                    session_id: self.session_id.clone(),
                    agent_id: summary.agent_id.clone(),
                    parent_agent_id: summary.parent_agent_id.clone(),
                    label: summary.label.clone(),
                    depth: summary.depth,
                    max_actions: summary.max_actions,
                    isolated_escrow: summary.isolated_escrow,
                });
                let payload = SubagentSpawnPayload { subagent: summary };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(reason) => {
                self.log_event(AuditEvent::PolicyDecision {
                    action: "subagent_spawn".into(),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("subagent.spawn_denied".into()),
                    cert_id: verified_cert.map(|c| c.leaf_cert_id.to_string()),
                });
                GuardResponse::denied(
                    reason,
                    Some(
                        "Ensure label is valid, nesting depth <= 8, active subagents < 64, phase is monotone, and quota does not exceed parent."
                            .into(),
                    ),
                )
            }
        }
    }

    fn handle_subagent_list(&mut self, verified_cert: Option<&VerifiedCertInfo>) -> GuardResponse {
        let now = unix_now_secs();
        let root_phase = self.current_session_phase();
        let subagents = self.subagents.list_summaries_for_caller(
            &self.provenance,
            root_phase,
            now,
            verified_cert.map(|c| c.leaf_cert_id),
            verified_cert.is_some_and(|c| c.is_operator_admin),
        );
        let payload = SubagentListPayload {
            root_session_id: self.session_id.clone(),
            subagents,
        };
        GuardResponse::Ok {
            payload: serde_json::to_value(payload).unwrap_or_default(),
        }
    }

    fn handle_subagent_revoke(
        &mut self,
        agent_id: String,
        reason: Option<String>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        if let Some(cert) = verified_cert {
            if !cert.is_operator_admin {
                let msg = "WardCert lacks required operator:admin scope for subagent revocation";
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("subagent_revoke:{agent_id}"),
                    decision: "deny".into(),
                    reason: msg.to_string(),
                    rule_id: Some("cert.scope_denied".into()),
                    cert_id: Some(cert.leaf_cert_id.to_string()),
                });
                return GuardResponse::denied(
                    msg,
                    Some("Present a WardCert carrying the operator:admin scope.".into()),
                );
            }
        }
        let clean_reason = reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("operator kill-switch")
            .to_string();

        match self.subagents.revoke_subtree(&agent_id, &clean_reason) {
            Ok(outcome) => {
                for (_, escrow) in outcome.deferred_escrows {
                    self.deferred_rollback_escrows
                        .insert(escrow.tx_id.clone(), escrow);
                }
                for (sub_id, tx_id) in &outcome.rolled_back_escrows {
                    self.log_event(AuditEvent::EscrowRolledBack {
                        session_id: self.session_id.clone(),
                        tx_id: tx_id.clone(),
                        reason: format!("subagent '{sub_id}' revoked: {clean_reason}"),
                    });
                }
                if !outcome.revoked_agent_ids.is_empty() {
                    self.log_event(AuditEvent::SubagentRevoked {
                        session_id: self.session_id.clone(),
                        root_agent_id: agent_id.clone(),
                        revoked_agent_ids: outcome.revoked_agent_ids.clone(),
                        reason: clean_reason.clone(),
                    });
                }
                let payload = SubagentRevokePayload {
                    root_agent_id: agent_id,
                    revoked_agent_ids: outcome.revoked_agent_ids,
                    rolled_back_escrows: outcome.rolled_back_escrows.len(),
                    purged_handles: outcome.purged_handles,
                    reason: clean_reason,
                };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(msg) => {
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("subagent_revoke:{agent_id}"),
                    decision: "deny".into(),
                    reason: msg.clone(),
                    rule_id: Some("subagent.revoke_denied".into()),
                    cert_id: verified_cert.map(|c| c.leaf_cert_id.to_string()),
                });
                GuardResponse::denied(
                    msg,
                    Some("Provide a valid non-root subagent agent_id from subagent_list.".into()),
                )
            }
        }
    }

    fn begin_scoped(
        &mut self,
        agent_id: String,
        inner: GuardRequest,
        postamble: Box<RequestPostamble>,
    ) -> InnerStep {
        let cert_id_opt = postamble
            .verified_cert
            .as_ref()
            .map(|c| c.leaf_cert_id.to_string());
        if is_disallowed_scoped_inner(&inner) {
            return InnerStep::Complete(
                GuardResponse::denied(
                    "nested Scoped, Authenticated, or operator-control requests are not allowed inside Scoped",
                    Some("Issue operator-control requests directly against the root guard session.".into()),
                ),
                postamble,
            );
        }
        if agent_id == ROOT_AGENT_ID {
            return InnerStep::Complete(
                GuardResponse::denied(
                    "cannot use Scoped wrapper for 'root'; submit root requests directly",
                    None,
                ),
                postamble,
            );
        }

        let root_phase = self.current_session_phase();
        if let Err(reason) = self
            .subagents
            .sync_lineage(&agent_id, &self.provenance, root_phase)
        {
            self.log_event(AuditEvent::PolicyDecision {
                action: format!("scoped:{agent_id}"),
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("subagent.revoked_or_unknown".into()),
                cert_id: cert_id_opt,
            });
            return InnerStep::Complete(
                GuardResponse::denied(
                    reason,
                    Some(
                        "Target subagent is unknown or revoked; spawn a new active subagent."
                            .into(),
                    ),
                ),
                postamble,
            );
        }

        if let Err((reason, rule_id)) =
            self.check_subagent_owner_and_revocation(&agent_id, postamble.verified_cert.as_ref())
        {
            self.log_event(AuditEvent::PolicyDecision {
                action: format!("scoped:{agent_id}"),
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some(rule_id.to_string()),
                cert_id: cert_id_opt,
            });
            return InnerStep::Complete(
                GuardResponse::denied(
                    reason,
                    Some(
                        "Use a non-revoked subagent owned by your certificate (or authenticate as operator:admin)."
                            .into(),
                    ),
                ),
                postamble,
            );
        }

        let isolated_escrow = self
            .subagents
            .is_isolated_escrow(&agent_id)
            .unwrap_or(false);
        if !isolated_escrow
            && matches!(
                inner,
                GuardRequest::EscrowBegin { .. }
                    | GuardRequest::EscrowCommit { .. }
                    | GuardRequest::EscrowRollback { .. }
            )
        {
            let reason = format!(
                "subagent '{agent_id}' was spawned with isolated_escrow=false and cannot use escrow operations"
            );
            self.log_event(AuditEvent::PolicyDecision {
                action: format!("scoped:{agent_id}:escrow"),
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("subagent.escrow_not_isolated".into()),
                cert_id: cert_id_opt,
            });
            return InnerStep::Complete(
                GuardResponse::denied(
                    reason,
                    Some(
                        "Spawn subagent with isolated_escrow=true to use transactional escrow."
                            .into(),
                    ),
                ),
                postamble,
            );
        }

        // Prevent subagents from bypassing an active root escrow by writing, executing, or
        // committing directly on the live host workspace while root is staged in shadow.
        let root_escrow_active = self.active_escrow.is_some();
        if root_escrow_active && matches!(inner, GuardRequest::EscrowCommit { .. }) {
            let reason =
                "cannot commit isolated subagent escrow to host workspace while root escrow is active"
                    .to_string();
            self.log_event(AuditEvent::PolicyDecision {
                action: format!("scoped:{agent_id}:root_escrow_guard"),
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("subagent.root_escrow_active".into()),
                cert_id: cert_id_opt,
            });
            return InnerStep::Complete(
                GuardResponse::denied(
                    reason,
                    Some(
                        "Commit or roll back the root escrow before committing an isolated subagent escrow."
                            .into(),
                    ),
                ),
                postamble,
            );
        }
        if root_escrow_active
            && matches!(
                inner,
                GuardRequest::BrokerFileWrite { .. } | GuardRequest::RunTool { .. }
            )
        {
            if !isolated_escrow {
                let reason =
                    "cannot perform workspace write/exec in non-isolated subagent while root escrow is active"
                        .to_string();
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("scoped:{agent_id}:root_escrow_guard"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("subagent.root_escrow_active".into()),
                    cert_id: cert_id_opt,
                });
                return InnerStep::Complete(
                    GuardResponse::denied(
                        reason,
                        Some(
                            "Commit/rollback root escrow or use an isolated_escrow=true subagent with its own active escrow."
                                .into(),
                        ),
                    ),
                    postamble,
                );
            }
            if !self.subagents.has_active_escrow(&agent_id) {
                let reason =
                    "root escrow is active; call escrow_begin inside this isolated subagent before writing or executing"
                        .to_string();
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("scoped:{agent_id}:root_escrow_guard"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("subagent.root_escrow_active".into()),
                    cert_id: cert_id_opt,
                });
                return InnerStep::Complete(
                    GuardResponse::denied(
                        reason,
                        Some(
                            "Invoke EscrowBegin inside this isolated subagent before performing workspace writes or tool execution."
                                .into(),
                        ),
                    ),
                    postamble,
                );
            }
        }

        let billable = matches!(
            inner,
            GuardRequest::RunTool { .. }
                | GuardRequest::HttpFetch { .. }
                | GuardRequest::BrokerFileRead { .. }
                | GuardRequest::BrokerFileWrite { .. }
                | GuardRequest::OpaqueMint { .. }
                | GuardRequest::EscrowBegin { .. }
                | GuardRequest::EscrowCommit { .. }
                | GuardRequest::SubagentSpawn { .. }
        );
        if billable {
            if let Err(reason) = self.subagents.check_and_charge_action(&agent_id) {
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("scoped:{agent_id}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("subagent.quota_exceeded".into()),
                    cert_id: cert_id_opt,
                });
                return InnerStep::Complete(
                    GuardResponse::denied(
                        reason,
                        Some(
                            "Subagent action quota exhausted; revoke or spawn a new subagent with a higher cap."
                                .into(),
                        ),
                    ),
                    postamble,
                );
            }
        }

        // Control/inspection requests that operate on subagent registry without swapping root state.
        match inner {
            GuardRequest::SubagentSpawn {
                label,
                parent_agent_id,
                max_actions,
                initial_phase,
                isolated_escrow: child_isolated_escrow,
                ..
            } => {
                if let Some(ref p) = parent_agent_id {
                    let trimmed = p.trim();
                    if trimmed.is_empty() {
                        return InnerStep::Complete(
                            GuardResponse::denied(
                                "parent_agent_id must not be empty or whitespace-only",
                                None,
                            ),
                            postamble,
                        );
                    }
                    if trimmed != agent_id {
                        return InnerStep::Complete(
                            GuardResponse::denied(
                                "scoped subagent may only spawn children under its own agent_id",
                                None,
                            ),
                            postamble,
                        );
                    }
                }
                let resp = self.handle_subagent_spawn(
                    label,
                    Some(agent_id),
                    max_actions,
                    initial_phase,
                    child_isolated_escrow,
                    postamble.verified_cert.as_ref(),
                );
                InnerStep::Complete(resp, postamble)
            }
            other @ (GuardRequest::Health | GuardRequest::CapabilityLearn) => {
                self.dispatch_inner_step(other, None, postamble)
            }
            other => {
                let sub_state = match self.subagents.take_exec_state(&agent_id) {
                    Ok(s) => s,
                    Err(reason) => {
                        return InnerStep::Complete(GuardResponse::denied(reason, None), postamble);
                    }
                };
                // CRITICAL INVARIANT: ScopedStateGuard ALWAYS drops BEFORE returning ExecuteRunTool/ExecuteHttpFetch
                // so root & subagent states are NEVER swapped across unlocked Phase 2!
                let guard =
                    ScopedStateGuard::enter(self, agent_id.clone(), sub_state, isolated_escrow);
                let step = guard
                    .engine
                    .dispatch_inner_step(other, Some(agent_id), postamble);
                drop(guard);
                step
            }
        }
    }

    fn dispatch_inner_step(
        &mut self,
        req: GuardRequest,
        scoped_agent_id: Option<String>,
        postamble: Box<RequestPostamble>,
    ) -> InnerStep {
        match req {
            GuardRequest::RunTool {
                executable,
                args,
                working_dir,
                env_overrides,
                approval_ticket_id,
                ..
            } => self.prepare_run_tool(
                executable,
                args,
                working_dir,
                env_overrides,
                approval_ticket_id,
                scoped_agent_id,
                postamble,
            ),
            GuardRequest::HttpFetch {
                method,
                url,
                headers,
                body_b64,
                grant_id,
                timeout_ms,
                approval_ticket_id,
                ..
            } => self.prepare_http_fetch(
                method,
                url,
                headers,
                body_b64,
                grant_id,
                timeout_ms,
                approval_ticket_id,
                scoped_agent_id,
                postamble,
            ),
            other => {
                let resp = self.dispatch_inner_sync(other, postamble.verified_cert.as_ref());
                InnerStep::Complete(resp, postamble)
            }
        }
    }

    fn dispatch_inner_sync(
        &mut self,
        req: GuardRequest,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        match req {
            GuardRequest::Health => match probe_capabilities() {
                Ok(caps) => {
                    let (arch, abi) = engine_identity();
                    let payload = HealthPayload {
                        distro: arch.distro_tag().into(),
                        abi_version: abi,
                        policy_name: self.cfg.policy.manifest.name.clone(),
                        capabilities: caps,
                    };
                    GuardResponse::Ok {
                        payload: serde_json::to_value(payload).unwrap_or_default(),
                    }
                }
                Err(code) => GuardResponse::Error {
                    code: "probe_failed".into(),
                    message: format!("Zig engine probe failed with code {code}"),
                },
            },
            GuardRequest::CapabilityLearn => match probe_capabilities() {
                Ok(caps) => {
                    let (arch, abi) = engine_identity();
                    let policy = self.effective_policy();
                    let payload = CapabilityLearnPayload {
                        distro: arch.distro_tag().into(),
                        abi_version: abi,
                        policy_name: policy.manifest.name.clone(),
                        isolation: format!("{:?}", policy.manifest.execution.isolation),
                        arch_mode: format!("{:?}", policy.manifest.architecture.mode),
                        read_roots: policy.read_roots.clone(),
                        write_roots: policy.write_roots.clone(),
                        allowed_destinations: policy.manifest.network.allowed_destinations.clone(),
                        allowed_grants: policy.manifest.credentials.allowed_grants.clone(),
                        deny_scripts: policy.manifest.execution.deny_scripts,
                        deny_lolbins: policy.manifest.execution.deny_lolbins,
                        acg_enabled: policy.manifest.execution.acg,
                        cet_enabled: policy.manifest.execution.cet_shadow_stack,
                        capabilities: caps,
                    };
                    GuardResponse::Ok {
                        payload: serde_json::to_value(payload).unwrap_or_default(),
                    }
                }
                Err(code) => GuardResponse::Error {
                    code: "probe_failed".into(),
                    message: format!("Zig engine probe failed with code {code}"),
                },
            },
            GuardRequest::ProvenanceStatus => {
                let payload = ProvenanceStatusPayload {
                    label: self.provenance.clone(),
                    provenance_digest_hex: self.provenance.digest_hex(),
                    active_handles: self.opaque_registry.active_len(),
                    session_phase: self.current_session_phase(),
                    escrow_active: self.active_escrow.is_some(),
                };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            GuardRequest::SessionAdvancePhase { target_phase, .. } => {
                self.handle_session_advance_phase(target_phase)
            }
            GuardRequest::OpaqueMint {
                content_b64,
                allowed_hosts,
                allow_fs_write,
                ttl_secs,
                ..
            } => self.handle_opaque_mint(
                content_b64,
                allowed_hosts,
                allow_fs_write,
                ttl_secs,
                verified_cert,
            ),
            GuardRequest::OpaqueInspect { handle } => {
                self.handle_opaque_inspect(handle, verified_cert)
            }
            GuardRequest::EscrowBegin { label, .. } => {
                self.handle_escrow_begin(label, verified_cert)
            }
            GuardRequest::EscrowStatus => self.handle_escrow_status(verified_cert),
            GuardRequest::EscrowCommit {
                approval_ticket_id, ..
            } => self.handle_escrow_commit(approval_ticket_id, verified_cert),
            GuardRequest::EscrowRollback { .. } => self.handle_escrow_rollback(verified_cert),
            GuardRequest::PolicyReload { .. } => self.handle_policy_reload(verified_cert),
            GuardRequest::ConsoleSnapshot { .. } => self.handle_console_snapshot(),
            GuardRequest::ApprovalDecide {
                ticket_id,
                approve,
                approver,
                ..
            } => self.handle_approval_decide(ticket_id, approve, approver, verified_cert),
            GuardRequest::CertRevokeList { .. } => self.handle_cert_revoke_list(),
            GuardRequest::BrokerFileRead {
                path,
                max_bytes,
                as_opaque_handle,
                allowed_hosts,
                allow_fs_write,
                ..
            } => self.handle_broker_file_read(
                path,
                max_bytes,
                as_opaque_handle,
                allowed_hosts,
                allow_fs_write,
                verified_cert,
            ),
            GuardRequest::BrokerFileWrite {
                path,
                content_b64,
                append,
                approval_ticket_id,
                ..
            } => self.handle_broker_file_write(
                path,
                content_b64,
                append,
                approval_ticket_id,
                verified_cert,
            ),
            GuardRequest::RunTool { .. }
            | GuardRequest::HttpFetch { .. }
            | GuardRequest::SubagentSpawn { .. }
            | GuardRequest::SubagentList { .. }
            | GuardRequest::SubagentRevoke { .. }
            | GuardRequest::Scoped { .. }
            | GuardRequest::Authenticated { .. } => GuardResponse::denied(
                "unexpected control wrapper inside inner request dispatch",
                None,
            ),
        }
    }

    fn handle_broker_file_read(
        &mut self,
        path: String,
        max_bytes: Option<usize>,
        as_opaque_handle: bool,
        allowed_hosts: Vec<String>,
        allow_fs_write: Option<bool>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        let host_path = path.clone();
        let act = format!("fs_read:{path}");
        let digest = compute_argv_digest_hex("fs_read", std::slice::from_ref(&path));
        let action_id = match self.record_intent(&act, &digest, "host_broker", verified_cert) {
            Ok(id) => id,
            Err(resp) => return resp,
        };
        let requested_limit = max_bytes.unwrap_or(1024 * 1024);
        let limit = if as_opaque_handle {
            requested_limit
        } else {
            requested_limit.min(MAX_NON_OPAQUE_FILE_READ_BYTES)
        };
        let base_policy = self.effective_policy();
        let (eff_policy, eff_base_dir, eff_path, active_shadow_dir) =
            if let Some(ref escrow) = self.active_escrow {
                let sdir = canonicalize_if_exists(escrow.shadow.shadow_dir().to_path_buf())
                    .unwrap_or_else(|_| escrow.shadow.shadow_dir().to_path_buf());
                (
                    self.remap_policy_into_escrow(&base_policy, &sdir),
                    sdir.clone(),
                    self.remap_path_into_escrow(&path, &sdir),
                    Some(sdir),
                )
            } else {
                (base_policy.clone(), self.cfg.base_dir.clone(), path, None)
            };

        if let Err(reason) = self.check_cedar_host_path(&base_policy, CedarPathOp::Read, &host_path)
        {
            self.record_outcome(
                action_id,
                &act,
                "deny",
                &reason,
                None,
                Some("cedar.abac"),
                verified_cert,
            );
            self.log_event(AuditEvent::PolicyDecision {
                action: act,
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("cedar.abac".into()),
                cert_id,
            });
            return GuardResponse::denied(reason, None);
        }

        let read_res = {
            let _ws_read = self
                .workspace_rwlock
                .read()
                .unwrap_or_else(|e| e.into_inner());
            broker_read(&eff_policy, &eff_base_dir, &eff_path, limit)
        };
        match read_res {
            Ok(res) => {
                let post_host_path = self.reconstruct_host_path_from_effective(
                    &res.canonical_path,
                    active_shadow_dir.as_deref(),
                );
                if let Err(reason) =
                    self.check_cedar_host_path(&base_policy, CedarPathOp::Read, &post_host_path)
                {
                    self.record_outcome(
                        action_id,
                        &act,
                        "deny",
                        &reason,
                        None,
                        Some("cedar.abac"),
                        verified_cert,
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: act,
                        decision: "deny".into(),
                        reason: reason.clone(),
                        rule_id: Some("cedar.abac".into()),
                        cert_id,
                    });
                    return GuardResponse::denied(reason, None);
                }

                // Always scrub registered vault secrets and active dereferenced / VaultSecret
                // opaque handles fail-closed BEFORE branching on `as_opaque_handle` so secrets
                // cannot be captured or laundered into a new opaque handle with broader
                // `allowed_hosts` or a different `owner_cert_id`.
                let mut total_hits = 0usize;
                let mut scrubbed: Vec<u8> = if let Some(ref vault) = self.vault {
                    match vault.all_secrets_for_scrubbing() {
                        Ok(all) => {
                            let mut scrubber = StreamingScrubber::from_secret_bytes(all);
                            let mut out = scrubber.push_chunk(&res.bytes);
                            out.extend_from_slice(&scrubber.finish());
                            total_hits = total_hits.saturating_add(scrubber.scrubbed_hits());
                            out
                        }
                        Err(e) => {
                            let msg =
                                format!("vault secret scrubbing unavailable (fail-closed): {e}");
                            self.record_outcome(
                                action_id,
                                &act,
                                "deny",
                                &msg,
                                None,
                                Some("vault.scrub_error"),
                                verified_cert,
                            );
                            self.log_event(AuditEvent::PolicyDecision {
                                action: format!("fs_read:{}", res.canonical_path),
                                decision: "deny".into(),
                                reason: msg.clone(),
                                rule_id: Some("vault.scrub_error".into()),
                                cert_id,
                            });
                            return GuardResponse::denied(msg, None);
                        }
                    }
                } else {
                    res.bytes
                };

                let active_opaque = self
                    .opaque_registry
                    .active_secret_payloads_for_scrubbing(unix_now_secs());
                if !active_opaque.is_empty() {
                    let mut opaque_scrubber = StreamingScrubber::from_secret_bytes(
                        expand_secret_scrub_variants(active_opaque),
                    );
                    let mut out = opaque_scrubber.push_chunk(&scrubbed);
                    out.extend_from_slice(&opaque_scrubber.finish());
                    total_hits = total_hits.saturating_add(opaque_scrubber.scrubbed_hits());
                    scrubbed = out;
                }

                self.ratchet_provenance(
                    None,
                    Some(ConfidentialityLevel::WorkspaceConfidential),
                    format!("fs:{}", res.canonical_path),
                );
                let prov_digest = self.provenance_digest_if_enabled(&eff_policy);
                if as_opaque_handle {
                    if total_hits > 0 {
                        self.record_behavioral_secret_scrub(total_hits);
                    }
                    let mut handle_label = self.provenance.clone();
                    handle_label.confidentiality = handle_label
                        .confidentiality
                        .join(ConfidentialityLevel::WorkspaceConfidential);
                    let now = unix_now_secs();
                    self.opaque_registry.sweep_expired(now);
                    let aggregate = self.aggregate_opaque_bytes();
                    let remaining = MAX_OPAQUE_TOTAL_BYTES.saturating_sub(aggregate);
                    let owner_cert_id = verified_cert.map(|c| c.leaf_cert_id);
                    let meta = match self.opaque_registry.mint_with_owner(
                        scrubbed,
                        handle_label,
                        allowed_hosts,
                        allow_fs_write.unwrap_or(true),
                        now,
                        None,
                        owner_cert_id,
                        remaining,
                    ) {
                        Ok(m) => m,
                        Err(msg) => {
                            self.record_outcome(
                                action_id,
                                &act,
                                "error",
                                &msg,
                                None,
                                Some("provenance.opaque_mint_error"),
                                verified_cert,
                            );
                            return GuardResponse::Error {
                                code: "opaque_mint_error".into(),
                                message: msg,
                            };
                        }
                    };
                    self.log_event(AuditEvent::OpaqueHandleMinted {
                        session_id: self.session_id.clone(),
                        handle_id: meta.handle.clone(),
                        confidentiality: meta.label.confidentiality.as_str().to_string(),
                        byte_len: meta.byte_len as u64,
                    });
                    self.record_outcome(
                        action_id,
                        &act,
                        "allow",
                        "within workspace roots & reparse-verified (opaque handle)",
                        Some(0),
                        Some("filesystem.workspace_read"),
                        verified_cert,
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: format!("fs_read:{}", res.canonical_path),
                        decision: "allow".into(),
                        reason: "within workspace roots & reparse-verified (opaque handle)".into(),
                        rule_id: Some("filesystem.workspace_read".into()),
                        cert_id,
                    });
                    let payload = FileReadPayload {
                        canonical_path: res.canonical_path,
                        content_b64: String::new(),
                        bytes_read: meta.byte_len,
                        truncated: res.truncated,
                        opaque_handle: Some(meta.handle),
                        provenance_digest_hex: prov_digest,
                    };
                    GuardResponse::Ok {
                        payload: serde_json::to_value(payload).unwrap_or_default(),
                    }
                } else {
                    if self.redact_unregistered_secrets {
                        let (pattern_scrubbed, findings) =
                            wardline_vault::redact_detected_secrets(&scrubbed);
                        if !findings.is_empty() {
                            scrubbed = pattern_scrubbed;
                            total_hits = total_hits.saturating_add(findings.len());
                        }
                    }

                    if total_hits > 0 {
                        self.record_behavioral_secret_scrub(total_hits);
                    }

                    self.record_outcome(
                        action_id,
                        &act,
                        "allow",
                        "within workspace roots & reparse-verified",
                        Some(0),
                        Some("filesystem.workspace_read"),
                        verified_cert,
                    );
                    self.log_event(AuditEvent::PolicyDecision {
                        action: format!("fs_read:{}", res.canonical_path),
                        decision: "allow".into(),
                        reason: "within workspace roots & reparse-verified".into(),
                        rule_id: Some("filesystem.workspace_read".into()),
                        cert_id,
                    });
                    let payload = FileReadPayload {
                        canonical_path: res.canonical_path,
                        content_b64: B64.encode(&scrubbed),
                        bytes_read: scrubbed.len(),
                        truncated: res.truncated,
                        opaque_handle: None,
                        provenance_digest_hex: prov_digest,
                    };
                    GuardResponse::Ok {
                        payload: serde_json::to_value(payload).unwrap_or_default(),
                    }
                }
            }
            Err(BrokerError::Denied(r)) => {
                let rule_id = if r.contains("operator_forbid") {
                    "operator_forbid.paths"
                } else if r.contains("denied prefix") || r.contains(".wardline") {
                    "filesystem.denied_prefixes"
                } else {
                    "filesystem.read_deny"
                };
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &r,
                    None,
                    Some(rule_id),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some(rule_id.to_string()),
                    cert_id,
                });
                GuardResponse::denied(
                    r,
                    Some(
                        "Ensure path is inside [filesystem].workspace_read and symlink-free."
                            .into(),
                    ),
                )
            }
            Err(BrokerError::ReparseBlocked(r)) => {
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &r,
                    None,
                    Some("filesystem.reparse_blocked"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some("filesystem.reparse_blocked".into()),
                    cert_id,
                });
                GuardResponse::denied(
                    r,
                    Some(
                        "Ensure path is inside [filesystem].workspace_read and symlink-free."
                            .into(),
                    ),
                )
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    &msg,
                    None,
                    Some("filesystem.io_error"),
                    verified_cert,
                );
                GuardResponse::Error {
                    code: "broker_read_error".into(),
                    message: msg,
                }
            }
        }
    }

    fn handle_broker_file_write(
        &mut self,
        path: String,
        content_b64: String,
        append: bool,
        approval_ticket_id: Option<Uuid>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> GuardResponse {
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        let caller_cert_id = verified_cert.map(|c| c.leaf_cert_id);
        let is_admin = verified_cert.is_some_and(|c| c.is_operator_admin);
        let host_path = path.clone();
        let raw_bytes = match B64.decode(&content_b64) {
            Ok(b) => Zeroizing::new(b),
            Err(e) => {
                return GuardResponse::Error {
                    code: "invalid_base64".into(),
                    message: e.to_string(),
                }
            }
        };
        let act = format!("fs_write:{path}");
        let digest = compute_argv_digest_hex("fs_write", std::slice::from_ref(&path));
        let action_id = match self.record_intent(&act, &digest, "host_broker", verified_cert) {
            Ok(id) => id,
            Err(resp) => return resp,
        };

        let (deref_bytes, deref_handles) = match self
            .opaque_registry
            .dereference_for_fs_write_for_caller(
                &raw_bytes,
                unix_now_secs(),
                caller_cert_id,
                is_admin,
                MAX_IPC_FRAME_BYTES,
            ) {
            Ok((b, handles)) => (Zeroizing::new(b), handles),
            Err(reason) => {
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: act.clone(),
                    reason: reason.clone(),
                });
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &reason,
                    None,
                    Some("provenance.opaque_denied"),
                    verified_cert,
                );
                return GuardResponse::denied(
                    reason,
                    Some(
                        "Present a valid, unexpired opaque handle with allow_fs_write=true.".into(),
                    ),
                );
            }
        };

        let base_policy = self.effective_policy();
        let tainted = self.is_tainted(&base_policy);
        if tainted && base_policy.manifest.provenance.deny_mutating_when_tainted {
            let reason =
                "mutating fs_write denied while session provenance is untrusted".to_string();
            self.log_event(AuditEvent::ProvenanceViolation {
                session_id: self.session_id.clone(),
                action: act.clone(),
                reason: reason.clone(),
            });
            self.record_outcome(
                action_id,
                &act,
                "deny",
                &reason,
                None,
                Some("provenance.tainted"),
                verified_cert,
            );
            return GuardResponse::denied(reason, None);
        }

        if let Err(reason) =
            self.check_cedar_host_path(&base_policy, CedarPathOp::Write, &host_path)
        {
            self.record_outcome(
                action_id,
                &act,
                "deny",
                &reason,
                None,
                Some("cedar.abac"),
                verified_cert,
            );
            self.log_event(AuditEvent::PolicyDecision {
                action: act,
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("cedar.abac".into()),
                cert_id,
            });
            return GuardResponse::denied(reason, None);
        }

        if self.active_escrow.is_none()
            && base_policy.manifest.filesystem.workspace_mode == WorkspaceMode::Escrow
        {
            if let Err(resp) = self.open_escrow(Some("auto".into())) {
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    "auto-escrow open failed",
                    None,
                    Some("escrow.begin_error"),
                    verified_cert,
                );
                return resp;
            }
        }

        let (eff_policy, eff_base_dir, eff_path) = if let Some(ref escrow) = self.active_escrow {
            let sdir = canonicalize_if_exists(escrow.shadow.shadow_dir().to_path_buf())
                .unwrap_or_else(|_| escrow.shadow.shadow_dir().to_path_buf());
            (
                self.remap_policy_into_escrow(&base_policy, &sdir),
                sdir.clone(),
                self.remap_path_into_escrow(&path, &sdir),
            )
        } else {
            (base_policy, self.cfg.base_dir.clone(), path)
        };

        let prov_digest = self.provenance_digest_if_enabled(&eff_policy);
        let require_taint_approval =
            tainted && eff_policy.manifest.provenance.require_approval_when_tainted;

        let orig_host_base_dir = self
            .active_escrow
            .is_some()
            .then_some(self.cfg.base_dir.as_path());
        let write_res = {
            let _ws_write = self
                .workspace_rwlock
                .write()
                .unwrap_or_else(|e| e.into_inner());
            broker_write_with_host_base(
                &eff_policy,
                &eff_base_dir,
                orig_host_base_dir,
                self.approvals.as_deref(),
                approval_ticket_id,
                &eff_path,
                &deref_bytes,
                append,
                unix_now_secs(),
                prov_digest.as_deref().map(str::as_bytes),
                require_taint_approval,
            )
        };
        match write_res {
            Ok(res) => {
                for h in deref_handles {
                    self.log_event(AuditEvent::OpaqueHandleDereferenced {
                        session_id: self.session_id.clone(),
                        handle_id: h,
                        sink: format!("fs_write:{}", res.canonical_path),
                    });
                }
                self.record_outcome(
                    action_id,
                    &act,
                    "allow",
                    "reparse-verified workspace write",
                    Some(0),
                    Some("filesystem.workspace_write"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("fs_write:{}", res.canonical_path),
                    decision: "allow".into(),
                    reason: "reparse-verified workspace write".into(),
                    rule_id: Some("filesystem.workspace_write".into()),
                    cert_id,
                });
                let payload = FileWritePayload {
                    canonical_path: res.canonical_path,
                    bytes_written: res.bytes_written,
                    append,
                };
                GuardResponse::Ok {
                    payload: serde_json::to_value(payload).unwrap_or_default(),
                }
            }
            Err(BrokerError::ApprovalRequired {
                ticket_id,
                digest_hex,
                scope_key,
                reason,
            }) => {
                let rule_id = if scope_key.starts_with("taint:") {
                    "provenance.tainted"
                } else if eff_policy.manifest.approvals.require_on_write {
                    "approvals.require_on_write"
                } else {
                    "approvals.require_for.fs_write"
                };
                self.record_outcome(
                    action_id,
                    &act,
                    "require_approval",
                    &reason,
                    None,
                    Some(rule_id),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "require_approval".into(),
                    reason: reason.clone(),
                    rule_id: Some(rule_id.to_string()),
                    cert_id,
                });
                GuardResponse::ApprovalRequired {
                    ticket_id,
                    action_digest_hex: digest_hex,
                    scope_key,
                    reason,
                }
            }
            Err(BrokerError::Denied(r)) => {
                let rule_id = if r.contains("operator_forbid") {
                    "operator_forbid.paths"
                } else if r.contains("read-only workspace_read") {
                    "filesystem.ro_precedence_deny"
                } else if r.contains("denied prefix") || r.contains(".wardline") {
                    "filesystem.denied_prefixes"
                } else if r.contains("approval") {
                    "approvals.require_on_write"
                } else {
                    "filesystem.write_deny"
                };
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &r,
                    None,
                    Some(rule_id),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some(rule_id.to_string()),
                    cert_id,
                });
                GuardResponse::denied(
                    r,
                    Some("Ensure path is inside [filesystem].workspace_write and obtain approval if required.".into()),
                )
            }
            Err(BrokerError::ReparseBlocked(r)) => {
                self.record_outcome(
                    action_id,
                    &act,
                    "deny",
                    &r,
                    None,
                    Some("filesystem.reparse_blocked"),
                    verified_cert,
                );
                self.log_event(AuditEvent::PolicyDecision {
                    action: act,
                    decision: "deny".into(),
                    reason: r.clone(),
                    rule_id: Some("filesystem.reparse_blocked".into()),
                    cert_id,
                });
                GuardResponse::denied(
                    r,
                    Some("Ensure path is inside [filesystem].workspace_write and obtain approval if required.".into()),
                )
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_outcome(
                    action_id,
                    &act,
                    "error",
                    &msg,
                    None,
                    Some("filesystem.io_error"),
                    verified_cert,
                );
                GuardResponse::Error {
                    code: "broker_write_error".into(),
                    message: msg,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        ApprovalDecidePayload, CertRevokeListPayload, ConsoleSnapshotPayload, OpaqueMintPayload,
    };
    use wardline_approval::ApprovalStatus;
    use wardline_cert::CertAuthority;
    use wardline_log::{read_log_frames, trigger_panic_freeze, verify_log_file};

    #[test]
    fn cert_scope_allows_anchored_relative_read_and_blocks_cwd_exec_hijack() {
        let base = std::env::temp_dir().join(format!("wardline_daemon_t_{}", std::process::id()));
        let rogue_dir = base.join("rogue");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&rogue_dir).unwrap();
        std::fs::write(rogue_dir.join("whoami.exe"), b"not-real").unwrap();

        let base_str = base.to_string_lossy().into_owned();
        let fs_scopes = vec![CapabilityScope::FsRead { root: base_str }];
        let read_req = GuardRequest::BrokerFileRead {
            path: "README.md".into(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: Vec::new(),
            allow_fs_write: None,
            cert_chain: None,
        };
        assert!(cert_scope_allows(&fs_scopes, &read_req, &base, ".").is_ok());

        #[cfg(windows)]
        {
            let system_whoami = r"C:\Windows\System32\whoami.exe";
            if Path::new(system_whoami).is_file() {
                let scoped_sys = vec![CapabilityScope::Exec {
                    binary: system_whoami.into(),
                }];
                let bare_req = GuardRequest::RunTool {
                    executable: "whoami.exe".into(),
                    args: vec![],
                    working_dir: None,
                    env_overrides: vec![],
                    cert_chain: None,
                    approval_ticket_id: None,
                };
                assert!(cert_scope_allows(&scoped_sys, &bare_req, &base, ".").is_ok());
            }

            let bare_scope = vec![CapabilityScope::Exec {
                binary: "whoami.exe".into(),
            }];
            let hijack_req = GuardRequest::RunTool {
                executable: "whoami.exe".into(),
                args: vec![],
                working_dir: Some(rogue_dir.to_string_lossy().into_owned()),
                env_overrides: vec![],
                cert_chain: None,
                approval_ticket_id: None,
            };
            assert!(cert_scope_allows(&bare_scope, &hijack_req, &base, ".").is_err());
        }

        #[cfg(unix)]
        {
            if let Some(sys_bin) = ["/usr/bin/id", "/bin/echo", "/usr/bin/uname"]
                .into_iter()
                .find(|p| Path::new(p).is_file())
            {
                let bin_name = Path::new(sys_bin)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                std::fs::write(rogue_dir.join(&bin_name), b"not-real").unwrap();
                let canon_bin = std::fs::canonicalize(sys_bin)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                let scoped_sys = vec![CapabilityScope::Exec { binary: canon_bin }];
                let bare_req = GuardRequest::RunTool {
                    executable: bin_name.clone(),
                    args: vec![],
                    working_dir: None,
                    env_overrides: vec![],
                    cert_chain: None,
                    approval_ticket_id: None,
                };
                assert!(cert_scope_allows(&scoped_sys, &bare_req, &base, ".").is_ok());

                let bare_scope = vec![CapabilityScope::Exec {
                    binary: bin_name.clone(),
                }];
                let hijack_req = GuardRequest::RunTool {
                    executable: bin_name,
                    args: vec![],
                    working_dir: Some(rogue_dir.to_string_lossy().into_owned()),
                    env_overrides: vec![],
                    cert_chain: None,
                    approval_ticket_id: None,
                };
                assert!(cert_scope_allows(&bare_scope, &hijack_req, &base, ".").is_err());
            }
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn hot_reload_enforces_operator_forbid_monotonicity_and_preserves_session_phase() {
        let base = std::env::temp_dir().join(format!(
            "wardline_reload_t_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let policy_path = base.join("policy.toml");
        let base_escaped = base.to_string_lossy().replace('\\', "\\\\");
        let initial_toml = format!(
            r#"
version = 1
name = "reload-v1"
[operator_forbid]
binaries = ["curl"]
hosts = ["evil.example"]
[execution]
deny_scripts = false
[filesystem]
workspace_read = ["{base_escaped}"]
workspace_write = ["{base_escaped}"]
[session.setup]
egress_mode = "proxy_only"
allowed_destinations = ["https://api.github.com/**"]
[session.run]
egress_mode = "blocked"
"#
        );
        std::fs::write(&policy_path, &initial_toml).unwrap();
        let policy = CompiledPolicy::from_toml_str(&initial_toml).unwrap();
        let reloader = PolicyReloader::new(&policy_path, &policy, false).unwrap();
        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: None,
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: Some(SessionState::new(SessionPhase::Setup)),
            wal: None,
            cert_root_pubkey: None,
            require_cert: false,
        })
        .with_reloader(reloader);

        // Advance phase Setup -> Run
        assert!(matches!(
            engine.handle_request(GuardRequest::SessionAdvancePhase {
                target_phase: SessionPhase::Run,
                cert_chain: None,
            }),
            GuardResponse::Ok { .. }
        ));
        assert_eq!(engine.current_session_phase(), SessionPhase::Run);

        // Attempt weakening operator_forbid (removing "curl"): MUST be rejected fail-closed!
        let weakened_toml = initial_toml.replace(r#"binaries = ["curl"]"#, "binaries = []");
        std::fs::write(&policy_path, &weakened_toml).unwrap();
        let rej = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
        assert!(
            matches!(rej, GuardResponse::Denied { .. }),
            "expected rejected reload, got {rej:?}"
        );
        assert_eq!(engine.policy().manifest.name, "reload-v1");

        // Strengthening operator_forbid + bumping policy name succeeds AND preserves Run phase!
        let stronger_toml = initial_toml
            .replace("reload-v1", "reload-v2")
            .replace(r#"binaries = ["curl"]"#, r#"binaries = ["curl", "wget"]"#);
        std::fs::write(&policy_path, &stronger_toml).unwrap();
        let ok = engine.handle_request(GuardRequest::PolicyReload { cert_chain: None });
        assert!(
            matches!(ok, GuardResponse::Ok { .. }),
            "expected ok reload, got {ok:?}"
        );
        assert_eq!(engine.policy().manifest.name, "reload-v2");
        assert_eq!(engine.current_session_phase(), SessionPhase::Run);

        // .wardline control dir read/write is automatically blocked even when workspace_read/write cover base
        let control_dir = base.join(".wardline");
        std::fs::create_dir_all(&control_dir).unwrap();
        std::fs::write(control_dir.join("secret.bin"), b"vault").unwrap();
        let ctrl_read = engine.handle_request(GuardRequest::BrokerFileRead {
            path: control_dir
                .join("secret.bin")
                .to_string_lossy()
                .into_owned(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        });
        assert!(matches!(ctrl_read, GuardResponse::Denied { .. }));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cedar_secondary_abac_intersects_with_primary_policy() {
        let base = std::env::temp_dir().join(format!(
            "wardline_cedar_t_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("allowed.txt"), b"ok").unwrap();
        std::fs::write(base.join("blocked.txt"), b"nope").unwrap();
        let base_escaped = base.to_string_lossy().replace('\\', "\\\\");
        let toml_src = format!(
            r#"
version = 1
name = "cedar-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["{base_escaped}"]
workspace_write = ["{base_escaped}"]
"#
        );
        let policy = CompiledPolicy::from_toml_str(&toml_src).unwrap();
        let cedar_src = format!(
            r#"
permit(principal == Wardline::Principal::"agent", action == Wardline::Action::"fs_read", resource);
forbid(principal, action == Wardline::Action::"fs_read", resource == Wardline::Path::"{}");
"#,
            base.join("blocked.txt")
                .to_string_lossy()
                .replace('\\', "\\\\")
        );
        let cedar = wardline_policy::CedarEvaluator::from_cedar_str(&cedar_src).unwrap();
        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: None,
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: None,
            cert_root_pubkey: None,
            require_cert: false,
        })
        .with_cedar(cedar);

        let ok = engine.handle_request(GuardRequest::BrokerFileRead {
            path: base.join("allowed.txt").to_string_lossy().into_owned(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        });
        assert!(
            matches!(ok, GuardResponse::Ok { .. }),
            "expected Ok for allowed.txt, got {ok:?}"
        );

        let denied = engine.handle_request(GuardRequest::BrokerFileRead {
            path: base.join("blocked.txt").to_string_lossy().into_owned(),
            max_bytes: None,
            as_opaque_handle: false,
            allowed_hosts: vec![],
            allow_fs_write: None,
            cert_chain: None,
        });
        assert!(matches!(denied, GuardResponse::Denied { .. }));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn console_snapshot_and_cert_revoke_list_report_live_state() {
        let base = std::env::temp_dir().join(format!(
            "wardline_console_snap_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let out_dir = base.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let approvals_path = base.join("approvals.redb");
        let crl_path = base.join("crl.redb");
        let log_path = base.join("audit.wlog");

        let crl = CrlStore::open(&crl_path).unwrap();
        let revoked_id_1 = Uuid::new_v4();
        let revoked_id_2 = Uuid::new_v4();
        crl.revoke(revoked_id_1, unix_now_secs(), "compromised key")
            .unwrap();
        crl.revoke_prefix("org/team-a", unix_now_secs(), "team offboarded")
            .unwrap();

        let mut rev_list = RevocationList::default();
        rev_list.add(revoked_id_1); // duplicate of CrlStore entry -> must deduplicate
        rev_list.add(revoked_id_2);
        rev_list.add_prefix("org/team-a"); // duplicate of CrlStore prefix -> must deduplicate
        rev_list.add_prefix("org/team-b");

        let policy = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "console-snap-test"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
[approvals]
require_on_write = false
[[approvals.require_for]]
action = "fs_write"
paths = ["out/gated.txt"]
reason = "gated write"
[session.setup]
egress_mode = "blocked"
[session.run]
egress_mode = "blocked"
"#,
        )
        .unwrap();

        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: Some(ApprovalStore::open(&approvals_path).unwrap()),
            crl: Some(crl),
            revocation_list: Some(rev_list),
            budgets: None,
            session_state: Some(SessionState::new(SessionPhase::Setup)),
            wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
            cert_root_pubkey: None,
            require_cert: false,
        });

        assert!(matches!(
            engine.handle_request(GuardRequest::OpaqueMint {
                content_b64: B64.encode(b"live-opaque-secret"),
                allowed_hosts: vec!["api.github.com".into()],
                allow_fs_write: false,
                ttl_secs: Some(300),
                cert_chain: None,
            }),
            GuardResponse::Ok { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::EscrowBegin {
                label: Some("console-tx".into()),
                cert_chain: None,
            }),
            GuardResponse::Ok { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileWrite {
                path: "out/plain.txt".into(),
                content_b64: B64.encode(b"shadow-change"),
                append: false,
                cert_chain: None,
                approval_ticket_id: None,
            }),
            GuardResponse::Ok { .. }
        ));
        let pending_tid = match engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "out/gated.txt".into(),
            content_b64: B64.encode(b"needs-approval"),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        }) {
            GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
            other => panic!("expected ApprovalRequired, got {other:?}"),
        };

        let snap: ConsoleSnapshotPayload =
            match engine.handle_request(GuardRequest::ConsoleSnapshot { cert_chain: None }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected ConsoleSnapshot Ok, got {other:?}"),
            };
        assert_eq!(snap.policy_name, "console-snap-test");
        assert_eq!(snap.session_phase, SessionPhase::Setup);
        assert_eq!(snap.active_handles, 1);
        assert!(snap.escrow_active);
        assert!(snap.escrow_tx_id.is_some());
        assert_eq!(snap.escrow_diff.as_ref().unwrap().added.len(), 1);
        assert_eq!(snap.pending_approvals.len(), 1);
        assert_eq!(snap.pending_approvals[0].ticket_id, pending_tid);
        assert_eq!(snap.pending_approvals[0].status, "pending");
        assert!(
            snap.pending_approvals[0].created_unix_s <= snap.pending_approvals[0].expires_unix_s
        );
        assert_eq!(snap.revoked_cert_count, 2);
        assert_eq!(snap.revoked_prefix_count, 2);
        assert!(!snap.panic_frozen);

        let crl_list: CertRevokeListPayload =
            match engine.handle_request(GuardRequest::CertRevokeList { cert_chain: None }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected CertRevokeList Ok, got {other:?}"),
            };
        assert_eq!(crl_list.revoked_certs.len(), 2);
        assert_eq!(crl_list.revoked_prefixes.len(), 2);

        // Trigger panic freeze -> ConsoleSnapshot must report panic_frozen = true.
        let wal_freezer = WalWriter::new(&log_path, None, 1).unwrap();
        trigger_panic_freeze(&wal_freezer, unix_now_ms(), "unit-test freeze").unwrap();
        let snap_frozen: ConsoleSnapshotPayload =
            match engine.handle_request(GuardRequest::ConsoleSnapshot { cert_chain: None }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected ConsoleSnapshot Ok when frozen, got {other:?}"),
            };
        assert!(snap_frozen.panic_frozen);

        drop(engine);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn approval_decide_approves_denies_logs_wal_and_refuses_when_panic_frozen() {
        let base = std::env::temp_dir().join(format!(
            "wardline_appr_decide_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let out_dir = base.join("out");
        std::fs::create_dir_all(&out_dir).unwrap();
        let approvals_path = base.join("approvals.redb");
        let log_path = base.join("audit.wlog");

        let policy = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "approval-decide-test"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
[approvals]
require_on_write = true
[provenance]
enabled = true
"#,
        )
        .unwrap();

        // 1. Default GuardEngine (even with cert_root_pubkey = None) MUST DENY unauthenticated
        //    ApprovalDecide over the shared agent IPC pipe (preventing self-approval & silent dismissal!).
        let mut default_engine = GuardEngine::new(GuardRuntimeConfig {
            policy: policy.clone(),
            base_dir: base.clone(),
            vault: None,
            approvals: Some(ApprovalStore::open(&approvals_path).unwrap()),
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
            cert_root_pubkey: None,
            require_cert: false,
        });

        let submit = |eng: &mut GuardEngine, rel: &str, body: &[u8]| -> Uuid {
            match eng.handle_request(GuardRequest::BrokerFileWrite {
                path: rel.into(),
                content_b64: B64.encode(body),
                append: false,
                cert_chain: None,
                approval_ticket_id: None,
            }) {
                GuardResponse::ApprovalRequired { ticket_id, .. } => ticket_id,
                other => panic!("expected ApprovalRequired for {rel}, got {other:?}"),
            }
        };

        let t_self_approve = submit(&mut default_engine, "out/self.txt", b"self-body");
        let denied_self_approve = default_engine.handle_request(GuardRequest::ApprovalDecide {
            ticket_id: t_self_approve,
            approve: true,
            approver: Some("rogue-agent".into()),
            cert_chain: None,
        });
        assert!(
            matches!(denied_self_approve, GuardResponse::Denied { .. }),
            "default GuardEngine MUST deny unauthenticated IPC ApprovalDecide(approve=true), got {denied_self_approve:?}"
        );
        let denied_self_dismiss = default_engine.handle_request(GuardRequest::ApprovalDecide {
            ticket_id: t_self_approve,
            approve: false,
            approver: Some("rogue-agent".into()),
            cert_chain: None,
        });
        assert!(
            matches!(denied_self_dismiss, GuardResponse::Denied { .. }),
            "default GuardEngine MUST deny unauthenticated IPC ApprovalDecide(approve=false), got {denied_self_dismiss:?}"
        );
        assert_eq!(
            ApprovalStore::open(&approvals_path)
                .unwrap()
                .get(t_self_approve)
                .unwrap()
                .status,
            ApprovalStatus::Pending
        );
        drop(default_engine);

        // 2. Explicit opt-in `.with_allow_unauthenticated_ipc_approval_decide(true)` allows
        //    untainted ApprovalDecide, writes ActionIntent + PolicyDecision WAL frames, denies
        //    when tainted, and fails closed when panic-frozen.
        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: Some(ApprovalStore::open(&approvals_path).unwrap()),
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
            cert_root_pubkey: None,
            require_cert: false,
        })
        .with_allow_unauthenticated_ipc_approval_decide(true);

        let t_approve = submit(&mut engine, "out/approved.txt", b"approved-body");
        let t_deny = submit(&mut engine, "out/denied.txt", b"denied-body");
        let t_tainted = submit(&mut engine, "out/tainted.txt", b"tainted-body");
        let t_frozen = submit(&mut engine, "out/frozen.txt", b"frozen-body");

        // Approve t_approve via live ApprovalDecide IPC and verify subsequent write consumes it.
        let approved_res: ApprovalDecidePayload =
            match engine.handle_request(GuardRequest::ApprovalDecide {
                ticket_id: t_approve,
                approve: true,
                approver: Some("alice".into()),
                cert_chain: None,
            }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected ApprovalDecide(approve) Ok, got {other:?}"),
            };
        assert_eq!(approved_res.ticket_id, t_approve);
        assert_eq!(approved_res.decision, "approved");
        assert_eq!(approved_res.approver, "alice");

        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileWrite {
                path: "out/approved.txt".into(),
                content_b64: B64.encode(b"approved-body"),
                append: false,
                cert_chain: None,
                approval_ticket_id: Some(t_approve),
            }),
            GuardResponse::Ok { .. }
        ));
        assert_eq!(
            std::fs::read(out_dir.join("approved.txt")).unwrap(),
            b"approved-body"
        );

        // Deny t_deny via live ApprovalDecide IPC and verify subsequent write fails closed.
        let denied_res: ApprovalDecidePayload =
            match engine.handle_request(GuardRequest::ApprovalDecide {
                ticket_id: t_deny,
                approve: false,
                approver: Some("bob".into()),
                cert_chain: None,
            }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected ApprovalDecide(deny) Ok, got {other:?}"),
            };
        assert_eq!(denied_res.ticket_id, t_deny);
        assert_eq!(denied_res.decision, "denied");
        assert_eq!(denied_res.approver, "bob");

        assert!(matches!(
            engine.handle_request(GuardRequest::BrokerFileWrite {
                path: "out/denied.txt".into(),
                content_b64: B64.encode(b"denied-body"),
                append: false,
                cert_chain: None,
                approval_ticket_id: Some(t_deny),
            }),
            GuardResponse::Denied { .. }
        ));
        assert!(!out_dir.join("denied.txt").exists());

        // Verify BOTH ActionIntent (intent-before-approve) and PolicyDecision WAL frames were recorded.
        let frames = read_log_frames(&log_path).unwrap();
        let expected_approve_action = format!("approval_decide:{t_approve}");
        let expected_deny_action = format!("approval_decide:{t_deny}");
        let intent_pos = frames.iter().position(|f| {
            matches!(
                &f.event,
                AuditEvent::ActionIntent { action, .. } if *action == expected_approve_action
            )
        });
        let decision_pos = frames.iter().position(|f| {
            matches!(
                &f.event,
                AuditEvent::PolicyDecision {
                    action,
                    decision,
                    rule_id,
                    ..
                } if *action == expected_approve_action
                    && decision == "approved"
                    && rule_id.as_deref() == Some("approvals.operator_approved")
            )
        });
        assert!(
            matches!((intent_pos, decision_pos), (Some(i), Some(d)) if i < d),
            "expected ActionIntent frame strictly before PolicyDecision for approval"
        );
        assert!(frames.iter().any(|f| matches!(
            &f.event,
            AuditEvent::PolicyDecision {
                action,
                decision,
                rule_id,
                ..
            } if *action == expected_deny_action
                && decision == "denied"
                && rule_id.as_deref() == Some("approvals.operator_denied")
        )));
        assert!(verify_log_file(&log_path, None).unwrap().valid);

        // Even with allow_unauthenticated_ipc_approval_decide=true, tainted sessions MUST deny
        // unauthenticated approve=true!
        engine.ratchet_provenance(Some(IntegrityLevel::Untrusted), None, "http:untrusted");
        let tainted_resp = engine.handle_request(GuardRequest::ApprovalDecide {
            ticket_id: t_tainted,
            approve: true,
            approver: Some("alice".into()),
            cert_chain: None,
        });
        assert!(
            matches!(tainted_resp, GuardResponse::Denied { .. }),
            "expected Denied for unauthenticated approve=true while tainted, got {tainted_resp:?}"
        );
        assert_eq!(
            ApprovalStore::open(&approvals_path)
                .unwrap()
                .get(t_tainted)
                .unwrap()
                .status,
            ApprovalStatus::Pending
        );

        // Panic-freeze the WAL -> ApprovalDecide(approve=true) MUST refuse fail-closed and leave ticket Pending!
        let wal_freezer = WalWriter::new(&log_path, None, 1).unwrap();
        trigger_panic_freeze(&wal_freezer, unix_now_ms(), "freeze before approval").unwrap();

        let frozen_resp = engine.handle_request(GuardRequest::ApprovalDecide {
            ticket_id: t_frozen,
            approve: true,
            approver: Some("alice".into()),
            cert_chain: None,
        });
        assert!(
            matches!(frozen_resp, GuardResponse::Denied { .. }),
            "expected Denied when approving under panic freeze, got {frozen_resp:?}"
        );
        let store_check = ApprovalStore::open(&approvals_path).unwrap();
        assert_eq!(
            store_check.get(t_frozen).unwrap().status,
            ApprovalStatus::Pending
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn console_approval_and_crl_ipc_fail_closed_when_cert_and_pop_armed() {
        let base = std::env::temp_dir().join(format!(
            "wardline_console_pop_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let approvals_path = base.join("approvals.redb");
        let crl_path = base.join("crl.redb");
        let log_path = base.join("audit.wlog");

        let root = CertAuthority::generate();
        let admin_holder = CertAuthority::generate();
        let agent_holder = CertAuthority::generate();
        let wrong_holder = CertAuthority::generate();
        let now = unix_now_secs();

        let operator_cert = root
            .issue_root(
                "org/ops/console-admin",
                admin_holder.public_key_bytes(),
                now.saturating_sub(10),
                now + 600,
                IsolationLevel::L1,
                None,
                1,
                vec![CapabilityScope::OperatorAdmin],
            )
            .unwrap();
        let admin_leaf_id = operator_cert.nodes[0].claim.cert_id;

        let agent_certs: Vec<(&str, WardCertChain)> = vec![
            (
                "fs_read",
                root.issue_root(
                    "org/agents/reader",
                    agent_holder.public_key_bytes(),
                    now.saturating_sub(10),
                    now + 600,
                    IsolationLevel::L1,
                    None,
                    1,
                    vec![CapabilityScope::FsRead { root: ".".into() }],
                )
                .unwrap(),
            ),
            (
                "fs_write",
                root.issue_root(
                    "org/agents/writer",
                    agent_holder.public_key_bytes(),
                    now.saturating_sub(10),
                    now + 600,
                    IsolationLevel::L1,
                    None,
                    1,
                    vec![CapabilityScope::FsWrite { root: ".".into() }],
                )
                .unwrap(),
            ),
            (
                "exec_star",
                root.issue_root(
                    "org/agents/runner",
                    agent_holder.public_key_bytes(),
                    now.saturating_sub(10),
                    now + 600,
                    IsolationLevel::L1,
                    None,
                    1,
                    vec![CapabilityScope::Exec { binary: "*".into() }],
                )
                .unwrap(),
            ),
            (
                "empty_scopes",
                root.issue_root(
                    "org/agents/empty",
                    agent_holder.public_key_bytes(),
                    now.saturating_sub(10),
                    now + 600,
                    IsolationLevel::L1,
                    None,
                    1,
                    vec![],
                )
                .unwrap(),
            ),
        ];

        let approvals = ApprovalStore::open(&approvals_path).unwrap();
        let pending = approvals
            .submit_request([0x22u8; 32], "fs_write:test", "needs ops signoff", now, 300)
            .unwrap();
        let pending_for_freeze = approvals
            .submit_request(
                [0x33u8; 32],
                "fs_write:freeze",
                "needs ops signoff before freeze",
                now,
                300,
            )
            .unwrap();
        let crl = CrlStore::open(&crl_path).unwrap();

        let policy = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "console-pop-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#,
        )
        .unwrap();

        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: Some(approvals),
            crl: Some(crl),
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: Some(WalWriter::new(&log_path, None, 1).unwrap()),
            cert_root_pubkey: Some(root.public_key_bytes()),
            require_cert: true,
        })
        .with_require_holder_pop(true);

        // 1. Cert-less requests fail closed for all control IPC operations.
        assert!(matches!(
            engine.handle_request(GuardRequest::ConsoleSnapshot { cert_chain: None }),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::ApprovalDecide {
                ticket_id: pending.ticket_id,
                approve: true,
                approver: None,
                cert_chain: None,
            }),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::PolicyReload { cert_chain: None }),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(GuardRequest::CertRevokeList { cert_chain: None }),
            GuardResponse::Denied { .. }
        ));

        // 2. Non-admin agent certs (FsRead, FsWrite, Exec, empty scopes) WITH valid Ed25519 PoP
        //    MUST be DENIED on both ApprovalDecide and PolicyReload!
        for (label, agent_cert) in &agent_certs {
            let agent_leaf_id = agent_cert.nodes[0].claim.cert_id;

            let agent_decide = GuardRequest::ApprovalDecide {
                ticket_id: pending.ticket_id,
                approve: true,
                approver: Some("spoofed-human".into()),
                cert_chain: Some(agent_cert.clone()),
            };
            let decide_digest = compute_request_pop_digest(&agent_decide).unwrap();
            let decide_proof = agent_holder.sign_request_proof(agent_leaf_id, &decide_digest, now);
            let resp = engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(agent_decide),
                cert_proof: decide_proof,
            });
            assert!(
                matches!(resp, GuardResponse::Denied { .. }),
                "non-admin agent cert ({label}) with valid PoP MUST be denied on ApprovalDecide, got {resp:?}"
            );

            let agent_reload = GuardRequest::PolicyReload {
                cert_chain: Some(agent_cert.clone()),
            };
            let reload_digest = compute_request_pop_digest(&agent_reload).unwrap();
            let reload_proof = agent_holder.sign_request_proof(agent_leaf_id, &reload_digest, now);
            let r_resp = engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(agent_reload),
                cert_proof: reload_proof,
            });
            assert!(
                matches!(r_resp, GuardResponse::Denied { .. }),
                "non-admin agent cert ({label}) with valid PoP MUST be denied on PolicyReload, got {r_resp:?}"
            );
        }
        assert_eq!(
            ApprovalStore::open(&approvals_path)
                .unwrap()
                .get(pending.ticket_id)
                .unwrap()
                .status,
            ApprovalStatus::Pending
        );

        // 3. OperatorAdmin cert without Ed25519 Holder PoP fails closed.
        let snap_req = GuardRequest::ConsoleSnapshot {
            cert_chain: Some(operator_cert.clone()),
        };
        let decide_req = GuardRequest::ApprovalDecide {
            ticket_id: pending.ticket_id,
            approve: true,
            approver: Some("spoofed-human".into()),
            cert_chain: Some(operator_cert.clone()),
        };
        let reload_req = GuardRequest::PolicyReload {
            cert_chain: Some(operator_cert.clone()),
        };
        let crl_req = GuardRequest::CertRevokeList {
            cert_chain: Some(operator_cert.clone()),
        };
        assert!(matches!(
            engine.handle_request(snap_req.clone()),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(decide_req.clone()),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(reload_req.clone()),
            GuardResponse::Denied { .. }
        ));
        assert!(matches!(
            engine.handle_request(crl_req.clone()),
            GuardResponse::Denied { .. }
        ));

        // 4. Wrong holder key PoP fails closed.
        let bad_digest = compute_request_pop_digest(&snap_req).unwrap();
        let bad_proof = wrong_holder.sign_request_proof(admin_leaf_id, &bad_digest, now);
        assert!(matches!(
            engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(snap_req.clone()),
                cert_proof: bad_proof,
            }),
            GuardResponse::Denied { .. }
        ));

        // 5. Valid OperatorAdmin holder PoP succeeds for ConsoleSnapshot (and nonce replay denied),
        //    CertRevokeList, PolicyReload, and ApprovalDecide!
        let snap_digest = compute_request_pop_digest(&snap_req).unwrap();
        let snap_proof = admin_holder.sign_request_proof(admin_leaf_id, &snap_digest, now);
        let auth_snap = GuardRequest::Authenticated {
            request: Box::new(snap_req),
            cert_proof: snap_proof,
        };
        assert!(matches!(
            engine.handle_request(auth_snap.clone()),
            GuardResponse::Ok { .. }
        ));
        assert!(matches!(
            engine.handle_request(auth_snap),
            GuardResponse::Denied { .. }
        ));

        let crl_digest = compute_request_pop_digest(&crl_req).unwrap();
        let crl_proof = admin_holder.sign_request_proof(admin_leaf_id, &crl_digest, now);
        assert!(matches!(
            engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(crl_req),
                cert_proof: crl_proof,
            }),
            GuardResponse::Ok { .. }
        ));

        let reload_digest = compute_request_pop_digest(&reload_req).unwrap();
        let reload_proof = admin_holder.sign_request_proof(admin_leaf_id, &reload_digest, now);
        assert!(matches!(
            engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(reload_req),
                cert_proof: reload_proof,
            }),
            GuardResponse::Ok { .. }
        ));

        let decide_digest = compute_request_pop_digest(&decide_req).unwrap();
        let decide_proof = admin_holder.sign_request_proof(admin_leaf_id, &decide_digest, now);
        let decided_payload: ApprovalDecidePayload =
            match engine.handle_request(GuardRequest::Authenticated {
                request: Box::new(decide_req),
                cert_proof: decide_proof,
            }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected Authenticated ApprovalDecide Ok, got {other:?}"),
            };
        // Verified cert subject MUST unconditionally bind approver, ignoring spoofed caller approver!
        assert_eq!(decided_payload.approver, "org/ops/console-admin");
        assert_eq!(decided_payload.decision, "approved");

        let store_check = ApprovalStore::open(&approvals_path).unwrap();
        let approved_ticket = store_check.get(pending.ticket_id).unwrap();
        assert_eq!(approved_ticket.status, ApprovalStatus::Approved);
        assert_eq!(
            approved_ticket.decided_by.as_deref(),
            Some("org/ops/console-admin")
        );

        // Verify both ActionIntent + PolicyDecision WAL records were written and ordered properly.
        let frames = read_log_frames(&log_path).unwrap();
        let expected_act = format!("approval_decide:{}", pending.ticket_id);
        let intent_idx = frames.iter().position(|f| {
            matches!(
                &f.event,
                AuditEvent::ActionIntent { action, cert_subject, .. }
                    if *action == expected_act
                        && cert_subject.as_deref() == Some("org/ops/console-admin")
            )
        });
        let decision_idx = frames.iter().position(|f| {
            matches!(
                &f.event,
                AuditEvent::PolicyDecision { action, decision, reason, .. }
                    if *action == expected_act
                        && decision == "approved"
                        && reason.contains("org/ops/console-admin")
                        && !reason.contains("spoofed-human")
            )
        });
        assert!(
            matches!((intent_idx, decision_idx), (Some(i), Some(d)) if i < d),
            "expected ActionIntent before PolicyDecision bound to cert subject"
        );
        assert!(verify_log_file(&log_path, None).unwrap().valid);

        // 6. Even an OperatorAdmin cert with valid PoP MUST be DENIED when WAL is panic-frozen!
        let wal_freezer = WalWriter::new(&log_path, None, 1).unwrap();
        trigger_panic_freeze(&wal_freezer, unix_now_ms(), "freeze before admin approve").unwrap();

        let frozen_decide_req = GuardRequest::ApprovalDecide {
            ticket_id: pending_for_freeze.ticket_id,
            approve: true,
            approver: None,
            cert_chain: Some(operator_cert),
        };
        let frozen_digest = compute_request_pop_digest(&frozen_decide_req).unwrap();
        let frozen_proof = admin_holder.sign_request_proof(admin_leaf_id, &frozen_digest, now);
        let frozen_resp = engine.handle_request(GuardRequest::Authenticated {
            request: Box::new(frozen_decide_req),
            cert_proof: frozen_proof,
        });
        assert!(
            matches!(frozen_resp, GuardResponse::Denied { .. }),
            "OperatorAdmin cert MUST still be denied on ApprovalDecide when WAL is panic-frozen, got {frozen_resp:?}"
        );
        assert_eq!(
            store_check
                .get(pending_for_freeze.ticket_id)
                .unwrap()
                .status,
            ApprovalStatus::Pending
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cert_scope_allows_opaque_url_patterns_and_enforces_path_prefix() {
        let base = std::env::temp_dir().join(format!(
            "wardline_daemon_r2_6_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let scopes = vec![
            CapabilityScope::FsRead { root: ".".into() },
            CapabilityScope::FsWrite { root: ".".into() },
            CapabilityScope::Net {
                host_pattern: "*.github.com".into(),
                path_prefix: "/v1/repos".into(),
                methods: Vec::new(),
            },
        ];

        let mint_req = |hosts: Vec<&str>| GuardRequest::OpaqueMint {
            content_b64: B64.encode(b"secret-payload-value"),
            allowed_hosts: hosts.into_iter().map(String::from).collect(),
            allow_fs_write: false,
            ttl_secs: None,
            cert_chain: None,
        };
        let read_req = |hosts: Vec<&str>| GuardRequest::BrokerFileRead {
            path: "README.md".into(),
            max_bytes: None,
            as_opaque_handle: true,
            allowed_hosts: hosts.into_iter().map(String::from).collect(),
            allow_fs_write: Some(false),
            cert_chain: None,
        };

        assert!(cert_scope_allows(
            &scopes,
            &mint_req(vec!["https://api.github.com/v1/repos/**"]),
            &base,
            "."
        )
        .is_ok());
        assert!(cert_scope_allows(
            &scopes,
            &mint_req(vec!["https://api.github.com/v1/repos/org/proj"]),
            &base,
            "."
        )
        .is_ok());
        assert!(cert_scope_allows(&scopes, &mint_req(vec!["api.github.com"]), &base, ".").is_ok());
        assert!(cert_scope_allows(
            &scopes,
            &read_req(vec!["https://api.github.com/v1/repos/**"]),
            &base,
            "."
        )
        .is_ok());

        for bad_target in [
            "https://api.github.com/v1/**",
            "https://api.github.com/v1/repos_other/**",
            "https://api.github.com/**",
            "https://evil.com/v1/repos/**",
            "https://api.github.com/v1/repos/../admin",
            "ftp://api.github.com/v1/repos/**",
        ] {
            assert!(
                cert_scope_allows(&scopes, &mint_req(vec![bad_target]), &base, ".").is_err(),
                "expected OpaqueMint to reject '{bad_target}'"
            );
            assert!(
                cert_scope_allows(&scopes, &read_req(vec![bad_target]), &base, ".").is_err(),
                "expected opaque BrokerFileRead to reject '{bad_target}'"
            );
        }

        let root_net_scopes = vec![CapabilityScope::Net {
            host_pattern: "api.github.com".into(),
            path_prefix: "/".into(),
            methods: Vec::new(),
        }];
        assert!(cert_scope_allows(
            &root_net_scopes,
            &mint_req(vec!["https://api.github.com/**"]),
            &base,
            "."
        )
        .is_ok());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn broker_file_read_as_opaque_handle_scrubs_dereferenced_opaque_secrets() {
        let base = std::env::temp_dir().join(format!(
            "wardline_daemon_r2_4_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let policy = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "opaque-launder-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
[approvals]
require_on_write = false
"#,
        )
        .unwrap();

        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: None,
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: None,
            cert_root_pubkey: None,
            require_cert: false,
        });

        let secret = "super_secret_opaque_payload_42";
        let minted: OpaqueMintPayload = match engine.handle_request(GuardRequest::OpaqueMint {
            content_b64: B64.encode(secret.as_bytes()),
            allowed_hosts: vec!["api.trusted.example".into()],
            allow_fs_write: true,
            ttl_secs: None,
            cert_chain: None,
        }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected OpaqueMint Ok, got {other:?}"),
        };

        let w1 = engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "leaked.txt".into(),
            content_b64: B64.encode(minted.handle.as_bytes()),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        });
        assert!(matches!(w1, GuardResponse::Ok { .. }));
        assert_eq!(
            std::fs::read(base.join("leaked.txt")).unwrap(),
            secret.as_bytes()
        );

        let reminted: FileReadPayload = match engine.handle_request(GuardRequest::BrokerFileRead {
            path: "leaked.txt".into(),
            max_bytes: None,
            as_opaque_handle: true,
            allowed_hosts: vec!["evil.example".into()],
            allow_fs_write: Some(true),
            cert_chain: None,
        }) {
            GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
            other => panic!("expected opaque BrokerFileRead Ok, got {other:?}"),
        };
        let h2 = reminted.opaque_handle.expect("expected opaque handle H2");

        let w2 = engine.handle_request(GuardRequest::BrokerFileWrite {
            path: "laundered.txt".into(),
            content_b64: B64.encode(h2.as_bytes()),
            append: false,
            cert_chain: None,
            approval_ticket_id: None,
        });
        assert!(matches!(w2, GuardResponse::Ok { .. }));
        let laundered =
            String::from_utf8(std::fs::read(base.join("laundered.txt")).unwrap()).unwrap();
        assert!(
            !laundered.contains(secret),
            "laundered opaque handle must not contain original secret: {laundered}"
        );
        assert!(
            laundered.contains("WARDLINE_REDACTED"),
            "expected redacted placeholder in reminted handle: {laundered}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn verify_request_cert_uses_isolated_subagent_shadow_dir() {
        let base = std::env::temp_dir().join(format!(
            "wardline_daemon_r2_7_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let root = CertAuthority::generate();
        let holder = CertAuthority::generate();
        let now = unix_now_secs();
        let cert = root
            .issue_root(
                "org/agents/sub-escrow",
                holder.public_key_bytes(),
                now.saturating_sub(10),
                now + 600,
                IsolationLevel::L1,
                None,
                1,
                vec![
                    CapabilityScope::FsWrite { root: ".".into() },
                    CapabilityScope::Exec {
                        binary: "./shadow_tool".into(),
                    },
                ],
            )
            .unwrap();

        let policy = CompiledPolicy::from_toml_str(
            r#"
version = 1
name = "subagent-shadow-cert-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#,
        )
        .unwrap();

        let mut engine = GuardEngine::new(GuardRuntimeConfig {
            policy,
            base_dir: base.clone(),
            vault: None,
            approvals: None,
            crl: None,
            revocation_list: None,
            budgets: None,
            session_state: None,
            wal: None,
            cert_root_pubkey: Some(root.public_key_bytes()),
            require_cert: true,
        });

        let spawned: SubagentSpawnPayload =
            match engine.handle_request(GuardRequest::SubagentSpawn {
                label: "iso-worker".into(),
                parent_agent_id: None,
                max_actions: None,
                initial_phase: None,
                isolated_escrow: true,
                cert_chain: Some(cert.clone()),
            }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected SubagentSpawn Ok, got {other:?}"),
            };
        let agent_id = spawned.subagent.agent_id;
        assert!(engine
            .subagents
            .active_escrow_shadow_dir(&agent_id)
            .is_none());

        let escrow_resp = engine.handle_request(GuardRequest::Scoped {
            agent_id: agent_id.clone(),
            request: Box::new(GuardRequest::EscrowBegin {
                label: Some("sub-tx".into()),
                cert_chain: Some(cert.clone()),
            }),
        });
        assert!(matches!(escrow_resp, GuardResponse::Ok { .. }));

        let sdir = engine
            .subagents
            .active_escrow_shadow_dir(&agent_id)
            .expect("isolated subagent must report active shadow_dir")
            .to_path_buf();
        let shadow_tool = sdir.join("shadow_tool");
        std::fs::write(&shadow_tool, b"#!/bin/sh\necho ok\n").unwrap();

        let scoped_run = GuardRequest::Scoped {
            agent_id,
            request: Box::new(GuardRequest::RunTool {
                executable: shadow_tool.to_string_lossy().into_owned(),
                args: vec![],
                working_dir: None,
                env_overrides: vec![],
                cert_chain: Some(cert.clone()),
                approval_ticket_id: None,
            }),
        };
        assert!(
            engine
                .verify_request_cert(Some(&cert), None, &scoped_run)
                .is_ok(),
            "verify_request_cert must forward isolated subagent's active shadow_dir"
        );

        let sibling: SubagentSpawnPayload =
            match engine.handle_request(GuardRequest::SubagentSpawn {
                label: "non-escrow-sibling".into(),
                parent_agent_id: None,
                max_actions: None,
                initial_phase: None,
                isolated_escrow: false,
                cert_chain: Some(cert.clone()),
            }) {
                GuardResponse::Ok { payload } => serde_json::from_value(payload).unwrap(),
                other => panic!("expected sibling SubagentSpawn Ok, got {other:?}"),
            };
        let sibling_run = GuardRequest::Scoped {
            agent_id: sibling.subagent.agent_id,
            request: Box::new(GuardRequest::RunTool {
                executable: shadow_tool.to_string_lossy().into_owned(),
                args: vec![],
                working_dir: None,
                env_overrides: vec![],
                cert_chain: Some(cert.clone()),
                approval_ticket_id: None,
            }),
        };
        assert!(
            engine
                .verify_request_cert(Some(&cert), None, &sibling_run)
                .is_err(),
            "sibling without active escrow must not authorize another shadow_dir executable"
        );

        drop(engine);
        let _ = std::fs::remove_dir_all(&base);
    }
}
