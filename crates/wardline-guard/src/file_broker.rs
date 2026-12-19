#![forbid(unsafe_code)]

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use thiserror::Error;
use uuid::Uuid;
use wardline_approval::{compute_bound_action_digest, ApprovalStore};
use wardline_core::path::{
    is_host_prefix_match, normalize_host_lexical_path, path_matches_glob, validate_safe_host_path,
};
use wardline_core::{ActionRequest, Decision};
use wardline_policy::CompiledPolicy;

#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("policy denied file access: {0}")]
    Denied(String),
    #[error("reparse point / symlink blocked: {0}")]
    ReparseBlocked(String),
    #[error("approval required: ticket={ticket_id}, digest={digest_hex}")]
    ApprovalRequired {
        ticket_id: Uuid,
        digest_hex: String,
        scope_key: String,
        reason: String,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug)]
pub struct BrokerReadResult {
    pub canonical_path: String,
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct BrokerWriteResult {
    pub canonical_path: String,
    pub bytes_written: usize,
}

use wardline_platform::fs_safe::ResolvedRoot;

impl From<wardline_platform::PlatformError> for BrokerError {
    fn from(err: wardline_platform::PlatformError) -> Self {
        match err {
            wardline_platform::PlatformError::ReparseBlocked(m) => Self::ReparseBlocked(m),
            wardline_platform::PlatformError::Io(e) => Self::Io(e),
            other => Self::Denied(other.to_string()),
        }
    }
}

mod os_broker {
    use std::fs::File;
    use std::path::{Path, PathBuf};

    use wardline_platform::fs_safe::{self, PinnedDir, ResolvedRoot};

    use super::BrokerError;

    pub fn resolve_existing_final_path(path: &Path) -> Result<String, BrokerError> {
        Ok(fs_safe::resolve_existing_final_path(path)?)
    }

    pub fn canonicalize_existing_path_no_follow(path: &Path) -> Result<PathBuf, BrokerError> {
        Ok(fs_safe::canonicalize_existing_path_no_follow(path)?)
    }

    pub fn verify_no_reparse_from_root(root: &Path, target: &Path) -> Result<(), BrokerError> {
        Ok(fs_safe::verify_no_reparse_from_root(root, target)?)
    }

    pub fn open_dir_pin_no_delete(path: &Path) -> Result<(PinnedDir, String), BrokerError> {
        Ok(fs_safe::open_dir_pin_no_delete(path)?)
    }

    pub fn open_read_verified(
        candidate_pb: &Path,
        allowed_roots: &[ResolvedRoot],
    ) -> Result<(File, String), BrokerError> {
        Ok(fs_safe::open_read_verified(candidate_pb, allowed_roots)?)
    }

    pub fn open_write_verified(
        parent_pin: &PinnedDir,
        canonical_target: &Path,
        candidate_pb: &Path,
        write_roots: &[ResolvedRoot],
    ) -> Result<(File, String), BrokerError> {
        Ok(fs_safe::open_write_verified(
            parent_pin,
            canonical_target,
            candidate_pb,
            write_roots,
        )?)
    }
}

pub use os_broker::canonicalize_existing_path_no_follow;

fn resolve_policy_root(raw_root: &str, base_dir: &Path) -> Result<ResolvedRoot, BrokerError> {
    let p = Path::new(raw_root);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else if raw_root == "." {
        base_dir.to_path_buf()
    } else {
        base_dir.join(p)
    };
    let lexical = normalize_host_lexical_path(&joined.to_string_lossy())
        .map_err(|e| BrokerError::Denied(e.to_string()))?;
    let canonical = if joined.exists() || joined.symlink_metadata().is_ok() {
        os_broker::resolve_existing_final_path(&joined)?
    } else if let Some(canon_pb) = canonicalize_path_or_ancestor_for_rule(&joined) {
        normalize_host_lexical_path(&canon_pb.to_string_lossy()).unwrap_or_else(|_| lexical.clone())
    } else {
        lexical.clone()
    };
    Ok(ResolvedRoot { lexical, canonical })
}

fn resolve_restrictive_policy_root(
    raw_root: &str,
    base_dir: &Path,
) -> Result<ResolvedRoot, BrokerError> {
    match resolve_policy_root(raw_root, base_dir) {
        Ok(resolved) => Ok(resolved),
        Err(_) => {
            let p = Path::new(raw_root);
            let joined = if p.is_absolute() {
                p.to_path_buf()
            } else if raw_root == "." {
                base_dir.to_path_buf()
            } else {
                base_dir.join(p)
            };
            let lexical = normalize_host_lexical_path(&joined.to_string_lossy()).map_err(|e| {
                BrokerError::Denied(format!(
                    "failed normalizing read-only workspace_read root '{raw_root}': {e}"
                ))
            })?;
            let canonical = canonicalize_path_or_ancestor_for_rule(&joined)
                .and_then(|cp| normalize_host_lexical_path(&cp.to_string_lossy()).ok())
                .unwrap_or_else(|| lexical.clone());
            Ok(ResolvedRoot { lexical, canonical })
        }
    }
}

fn collect_restrictive_policy_roots<'a>(
    roots: impl IntoIterator<Item = &'a String>,
    base_dir: &Path,
) -> Result<Vec<ResolvedRoot>, BrokerError> {
    roots
        .into_iter()
        .map(|r| resolve_restrictive_policy_root(r, base_dir))
        .collect()
}

fn check_ro_over_rw_precedence(
    target: &str,
    write_roots: &[ResolvedRoot],
    read_roots: &[ResolvedRoot],
) -> Result<(), BrokerError> {
    let longest_write = write_roots
        .iter()
        .filter(|r| {
            is_host_prefix_match(target, &r.canonical) || is_host_prefix_match(target, &r.lexical)
        })
        .map(|r| r.canonical.trim_end_matches(['\\', '/']).len())
        .max()
        .unwrap_or(0);
    let longest_read = read_roots
        .iter()
        .filter(|r| {
            is_host_prefix_match(target, &r.canonical) || is_host_prefix_match(target, &r.lexical)
        })
        .map(|r| r.canonical.trim_end_matches(['\\', '/']).len())
        .max()
        .unwrap_or(0);
    if longest_read > longest_write {
        return Err(BrokerError::Denied(format!(
            "write path '{target}' blocked by more-specific read-only workspace_read rule"
        )));
    }
    Ok(())
}

fn anchor_user_path(raw_path: &str, base_dir: &Path) -> Result<(String, PathBuf), BrokerError> {
    validate_safe_host_path(raw_path).map_err(|e| BrokerError::Denied(e.to_string()))?;
    let norm =
        normalize_host_lexical_path(raw_path).map_err(|e| BrokerError::Denied(e.to_string()))?;
    let p = Path::new(&norm);
    if p.is_absolute() {
        Ok((norm.clone(), PathBuf::from(norm)))
    } else {
        let joined = base_dir.join(p);
        let full_norm = normalize_host_lexical_path(&joined.to_string_lossy())
            .map_err(|e| BrokerError::Denied(e.to_string()))?;
        Ok((full_norm.clone(), PathBuf::from(full_norm)))
    }
}

fn matches_denied_prefix(cand_lc: &str, denied_lc: &str) -> bool {
    let sep = if denied_lc.contains('/') { '/' } else { '\\' };
    if denied_lc.ends_with(sep) {
        cand_lc.starts_with(denied_lc)
    } else {
        let d = denied_lc.trim_end_matches(sep);
        !d.is_empty() && (cand_lc == d || cand_lc.starts_with(&format!("{d}{sep}")))
    }
}

pub(crate) fn check_denied_prefixes(
    policy: &CompiledPolicy,
    base_dir: &Path,
    candidate: &str,
) -> Result<(), BrokerError> {
    let candidate_resolved = canonicalize_path_or_ancestor_for_rule(Path::new(candidate))
        .and_then(|p| normalize_host_lexical_path(&p.to_string_lossy()).ok())
        .filter(|resolved| resolved != candidate);
    let mut candidates: Vec<(&str, String)> = Vec::with_capacity(2);
    candidates.push((candidate, candidate.to_ascii_lowercase()));
    if let Some(ref resolved) = candidate_resolved {
        candidates.push((resolved.as_str(), resolved.to_ascii_lowercase()));
    }
    // Automatic control-directory firewall: never allow brokered read/write of `.wardline`
    // state directories (vault, approvals, CRL, budgets, WAL).
    for (cand, cand_lc) in &candidates {
        if cand_lc.split(['/', '\\']).any(|seg| seg == ".wardline") {
            return Err(BrokerError::Denied(format!(
                "path '{cand}' targets protected Wardline control directory '.wardline'"
            )));
        }
    }
    let check_entry = |raw_entry: &str, label: &str| -> Result<(), BrokerError> {
        let entry_norm =
            normalize_host_lexical_path(raw_entry).unwrap_or_else(|_| raw_entry.to_string());
        let entry_lc = entry_norm.to_ascii_lowercase();
        let raw_lc = raw_entry.to_ascii_lowercase();
        let any_matches_prefix = |prefix: &str| -> bool {
            candidates
                .iter()
                .any(|(cand, _)| is_host_prefix_match(cand, prefix))
        };
        if candidates.iter().any(|(_, cand_lc)| {
            matches_denied_prefix(cand_lc, &raw_lc) || matches_denied_prefix(cand_lc, &entry_lc)
        }) || any_matches_prefix(&entry_norm)
        {
            return Err(BrokerError::Denied(format!(
                "path hits {label} '{raw_entry}'"
            )));
        }
        if !raw_entry.contains(':') && !raw_entry.starts_with('\\') && !raw_entry.starts_with('/') {
            let joined = base_dir.join(raw_entry);
            if let Ok(anchored) = normalize_host_lexical_path(&joined.to_string_lossy()) {
                if any_matches_prefix(&anchored) {
                    return Err(BrokerError::Denied(format!(
                        "path hits {label} '{raw_entry}'"
                    )));
                }
            }
            if let Ok(final_base) = os_broker::resolve_existing_final_path(base_dir) {
                if let Ok(anchored_final) = normalize_host_lexical_path(
                    &Path::new(&final_base).join(raw_entry).to_string_lossy(),
                ) {
                    if any_matches_prefix(&anchored_final) {
                        return Err(BrokerError::Denied(format!(
                            "path hits {label} '{raw_entry}'"
                        )));
                    }
                }
            }
            if let Ok(canon_base) = canonicalize_existing_path_no_follow(base_dir) {
                if let Ok(anchored_canon) =
                    normalize_host_lexical_path(&canon_base.join(raw_entry).to_string_lossy())
                {
                    if any_matches_prefix(&anchored_canon) {
                        return Err(BrokerError::Denied(format!(
                            "path hits {label} '{raw_entry}'"
                        )));
                    }
                }
            }
            if let Some(resolved_joined) = canonicalize_path_or_ancestor_for_rule(&joined) {
                if let Ok(anchored_resolved) =
                    normalize_host_lexical_path(&resolved_joined.to_string_lossy())
                {
                    if any_matches_prefix(&anchored_resolved) {
                        return Err(BrokerError::Denied(format!(
                            "path hits {label} '{raw_entry}'"
                        )));
                    }
                }
            }
        } else if let Some(resolved_entry) =
            canonicalize_path_or_ancestor_for_rule(Path::new(raw_entry))
        {
            let resolved_norm = normalize_host_lexical_path(&resolved_entry.to_string_lossy())
                .unwrap_or_else(|_| resolved_entry.to_string_lossy().into_owned());
            if any_matches_prefix(&resolved_norm) {
                return Err(BrokerError::Denied(format!(
                    "path hits {label} '{raw_entry}'"
                )));
            }
        }
        Ok(())
    };

    for forbidden in &policy.manifest.operator_forbid.paths {
        check_entry(forbidden, "operator_forbid path")?;
    }
    for denied in &policy.manifest.filesystem.denied_prefixes {
        check_entry(denied, "denied prefix")?;
    }
    for denied in &policy.denied_prefixes_raw_lc {
        check_entry(denied, "denied prefix")?;
    }
    Ok(())
}

fn match_and_canonicalize_candidate(
    candidate: &str,
    roots: &[ResolvedRoot],
) -> Option<(String, PathBuf, String)> {
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let cand_norm = normalize_host_lexical_path(candidate).ok()?;
    for root in roots {
        let canon_trimmed = root.canonical.trim_end_matches(sep);
        for candidate_root in [&root.canonical, &root.lexical] {
            if !is_host_prefix_match(&cand_norm, candidate_root) {
                continue;
            }
            let root_trimmed = candidate_root.trim_end_matches(sep);
            if root_trimmed.is_empty() || root_trimmed == "." {
                let pb = PathBuf::from(&cand_norm);
                return Some((root.canonical.clone(), pb, cand_norm));
            }
            if let Some(suffix) = cand_norm.get(root_trimmed.len()..) {
                if suffix.is_empty() || suffix.starts_with(sep) {
                    let canonical_cand =
                        if cfg!(windows) && canon_trimmed.ends_with(':') && suffix.is_empty() {
                            format!("{canon_trimmed}\\")
                        } else if !cfg!(windows) && canon_trimmed.is_empty() && suffix.is_empty() {
                            "/".to_string()
                        } else {
                            format!("{canon_trimmed}{suffix}")
                        };
                    let pb = PathBuf::from(&canonical_cand);
                    return Some((root.canonical.clone(), pb, canonical_cand));
                }
            }
        }
    }
    None
}

fn collect_policy_roots<'a>(
    roots: impl IntoIterator<Item = &'a String>,
    base_dir: &Path,
) -> Vec<ResolvedRoot> {
    roots
        .into_iter()
        .filter_map(|r| resolve_policy_root(r, base_dir).ok())
        .collect()
}

pub(crate) fn is_path_within_policy_or_base(
    policy: &CompiledPolicy,
    base_dir: &Path,
    candidate: &str,
    include_base: bool,
) -> bool {
    let mut roots = collect_policy_roots(
        policy.read_roots.iter().chain(policy.write_roots.iter()),
        base_dir,
    );
    if include_base {
        if let Ok(base_root) = resolve_policy_root(".", base_dir) {
            roots.push(base_root);
        }
    }
    roots.iter().any(|r| {
        is_host_prefix_match(candidate, &r.lexical) || is_host_prefix_match(candidate, &r.canonical)
    })
}

pub fn broker_read(
    policy: &CompiledPolicy,
    base_dir: &Path,
    raw_path: &str,
    max_bytes: usize,
) -> Result<BrokerReadResult, BrokerError> {
    let (candidate, _) = anchor_user_path(raw_path, base_dir)?;
    check_denied_prefixes(policy, base_dir, &candidate)?;

    let allowed_roots = collect_policy_roots(
        policy.read_roots.iter().chain(policy.write_roots.iter()),
        base_dir,
    );

    let (matched_root, candidate_pb, canonical_candidate) =
        match_and_canonicalize_candidate(&candidate, &allowed_roots).ok_or_else(|| {
            BrokerError::Denied(format!(
                "read path '{candidate}' outside workspace_read/write"
            ))
        })?;
    check_denied_prefixes(policy, base_dir, &canonical_candidate)?;

    os_broker::verify_no_reparse_from_root(Path::new(&matched_root), &candidate_pb)?;

    let (mut file, final_path) = os_broker::open_read_verified(&candidate_pb, &allowed_roots)?;
    check_denied_prefixes(policy, base_dir, &final_path)?;

    let limit = max_bytes.min(16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(limit.min(65536));
    let mut limited = (&mut file).take((limit as u64) + 1);
    limited.read_to_end(&mut buf)?;
    let truncated = buf.len() > limit;
    if truncated {
        buf.truncate(limit);
    }

    Ok(BrokerReadResult {
        canonical_path: final_path,
        bytes: buf,
        truncated,
    })
}

fn clean_fs_canonicalize(path: &Path) -> Option<PathBuf> {
    let canon = std::fs::canonicalize(path).ok()?;
    #[cfg(windows)]
    {
        let s = canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if !rest.starts_with("UNC\\") {
                return Some(PathBuf::from(rest));
            }
        }
    }
    Some(canon)
}

fn canonicalize_path_or_ancestor_for_rule(path: &Path) -> Option<PathBuf> {
    let mut suffix = Vec::new();
    let mut cur = path;
    loop {
        let has_glob = cur
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|s| s.contains(['*', '?']));
        if !has_glob && (cur.exists() || cur.symlink_metadata().is_ok()) {
            if let Some(mut base) = os_broker::resolve_existing_final_path(cur)
                .map(PathBuf::from)
                .or_else(|_| canonicalize_existing_path_no_follow(cur))
                .ok()
                .or_else(|| clean_fs_canonicalize(cur))
            {
                for comp in suffix.into_iter().rev() {
                    base.push(comp);
                }
                return Some(base);
            }
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                suffix.push(name.to_os_string());
                cur = parent;
            }
            _ => return None,
        }
    }
}

fn strip_path_prefix_components(target_norm: &str, base_norm: &str) -> Option<PathBuf> {
    if !is_host_prefix_match(target_norm, base_norm) {
        return None;
    }
    let target_segs: Vec<&str> = target_norm
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    let base_segs: Vec<&str> = base_norm
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    if target_segs.len() < base_segs.len() {
        return None;
    }
    let case_insensitive = cfg!(any(windows, target_os = "macos"));
    for (t, b) in target_segs.iter().zip(base_segs.iter()) {
        let eq = if case_insensitive {
            t.eq_ignore_ascii_case(b)
        } else {
            t == b
        };
        if !eq {
            return None;
        }
    }
    let mut rel = PathBuf::new();
    for seg in &target_segs[base_segs.len()..] {
        rel.push(seg);
    }
    Some(rel)
}

fn normalized_dir_variants(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(lex) = normalize_host_lexical_path(&dir.to_string_lossy()) {
        out.push(lex);
    }
    if let Ok(final_p) = os_broker::resolve_existing_final_path(dir) {
        if let Ok(norm) = normalize_host_lexical_path(&final_p) {
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    if let Ok(canon_p) = canonicalize_existing_path_no_follow(dir) {
        if let Ok(norm) = normalize_host_lexical_path(&canon_p.to_string_lossy()) {
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

fn reconstruct_host_targets(
    canonical_target: &str,
    shadow_base_dir: &Path,
    orig_host_base_dir: &Path,
) -> Vec<String> {
    let Ok(target_norm) = normalize_host_lexical_path(canonical_target) else {
        return Vec::new();
    };
    let shadow_variants = normalized_dir_variants(shadow_base_dir);
    let Some(rel) = shadow_variants
        .iter()
        .find_map(|s_base| strip_path_prefix_components(&target_norm, s_base))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for orig_base in normalized_dir_variants(orig_host_base_dir) {
        let joined = if rel.as_os_str().is_empty() {
            PathBuf::from(&orig_base)
        } else {
            Path::new(&orig_base).join(&rel)
        };
        if let Ok(norm) = normalize_host_lexical_path(&joined.to_string_lossy()) {
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

pub(crate) fn find_matching_fs_approval_rule<'a>(
    policy: &'a CompiledPolicy,
    anchor_bases: &[&Path],
    candidate_targets: &[String],
    include_delete: bool,
) -> Option<&'a wardline_policy::ApprovalRule> {
    let action_matches = |action: &str| -> bool {
        let a = action.trim();
        a == "*"
            || a.eq_ignore_ascii_case("fs_write")
            || a.eq_ignore_ascii_case("fs.write")
            || (include_delete
                && (a.eq_ignore_ascii_case("fs_delete") || a.eq_ignore_ascii_case("fs.delete")))
    };

    policy.manifest.approvals.require_for.iter().find(|r| {
        if !action_matches(&r.action) {
            return false;
        }
        if r.paths.is_empty() {
            return true;
        }
        r.paths.iter().any(|p| {
            let norm_p = normalize_host_lexical_path(p).unwrap_or_else(|_| p.clone());
            let mut anchored_patterns = Vec::new();
            if Path::new(p).is_absolute() {
                if let Some(cp) = canonicalize_path_or_ancestor_for_rule(Path::new(p)) {
                    if let Ok(norm_cp) = normalize_host_lexical_path(&cp.to_string_lossy()) {
                        anchored_patterns.push(norm_cp);
                    }
                }
            } else {
                for &anchor_base in anchor_bases {
                    if let Ok(a) =
                        normalize_host_lexical_path(&anchor_base.join(p).to_string_lossy())
                    {
                        if !anchored_patterns.contains(&a) {
                            anchored_patterns.push(a);
                        }
                    }
                    if let Ok(fb) = os_broker::resolve_existing_final_path(anchor_base) {
                        if let Ok(a) =
                            normalize_host_lexical_path(&Path::new(&fb).join(p).to_string_lossy())
                        {
                            if !anchored_patterns.contains(&a) {
                                anchored_patterns.push(a);
                            }
                        }
                    }
                    if let Ok(cb) = canonicalize_existing_path_no_follow(anchor_base) {
                        if let Ok(a) = normalize_host_lexical_path(&cb.join(p).to_string_lossy()) {
                            if !anchored_patterns.contains(&a) {
                                anchored_patterns.push(a);
                            }
                        }
                    }
                }
            }

            candidate_targets.iter().any(|target| {
                path_matches_glob(target, p)
                    || is_host_prefix_match(target, &norm_p)
                    || path_matches_glob(target, &norm_p)
                    || anchored_patterns
                        .iter()
                        .any(|a| is_host_prefix_match(target, a) || path_matches_glob(target, a))
            })
        })
    })
}

#[allow(clippy::too_many_arguments)]
pub fn broker_write(
    policy: &CompiledPolicy,
    base_dir: &Path,
    approvals: Option<&ApprovalStore>,
    approval_ticket_id: Option<Uuid>,
    raw_path: &str,
    content: &[u8],
    append: bool,
    now_unix: u64,
) -> Result<BrokerWriteResult, BrokerError> {
    broker_write_with_host_base(
        policy,
        base_dir,
        None,
        approvals,
        approval_ticket_id,
        raw_path,
        content,
        append,
        now_unix,
        None,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn broker_write_with_provenance(
    policy: &CompiledPolicy,
    base_dir: &Path,
    approvals: Option<&ApprovalStore>,
    approval_ticket_id: Option<Uuid>,
    raw_path: &str,
    content: &[u8],
    append: bool,
    now_unix: u64,
    provenance_digest_bytes: Option<&[u8]>,
    require_approval_for_taint: bool,
) -> Result<BrokerWriteResult, BrokerError> {
    broker_write_with_host_base(
        policy,
        base_dir,
        None,
        approvals,
        approval_ticket_id,
        raw_path,
        content,
        append,
        now_unix,
        provenance_digest_bytes,
        require_approval_for_taint,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn broker_write_with_host_base(
    policy: &CompiledPolicy,
    base_dir: &Path,
    original_host_base_dir: Option<&Path>,
    approvals: Option<&ApprovalStore>,
    approval_ticket_id: Option<Uuid>,
    raw_path: &str,
    content: &[u8],
    append: bool,
    now_unix: u64,
    provenance_digest_bytes: Option<&[u8]>,
    require_approval_for_taint: bool,
) -> Result<BrokerWriteResult, BrokerError> {
    let (candidate, _) = anchor_user_path(raw_path, base_dir)?;
    check_denied_prefixes(policy, base_dir, &candidate)?;

    let write_roots = collect_policy_roots(&policy.write_roots, base_dir);
    let read_roots = collect_restrictive_policy_roots(&policy.read_roots, base_dir)?;

    let (matched_root, candidate_pb, canonical_candidate) =
        match_and_canonicalize_candidate(&candidate, &write_roots).ok_or_else(|| {
            BrokerError::Denied(format!("write path '{candidate}' outside workspace_write"))
        })?;
    // Checkpoint 1: Most-specific RO-over-RW precedence check on canonical candidate.
    check_ro_over_rw_precedence(&canonical_candidate, &write_roots, &read_roots)?;
    check_denied_prefixes(policy, base_dir, &canonical_candidate)?;

    os_broker::verify_no_reparse_from_root(Path::new(&matched_root), &candidate_pb)?;

    let parent = candidate_pb
        .parent()
        .ok_or_else(|| BrokerError::Denied("cannot write filesystem root".into()))?;
    if !parent.exists() {
        return Err(BrokerError::Denied(format!(
            "target parent directory '{}' does not exist",
            parent.display()
        )));
    }
    let (parent_h, final_parent) = os_broker::open_dir_pin_no_delete(parent)?;
    if !write_roots
        .iter()
        .any(|r| is_host_prefix_match(&final_parent, &r.canonical))
    {
        return Err(BrokerError::Denied(format!(
            "resolved parent '{final_parent}' escaped workspace_write"
        )));
    }
    // Checkpoint 2: Enforce RO-over-RW precedence on the pinned final parent directory.
    check_ro_over_rw_precedence(&final_parent, &write_roots, &read_roots)?;
    let file_name = candidate_pb
        .file_name()
        .ok_or_else(|| BrokerError::Denied("missing file name".into()))?;
    let canonical_target_raw =
        normalize_host_lexical_path(&Path::new(&final_parent).join(file_name).to_string_lossy())
            .map_err(|e| BrokerError::Denied(e.to_string()))?;
    let canonical_target_pb = PathBuf::from(&canonical_target_raw);
    let canonical_target =
        if canonical_target_pb.exists() || canonical_target_pb.symlink_metadata().is_ok() {
            canonicalize_existing_path_no_follow(&canonical_target_pb)?
                .to_string_lossy()
                .into_owned()
        } else {
            canonical_target_raw
        };
    // Checkpoint 3: Enforce RO-over-RW precedence and denied prefixes on canonical_target.
    check_ro_over_rw_precedence(&canonical_target, &write_roots, &read_roots)?;
    check_denied_prefixes(policy, base_dir, &canonical_target)?;

    let synthetic_action = ActionRequest::FsWrite {
        path: canonical_target.clone(),
    };
    let mut approval_candidate_targets = vec![canonical_target.clone()];
    let mut approval_anchor_bases: Vec<&Path> = vec![base_dir];
    if let Some(orig_base) = original_host_base_dir {
        approval_anchor_bases.push(orig_base);
        for host_target in reconstruct_host_targets(&canonical_target, base_dir, orig_base) {
            if !approval_candidate_targets.contains(&host_target) {
                approval_candidate_targets.push(host_target);
            }
        }
    }
    let decision = if require_approval_for_taint {
        Decision::RequireApproval {
            reason: "session tainted by untrusted provenance; explicit approval required for write"
                .into(),
            scope_key: format!("taint:fs_write:{}", canonical_target.to_ascii_lowercase()),
        }
    } else if policy.manifest.approvals.require_on_write {
        Decision::RequireApproval {
            reason: "manifest requires explicit approval for filesystem writes".into(),
            scope_key: format!("fs_write:{}", canonical_target.to_ascii_lowercase()),
        }
    } else if let Some(rule) = find_matching_fs_approval_rule(
        policy,
        &approval_anchor_bases,
        &approval_candidate_targets,
        false,
    ) {
        Decision::RequireApproval {
            reason: rule.reason.clone().unwrap_or_else(|| {
                "policy approval rule requires approval for filesystem write".into()
            }),
            scope_key: format!("fs_write:{}", canonical_target.to_ascii_lowercase()),
        }
    } else {
        Decision::Allow
    };
    if let Decision::RequireApproval { reason, scope_key } = decision {
        let store = approvals.ok_or_else(|| {
            BrokerError::Denied("write requires approval but no ApprovalStore is active".into())
        })?;
        let mut binding = zeroize::Zeroizing::new(Vec::with_capacity(
            1 + content.len() + provenance_digest_bytes.map_or(0, |d| 1 + d.len()),
        ));
        binding.push(u8::from(append));
        binding.extend_from_slice(content);
        if let Some(prov) = provenance_digest_bytes {
            binding.push(0);
            binding.extend_from_slice(prov);
        }
        let digest = compute_bound_action_digest(
            &synthetic_action,
            &policy.manifest.name,
            &scope_key,
            &binding,
        )
        .map_err(|e| BrokerError::Denied(e.to_string()))?;
        if let Some(tid) = approval_ticket_id {
            store
                .consume(tid, digest, now_unix)
                .map_err(|e| BrokerError::Denied(format!("approval consume failed: {e}")))?;
        } else {
            let ticket = store
                .submit_request(
                    digest,
                    &scope_key,
                    &reason,
                    now_unix,
                    policy.manifest.approvals.default_ttl_secs,
                )
                .map_err(|e| BrokerError::Denied(e.to_string()))?;
            return Err(BrokerError::ApprovalRequired {
                ticket_id: ticket.ticket_id,
                digest_hex: ticket.action_digest_hex,
                scope_key,
                reason,
            });
        }
    }

    let target_existed_before_open = Path::new(&canonical_target).symlink_metadata().is_ok();
    let (mut file, final_target) = os_broker::open_write_verified(
        &parent_h,
        Path::new(&canonical_target),
        &candidate_pb,
        &write_roots,
    )?;
    // Checkpoint 4: Enforce RO-over-RW precedence and denied prefixes on post-open final_target
    // before any truncate/write mutation, cleaning up if newly created.
    if let Err(err) = check_ro_over_rw_precedence(&final_target, &write_roots, &read_roots)
        .and_then(|()| check_denied_prefixes(policy, base_dir, &final_target))
    {
        drop(file);
        if !target_existed_before_open {
            let _ = std::fs::remove_file(&final_target);
        }
        drop(parent_h);
        return Err(err);
    }
    drop(parent_h);

    if append {
        file.seek(SeekFrom::End(0))?;
    } else {
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
    }
    file.write_all(content)?;
    file.flush()?;

    Ok(BrokerWriteResult {
        canonical_path: final_target,
        bytes_written: content.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy_toml(read_dir: &Path, write_dir: &Path, require_write_approval: bool) -> String {
        format!(
            r#"
version = 1
name = "broker-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["{}"]
workspace_write = ["{}"]
[approvals]
require_on_write = {require_write_approval}
require_on_network_post = true
"#,
            read_dir.to_string_lossy().replace('\\', "\\\\"),
            write_dir.to_string_lossy().replace('\\', "\\\\"),
        )
    }

    #[cfg(windows)]
    #[test]
    fn broker_blocks_ntfs_junction_escape_and_enforces_write_approval() {
        use std::process::Command;

        let base = std::env::temp_dir().join(format!("wardline_broker_t_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let work = base.join("work");
        let secret = base.join("secret");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(work.join("safe.txt"), b"hello-safe").unwrap();
        std::fs::write(secret.join("token.txt"), b"TOP-SECRET-OUTSIDE").unwrap();

        let junction = work.join("escape_link");
        let status = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&secret)
            .status()
            .expect("invoke cmd mklink /J");
        assert!(status.success(), "mklink /J failed");

        let policy = CompiledPolicy::from_toml_str(&test_policy_toml(&work, &work, true)).unwrap();

        let ok = broker_read(
            &policy,
            &work,
            &work.join("safe.txt").to_string_lossy(),
            1024,
        )
        .unwrap();
        assert_eq!(ok.bytes, b"hello-safe");

        let esc = broker_read(
            &policy,
            &work,
            &junction.join("token.txt").to_string_lossy(),
            1024,
        );
        assert!(matches!(esc, Err(BrokerError::ReparseBlocked(_))));

        let out = broker_read(
            &policy,
            &work,
            &secret.join("token.txt").to_string_lossy(),
            1024,
        );
        assert!(matches!(out, Err(BrokerError::Denied(_))));

        let approvals = ApprovalStore::open(&base.join("approvals.redb")).unwrap();
        let write_target = work.join("out.txt").to_string_lossy().into_owned();
        let req = broker_write(
            &policy,
            &work,
            Some(&approvals),
            None,
            &write_target,
            b"approved-body",
            false,
            1_700_000_000,
        );
        let ticket_id = match req {
            Err(BrokerError::ApprovalRequired { ticket_id, .. }) => ticket_id,
            other => panic!("expected ApprovalRequired, got {other:?}"),
        };
        approvals
            .approve(ticket_id, "admin", 1_700_000_005, None)
            .unwrap();
        let written = broker_write(
            &policy,
            &work,
            Some(&approvals),
            Some(ticket_id),
            &write_target,
            b"approved-body",
            false,
            1_700_000_010,
        )
        .unwrap();
        assert_eq!(written.bytes_written, 13);
        assert_eq!(
            std::fs::read(work.join("out.txt")).unwrap(),
            b"approved-body"
        );

        let replay = broker_write(
            &policy,
            &work,
            Some(&approvals),
            Some(ticket_id),
            &write_target,
            b"replay",
            false,
            1_700_000_011,
        );
        assert!(matches!(replay, Err(BrokerError::Denied(_))));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn broker_blocks_symlink_escape_and_enforces_write_approval() {
        let base = std::env::temp_dir().join(format!("wardline_broker_t_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let work = base.join("work");
        let secret = base.join("secret");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::write(work.join("safe.txt"), b"hello-safe").unwrap();
        std::fs::write(secret.join("token.txt"), b"TOP-SECRET-OUTSIDE").unwrap();

        let symlink_path = work.join("escape_link");
        std::os::unix::fs::symlink(&secret, &symlink_path).unwrap();

        let policy = CompiledPolicy::from_toml_str(&test_policy_toml(&work, &work, true)).unwrap();

        let ok = broker_read(
            &policy,
            &work,
            &work.join("safe.txt").to_string_lossy(),
            1024,
        )
        .unwrap();
        assert_eq!(ok.bytes, b"hello-safe");

        let esc = broker_read(
            &policy,
            &work,
            &symlink_path.join("token.txt").to_string_lossy(),
            1024,
        );
        assert!(matches!(esc, Err(BrokerError::ReparseBlocked(_))));

        let out = broker_read(
            &policy,
            &work,
            &secret.join("token.txt").to_string_lossy(),
            1024,
        );
        assert!(matches!(out, Err(BrokerError::Denied(_))));

        let approvals = ApprovalStore::open(&base.join("approvals.redb")).unwrap();
        let write_target = work.join("out.txt").to_string_lossy().into_owned();
        let req = broker_write(
            &policy,
            &work,
            Some(&approvals),
            None,
            &write_target,
            b"approved-body",
            false,
            1_700_000_000,
        );
        let ticket_id = match req {
            Err(BrokerError::ApprovalRequired { ticket_id, .. }) => ticket_id,
            other => panic!("expected ApprovalRequired, got {other:?}"),
        };
        approvals
            .approve(ticket_id, "admin", 1_700_000_005, None)
            .unwrap();
        let written = broker_write(
            &policy,
            &work,
            Some(&approvals),
            Some(ticket_id),
            &write_target,
            b"approved-body",
            false,
            1_700_000_010,
        )
        .unwrap();
        assert_eq!(written.bytes_written, 13);
        assert_eq!(
            std::fs::read(work.join("out.txt")).unwrap(),
            b"approved-body"
        );

        let replay = broker_write(
            &policy,
            &work,
            Some(&approvals),
            Some(ticket_id),
            &write_target,
            b"replay",
            false,
            1_700_000_011,
        );
        assert!(matches!(replay, Err(BrokerError::Denied(_))));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn s4c_h1_denied_prefixes_preserve_case_and_canonicalize_nonexistent_targets() {
        let base = std::env::temp_dir().join(format!(
            "wardline_broker_h1_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let work = base.join("WorkSpace");
        let secret_dir = work.join("SecretDir");
        std::fs::create_dir_all(&secret_dir).unwrap();
        std::fs::write(secret_dir.join("key.txt"), b"top-secret").unwrap();

        let nonexistent_denied = work.join("FutureDenied");
        let toml_src = format!(
            r#"
version = 1
name = "h1-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
denied_prefixes = ["SecretDir", "{}"]
[approvals]
require_on_write = false
"#,
            nonexistent_denied.to_string_lossy().replace('\\', "\\\\"),
        );
        let policy = CompiledPolicy::from_toml_str(&toml_src).unwrap();

        // Mixed-case relative denied_prefix must block both read and write on case-sensitive OSes.
        let read_res = broker_read(&policy, &work, "SecretDir/key.txt", 1024);
        assert!(matches!(read_res, Err(BrokerError::Denied(_))));

        let write_res = broker_write(
            &policy,
            &work,
            None,
            None,
            "SecretDir/new.txt",
            b"blocked",
            false,
            1_700_000_000,
        );
        assert!(matches!(write_res, Err(BrokerError::Denied(_))));
        assert!(!secret_dir.join("new.txt").exists());

        // Non-existent target under canonicalized ancestor must still be blocked before creation.
        let canon_work = os_broker::resolve_existing_final_path(&work).unwrap();
        let future_candidate = normalize_host_lexical_path(
            &Path::new(&canon_work)
                .join("FutureDenied")
                .join("secret.txt")
                .to_string_lossy(),
        )
        .unwrap();
        assert!(matches!(
            check_denied_prefixes(&policy, &work, &future_candidate),
            Err(BrokerError::Denied(_))
        ));

        // On Unix, also verify non-existent denied_prefix under a symlinked ancestor matches its canonical target.
        #[cfg(unix)]
        {
            let real_anc = base.join("RealAncestor");
            let link_anc = base.join("LinkAncestor");
            std::fs::create_dir_all(&real_anc).unwrap();
            std::os::unix::fs::symlink(&real_anc, &link_anc).unwrap();

            let link_denied = link_anc.join("NonExistentSecret");
            let link_toml = format!(
                r#"
version = 1
name = "h1-sym-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
denied_prefixes = ["{}"]
"#,
                link_denied.to_string_lossy(),
            );
            let link_policy = CompiledPolicy::from_toml_str(&link_toml).unwrap();
            let real_cand = normalize_host_lexical_path(
                &real_anc
                    .join("NonExistentSecret")
                    .join("child.txt")
                    .to_string_lossy(),
            )
            .unwrap();
            assert!(matches!(
                check_denied_prefixes(&link_policy, &work, &real_cand),
                Err(BrokerError::Denied(_))
            ));

            // Reverse direction (e.g., macOS /var -> /private/var): canonical denied_prefix must
            // also block a lexical candidate referencing the symlinked ancestor.
            let canon_denied = real_anc.join("NonExistentSecret");
            let canon_toml = format!(
                r#"
version = 1
name = "h1-sym-rev-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
denied_prefixes = ["{}"]
"#,
                canon_denied.to_string_lossy(),
            );
            let canon_policy = CompiledPolicy::from_toml_str(&canon_toml).unwrap();
            let link_cand = normalize_host_lexical_path(
                &link_anc
                    .join("NonExistentSecret")
                    .join("child.txt")
                    .to_string_lossy(),
            )
            .unwrap();
            assert!(matches!(
                check_denied_prefixes(&canon_policy, &work, &link_cand),
                Err(BrokerError::Denied(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn s4c_h2_ro_over_rw_precedence_all_checkpoints_and_fail_closed_read_roots() {
        let base = std::env::temp_dir().join(format!(
            "wardline_broker_h2_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let work = base.join("ws");
        let ro_dir = work.join("ro");
        let rw_dir = work.join("rw");
        std::fs::create_dir_all(&ro_dir).unwrap();
        std::fs::create_dir_all(&rw_dir).unwrap();
        std::fs::write(ro_dir.join("keep.txt"), b"original").unwrap();

        let toml_src = r#"
version = 1
name = "h2-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["./ro"]
workspace_write = ["."]
[approvals]
require_on_write = false
"#;
        let policy = CompiledPolicy::from_toml_str(toml_src).unwrap();

        // Writing into non-RO subdir succeeds.
        let ok = broker_write(
            &policy,
            &work,
            None,
            None,
            "rw/ok.txt",
            b"allowed",
            false,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(ok.bytes_written, 7);

        // Overwriting existing file in RO subdir is denied without mutating file.
        let denied_existing = broker_write(
            &policy,
            &work,
            None,
            None,
            "ro/keep.txt",
            b"tampered",
            false,
            1_700_000_000,
        );
        assert!(matches!(
            denied_existing,
            Err(BrokerError::Denied(ref msg)) if msg.contains("read-only workspace_read")
        ));
        assert_eq!(std::fs::read(ro_dir.join("keep.txt")).unwrap(), b"original");

        // Creating new file in RO subdir is denied without leaving file behind.
        let denied_new = broker_write(
            &policy,
            &work,
            None,
            None,
            "ro/new.txt",
            b"tampered",
            false,
            1_700_000_000,
        );
        assert!(matches!(
            denied_new,
            Err(BrokerError::Denied(ref msg)) if msg.contains("read-only workspace_read")
        ));
        assert!(!ro_dir.join("new.txt").exists());

        // Non-existent RO root under existing ancestor resolves canonical length properly.
        let nonexistent_ro = resolve_policy_root("./future_ro", &work).unwrap();
        let rw_root = resolve_policy_root(".", &work).unwrap();
        let target_in_future_ro = normalize_host_lexical_path(
            &Path::new(&rw_root.canonical)
                .join("future_ro")
                .join("a.txt")
                .to_string_lossy(),
        )
        .unwrap();
        assert!(matches!(
            check_ro_over_rw_precedence(
                &target_in_future_ro,
                std::slice::from_ref(&rw_root),
                std::slice::from_ref(&nonexistent_ro),
            ),
            Err(BrokerError::Denied(_))
        ));

        // Unresolvable / invalid restrictive read_root fails closed instead of being silently dropped.
        let bad_roots = vec!["bad\0ro".to_string()];
        assert!(collect_restrictive_policy_roots(&bad_roots, &work).is_err());

        // On Unix, a symlinked workspace_read root is NOT silently dropped by collect_restrictive_policy_roots.
        #[cfg(unix)]
        {
            let ro_link = work.join("ro_link");
            std::os::unix::fs::symlink(&ro_dir, &ro_link).unwrap();
            assert!(resolve_policy_root("./ro_link", &work).is_err());
            let kept = collect_restrictive_policy_roots(&["./ro_link".to_string()], &work).unwrap();
            assert_eq!(kept.len(), 1);
            let ro_canon = os_broker::resolve_existing_final_path(&ro_dir).unwrap();
            assert_eq!(kept[0].canonical, ro_canon);
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
