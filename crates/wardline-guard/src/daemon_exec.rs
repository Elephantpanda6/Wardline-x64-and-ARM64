#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};

use uuid::Uuid;
use wardline_approval::compute_bound_action_digest;
use wardline_core::binary::{inspect_binary_file, BinaryFormat};
use wardline_core::path::{is_host_prefix_match, normalize_host_lexical_path};
use wardline_core::{
    ActionRequest, ArchExecutionMode, Decision, IsolationLevel, TargetArch, TargetOs,
};
use wardline_log::{compute_argv_digest_hex, is_tainted_marker_present, AuditEvent};
use wardline_policy::manifest::WorkspaceMode;
use wardline_policy::{
    evaluate_action_explained, AnomalyAction, CompiledPolicy, ExecContext, SessionPhase,
};
use wardline_sandbox::{
    probe_capabilities, select_backend_for_tier_configured, EngineStatus, IsolationBackend,
    L2RuntimeConfig, SandboxInitError, SpawnConfig, SpawnOutput,
};
use zeroize::{Zeroize, Zeroizing};

use crate::daemon::{
    canonicalize_if_exists, cert_exec_scope_allows, resolve_executable_with_origin,
    resolve_working_dir, unix_now_secs, GuardEngine, InFlightLease, InnerStep, RequestPostamble,
    ScopedStateGuard, VerifiedCertInfo,
};
use crate::daemon_escrow::{remap_path_into_dir, remap_policy_into_dir};
use crate::file_broker::{check_denied_prefixes, is_path_within_policy_or_base};
use crate::protocol::{GuardResponse, RunToolPayload};

pub(crate) struct SessionCopyPlan {
    base_dir: PathBuf,
    policy: CompiledPolicy,
    orig_cwd_str: String,
}

pub(crate) struct PreparedRunTool {
    action_id: String,
    intent_act: String,
    exe_str: String,
    matched_rule: String,
    isolation: IsolationLevel,
    spawn_cfg: SpawnConfig,
    backend: Box<dyn IsolationBackend>,
    session_copy_plan: Option<SessionCopyPlan>,
    workspace_rwlock: Arc<RwLock<()>>,
    pub(crate) lease: InFlightLease,
    pub(crate) postamble: Box<RequestPostamble>,
}

struct PreparedRunToolInner {
    exe_str: String,
    matched_rule: String,
    isolation: IsolationLevel,
    spawn_cfg: SpawnConfig,
    backend: Box<dyn IsolationBackend>,
    session_copy_plan: Option<SessionCopyPlan>,
    lease: InFlightLease,
}

enum RunToolPrepInner {
    Ready(Box<PreparedRunToolInner>),
    Early(GuardResponse, Option<String>),
}

pub(crate) enum RunToolPhase2Outcome {
    SessionCopyError(String),
    SessionCopyWorkingDirDenied(String),
    Executed(Result<SpawnOutput, SandboxInitError>),
}

fn anchor_root_path(active_base_dir: &Path, raw: &str) -> String {
    let p = Path::new(raw);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else if raw == "." {
        active_base_dir.to_path_buf()
    } else {
        active_base_dir.join(p)
    };
    normalize_host_lexical_path(&joined.to_string_lossy())
        .unwrap_or_else(|_| joined.to_string_lossy().into_owned())
}

pub(crate) fn execute_run_tool_phase2(prepared: &mut PreparedRunTool) -> RunToolPhase2Outcome {
    let session_copy = if let Some(ref plan) = prepared.session_copy_plan {
        let create_res = {
            let _ws_read = prepared
                .workspace_rwlock
                .read()
                .unwrap_or_else(|e| e.into_inner());
            SessionWorkspaceCopy::create_from(&plan.base_dir, &plan.policy)
        };
        let sc = match create_res {
            Ok(sc) => sc,
            Err(e) => return RunToolPhase2Outcome::SessionCopyError(e.to_string()),
        };
        let sc_dir = canonicalize_if_exists(sc.dir.clone()).unwrap_or_else(|_| sc.dir.clone());
        let remapped_policy = remap_policy_into_dir(&plan.base_dir, &plan.policy, &sc_dir);
        let remapped_cwd = remap_path_into_dir(&plan.base_dir, &plan.orig_cwd_str, &sc_dir);
        if !Path::new(&remapped_cwd).is_dir() {
            return RunToolPhase2Outcome::SessionCopyWorkingDirDenied(remapped_cwd);
        }
        prepared.spawn_cfg.working_dir = remapped_cwd;
        prepared.spawn_cfg.rw_paths = remapped_policy
            .write_roots
            .iter()
            .map(|r| anchor_root_path(&sc_dir, r))
            .collect();
        prepared.spawn_cfg.ro_paths = remapped_policy
            .read_roots
            .iter()
            .map(|r| anchor_root_path(&sc_dir, r))
            .collect();
        Some(sc)
    } else {
        None
    };

    let res = prepared.backend.execute(&prepared.spawn_cfg);
    prepared.backend.teardown();
    drop(session_copy);
    RunToolPhase2Outcome::Executed(res)
}

fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn quote_win32_cmdline(exe: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_win32_arg(exe));
    for arg in args {
        parts.push(quote_win32_arg(arg));
    }
    parts.join(" ")
}

struct SessionWorkspaceCopy {
    dir: PathBuf,
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_ancestor_of_any_policy_root(
    policy: &CompiledPolicy,
    base_dir: &Path,
    candidate: &str,
) -> bool {
    for raw in policy.read_roots.iter().chain(policy.write_roots.iter()) {
        let p = Path::new(raw);
        let joined = if p.is_absolute() {
            p.to_path_buf()
        } else if raw == "." {
            base_dir.to_path_buf()
        } else {
            base_dir.join(p)
        };
        if let Ok(lex) = normalize_host_lexical_path(&joined.to_string_lossy()) {
            if is_host_prefix_match(&lex, candidate) {
                return true;
            }
        }
        if let Ok(canon) = canonicalize_if_exists(joined) {
            if let Ok(canon_norm) = normalize_host_lexical_path(&canon.to_string_lossy()) {
                if is_host_prefix_match(&canon_norm, candidate) {
                    return true;
                }
            }
        }
    }
    false
}

impl SessionWorkspaceCopy {
    fn create_from(src: &Path, policy: &CompiledPolicy) -> std::io::Result<Self> {
        let src_meta = std::fs::symlink_metadata(src)?;
        if is_symlink_or_reparse(&src_meta) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "session-copy source '{}' must not be a symlink or reparse point",
                    src.display()
                ),
            ));
        }
        let dst = std::env::temp_dir().join(format!(
            "wardline_sess_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dst)?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir(&dst)?;
        }
        if let Err(e) = wardline_platform::acl::protect_path_owner_only(&dst) {
            let _ = std::fs::remove_dir_all(&dst);
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("failed protecting session-copy workspace directory: {e}"),
            ));
        }
        if src_meta.is_dir() {
            if let Err(e) = copy_dir_no_symlinks(src, &dst, policy, src) {
                let _ = std::fs::remove_dir_all(&dst);
                return Err(e);
            }
        }
        Ok(Self { dir: dst })
    }
}

impl Drop for SessionWorkspaceCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn copy_dir_no_symlinks(
    src: &Path,
    dst: &Path,
    policy: &CompiledPolicy,
    base_dir: &Path,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| {
            s.eq_ignore_ascii_case(".wardline")
                || s.eq_ignore_ascii_case(".git")
                || s.eq_ignore_ascii_case("target")
        }) {
            continue;
        }
        let s_path = entry.path();
        let meta = std::fs::symlink_metadata(&s_path)?;
        if is_symlink_or_reparse(&meta) {
            continue;
        }
        if let Err(wardline_platform::PlatformError::ReparseBlocked(_)) =
            wardline_platform::fs_safe::verify_no_reparse_from_root(base_dir, &s_path)
        {
            continue;
        }
        let Ok(entry_norm) = normalize_host_lexical_path(&s_path.to_string_lossy()) else {
            continue;
        };
        if check_denied_prefixes(policy, base_dir, &entry_norm).is_err() {
            continue;
        }
        let within_roots = is_path_within_policy_or_base(policy, base_dir, &entry_norm, false);
        let d_path = dst.join(&name);
        if meta.is_dir() {
            if !within_roots && !is_ancestor_of_any_policy_root(policy, base_dir, &entry_norm) {
                continue;
            }
            std::fs::create_dir_all(&d_path)?;
            copy_dir_no_symlinks(&s_path, &d_path, policy, base_dir)?;
        } else if meta.is_file() {
            if !within_roots {
                continue;
            }
            if wardline_platform::cow::is_hardlinked_file(&s_path)? {
                continue;
            }
            match wardline_platform::cow::clone_file_cow(&s_path, &d_path) {
                Ok(_) => {}
                Err(wardline_platform::PlatformError::ReparseBlocked(msg)) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        msg,
                    ));
                }
                Err(wardline_platform::PlatformError::Denied(msg))
                    if msg.contains("hardlinked files (nlink > 1) are blocked") =>
                {
                    continue;
                }
                Err(wardline_platform::PlatformError::Io(io_err)) => return Err(io_err),
                Err(other) => {
                    return Err(std::io::Error::other(other.to_string()));
                }
            }
        }
    }
    Ok(())
}

fn is_trusted_system_exec_path(candidate: &str) -> bool {
    #[cfg(windows)]
    {
        let norm_cand =
            normalize_host_lexical_path(candidate).unwrap_or_else(|_| candidate.to_string());
        let cand_lc = norm_cand.to_ascii_lowercase().replace('/', "\\");
        const WRITABLE_SUBTREES: &[&str] = &[
            "\\temp\\",
            "\\tasks\\",
            "\\tracing\\",
            "\\system32\\tasks\\",
            "\\system32\\spool\\drivers\\color\\",
            "\\syswow64\\tasks\\",
            "\\syswow64\\spool\\drivers\\color\\",
        ];
        if WRITABLE_SUBTREES.iter().any(|sub| cand_lc.contains(sub))
            || cand_lc.ends_with("\\temp")
            || cand_lc.ends_with("\\tasks")
            || cand_lc.ends_with("\\tracing")
            || cand_lc.ends_with("\\system32\\tasks")
            || cand_lc.ends_with("\\system32\\spool\\drivers\\color")
            || cand_lc.ends_with("\\syswow64\\tasks")
            || cand_lc.ends_with("\\syswow64\\spool\\drivers\\color")
        {
            return false;
        }
    }
    #[cfg(windows)]
    let roots: Vec<String> = {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let sys_root_pb = PathBuf::from(&sys_root);
        let mut r = vec![sys_root_pb.join("System32").to_string_lossy().into_owned()];
        let syswow64 = sys_root_pb.join("SysWOW64");
        if syswow64.is_dir() {
            r.push(syswow64.to_string_lossy().into_owned());
        }
        for var in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Ok(val) = std::env::var(var) {
                if !val.trim().is_empty() {
                    r.push(val);
                }
            }
        }
        r
    };
    #[cfg(unix)]
    let roots: Vec<String> = {
        let mut r = vec![
            "/usr/bin".to_string(),
            "/bin".to_string(),
            "/usr/sbin".to_string(),
            "/sbin".to_string(),
            "/usr/lib".to_string(),
            "/usr/libexec".to_string(),
            "/usr/local/bin".to_string(),
            "/usr/local/libexec".to_string(),
        ];
        if cfg!(target_os = "macos") {
            r.push("/opt/homebrew/bin".to_string());
            r.push("/opt/homebrew/Cellar".to_string());
        }
        r
    };

    for raw in roots {
        let pb = PathBuf::from(&raw);
        let norm = normalize_host_lexical_path(&raw).ok();
        let canon = canonicalize_if_exists(pb)
            .ok()
            .and_then(|p| normalize_host_lexical_path(&p.to_string_lossy()).ok());
        if norm
            .as_deref()
            .is_some_and(|r| is_host_prefix_match(candidate, r))
            || canon
                .as_deref()
                .is_some_and(|r| is_host_prefix_match(candidate, r))
        {
            return true;
        }
    }
    false
}

impl GuardEngine {
    fn build_child_env(&self, overrides: &[(String, String)]) -> Vec<(String, String)> {
        let exec = &self.cfg.policy.manifest.execution;
        let mut pairs = Vec::new();
        for key in &exec.allowed_env {
            if let Some((_, val)) = overrides.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)) {
                pairs.push((key.clone(), val.clone()));
            } else if let Ok(host_val) = std::env::var(key) {
                pairs.push((key.clone(), host_val));
            }
        }
        if exec.inherit_env {
            for (k, v) in std::env::vars() {
                if !pairs.iter().any(|(ek, _)| ek.eq_ignore_ascii_case(&k)) {
                    pairs.push((k, v));
                }
            }
        }
        pairs
    }

    fn deny_exec(
        &self,
        executable: &str,
        reason: String,
        rule_id: Option<&str>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) -> (GuardResponse, Option<String>) {
        self.log_event(AuditEvent::PolicyDecision {
            action: format!("exec:{executable}"),
            decision: "deny".into(),
            reason: reason.clone(),
            rule_id: rule_id.map(ToOwned::to_owned),
            cert_id: verified_cert.map(|c| c.leaf_cert_id.to_string()),
        });
        (
            GuardResponse::denied(
                reason,
                Some(format!(
                    "Inspect policy via 'wardline policy show' or allow '{executable}' only if explicitly trusted."
                )),
            ),
            rule_id.map(ToOwned::to_owned),
        )
    }

    fn record_run_tool_outcome(
        &self,
        action_id: String,
        intent_act: &str,
        resp: &GuardResponse,
        matched_rule: Option<&str>,
        verified_cert: Option<&VerifiedCertInfo>,
    ) {
        match resp {
            GuardResponse::Ok { payload } => {
                let code = payload
                    .get("exit_code")
                    .and_then(|v| v.as_u64())
                    .and_then(|c| u32::try_from(c).ok());
                self.record_outcome(
                    action_id,
                    intent_act,
                    "allow",
                    "sandbox execution finished",
                    code,
                    matched_rule,
                    verified_cert,
                );
            }
            GuardResponse::Denied { reason, .. } => {
                self.record_outcome(
                    action_id,
                    intent_act,
                    "deny",
                    reason,
                    None,
                    matched_rule,
                    verified_cert,
                );
            }
            GuardResponse::ApprovalRequired { reason, .. } => {
                self.record_outcome(
                    action_id,
                    intent_act,
                    "require_approval",
                    reason,
                    None,
                    matched_rule,
                    verified_cert,
                );
            }
            GuardResponse::Error { code, message } => {
                self.record_outcome(
                    action_id,
                    intent_act,
                    "error",
                    &format!("{code}: {message}"),
                    None,
                    matched_rule,
                    verified_cert,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_run_tool(
        &mut self,
        executable: String,
        args: Vec<String>,
        working_dir: Option<String>,
        env_overrides: Vec<(String, String)>,
        approval_ticket_id: Option<Uuid>,
        scoped_agent_id: Option<String>,
        postamble: Box<RequestPostamble>,
    ) -> InnerStep {
        let intent_act = format!("exec:{executable}");
        let argv_digest = compute_argv_digest_hex(&executable, &args);
        let eff_iso = self
            .effective_policy()
            .manifest
            .execution
            .isolation
            .as_str();
        let action_id = match self.record_intent(
            &intent_act,
            &argv_digest,
            eff_iso,
            postamble.verified_cert.as_ref(),
        ) {
            Ok(id) => id,
            Err(resp) => return InnerStep::Complete(resp, postamble),
        };
        match self.prepare_run_tool_inner(
            executable,
            args,
            working_dir,
            env_overrides,
            postamble.verified_cert.as_ref(),
            approval_ticket_id,
            scoped_agent_id,
        ) {
            RunToolPrepInner::Early(resp, matched_rule) => {
                self.record_run_tool_outcome(
                    action_id,
                    &intent_act,
                    &resp,
                    matched_rule.as_deref(),
                    postamble.verified_cert.as_ref(),
                );
                InnerStep::Complete(resp, postamble)
            }
            RunToolPrepInner::Ready(inner) => {
                InnerStep::ExecuteRunTool(Box::new(PreparedRunTool {
                    action_id,
                    intent_act,
                    exe_str: inner.exe_str,
                    matched_rule: inner.matched_rule,
                    isolation: inner.isolation,
                    spawn_cfg: inner.spawn_cfg,
                    backend: inner.backend,
                    session_copy_plan: inner.session_copy_plan,
                    workspace_rwlock: Arc::clone(&self.workspace_rwlock),
                    lease: inner.lease,
                    postamble,
                }))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_run_tool_inner(
        &mut self,
        executable: String,
        args: Vec<String>,
        working_dir: Option<String>,
        env_overrides: Vec<(String, String)>,
        verified_cert: Option<&VerifiedCertInfo>,
        approval_ticket_id: Option<Uuid>,
        scoped_agent_id: Option<String>,
    ) -> RunToolPrepInner {
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        if executable.contains(['\0', '\r', '\n'])
            || args.iter().any(|a| a.contains(['\0', '\r', '\n']))
        {
            let (resp, rule) = self.deny_exec(
                &executable,
                "control characters rejected in executable or args".into(),
                Some("execution.control_chars"),
                verified_cert,
            );
            return RunToolPrepInner::Early(resp, rule);
        }
        if env_overrides.iter().any(|(k, v)| {
            k.is_empty()
                || k.contains(['\0', '=', '\r', '\n'])
                || v.contains(['\0', '\r', '\n'])
                || k.eq_ignore_ascii_case("PATH")
                || k.eq_ignore_ascii_case("SystemRoot")
                || k.eq_ignore_ascii_case("WINDIR")
                || k.eq_ignore_ascii_case("LD_PRELOAD")
                || k.eq_ignore_ascii_case("LD_LIBRARY_PATH")
                || k.eq_ignore_ascii_case("LD_AUDIT")
                || k.eq_ignore_ascii_case("DYLD_INSERT_LIBRARIES")
                || k.eq_ignore_ascii_case("DYLD_LIBRARY_PATH")
                || k.eq_ignore_ascii_case("DYLD_FRAMEWORK_PATH")
                || k.eq_ignore_ascii_case("IFS")
                || k.eq_ignore_ascii_case("BASH_ENV")
                || k.eq_ignore_ascii_case("ENV")
        }) {
            let (resp, rule) = self.deny_exec(
                &executable,
                "invalid or protected system key in env_overrides".into(),
                Some("execution.env_override"),
                verified_cert,
            );
            return RunToolPrepInner::Early(resp, rule);
        }

        let raw_policy = self.effective_policy();
        let (eff_policy, eff_base_dir, eff_working_dir, active_shadow_dir) =
            if let Some(ref escrow) = self.active_escrow {
                let sdir = canonicalize_if_exists(escrow.shadow.shadow_dir().to_path_buf())
                    .unwrap_or_else(|_| escrow.shadow.shadow_dir().to_path_buf());
                let remapped_wd = working_dir
                    .as_deref()
                    .map(|w| self.remap_path_into_escrow(w, &sdir));
                (
                    self.remap_policy_into_escrow(&raw_policy, &sdir),
                    sdir.clone(),
                    remapped_wd,
                    Some(sdir),
                )
            } else {
                (raw_policy, self.cfg.base_dir.clone(), working_dir, None)
            };

        let cwd = match resolve_working_dir(
            &eff_base_dir,
            eff_working_dir.as_deref(),
            &eff_policy.manifest.execution.working_dir,
        ) {
            Ok(p) => p,
            Err(reason) => {
                let (resp, rule) = self.deny_exec(
                    &executable,
                    reason,
                    Some("execution.working_dir"),
                    verified_cert,
                );
                return RunToolPrepInner::Early(resp, rule);
            }
        };
        if !cwd.is_dir() {
            let (resp, rule) = self.deny_exec(
                &executable,
                format!(
                    "working_dir '{}' is not an existing directory",
                    cwd.display()
                ),
                Some("execution.working_dir"),
                verified_cert,
            );
            return RunToolPrepInner::Early(resp, rule);
        }
        let cwd_str = match normalize_host_lexical_path(&cwd.to_string_lossy()) {
            Ok(s) => s,
            Err(e) => {
                let (resp, rule) = self.deny_exec(
                    &executable,
                    e.to_string(),
                    Some("execution.working_dir"),
                    verified_cert,
                );
                return RunToolPrepInner::Early(resp, rule);
            }
        };
        if let Err(e) = check_denied_prefixes(&eff_policy, &eff_base_dir, &cwd_str) {
            let (resp, rule) = self.deny_exec(
                &executable,
                e.to_string(),
                Some("filesystem.denied_prefixes"),
                verified_cert,
            );
            return RunToolPrepInner::Early(resp, rule);
        }
        if !is_path_within_policy_or_base(&eff_policy, &eff_base_dir, &cwd_str, true) {
            let (resp, rule) = self.deny_exec(
                &executable,
                format!("working_dir '{cwd_str}' outside authorized workspace roots"),
                Some("execution.working_dir"),
                verified_cert,
            );
            return RunToolPrepInner::Early(resp, rule);
        }

        let (resolved_exe, resolved_from_cwd) =
            match resolve_executable_with_origin(&executable, &cwd) {
                Ok(p) => p,
                Err(r) => {
                    let (resp, rule) = self.deny_exec(
                        &executable,
                        r,
                        Some("execution.allow_binaries"),
                        verified_cert,
                    );
                    return RunToolPrepInner::Early(resp, rule);
                }
            };

        if !executable.contains(['\\', '/', ':'])
            && resolved_from_cwd
            && (resolved_exe.exists() || resolved_exe.symlink_metadata().is_ok())
        {
            let (resp, rule) = self.deny_exec(
                &executable,
                "bare executable resolved from working_dir is denied (use explicit path or PATH)"
                    .into(),
                Some("execution.workspace_binary"),
                verified_cert,
            );
            return RunToolPrepInner::Early(resp, rule);
        }

        let exe_str = match normalize_host_lexical_path(&resolved_exe.to_string_lossy()) {
            Ok(s) => s,
            Err(e) => {
                let (resp, rule) = self.deny_exec(
                    &executable,
                    e.to_string(),
                    Some("execution.allow_binaries"),
                    verified_cert,
                );
                return RunToolPrepInner::Early(resp, rule);
            }
        };
        if let Some(cert) = verified_cert {
            if let Err(reason) = cert_exec_scope_allows(
                &cert.scopes,
                &executable,
                &exe_str,
                resolved_from_cwd,
                &self.cfg.base_dir,
                active_shadow_dir.as_deref(),
            ) {
                let (resp, rule) =
                    self.deny_exec(&exe_str, reason, Some("cert.scope_denied"), verified_cert);
                return RunToolPrepInner::Early(resp, rule);
            }
        }
        if let Err(e) = check_denied_prefixes(&eff_policy, &eff_base_dir, &exe_str) {
            let (resp, rule) = self.deny_exec(
                &exe_str,
                e.to_string(),
                Some("filesystem.denied_prefixes"),
                verified_cert,
            );
            return RunToolPrepInner::Early(resp, rule);
        }
        if !eff_policy.manifest.execution.allow_workspace_binaries
            && !is_trusted_system_exec_path(&exe_str)
        {
            let (resp, rule) = self.deny_exec(
                &exe_str,
                format!(
                    "workspace-planted executable '{exe_str}' denied by default ([execution].allow_workspace_binaries = false)"
                ),
                Some("execution.workspace_binary"),
                verified_cert,
            );
            return RunToolPrepInner::Early(resp, rule);
        }
        if !is_path_within_policy_or_base(&eff_policy, &eff_base_dir, &exe_str, false)
            && !is_trusted_system_exec_path(&exe_str)
        {
            let (resp, rule) = self.deny_exec(
                &exe_str,
                format!(
                    "executable '{exe_str}' outside authorized workspace roots or system directories"
                ),
                Some("execution.workspace_binary"),
                verified_cert,
            );
            return RunToolPrepInner::Early(resp, rule);
        }

        let binary_info = inspect_binary_file(&resolved_exe).ok();
        let pe_class = binary_info
            .as_ref()
            .map(|b| b.to_pe_class())
            .unwrap_or(wardline_core::PeClass::NotPe);
        if binary_info
            .as_ref()
            .is_some_and(|b| b.format == BinaryFormat::ScriptOrRaw)
            && eff_policy.manifest.execution.deny_scripts
        {
            let (resp, rule) = self.deny_exec(
                &exe_str,
                "non-executable script or raw file execution denied".into(),
                Some("execution.deny_scripts"),
                verified_cert,
            );
            return RunToolPrepInner::Early(resp, rule);
        }

        let action = ActionRequest::ProcessExec {
            executable: exe_str.clone(),
            args: args.clone(),
        };
        let explained = evaluate_action_explained(
            &eff_policy,
            &action,
            Some(ExecContext {
                host_os: TargetOs::host(),
                host_arch: TargetArch::host(),
                pe_class,
                binary_info,
            }),
        );

        let mut matched_rule = explained.matched_rule;
        let mut decision = explained.decision;
        if matches!(decision, Decision::Allow | Decision::RequireApproval { .. }) {
            if let Err(reason) = self.check_cedar_abac(&eff_policy, &action) {
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("exec:{exe_str}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some("cedar.abac".into()),
                    cert_id,
                });
                return RunToolPrepInner::Early(
                    GuardResponse::denied(reason, None),
                    Some("cedar.abac".to_string()),
                );
            }
        }
        if matches!(decision, Decision::Deny { .. }) {
            if let Decision::Deny { reason } = decision {
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("exec:{exe_str}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some(matched_rule.clone()),
                    cert_id,
                });
                return RunToolPrepInner::Early(
                    GuardResponse::denied(reason, explained.remediation),
                    Some(matched_rule),
                );
            }
        }

        if self.is_tainted(&eff_policy) {
            if eff_policy.manifest.provenance.deny_mutating_when_tainted {
                let reason = "mutating tool execution denied while session provenance is untrusted"
                    .to_string();
                self.log_event(AuditEvent::ProvenanceViolation {
                    session_id: self.session_id.clone(),
                    action: format!("exec:{exe_str}"),
                    reason: reason.clone(),
                });
                let (resp, rule) =
                    self.deny_exec(&exe_str, reason, Some("provenance.tainted"), verified_cert);
                return RunToolPrepInner::Early(resp, rule);
            } else if eff_policy.manifest.provenance.require_approval_when_tainted
                && matches!(decision, Decision::Allow)
            {
                matched_rule = "provenance.tainted".to_string();
                decision = Decision::RequireApproval {
                    reason: "session tainted by untrusted provenance; explicit approval required for tool execution".into(),
                    scope_key: format!("taint:exec:{exe_str}"),
                };
            }
        }

        let child_env_pairs = self.build_child_env(&env_overrides);

        match decision {
            Decision::Allow => {}
            Decision::Deny { reason } => {
                self.log_event(AuditEvent::PolicyDecision {
                    action: format!("exec:{exe_str}"),
                    decision: "deny".into(),
                    reason: reason.clone(),
                    rule_id: Some(matched_rule.clone()),
                    cert_id,
                });
                return RunToolPrepInner::Early(
                    GuardResponse::denied(reason, explained.remediation),
                    Some(matched_rule),
                );
            }
            Decision::RequireApproval { reason, scope_key } => {
                let Some(ref store) = self.approvals else {
                    let (resp, rule) = self.deny_exec(
                        &exe_str,
                        "tool execution requires approval without active ApprovalStore".into(),
                        Some(&matched_rule),
                        verified_cert,
                    );
                    return RunToolPrepInner::Early(resp, rule);
                };
                let prov_binding = self.provenance_digest_if_enabled(&eff_policy);
                let mut sorted_env_pairs = child_env_pairs.clone();
                sorted_env_pairs.sort();
                let payload_binding = match serde_json::to_vec(&(
                    &cwd_str,
                    &sorted_env_pairs,
                    prov_binding.as_deref(),
                )) {
                    Ok(bytes) => Zeroizing::new(bytes),
                    Err(e) => {
                        for (mut k, mut v) in sorted_env_pairs {
                            k.zeroize();
                            v.zeroize();
                        }
                        return RunToolPrepInner::Early(
                            GuardResponse::Error {
                                code: "digest_error".into(),
                                message: e.to_string(),
                            },
                            Some(matched_rule),
                        );
                    }
                };
                for (mut k, mut v) in sorted_env_pairs {
                    k.zeroize();
                    v.zeroize();
                }
                let digest = match compute_bound_action_digest(
                    &action,
                    &eff_policy.manifest.name,
                    &scope_key,
                    &payload_binding,
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        return RunToolPrepInner::Early(
                            GuardResponse::Error {
                                code: "digest_error".into(),
                                message: e.to_string(),
                            },
                            Some(matched_rule),
                        );
                    }
                };
                if let Some(tid) = approval_ticket_id {
                    if let Err(e) = store.consume(tid, digest, unix_now_secs()) {
                        let (resp, rule) = self.deny_exec(
                            &exe_str,
                            format!("approval verification failed: {e}"),
                            Some("approvals.invalid_ticket"),
                            verified_cert,
                        );
                        return RunToolPrepInner::Early(resp, rule);
                    }
                } else {
                    match store.submit_request(
                        digest,
                        &scope_key,
                        &reason,
                        unix_now_secs(),
                        eff_policy.manifest.approvals.default_ttl_secs,
                    ) {
                        Ok(ticket) => {
                            self.log_event(AuditEvent::PolicyDecision {
                                action: format!("exec:{exe_str}"),
                                decision: "require_approval".into(),
                                reason: reason.clone(),
                                rule_id: Some(matched_rule.clone()),
                                cert_id,
                            });
                            return RunToolPrepInner::Early(
                                GuardResponse::ApprovalRequired {
                                    ticket_id: ticket.ticket_id,
                                    action_digest_hex: ticket.action_digest_hex,
                                    scope_key,
                                    reason,
                                },
                                Some(matched_rule),
                            );
                        }
                        Err(e) => {
                            return RunToolPrepInner::Early(
                                GuardResponse::Error {
                                    code: "approval_store_error".into(),
                                    message: e.to_string(),
                                },
                                Some(matched_rule),
                            );
                        }
                    }
                }
            }
        }

        if !resolved_exe.is_file() {
            return RunToolPrepInner::Early(
                GuardResponse::Error {
                    code: "executable_not_found".into(),
                    message: format!("executable '{}' not found on disk", resolved_exe.display()),
                },
                Some(matched_rule),
            );
        }

        // Auto-open escrow if WorkspaceMode::Escrow is active and no explicit escrow is open yet.
        let mut active_policy = eff_policy;
        let mut active_base_dir = eff_base_dir;
        let mut active_cwd_str = cwd_str;
        if self.active_escrow.is_none()
            && active_policy.manifest.filesystem.workspace_mode == WorkspaceMode::Escrow
        {
            if let Err(resp) = self.open_escrow(Some("auto".into())) {
                return RunToolPrepInner::Early(resp, Some("escrow.begin_error".to_string()));
            }
            if let Some(ref escrow) = self.active_escrow {
                let sdir = canonicalize_if_exists(escrow.shadow.shadow_dir().to_path_buf())
                    .unwrap_or_else(|_| escrow.shadow.shadow_dir().to_path_buf());
                active_policy = self.remap_policy_into_escrow(&active_policy, &sdir);
                active_cwd_str = self.remap_path_into_escrow(&active_cwd_str, &sdir);
                active_base_dir = sdir;
            }
        }

        let session_copy_plan = if self.active_escrow.is_none()
            && active_policy.manifest.filesystem.workspace_mode == WorkspaceMode::SessionCopy
        {
            Some(SessionCopyPlan {
                base_dir: self.cfg.base_dir.clone(),
                policy: active_policy.clone(),
                orig_cwd_str: active_cwd_str.clone(),
            })
        } else {
            None
        };

        let counter = self
            .session_counter
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let exec_cfg = &active_policy.manifest.execution;
        let arch_mode = active_policy.manifest.architecture.mode;

        let prefix_clean: String = active_policy
            .manifest
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .take(28)
            .collect();
        let container_name: String = format!(
            "wardline.{}.{}.{}",
            if prefix_clean.is_empty() {
                "policy"
            } else {
                prefix_clean.as_str()
            },
            std::process::id(),
            counter
        )
        .chars()
        .take(63)
        .collect();

        let mut full_argv = Vec::with_capacity(1 + args.len());
        full_argv.push(exe_str.clone());
        full_argv.extend(args.iter().cloned());

        #[cfg(windows)]
        let cmdline = quote_win32_cmdline(&exe_str, &args);
        #[cfg(unix)]
        let cmdline = {
            let _ = quote_win32_cmdline;
            full_argv.join("\0")
        };

        let rw_paths = active_policy
            .write_roots
            .iter()
            .map(|r| anchor_root_path(&active_base_dir, r))
            .collect();
        let ro_paths = active_policy
            .read_roots
            .iter()
            .map(|r| anchor_root_path(&active_base_dir, r))
            .collect();

        let spawn_cfg = SpawnConfig {
            executable: exe_str.clone(),
            cmdline,
            argv: Some(full_argv),
            working_dir: active_cwd_str,
            env_pairs: child_env_pairs,
            container_name,
            rw_paths,
            ro_paths,
            isolation: exec_cfg.isolation,
            timeout_ms: exec_cfg.timeout_ms,
            max_memory_bytes: exec_cfg.max_memory_mb.saturating_mul(1024 * 1024),
            max_processes: exec_cfg.max_processes,
            cpu_rate_percent: exec_cfg.cpu_rate_percent,
            allow_prism_x64: arch_mode == ArchExecutionMode::AllowPrismX64,
            allow_arm64ec: matches!(
                arch_mode,
                ArchExecutionMode::AllowArm64Ec | ArchExecutionMode::AllowPrismX64
            ),
            enable_acg: exec_cfg.acg,
            enable_cet: exec_cfg.cet_shadow_stack,
            single_process_mode: exec_cfg.isolation >= IsolationLevel::L1_5,
            enable_lpac: exec_cfg.isolation >= IsolationLevel::L1_5,
            max_output_bytes: exec_cfg.max_output_bytes.max(1024),
            require_userns: !exec_cfg.allow_degraded_linux_l1_without_userns,
            ..SpawnConfig::default()
        };

        let caps = match probe_capabilities() {
            Ok(c) => c,
            Err(rc) => {
                let (resp, rule) = self.deny_exec(
                    &exe_str,
                    format!("sandbox capability probe failed cleanly (status={rc})"),
                    Some("sandbox.probe_failed"),
                    verified_cert,
                );
                return RunToolPrepInner::Early(resp, rule);
            }
        };
        let l2_cfg = if exec_cfg.l2_image_dir.is_some()
            || exec_cfg.l2_image_pubkey_hex.is_some()
            || exec_cfg.l2_vsock_port.is_some()
        {
            let image_pubkey = match exec_cfg.l2_image_pubkey_hex.as_deref() {
                Some(hex_str) => match crate::decode_hex_32(hex_str, "l2_image_pubkey_hex") {
                    Ok(pk) => Some(pk),
                    Err(e) => {
                        let (resp, rule) = self.deny_exec(
                            &exe_str,
                            format!("invalid [execution].l2_image_pubkey_hex: {e}"),
                            Some("sandbox.l2_config"),
                            verified_cert,
                        );
                        return RunToolPrepInner::Early(resp, rule);
                    }
                },
                None => None,
            };
            Some(L2RuntimeConfig {
                image_dir: exec_cfg.l2_image_dir.as_deref().map(|raw| {
                    let p = Path::new(raw);
                    if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        self.cfg.base_dir.join(p)
                    }
                }),
                image_pubkey,
                vsock_port: exec_cfg.l2_vsock_port,
            })
        } else {
            None
        };
        let backend = match select_backend_for_tier_configured(
            exec_cfg.isolation,
            &caps,
            l2_cfg.as_ref(),
            exec_cfg.allow_degraded_linux_l1_without_userns,
        ) {
            Ok(b) => b,
            Err(e) => {
                let (resp, rule) = self.deny_exec(
                    &exe_str,
                    e.to_string(),
                    Some("sandbox.unavailable"),
                    verified_cert,
                );
                return RunToolPrepInner::Early(resp, rule);
            }
        };

        // Acquire in-flight leases ONLY after every Phase 1 check succeeds.
        let escrow_tx_id = if let Some(ref mut escrow) = self.active_escrow {
            escrow.in_flight_execs = escrow.in_flight_execs.saturating_add(1);
            Some(escrow.tx_id.clone())
        } else {
            None
        };
        let counted_host_exec = if escrow_tx_id.is_none() && session_copy_plan.is_none() {
            self.in_flight_host_execs = self.in_flight_host_execs.saturating_add(1);
            true
        } else {
            false
        };
        let counted_setup_op = if self.current_session_phase() == SessionPhase::Setup {
            self.in_flight_setup_ops = self.in_flight_setup_ops.saturating_add(1);
            true
        } else {
            false
        };

        RunToolPrepInner::Ready(Box::new(PreparedRunToolInner {
            exe_str,
            matched_rule,
            isolation: exec_cfg.isolation,
            spawn_cfg,
            backend,
            session_copy_plan,
            lease: InFlightLease {
                scoped_agent_id,
                escrow_tx_id,
                counted_host_exec,
                counted_setup_op,
            },
        }))
    }

    pub(crate) fn finish_run_tool(
        &mut self,
        prepared: Box<PreparedRunTool>,
        outcome: RunToolPhase2Outcome,
    ) -> GuardResponse {
        // Unconditionally release in-flight leases (and roll back any deferred escrow whose count hit 0).
        self.release_in_flight_lease(&prepared.lease);

        let PreparedRunTool {
            action_id,
            intent_act,
            exe_str,
            matched_rule,
            isolation,
            lease,
            postamble,
            ..
        } = *prepared;

        let subagent_revoked = lease
            .scoped_agent_id
            .as_deref()
            .is_some_and(|aid| !self.subagents.is_active_lineage(aid));
        let was_already_lockdown = self.behavioral_guard.as_mut().is_some_and(|bg| {
            let st = bg.check_state(unix_now_secs());
            st.tripped && matches!(st.action, None | Some(AnomalyAction::Lockdown))
        });
        let panic_tainted = self
            .wal
            .as_ref()
            .is_some_and(|w| is_tainted_marker_present(w.path()));
        let deny_all_lockdown = self.deny_all_lockdown;

        let (resp, final_rule) = if let Some(ref aid) = lease.scoped_agent_id {
            if subagent_revoked {
                self.finish_run_tool_body(
                    &exe_str,
                    &matched_rule,
                    isolation,
                    postamble.verified_cert.as_ref(),
                    outcome,
                    true,
                    was_already_lockdown,
                    panic_tainted,
                    deny_all_lockdown,
                )
            } else {
                let isolated_escrow = self.subagents.is_isolated_escrow(aid).unwrap_or(false);
                match self.subagents.take_exec_state(aid) {
                    Ok(sub_state) => {
                        let guard =
                            ScopedStateGuard::enter(self, aid.clone(), sub_state, isolated_escrow);
                        let res = guard.engine.finish_run_tool_body(
                            &exe_str,
                            &matched_rule,
                            isolation,
                            postamble.verified_cert.as_ref(),
                            outcome,
                            false,
                            was_already_lockdown,
                            panic_tainted,
                            deny_all_lockdown,
                        );
                        drop(guard);
                        res
                    }
                    Err(_) => self.finish_run_tool_body(
                        &exe_str,
                        &matched_rule,
                        isolation,
                        postamble.verified_cert.as_ref(),
                        outcome,
                        true,
                        was_already_lockdown,
                        panic_tainted,
                        deny_all_lockdown,
                    ),
                }
            }
        } else {
            self.finish_run_tool_body(
                &exe_str,
                &matched_rule,
                isolation,
                postamble.verified_cert.as_ref(),
                outcome,
                false,
                was_already_lockdown,
                panic_tainted,
                deny_all_lockdown,
            )
        };

        self.record_run_tool_outcome(
            action_id,
            &intent_act,
            &resp,
            final_rule.as_deref(),
            postamble.verified_cert.as_ref(),
        );
        self.apply_request_postamble(&postamble, &resp);
        resp
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_run_tool_body(
        &mut self,
        exe_str: &str,
        matched_rule: &str,
        isolation: IsolationLevel,
        verified_cert: Option<&VerifiedCertInfo>,
        outcome: RunToolPhase2Outcome,
        subagent_revoked: bool,
        was_already_lockdown: bool,
        panic_tainted: bool,
        deny_all_lockdown: bool,
    ) -> (GuardResponse, Option<String>) {
        let cert_id = verified_cert.map(|c| c.leaf_cert_id.to_string());
        let out = match outcome {
            RunToolPhase2Outcome::SessionCopyError(msg) => {
                if subagent_revoked {
                    return (
                        GuardResponse::denied(
                            "subagent revoked while operation was in flight",
                            None,
                        ),
                        Some("subagent.revoked_in_flight".to_string()),
                    );
                }
                return (
                    GuardResponse::Error {
                        code: "session_copy_error".into(),
                        message: format!("failed creating session-copy workspace: {msg}"),
                    },
                    Some(matched_rule.to_string()),
                );
            }
            RunToolPhase2Outcome::SessionCopyWorkingDirDenied(remapped_cwd) => {
                if subagent_revoked {
                    return (
                        GuardResponse::denied(
                            "subagent revoked while operation was in flight",
                            None,
                        ),
                        Some("subagent.revoked_in_flight".to_string()),
                    );
                }
                return self.deny_exec(
                    exe_str,
                    format!(
                        "session-copy working_dir '{remapped_cwd}' does not exist inside authorized workspace roots"
                    ),
                    Some("execution.working_dir"),
                    verified_cert,
                );
            }
            RunToolPhase2Outcome::Executed(Ok(o)) => o,
            RunToolPhase2Outcome::Executed(Err(
                SandboxInitError::IsolationUnavailable { reason, .. }
                | SandboxInitError::ImageVerificationFailed(reason),
            )) => {
                if subagent_revoked {
                    return (
                        GuardResponse::denied(
                            "subagent revoked while operation was in flight",
                            None,
                        ),
                        Some("subagent.revoked_in_flight".to_string()),
                    );
                }
                return self.deny_exec(exe_str, reason, Some("sandbox.unavailable"), verified_cert);
            }
            RunToolPhase2Outcome::Executed(Err(e)) => {
                if subagent_revoked {
                    return (
                        GuardResponse::denied(
                            "subagent revoked while operation was in flight",
                            None,
                        ),
                        Some("subagent.revoked_in_flight".to_string()),
                    );
                }
                return self.deny_exec(
                    exe_str,
                    e.to_string(),
                    Some("sandbox.unavailable"),
                    verified_cert,
                );
            }
        };

        let (stdout_utf8_lossy, stderr_utf8_lossy, total_scrub_hits) = if subagent_revoked {
            let stdout_hits = self.scrub_output_vault_and_patterns_hits(&out.stdout);
            let stderr_hits = self.scrub_output_vault_and_patterns_hits(&out.stderr);
            (
                String::new(),
                String::new(),
                stdout_hits.saturating_add(stderr_hits),
            )
        } else {
            let (so, sh) = self.scrub_output_with_hits(&out.stdout);
            let (se, seh) = self.scrub_output_with_hits(&out.stderr);
            (so, se, sh.saturating_add(seh))
        };
        if total_scrub_hits > 0 {
            self.record_behavioral_secret_scrub(total_scrub_hits);
        }

        let payload = RunToolPayload {
            status: out.status,
            win32_error: out.win32_error,
            exit_code: out.exit_code,
            timed_out: out.timed_out,
            oom_killed: out.oom_killed,
            emulation_detected: out.emulation_detected,
            acg_applied: out.acg_applied,
            pid: out.pid,
            peak_memory_bytes: out.peak_memory_bytes,
            cpu_time_us: out.cpu_time_us,
            stdout_utf8_lossy,
            stderr_utf8_lossy,
            detail: out.detail,
            stdout_truncated: out.stdout_truncated,
            stderr_truncated: out.stderr_truncated,
            effective_degraded: out.effective_degraded,
        };

        let effective_isolation = if payload.effective_degraded {
            Some("L1_degraded(no_userns)".to_string())
        } else {
            Some(format!("{isolation:?}"))
        };

        let log_sandbox_lifecycle =
            |engine: &GuardEngine, p: &RunToolPayload, eff_iso: Option<String>| {
                if matches!(
                    out.status,
                    EngineStatus::Ok | EngineStatus::TimeoutKilled | EngineStatus::MemoryLimit
                ) {
                    engine.log_event(AuditEvent::SandboxSpawned {
                        pid: p.pid,
                        isolation: format!("{isolation:?}"),
                        executable: exe_str.to_string(),
                        emulation_prism: p.emulation_detected,
                        acg_applied: p.acg_applied,
                        effective_isolation: eff_iso,
                    });
                    engine.log_event(AuditEvent::SandboxExited {
                        pid: p.pid,
                        exit_code: p.exit_code,
                        timed_out: p.timed_out,
                        oom_killed: p.oom_killed,
                        peak_memory_bytes: p.peak_memory_bytes,
                        stdout_truncated: p.stdout_truncated,
                        stderr_truncated: p.stderr_truncated,
                    });
                }
            };

        if subagent_revoked {
            log_sandbox_lifecycle(self, &payload, effective_isolation);
            let reason = "subagent revoked while operation was in flight".to_string();
            self.log_event(AuditEvent::PolicyDecision {
                action: format!("exec:{exe_str}"),
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("subagent.revoked_in_flight".into()),
                cert_id,
            });
            return (
                GuardResponse::denied(reason, None),
                Some("subagent.revoked_in_flight".to_string()),
            );
        }
        if panic_tainted {
            log_sandbox_lifecycle(self, &payload, effective_isolation);
            let reason = "audit log became panic-frozen while operation was in flight".to_string();
            return (
                GuardResponse::denied(
                    reason,
                    Some(
                        "Inspect the '.tainted' killswitch marker and run 'wardline audit verify'."
                            .into(),
                    ),
                ),
                Some("audit.panic_frozen".to_string()),
            );
        }
        if was_already_lockdown {
            log_sandbox_lifecycle(self, &payload, effective_isolation);
            let reason =
                "behavioral anomaly circuit breaker tripped (lockdown) while operation was in flight"
                    .to_string();
            self.log_event(AuditEvent::PolicyDecision {
                action: format!("exec:{exe_str}"),
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("behavioral.circuit_breaker".into()),
                cert_id,
            });
            return (
                GuardResponse::denied(reason, None),
                Some("behavioral.circuit_breaker".to_string()),
            );
        }
        if deny_all_lockdown {
            log_sandbox_lifecycle(self, &payload, effective_isolation);
            let reason =
                "guard entered fail-closed deny-all lockdown while operation was in flight"
                    .to_string();
            self.log_event(AuditEvent::PolicyDecision {
                action: format!("exec:{exe_str}"),
                decision: "deny".into(),
                reason: reason.clone(),
                rule_id: Some("policy.deny_all_lockdown".into()),
                cert_id,
            });
            return (
                GuardResponse::denied(
                    reason,
                    Some(
                        "Fix the policy file and invoke 'wardline policy reload' to restore operation."
                            .into(),
                    ),
                ),
                Some("policy.deny_all_lockdown".to_string()),
            );
        }

        if matches!(
            out.status,
            EngineStatus::PeDisallowedArch
                | EngineStatus::PrismBlocked
                | EngineStatus::IsolationUnavailable
        ) {
            let deny_rule = if out.status == EngineStatus::IsolationUnavailable {
                "sandbox.isolation_unavailable"
            } else {
                "execution.arch_or_script_deny"
            };
            return self.deny_exec(exe_str, payload.detail, Some(deny_rule), verified_cert);
        }
        if !matches!(
            out.status,
            EngineStatus::Ok | EngineStatus::TimeoutKilled | EngineStatus::MemoryLimit
        ) {
            return (
                GuardResponse::Error {
                    code: format!("sandbox_{:?}", out.status).to_ascii_lowercase(),
                    message: format!("{} (win32_error={})", payload.detail, payload.win32_error),
                },
                Some(matched_rule.to_string()),
            );
        }

        self.log_event(AuditEvent::PolicyDecision {
            action: format!("exec:{exe_str}"),
            decision: "allow".into(),
            reason: "policy allowed sandboxed execution".into(),
            rule_id: Some(matched_rule.to_string()),
            cert_id,
        });
        log_sandbox_lifecycle(self, &payload, effective_isolation);

        (
            GuardResponse::Ok {
                payload: serde_json::to_value(payload).unwrap_or_default(),
            },
            Some(matched_rule.to_string()),
        )
    }
}
