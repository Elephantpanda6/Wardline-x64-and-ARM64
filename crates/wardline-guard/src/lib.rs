#![forbid(unsafe_code)]

pub mod daemon;
mod daemon_egress;
mod daemon_escrow;
mod daemon_exec;
pub mod file_broker;
pub mod pe_och;
pub mod pipe_server;
pub mod protocol;
pub mod reload;
pub mod subagents;

use std::fs::Metadata;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use wardline_approval::ApprovalStore;
use wardline_cert::{
    default_policy_sig_path, read_policy_envelope, verify_policy_bytes, CrlStore, RevocationList,
};
use wardline_egress::BudgetStore;
use wardline_log::WalWriter;
use wardline_policy::{CedarEvaluator, CompiledPolicy, SessionPhase, SessionState};
use wardline_vault::VaultStore;
use zeroize::Zeroizing;

pub use daemon::{handle_request_shared, GuardEngine, GuardRuntimeConfig, VerifiedCertInfo};
pub use pipe_server::{
    send_pipe_request, send_pipe_request_with_timeout, serve_hardened_pipe,
    serve_hardened_pipe_concurrent, PipeClient,
};
pub use protocol::{
    compute_request_pop_digest, ApprovalDecidePayload, CertRevokeListPayload,
    ConsoleSnapshotPayload, GuardRequest, GuardResponse, PendingApprovalSummary,
    PolicyReloadPayload, SubagentListPayload, SubagentRevokePayload, SubagentSpawnPayload,
    SubagentSummary, DEFAULT_PIPE_NAME,
};
pub use reload::{PolicyReloader, ReloadOutcome};
pub use subagents::{
    SubagentManager, MAX_ACTIVE_SUBAGENTS, MAX_RETAINED_REVOKED_SUBAGENTS, MAX_SUBAGENT_DEPTH,
    MAX_SUBAGENT_LABEL_LEN, ROOT_AGENT_ID,
};
pub use wardline_platform::ipc::{
    default_ipc_endpoint, install_shutdown_handler, shutdown_signal_received,
};

pub fn guard_banner() -> String {
    let (arch, abi) = wardline_sandbox::engine_identity();
    format!("wardline-guard ({}, abi={abi})", arch.distro_tag())
}

pub fn decode_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32]> {
    let raw = Zeroizing::new(
        hex::decode(hex_str.trim()).with_context(|| format!("invalid hex for {label}"))?,
    );
    if raw.len() != 32 {
        anyhow::bail!("{label} must be exactly 32 bytes (64 hex chars)");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn is_symlink_or_reparse(meta: &Metadata) -> bool {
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

pub struct GuardInitOptions<'a> {
    pub policy_path: &'a Path,
    pub base_dir: Option<&'a Path>,
    pub state_dir: Option<&'a Path>,
    pub root_pubkey_hex: Option<&'a str>,
    pub require_cert: bool,
    pub require_holder_pop: bool,
    pub seal_key_hex: Option<&'a str>,
    pub revocation_file: Option<&'a Path>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PolicySignatureOptions<'a> {
    pub policy_pubkey: Option<[u8; 32]>,
    pub policy_sig_path: Option<&'a Path>,
    pub cedar_path: Option<&'a Path>,
    pub preloaded_policy_bytes: Option<&'a [u8]>,
    pub preloaded_cedar_bytes: Option<&'a [u8]>,
}

fn clean_canonical(p: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    #[cfg(windows)]
    {
        let s = canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if !rest.starts_with("UNC\\") {
                return PathBuf::from(rest);
            }
        }
    }
    canon
}

pub fn init_guard_engine(opts: GuardInitOptions<'_>) -> Result<GuardEngine> {
    init_guard_engine_with_policy_options(opts, PolicySignatureOptions::default())
}

pub fn init_guard_engine_with_policy_options(
    opts: GuardInitOptions<'_>,
    sig_opts: PolicySignatureOptions<'_>,
) -> Result<GuardEngine> {
    let policy_bytes: Vec<u8> = match sig_opts.preloaded_policy_bytes {
        Some(b) => b.to_vec(),
        None => reload::read_bounded_file(opts.policy_path, reload::MAX_POLICY_FILE_BYTES)
            .with_context(|| format!("reading policy '{}'", opts.policy_path.display()))?,
    };
    let cedar_bytes: Option<Vec<u8>> = match (sig_opts.preloaded_cedar_bytes, sig_opts.cedar_path) {
        (Some(b), _) => Some(b.to_vec()),
        (None, Some(cp)) => Some(
            reload::read_bounded_file(cp, reload::MAX_POLICY_FILE_BYTES)
                .with_context(|| format!("reading cedar policy '{}'", cp.display()))?,
        ),
        (None, None) => None,
    };

    let mut initial_sig_issued_unix_s: Option<u64> = None;
    if let Some(pk) = sig_opts.policy_pubkey {
        let sig_path = sig_opts
            .policy_sig_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| default_policy_sig_path(opts.policy_path));
        if sig_opts.preloaded_policy_bytes.is_none() {
            let envelope = read_policy_envelope(&sig_path).with_context(|| {
                format!("reading policy signature envelope '{}'", sig_path.display())
            })?;
            let verified = verify_policy_bytes(
                &policy_bytes,
                cedar_bytes.as_deref(),
                &envelope,
                &pk,
                daemon::unix_now_secs(),
            )
            .with_context(|| format!("verifying signed policy '{}'", opts.policy_path.display()))?;
            initial_sig_issued_unix_s = Some(verified.issued_unix_s);
        } else if let Ok(envelope) = read_policy_envelope(&sig_path) {
            if let Ok(verified) = verify_policy_bytes(
                &policy_bytes,
                cedar_bytes.as_deref(),
                &envelope,
                &pk,
                daemon::unix_now_secs(),
            ) {
                initial_sig_issued_unix_s = Some(verified.issued_unix_s);
            }
        }
    }

    let policy_raw = std::str::from_utf8(&policy_bytes)
        .with_context(|| format!("policy '{}' is not valid UTF-8", opts.policy_path.display()))?;
    let policy = CompiledPolicy::from_toml_str(policy_raw)?;

    let cedar_eval = match cedar_bytes.as_deref() {
        Some(cbytes) => {
            let csrc = std::str::from_utf8(cbytes).with_context(|| {
                let label = sig_opts
                    .cedar_path
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<preloaded-cedar>".to_string());
                format!("cedar policy '{label}' is not valid UTF-8")
            })?;
            Some(CedarEvaluator::from_cedar_str(csrc)?)
        }
        None => None,
    };

    let abs_policy = clean_canonical(opts.policy_path);
    let base_dir = match opts.base_dir {
        Some(b) => clean_canonical(b),
        None => std::env::current_dir().unwrap_or_else(|_| {
            abs_policy
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        }),
    };

    let state_dir = match opts.state_dir {
        Some(s) => s.to_path_buf(),
        None => base_dir.join(".wardline"),
    };
    match std::fs::symlink_metadata(&state_dir) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                anyhow::bail!(
                    "refusing to use symlink or reparse point as state_dir '{}'",
                    state_dir.display()
                );
            }
            if !meta.is_dir() {
                anyhow::bail!(
                    "state_dir '{}' exists and is not a directory",
                    state_dir.display()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(&state_dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    wardline_platform::acl::protect_path_owner_only(&state_dir).with_context(|| {
        format!(
            "applying owner-only permissions to state_dir '{}'",
            state_dir.display()
        )
    })?;

    let vault = VaultStore::open(&state_dir.join("vault"))?;
    let approvals = ApprovalStore::open(&state_dir.join("approvals.redb"))?;
    let crl = CrlStore::open(&state_dir.join("crl.redb"))?;

    let wal_path = {
        let configured = Path::new(&policy.manifest.audit.log_path);
        if configured.is_absolute() {
            configured.to_path_buf()
        } else {
            base_dir.join(configured)
        }
    };
    let seal_seed: Option<Zeroizing<[u8; 32]>> = opts
        .seal_key_hex
        .map(|h| decode_hex_32(h, "seal-key").map(Zeroizing::new))
        .transpose()?;
    let wal = WalWriter::new(
        wal_path,
        seal_seed.as_deref().copied(),
        policy.manifest.audit.seal_interval_events,
    )?;

    let cert_root_pubkey = opts
        .root_pubkey_hex
        .map(|h| decode_hex_32(h, "root-pubkey"))
        .transpose()?;
    let revocation_list = opts
        .revocation_file
        .map(RevocationList::from_json_file)
        .transpose()?;
    let budgets = BudgetStore::open(state_dir.join("budgets.redb"))?;
    let initial_phase = if policy.manifest.session.is_some() {
        SessionPhase::Setup
    } else {
        SessionPhase::Run
    };

    let mut reloader = PolicyReloader::from_preloaded(
        opts.policy_path,
        &policy,
        &policy_bytes,
        sig_opts.policy_pubkey.is_some(),
    );
    if let Some(pk) = sig_opts.policy_pubkey {
        reloader =
            reloader.with_policy_signature(pk, sig_opts.policy_sig_path.map(Path::to_path_buf));
        if let Some(issued) = initial_sig_issued_unix_s {
            reloader = reloader.with_initial_sig_issued_unix_s(issued);
        }
    }
    if let Some(cpath) = sig_opts.cedar_path {
        reloader = reloader.with_cedar(cpath, cedar_bytes.as_deref());
    }

    let mut engine = GuardEngine::new(GuardRuntimeConfig {
        policy,
        base_dir,
        vault: Some(vault),
        approvals: Some(approvals),
        crl: Some(crl),
        revocation_list,
        budgets: Some(budgets),
        session_state: Some(SessionState::new(initial_phase)),
        wal: Some(wal),
        cert_root_pubkey,
        require_cert: opts.require_cert || cert_root_pubkey.is_some(),
    });
    if opts.require_holder_pop {
        engine = engine.with_require_holder_pop(true);
    }
    if let Some(c) = cedar_eval {
        engine = engine.with_cedar(c);
    }
    engine = engine.with_reloader(reloader);
    Ok(engine)
}
