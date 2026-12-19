#![forbid(unsafe_code)]

use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use clap::Parser;
use wardline_core::path::{is_host_prefix_match, normalize_host_lexical_path};
use wardline_guard::reload::{read_bounded_file, MAX_POLICY_FILE_BYTES};
use wardline_guard::{
    init_guard_engine_with_policy_options, serve_hardened_pipe_concurrent, GuardInitOptions,
    PolicySignatureOptions,
};
use wardline_policy::CompiledPolicy;
use zeroize::Zeroizing;

const MAX_SEAL_KEY_FILE_BYTES: usize = 256;

#[derive(Parser)]
#[command(
    name = "wardline-guard",
    version,
    about = "Hardened Wardline host IPC enforcement daemon"
)]
struct Args {
    /// Path to Wardline v1 TOML policy manifest.
    #[arg(long, default_value = "schemas/wardline.v1.toml")]
    policy: PathBuf,
    /// Hardened local IPC endpoint (defaults to platform hardened endpoint).
    #[arg(long)]
    pipe: Option<String>,
    /// Workspace base directory for anchoring relative paths.
    #[arg(long)]
    base_dir: Option<PathBuf>,
    /// Persistent state directory (.wardline vault/approvals/CRL).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Optional 32-byte Ed25519 root WardCert verifying key (64 hex chars).
    #[arg(long)]
    root_pubkey: Option<String>,
    /// Reject requests lacking a valid WardCert delegation chain.
    #[arg(long)]
    require_cert: bool,
    /// Require holder Proof-of-Possession signatures (`cert_proof`) on cert-bearing requests.
    #[arg(long)]
    require_holder_pop: bool,
    /// Optional 32-byte Ed25519 audit WAL seal signing seed (64 hex chars; deprecated, prefer --seal-key-file).
    #[arg(long, conflicts_with = "seal_key_file")]
    seal_key: Option<String>,
    /// Path to owner-only file containing 32-byte Ed25519 audit WAL seal signing seed (64 hex chars).
    #[arg(long, conflicts_with = "seal_key")]
    seal_key_file: Option<PathBuf>,
    /// Optional JSON certificate revocation list file.
    #[arg(long)]
    revocation_file: Option<PathBuf>,
    /// Explicitly allow loading control files (policy, revocation list, state dir, audit log) inside writable workspace roots.
    #[arg(long, default_value_t = false)]
    allow_workspace_control_files: bool,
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

fn canonicalize_existing_ancestor(joined: &Path) -> PathBuf {
    let mut suffix = Vec::new();
    let mut cursor = joined;
    loop {
        if cursor.exists() || cursor.symlink_metadata().is_ok() {
            let mut base = clean_canonical(cursor);
            for comp in suffix.into_iter().rev() {
                base.push(comp);
            }
            return base;
        }
        match (cursor.parent(), cursor.file_name()) {
            (Some(parent), Some(name)) => {
                suffix.push(name.to_os_string());
                cursor = parent;
            }
            _ => return joined.to_path_buf(),
        }
    }
}

fn make_absolute_path(path: &Path) -> anyhow::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(clean_canonical(&std::env::current_dir()?).join(path))
    }
}

fn resolve_control_file_path(path: &Path) -> anyhow::Result<String> {
    let abs = if path.exists() || path.symlink_metadata().is_ok() {
        clean_canonical(path)
    } else {
        let joined = make_absolute_path(path)?;
        canonicalize_existing_ancestor(&joined)
    };
    normalize_host_lexical_path(&abs.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))
}

fn resolve_unresolved_control_path(path: &Path) -> anyhow::Result<String> {
    let joined = make_absolute_path(path)?;
    let unresolved = match (joined.parent(), joined.file_name()) {
        (Some(parent), Some(name)) => canonicalize_existing_ancestor(parent).join(name),
        _ => joined,
    };
    normalize_host_lexical_path(&unresolved.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))
}

fn anchor_write_root(root: &str, base: &Path) -> anyhow::Result<String> {
    let norm = normalize_host_lexical_path(root).map_err(|e| anyhow::anyhow!(e))?;
    let p = Path::new(&norm);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else if norm == "." {
        base.to_path_buf()
    } else {
        base.join(p)
    };
    let resolved = if candidate.exists() || candidate.symlink_metadata().is_ok() {
        clean_canonical(&candidate)
    } else {
        canonicalize_existing_ancestor(&candidate)
    };
    normalize_host_lexical_path(&resolved.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))
}

fn reject_control_path_in_workspace(
    label: &str,
    target_path: &Path,
    base_dir: Option<&Path>,
    compiled: &CompiledPolicy,
) -> anyhow::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(target_path) {
        if is_symlink_or_reparse(&meta) {
            anyhow::bail!(
                "refusing symlink or reparse point for {label} '{}'; provide a non-symlink path",
                target_path.display()
            );
        }
    }
    if compiled.write_roots.is_empty() {
        return Ok(());
    }
    let base = match base_dir {
        Some(b) => clean_canonical(b),
        None => clean_canonical(&std::env::current_dir()?),
    };
    let canonical_target = resolve_control_file_path(target_path)?;
    let unresolved_target = resolve_unresolved_control_path(target_path)?;
    for root in &compiled.write_roots {
        let root_norm = anchor_write_root(root, &base)?;
        if is_host_prefix_match(&canonical_target, &root_norm)
            || is_host_prefix_match(&unresolved_target, &root_norm)
        {
            anyhow::bail!(
                "refusing to load {label} '{unresolved_target}' (canonical '{canonical_target}') located inside writable workspace root '{root_norm}'; move {label} outside workspace_write or pass --allow-workspace-control-files"
            );
        }
    }
    Ok(())
}

fn load_seal_key_hex(
    seal_key: Option<String>,
    seal_key_file: Option<&Path>,
) -> anyhow::Result<Option<Zeroizing<String>>> {
    if let Some(skf) = seal_key_file {
        wardline_platform::acl::verify_owner_only_file(skf).with_context(|| {
            format!(
                "verifying owner-only permissions on seal-key-file '{}'",
                skf.display()
            )
        })?;
        let raw = Zeroizing::new(
            read_bounded_file(skf, MAX_SEAL_KEY_FILE_BYTES)
                .with_context(|| format!("reading seal-key-file '{}'", skf.display()))?,
        );
        let text = std::str::from_utf8(&raw)
            .with_context(|| format!("seal-key-file '{}' is not valid UTF-8", skf.display()))?;
        return Ok(Some(Zeroizing::new(text.to_owned())));
    }
    if let Some(key) = seal_key {
        eprintln!(
            "wardline-guard: WARNING: --seal-key exposes key material in process arguments; prefer --seal-key-file"
        );
        return Ok(Some(Zeroizing::new(key)));
    }
    Ok(None)
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let policy_bytes = read_bounded_file(&args.policy, MAX_POLICY_FILE_BYTES)
        .with_context(|| format!("reading policy '{}'", args.policy.display()))?;
    let policy_raw = std::str::from_utf8(&policy_bytes)
        .with_context(|| format!("policy '{}' is not valid UTF-8", args.policy.display()))?;
    let compiled = CompiledPolicy::from_toml_str(policy_raw)?;

    if !args.allow_workspace_control_files {
        let effective_base = match args.base_dir.as_deref() {
            Some(b) => clean_canonical(b),
            None => std::env::current_dir().unwrap_or_else(|_| {
                clean_canonical(&args.policy)
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."))
            }),
        };
        reject_control_path_in_workspace("policy", &args.policy, Some(&effective_base), &compiled)?;
        if let Some(ref rf) = args.revocation_file {
            reject_control_path_in_workspace(
                "revocation-file",
                rf,
                Some(&effective_base),
                &compiled,
            )?;
        }
        if let Some(ref skf) = args.seal_key_file {
            reject_control_path_in_workspace(
                "seal-key-file",
                skf,
                Some(&effective_base),
                &compiled,
            )?;
        }
        let effective_state_dir = match args.state_dir.as_deref() {
            Some(sd) => sd.to_path_buf(),
            None => effective_base.join(".wardline"),
        };
        reject_control_path_in_workspace(
            "state-dir",
            &effective_state_dir,
            Some(&effective_base),
            &compiled,
        )?;
        let effective_audit_log = {
            let configured = Path::new(&compiled.manifest.audit.log_path);
            if configured.is_absolute() {
                configured.to_path_buf()
            } else {
                effective_base.join(configured)
            }
        };
        reject_control_path_in_workspace(
            "audit-log",
            &effective_audit_log,
            Some(&effective_base),
            &compiled,
        )?;
    }

    let seal_key_hex = load_seal_key_hex(args.seal_key, args.seal_key_file.as_deref())?;
    let pipe = args
        .pipe
        .unwrap_or_else(wardline_platform::ipc::default_ipc_endpoint);

    let engine = init_guard_engine_with_policy_options(
        GuardInitOptions {
            policy_path: &args.policy,
            base_dir: args.base_dir.as_deref(),
            state_dir: args.state_dir.as_deref(),
            root_pubkey_hex: args.root_pubkey.as_deref(),
            require_cert: args.require_cert,
            require_holder_pop: args.require_holder_pop,
            seal_key_hex: seal_key_hex.as_deref().map(String::as_str),
            revocation_file: args.revocation_file.as_deref(),
        },
        PolicySignatureOptions {
            preloaded_policy_bytes: Some(&policy_bytes),
            ..PolicySignatureOptions::default()
        },
    )?;
    drop(seal_key_hex);
    eprintln!(
        "{} listening on {} (policy={})",
        wardline_guard::guard_banner(),
        pipe,
        engine.policy().manifest.name
    );
    let engine = Mutex::new(engine);
    let stop = Arc::new(AtomicBool::new(false));
    let _ = wardline_platform::ipc::install_shutdown_handler(Arc::clone(&stop));
    serve_hardened_pipe_concurrent(&pipe, &engine, stop, None, None)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn standalone_guard_control_file_firewall_blocks_writable_workspace_paths() {
        let root = std::env::temp_dir().join(format!(
            "wardline_guard_fw_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let ws = root.join("workspace");
        let writable = ws.join("out");
        let outside = root.join("control");
        std::fs::create_dir_all(&writable).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let policy_inside = writable.join("wardline.v1.toml");
        let policy_outside = outside.join("wardline.v1.toml");
        let rev_inside = writable.join("revocations.json");
        let state_inside = writable.join("state_subdir");

        let toml_src = r#"
version = 1
name = "fw-test"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["./out"]
"#;
        std::fs::write(&policy_inside, toml_src).unwrap();
        std::fs::write(&policy_outside, toml_src).unwrap();
        std::fs::write(&rev_inside, "{}").unwrap();
        let compiled = CompiledPolicy::from_toml_str(toml_src).unwrap();

        // Inside workspace_write -> rejected fail-closed.
        assert!(
            reject_control_path_in_workspace("policy", &policy_inside, Some(&ws), &compiled)
                .is_err()
        );
        assert!(reject_control_path_in_workspace(
            "revocation-file",
            &rev_inside,
            Some(&ws),
            &compiled
        )
        .is_err());
        assert!(
            reject_control_path_in_workspace("state-dir", &state_inside, Some(&ws), &compiled)
                .is_err()
        );

        // Outside workspace_write -> permitted.
        assert!(
            reject_control_path_in_workspace("policy", &policy_outside, Some(&ws), &compiled)
                .is_ok()
        );
        assert!(reject_control_path_in_workspace(
            "state-dir",
            &outside.join("state"),
            Some(&ws),
            &compiled
        )
        .is_ok());

        // Default `.wardline` state dir and audit.log_path inside workspace_write = ["."] -> rejected.
        let dot_ws_toml = r#"
version = 1
name = "fw-dot-ws"
[execution]
isolation = "L1"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
[audit]
log_path = ".wardline/audit.wlog"
"#;
        let dot_compiled = CompiledPolicy::from_toml_str(dot_ws_toml).unwrap();
        assert!(reject_control_path_in_workspace(
            "state-dir",
            &ws.join(".wardline"),
            Some(&ws),
            &dot_compiled
        )
        .is_err());
        assert!(reject_control_path_in_workspace(
            "audit-log",
            &ws.join(&dot_compiled.manifest.audit.log_path),
            Some(&ws),
            &dot_compiled
        )
        .is_err());

        // Symlink inside workspace_write pointing outside -> rejected fail-closed (S4C-M3).
        #[cfg(unix)]
        {
            let link_in_ws = writable.join("symlinked_policy.toml");
            std::os::unix::fs::symlink(&policy_outside, &link_in_ws).unwrap();
            assert!(
                reject_control_path_in_workspace("policy", &link_in_ws, Some(&ws), &compiled)
                    .is_err()
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn s4c_l1_seal_key_file_reads_owner_only_file_and_conflicts_with_cli_arg() {
        let root = std::env::temp_dir().join(format!(
            "wardline_guard_skf_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let key_path = root.join("seal.key");
        let hex_seed = "11".repeat(32);
        wardline_platform::acl::write_secret_file_owner_only(
            &key_path,
            format!("{hex_seed}\n").as_bytes(),
        )
        .unwrap();

        let loaded = load_seal_key_hex(None, Some(&key_path)).unwrap().unwrap();
        assert_eq!(loaded.trim(), hex_seed.as_str());

        // CLI flag defaults pipe to None (resolved via default_ipc_endpoint) and rejects conflicting flags.
        let parsed = Args::try_parse_from([
            "wardline-guard",
            "--seal-key-file",
            key_path.to_str().unwrap(),
        ])
        .unwrap();
        assert!(parsed.pipe.is_none());
        assert_eq!(parsed.seal_key_file.as_deref(), Some(key_path.as_path()));

        assert!(Args::try_parse_from([
            "wardline-guard",
            "--seal-key",
            &hex_seed,
            "--seal-key-file",
            key_path.to_str().unwrap(),
        ])
        .is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
