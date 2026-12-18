#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use wardline_core::path::{is_host_prefix_match, normalize_host_lexical_path};
use wardline_guard::{init_guard_engine, serve_hardened_pipe, GuardInitOptions, DEFAULT_PIPE_NAME};
use wardline_policy::CompiledPolicy;

#[derive(Parser)]
#[command(
    name = "wardline-guard",
    version,
    about = "Hardened Wardline host Named Pipe enforcement daemon"
)]
struct Args {
    /// Path to Wardline v1 TOML policy manifest.
    #[arg(long, default_value = "schemas/wardline.v1.toml")]
    policy: PathBuf,
    /// Hardened Windows Named Pipe endpoint.
    #[arg(long, default_value = DEFAULT_PIPE_NAME)]
    pipe: String,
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
    /// Optional 32-byte Ed25519 audit WAL seal signing seed (64 hex chars).
    #[arg(long)]
    seal_key: Option<String>,
    /// Optional JSON certificate revocation list file.
    #[arg(long)]
    revocation_file: Option<PathBuf>,
    /// Explicitly allow loading control files (policy, revocation list, state dir) inside writable workspace roots.
    #[arg(long, default_value_t = false)]
    allow_workspace_control_files: bool,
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

fn resolve_control_file_path(path: &Path) -> anyhow::Result<String> {
    let abs = if path.exists() || path.symlink_metadata().is_ok() {
        clean_canonical(path)
    } else {
        let joined = if path.is_absolute() {
            path.to_path_buf()
        } else {
            clean_canonical(&std::env::current_dir()?).join(path)
        };
        let mut suffix = Vec::new();
        let mut cursor = joined.as_path();
        loop {
            if cursor.exists() || cursor.symlink_metadata().is_ok() {
                let mut base = clean_canonical(cursor);
                for comp in suffix.into_iter().rev() {
                    base.push(comp);
                }
                break base;
            }
            match (cursor.parent(), cursor.file_name()) {
                (Some(parent), Some(name)) => {
                    suffix.push(name.to_os_string());
                    cursor = parent;
                }
                _ => break joined.clone(),
            }
        }
    };
    normalize_host_lexical_path(&abs.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))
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
        candidate
    };
    normalize_host_lexical_path(&resolved.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))
}

fn reject_control_path_in_workspace(
    label: &str,
    target_path: &Path,
    base_dir: Option<&Path>,
    compiled: &CompiledPolicy,
) -> anyhow::Result<()> {
    if compiled.write_roots.is_empty() {
        return Ok(());
    }
    let base = match base_dir {
        Some(b) => clean_canonical(b),
        None => clean_canonical(&std::env::current_dir()?),
    };
    let target_norm = resolve_control_file_path(target_path)?;
    for root in &compiled.write_roots {
        let root_norm = anchor_write_root(root, &base)?;
        if is_host_prefix_match(&target_norm, &root_norm) {
            anyhow::bail!(
                "refusing to load {label} '{target_norm}' located inside writable workspace root '{root_norm}'; move {label} outside workspace_write or pass --allow-workspace-control-files"
            );
        }
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if !args.allow_workspace_control_files {
        let policy_raw = std::fs::read_to_string(&args.policy)
            .with_context(|| format!("reading policy '{}'", args.policy.display()))?;
        let compiled = CompiledPolicy::from_toml_str(&policy_raw)?;
        reject_control_path_in_workspace(
            "policy",
            &args.policy,
            args.base_dir.as_deref(),
            &compiled,
        )?;
        if let Some(ref rf) = args.revocation_file {
            reject_control_path_in_workspace(
                "revocation-file",
                rf,
                args.base_dir.as_deref(),
                &compiled,
            )?;
        }
        if let Some(ref sd) = args.state_dir {
            reject_control_path_in_workspace("state-dir", sd, args.base_dir.as_deref(), &compiled)?;
        }
    }
    let mut engine = init_guard_engine(GuardInitOptions {
        policy_path: &args.policy,
        base_dir: args.base_dir.as_deref(),
        state_dir: args.state_dir.as_deref(),
        root_pubkey_hex: args.root_pubkey.as_deref(),
        require_cert: args.require_cert,
        require_holder_pop: args.require_holder_pop,
        seal_key_hex: args.seal_key.as_deref(),
        revocation_file: args.revocation_file.as_deref(),
    })?;
    eprintln!(
        "{} listening on {} (policy={})",
        wardline_guard::guard_banner(),
        args.pipe,
        engine.policy().manifest.name
    );
    let stop = Arc::new(AtomicBool::new(false));
    serve_hardened_pipe(&args.pipe, &mut engine, stop, None, None)?;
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

        let _ = std::fs::remove_dir_all(&root);
    }
}
