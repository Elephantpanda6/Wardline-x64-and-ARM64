#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use clap::{Parser, Subcommand};
use wardline_cert::{CertAuthority, WardCertChain};
use wardline_core::IsolationLevel;
use wardline_guard::{decode_hex_32, DEFAULT_PIPE_NAME};
use wardline_mcp::http::{start_mcp_http_server, McpHttpConfig};
use wardline_mcp::poisoning::ToolPinStore;
use wardline_mcp::registry::{check_server_entry, McpRegistry, McpServerEntry};
use wardline_mcp::wrap::{WrapConfig, WrappedMcpProxy};
use wardline_mcp::{McpServer, NamedPipeTransport};
use wardline_policy::CompiledPolicy;

#[derive(Parser)]
#[command(
    name = "wardline-mcp",
    version,
    about = "Zero-secret MCP stdio JSON-RPC 2.0 adapter, wrapping proxy, and server registry",
    args_conflicts_with_subcommands = true
)]
struct Args {
    #[command(subcommand)]
    command: Option<McpCommand>,

    /// Target hardened Named Pipe / Unix domain socket served by `wardline-guard`.
    #[arg(long, default_value = DEFAULT_PIPE_NAME)]
    pipe: String,

    /// Record least-privilege capabilities observed during this session.
    #[arg(long, default_value_t = false)]
    learn: bool,

    /// Optional baseline policy TOML used to diff --learn suggestions.
    #[arg(long)]
    policy: Option<PathBuf>,

    /// Optional file path where the --learn TOML capability diff will be written on exit.
    #[arg(long)]
    learn_out: Option<PathBuf>,

    /// Optional operator-bound WardCertChain file (JSON or CBOR) injected on every cert-bearing request.
    #[arg(long)]
    cert: Option<PathBuf>,

    /// Optional holder Ed25519 private seed file (64 hex chars) used to sign holder Proof-of-Possession proofs.
    #[arg(long)]
    holder_key: Option<PathBuf>,
}

#[derive(Subcommand)]
enum McpCommand {
    /// Serve the native Wardline MCP JSON-RPC 2.0 stdio loop forwarding to wardline-guard.
    Serve {
        #[arg(long, default_value = DEFAULT_PIPE_NAME)]
        pipe: String,
        #[arg(long, default_value_t = false)]
        learn: bool,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        learn_out: Option<PathBuf>,
        /// Optional operator-bound WardCertChain file (JSON or CBOR) injected on every cert-bearing request.
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Optional holder Ed25519 private seed file (64 hex chars) used to sign holder Proof-of-Possession proofs.
        #[arg(long)]
        holder_key: Option<PathBuf>,
    },
    /// Serve the Wardline MCP Streamable HTTP (2025-03-26) transport forwarding to wardline-guard.
    ServeHttp {
        /// Bind address for the HTTP/HTTPS listener (loopback by default).
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: String,
        /// Target hardened Named Pipe / Unix domain socket served by `wardline-guard`.
        #[arg(long, default_value = DEFAULT_PIPE_NAME)]
        pipe: String,
        /// Static Bearer token for Authorization header (auto-generated on loopback if omitted).
        #[arg(long, env = "WARDLINE_MCP_TOKEN")]
        token: Option<String>,
        /// Additional allowed Origin header values (repeatable; loopback origins allowed by default).
        #[arg(long)]
        allow_origin: Vec<String>,
        /// Maximum accepted HTTP request body size in bytes.
        #[arg(long, default_value_t = 2 * 1024 * 1024)]
        max_body_bytes: usize,
        /// Per-connection socket I/O timeout in milliseconds.
        #[arg(long, default_value_t = 15_000)]
        io_timeout_ms: u64,
        /// Optional operator-bound WardCertChain file (JSON or CBOR) injected on every cert-bearing request.
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Optional holder Ed25519 private seed file (64 hex chars) used to sign holder Proof-of-Possession proofs.
        #[arg(long)]
        holder_key: Option<PathBuf>,
        /// Optional PEM server certificate chain for rustls HTTPS/mTLS (requires `--features tls`).
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// Optional PEM server private key for rustls HTTPS/mTLS (requires `--features tls`).
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Optional PEM client CA certificate for mTLS verification (requires `--features tls`).
        #[arg(long)]
        tls_client_ca: Option<PathBuf>,
    },
    /// Wrap an arbitrary third-party stdio MCP server inside policy + fail-closed sandbox gating.
    Wrap {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "schemas/wardline.v1.toml")]
        policy: PathBuf,
        #[arg(long, default_value = "L1")]
        isolation: String,
        #[arg(long, default_value = ".")]
        working_dir: String,
        #[arg(long)]
        allow_tool: Vec<String>,
        #[arg(long, default_value_t = false)]
        learn: bool,
        #[arg(long)]
        learn_out: Option<PathBuf>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Manage the local registry of approved MCP servers.
    Servers {
        #[command(subcommand)]
        action: ServersAction,
    },
    /// Inspect or clear pinned MCP tool schema digests (rug-pull protection lockfile).
    Pins {
        #[command(subcommand)]
        action: PinsAction,
    },
}

#[derive(Subcommand)]
enum PinsAction {
    /// List pinned MCP tool schema digests from a lockfile.
    List {
        #[arg(long, default_value = "wardline-mcp-pins.json")]
        file: PathBuf,
        #[arg(long)]
        server: Option<String>,
    },
    /// Clear pinned MCP tool schema digests (all servers or a single --server).
    Clear {
        #[arg(long, default_value = "wardline-mcp-pins.json")]
        file: PathBuf,
        #[arg(long)]
        server: Option<String>,
    },
}

#[derive(Subcommand)]
enum ServersAction {
    Register {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "wardline-mcp-servers.json")]
        registry: PathBuf,
        #[arg(long)]
        policy: Option<String>,
        #[arg(long, default_value = "L1")]
        isolation: String,
        #[arg(long)]
        allow_tool: Vec<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    List {
        #[arg(long, default_value = "wardline-mcp-servers.json")]
        registry: PathBuf,
    },
    Check {
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "wardline-mcp-servers.json")]
        registry: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
    },
}

fn parse_isolation(raw: &str) -> anyhow::Result<IsolationLevel> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "unisolated" | "none" => Ok(IsolationLevel::Unisolated),
        "l0" | "0" => Ok(IsolationLevel::L0),
        "l1" | "1" => Ok(IsolationLevel::L1),
        "l1.5" | "l1_5" | "1.5" => Ok(IsolationLevel::L1_5),
        "l2" | "2" => Ok(IsolationLevel::L2),
        other => anyhow::bail!(
            "unsupported isolation '{other}'; expected unisolated, l0, l1, l1.5, or l2"
        ),
    }
}

fn load_compiled(path: &PathBuf) -> anyhow::Result<CompiledPolicy> {
    let raw = std::fs::read_to_string(path)?;
    Ok(CompiledPolicy::from_toml_str(&raw)?)
}

fn load_cert_chain(path: &Path) -> anyhow::Result<WardCertChain> {
    let raw = std::fs::read(path)
        .with_context(|| format!("reading WardCert chain '{}'", path.display()))?;
    if let Ok(chain) = serde_json::from_slice::<WardCertChain>(&raw) {
        return Ok(chain);
    }
    let mut slice = raw.as_slice();
    let chain: WardCertChain = ciborium::from_reader(&mut slice).with_context(|| {
        format!(
            "parsing WardCert chain '{}' as JSON or CBOR",
            path.display()
        )
    })?;
    if !slice.is_empty() {
        anyhow::bail!(
            "trailing {} bytes after CBOR WardCert chain in '{}'",
            slice.len(),
            path.display()
        );
    }
    Ok(chain)
}

fn load_holder_seed(path: &Path) -> anyhow::Result<[u8; 32]> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading holder key '{}'", path.display()))?;
    decode_hex_32(&raw, "holder-key")
}

fn build_mcp_server(
    pipe: String,
    learn: bool,
    cert: Option<&Path>,
    holder_key: Option<&Path>,
) -> anyhow::Result<McpServer<NamedPipeTransport>> {
    if holder_key.is_some() && cert.is_none() {
        anyhow::bail!("--holder-key requires --cert to bind an operator session certificate");
    }
    let transport = NamedPipeTransport::new(pipe);
    let mut server = if learn {
        McpServer::with_learn(transport)
    } else {
        McpServer::new(transport)
    };
    if let Some(cert_path) = cert {
        let chain = load_cert_chain(cert_path)?;
        let seed = holder_key.map(load_holder_seed).transpose()?;
        if let Some(s) = seed {
            let expected_pk = CertAuthority::from_seed(s).public_key_bytes();
            let leaf_pk = chain
                .nodes
                .last()
                .map(|n| n.claim.holder_pubkey)
                .ok_or_else(|| anyhow::anyhow!("operator WardCert chain is empty"))?;
            if expected_pk != leaf_pk {
                anyhow::bail!("--holder-key public key does not match leaf WardCert holder_pubkey");
            }
        }
        server = server.with_operator_cert(chain, seed);
    }
    Ok(server)
}

fn run_serve(
    pipe: String,
    learn: bool,
    policy: Option<PathBuf>,
    learn_out: Option<PathBuf>,
    cert: Option<PathBuf>,
    holder_key: Option<PathBuf>,
) -> anyhow::Result<()> {
    let mut server = build_mcp_server(pipe, learn, cert.as_deref(), holder_key.as_deref())?;
    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    server.run_stdio_loop(stdin, stdout)?;

    if learn {
        let baseline = match policy {
            Some(ref p) => Some(load_compiled(p)?.manifest),
            None => None,
        };
        if let Some(diff) = server.render_learn_diff_toml(baseline.as_ref()) {
            if let Some(out_path) = learn_out {
                std::fs::write(&out_path, diff)?;
            } else {
                eprintln!("{diff}");
            }
        }
    }
    Ok(())
}

struct ServeHttpArgs {
    bind: String,
    pipe: String,
    token: Option<String>,
    allow_origin: Vec<String>,
    max_body_bytes: usize,
    io_timeout_ms: u64,
    cert: Option<PathBuf>,
    holder_key: Option<PathBuf>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,
}

fn run_serve_http(args: ServeHttpArgs) -> anyhow::Result<()> {
    let server = build_mcp_server(
        args.pipe,
        false,
        args.cert.as_deref(),
        args.holder_key.as_deref(),
    )?;
    let mut cfg = McpHttpConfig {
        bind_addr: args.bind,
        auth_token: args.token,
        max_body_bytes: args.max_body_bytes,
        io_timeout_ms: args.io_timeout_ms,
        ..McpHttpConfig::default()
    };
    cfg.allowed_origins.extend(args.allow_origin);

    #[cfg(feature = "tls")]
    let tls_enabled = args.tls_cert.is_some() || args.tls_key.is_some();
    #[cfg(feature = "tls")]
    {
        cfg.tls_cert_pem = args.tls_cert;
        cfg.tls_key_pem = args.tls_key;
        cfg.tls_client_ca_pem = args.tls_client_ca;
    }
    #[cfg(not(feature = "tls"))]
    let tls_enabled = {
        if args.tls_cert.is_some() || args.tls_key.is_some() || args.tls_client_ca.is_some() {
            anyhow::bail!(
                "TLS flags (--tls-cert/--tls-key/--tls-client-ca) require compiling wardline-mcp with `--features tls`"
            );
        }
        false
    };

    let scheme = if tls_enabled { "https" } else { "http" };
    let explicit_token = cfg.auth_token.is_some();
    let handle =
        start_mcp_http_server(Arc::new(Mutex::new(server)), cfg).map_err(|e| anyhow::anyhow!(e))?;
    let token_note = if explicit_token {
        "explicit bearer token configured"
    } else {
        "ephemeral bearer token generated (pass --token or WARDLINE_MCP_TOKEN for a fixed token)"
    };
    eprintln!(
        "wardline-mcp Streamable HTTP (2025-03-26) listening on {scheme}://{}/mcp ({token_note})",
        handle.bind_addr()
    );
    handle.join();
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    match args.command {
        None => run_serve(
            args.pipe,
            args.learn,
            args.policy,
            args.learn_out,
            args.cert,
            args.holder_key,
        ),
        Some(McpCommand::Serve {
            pipe,
            learn,
            policy,
            learn_out,
            cert,
            holder_key,
        }) => run_serve(pipe, learn, policy, learn_out, cert, holder_key),
        Some(McpCommand::ServeHttp {
            bind,
            pipe,
            token,
            allow_origin,
            max_body_bytes,
            io_timeout_ms,
            cert,
            holder_key,
            tls_cert,
            tls_key,
            tls_client_ca,
        }) => run_serve_http(ServeHttpArgs {
            bind,
            pipe,
            token,
            allow_origin,
            max_body_bytes,
            io_timeout_ms,
            cert,
            holder_key,
            tls_cert,
            tls_key,
            tls_client_ca,
        }),
        Some(McpCommand::Wrap {
            name,
            policy,
            isolation,
            working_dir,
            allow_tool,
            learn,
            learn_out,
            command,
        }) => {
            let compiled = load_compiled(&policy)?;
            let isolation = parse_isolation(&isolation)?;
            let baseline_manifest = compiled.manifest.clone();
            let (exe, cmd_args) = command
                .split_first()
                .ok_or_else(|| anyhow::anyhow!("missing wrapped command"))?;
            let cfg = WrapConfig {
                server_name: name,
                command: exe.clone(),
                args: cmd_args.to_vec(),
                working_dir,
                isolation,
                allowed_tools: allow_tool.into_iter().collect::<BTreeSet<_>>(),
                fail_closed_sandbox: isolation != IsolationLevel::Unisolated,
                allow_unisolated_fallback: false,
            };
            let mut proxy =
                WrappedMcpProxy::new(cfg, compiled, learn).map_err(|e| anyhow::anyhow!(e))?;
            let stdin = std::io::stdin().lock();
            let stdout = std::io::stdout().lock();
            proxy.run_stdio_proxy(stdin, stdout)?;
            if let Some(rec) = proxy.learn.as_ref() {
                let diff = rec.render_toml_diff(Some(&baseline_manifest));
                if let Some(out_path) = learn_out {
                    std::fs::write(out_path, diff)?;
                } else {
                    eprintln!("{diff}");
                }
            }
            Ok(())
        }
        Some(McpCommand::Servers { action }) => match action {
            ServersAction::Register {
                name,
                registry,
                policy,
                isolation,
                allow_tool,
                command,
            } => {
                let mut reg = McpRegistry::load(&registry).map_err(|e| anyhow::anyhow!(e))?;
                let (exe, cmd_args) = command
                    .split_first()
                    .ok_or_else(|| anyhow::anyhow!("missing server command"))?;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let entry = McpServerEntry {
                    name,
                    command: exe.clone(),
                    args: cmd_args.to_vec(),
                    allowed_tools: allow_tool,
                    policy_path: policy,
                    sandbox_tier: parse_isolation(&isolation)?,
                    registered_at_unix_secs: now,
                };
                reg.register(entry).map_err(|e| anyhow::anyhow!(e))?;
                reg.save(&registry).map_err(|e| anyhow::anyhow!(e))?;
                println!("{}", serde_json::to_string_pretty(&reg)?);
                Ok(())
            }
            ServersAction::List { registry } => {
                let reg = McpRegistry::load(&registry).map_err(|e| anyhow::anyhow!(e))?;
                println!("{}", serde_json::to_string_pretty(&reg)?);
                Ok(())
            }
            ServersAction::Check {
                name,
                registry,
                policy,
            } => {
                let reg = McpRegistry::load(&registry).map_err(|e| anyhow::anyhow!(e))?;
                let compiled = match policy {
                    Some(ref p) => Some(load_compiled(p)?),
                    None => None,
                };
                let mut reports = Vec::new();
                for entry in reg.list() {
                    if name.as_ref().is_some_and(|n| n != &entry.name) {
                        continue;
                    }
                    reports.push(check_server_entry(entry, compiled.as_ref()));
                }
                let all_ok = reports.iter().all(|r| r.ok);
                println!("{}", serde_json::to_string_pretty(&reports)?);
                if !all_ok {
                    std::process::exit(2);
                }
                Ok(())
            }
        },
        Some(McpCommand::Pins { action }) => match action {
            PinsAction::List { file, server } => {
                let store = ToolPinStore::load(&file, false).map_err(|e| anyhow::anyhow!(e))?;
                let pins: Vec<_> = store
                    .list_pins()
                    .into_iter()
                    .filter(|p| server.as_ref().is_none_or(|s| s == &p.server_name))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&pins)?);
                Ok(())
            }
            PinsAction::Clear { file, server } => {
                let mut store = ToolPinStore::load(&file, false).map_err(|e| anyhow::anyhow!(e))?;
                let removed = match server {
                    Some(ref srv) => store.remove_server_pins(srv),
                    None => store.clear(),
                };
                if removed > 0 || file.exists() {
                    store.save().map_err(|e| anyhow::anyhow!(e))?;
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "file": file.display().to_string(),
                        "removed": removed,
                        "remaining": store.list_pins().len()
                    }))?
                );
                Ok(())
            }
        },
    }
}
