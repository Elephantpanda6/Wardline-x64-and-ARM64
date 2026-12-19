#![forbid(unsafe_code)]

mod console;
mod init;
mod integrate;

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use uuid::Uuid;
use wardline_approval::ApprovalStore;
use wardline_cert::{
    verify_cert_chain, verify_cert_chain_with_revocations, CertAuthority, CrlStore, RevocationList,
    WardCertChain,
};
use wardline_core::binary::{inspect_binary_file, BinaryFormat};
use wardline_core::capability::CapabilityScope;
use wardline_core::path::{
    is_host_prefix_match, normalize_host_lexical_path, validate_safe_host_path,
};
use wardline_core::pe::PeClass;
use wardline_core::{
    detect_host_platform_profile, ActionRequest, Decision, IsolationLevel, NetMethod, TargetArch,
    TargetOs,
};
use wardline_egress::proxy::{start_egress_proxy, ProxyConfig};
use wardline_egress::BudgetStore;
use wardline_guard::{
    compute_request_pop_digest, decode_hex_32, init_guard_engine_with_policy_options,
    send_pipe_request, serve_hardened_pipe, GuardInitOptions, GuardRequest, GuardResponse,
    PolicySignatureOptions,
};
use wardline_log::{
    compute_stats, create_signed_checkpoint, export_events_filtered, query_events, read_log_frames,
    tail_audit_log, trigger_panic_freeze, verify_log_file, write_checkpoint_file, AuditEvent,
    AuditFrame, EventFilter, ExportFormat, MerkleTree, TailOptions, WalWriter,
};
use wardline_mcp::http::{start_mcp_http_server, McpHttpConfig, MCP_HTTP_PROTOCOL_VERSION};
use wardline_mcp::learn::LearnRecorder;
use wardline_mcp::registry::{check_server_entry, McpRegistry, McpServerEntry};
use wardline_mcp::wrap::{WrapConfig, WrappedMcpProxy};
use wardline_mcp::{
    read_line_bounded, GatewayServerConfig, McpGateway, McpServer, NamedPipeTransport,
    ToolPinStore, UpstreamMcpBackend, MAX_RPC_FRAME_BYTES,
};
use wardline_policy::replay::{replay_records, semantic_diff_policies, ReplayAction, ReplayRecord};
use wardline_policy::{
    diff_policies, evaluate_action, evaluate_action_explained, generate_policy_schema_json,
    generate_starter_policy, render_policy_summary, validate_toml_against_schema, AbacContext,
    CedarEvaluator, CompiledPolicy, ExecContext, SessionPhase,
};
use wardline_sandbox::{
    find_firecracker_binary, find_runsc_binary, probe_capabilities, probe_firecracker_version,
    probe_runsc_version, select_backend_for_tier_configured, sign_golden_image_dir, spawn_isolated,
    spawn_streaming, verify_golden_image_dir, EngineStatus, L2RuntimeConfig, SandboxedChild,
    SpawnConfig, FEAT_CGROUP_V2, FEAT_FREEBSD_BHYVE, FEAT_KVM, FEAT_MACOS_VZ, FEAT_SECCOMP_BPF,
    FEAT_USERNS, FEAT_WIN_HCS,
};
use wardline_vault::{SecretGrant, VaultStore};

const EXIT_OK: i32 = 0;
const EXIT_RUNTIME_ERROR: i32 = 1;
const EXIT_DENIED: i32 = 2;
const EXIT_APPROVAL_REQUIRED: i32 = 3;

#[derive(Parser)]
#[command(
    name = "wardline",
    version,
    about = "Clean-room cross-platform capability boundary, credential vault & sandbox runtime"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliIsolation {
    Unisolated,
    L0,
    L1,
    #[value(name = "l1.5", alias = "L1.5", alias = "l1_5")]
    L1_5,
    L2,
}

impl From<CliIsolation> for IsolationLevel {
    fn from(v: CliIsolation) -> Self {
        match v {
            CliIsolation::Unisolated => IsolationLevel::Unisolated,
            CliIsolation::L0 => IsolationLevel::L0,
            CliIsolation::L1 => IsolationLevel::L1,
            CliIsolation::L1_5 => IsolationLevel::L1_5,
            CliIsolation::L2 => IsolationLevel::L2,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl From<CliMethod> for NetMethod {
    fn from(v: CliMethod) -> Self {
        match v {
            CliMethod::Get => NetMethod::Get,
            CliMethod::Head => NetMethod::Head,
            CliMethod::Post => NetMethod::Post,
            CliMethod::Put => NetMethod::Put,
            CliMethod::Patch => NetMethod::Patch,
            CliMethod::Delete => NetMethod::Delete,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliArchConstraint {
    Any,
    X64,
    Arm64,
}

#[derive(Debug, Clone, clap::Args)]
struct ProxyArgs {
    #[arg(long, default_value = "schemas/wardline.v1.toml")]
    policy: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8787")]
    bind: String,
    #[arg(long, conflicts_with_all = ["token_file", "token_env"])]
    token: Option<String>,
    #[arg(long, conflicts_with_all = ["token", "token_env"])]
    token_file: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["token", "token_file"])]
    token_env: Option<String>,
    #[arg(long)]
    vault: Option<PathBuf>,
    #[arg(long)]
    budgets: Option<PathBuf>,
    #[arg(long, default_value_t = false, conflicts_with = "no_connect")]
    allow_connect: bool,
    #[arg(long, default_value_t = false, conflicts_with = "allow_connect")]
    no_connect: bool,
    #[arg(long, default_value_t = false)]
    allow_workspace_control_files: bool,
    #[arg(long)]
    json: bool,
    #[arg(long, default_value_t = false)]
    once_check: bool,
}

#[derive(Debug, Clone, clap::Args)]
struct ConsoleArgs {
    #[arg(long, default_value = "127.0.0.1:8789")]
    bind: String,
    #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
    pipe: String,
    #[arg(long, default_value = ".wardline/audit.wlog")]
    log: PathBuf,
    #[arg(long, conflicts_with_all = ["token_file", "token_env"])]
    token: Option<String>,
    #[arg(long, conflicts_with_all = ["token", "token_env"])]
    token_file: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["token", "token_file"])]
    token_env: Option<String>,
    #[arg(long)]
    cert: Option<PathBuf>,
    #[arg(long)]
    holder_key: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    tui: bool,
    #[arg(long, default_value_t = 1000)]
    refresh_ms: u64,
    #[arg(long, default_value_t = false)]
    once: bool,
}

#[derive(Debug, Clone, clap::Args)]
struct McpServeHttpArgs {
    #[arg(long, default_value = "127.0.0.1:8788")]
    bind: String,
    #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
    pipe: String,
    #[arg(long, conflicts_with_all = ["token_file", "token_env"])]
    token: Option<String>,
    #[arg(long, conflicts_with_all = ["token", "token_env"])]
    token_file: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["token", "token_file"])]
    token_env: Option<String>,
    #[arg(long = "allow-origin")]
    allow_origin: Vec<String>,
    #[arg(long, default_value_t = 2 * 1024 * 1024)]
    max_body_bytes: usize,
    #[arg(long, default_value_t = 15_000)]
    io_timeout_ms: u64,
    #[arg(long)]
    cert: Option<PathBuf>,
    #[arg(long)]
    holder_key: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    once_check: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, clap::Args)]
struct PolicySignArgs {
    #[arg(long)]
    policy: PathBuf,
    #[arg(long, conflicts_with_all = ["signing_key_file", "signing_key_env"])]
    signing_key_hex: Option<String>,
    #[arg(long, conflicts_with_all = ["signing_key_hex", "signing_key_env"])]
    signing_key_file: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["signing_key_hex", "signing_key_file"])]
    signing_key_env: Option<String>,
    #[arg(long)]
    subject: String,
    #[arg(long)]
    cedar: Option<PathBuf>,
    #[arg(long)]
    ttl_secs: Option<u64>,
    #[arg(long)]
    out: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, clap::Args)]
struct AuditBundleCreateArgs {
    #[arg(long)]
    log: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[arg(long, conflicts_with_all = ["signing_key_file", "signing_key_env"])]
    signing_key_hex: Option<String>,
    #[arg(long, conflicts_with_all = ["signing_key_hex", "signing_key_env"])]
    signing_key_file: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["signing_key_hex", "signing_key_file"])]
    signing_key_env: Option<String>,
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long)]
    seal_pubkey_hex: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, clap::Args)]
struct McpGatewayArgs {
    #[arg(long, default_value = "schemas/wardline.v1.toml")]
    policy: PathBuf,
    #[arg(long, default_value = "wardline-mcp-pins.json")]
    pins: PathBuf,
    #[arg(long)]
    vault: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    strict_pins: bool,
    #[arg(long, default_value_t = false)]
    allow_poisoned: bool,
    #[arg(long, default_value_t = false)]
    allow_workspace_control_files: bool,
    #[arg(long = "server")]
    servers: Vec<String>,
    #[arg(long)]
    config: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a workspace and host capabilities to generate a tailored, self-validated wardline.v1.toml policy.
    Init(Box<init::InitArgs>),
    /// Generate verified drop-in integration configs for Claude Code, Cursor, VS Code, Windsurf, or Codex.
    Integrate(Box<integrate::IntegrateArgs>),
    /// Start the transparent HTTP/HTTPS/SSE egress proxy with SSRF pinning, vault injection, and scrubbing.
    Proxy(Box<ProxyArgs>),
    /// Launch the live Wardline Operator Console (HTTP web UI or terminal ANSI dashboard).
    Console(Box<ConsoleArgs>),
    /// Evaluate AI coding-agent lifecycle hooks (e.g., Claude Code PreToolUse) fail-closed.
    Hook {
        #[command(subcommand)]
        cmd: HookCmd,
    },
    /// Inspect host CPU architecture, Windows mitigations, and per-arch Zig engine ABI.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Execute a native executable inside host isolation governed by policy.
    Run {
        #[arg(long, default_value = "schemas/wardline.v1.toml")]
        policy: PathBuf,
        #[arg(long)]
        pipe: Option<String>,
        #[arg(long)]
        base_dir: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, alias = "approval-ticket")]
        ticket: Option<Uuid>,
        #[arg(long)]
        root_pubkey: Option<String>,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        holder_key: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["seal_key_file", "seal_key_env"])]
        seal_key: Option<String>,
        #[arg(long, conflicts_with_all = ["seal_key", "seal_key_env"])]
        seal_key_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["seal_key", "seal_key_file"])]
        seal_key_env: Option<String>,
        #[arg(long)]
        revocation_file: Option<PathBuf>,
        #[arg(long)]
        policy_pubkey: Option<String>,
        #[arg(long)]
        policy_sig: Option<PathBuf>,
        #[arg(long)]
        cedar: Option<PathBuf>,
        #[arg(long, value_enum)]
        isolation: Option<CliIsolation>,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = false)]
        unsafe_no_isolation: bool,
        #[arg(long, default_value_t = false)]
        allow_workspace_control_files: bool,
        #[arg(long, default_value_t = false)]
        learn: bool,
        #[arg(long)]
        learn_out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        executable: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Execute an SSRF-pinned HTTPS/HTTP fetch with vault credential injection & scrubbing.
    Fetch {
        #[arg(long, default_value = "schemas/wardline.v1.toml")]
        policy: PathBuf,
        #[arg(long)]
        pipe: Option<String>,
        #[arg(long)]
        base_dir: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CliMethod::Get)]
        method: CliMethod,
        #[arg(long)]
        grant: Option<String>,
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long, alias = "approval-ticket")]
        ticket: Option<Uuid>,
        #[arg(long)]
        root_pubkey: Option<String>,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        holder_key: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["seal_key_file", "seal_key_env"])]
        seal_key: Option<String>,
        #[arg(long, conflicts_with_all = ["seal_key", "seal_key_env"])]
        seal_key_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["seal_key", "seal_key_file"])]
        seal_key_env: Option<String>,
        #[arg(long)]
        revocation_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        allow_workspace_control_files: bool,
        #[arg(long)]
        json: bool,
        url: String,
    },
    /// Evaluate whether a destination URL/alias is allowed under policy rules with remediation hints.
    #[command(name = "check-net")]
    CheckNet {
        #[arg(long, default_value = "schemas/wardline.v1.toml")]
        policy: PathBuf,
        #[arg(long, value_enum, default_value_t = CliMethod::Get)]
        method: CliMethod,
        #[arg(long)]
        grant: Option<String>,
        #[arg(long)]
        json: bool,
        url: String,
    },
    /// Validate, summarize, or dry-run evaluate a TOML v1 policy manifest.
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Manage Ed25519 WardCert keys, delegated certificates, and CRLs.
    #[command(subcommand)]
    Cert(CertCmd),
    /// Manage DPAPI / locked custody ChaCha20-Poly1305 destination-bound secrets.
    #[command(subcommand)]
    Vault(VaultCmd),
    /// Review and grant or deny durable approval tickets.
    #[command(subcommand)]
    Approve(ApproveCmd),
    /// Inspect, verify, query, export, and prove tamper-evident BLAKE3/Ed25519 audit logs.
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Trigger an irreversible fail-closed audit log panic freeze (.tainted marker + WAL record).
    Panic {
        #[arg(long, default_value = ".wardline/audit.wlog")]
        log: PathBuf,
        #[arg(long, default_value = "operator panic freeze")]
        reason: String,
        #[arg(long, conflicts_with_all = ["seal_key_file", "seal_key_env"])]
        seal_key: Option<String>,
        #[arg(long, conflicts_with_all = ["seal_key", "seal_key_env"])]
        seal_key_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["seal_key", "seal_key_file"])]
        seal_key_env: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Sign and verify Ed25519 golden guest images for L1.5/L2 MicroVM isolation.
    #[command(subcommand)]
    Image(ImageCmd),
    /// Start the hardened IPC guard daemon (Named Pipe on Windows, Unix socket with SO_PEERCRED on Unix).
    #[command(alias = "serve")]
    GuardServe {
        #[arg(long, default_value = "schemas/wardline.v1.toml")]
        policy: PathBuf,
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long)]
        base_dir: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        root_pubkey: Option<String>,
        #[arg(long)]
        require_cert: bool,
        #[arg(long, default_value_t = false)]
        require_holder_pop: bool,
        #[arg(long, conflicts_with_all = ["seal_key_file", "seal_key_env"])]
        seal_key: Option<String>,
        #[arg(long, conflicts_with_all = ["seal_key", "seal_key_env"])]
        seal_key_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["seal_key", "seal_key_file"])]
        seal_key_env: Option<String>,
        #[arg(long)]
        revocation_file: Option<PathBuf>,
        #[arg(long)]
        policy_pubkey: Option<String>,
        #[arg(long)]
        policy_sig: Option<PathBuf>,
        #[arg(long)]
        cedar: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        background: bool,
        #[arg(long, default_value_t = false)]
        allow_workspace_control_files: bool,
    },
    /// Serve native MCP stdio bridge, wrap untrusted third-party MCP servers, or manage server registry.
    Mcp {
        #[command(subcommand)]
        action: Option<McpSubcommand>,
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        holder_key: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        learn: bool,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        learn_out: Option<PathBuf>,
    },
    /// Manage transactional Copy-on-Write shadow-escrow workspaces on a running Guard daemon.
    #[command(subcommand)]
    Escrow(EscrowCmd),
    /// Manage monotonic session phases on a running Guard daemon.
    #[command(subcommand)]
    Session(SessionCmd),
    /// Scan a workspace directory for hardcoded secrets and private keys (never prints raw values).
    Scan {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value_t = 10_000)]
        max_files: usize,
        #[arg(long, default_value_t = 1024 * 1024)]
        max_file_bytes: usize,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = false)]
        fail_on_findings: bool,
    },
    /// Manage scoped subagent sessions on a running Guard daemon.
    #[command(subcommand)]
    Subagent(SubagentCmd),
    /// Generate shell completion scripts for bash, zsh, fish, powershell, or elvish.
    Completion {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Run a self-contained offline cross-pillar security and hardware capability demonstration.
    Demo {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum HookCmd {
    /// Fail-closed PreToolUse hook evaluator for Bash, Write/Edit, and WebFetch tools.
    #[command(name = "pre-tool-use")]
    PreToolUse {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        base_dir: Option<PathBuf>,
        #[arg(long, default_value = "bash")]
        tool: String,
        #[arg(long)]
        command: Option<String>,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        url: Option<String>,
    },
}

#[derive(Subcommand)]
enum SubagentCmd {
    /// Spawn a scoped subagent session with optional action budget, phase, and isolated escrow.
    Spawn {
        #[arg(long)]
        label: String,
        #[arg(long, alias = "parent-agent-id")]
        parent: Option<String>,
        #[arg(long)]
        max_actions: Option<u64>,
        #[arg(long)]
        phase: Option<String>,
        #[arg(long, default_value_t = false)]
        isolated_escrow: bool,
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long = "cert-file", alias = "cert")]
        cert_file: Option<PathBuf>,
        #[arg(long = "holder-key-file", alias = "holder-key")]
        holder_key_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// List active subagent sessions registered on the Guard daemon.
    List {
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long = "cert-file", alias = "cert")]
        cert_file: Option<PathBuf>,
        #[arg(long = "holder-key-file", alias = "holder-key")]
        holder_key_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke an active subagent session (and any child subagents) on the Guard daemon.
    Revoke {
        #[arg(long)]
        agent_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long = "cert-file", alias = "cert")]
        cert_file: Option<PathBuf>,
        #[arg(long = "holder-key-file", alias = "holder-key")]
        holder_key_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SessionCmd {
    /// Monotonically advance the active session phase (setup -> run; never reversible).
    Advance {
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        holder_key: Option<PathBuf>,
        phase: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum EscrowCmd {
    /// Open a new Copy-on-Write shadow-escrow workspace transaction.
    Begin {
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        holder_key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect the active escrow transaction and deterministic workspace diff.
    Status {
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long)]
        json: bool,
    },
    /// Policy-check, approval-gate, and atomically commit the active shadow escrow into base_dir.
    Commit {
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long, alias = "approval-ticket")]
        ticket: Option<Uuid>,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        holder_key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Discard the active shadow escrow transaction without modifying host workspace files.
    Rollback {
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        holder_key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Display an effective human-readable or JSON summary of a TOML policy manifest.
    Show {
        #[arg(long, default_value = "schemas/wardline.v1.toml")]
        policy: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Validate a TOML v1 policy manifest.
    Validate {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Dry-run evaluate a filesystem read or write against policy rules.
    EvalFs {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        base_dir: Option<PathBuf>,
        #[arg(long)]
        write: bool,
        path: String,
    },
    /// Dry-run evaluate an executable path / PE architecture against policy rules.
    EvalExec {
        #[arg(long)]
        policy: PathBuf,
        executable: String,
    },
    /// Dry-run evaluate an egress URL request against policy rules.
    EvalNet {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, value_enum, default_value_t = CliMethod::Get)]
        method: CliMethod,
        #[arg(long)]
        grant: Option<String>,
        url: String,
    },
    /// Emit the JSON Schema for wardline.v1.toml manifests or validate a policy file against it.
    Schema {
        #[command(subcommand)]
        action: Option<PolicySchemaCmd>,
    },
    /// Generate a starter wardline.v1.toml policy manifest for a profile (strict, dev, ci, airgapped).
    Generate {
        #[arg(long, default_value = "strict")]
        profile: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Compare two TOML policy manifests and detect monotonic or semantic security weakenings.
    Diff {
        #[arg(
            value_name = "OLD",
            required_unless_present = "old_flag",
            conflicts_with = "old_flag"
        )]
        old: Option<PathBuf>,
        #[arg(
            value_name = "NEW",
            required_unless_present = "new_flag",
            conflicts_with = "new_flag"
        )]
        new: Option<PathBuf>,
        #[arg(
            long = "old",
            value_name = "OLD",
            required_unless_present = "old",
            conflicts_with = "old"
        )]
        old_flag: Option<PathBuf>,
        #[arg(
            long = "new",
            value_name = "NEW",
            required_unless_present = "new",
            conflicts_with = "new"
        )]
        new_flag: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        semantic: bool,
        #[arg(long, default_value_t = false)]
        fail_on_loosened: bool,
        #[arg(long)]
        json: bool,
    },
    /// Counterfactually replay verified WAL audit events against a candidate policy manifest.
    Replay {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        seal_pubkey: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = false)]
        fail_on_newly_denied: bool,
    },
    /// Trigger a fail-closed policy hot-reload on a running Guard daemon.
    Reload {
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        holder_key: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Run a declarative TOML unit-test suite against a policy manifest.
    Test {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        suite: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Sign a policy TOML manifest (and optional Cedar file) with Ed25519.
    Sign(Box<PolicySignArgs>),
    /// Verify a detached Ed25519 signature envelope for a policy TOML manifest.
    #[command(name = "verify-sig")]
    VerifySig {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        pubkey_hex: String,
        #[arg(long)]
        sig: Option<PathBuf>,
        #[arg(long)]
        cedar: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PolicySchemaCmd {
    /// Emit the complete JSON Schema (Draft 2020-12) for wardline.v1.toml manifests.
    Generate,
    /// Strictly validate a TOML policy manifest against the v1 schema (rejects unknown keys).
    Check {
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum CertCmd {
    /// Generate a fresh Ed25519 authority keypair (prints public key; writes hex seed).
    Keygen {
        #[arg(long)]
        out_seed: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Issue a root WardCert delegation chain.
    Issue {
        #[arg(long)]
        seed_file: PathBuf,
        #[arg(long)]
        holder_pubkey: String,
        #[arg(long)]
        subject: String,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
        #[arg(long, value_enum, default_value_t = CliIsolation::L1)]
        isolation: CliIsolation,
        #[arg(long, value_enum, default_value_t = CliArchConstraint::Any)]
        arch: CliArchConstraint,
        #[arg(long, default_value_t = 2)]
        depth: u8,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long = "methods", value_delimiter = ',')]
        methods: Vec<String>,
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Offline-attenuate an existing WardCert chain using the leaf holder seed.
    Delegate {
        #[arg(long)]
        seed_file: PathBuf,
        #[arg(long)]
        parent: PathBuf,
        #[arg(long)]
        holder_pubkey: String,
        #[arg(long)]
        subject: String,
        #[arg(long, default_value_t = 1800)]
        ttl_secs: u64,
        #[arg(long, value_enum, default_value_t = CliIsolation::L1)]
        isolation: CliIsolation,
        #[arg(long, value_enum, default_value_t = CliArchConstraint::Any)]
        arch: CliArchConstraint,
        #[arg(long)]
        budget: Option<u64>,
        #[arg(long = "methods", value_delimiter = ',')]
        methods: Vec<String>,
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Inspect a WardCert JSON chain (subjects, lineage IDs, expiry, scopes).
    Inspect {
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// List revoked WardCert IDs in CRL storage and/or an external JSON revocation list.
    List {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        crl_db: Option<PathBuf>,
        #[arg(long)]
        revocation_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify signatures, expiry, monotonic attenuation, and optional CRL / JSON revocation list.
    Verify {
        #[arg(long)]
        root_pubkey: String,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        crl_db: Option<PathBuf>,
        #[arg(long)]
        revocation_file: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke a WardCert UUID and/or subject prefix durably in the CRL database (and optional JSON revocation list).
    Revoke {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        crl_db: Option<PathBuf>,
        #[arg(long)]
        revocation_file: Option<PathBuf>,
        #[arg(long)]
        cert_id: Option<Uuid>,
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long, default_value = "revoked by operator")]
        reason: String,
    },
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Encrypt and bind a secret credential to a canonical destination grant.
    Set {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        grant_id: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value = "/")]
        path_prefix: String,
        #[arg(long, default_value = "Authorization")]
        header: String,
        #[arg(long, default_value = "Bearer ")]
        value_prefix: String,
        #[arg(long)]
        secret: Option<String>,
        #[arg(long, alias = "value-env")]
        secret_env: Option<String>,
        #[arg(long)]
        value_file: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        unsafe_allow_cli_value: bool,
    },
    /// Rotate the host-sealed vault master key and re-encrypt all entries atomically.
    Rotate {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// List configured vault grants (metadata only; never decrypts secret bytes).
    List {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Revoke and delete a stored vault credential grant.
    Revoke {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        grant_id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ApproveCmd {
    /// List pending unexpired approval tickets.
    List {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Approve a pending action ticket.
    #[command(alias = "approve")]
    Grant {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        ticket: Uuid,
        #[arg(long, default_value = "operator")]
        approver: String,
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    /// Deny a pending action ticket.
    Deny {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        ticket: Uuid,
        #[arg(long, default_value = "operator")]
        approver: String,
    },
    /// Mark expired pending/approved tickets as expired.
    Sweep {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Poll pending approval tickets at a fixed interval.
    Watch {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        #[arg(long)]
        max_polls: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// Export an offline JSON snapshot of approval store state.
    Snapshot {
        #[arg(long, default_value = ".wardline")]
        state_dir: PathBuf,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Generate a fresh 32-byte Ed25519 WAL sealing keypair (owner-only seed permissions).
    Keygen {
        #[arg(long)]
        out_seed: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Verify the BLAKE3 hash chain, optional Ed25519 seals, and optional signed Merkle checkpoint.
    Verify {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        seal_pubkey: Option<String>,
        #[arg(long)]
        checkpoint: Option<PathBuf>,
        #[arg(long)]
        checkpoint_pubkey: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Append an explicit checkpoint event and optionally write a signed Merkle checkpoint file.
    Checkpoint {
        #[arg(long)]
        log: PathBuf,
        #[arg(long, conflicts_with_all = ["seal_key_file", "seal_key_env"])]
        seal_key: Option<String>,
        #[arg(long, conflicts_with_all = ["seal_key", "seal_key_env"])]
        seal_key_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["seal_key", "seal_key_file"])]
        seal_key_env: Option<String>,
        #[arg(long)]
        out_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Decode and display recorded audit frames from a `.wlog` file.
    Inspect {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Query audit events filtered by session, action, decision, rule, cert, or time range (newest-first).
    Events {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        decision: Option<String>,
        #[arg(long)]
        rule: Option<String>,
        #[arg(long)]
        cert: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// Compute summary counts and Merkle root over an audit log.
    Stats {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Export an audit log as JSON, JSONL, CSV, CEF, OCSF, OTLP, or Syslog with optional filtering.
    Export {
        #[arg(long)]
        log: PathBuf,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long = "event")]
        action: Option<String>,
        #[arg(long)]
        decision: Option<String>,
        #[arg(long)]
        session_id: Option<String>,
        #[arg(long)]
        rule: Option<String>,
        #[arg(long)]
        cert: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Compute and verify a binary BLAKE3 Merkle inclusion proof for a frame index.
    Proof {
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        index: usize,
        #[arg(long)]
        json: bool,
    },
    /// Stream and verify a WLG1 audit log incrementally in real time.
    Tail {
        #[arg(long, default_value = ".wardline/audit.wlog")]
        log: PathBuf,
        #[arg(long, short = 'n', default_value_t = 20)]
        lines: usize,
        #[arg(long, short = 'f', default_value_t = false)]
        follow: bool,
        #[arg(long)]
        max_polls: Option<usize>,
        #[arg(long, default_value_t = 250)]
        interval_ms: u64,
        #[arg(long)]
        since_ms: Option<u64>,
        #[arg(long)]
        until_ms: Option<u64>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        seal_pubkey: Option<String>,
        #[arg(long)]
        session: Vec<String>,
        #[arg(long)]
        action: Vec<String>,
        #[arg(long)]
        decision: Vec<String>,
        #[arg(long, default_value_t = false)]
        raw: bool,
        #[arg(long, default_value_t = false)]
        no_color: bool,
    },
    /// Create or verify Ed25519-signed forensic incident evidence bundles from audit logs.
    Bundle {
        #[command(subcommand)]
        action: AuditBundleCmd,
    },
}

#[derive(Subcommand)]
enum AuditBundleCmd {
    /// Create an Ed25519-signed forensic incident evidence bundle from a verified WAL log.
    Create(Box<AuditBundleCreateArgs>),
    /// Verify an Ed25519-signed forensic incident evidence bundle completely offline.
    Verify {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        pubkey_hex: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_unpinned_signer: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ImageCmd {
    /// Sign kernel, rootfs, and optional snapshot assets with an Ed25519 golden image manifest.
    Sign {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        arch: String,
        #[arg(long)]
        kernel: String,
        #[arg(long)]
        rootfs: String,
        #[arg(long)]
        snapshot: Option<String>,
        #[arg(long)]
        seed_file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify an Ed25519 golden guest image directory.
    Verify {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        pubkey: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum McpSubcommand {
    /// Serve the native zero-secret MCP JSON-RPC 2.0 stdio bridge.
    Serve {
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        holder_key: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        learn: bool,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        learn_out: Option<PathBuf>,
    },
    /// Serve the MCP Streamable HTTP (2025-03-26) transport backed by the Guard daemon.
    ServeHttp(Box<McpServeHttpArgs>),
    /// Wrap a third-party stdio MCP server inside Wardline policy and sandbox gating.
    Wrap {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "schemas/wardline.v1.toml")]
        policy: PathBuf,
        #[arg(long, value_enum)]
        isolation: Option<CliIsolation>,
        #[arg(long, default_value = ".")]
        working_dir: String,
        #[arg(long)]
        allow_tool: Vec<String>,
        #[arg(long, default_value_t = false)]
        unsafe_no_isolation: bool,
        #[arg(long, default_value_t = false)]
        allow_unisolated_fallback: bool,
        #[arg(long, default_value_t = false)]
        allow_workspace_control_files: bool,
        #[arg(long, default_value_t = false)]
        learn: bool,
        #[arg(long)]
        learn_out: Option<PathBuf>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Invoke a single MCP JSON-RPC 2.0 tools/call against a running Guard daemon.
    Call {
        #[arg(long, default_value_t = wardline_guard::default_ipc_endpoint())]
        pipe: String,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        holder_key: Option<PathBuf>,
        tool: String,
        #[arg(long = "args", alias = "args-json", default_value = "{}")]
        args_json: String,
        #[arg(long)]
        json: bool,
    },
    /// Manage the approved MCP server registry.
    Servers {
        #[command(subcommand)]
        action: McpServersAction,
    },
    /// Inspect or clear pinned MCP tool schema digests (rug-pull protection lockfile).
    Pins {
        #[command(subcommand)]
        action: McpPinsAction,
    },
    /// Serve the unified multi-server MCP Gateway with tool-poisoning firewall and schema pinning.
    Gateway(Box<McpGatewayArgs>),
}

#[derive(Subcommand)]
enum McpPinsAction {
    /// List pinned MCP tool schema digests from a lockfile.
    List {
        #[arg(long, default_value = "wardline-mcp-pins.json")]
        file: PathBuf,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Clear pinned MCP tool schema digests (all servers or a single --server).
    Clear {
        #[arg(long, default_value = "wardline-mcp-pins.json")]
        file: PathBuf,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum McpServersAction {
    Register {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "wardline-mcp-servers.json")]
        registry: PathBuf,
        #[arg(long)]
        policy: Option<String>,
        #[arg(long, value_enum, default_value_t = CliIsolation::L1)]
        isolation: CliIsolation,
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

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn flush_stdio() {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
}

fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    let _ = std::hint::black_box(buf);
}

fn zeroize_string(s: String) {
    let mut bytes = s.into_bytes();
    zeroize_bytes(&mut bytes);
}

struct ZeroizingSeed([u8; 32]);

impl ZeroizingSeed {
    const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    const fn as_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl Drop for ZeroizingSeed {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT_U32: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT_U32) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(unix)]
const fn unix_open_nofollow_nonblock_flags() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        // O_NOFOLLOW (0o100000) | O_NONBLOCK (0o4000) | O_CLOEXEC (0o2000000)
        0o100000 | 0o4000 | 0o2000000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        // O_NOFOLLOW (0o400000) | O_NONBLOCK (0o4000) | O_CLOEXEC (0o2000000)
        0o400000 | 0o4000 | 0o2000000
    }
    #[cfg(target_os = "macos")]
    {
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) | O_CLOEXEC (0x1000000)
        0x0100 | 0x0004 | 0x1000000
    }
    #[cfg(target_os = "freebsd")]
    {
        // O_NOFOLLOW (0x0100) | O_NONBLOCK (0x0004) | O_CLOEXEC (0x100000)
        0x0100 | 0x0004 | 0x100000
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        0
    }
}

const MAX_POLICY_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CERT_FILE_BYTES: usize = 512 * 1024;
const MAX_SEED_FILE_BYTES: usize = 4 * 1024;
const MAX_TOKEN_FILE_BYTES: usize = 16 * 1024;
const MAX_SUITE_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_GATEWAY_CONFIG_BYTES: usize = 4 * 1024 * 1024;

fn load_cert_chain_file(path: &Path) -> Result<WardCertChain> {
    let raw = read_file_bounded(path, "WardCert chain", MAX_CERT_FILE_BYTES)?;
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
        bail!(
            "trailing {} bytes after CBOR WardCert chain in '{}'",
            slice.len(),
            path.display()
        );
    }
    Ok(chain)
}

fn load_cert_optional(path: Option<&Path>) -> Result<Option<WardCertChain>> {
    match path {
        Some(p) => Ok(Some(load_cert_chain_file(p)?)),
        None => Ok(None),
    }
}

fn load_operator_cert_and_seed(
    cert_path: Option<&Path>,
    holder_key_path: Option<&Path>,
) -> Result<(Option<WardCertChain>, Option<[u8; 32]>)> {
    if holder_key_path.is_some() && cert_path.is_none() {
        bail!("--holder-key requires --cert");
    }
    let operator_cert = load_cert_optional(cert_path)?;
    let holder_seed = holder_key_path.map(read_seed_bytes).transpose()?;
    if let (Some(ref chain), Some(seed)) = (&operator_cert, holder_seed) {
        let expected_pk = CertAuthority::from_seed(seed).public_key_bytes();
        let leaf_pk = chain
            .nodes
            .last()
            .map(|n| n.claim.holder_pubkey)
            .ok_or_else(|| anyhow::anyhow!("operator WardCert chain is empty"))?;
        if expected_pk != leaf_pk {
            bail!("--holder-key public key does not match leaf WardCert holder_pubkey");
        }
    }
    Ok((operator_cert, holder_seed))
}

fn maybe_wrap_authenticated_request(
    req: GuardRequest,
    cert_chain: Option<&WardCertChain>,
    holder_key_path: Option<&Path>,
) -> Result<GuardRequest> {
    let Some(hk_path) = holder_key_path else {
        return Ok(req);
    };
    let chain = cert_chain.ok_or_else(|| anyhow::anyhow!("--holder-key requires --cert"))?;
    let leaf = chain
        .nodes
        .last()
        .ok_or_else(|| anyhow::anyhow!("certificate chain is empty"))?;
    let holder_auth = read_seed_authority(hk_path)?;
    let digest = compute_request_pop_digest(&req).map_err(|e| anyhow::anyhow!(e))?;
    let proof = holder_auth.sign_request_proof(leaf.claim.cert_id, &digest, unix_now_secs());
    Ok(GuardRequest::Authenticated {
        request: Box::new(req),
        cert_proof: proof,
    })
}

fn write_secret_file_owner_only(path: &Path, bytes: &[u8]) -> Result<()> {
    wardline_vault::write_secret_file_owner_only(path, bytes)
        .with_context(|| format!("writing owner-only file '{}'", path.display()))
}

fn parse_net_method_token(raw: &str) -> Result<NetMethod> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "GET" => Ok(NetMethod::Get),
        "HEAD" => Ok(NetMethod::Head),
        "POST" => Ok(NetMethod::Post),
        "PUT" => Ok(NetMethod::Put),
        "PATCH" => Ok(NetMethod::Patch),
        "DELETE" => Ok(NetMethod::Delete),
        other => bail!(
            "unsupported HTTP method '{other}'; expected GET, HEAD, POST, PUT, PATCH, or DELETE"
        ),
    }
}

fn parse_net_methods_slice(raw_items: &[String]) -> Result<Vec<NetMethod>> {
    let mut out = Vec::new();
    for item in raw_items {
        for part in item.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let m = parse_net_method_token(trimmed)?;
            if !out.contains(&m) {
                out.push(m);
            }
        }
    }
    Ok(out)
}

fn parse_net_url_scope(url_spec: &str) -> Result<(String, String)> {
    let lc = url_spec.to_ascii_lowercase();
    let rest = if lc.starts_with("https://") {
        &url_spec[8..]
    } else if lc.starts_with("http://") {
        &url_spec[7..]
    } else {
        bail!("expected http:// or https:// URL in net scope '{url_spec}'");
    };
    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        bail!("invalid host authority in net scope '{url_spec}'");
    }
    let host_only = if let Some(v6) = authority.strip_prefix('[') {
        let Some((addr, _)) = v6.split_once(']') else {
            bail!("malformed IPv6 host in net scope '{url_spec}'");
        };
        addr
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if port_str.parse::<u16>().is_err() {
            bail!("invalid port in net scope '{url_spec}'");
        }
        h
    } else {
        authority
    };
    let host_pattern = host_only.trim().to_ascii_lowercase();
    if host_pattern.is_empty() {
        bail!("empty host in net scope '{url_spec}'");
    }
    let path_no_q = raw_path.split(['?', '#']).next().unwrap_or("/");
    let trimmed = path_no_q
        .strip_suffix("/**")
        .or_else(|| path_no_q.strip_suffix("/*"))
        .unwrap_or(path_no_q);
    let path_prefix = if trimmed.is_empty() || trimmed == "/" {
        "/".to_string()
    } else {
        let t = trimmed.trim_end_matches('/');
        if t.is_empty() {
            "/".to_string()
        } else {
            t.to_string()
        }
    };
    Ok((host_pattern, path_prefix))
}

fn parse_scope_spec(spec: &str) -> Result<CapabilityScope> {
    parse_scope_spec_with_methods(spec, &[])
}

fn parse_scope_spec_with_methods(
    spec: &str,
    default_methods: &[NetMethod],
) -> Result<CapabilityScope> {
    if matches!(
        spec.trim(),
        "operator:admin" | "operator-admin" | "operator_admin"
    ) {
        return Ok(CapabilityScope::OperatorAdmin);
    }
    if let Some(root) = spec.strip_prefix("fs-read:") {
        return Ok(CapabilityScope::FsRead {
            root: root.to_string(),
        });
    }
    if let Some(root) = spec.strip_prefix("fs-write:") {
        return Ok(CapabilityScope::FsWrite {
            root: root.to_string(),
        });
    }
    if let Some(root) = spec.strip_prefix("fs-delete:") {
        return Ok(CapabilityScope::FsDelete {
            root: root.to_string(),
        });
    }
    if let Some(binary) = spec.strip_prefix("exec:") {
        return Ok(CapabilityScope::Exec {
            binary: binary.to_string(),
        });
    }
    if let Some(rest) = spec.strip_prefix("net:") {
        let rest_lc = rest.to_ascii_lowercase();
        if rest_lc.starts_with("https://") || rest_lc.starts_with("http://") {
            let (host_pattern, path_prefix) = parse_net_url_scope(rest)?;
            return Ok(CapabilityScope::Net {
                host_pattern,
                path_prefix,
                methods: default_methods.to_vec(),
            });
        }
        if let Some((first, after)) = rest.split_once(':') {
            let after_lc = after.to_ascii_lowercase();
            if after_lc.starts_with("https://") || after_lc.starts_with("http://") {
                let inline_methods = parse_net_methods_slice(&[first.to_string()])?;
                if inline_methods.is_empty() {
                    bail!("empty method list in net scope '{spec}'");
                }
                let (host_pattern, path_prefix) = parse_net_url_scope(after)?;
                return Ok(CapabilityScope::Net {
                    host_pattern,
                    path_prefix,
                    methods: inline_methods,
                });
            }
            if !first.contains('.')
                && !after.starts_with('/')
                && first
                    .split(',')
                    .all(|p| !p.trim().is_empty() && parse_net_method_token(p).is_ok())
            {
                let inline_methods = parse_net_methods_slice(&[first.to_string()])?;
                let (host_pattern, path_prefix) = match after.split_once(':') {
                    Some((h, p)) => (h.to_string(), p.to_string()),
                    None => (after.to_string(), "/".to_string()),
                };
                return Ok(CapabilityScope::Net {
                    host_pattern,
                    path_prefix,
                    methods: inline_methods,
                });
            }
            return Ok(CapabilityScope::Net {
                host_pattern: first.to_string(),
                path_prefix: after.to_string(),
                methods: default_methods.to_vec(),
            });
        }
        return Ok(CapabilityScope::Net {
            host_pattern: rest.to_string(),
            path_prefix: "/".to_string(),
            methods: default_methods.to_vec(),
        });
    }
    if let Some(grant_id) = spec.strip_prefix("vault:") {
        return Ok(CapabilityScope::VaultGrant {
            grant_id: grant_id.to_string(),
        });
    }
    bail!(
        "invalid scope '{spec}'; expected fs-read:..., fs-write:..., fs-delete:..., exec:..., net:[METHODS:]host[:/path]|url, or vault:id"
    )
}

fn parse_headers(raw: &[String]) -> Result<Vec<(String, String)>> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let (k, v) = item
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("header '{item}' must be formatted as Key:Value"))?;
        out.push((k.trim().to_string(), v.trim().to_string()));
    }
    Ok(out)
}

fn read_seed_bytes(path: &Path) -> Result<[u8; 32]> {
    let txt = read_utf8_file_bounded(path, "seed", MAX_SEED_FILE_BYTES)?;
    let res = decode_hex_32(&txt, "seed");
    zeroize_string(txt);
    res
}

fn read_seed_authority(path: &Path) -> Result<CertAuthority> {
    let seed = ZeroizingSeed::new(read_seed_bytes(path)?);
    Ok(CertAuthority::from_seed(seed.as_bytes()))
}

fn load_signing_seed(
    signing_key_hex: Option<String>,
    signing_key_file: Option<&Path>,
    signing_key_env: Option<&str>,
) -> Result<ZeroizingSeed> {
    match (signing_key_hex, signing_key_file, signing_key_env) {
        (Some(hex_str), None, None) => {
            eprintln!(
                "warning: --signing-key-hex exposes secret material in process argv; prefer --signing-key-file or --signing-key-env"
            );
            let decoded = decode_hex_32(&hex_str, "signing-key-hex");
            zeroize_string(hex_str);
            Ok(ZeroizingSeed::new(decoded?))
        }
        (None, Some(path), None) => {
            wardline_vault::verify_owner_only_file(path).with_context(|| {
                format!(
                    "verifying owner-only permissions on signing-key-file '{}'",
                    path.display()
                )
            })?;
            Ok(ZeroizingSeed::new(read_seed_bytes(path)?))
        }
        (None, None, Some(var)) => {
            let val = std::env::var(var)
                .with_context(|| format!("reading signing key from env var '{var}'"))?;
            let decoded = decode_hex_32(&val, "signing-key-env");
            zeroize_string(val);
            Ok(ZeroizingSeed::new(decoded?))
        }
        (None, None, None) => {
            bail!("must specify one of --signing-key-file, --signing-key-env, or --signing-key-hex")
        }
        _ => {
            bail!("specify only one of --signing-key-hex, --signing-key-file, or --signing-key-env")
        }
    }
}

fn load_seal_key_hex(
    seal_key: Option<String>,
    seal_key_file: Option<&Path>,
    seal_key_env: Option<&str>,
) -> Result<Option<wardline_vault::SecretBytes>> {
    match (seal_key, seal_key_file, seal_key_env) {
        (None, None, None) => Ok(None),
        (Some(raw), None, None) => {
            eprintln!(
                "warning: --seal-key exposes secret material in process argv; prefer --seal-key-file or --seal-key-env"
            );
            let trimmed = raw.trim().to_string();
            let decoded = decode_hex_32(&trimmed, "seal-key").map(ZeroizingSeed::new);
            zeroize_string(raw);
            let _validated = decoded?;
            Ok(Some(wardline_vault::SecretBytes::new(trimmed.into_bytes())))
        }
        (None, Some(path), None) => {
            wardline_vault::verify_owner_only_file(path).with_context(|| {
                format!(
                    "verifying owner-only permissions on seal-key-file '{}'",
                    path.display()
                )
            })?;
            let txt = read_utf8_file_bounded(path, "seal-key-file", MAX_SEED_FILE_BYTES)?;
            let trimmed = txt.trim().to_string();
            let decoded = decode_hex_32(&trimmed, "seal-key-file").map(ZeroizingSeed::new);
            zeroize_string(txt);
            let _validated = decoded?;
            Ok(Some(wardline_vault::SecretBytes::new(trimmed.into_bytes())))
        }
        (None, None, Some(var)) => {
            let raw = std::env::var(var)
                .with_context(|| format!("reading seal key from env var '{var}'"))?;
            let trimmed = raw.trim().to_string();
            let decoded = decode_hex_32(&trimmed, "seal-key-env").map(ZeroizingSeed::new);
            zeroize_string(raw);
            let _validated = decoded?;
            Ok(Some(wardline_vault::SecretBytes::new(trimmed.into_bytes())))
        }
        _ => bail!("specify only one of --seal-key, --seal-key-file, or --seal-key-env"),
    }
}

fn load_seal_key_seed(
    seal_key: Option<String>,
    seal_key_file: Option<&Path>,
    seal_key_env: Option<&str>,
) -> Result<Option<ZeroizingSeed>> {
    let Some(secret) = load_seal_key_hex(seal_key, seal_key_file, seal_key_env)? else {
        return Ok(None);
    };
    let s = std::str::from_utf8(secret.as_bytes()).context("seal key is not valid UTF-8")?;
    Ok(Some(ZeroizingSeed::new(decode_hex_32(s, "seal-key")?)))
}

fn resolve_auth_token(
    token: Option<String>,
    token_file: Option<&Path>,
    token_env: Option<&str>,
) -> Result<Option<String>> {
    match (token, token_file, token_env) {
        (None, None, None) => Ok(None),
        (Some(raw), None, None) => {
            eprintln!(
                "warning: --token exposes bearer secret in process argv; prefer --token-file or --token-env"
            );
            Ok(Some(raw))
        }
        (None, Some(path), None) => {
            wardline_vault::verify_owner_only_file(path).with_context(|| {
                format!(
                    "verifying owner-only permissions on token-file '{}'",
                    path.display()
                )
            })?;
            let raw = read_utf8_file_bounded(path, "token-file", MAX_TOKEN_FILE_BYTES)?;
            let trimmed = raw.trim().to_string();
            zeroize_string(raw);
            if trimmed.is_empty() {
                bail!("token-file '{}' is empty", path.display());
            }
            Ok(Some(trimmed))
        }
        (None, None, Some(var)) => {
            let raw = std::env::var(var)
                .with_context(|| format!("reading auth token from env var '{var}'"))?;
            let trimmed = raw.trim().to_string();
            zeroize_string(raw);
            if trimmed.is_empty() {
                bail!("token env var '{var}' is empty");
            }
            Ok(Some(trimmed))
        }
        _ => bail!("specify only one of --token, --token-file, or --token-env"),
    }
}

struct LoadedPolicyBytes {
    policy_bytes: Vec<u8>,
    cedar_bytes: Option<Vec<u8>>,
    policy_pubkey: Option<[u8; 32]>,
    verified_signature: Option<wardline_cert::VerifiedPolicySignature>,
}

fn read_file_bounded(path: &Path, label: &str, max_bytes: usize) -> Result<Vec<u8>> {
    use std::io::Read;

    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspecting {label} '{}'", path.display()))?;
    if is_symlink_or_reparse(&meta) {
        bail!(
            "refusing to read {label} from symlink or reparse point '{}'",
            path.display()
        );
    }
    if !meta.is_file() {
        bail!(
            "refusing to read {label} from non-regular file '{}'",
            path.display()
        );
    }
    if meta.len() > max_bytes as u64 {
        bail!(
            "{label} '{}' size {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display(),
            meta.len()
        );
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_open_nofollow_nonblock_flags());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts
        .open(path)
        .with_context(|| format!("opening {label} '{}'", path.display()))?;
    let opened_meta = file
        .metadata()
        .with_context(|| format!("inspecting opened {label} '{}'", path.display()))?;
    if is_symlink_or_reparse(&opened_meta) || !opened_meta.is_file() {
        bail!(
            "refusing to read {label} from symlink, reparse point, or non-regular file '{}'",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (opened_meta.dev(), opened_meta.ino()) {
            bail!(
                "{label} '{}' changed identity during open (TOCTOU rejected)",
                path.display()
            );
        }
    }

    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {label} '{}'", path.display()))?;
    if buf.len() > max_bytes {
        bail!(
            "{label} '{}' exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        );
    }
    Ok(buf)
}

fn read_utf8_file_bounded(path: &Path, label: &str, max_bytes: usize) -> Result<String> {
    let bytes = read_file_bounded(path, label, max_bytes)?;
    String::from_utf8(bytes)
        .with_context(|| format!("{label} '{}' is not valid UTF-8", path.display()))
}

fn load_and_verify_policy_bytes(
    policy_path: &Path,
    policy_pubkey_hex: Option<&str>,
    sig_path: Option<&Path>,
    cedar_path: Option<&Path>,
) -> Result<LoadedPolicyBytes> {
    if sig_path.is_some() && policy_pubkey_hex.is_none() {
        bail!("--policy-sig requires --policy-pubkey");
    }
    let trusted_pk = policy_pubkey_hex
        .map(|h| decode_hex_32(h, "policy-pubkey"))
        .transpose()?;
    let policy_bytes = read_file_bounded(policy_path, "policy", MAX_POLICY_FILE_BYTES)?;
    let cedar_bytes = cedar_path
        .map(|p| read_file_bounded(p, "companion Cedar policy", MAX_POLICY_FILE_BYTES))
        .transpose()?;

    let verified_signature = if let Some(ref pk) = trusted_pk {
        let resolved_sig = sig_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| wardline_cert::default_policy_sig_path(policy_path));
        let envelope = wardline_cert::read_policy_envelope(&resolved_sig).with_context(|| {
            format!(
                "reading policy signature envelope '{}'",
                resolved_sig.display()
            )
        })?;
        let verified = wardline_cert::verify_policy_bytes(
            &policy_bytes,
            cedar_bytes.as_deref(),
            &envelope,
            pk,
            unix_now_secs(),
        )
        .with_context(|| {
            format!(
                "policy signature verification failed for '{}' using envelope '{}'",
                policy_path.display(),
                resolved_sig.display()
            )
        })?;
        Some(verified)
    } else {
        None
    };

    Ok(LoadedPolicyBytes {
        policy_bytes,
        cedar_bytes,
        policy_pubkey: trusted_pk,
        verified_signature,
    })
}

fn verify_policy_file_signature(
    policy_path: &Path,
    pubkey_hex: &str,
    sig_path: Option<&Path>,
    cedar_path: Option<&Path>,
) -> Result<wardline_cert::VerifiedPolicySignature> {
    let loaded = load_and_verify_policy_bytes(policy_path, Some(pubkey_hex), sig_path, cedar_path)?;
    loaded
        .verified_signature
        .ok_or_else(|| anyhow::anyhow!("policy signature verification produced no result"))
}

fn compile_cedar_optional(
    cedar_bytes: Option<&[u8]>,
    cedar_path: Option<&Path>,
) -> Result<Option<CedarEvaluator>> {
    let Some(bytes) = cedar_bytes else {
        return Ok(None);
    };
    let display_path = cedar_path.unwrap_or_else(|| Path::new("<cedar>"));
    let cedar_str = std::str::from_utf8(bytes).with_context(|| {
        format!(
            "Cedar policy '{}' is not valid UTF-8",
            display_path.display()
        )
    })?;
    let evaluator = CedarEvaluator::from_cedar_str(cedar_str)
        .with_context(|| format!("parsing Cedar policy '{}'", display_path.display()))?;
    Ok(Some(evaluator))
}

fn parse_cli_session_phase(raw: &str) -> Result<SessionPhase> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "setup" | "plan" => Ok(SessionPhase::Setup),
        "run" | "execute" | "verify" => Ok(SessionPhase::Run),
        other => bail!("invalid session phase '{other}'; expected 'setup' or 'run'"),
    }
}

fn probe_hcs_runner_path() -> Option<String> {
    #[cfg(windows)]
    {
        wardline_sandbox::l2_hcs::find_hcs_runner(None).map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn handle_doctor(json_out: bool) -> Result<()> {
    let (arch, abi) = wardline_sandbox::engine_identity();
    let caps = wardline_sandbox::probe_capabilities()
        .map_err(|code| anyhow::anyhow!("probe failed with status {code}"))?;
    let profile = detect_host_platform_profile(caps.page_size, caps.is_wow64_emulated != 0);
    let kvm_available = (caps.feature_flags & FEAT_KVM) != 0
        || (cfg!(target_os = "linux") && Path::new("/dev/kvm").exists());
    let runsc_path = find_runsc_binary().map(|p| p.to_string_lossy().into_owned());
    let runsc_version = probe_runsc_version();
    let firecracker_path = find_firecracker_binary().map(|p| p.to_string_lossy().into_owned());
    let firecracker_version = probe_firecracker_version();
    let l2_available = caps.supports_tier(IsolationLevel::L2);
    let seccomp_bpf = (caps.feature_flags & FEAT_SECCOMP_BPF) != 0;
    let userns_pidns = (caps.feature_flags & FEAT_USERNS) != 0;
    let landlock_abi = caps.landlock_abi;
    let cgroup_v2 = caps.cgroup_v2_available != 0 || (caps.feature_flags & FEAT_CGROUP_V2) != 0;
    let hcs_available = (caps.feature_flags & FEAT_WIN_HCS) != 0
        || (cfg!(windows) && caps.hyperv_hcs_available != 0);
    let hcs_runner_path = probe_hcs_runner_path();
    let macos_vz = (caps.feature_flags & FEAT_MACOS_VZ) != 0;
    let freebsd_bhyve = (caps.feature_flags & FEAT_FREEBSD_BHYVE) != 0;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "distro": arch.distro_tag(),
                "os": profile.os,
                "arch": profile.arch,
                "abi": abi,
                "device_class": profile.device_class,
                "silicon_family": profile.silicon_family,
                "logical_cpus": profile.logical_cpus,
                "page_size": caps.page_size,
                "emulation_layer": profile.emulation_layer,
                "arm64_features": {
                    "pac": caps.has_pac(),
                    "bti": caps.has_bti(),
                    "mte": caps.has_mte(),
                    "sve": caps.has_sve(),
                    "sve2": caps.has_sve2(),
                    "large_pages": caps.has_large_pages(),
                },
                "l0_supported": true,
                "l1_mechanism": profile.l1_mechanism,
                "l1_supported": caps.appcontainer_supported != 0,
                "l2_hypervisor": profile.l2_hypervisor,
                "l2_available": l2_available,
                "kvm_available": kvm_available,
                "runsc_path": runsc_path,
                "runsc_version": runsc_version,
                "firecracker_path": firecracker_path,
                "firecracker_version": firecracker_version,
                "seccomp_bpf": seccomp_bpf,
                "userns_pidns": userns_pidns,
                "landlock_abi": landlock_abi,
                "cgroup_v2": cgroup_v2,
                "hcs_available": hcs_available,
                "hcs_runner_path": hcs_runner_path,
                "macos_vz": macos_vz,
                "freebsd_bhyve": freebsd_bhyve,
                "recommended_usecases": profile.recommended_usecases,
                "capabilities": caps,
            }))?
        );
    } else {
        println!(
            "wardline distro={} abi={} device={:?} silicon={:?} cpus={} page={} l1='{}' l1_ok={} l2='{}' l2_ok={} pac={} bti={} mte={} sve={} cet={} wow64={}",
            arch.distro_tag(),
            abi,
            profile.device_class,
            profile.silicon_family,
            profile.logical_cpus,
            caps.page_size,
            profile.l1_mechanism,
            caps.appcontainer_supported,
            profile.l2_hypervisor,
            l2_available,
            caps.has_pac(),
            caps.has_bti(),
            caps.has_mte(),
            caps.has_sve(),
            caps.cet_shadow_stack_supported,
            caps.is_wow64_emulated
        );
        println!(
            "sandbox_probes kvm={} runsc={} runsc_version={} firecracker={} firecracker_version={} seccomp_bpf={} userns_pidns={} landlock_abi={} cgroup_v2={} hcs={} hcs_runner_path={} macos_vz={} freebsd_bhyve={}",
            kvm_available,
            runsc_path.as_deref().unwrap_or("none"),
            runsc_version.as_deref().unwrap_or("none"),
            firecracker_path.as_deref().unwrap_or("none"),
            firecracker_version.as_deref().unwrap_or("none"),
            seccomp_bpf,
            userns_pidns,
            landlock_abi,
            cgroup_v2,
            hcs_available,
            hcs_runner_path.as_deref().unwrap_or("none"),
            macos_vz,
            freebsd_bhyve
        );
    }
    Ok(())
}

fn clean_canonical_cli(p: &Path) -> PathBuf {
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

fn canonicalize_with_ancestor_walk(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        clean_canonical_cli(&std::env::current_dir()?).join(path)
    };
    if abs.exists() {
        return Ok(clean_canonical_cli(&abs));
    }
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = abs.as_path();
    loop {
        if cur.exists() {
            let mut resolved = clean_canonical_cli(cur);
            for comp in suffix.into_iter().rev() {
                resolved.push(comp);
            }
            return Ok(resolved);
        }
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        } else {
            return Ok(abs);
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => return Ok(abs),
        }
    }
}

fn resolve_control_file_candidates(path: &Path) -> Result<(Vec<String>, bool)> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        clean_canonical_cli(&std::env::current_dir()?).join(path)
    };

    let mut candidates: Vec<String> = Vec::new();
    let mut push_norm = |pb: &Path| {
        if let Ok(norm) = normalize_host_lexical_path(&pb.to_string_lossy()) {
            if !candidates.iter().any(|c| c == &norm) {
                candidates.push(norm);
            }
        }
    };

    // 1. Lexical path with current_dir anchored (catches symlinked ancestor dirs inside workspace).
    push_norm(&abs);

    // 2. Unresolved leaf with ancestor-walked parent (catches control-file symlinks inside workspace).
    let parent_resolved = if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) {
        let canon_parent = canonicalize_with_ancestor_walk(parent)?;
        let joined = canon_parent.join(name);
        push_norm(&joined);
        Some(canon_parent)
    } else {
        None
    };

    // 3. Canonical target path (and dangling relative symlink target resolution).
    let mut is_link = false;
    match std::fs::symlink_metadata(&abs) {
        Ok(meta) if is_symlink_or_reparse(&meta) => {
            is_link = true;
            if let Ok(canon) = std::fs::canonicalize(&abs) {
                let cleaned = clean_canonical_cli(&canon);
                push_norm(&cleaned);
            }
            if let Ok(link_target) = std::fs::read_link(&abs) {
                let target_abs = if link_target.is_absolute() {
                    link_target
                } else if let Some(ref p) = parent_resolved {
                    p.join(link_target)
                } else {
                    abs.parent()
                        .map(|p| p.join(&link_target))
                        .unwrap_or(link_target)
                };
                if let Ok(resolved_target) = canonicalize_with_ancestor_walk(&target_abs) {
                    push_norm(&resolved_target);
                }
                push_norm(&target_abs);
            }
        }
        _ => {
            if let Ok(resolved) = canonicalize_with_ancestor_walk(&abs) {
                push_norm(&resolved);
            }
        }
    }

    if candidates.is_empty() {
        let fallback =
            normalize_host_lexical_path(&abs.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))?;
        candidates.push(fallback);
    }
    Ok((candidates, is_link))
}

fn anchor_write_root(root: &str, base: &Path) -> Result<String> {
    let norm = normalize_host_lexical_path(root).map_err(|e| anyhow::anyhow!(e))?;
    let p = Path::new(&norm);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else if norm == "." {
        base.to_path_buf()
    } else {
        base.join(p)
    };
    let resolved = canonicalize_with_ancestor_walk(&candidate)?;
    normalize_host_lexical_path(&resolved.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))
}

fn reject_control_file_in_workspace(
    label: &str,
    file_path: &Path,
    base_dir: Option<&Path>,
    compiled: &CompiledPolicy,
) -> Result<()> {
    if compiled.write_roots.is_empty() {
        return Ok(());
    }
    let base = match base_dir {
        Some(b) => canonicalize_with_ancestor_walk(b)?,
        None => clean_canonical_cli(&std::env::current_dir()?),
    };
    let (candidates, is_link) = resolve_control_file_candidates(file_path)?;
    for root in &compiled.write_roots {
        let root_norm = anchor_write_root(root, &base)?;
        for cand_norm in &candidates {
            if is_host_prefix_match(cand_norm, &root_norm) {
                let kind_note = if is_link {
                    " (symlink/reparse point)"
                } else {
                    ""
                };
                bail!(
                    "refusing to load {label}{kind_note} '{cand_norm}' located inside writable workspace root '{root_norm}'; move {label} outside workspace_write or pass --allow-workspace-control-files"
                );
            }
        }
    }
    Ok(())
}

fn reject_control_files_in_workspace(
    policy_path: &Path,
    base_dir: Option<&Path>,
    compiled: &CompiledPolicy,
) -> Result<()> {
    reject_control_file_in_workspace("policy", policy_path, base_dir, compiled)
}

struct ControlFileChecks<'a> {
    policy: &'a Path,
    cert: Option<&'a Path>,
    holder_key: Option<&'a Path>,
    revocation_file: Option<&'a Path>,
    policy_sig: Option<&'a Path>,
    policy_pubkey_set: bool,
    cedar: Option<&'a Path>,
    state_dir: Option<&'a Path>,
    seal_key_file: Option<&'a Path>,
    token_file: Option<&'a Path>,
    learn_out: Option<&'a Path>,
    pins: Option<&'a Path>,
    gateway_config: Option<&'a Path>,
    vault: Option<&'a Path>,
    budgets: Option<&'a Path>,
    check_runtime_state: bool,
}

impl<'a> ControlFileChecks<'a> {
    const fn for_policy(policy: &'a Path) -> Self {
        Self {
            policy,
            cert: None,
            holder_key: None,
            revocation_file: None,
            policy_sig: None,
            policy_pubkey_set: false,
            cedar: None,
            state_dir: None,
            seal_key_file: None,
            token_file: None,
            learn_out: None,
            pins: None,
            gateway_config: None,
            vault: None,
            budgets: None,
            check_runtime_state: false,
        }
    }
}

fn enforce_control_file_firewall(
    checks: &ControlFileChecks<'_>,
    base_dir: Option<&Path>,
    compiled: &CompiledPolicy,
) -> Result<()> {
    if compiled.write_roots.is_empty() {
        return Ok(());
    }
    reject_control_files_in_workspace(checks.policy, base_dir, compiled)?;
    if let Some(p) = checks.cert {
        reject_control_file_in_workspace("cert", p, base_dir, compiled)?;
    }
    if let Some(p) = checks.holder_key {
        reject_control_file_in_workspace("holder-key", p, base_dir, compiled)?;
    }
    if let Some(p) = checks.revocation_file {
        reject_control_file_in_workspace("revocation-file", p, base_dir, compiled)?;
    }
    if let Some(p) = checks.policy_sig {
        reject_control_file_in_workspace("policy-sig", p, base_dir, compiled)?;
    } else if checks.policy_pubkey_set {
        let default_sig = wardline_cert::default_policy_sig_path(checks.policy);
        reject_control_file_in_workspace("policy-sig", &default_sig, base_dir, compiled)?;
    }
    if let Some(p) = checks.cedar {
        reject_control_file_in_workspace("cedar", p, base_dir, compiled)?;
    }
    if let Some(p) = checks.seal_key_file {
        reject_control_file_in_workspace("seal-key-file", p, base_dir, compiled)?;
    }
    if let Some(p) = checks.token_file {
        reject_control_file_in_workspace("token-file", p, base_dir, compiled)?;
    }
    if let Some(p) = checks.learn_out {
        reject_control_file_in_workspace("learn-out", p, base_dir, compiled)?;
    }
    if let Some(p) = checks.pins {
        reject_control_file_in_workspace("pins", p, base_dir, compiled)?;
    }
    if let Some(p) = checks.gateway_config {
        reject_control_file_in_workspace("gateway-config", p, base_dir, compiled)?;
    }
    if let Some(p) = checks.vault {
        reject_control_file_in_workspace("vault", p, base_dir, compiled)?;
    }
    if let Some(p) = checks.budgets {
        reject_control_file_in_workspace("budgets", p, base_dir, compiled)?;
    }

    let base = match base_dir {
        Some(b) => canonicalize_with_ancestor_walk(b)?,
        None => clean_canonical_cli(&std::env::current_dir()?),
    };

    if let Some(ref l2_dir) = compiled.manifest.execution.l2_image_dir {
        let l2_path = Path::new(l2_dir);
        let resolved_l2 = if l2_path.is_absolute() {
            l2_path.to_path_buf()
        } else {
            base.join(l2_path)
        };
        reject_control_file_in_workspace("l2-image-dir", &resolved_l2, base_dir, compiled)?;
    }

    if let Some(sd) = checks.state_dir {
        reject_control_file_in_workspace("state-dir", sd, base_dir, compiled)?;
    } else if checks.check_runtime_state {
        let default_sd = base.join(".wardline");
        reject_control_file_in_workspace("state-dir", &default_sd, base_dir, compiled)?;
    }

    if checks.check_runtime_state {
        let cfg_log = Path::new(&compiled.manifest.audit.log_path);
        let resolved_log = if cfg_log.is_absolute() {
            cfg_log.to_path_buf()
        } else {
            base.join(cfg_log)
        };
        reject_control_file_in_workspace("audit-log", &resolved_log, base_dir, compiled)?;
    }

    Ok(())
}

fn is_absolute_any_os(raw: &str) -> bool {
    let b = raw.as_bytes();
    raw.starts_with('/')
        || raw.starts_with('\\')
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

fn anchor_relative_rule_path(raw: &str, base: &Path) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_absolute_any_os(trimmed) {
        return None;
    }
    let norm = normalize_host_lexical_path(trimmed).ok()?;
    if Path::new(&norm).is_absolute() || is_absolute_any_os(&norm) {
        return Some(norm);
    }
    if norm == "." {
        normalize_host_lexical_path(&base.to_string_lossy()).ok()
    } else {
        normalize_host_lexical_path(&base.join(&norm).to_string_lossy()).ok()
    }
}

fn anchor_compiled_policy_to_base(compiled: &mut CompiledPolicy, base: &Path) {
    for r in &mut compiled.read_roots {
        if let Some(a) = anchor_relative_rule_path(r, base) {
            *r = a;
        }
    }
    for r in &mut compiled.write_roots {
        if let Some(a) = anchor_relative_rule_path(r, base) {
            *r = a;
        }
    }
    for d in &mut compiled.manifest.filesystem.denied_prefixes {
        if let Some(a) = anchor_relative_rule_path(d, base) {
            *d = a;
        }
    }
    for d in &mut compiled.denied_prefixes_raw_lc {
        if let Some(a) = anchor_relative_rule_path(d, base) {
            *d = a.to_ascii_lowercase();
        }
    }
    for f in &mut compiled.manifest.operator_forbid.paths {
        if let Some(a) = anchor_relative_rule_path(f, base) {
            *f = a;
        }
    }
    for rule in &mut compiled.manifest.approvals.require_for {
        for p in &mut rule.paths {
            if !p.contains(['*', '?']) {
                if let Some(a) = anchor_relative_rule_path(p, base) {
                    *p = a;
                }
            }
        }
    }
}

fn split_quoted_argv(raw: &str) -> Result<Vec<String>> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' && chars.peek() == Some(&'"') {
                chars.next();
                current.push('"');
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '\'' => {
                    in_single = true;
                    in_token = true;
                }
                '"' => {
                    in_double = true;
                    in_token = true;
                }
                ' ' | '\t' => {
                    if in_token {
                        parts.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                _ => {
                    current.push(ch);
                    in_token = true;
                }
            }
        }
    }

    if in_single || in_double {
        bail!("unterminated quote in command string");
    }
    if in_token {
        parts.push(current);
    }
    Ok(parts)
}

fn contains_shell_metacharacters(cmd: &str) -> bool {
    cmd.contains([';', '|', '&', '`', '\n', '\r', '>', '<']) || cmd.contains("$(")
}

fn build_l2_runtime_config(compiled: &CompiledPolicy) -> Result<Option<L2RuntimeConfig>> {
    let exec_cfg = &compiled.manifest.execution;
    if exec_cfg.l2_image_dir.is_none()
        && exec_cfg.l2_image_pubkey_hex.is_none()
        && exec_cfg.l2_vsock_port.is_none()
    {
        return Ok(None);
    }
    let image_pubkey = exec_cfg
        .l2_image_pubkey_hex
        .as_deref()
        .map(|h| decode_hex_32(h, "l2_image_pubkey_hex"))
        .transpose()?;
    Ok(Some(L2RuntimeConfig {
        image_dir: exec_cfg.l2_image_dir.as_deref().map(PathBuf::from),
        image_pubkey,
        vsock_port: exec_cfg.l2_vsock_port,
    }))
}

fn handle_hook(cmd: HookCmd) -> Result<()> {
    match cmd {
        HookCmd::PreToolUse {
            policy,
            base_dir,
            tool,
            command,
            path,
            url,
        } => {
            let policy_raw = read_utf8_file_bounded(&policy, "policy", MAX_POLICY_FILE_BYTES)?;
            let mut compiled = CompiledPolicy::from_toml_str(&policy_raw)?;
            let base = match base_dir {
                Some(b) => canonicalize_with_ancestor_walk(&b)?,
                None => clean_canonical_cli(&std::env::current_dir()?),
            };
            anchor_compiled_policy_to_base(&mut compiled, &base);

            let deny_hook = |msg: &str| -> ! {
                eprintln!("DENIED (hook pre-tool-use): {msg}");
                flush_stdio();
                std::process::exit(EXIT_DENIED);
            };

            match tool.trim().to_ascii_lowercase().as_str() {
                "bash" | "shell" => {
                    let raw_cmd = command
                        .or_else(|| std::env::var("CLAUDE_TOOL_INPUT_COMMAND").ok())
                        .unwrap_or_default();
                    if raw_cmd.trim().is_empty() || raw_cmd.contains('\0') {
                        deny_hook("empty or missing bash command input");
                    }
                    if !compiled.manifest.execution.allow_inline_shell
                        && contains_shell_metacharacters(&raw_cmd)
                    {
                        deny_hook(
                            "shell chaining, redirection, or substitution metacharacters blocked when execution.allow_inline_shell = false",
                        );
                    }
                    let argv = match split_quoted_argv(&raw_cmd) {
                        Ok(a) if !a.is_empty() => a,
                        Ok(_) => deny_hook("empty bash command after parsing"),
                        Err(e) => deny_hook(&format!("malformed bash command: {e}")),
                    };
                    let (raw_exe, cmd_args) = argv
                        .split_first()
                        .unwrap_or_else(|| deny_hook("empty bash command"));
                    if raw_exe.trim().is_empty() {
                        deny_hook("empty executable in bash command");
                    }
                    let resolved = if !Path::new(raw_exe).is_absolute()
                        && raw_exe.contains(['\\', '/'])
                        && validate_safe_host_path(raw_exe).is_ok()
                    {
                        let joined = base.join(raw_exe);
                        if joined.exists() {
                            clean_canonical_cli(&joined)
                        } else {
                            joined
                        }
                    } else {
                        resolve_exec_for_eval(raw_exe)
                    };
                    let binary_info = inspect_binary_file(&resolved).ok();
                    let pe_class = binary_info
                        .as_ref()
                        .map(|b| b.to_pe_class())
                        .unwrap_or(PeClass::NotPe);
                    let explained = evaluate_action_explained(
                        &compiled,
                        &ActionRequest::ProcessExec {
                            executable: resolved.to_string_lossy().into_owned(),
                            args: cmd_args.to_vec(),
                        },
                        Some(ExecContext {
                            host_os: TargetOs::host(),
                            host_arch: TargetArch::host(),
                            pe_class,
                            binary_info,
                        }),
                    );
                    match explained.decision {
                        Decision::Allow => Ok(()),
                        Decision::Deny { reason } => deny_hook(&reason),
                        Decision::RequireApproval { reason, .. } => deny_hook(&format!(
                            "approval required (fail-closed in hook): {reason}"
                        )),
                    }
                }
                "write" | "edit" | "multiedit" | "notebookedit" => {
                    let raw_path = path
                        .or_else(|| std::env::var("CLAUDE_TOOL_INPUT_FILE_PATH").ok())
                        .unwrap_or_default();
                    if raw_path.trim().is_empty() {
                        deny_hook("empty or missing file path input");
                    }
                    let eval_path = if validate_safe_host_path(&raw_path).is_ok() {
                        if let Ok(norm) = normalize_host_lexical_path(&raw_path) {
                            if !Path::new(&norm).is_absolute() {
                                anchor_relative_rule_path(&norm, &base).unwrap_or(norm)
                            } else {
                                norm
                            }
                        } else {
                            raw_path.clone()
                        }
                    } else {
                        raw_path.clone()
                    };
                    let explained = evaluate_action_explained(
                        &compiled,
                        &ActionRequest::FsWrite {
                            path: eval_path.clone(),
                        },
                        None,
                    );
                    match explained.decision {
                        Decision::Allow => {}
                        Decision::Deny { reason } => deny_hook(&reason),
                        Decision::RequireApproval { reason, .. } => deny_hook(&format!(
                            "approval required (fail-closed in hook): {reason}"
                        )),
                    }
                    // Also check canonicalized target (if target or ancestor resolves elsewhere via symlink).
                    if let Ok(canon_pb) = canonicalize_with_ancestor_walk(Path::new(&eval_path)) {
                        if let Ok(canon_norm) =
                            normalize_host_lexical_path(&canon_pb.to_string_lossy())
                        {
                            if canon_norm != eval_path {
                                let canon_eval = evaluate_action_explained(
                                    &compiled,
                                    &ActionRequest::FsWrite { path: canon_norm },
                                    None,
                                );
                                match canon_eval.decision {
                                    Decision::Allow => {}
                                    Decision::Deny { reason } => deny_hook(&reason),
                                    Decision::RequireApproval { reason, .. } => {
                                        deny_hook(&format!(
                                            "approval required (fail-closed in hook): {reason}"
                                        ))
                                    }
                                }
                            }
                        }
                    }
                    Ok(())
                }
                "webfetch" | "web_fetch" | "fetch" => {
                    let raw_url = url
                        .or_else(|| std::env::var("CLAUDE_TOOL_INPUT_URL").ok())
                        .unwrap_or_default();
                    if raw_url.trim().is_empty() {
                        deny_hook("empty or missing URL input");
                    }
                    let explained = evaluate_action_explained(
                        &compiled,
                        &ActionRequest::NetworkRequest {
                            method: NetMethod::Get,
                            url: raw_url,
                            grant_id: None,
                        },
                        None,
                    );
                    match explained.decision {
                        Decision::Allow => Ok(()),
                        Decision::Deny { reason } => deny_hook(&reason),
                        Decision::RequireApproval { reason, .. } => deny_hook(&format!(
                            "approval required (fail-closed in hook): {reason}"
                        )),
                    }
                }
                other => deny_hook(&format!(
                    "unsupported hook tool '{other}'; expected bash, write, edit, or webfetch"
                )),
            }
        }
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days inverse: converts (Y, M, D) to signed days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_rfc3339_ms(s: &str) -> Result<u64> {
    if !s.is_ascii() || s.len() < 20 {
        bail!("invalid RFC3339 timestamp '{s}'");
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        bail!("invalid RFC3339 timestamp '{s}'");
    }
    let year: i64 = s[0..4]
        .parse()
        .with_context(|| format!("invalid year in '{s}'"))?;
    let month: u32 = s[5..7]
        .parse()
        .with_context(|| format!("invalid month in '{s}'"))?;
    let day: u32 = s[8..10]
        .parse()
        .with_context(|| format!("invalid day in '{s}'"))?;
    let hour: u32 = s[11..13]
        .parse()
        .with_context(|| format!("invalid hour in '{s}'"))?;
    let minute: u32 = s[14..16]
        .parse()
        .with_context(|| format!("invalid minute in '{s}'"))?;
    let second: u32 = s[17..19]
        .parse()
        .with_context(|| format!("invalid second in '{s}'"))?;

    if !(1..=12).contains(&month) {
        bail!("month out of range in '{s}'");
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        bail!("day out of range in '{s}'");
    }
    if hour > 23 || minute > 59 || second > 59 {
        bail!("time component out of range in '{s}'");
    }

    let mut idx = 19usize;
    let mut millis = 0u64;
    if b.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            bail!("empty fractional seconds in '{s}'");
        }
        let frac = &s[frac_start..idx];
        let mut scale = 100u64;
        for ch in frac.bytes().take(3) {
            millis += u64::from(ch - b'0') * scale;
            scale /= 10;
        }
    }

    let tz = &s[idx..];
    let offset_secs: i64 = if tz.eq_ignore_ascii_case("Z") {
        0
    } else if tz.len() == 6
        && (tz.starts_with('+') || tz.starts_with('-'))
        && tz.as_bytes()[3] == b':'
    {
        let sign: i64 = if tz.starts_with('+') { 1 } else { -1 };
        let oh: u32 = tz[1..3]
            .parse()
            .with_context(|| format!("invalid timezone hour in '{s}'"))?;
        let om: u32 = tz[4..6]
            .parse()
            .with_context(|| format!("invalid timezone minute in '{s}'"))?;
        if oh > 23 || om > 59 {
            bail!("timezone offset out of range in '{s}'");
        }
        sign * (i64::from(oh) * 3600 + i64::from(om) * 60)
    } else {
        bail!("invalid RFC3339 timezone suffix '{tz}' in '{s}'");
    };

    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)
        .and_then(|v| {
            v.checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
        })
        .ok_or_else(|| anyhow::anyhow!("timestamp overflow in '{s}'"))?;
    let utc_secs = local_secs
        .checked_sub(offset_secs)
        .ok_or_else(|| anyhow::anyhow!("timestamp underflow in '{s}'"))?;
    if utc_secs < 0 {
        bail!("timestamp '{s}' precedes Unix epoch");
    }
    (utc_secs as u64)
        .checked_mul(1_000)
        .and_then(|v| v.checked_add(millis))
        .ok_or_else(|| anyhow::anyhow!("timestamp millisecond overflow in '{s}'"))
}

fn parse_time_spec_ms(raw: &str, now_ms: u64) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("empty time specification");
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s
            .parse::<u64>()
            .with_context(|| format!("invalid epoch milliseconds '{s}'"));
    }
    if s.len() >= 2 && s.is_char_boundary(s.len() - 1) {
        let (num_str, unit) = s.split_at(s.len() - 1);
        if num_str.bytes().all(|b| b.is_ascii_digit()) {
            let mult_ms = match unit.to_ascii_lowercase().as_str() {
                "s" => Some(1_000u64),
                "m" => Some(60 * 1_000u64),
                "h" => Some(3_600 * 1_000u64),
                "d" => Some(86_400 * 1_000u64),
                _ => None,
            };
            if let Some(m) = mult_ms {
                let n: u64 = num_str
                    .parse()
                    .with_context(|| format!("invalid relative duration '{s}'"))?;
                return Ok(now_ms.saturating_sub(n.saturating_mul(m)));
            }
        }
    }
    parse_rfc3339_ms(s).with_context(|| {
        format!("unsupported time spec '{s}'; expected epoch ms, relative duration (e.g. 5m, 24h, 7d), or RFC3339 timestamp")
    })
}

fn resolve_exec_for_eval(raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() || raw.contains(['\\', '/']) {
        return p.to_path_buf();
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let direct = dir.join(raw);
            if direct.is_file() {
                return direct;
            }
            #[cfg(windows)]
            if p.extension().is_none() {
                let with_exe = dir.join(format!("{raw}.exe"));
                if with_exe.is_file() {
                    return with_exe;
                }
            }
        }
    }
    p.to_path_buf()
}

fn handle_policy(cmd: PolicyCmd) -> Result<()> {
    match cmd {
        PolicyCmd::Show { policy, json } => {
            let raw = read_utf8_file_bounded(&policy, "policy", MAX_POLICY_FILE_BYTES)?;
            let compiled = CompiledPolicy::from_toml_str(&raw)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&compiled.manifest)?);
            } else {
                print!("{}", render_policy_summary(&compiled));
            }
        }
        PolicyCmd::Validate { path, json } => {
            let raw = read_utf8_file_bounded(&path, "policy", MAX_POLICY_FILE_BYTES)?;
            let compiled = CompiledPolicy::from_toml_str(&raw)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": true,
                        "name": compiled.manifest.name,
                        "version": compiled.manifest.version,
                        "isolation": compiled.manifest.execution.isolation,
                        "arch_mode": compiled.manifest.architecture.mode,
                        "read_roots": compiled.read_roots,
                        "write_roots": compiled.write_roots,
                        "allowed_destinations": compiled.manifest.network.allowed_destinations,
                    }))?
                );
            } else {
                println!(
                    "policy '{}' v{} valid (isolation={:?}, arch_mode={:?}, read_roots={}, write_roots={}, net_rules={})",
                    compiled.manifest.name,
                    compiled.manifest.version,
                    compiled.manifest.execution.isolation,
                    compiled.manifest.architecture.mode,
                    compiled.read_roots.len(),
                    compiled.write_roots.len(),
                    compiled.destination_rules.len(),
                );
            }
        }
        PolicyCmd::EvalFs {
            policy,
            base_dir,
            write,
            path,
        } => {
            let raw = read_utf8_file_bounded(&policy, "policy", MAX_POLICY_FILE_BYTES)?;
            let mut compiled = CompiledPolicy::from_toml_str(&raw)?;
            let base = match base_dir {
                Some(b) => canonicalize_with_ancestor_walk(&b)?,
                None => clean_canonical_cli(&std::env::current_dir()?),
            };
            anchor_compiled_policy_to_base(&mut compiled, &base);
            let eval_path = if validate_safe_host_path(&path).is_ok() {
                if let Ok(norm) = normalize_host_lexical_path(&path) {
                    if !Path::new(&norm).is_absolute() {
                        anchor_relative_rule_path(&norm, &base).unwrap_or(norm)
                    } else {
                        norm
                    }
                } else {
                    path
                }
            } else {
                path
            };
            let action = if write {
                ActionRequest::FsWrite { path: eval_path }
            } else {
                ActionRequest::FsRead { path: eval_path }
            };
            let decision = evaluate_action(&compiled, &action, None);
            println!("{}", serde_json::to_string_pretty(&decision)?);
        }
        PolicyCmd::EvalExec { policy, executable } => {
            let raw = read_utf8_file_bounded(&policy, "policy", MAX_POLICY_FILE_BYTES)?;
            let compiled = CompiledPolicy::from_toml_str(&raw)?;
            let resolved = resolve_exec_for_eval(&executable);
            let binary_info = inspect_binary_file(&resolved).ok();
            let pe_class = binary_info
                .as_ref()
                .map(|b| b.to_pe_class())
                .unwrap_or(PeClass::NotPe);
            let action = ActionRequest::ProcessExec {
                executable: resolved.to_string_lossy().into_owned(),
                args: Vec::new(),
            };
            let _ = BinaryFormat::Unknown;
            let decision = evaluate_action(
                &compiled,
                &action,
                Some(ExecContext {
                    host_os: TargetOs::host(),
                    host_arch: TargetArch::host(),
                    pe_class,
                    binary_info,
                }),
            );
            println!("{}", serde_json::to_string_pretty(&decision)?);
        }
        PolicyCmd::EvalNet {
            policy,
            method,
            grant,
            url,
        } => {
            let raw = read_utf8_file_bounded(&policy, "policy", MAX_POLICY_FILE_BYTES)?;
            let compiled = CompiledPolicy::from_toml_str(&raw)?;
            let action = ActionRequest::NetworkRequest {
                method: method.into(),
                url,
                grant_id: grant,
            };
            let decision = evaluate_action(&compiled, &action, None);
            println!("{}", serde_json::to_string_pretty(&decision)?);
        }
        PolicyCmd::Schema { action } => match action {
            None | Some(PolicySchemaCmd::Generate) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&generate_policy_schema_json())?
                );
            }
            Some(PolicySchemaCmd::Check { path, json }) => {
                let raw = read_utf8_file_bounded(&path, "policy", MAX_POLICY_FILE_BYTES)?;
                match validate_toml_against_schema(&raw) {
                    Ok(compiled) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "valid": true,
                                    "name": compiled.manifest.name,
                                    "version": compiled.manifest.version,
                                }))?
                            );
                        } else {
                            println!(
                                "schema check OK: policy '{}' v{}",
                                compiled.manifest.name, compiled.manifest.version
                            );
                        }
                    }
                    Err(err) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "valid": false,
                                    "error": err.to_string(),
                                }))?
                            );
                        } else {
                            eprintln!("schema check FAILED: {err}");
                        }
                        flush_stdio();
                        std::process::exit(EXIT_RUNTIME_ERROR);
                    }
                }
            }
        },
        PolicyCmd::Generate { profile, out } => {
            let rendered = generate_starter_policy(&profile)?;
            if let Some(p) = out {
                write_secret_file_owner_only(&p, rendered.as_bytes())?;
                println!(
                    "wrote starter policy (profile={profile}) -> {}",
                    p.display()
                );
            } else {
                print!("{rendered}");
            }
        }
        PolicyCmd::Diff {
            old,
            new,
            old_flag,
            new_flag,
            semantic,
            fail_on_loosened,
            json,
        } => {
            let old_path = old
                .or(old_flag)
                .ok_or_else(|| anyhow::anyhow!("missing old policy path"))?;
            let new_path = new
                .or(new_flag)
                .ok_or_else(|| anyhow::anyhow!("missing new policy path"))?;
            let old_p = CompiledPolicy::from_toml_str(&read_utf8_file_bounded(
                &old_path,
                "old policy",
                MAX_POLICY_FILE_BYTES,
            )?)?;
            let new_p = CompiledPolicy::from_toml_str(&read_utf8_file_bounded(
                &new_path,
                "new policy",
                MAX_POLICY_FILE_BYTES,
            )?)?;
            if semantic {
                let sdiff = semantic_diff_policies(&old_p, &new_p);
                if json {
                    println!("{}", serde_json::to_string_pretty(&sdiff)?);
                } else {
                    print!("{}", sdiff.render_text());
                }
                if fail_on_loosened && sdiff.has_loosened() {
                    flush_stdio();
                    std::process::exit(EXIT_DENIED);
                }
            } else {
                let diff = diff_policies(&old_p, &new_p);
                if json {
                    println!("{}", serde_json::to_string_pretty(&diff)?);
                } else {
                    print!("{}", diff.render_text());
                }
                let loosened =
                    fail_on_loosened && semantic_diff_policies(&old_p, &new_p).has_loosened();
                if !diff.is_monotonic_safe() || loosened {
                    flush_stdio();
                    std::process::exit(EXIT_DENIED);
                }
            }
        }
        PolicyCmd::Replay {
            log,
            policy,
            seal_pubkey,
            json,
            fail_on_newly_denied,
        } => {
            let seal_pk = seal_pubkey
                .as_deref()
                .map(|h| decode_hex_32(h, "seal-pubkey"))
                .transpose()?;
            let (_report, frames) =
                wardline_log::verify_and_read_log_frames(&log, seal_pk.as_ref()).with_context(
                    || format!("verifying and reading audit log '{}'", log.display()),
                )?;
            let candidate_raw =
                read_utf8_file_bounded(&policy, "candidate policy", MAX_POLICY_FILE_BYTES)?;
            let candidate = CompiledPolicy::from_toml_str(&candidate_raw)?;
            let records = frames_to_replay_records(&frames);
            let report = replay_records(&candidate, &records);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", report.render_text());
            }
            if fail_on_newly_denied && report.newly_denied > 0 {
                flush_stdio();
                std::process::exit(EXIT_DENIED);
            }
        }
        PolicyCmd::Reload {
            pipe,
            cert,
            holder_key,
            json,
        } => {
            let cert_chain = load_cert_optional(cert.as_deref())?;
            let base_req = GuardRequest::PolicyReload {
                cert_chain: cert_chain.clone(),
            };
            let req = maybe_wrap_authenticated_request(
                base_req,
                cert_chain.as_ref(),
                holder_key.as_deref(),
            )?;
            let resp = send_pipe_request(&pipe, &req)?;
            print_guard_response(resp, json)?;
        }
        PolicyCmd::Test {
            policy,
            suite,
            json,
        } => {
            let policy_raw = read_utf8_file_bounded(&policy, "policy", MAX_POLICY_FILE_BYTES)?;
            let compiled = CompiledPolicy::from_toml_str(&policy_raw)?;
            let suite_raw =
                read_utf8_file_bounded(&suite, "policy test suite", MAX_SUITE_FILE_BYTES)?;
            let parsed_suite = wardline_policy::parse_test_suite_toml(&suite_raw)?;
            let report = wardline_policy::run_policy_test_suite(&compiled, &parsed_suite);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", report.render_text());
            }
            if !report.all_passed() {
                flush_stdio();
                std::process::exit(EXIT_RUNTIME_ERROR);
            }
        }
        PolicyCmd::Sign(args) => {
            let args = *args;
            let seed = load_signing_seed(
                args.signing_key_hex,
                args.signing_key_file.as_deref(),
                args.signing_key_env.as_deref(),
            )?;
            let policy_bytes = read_file_bounded(&args.policy, "policy", MAX_POLICY_FILE_BYTES)?;
            let cedar_bytes = args
                .cedar
                .as_deref()
                .map(|p| read_file_bounded(p, "Cedar policy", MAX_POLICY_FILE_BYTES))
                .transpose()?;
            let now = unix_now_secs();
            let expires_unix_s = args
                .ttl_secs
                .map(|ttl| {
                    now.checked_add(ttl)
                        .ok_or_else(|| anyhow::anyhow!("--ttl-secs overflow"))
                })
                .transpose()?;
            let envelope = wardline_cert::sign_policy_bytes(
                &policy_bytes,
                cedar_bytes.as_deref(),
                seed.as_bytes(),
                args.subject,
                now,
                expires_unix_s,
            )?;
            drop(seed);
            let out_path = args
                .out
                .unwrap_or_else(|| wardline_cert::default_policy_sig_path(&args.policy));
            wardline_cert::write_policy_envelope(&out_path, &envelope)?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "sig_path": out_path,
                        "envelope": envelope,
                    }))?
                );
            } else {
                println!(
                    "signed policy '{}' -> {} (subject='{}', pubkey={}, blake3={})",
                    args.policy.display(),
                    out_path.display(),
                    envelope.signer_subject,
                    envelope.signer_pubkey_hex,
                    envelope.policy_blake3_hex
                );
            }
        }
        PolicyCmd::VerifySig {
            policy,
            pubkey_hex,
            sig,
            cedar,
            json,
        } => match verify_policy_file_signature(
            &policy,
            &pubkey_hex,
            sig.as_deref(),
            cedar.as_deref(),
        ) {
            Ok(verified) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "valid": true,
                            "policy_blake3_hex": verified.policy_blake3_hex,
                            "cedar_blake3_hex": verified.cedar_blake3_hex,
                            "signer_subject": verified.signer_subject,
                            "signer_pubkey_hex": verified.signer_pubkey_hex,
                            "issued_unix_s": verified.issued_unix_s,
                            "expires_unix_s": verified.expires_unix_s,
                        }))?
                    );
                } else {
                    println!(
                        "VALID POLICY SIGNATURE: subject='{}' pubkey={} blake3={}",
                        verified.signer_subject,
                        verified.signer_pubkey_hex,
                        verified.policy_blake3_hex
                    );
                }
            }
            Err(err) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "valid": false,
                            "error": format!("{err:#}"),
                        }))?
                    );
                    flush_stdio();
                    std::process::exit(EXIT_RUNTIME_ERROR);
                }
                return Err(err);
            }
        },
    }
    Ok(())
}

fn handle_cert(cmd: CertCmd) -> Result<()> {
    match cmd {
        CertCmd::Inspect { cert, json } => {
            let chain = load_cert_chain_file(&cert)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&chain)?);
            } else {
                println!("WardCert chain nodes={}", chain.nodes.len());
                for (idx, n) in chain.nodes.iter().enumerate() {
                    let c = &n.claim;
                    println!(
                        "  [{idx}] cert_id={} subject='{}' isolation={:?} expires={} depth_remaining={} budget={:?} lineage={:?} scopes={}",
                        c.cert_id,
                        c.subject,
                        c.min_isolation,
                        c.expires_at_unix,
                        c.delegation_depth_remaining,
                        c.budget_bytes,
                        c.lineage,
                        c.scopes.len()
                    );
                }
            }
        }
        CertCmd::List {
            state_dir,
            crl_db,
            revocation_file,
            json,
        } => {
            let crl_path = crl_db.unwrap_or_else(|| state_dir.join("crl.redb"));
            let (entries, prefix_entries) = if crl_path.exists() {
                let crl = CrlStore::open(&crl_path)?;
                (crl.list_revoked()?, crl.list_revoked_prefixes()?)
            } else {
                (Vec::new(), Vec::new())
            };
            let rev_list = revocation_file
                .as_deref()
                .map(RevocationList::from_json_file)
                .transpose()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "crl_db_path": crl_path,
                        "crl_db_exists": crl_path.exists(),
                        "revoked_entries": entries,
                        "revoked_prefixes": prefix_entries,
                        "revocation_list": rev_list,
                    }))?
                );
            } else {
                println!(
                    "CRL DB: {} (exists={}, revoked={}, revoked_prefixes={})",
                    crl_path.display(),
                    crl_path.exists(),
                    entries.len(),
                    prefix_entries.len()
                );
                for entry in &entries {
                    println!(
                        "  cert_id={} revoked_at_unix={} reason={}",
                        entry.cert_id, entry.revoked_at_unix, entry.reason
                    );
                }
                for entry in &prefix_entries {
                    println!(
                        "  prefix={} revoked_at_unix={} reason={}",
                        entry.prefix, entry.revoked_at_unix, entry.reason
                    );
                }
                if let Some(rl) = rev_list {
                    let v = serde_json::to_value(&rl)?;
                    println!("JSON revocation list: {v}");
                }
            }
        }
        CertCmd::Keygen { out_seed, json } => {
            use rand::RngCore;
            let mut raw_seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut raw_seed);
            let auth = CertAuthority::from_seed(raw_seed);
            let seed_hex = hex::encode(raw_seed);
            zeroize_bytes(&mut raw_seed);
            let pub_hex = hex::encode(auth.public_key_bytes());
            if let Some(path) = out_seed {
                let mut file_bytes = format!("{seed_hex}\n").into_bytes();
                let write_res = write_secret_file_owner_only(&path, &file_bytes);
                zeroize_bytes(&mut file_bytes);
                zeroize_string(seed_hex);
                write_res?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "public_key_hex": pub_hex,
                            "seed_path": path,
                        }))?
                    );
                } else {
                    println!("public_key_hex={pub_hex} seed_saved={}", path.display());
                }
            } else if json {
                let rendered = serde_json::to_string_pretty(&serde_json::json!({
                    "public_key_hex": pub_hex,
                    "seed_hex": seed_hex,
                }))?;
                zeroize_string(seed_hex);
                println!("{rendered}");
                zeroize_string(rendered);
            } else {
                println!("public_key_hex={pub_hex}\nseed_hex={seed_hex}");
                zeroize_string(seed_hex);
            }
        }
        CertCmd::Issue {
            seed_file,
            holder_pubkey,
            subject,
            ttl_secs,
            isolation,
            arch,
            depth,
            budget,
            methods,
            scopes,
            out,
        } => {
            let auth = read_seed_authority(&seed_file)?;
            let holder = decode_hex_32(&holder_pubkey, "holder-pubkey")?;
            let default_methods = parse_net_methods_slice(&methods)?;
            let parsed_scopes = scopes
                .iter()
                .map(|s| {
                    if default_methods.is_empty() {
                        parse_scope_spec(s)
                    } else {
                        parse_scope_spec_with_methods(s, &default_methods)
                    }
                })
                .collect::<Result<Vec<_>>>()?;
            let now = unix_now_secs();
            let expires_at = now
                .checked_add(ttl_secs.max(1))
                .ok_or_else(|| anyhow::anyhow!("--ttl-secs overflow"))?;
            let arch_c = match arch {
                CliArchConstraint::Any => None,
                CliArchConstraint::X64 => Some(TargetArch::X64),
                CliArchConstraint::Arm64 => Some(TargetArch::Arm64),
            };
            let chain = auth.issue_root_with_budget(
                subject,
                holder,
                now,
                expires_at,
                isolation.into(),
                arch_c,
                depth,
                budget,
                parsed_scopes,
            )?;
            let cert_json = serde_json::to_string_pretty(&chain)?;
            write_secret_file_owner_only(&out, cert_json.as_bytes())?;
            println!("issued WardCert chain -> {}", out.display());
        }
        CertCmd::Delegate {
            seed_file,
            parent,
            holder_pubkey,
            subject,
            ttl_secs,
            isolation,
            arch,
            budget,
            methods,
            scopes,
            out,
        } => {
            let auth = read_seed_authority(&seed_file)?;
            let parent_chain = load_cert_chain_file(&parent)?;
            let holder = decode_hex_32(&holder_pubkey, "holder-pubkey")?;
            let default_methods = parse_net_methods_slice(&methods)?;
            let parsed_scopes = scopes
                .iter()
                .map(|s| {
                    if default_methods.is_empty() {
                        parse_scope_spec(s)
                    } else {
                        parse_scope_spec_with_methods(s, &default_methods)
                    }
                })
                .collect::<Result<Vec<_>>>()?;
            let now = unix_now_secs();
            let expires_at = now
                .checked_add(ttl_secs.max(1))
                .ok_or_else(|| anyhow::anyhow!("--ttl-secs overflow"))?;
            let arch_c = match arch {
                CliArchConstraint::Any => None,
                CliArchConstraint::X64 => Some(TargetArch::X64),
                CliArchConstraint::Arm64 => Some(TargetArch::Arm64),
            };
            let effective_budget =
                budget.or_else(|| parent_chain.nodes.last().and_then(|n| n.claim.budget_bytes));
            let child = auth.delegate_with_budget(
                &parent_chain,
                subject,
                holder,
                now,
                expires_at,
                isolation.into(),
                arch_c,
                effective_budget,
                parsed_scopes,
            )?;
            let cert_json = serde_json::to_string_pretty(&child)?;
            write_secret_file_owner_only(&out, cert_json.as_bytes())?;
            println!("delegated WardCert chain -> {}", out.display());
        }
        CertCmd::Verify {
            root_pubkey,
            cert,
            state_dir,
            crl_db,
            revocation_file,
            json,
        } => {
            let pk = decode_hex_32(&root_pubkey, "root-pubkey")?;
            let chain = load_cert_chain_file(&cert)?;
            let crl_path = match crl_db {
                Some(p) => {
                    let meta = std::fs::symlink_metadata(&p).with_context(|| {
                        format!(
                            "explicit --crl-db '{}' does not exist or cannot be inspected (fail-closed)",
                            p.display()
                        )
                    })?;
                    if is_symlink_or_reparse(&meta) {
                        bail!(
                            "refusing to open symlink or reparse point as --crl-db '{}'",
                            p.display()
                        );
                    }
                    if !meta.is_file() {
                        bail!("explicit --crl-db '{}' is not a regular file", p.display());
                    }
                    Some(p)
                }
                None => {
                    let default_db = state_dir.join("crl.redb");
                    match std::fs::symlink_metadata(&default_db) {
                        Ok(meta) => {
                            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                                bail!(
                                    "default CRL DB '{}' is a symlink, reparse point, or non-regular file",
                                    default_db.display()
                                );
                            }
                            Some(default_db)
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("inspecting default CRL DB '{}'", default_db.display())
                            });
                        }
                    }
                }
            };
            let crl = crl_path.map(|p| CrlStore::open(&p)).transpose()?;
            let rev = revocation_file
                .as_deref()
                .map(RevocationList::from_json_file)
                .transpose()?;
            let leaf = if rev.is_some() {
                verify_cert_chain_with_revocations(
                    &pk,
                    &chain,
                    crl.as_ref(),
                    rev.as_ref(),
                    unix_now_secs(),
                )?
            } else {
                verify_cert_chain(&pk, &chain, crl.as_ref(), unix_now_secs())?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(leaf)?);
            } else {
                println!(
                    "valid cert_id={} subject={} min_isolation={:?} scopes={}",
                    leaf.cert_id,
                    leaf.subject,
                    leaf.min_isolation,
                    leaf.scopes.len()
                );
            }
        }
        CertCmd::Revoke {
            state_dir,
            crl_db,
            revocation_file,
            cert_id,
            prefix,
            reason,
        } => {
            if cert_id.is_none() && prefix.is_none() {
                bail!("must specify at least one of --cert-id or --prefix");
            }
            let db_path = crl_db.unwrap_or_else(|| state_dir.join("crl.redb"));
            let crl = CrlStore::open(&db_path)?;
            let now = unix_now_secs();
            if let Some(id) = cert_id {
                crl.revoke(id, now, reason.clone())?;
                println!("revoked cert_id={id}");
            }
            if let Some(ref pref) = prefix {
                crl.revoke_prefix(pref, now, reason.clone())?;
                println!("revoked prefix={pref}");
            }
            if let Some(ref rf) = revocation_file {
                let mut rl = if rf.exists() {
                    RevocationList::from_json_file(rf)?
                } else {
                    RevocationList::default()
                };
                if let Some(id) = cert_id {
                    rl.add(id);
                }
                if let Some(ref pref) = prefix {
                    rl.add_prefix(pref.clone());
                }
                rl.save_json_file(rf)?;
            }
        }
    }
    Ok(())
}

fn handle_vault(cmd: VaultCmd) -> Result<()> {
    match cmd {
        VaultCmd::Set {
            state_dir,
            grant_id,
            host,
            path_prefix,
            header,
            value_prefix,
            secret,
            secret_env,
            value_file,
            unsafe_allow_cli_value,
        } => {
            if secret.is_some() && !unsafe_allow_cli_value {
                bail!(
                    "passing raw secrets on CLI arguments (--secret) leaks via process listings; use --value-file or --secret-env/--value-env, or explicitly pass --unsafe-allow-cli-value"
                );
            }
            let store = VaultStore::open(&state_dir.join("vault"))?;
            let grant = SecretGrant {
                grant_id: grant_id.clone(),
                host_pattern: host,
                path_prefix,
                header_name: header,
                value_prefix,
                methods: Vec::new(),
                expires_at_unix: None,
            };
            match (value_file, secret, secret_env) {
                (Some(vf), None, None) => {
                    store.store_secret_from_file(grant, &vf)?;
                }
                (None, Some(s), None) => {
                    let secret_buf = wardline_vault::SecretBytes::new(s.into_bytes());
                    store.store_secret(grant, secret_buf.as_bytes())?;
                }
                (None, None, Some(var)) => {
                    let val = std::env::var(&var)
                        .with_context(|| format!("reading secret from env var '{var}'"))?;
                    let secret_buf = wardline_vault::SecretBytes::new(val.into_bytes());
                    store.store_secret(grant, secret_buf.as_bytes())?;
                }
                (None, None, None) => {
                    bail!("must provide --value-file, --secret-env/--value-env, or --secret --unsafe-allow-cli-value")
                }
                _ => bail!(
                    "specify exactly one of --value-file, --secret-env/--value-env, or --secret"
                ),
            }
            println!("stored host-sealed ChaCha20Poly1305 vault grant '{grant_id}'");
        }
        VaultCmd::Rotate { state_dir, json } => {
            let store = VaultStore::open(&state_dir.join("vault"))?;
            let rotated = store.rotate_master_key()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "rotated_entries": rotated
                    }))?
                );
            } else {
                println!("rotated vault master key across {rotated} grant entries");
            }
        }
        VaultCmd::List { state_dir, json } => {
            let store = VaultStore::open(&state_dir.join("vault"))?;
            let grants = store.list_grants()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&grants)?);
            } else if grants.is_empty() {
                println!("no vault grants stored");
            } else {
                for g in grants {
                    println!(
                        "{}: {}{} (header={}, prefix='{}')",
                        g.grant_id, g.host_pattern, g.path_prefix, g.header_name, g.value_prefix
                    );
                }
            }
        }
        VaultCmd::Revoke {
            state_dir,
            grant_id,
            json,
        } => {
            let store = VaultStore::open(&state_dir.join("vault"))?;
            let revoked = store.revoke_secret(&grant_id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "grant_id": grant_id,
                        "revoked": revoked,
                    }))?
                );
            } else if revoked {
                println!("revoked vault grant '{grant_id}'");
            } else {
                println!("vault grant '{grant_id}' not found");
            }
        }
    }
    Ok(())
}

fn resolve_approval_store_path(state_dir: &Path, store: Option<PathBuf>) -> PathBuf {
    store.unwrap_or_else(|| state_dir.join("approvals.redb"))
}

fn handle_approve(cmd: ApproveCmd) -> Result<()> {
    let now = unix_now_secs();
    match cmd {
        ApproveCmd::List {
            state_dir,
            store,
            json,
        } => {
            let store = ApprovalStore::open(&resolve_approval_store_path(&state_dir, store))?;
            let items = store.list_pending(now)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("no pending approvals");
            } else {
                for t in items {
                    println!(
                        "{} scope={} expires={} reason={}",
                        t.ticket_id, t.scope_key, t.expires_at_unix, t.reason
                    );
                }
            }
        }
        ApproveCmd::Grant {
            state_dir,
            store,
            ticket,
            approver,
            ttl_secs,
        } => {
            let store = ApprovalStore::open(&resolve_approval_store_path(&state_dir, store))?;
            let updated = store.approve(ticket, approver, now, ttl_secs)?;
            println!(
                "approved ticket={} status={:?} digest={}",
                updated.ticket_id, updated.status, updated.action_digest_hex
            );
        }
        ApproveCmd::Deny {
            state_dir,
            store,
            ticket,
            approver,
        } => {
            let store = ApprovalStore::open(&resolve_approval_store_path(&state_dir, store))?;
            let updated = store.deny(ticket, approver, now)?;
            println!(
                "denied ticket={} status={:?}",
                updated.ticket_id, updated.status
            );
        }
        ApproveCmd::Sweep { state_dir, store } => {
            let store = ApprovalStore::open(&resolve_approval_store_path(&state_dir, store))?;
            let count = store.sweep_expired(now)?;
            println!("swept {count} expired approval tickets");
        }
        ApproveCmd::Watch {
            state_dir,
            store,
            interval_ms,
            max_polls,
            json,
        } => {
            let store = ApprovalStore::open(&resolve_approval_store_path(&state_dir, store))?;
            let mut polls = 0usize;
            loop {
                polls += 1;
                let items = store.list_pending(unix_now_secs())?;
                if json {
                    println!("{}", serde_json::to_string(&items)?);
                } else {
                    println!("[poll #{polls}] {} pending ticket(s)", items.len());
                    for t in &items {
                        println!(
                            "  {} scope={} reason={}",
                            t.ticket_id, t.scope_key, t.reason
                        );
                    }
                }
                if max_polls.is_some_and(|m| polls >= m) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(interval_ms.max(50)));
            }
        }
        ApproveCmd::Snapshot {
            state_dir,
            store,
            out,
        } => {
            let store = ApprovalStore::open(&resolve_approval_store_path(&state_dir, store))?;
            let count = store.save_snapshot_json(&out)?;
            println!("saved {count} approval tickets -> {}", out.display());
        }
    }
    Ok(())
}

fn handle_audit(cmd: AuditCmd) -> Result<()> {
    match cmd {
        AuditCmd::Keygen { out_seed, json } => {
            use rand::RngCore;
            let mut raw_seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut raw_seed);
            let auth = CertAuthority::from_seed(raw_seed);
            let seed_hex = hex::encode(raw_seed);
            zeroize_bytes(&mut raw_seed);
            let pub_hex = hex::encode(auth.public_key_bytes());
            if let Some(path) = out_seed {
                let mut file_bytes = format!("{seed_hex}\n").into_bytes();
                let write_res = write_secret_file_owner_only(&path, &file_bytes);
                zeroize_bytes(&mut file_bytes);
                zeroize_string(seed_hex);
                write_res?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "public_key_hex": pub_hex,
                            "seed_path": path,
                        }))?
                    );
                } else {
                    println!("public_key_hex={pub_hex} seed_saved={}", path.display());
                }
            } else if json {
                let rendered = serde_json::to_string_pretty(&serde_json::json!({
                    "public_key_hex": pub_hex,
                    "seed_hex": seed_hex,
                }))?;
                zeroize_string(seed_hex);
                println!("{rendered}");
                zeroize_string(rendered);
            } else {
                println!("public_key_hex={pub_hex}\nseed_hex={seed_hex}");
                zeroize_string(seed_hex);
            }
        }
        AuditCmd::Verify {
            log,
            seal_pubkey,
            checkpoint,
            checkpoint_pubkey,
            json,
        } => {
            let report = if let Some(ref cp_path) = checkpoint {
                let pk = checkpoint_pubkey
                    .as_deref()
                    .or(seal_pubkey.as_deref())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "--checkpoint requires --checkpoint-pubkey or --seal-pubkey"
                        )
                    })?;
                wardline_verify::verify_checkpoint_file(&log, cp_path, pk, seal_pubkey.as_deref())?
            } else if let Some(ref cp_pk) = checkpoint_pubkey {
                let (report, _verified_checkpoints) =
                    wardline_verify::verify_discovered_checkpoints(
                        &log,
                        cp_pk,
                        seal_pubkey.as_deref(),
                    )?;
                report
            } else {
                wardline_verify::verify_path_with_hex_key(&log, seal_pubkey.as_deref())?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "VALID: frames={} seals={} frozen={} head_hash={} merkle_root={}",
                    report.total_frames,
                    report.verified_seals,
                    report.frozen,
                    report.head_hash_hex,
                    report.merkle_root_hex
                );
            }
        }
        AuditCmd::Checkpoint {
            log,
            seal_key,
            seal_key_file,
            seal_key_env,
            out_dir,
            json,
        } => {
            let seed =
                load_seal_key_seed(seal_key, seal_key_file.as_deref(), seal_key_env.as_deref())?;
            let writer = WalWriter::new(&log, seed.as_ref().map(ZeroizingSeed::as_bytes), 1)?;
            let frame = writer.append(unix_now_ms(), AuditEvent::Checkpoint)?;
            let record_hash_hex = hex::encode(frame.record_hash);
            if let Some(sk) = seed {
                let cp = create_signed_checkpoint(&log, sk.as_bytes(), unix_now_ms())?;
                drop(sk);
                let cp_path = write_checkpoint_file(&log, &cp, out_dir.as_deref())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "seq": frame.seq,
                            "hash": record_hash_hex,
                            "merkle_root_hex": cp.merkle_root_hex,
                            "checkpoint_file": cp_path,
                            "signed": true,
                        }))?
                    );
                } else {
                    println!(
                        "checkpoint seq={} hash={} merkle_root={} file={}",
                        frame.seq,
                        record_hash_hex,
                        cp.merkle_root_hex,
                        cp_path.display()
                    );
                }
            } else if json {
                let frames = read_log_frames(&log)?;
                let merkle_root_hex = hex::encode(MerkleTree::from_frames(&frames).root());
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "seq": frame.seq,
                        "hash": record_hash_hex,
                        "merkle_root_hex": merkle_root_hex,
                        "checkpoint_file": serde_json::Value::Null,
                        "signed": false,
                    }))?
                );
            } else {
                println!("checkpoint seq={} hash={}", frame.seq, record_hash_hex);
            }
        }
        AuditCmd::Inspect { log, json } => {
            let frames = read_log_frames(&log)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&frames)?);
            } else if frames.is_empty() {
                println!("audit log '{}' has 0 frames", log.display());
            } else {
                for f in frames {
                    println!(
                        "seq={} ts={}ms arch={:?} event={:?} hash={}",
                        f.seq,
                        f.timestamp_unix_ms,
                        f.arch,
                        f.event,
                        hex::encode(f.record_hash)
                    );
                }
            }
        }
        AuditCmd::Events {
            log,
            session_id,
            action,
            decision,
            rule,
            cert,
            since,
            until,
            limit,
            json,
        } => {
            let now = unix_now_ms();
            let since_ms = since
                .as_deref()
                .map(|s| parse_time_spec_ms(s, now))
                .transpose()?;
            let until_ms = until
                .as_deref()
                .map(|s| parse_time_spec_ms(s, now))
                .transpose()?;
            let frames = query_events(
                &log,
                &EventFilter {
                    session_id,
                    action,
                    decision,
                    rule_id: rule,
                    cert_id: cert,
                    since_ms,
                    until_ms,
                    limit,
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&frames)?);
            } else {
                for f in frames {
                    println!(
                        "seq={} ts={}ms event={:?}",
                        f.seq, f.timestamp_unix_ms, f.event
                    );
                }
            }
        }
        AuditCmd::Stats { log, json } => {
            let stats = compute_stats(&log)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                println!(
                    "Audit Stats path={} frames={} bytes={} frozen={} merkle_root={}",
                    stats.path,
                    stats.total_frames,
                    stats.file_size_bytes,
                    stats.frozen,
                    stats.merkle_root_hex
                );
            }
        }
        AuditCmd::Export {
            log,
            format,
            out,
            action,
            decision,
            session_id,
            rule,
            cert,
            since,
            until,
            limit,
        } => {
            let fmt = match format.trim().to_ascii_lowercase().as_str() {
                "json" => ExportFormat::Json,
                "jsonl" => ExportFormat::Jsonl,
                "csv" => ExportFormat::Csv,
                "cef" => ExportFormat::Cef,
                "ocsf" => ExportFormat::Ocsf,
                "otlp" => ExportFormat::Otlp,
                "syslog" => ExportFormat::Syslog,
                other => bail!(
                    "unsupported export format '{other}'; expected json, jsonl, csv, cef, ocsf, otlp, or syslog"
                ),
            };
            let now = unix_now_ms();
            let since_ms = since
                .as_deref()
                .map(|s| parse_time_spec_ms(s, now))
                .transpose()?;
            let until_ms = until
                .as_deref()
                .map(|s| parse_time_spec_ms(s, now))
                .transpose()?;
            let filter = EventFilter {
                session_id,
                action,
                decision,
                rule_id: rule,
                cert_id: cert,
                since_ms,
                until_ms,
                limit,
            };
            let rendered = export_events_filtered(&log, fmt, &filter)?;
            if let Some(p) = out {
                write_secret_file_owner_only(&p, rendered.as_bytes())?;
                println!("exported audit log -> {}", p.display());
            } else {
                print!("{rendered}");
            }
        }
        AuditCmd::Proof { log, index, json } => {
            let proof = wardline_verify::prove_and_verify_leaf(&log, index)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&proof)?);
            } else {
                println!(
                    "MERKLE PROOF VALID leaf={} tree_size={} steps={}",
                    proof.leaf_index,
                    proof.tree_size,
                    proof.steps.len()
                );
            }
        }
        AuditCmd::Tail {
            log,
            lines,
            follow,
            max_polls,
            interval_ms,
            since_ms,
            until_ms,
            since,
            until,
            seal_pubkey,
            session,
            action,
            decision,
            raw,
            no_color,
        } => {
            let now = unix_now_ms();
            let parsed_since = since
                .as_deref()
                .map(|s| parse_time_spec_ms(s, now))
                .transpose()?;
            let parsed_until = until
                .as_deref()
                .map(|s| parse_time_spec_ms(s, now))
                .transpose()?;
            let seal_pk = seal_pubkey
                .as_deref()
                .map(|h| decode_hex_32(h, "seal-pubkey"))
                .transpose()?;
            let opts = TailOptions {
                lines,
                follow,
                interval_ms,
                max_polls,
                since_ms: since_ms.or(parsed_since),
                until_ms: until_ms.or(parsed_until),
                sessions: session,
                actions: action,
                decisions: decision,
                raw,
                color: !no_color,
                seal_pubkey: seal_pk,
            };
            let mut stdout = std::io::stdout().lock();
            let _summary = tail_audit_log(&log, &opts, &mut stdout)?;
        }
        AuditCmd::Bundle { action } => match action {
            AuditBundleCmd::Create(args) => {
                let args = *args;
                let seed = load_signing_seed(
                    args.signing_key_hex,
                    args.signing_key_file.as_deref(),
                    args.signing_key_env.as_deref(),
                )?;
                let bundle = wardline_verify::create_signed_incident_bundle(
                    &args.log,
                    seed.as_bytes(),
                    args.policy.as_deref(),
                    args.seal_pubkey_hex.as_deref(),
                    unix_now_ms(),
                )?;
                drop(seed);
                wardline_verify::write_signed_incident_bundle(&args.out, &bundle)?;
                if args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "bundle_path": args.out,
                            "format_version": bundle.payload.format_version,
                            "total_frames": bundle.payload.total_frames,
                            "incident_proofs": bundle.payload.incident_proofs.len(),
                            "merkle_root_hex": bundle.payload.merkle_root_hex,
                            "head_hash_hex": bundle.payload.head_hash_hex,
                            "policy_digest_blake3_hex": bundle.payload.policy_digest_blake3_hex,
                            "signer_pubkey_hex": bundle.signer_pubkey_hex,
                        }))?
                    );
                } else {
                    println!(
                        "wrote signed incident bundle -> {} (frames={}, proofs={}, signer_pubkey={})",
                        args.out.display(),
                        bundle.payload.total_frames,
                        bundle.payload.incident_proofs.len(),
                        bundle.signer_pubkey_hex
                    );
                }
            }
            AuditBundleCmd::Verify {
                bundle,
                pubkey_hex,
                allow_unpinned_signer,
                json,
            } => {
                let verify_res = if pubkey_hex.is_none() && !allow_unpinned_signer {
                    Err(anyhow::anyhow!(
                        "refusing to verify unpinned self-signed bundle without --pubkey-hex (pass --allow-unpinned-signer to override)"
                    ))
                } else {
                    wardline_verify::read_signed_incident_bundle(&bundle).and_then(|loaded| {
                        wardline_verify::verify_signed_incident_bundle(
                            &loaded,
                            pubkey_hex.as_deref(),
                        )
                    })
                };
                match verify_res {
                    Ok(report) => {
                        if !report.signer_pinned {
                            eprintln!(
                                "WARNING: verified unpinned self-signed incident bundle (signer_pubkey={}); authenticity against a trusted operator key was NOT checked (--allow-unpinned-signer)",
                                report.signer_pubkey_hex
                            );
                        }
                        if json {
                            println!("{}", serde_json::to_string_pretty(&report)?);
                        } else {
                            println!(
                                "VALID BUNDLE: frames={} proofs={} frozen={} head_hash={} merkle_root={} signer={} signer_pinned={}",
                                report.total_frames,
                                report.incident_proofs_verified,
                                report.frozen,
                                report.head_hash_hex,
                                report.merkle_root_hex,
                                report.signer_pubkey_hex,
                                report.signer_pinned
                            );
                        }
                    }
                    Err(err) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "valid": false,
                                    "error": format!("{err:#}"),
                                }))?
                            );
                            flush_stdio();
                            std::process::exit(EXIT_RUNTIME_ERROR);
                        }
                        return Err(err);
                    }
                }
            }
        },
    }
    Ok(())
}

fn handle_scan(
    path: PathBuf,
    max_files: usize,
    max_file_bytes: usize,
    json: bool,
    fail_on_findings: bool,
) -> Result<()> {
    let report = wardline_vault::scan_workspace_dir(&path, max_files, max_file_bytes)
        .with_context(|| format!("scanning workspace '{}'", path.display()))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Wardline Secret Scan: root={} files_scanned={} files_skipped={} findings={}",
            path.display(),
            report.files_scanned,
            report.files_skipped,
            report.findings.len()
        );
        for item in &report.findings {
            println!(
                "  {}:{} [{}] {}",
                item.rel_path, item.finding.line, item.finding.kind, item.finding.redacted_preview
            );
        }
    }
    if fail_on_findings && !report.findings.is_empty() {
        flush_stdio();
        std::process::exit(EXIT_DENIED);
    }
    Ok(())
}

fn handle_subagent(cmd: SubagentCmd) -> Result<()> {
    match cmd {
        SubagentCmd::Spawn {
            label,
            parent,
            max_actions,
            phase,
            isolated_escrow,
            pipe,
            cert_file,
            holder_key_file,
            json,
        } => {
            if label.trim().is_empty() {
                bail!("--label cannot be empty");
            }
            let initial_phase = phase.as_deref().map(parse_cli_session_phase).transpose()?;
            let cert_chain = load_cert_optional(cert_file.as_deref())?;
            let base_req = GuardRequest::SubagentSpawn {
                label,
                parent_agent_id: parent,
                max_actions,
                initial_phase,
                isolated_escrow,
                cert_chain: cert_chain.clone(),
            };
            let req = maybe_wrap_authenticated_request(
                base_req,
                cert_chain.as_ref(),
                holder_key_file.as_deref(),
            )?;
            let resp = send_pipe_request(&pipe, &req)?;
            print_guard_response(resp, json)?;
        }
        SubagentCmd::List {
            pipe,
            cert_file,
            holder_key_file,
            json,
        } => {
            let cert_chain = load_cert_optional(cert_file.as_deref())?;
            let base_req = GuardRequest::SubagentList {
                cert_chain: cert_chain.clone(),
            };
            let req = maybe_wrap_authenticated_request(
                base_req,
                cert_chain.as_ref(),
                holder_key_file.as_deref(),
            )?;
            let resp = send_pipe_request(&pipe, &req)?;
            print_guard_response(resp, json)?;
        }
        SubagentCmd::Revoke {
            agent_id,
            reason,
            pipe,
            cert_file,
            holder_key_file,
            json,
        } => {
            if agent_id.trim().is_empty() {
                bail!("--agent-id cannot be empty");
            }
            let cert_chain = load_cert_optional(cert_file.as_deref())?;
            let base_req = GuardRequest::SubagentRevoke {
                agent_id,
                reason,
                cert_chain: cert_chain.clone(),
            };
            let req = maybe_wrap_authenticated_request(
                base_req,
                cert_chain.as_ref(),
                holder_key_file.as_deref(),
            )?;
            let resp = send_pipe_request(&pipe, &req)?;
            print_guard_response(resp, json)?;
        }
    }
    Ok(())
}

fn handle_session(cmd: SessionCmd) -> Result<()> {
    match cmd {
        SessionCmd::Advance {
            pipe,
            cert,
            holder_key,
            phase,
            json,
        } => {
            let target_phase = match phase.trim().to_ascii_lowercase().as_str() {
                "setup" => SessionPhase::Setup,
                "run" => SessionPhase::Run,
                other => bail!("invalid session phase '{other}'; expected 'setup' or 'run'"),
            };
            let cert_chain = load_cert_optional(cert.as_deref())?;
            let base_req = GuardRequest::SessionAdvancePhase {
                target_phase,
                cert_chain: cert_chain.clone(),
            };
            let req = maybe_wrap_authenticated_request(
                base_req,
                cert_chain.as_ref(),
                holder_key.as_deref(),
            )?;
            let resp = send_pipe_request(&pipe, &req)?;
            print_guard_response(resp, json)?;
        }
    }
    Ok(())
}

fn handle_escrow(cmd: EscrowCmd) -> Result<()> {
    match cmd {
        EscrowCmd::Begin {
            pipe,
            label,
            cert,
            holder_key,
            json,
        } => {
            let cert_chain = load_cert_optional(cert.as_deref())?;
            let base_req = GuardRequest::EscrowBegin {
                label,
                cert_chain: cert_chain.clone(),
            };
            let req = maybe_wrap_authenticated_request(
                base_req,
                cert_chain.as_ref(),
                holder_key.as_deref(),
            )?;
            let resp = send_pipe_request(&pipe, &req)?;
            print_guard_response(resp, json)?;
        }
        EscrowCmd::Status { pipe, json } => {
            let resp = send_pipe_request(&pipe, &GuardRequest::EscrowStatus)?;
            print_guard_response(resp, json)?;
        }
        EscrowCmd::Commit {
            pipe,
            ticket,
            cert,
            holder_key,
            json,
        } => {
            let cert_chain = load_cert_optional(cert.as_deref())?;
            let base_req = GuardRequest::EscrowCommit {
                approval_ticket_id: ticket,
                cert_chain: cert_chain.clone(),
            };
            let req = maybe_wrap_authenticated_request(
                base_req,
                cert_chain.as_ref(),
                holder_key.as_deref(),
            )?;
            let resp = send_pipe_request(&pipe, &req)?;
            print_guard_response(resp, json)?;
        }
        EscrowCmd::Rollback {
            pipe,
            cert,
            holder_key,
            json,
        } => {
            let cert_chain = load_cert_optional(cert.as_deref())?;
            let base_req = GuardRequest::EscrowRollback {
                cert_chain: cert_chain.clone(),
            };
            let req = maybe_wrap_authenticated_request(
                base_req,
                cert_chain.as_ref(),
                holder_key.as_deref(),
            )?;
            let resp = send_pipe_request(&pipe, &req)?;
            print_guard_response(resp, json)?;
        }
    }
    Ok(())
}

fn run_tool_exit_code(payload: &serde_json::Value) -> Option<i32> {
    let exit_code = payload.get("exit_code").and_then(|v| v.as_u64())?;
    let timed_out = payload
        .get("timed_out")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let oom_killed = payload
        .get("oom_killed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let status_ok = match payload.get("status") {
        Some(v) => serde_json::from_value::<EngineStatus>(v.clone())
            .map(|s| s == EngineStatus::Ok)
            .unwrap_or_else(|_| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("ok"))),
        None => true,
    };

    let clamp_nonzero = |code: u64| -> i32 { code.clamp(1, 255) as i32 };

    if timed_out {
        return Some(124);
    }
    if oom_killed {
        return Some(137);
    }
    if !status_ok {
        return Some(if exit_code != 0 {
            clamp_nonzero(exit_code)
        } else {
            EXIT_RUNTIME_ERROR
        });
    }
    if exit_code != 0 {
        return Some(clamp_nonzero(exit_code));
    }
    Some(EXIT_OK)
}

fn mcp_tool_error_exit_code(resp_val: &serde_json::Value) -> i32 {
    let classify_kind = |kind: &str| -> Option<i32> {
        match kind.trim().to_ascii_lowercase().as_str() {
            "approval_required" => Some(EXIT_APPROVAL_REQUIRED),
            "denied" => Some(EXIT_DENIED),
            "runtime_error" | "error" => Some(EXIT_RUNTIME_ERROR),
            _ => None,
        }
    };
    if let Some(kind) = resp_val
        .pointer("/result/error_kind")
        .and_then(|v| v.as_str())
        .and_then(classify_kind)
    {
        return kind;
    }
    if let Some(text) = resp_val
        .pointer("/result/content/0/text")
        .and_then(|v| v.as_str())
    {
        if let Ok(inner) = serde_json::from_str::<serde_json::Value>(text) {
            if let Some(kind) = inner
                .get("error_kind")
                .and_then(|v| v.as_str())
                .and_then(classify_kind)
            {
                return kind;
            }
            if let Some(status) = inner
                .get("status")
                .and_then(|v| v.as_str())
                .and_then(classify_kind)
            {
                return status;
            }
        }
        let trimmed = text.trim_start();
        if trimmed.starts_with("DENIED:") {
            return EXIT_DENIED;
        }
        if trimmed.contains("approval_required") {
            return EXIT_APPROVAL_REQUIRED;
        }
    }
    EXIT_RUNTIME_ERROR
}

fn print_guard_response(resp: GuardResponse, json_out: bool) -> Result<()> {
    match resp {
        GuardResponse::Ok { payload } => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if let Some(code) = payload.get("exit_code").and_then(|v| v.as_u64()) {
                let stdout = payload
                    .get("stdout_utf8_lossy")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let stderr = payload
                    .get("stderr_utf8_lossy")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let peak = payload
                    .get("peak_memory_bytes")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let stdout_truncated = payload
                    .get("stdout_truncated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let stderr_truncated = payload
                    .get("stderr_truncated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                println!("exit_code={code} peak_memory_bytes={peak}");
                if !stdout.is_empty() {
                    print!("{stdout}");
                }
                if !stderr.is_empty() {
                    eprint!("{stderr}");
                }
                if stdout_truncated || stderr_truncated {
                    eprintln!(
                        "warning: output truncated (stdout_truncated={stdout_truncated}, stderr_truncated={stderr_truncated})"
                    );
                }
            } else if let Some(status) = payload.get("status_code").and_then(|v| v.as_u64()) {
                let bytes = payload
                    .get("bytes_received")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let body = payload
                    .get("body_utf8_lossy")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                println!("status={status} bytes={bytes}");
                if !body.is_empty() {
                    println!("{body}");
                }
            } else {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            }
            if let Some(code) = run_tool_exit_code(&payload) {
                if code != EXIT_OK {
                    flush_stdio();
                    std::process::exit(code);
                }
            }
            Ok(())
        }
        GuardResponse::ApprovalRequired {
            ticket_id,
            action_digest_hex,
            scope_key,
            reason,
        } => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&GuardResponse::ApprovalRequired {
                        ticket_id,
                        action_digest_hex: action_digest_hex.clone(),
                        scope_key: scope_key.clone(),
                        reason: reason.clone(),
                    })?
                );
            } else {
                eprintln!(
                    "approval required: ticket_id={ticket_id} scope={scope_key} digest={action_digest_hex} reason={reason}"
                );
            }
            flush_stdio();
            std::process::exit(EXIT_APPROVAL_REQUIRED);
        }
        GuardResponse::Denied {
            reason,
            remediation,
        } => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&GuardResponse::Denied {
                        reason: reason.clone(),
                        remediation: remediation.clone(),
                    })?
                );
            } else {
                eprintln!("DENIED: {reason}");
                if let Some(hint) = remediation {
                    eprintln!("Remediation: {hint}");
                }
            }
            flush_stdio();
            std::process::exit(EXIT_DENIED);
        }
        GuardResponse::Error { code, message } => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&GuardResponse::Error {
                        code: code.clone(),
                        message: message.clone(),
                    })?
                );
            } else {
                eprintln!("ERROR ({code}): {message}");
            }
            flush_stdio();
            std::process::exit(EXIT_RUNTIME_ERROR);
        }
    }
}

fn handle_check_net(
    policy: PathBuf,
    method: CliMethod,
    grant: Option<String>,
    json_out: bool,
    url: String,
) -> Result<()> {
    let raw = read_utf8_file_bounded(&policy, "policy", MAX_POLICY_FILE_BYTES)?;
    let compiled = CompiledPolicy::from_toml_str(&raw)?;
    let net_method: NetMethod = method.into();
    let explained = evaluate_action_explained(
        &compiled,
        &ActionRequest::NetworkRequest {
            method: net_method,
            url: url.clone(),
            grant_id: grant.clone(),
        },
        None,
    );
    let alias = wardline_core::capability::parse_canonical_destination(&url)
        .ok()
        .and_then(|(scheme, host, port, path)| {
            compiled
                .matching_destination_rule(
                    net_method,
                    &scheme,
                    &host,
                    port,
                    &path,
                    grant.as_deref(),
                )
                .and_then(|r| r.alias.clone())
        });
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "url": url,
                "matched_alias": alias,
                "explanation": explained,
            }))?
        );
    } else {
        println!(
            "decision={:?} rule={} alias={:?}",
            explained.decision, explained.matched_rule, alias
        );
        if let Some(ref hint) = explained.remediation {
            println!("Remediation: {hint}");
        }
    }
    match explained.decision {
        Decision::Allow => {}
        Decision::RequireApproval { .. } => {
            flush_stdio();
            std::process::exit(EXIT_APPROVAL_REQUIRED);
        }
        Decision::Deny { .. } => {
            flush_stdio();
            std::process::exit(EXIT_DENIED);
        }
    }
    Ok(())
}

fn handle_panic(
    log: PathBuf,
    reason: String,
    seal_key: Option<String>,
    seal_key_file: Option<PathBuf>,
    seal_key_env: Option<String>,
    json_out: bool,
) -> Result<()> {
    let seed = load_seal_key_seed(seal_key, seal_key_file.as_deref(), seal_key_env.as_deref())?;
    let writer = WalWriter::new(&log, seed.as_ref().map(ZeroizingSeed::as_bytes), 1)?;
    drop(seed);
    let frame = trigger_panic_freeze(&writer, unix_now_ms(), &reason)?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "frozen": true,
                "seq": frame.seq,
                "log": log,
                "tainted_marker": wardline_log::tainted_marker_path(&log),
                "reason": reason,
            }))?
        );
    } else {
        println!(
            "PANIC FREEZE ARMED: seq={} log={} reason={}",
            frame.seq,
            log.display(),
            reason
        );
    }
    Ok(())
}

fn handle_image(cmd: ImageCmd) -> Result<()> {
    match cmd {
        ImageCmd::Sign {
            dir,
            arch,
            kernel,
            rootfs,
            snapshot,
            seed_file,
            json,
        } => {
            let seed = ZeroizingSeed::new(read_seed_bytes(&seed_file)?);
            let manifest = sign_golden_image_dir(
                &dir,
                &arch,
                &kernel,
                &rootfs,
                snapshot.as_deref(),
                unix_now_secs(),
                seed.as_bytes(),
            )?;
            drop(seed);
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "signed golden image '{}' arch={} kernel_sha256={}",
                    dir.display(),
                    manifest.arch,
                    manifest.kernel_sha256
                );
            }
        }
        ImageCmd::Verify { dir, pubkey, json } => {
            let pk = decode_hex_32(&pubkey, "pubkey")?;
            let manifest = verify_golden_image_dir(&dir, &pk)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                println!(
                    "VERIFIED golden image '{}' arch={} build_epoch={}",
                    dir.display(),
                    manifest.arch,
                    manifest.build_epoch
                );
            }
        }
    }
    Ok(())
}

fn handle_mcp(
    action: Option<McpSubcommand>,
    pipe: String,
    cert: Option<PathBuf>,
    holder_key: Option<PathBuf>,
    learn: bool,
    policy: Option<PathBuf>,
    learn_out: Option<PathBuf>,
) -> Result<()> {
    let run_native_serve = |p: String,
                            cert_path: Option<PathBuf>,
                            holder_key_path: Option<PathBuf>,
                            lrn: bool,
                            pol: Option<PathBuf>,
                            out: Option<PathBuf>|
     -> Result<()> {
        let (operator_cert, holder_seed) =
            load_operator_cert_and_seed(cert_path.as_deref(), holder_key_path.as_deref())?;
        let transport = NamedPipeTransport::new(p);
        let mut server = if lrn {
            McpServer::with_learn(transport)
        } else {
            McpServer::new(transport)
        };
        if let Some(chain) = operator_cert {
            server = server.with_operator_cert(chain, holder_seed);
        }
        let stdin = std::io::stdin().lock();
        let stdout = std::io::stdout().lock();
        server.run_stdio_loop(stdin, stdout)?;
        if lrn {
            let base = match pol {
                Some(ref pp) => Some(
                    CompiledPolicy::from_toml_str(&read_utf8_file_bounded(
                        pp,
                        "policy",
                        MAX_POLICY_FILE_BYTES,
                    )?)?
                    .manifest,
                ),
                None => None,
            };
            if let Some(diff) = server.render_learn_diff_toml(base.as_ref()) {
                if let Some(op) = out {
                    write_secret_file_owner_only(&op, diff.as_bytes())?;
                } else {
                    eprintln!("{diff}");
                }
            }
        }
        Ok(())
    };

    match action {
        None => run_native_serve(pipe, cert, holder_key, learn, policy, learn_out),
        Some(McpSubcommand::Serve {
            pipe,
            cert,
            holder_key,
            learn,
            policy,
            learn_out,
        }) => run_native_serve(pipe, cert, holder_key, learn, policy, learn_out),
        Some(McpSubcommand::ServeHttp(args)) => handle_mcp_serve_http(*args),
        Some(McpSubcommand::Wrap {
            name,
            policy,
            isolation,
            working_dir,
            allow_tool,
            unsafe_no_isolation,
            allow_unisolated_fallback,
            allow_workspace_control_files,
            learn,
            learn_out,
            command,
        }) => {
            if matches!(isolation, Some(CliIsolation::Unisolated)) && !unsafe_no_isolation {
                bail!("--isolation unisolated is forbidden unless --unsafe-no-isolation is explicitly set");
            }
            let policy_raw = read_utf8_file_bounded(&policy, "policy", MAX_POLICY_FILE_BYTES)?;
            let compiled = CompiledPolicy::from_toml_str(&policy_raw)?;
            if !allow_workspace_control_files {
                enforce_control_file_firewall(
                    &ControlFileChecks {
                        learn_out: if learn { learn_out.as_deref() } else { None },
                        ..ControlFileChecks::for_policy(&policy)
                    },
                    Some(Path::new(&working_dir)),
                    &compiled,
                )?;
            }
            let base_manifest = compiled.manifest.clone();
            let policy_iso = compiled.manifest.execution.isolation;
            let iso: IsolationLevel = match isolation {
                Some(cli_iso) => {
                    let requested: IsolationLevel = cli_iso.into();
                    if requested < policy_iso {
                        bail!(
                            "refusing to downgrade isolation from policy requirement {policy_iso:?} to {requested:?}"
                        );
                    }
                    requested
                }
                None => policy_iso,
            };
            if iso == IsolationLevel::Unisolated && !unsafe_no_isolation {
                bail!(
                    "unisolated MCP wrap execution is forbidden unless --unsafe-no-isolation is explicitly set"
                );
            }
            let (exe, cmd_args) = command
                .split_first()
                .ok_or_else(|| anyhow::anyhow!("missing wrapped command"))?;
            let cfg = WrapConfig {
                server_name: name,
                command: exe.clone(),
                args: cmd_args.to_vec(),
                working_dir,
                isolation: iso,
                allowed_tools: allow_tool.into_iter().collect::<BTreeSet<_>>(),
                fail_closed_sandbox: iso != IsolationLevel::Unisolated,
                allow_unisolated_fallback,
            };
            let mut proxy =
                WrappedMcpProxy::new(cfg, compiled, learn).map_err(|e| anyhow::anyhow!(e))?;
            let stdin = std::io::stdin().lock();
            let stdout = std::io::stdout().lock();
            proxy.run_stdio_proxy(stdin, stdout)?;
            if let Some(rec) = proxy.learn.as_ref() {
                let diff = rec.render_toml_diff(Some(&base_manifest));
                if let Some(op) = learn_out {
                    write_secret_file_owner_only(&op, diff.as_bytes())?;
                } else {
                    eprintln!("{diff}");
                }
            }
            Ok(())
        }
        Some(McpSubcommand::Call {
            pipe,
            cert,
            holder_key,
            tool,
            args_json,
            json,
        }) => {
            let (operator_cert, holder_seed) =
                load_operator_cert_and_seed(cert.as_deref(), holder_key.as_deref())?;
            let args_val: serde_json::Value =
                serde_json::from_str(&args_json).context("parsing --args JSON")?;
            let rpc_req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": tool,
                    "arguments": args_val,
                }
            });
            let mut input = serde_json::to_string(&rpc_req)?;
            input.push('\n');
            let mut server = McpServer::new(NamedPipeTransport::new(pipe));
            if let Some(chain) = operator_cert {
                server = server.with_operator_cert(chain, holder_seed);
            }
            let mut out_buf: Vec<u8> = Vec::new();
            server.run_stdio_loop(std::io::Cursor::new(input.into_bytes()), &mut out_buf)?;
            let out_str =
                String::from_utf8(out_buf).context("decoding MCP JSON-RPC response as UTF-8")?;
            let resp_val: serde_json::Value =
                serde_json::from_str(out_str.trim()).context("parsing MCP JSON-RPC response")?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp_val)?);
            } else if let Some(err) = resp_val.get("error") {
                eprintln!("MCP ERROR: {}", serde_json::to_string_pretty(err)?);
            } else if let Some(text) = resp_val
                .pointer("/result/content/0/text")
                .and_then(|v| v.as_str())
            {
                println!("{text}");
            } else {
                println!("{}", serde_json::to_string_pretty(&resp_val)?);
            }
            if resp_val.get("error").is_some() {
                flush_stdio();
                std::process::exit(EXIT_RUNTIME_ERROR);
            }
            let is_error = resp_val
                .pointer("/result/isError")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if is_error {
                flush_stdio();
                std::process::exit(mcp_tool_error_exit_code(&resp_val));
            }
            Ok(())
        }
        Some(McpSubcommand::Servers { action }) => match action {
            McpServersAction::Register {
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
                let entry = McpServerEntry {
                    name,
                    command: exe.clone(),
                    args: cmd_args.to_vec(),
                    allowed_tools: allow_tool,
                    policy_path: policy,
                    sandbox_tier: isolation.into(),
                    registered_at_unix_secs: unix_now_secs(),
                };
                reg.register(entry).map_err(|e| anyhow::anyhow!(e))?;
                reg.save(&registry).map_err(|e| anyhow::anyhow!(e))?;
                println!("{}", serde_json::to_string_pretty(&reg)?);
                Ok(())
            }
            McpServersAction::List { registry } => {
                let reg = McpRegistry::load(&registry).map_err(|e| anyhow::anyhow!(e))?;
                println!("{}", serde_json::to_string_pretty(&reg)?);
                Ok(())
            }
            McpServersAction::Check {
                name,
                registry,
                policy,
            } => {
                let reg = McpRegistry::load(&registry).map_err(|e| anyhow::anyhow!(e))?;
                let compiled =
                    match policy {
                        Some(ref p) => Some(CompiledPolicy::from_toml_str(
                            &read_utf8_file_bounded(p, "policy", MAX_POLICY_FILE_BYTES)?,
                        )?),
                        None => None,
                    };
                let mut reports = Vec::new();
                for entry in reg.list() {
                    if name.as_ref().is_some_and(|n| n != &entry.name) {
                        continue;
                    }
                    reports.push(check_server_entry(entry, compiled.as_ref()));
                }
                if reports.is_empty() {
                    if let Some(ref target_name) = name {
                        bail!(
                            "MCP server '{target_name}' not found in registry '{}'",
                            registry.display()
                        );
                    }
                    bail!("no MCP servers registered in '{}'", registry.display());
                }
                let ok = reports.iter().all(|r| r.ok);
                println!("{}", serde_json::to_string_pretty(&reports)?);
                if !ok {
                    flush_stdio();
                    std::process::exit(EXIT_DENIED);
                }
                Ok(())
            }
        },
        Some(McpSubcommand::Pins { action }) => match action {
            McpPinsAction::List { file, server, json } => {
                let store = ToolPinStore::load(&file, false).map_err(anyhow::Error::msg)?;
                let pins: Vec<_> = store
                    .list_pins()
                    .into_iter()
                    .filter(|p| server.as_ref().is_none_or(|s| s == &p.server_name))
                    .collect();
                if json {
                    println!("{}", serde_json::to_string_pretty(&pins)?);
                } else if pins.is_empty() {
                    println!("no MCP tool pins in '{}'", file.display());
                } else {
                    for p in &pins {
                        println!(
                            "{}::{} blake3={} first_seen={}",
                            p.server_name, p.tool_name, p.digest_blake3, p.first_seen_unix_s
                        );
                    }
                }
                Ok(())
            }
            McpPinsAction::Clear { file, server, json } => {
                let mut store = ToolPinStore::load(&file, false).map_err(anyhow::Error::msg)?;
                let removed = match server {
                    Some(ref srv) => store.remove_server_pins(srv),
                    None => store.clear(),
                };
                if removed > 0 || file.exists() {
                    store.save().map_err(anyhow::Error::msg)?;
                }
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "file": file.display().to_string(),
                            "removed": removed,
                            "remaining": store.list_pins().len(),
                        }))?
                    );
                } else {
                    println!(
                        "cleared {} MCP tool pin(s) from '{}' ({} remaining)",
                        removed,
                        file.display(),
                        store.list_pins().len()
                    );
                }
                Ok(())
            }
        },
        Some(McpSubcommand::Gateway(args)) => handle_mcp_gateway(*args),
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
struct GatewayUpstreamSpec {
    name: String,
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    working_dir: Option<String>,
    #[serde(default)]
    trusted: bool,
    #[serde(default)]
    allowed_tools: Vec<String>,
    #[serde(default)]
    allow_when_tainted: bool,
}

#[derive(Debug, Clone, serde::Deserialize)]
struct GatewayConfigFile {
    #[serde(default)]
    servers: Vec<GatewayUpstreamSpec>,
}

fn parse_gateway_server_spec(raw: &str) -> Result<GatewayUpstreamSpec> {
    let (name_raw, cmd_raw) = raw
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("invalid --server '{raw}'; expected <name>=<command>"))?;
    let name = name_raw.trim();
    if name.is_empty() {
        bail!("invalid --server '{raw}': server name cannot be empty");
    }
    let parts = split_quoted_argv(cmd_raw)
        .with_context(|| format!("parsing command in --server '{raw}'"))?;
    let (command, args) = parts
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("invalid --server '{raw}': command cannot be empty"))?;
    if command.trim().is_empty() {
        bail!("invalid --server '{raw}': command cannot be empty");
    }
    Ok(GatewayUpstreamSpec {
        name: name.to_string(),
        command: command.clone(),
        args: args.to_vec(),
        working_dir: None,
        trusted: false,
        allowed_tools: Vec::new(),
        allow_when_tainted: false,
    })
}

#[cfg(windows)]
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

fn fixed_system_path_dirs_cli() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        vec![PathBuf::from(sys_root).join("System32")]
    }
    #[cfg(not(windows))]
    {
        let mut dirs = vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
        if cfg!(target_os = "macos") {
            dirs.push(PathBuf::from("/opt/homebrew/bin"));
        }
        dirs
    }
}

fn is_trusted_system_exec_path_cli(candidate: &str) -> bool {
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
    #[cfg(not(windows))]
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
        let canon = if pb.exists() {
            normalize_host_lexical_path(&clean_canonical_cli(&pb).to_string_lossy()).ok()
        } else {
            None
        };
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

fn resolve_gateway_executable(
    raw: &str,
    working_dir: &Path,
) -> Result<(Option<(PathBuf, bool)>, PathBuf)> {
    validate_safe_host_path(raw)
        .map_err(|e| anyhow::anyhow!("invalid gateway executable path '{raw}': {e}"))?;
    let p = Path::new(raw);
    if p.is_absolute() {
        if p.is_file() {
            let canon = clean_canonical_cli(p);
            return Ok((Some((canon.clone(), false)), canon));
        }
        return Ok((None, p.to_path_buf()));
    }
    if raw.contains(['\\', '/']) {
        let joined = working_dir.join(p);
        if joined.is_file() {
            let canon = clean_canonical_cli(&joined);
            return Ok((Some((canon.clone(), true)), canon));
        }
        return Ok((None, joined));
    }
    // Check working_dir first so CWD binary shadowing of bare names is detected and rejected.
    let local = working_dir.join(p);
    if local.is_file() {
        let canon = clean_canonical_cli(&local);
        return Ok((Some((canon.clone(), true)), canon));
    }
    #[cfg(windows)]
    if p.extension().is_none() {
        let local_exe = working_dir.join(format!("{raw}.exe"));
        if local_exe.is_file() {
            let canon = clean_canonical_cli(&local_exe);
            return Ok((Some((canon.clone(), true)), canon));
        }
    }
    // Bare executable names resolve ONLY against fixed OS system directories (never user PATH).
    for dir in fixed_system_path_dirs_cli() {
        let direct = dir.join(raw);
        if direct.is_file() {
            let canon = clean_canonical_cli(&direct);
            return Ok((Some((canon.clone(), false)), canon));
        }
        #[cfg(windows)]
        if p.extension().is_none() {
            let with_exe = dir.join(format!("{raw}.exe"));
            if with_exe.is_file() {
                let canon = clean_canonical_cli(&with_exe);
                return Ok((Some((canon.clone(), false)), canon));
            }
        }
    }
    Ok((None, p.to_path_buf()))
}

fn validate_gateway_working_dir(
    raw_wd: Option<&str>,
    base_dir: &Path,
    anchored_policy: &CompiledPolicy,
) -> Result<PathBuf> {
    let raw = raw_wd
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&anchored_policy.manifest.execution.working_dir);
    validate_safe_host_path(raw)
        .map_err(|e| anyhow::anyhow!("invalid gateway working_dir '{raw}': {e}"))?;
    let p = Path::new(raw);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else if raw == "." {
        base_dir.to_path_buf()
    } else {
        base_dir.join(p)
    };
    if !candidate.exists() {
        bail!(
            "gateway working_dir '{}' does not exist",
            candidate.display()
        );
    }
    let canon = clean_canonical_cli(&candidate);
    if !canon.is_dir() {
        bail!(
            "gateway working_dir '{}' is not a directory",
            canon.display()
        );
    }
    let wd_norm = normalize_host_lexical_path(&canon.to_string_lossy())
        .map_err(|e| anyhow::anyhow!("normalizing gateway working_dir: {e}"))?;
    let explained = evaluate_action_explained(
        anchored_policy,
        &ActionRequest::FsRead {
            path: wd_norm.clone(),
        },
        None,
    );
    if anchored_policy.read_roots.is_empty() && anchored_policy.write_roots.is_empty() {
        if matches!(
            explained.matched_rule.as_str(),
            "operator_forbid.paths" | "filesystem.denied_prefixes"
        ) {
            if let Decision::Deny { reason } = explained.decision {
                bail!("gateway working_dir '{wd_norm}' denied by policy: {reason}");
            }
        }
        let base_norm = normalize_host_lexical_path(&base_dir.to_string_lossy())
            .map_err(|e| anyhow::anyhow!("normalizing gateway base_dir: {e}"))?;
        if !is_host_prefix_match(&wd_norm, &base_norm) {
            bail!("gateway working_dir '{wd_norm}' escapes workspace base directory '{base_norm}'");
        }
    } else if let Decision::Deny { reason } = explained.decision {
        bail!(
            "gateway working_dir '{wd_norm}' denied by policy ({}): {reason}",
            explained.matched_rule
        );
    }
    Ok(canon)
}

fn build_gateway_spawn_config(spec: &GatewayUpstreamSpec, policy: &CompiledPolicy) -> SpawnConfig {
    let exec = &policy.manifest.execution;
    let mut env_pairs = Vec::new();
    for var in [
        "PATH",
        "SystemRoot",
        "TEMP",
        "TMP",
        "HOME",
        "USER",
        "LOCALAPPDATA",
    ] {
        if let Ok(val) = std::env::var(var) {
            env_pairs.push((var.to_string(), val));
        }
    }
    for key in &exec.allowed_env {
        if !env_pairs.iter().any(|(k, _)| k.eq_ignore_ascii_case(key)) {
            if let Ok(val) = std::env::var(key) {
                env_pairs.push((key.clone(), val));
            }
        }
    }

    let mut full_argv = Vec::with_capacity(1 + spec.args.len());
    full_argv.push(spec.command.clone());
    full_argv.extend(spec.args.clone());

    #[cfg(windows)]
    let cmdline = full_argv
        .iter()
        .map(|a| quote_win32_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    #[cfg(not(windows))]
    let cmdline = full_argv.join("\0");

    let clean_name: String = spec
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

    SpawnConfig {
        executable: spec.command.clone(),
        cmdline,
        argv: Some(full_argv),
        working_dir: spec.working_dir.clone().unwrap_or_else(|| ".".to_string()),
        env_pairs,
        container_name: format!(
            "wardline.gw.{}.{}",
            if clean_name.is_empty() {
                "srv"
            } else {
                clean_name.as_str()
            },
            std::process::id()
        ),
        rw_paths: policy.write_roots.clone(),
        ro_paths: policy.read_roots.clone(),
        isolation: exec.isolation,
        timeout_ms: exec.timeout_ms,
        max_memory_bytes: exec.max_memory_mb.saturating_mul(1024 * 1024),
        max_processes: exec.max_processes,
        cpu_rate_percent: exec.cpu_rate_percent,
        enable_acg: exec.acg,
        enable_cet: exec.cet_shadow_stack,
        single_process_mode: exec.isolation >= IsolationLevel::L1_5,
        max_output_bytes: exec.max_output_bytes.max(4096),
        require_userns: !exec.allow_degraded_linux_l1_without_userns,
        ..SpawnConfig::default()
    }
}

enum UpstreamChildHandle {
    Sandboxed(SandboxedChild),
    Unisolated(std::process::Child),
}

impl UpstreamChildHandle {
    fn kill_and_reap(&mut self) {
        match self {
            Self::Sandboxed(child) => {
                let _ = child.terminate();
            }
            Self::Unisolated(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

type UpstreamLineResult = std::result::Result<Option<String>, String>;

fn spawn_stdout_line_reader<R: std::io::Read + Send + 'static>(
    reader: R,
) -> std::sync::mpsc::Receiver<UpstreamLineResult> {
    let (tx, rx) = std::sync::mpsc::sync_channel(64);
    std::thread::spawn(move || {
        let mut buf = std::io::BufReader::new(reader);
        loop {
            match read_line_bounded(&mut buf, MAX_RPC_FRAME_BYTES) {
                Ok(Some(line)) => {
                    if tx.send(Ok(Some(line))).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(Ok(None));
                    break;
                }
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                    break;
                }
            }
        }
    });
    rx
}

struct StdioUpstreamProcess {
    child: UpstreamChildHandle,
    stdin: Option<Box<dyn Write + Send>>,
    stdout_rx: std::sync::mpsc::Receiver<UpstreamLineResult>,
    next_id: u64,
}

impl Drop for StdioUpstreamProcess {
    fn drop(&mut self) {
        self.stdin.take();
        self.child.kill_and_reap();
    }
}

const MAX_SKIPPED_FRAMES: usize = 64;

enum UpstreamFrameOutcome {
    Skip,
    Result(serde_json::Value),
}

#[derive(Debug, PartialEq, Eq)]
enum RpcCallError {
    Fatal(String),
    JsonRpc(String),
}

impl RpcCallError {
    fn into_message(self) -> String {
        match self {
            Self::Fatal(msg) | Self::JsonRpc(msg) => msg,
        }
    }
}

struct StdioUpstreamBackend {
    spec: GatewayUpstreamSpec,
    policy: CompiledPolicy,
    rpc_timeout: Duration,
    proc: Option<StdioUpstreamProcess>,
}

impl StdioUpstreamBackend {
    fn new(spec: GatewayUpstreamSpec, policy: CompiledPolicy) -> Self {
        let rpc_timeout =
            Duration::from_millis(u64::from(policy.manifest.execution.timeout_ms).max(1_000));
        Self {
            spec,
            policy,
            rpc_timeout,
            proc: None,
        }
    }

    fn ensure_started(&mut self) -> std::result::Result<&mut StdioUpstreamProcess, String> {
        if self.proc.is_none() {
            let isolation = self.policy.manifest.execution.isolation;
            let (child_handle, stdin_box, stdout_rx): (
                UpstreamChildHandle,
                Box<dyn Write + Send>,
                std::sync::mpsc::Receiver<UpstreamLineResult>,
            ) = if isolation != IsolationLevel::Unisolated {
                let caps = probe_capabilities().map_err(|rc| {
                    format!(
                        "capability probe failed (rc={rc}) for fail-closed gateway upstream '{}'",
                        self.spec.name
                    )
                })?;
                let l2_cfg = build_l2_runtime_config(&self.policy)
                    .map_err(|e| format!("invalid gateway L2 sandbox config: {e}"))?;
                select_backend_for_tier_configured(
                    isolation,
                    &caps,
                    l2_cfg.as_ref(),
                    self.policy
                        .manifest
                        .execution
                        .allow_degraded_linux_l1_without_userns,
                )
                .map_err(|e| {
                    format!(
                        "gateway upstream '{}' sandbox tier {isolation:?} unavailable: {e}",
                        self.spec.name
                    )
                })?;
                let spawn_cfg = build_gateway_spawn_config(&self.spec, &self.policy);
                let mut sandboxed = spawn_streaming(&spawn_cfg).map_err(|e| {
                    format!(
                        "failed spawning sandboxed upstream MCP server '{}' ({}) at tier {isolation:?}: {e}",
                        self.spec.name, self.spec.command
                    )
                })?;
                let stdin = sandboxed
                    .take_stdin()
                    .ok_or_else(|| "sandboxed upstream MCP child stdin unavailable".to_string())?;
                let stdout = sandboxed
                    .take_stdout()
                    .ok_or_else(|| "sandboxed upstream MCP child stdout unavailable".to_string())?;
                if let Some(mut stderr_pipe) = sandboxed.take_stderr() {
                    let _ = std::thread::spawn(move || {
                        let _ = std::io::copy(&mut stderr_pipe, &mut std::io::sink());
                    });
                }
                (
                    UpstreamChildHandle::Sandboxed(sandboxed),
                    Box::new(stdin),
                    spawn_stdout_line_reader(stdout),
                )
            } else {
                let mut cmd = Command::new(&self.spec.command);
                cmd.args(&self.spec.args)
                    .env_clear()
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null());
                if let Some(wd) = self
                    .spec
                    .working_dir
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                {
                    cmd.current_dir(wd);
                }
                for var in ["PATH", "SystemRoot", "TEMP", "TMP", "HOME", "USER"] {
                    if let Ok(val) = std::env::var(var) {
                        cmd.env(var, val);
                    }
                }
                for key in &self.policy.manifest.execution.allowed_env {
                    if let Ok(val) = std::env::var(key) {
                        cmd.env(key, val);
                    }
                }
                let mut child = cmd.spawn().map_err(|e| {
                    format!(
                        "failed spawning unisolated upstream MCP server '{}' ({}): {e}",
                        self.spec.name, self.spec.command
                    )
                })?;
                let stdin = child
                    .stdin
                    .take()
                    .ok_or_else(|| "upstream MCP child stdin unavailable".to_string())?;
                let stdout = child
                    .stdout
                    .take()
                    .ok_or_else(|| "upstream MCP child stdout unavailable".to_string())?;
                (
                    UpstreamChildHandle::Unisolated(child),
                    Box::new(stdin),
                    spawn_stdout_line_reader(stdout),
                )
            };

            let mut proc = StdioUpstreamProcess {
                child: child_handle,
                stdin: Some(stdin_box),
                stdout_rx,
                next_id: 2,
            };
            let init_req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": MCP_HTTP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {
                        "name": "wardline-mcp-gateway",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            });
            let init_line =
                serde_json::to_string(&init_req).map_err(|e| format!("encode initialize: {e}"))?;
            {
                let stdin = proc
                    .stdin
                    .as_mut()
                    .ok_or_else(|| "upstream MCP child stdin unavailable".to_string())?;
                writeln!(stdin, "{init_line}")
                    .and_then(|()| stdin.flush())
                    .map_err(|e| {
                        format!("write initialize to upstream '{}': {e}", self.spec.name)
                    })?;
            }
            let _ = Self::read_rpc_response(&mut proc, &self.spec.name, 1, self.rpc_timeout)
                .map_err(RpcCallError::into_message)?;
            let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
            {
                let stdin = proc
                    .stdin
                    .as_mut()
                    .ok_or_else(|| "upstream MCP child stdin unavailable".to_string())?;
                writeln!(stdin, "{notif}")
                    .and_then(|()| stdin.flush())
                    .map_err(|e| {
                        format!(
                            "write initialized notification to upstream '{}': {e}",
                            self.spec.name
                        )
                    })?;
            }
            self.proc = Some(proc);
        }
        self.proc
            .as_mut()
            .ok_or_else(|| "upstream process unavailable".to_string())
    }

    fn process_upstream_rpc_line<W: Write + ?Sized>(
        line: &str,
        stdin: &mut W,
        server_name: &str,
        expected_id: u64,
    ) -> std::result::Result<UpstreamFrameOutcome, RpcCallError> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(UpstreamFrameOutcome::Skip);
        }
        let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
            RpcCallError::Fatal(format!(
                "invalid JSON-RPC frame from upstream '{server_name}': {e}"
            ))
        })?;
        let Some(obj) = val.as_object() else {
            return Err(RpcCallError::Fatal(format!(
                "non-object JSON-RPC frame from upstream '{server_name}'"
            )));
        };

        let has_method = match obj.get("method") {
            Some(serde_json::Value::String(_)) => true,
            Some(_) => {
                return Err(RpcCallError::Fatal(format!(
                    "malformed non-string 'method' in JSON-RPC frame from upstream '{server_name}'"
                )));
            }
            None => false,
        };
        let raw_id = obj.get("id");

        // Skip pure notifications (no "id", or "id": null with a "method").
        if raw_id.is_none() || (raw_id == Some(&serde_json::Value::Null) && has_method) {
            return Ok(UpstreamFrameOutcome::Skip);
        }

        // Server-initiated JSON-RPC request (both "method" and non-null "id"): reply with
        // -32601 Method not found and continue waiting for our pending RPC response.
        if has_method {
            let Some(req_id) = raw_id else {
                unreachable!("checked raw_id.is_none() above");
            };
            if !matches!(
                req_id,
                serde_json::Value::Number(_) | serde_json::Value::String(_)
            ) {
                return Err(RpcCallError::Fatal(format!(
                    "upstream MCP server '{server_name}' sent server request with invalid id {req_id:?}"
                )));
            }
            let err_reply = serde_json::json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": "server-initiated JSON-RPC requests are not supported by wardline-mcp-gateway"
                }
            });
            if let Ok(encoded) = serde_json::to_string(&err_reply) {
                let _ = writeln!(stdin, "{encoded}").and_then(|()| stdin.flush());
            }
            return Ok(UpstreamFrameOutcome::Skip);
        }

        // JSON-RPC response: strictly match our pending request ID.
        let resp_id = raw_id.and_then(serde_json::Value::as_u64);
        if resp_id != Some(expected_id) {
            return Err(RpcCallError::Fatal(format!(
                "upstream MCP server '{server_name}' JSON-RPC id mismatch: expected {expected_id}, got {raw_id:?}"
            )));
        }

        if let Some(err) = obj.get("error") {
            return Err(RpcCallError::JsonRpc(format!(
                "upstream '{server_name}' JSON-RPC error: {err}"
            )));
        }
        Ok(UpstreamFrameOutcome::Result(
            obj.get("result")
                .cloned()
                .unwrap_or(serde_json::Value::Null),
        ))
    }

    fn read_rpc_response_channel<W: Write + ?Sized>(
        stdout_rx: &std::sync::mpsc::Receiver<UpstreamLineResult>,
        stdin: &mut W,
        server_name: &str,
        expected_id: u64,
        timeout: Duration,
    ) -> std::result::Result<serde_json::Value, RpcCallError> {
        let deadline = Instant::now() + timeout;
        let mut skipped_frames = 0usize;
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(RpcCallError::Fatal(format!(
                    "upstream MCP server '{server_name}' timed out after {}ms waiting for JSON-RPC response id {expected_id}",
                    timeout.as_millis()
                )));
            };
            let line = match stdout_rx.recv_timeout(remaining) {
                Ok(Ok(Some(l))) => l,
                Ok(Ok(None)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(RpcCallError::Fatal(format!(
                        "upstream MCP server '{server_name}' closed stdout"
                    )));
                }
                Ok(Err(e)) => {
                    return Err(RpcCallError::Fatal(format!(
                        "read from upstream '{server_name}': {e}"
                    )));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    return Err(RpcCallError::Fatal(format!(
                        "upstream MCP server '{server_name}' timed out after {}ms waiting for JSON-RPC response id {expected_id}",
                        timeout.as_millis()
                    )));
                }
            };
            match Self::process_upstream_rpc_line(&line, stdin, server_name, expected_id)? {
                UpstreamFrameOutcome::Result(val) => return Ok(val),
                UpstreamFrameOutcome::Skip => {
                    skipped_frames += 1;
                    if skipped_frames > MAX_SKIPPED_FRAMES {
                        return Err(RpcCallError::Fatal(format!(
                            "upstream MCP server '{server_name}' exceeded {MAX_SKIPPED_FRAMES} skipped frames without responding to id {expected_id}"
                        )));
                    }
                }
            }
        }
    }

    fn read_rpc_response(
        proc: &mut StdioUpstreamProcess,
        server_name: &str,
        expected_id: u64,
        timeout: Duration,
    ) -> std::result::Result<serde_json::Value, RpcCallError> {
        let stdin = proc
            .stdin
            .as_mut()
            .ok_or_else(|| RpcCallError::Fatal("upstream MCP stdin unavailable".to_string()))?;
        Self::read_rpc_response_channel(&proc.stdout_rx, stdin, server_name, expected_id, timeout)
    }

    #[cfg(test)]
    fn read_rpc_response_io<R: std::io::BufRead, W: Write>(
        stdout: &mut R,
        stdin: &mut W,
        server_name: &str,
        expected_id: u64,
    ) -> std::result::Result<serde_json::Value, RpcCallError> {
        let mut skipped_frames = 0usize;
        loop {
            let Some(line) = read_line_bounded(stdout, MAX_RPC_FRAME_BYTES).map_err(|e| {
                RpcCallError::Fatal(format!("read from upstream '{server_name}': {e}"))
            })?
            else {
                return Err(RpcCallError::Fatal(format!(
                    "upstream MCP server '{server_name}' closed stdout"
                )));
            };
            match Self::process_upstream_rpc_line(&line, stdin, server_name, expected_id)? {
                UpstreamFrameOutcome::Result(val) => return Ok(val),
                UpstreamFrameOutcome::Skip => {
                    skipped_frames += 1;
                    if skipped_frames > MAX_SKIPPED_FRAMES {
                        return Err(RpcCallError::Fatal(format!(
                            "upstream MCP server '{server_name}' exceeded {MAX_SKIPPED_FRAMES} skipped frames without responding to id {expected_id}"
                        )));
                    }
                }
            }
        }
    }

    fn rpc_call(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> std::result::Result<serde_json::Value, String> {
        let server_name = self.spec.name.clone();
        let rpc_timeout = self.rpc_timeout;
        let outcome = {
            let proc = self.ensure_started()?;
            let id = proc.next_id;
            proc.next_id = proc.next_id.saturating_add(1);
            let payload = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            });
            match serde_json::to_string(&payload) {
                Ok(encoded) => {
                    let write_res = match proc.stdin.as_mut() {
                        Some(stdin) => writeln!(stdin, "{encoded}").and_then(|()| stdin.flush()),
                        None => Err(std::io::Error::other("upstream MCP stdin unavailable")),
                    };
                    if let Err(e) = write_res {
                        Err(RpcCallError::Fatal(format!(
                            "write RPC '{method}' to upstream '{server_name}': {e}"
                        )))
                    } else {
                        Self::read_rpc_response(proc, &server_name, id, rpc_timeout)
                    }
                }
                Err(e) => Err(RpcCallError::Fatal(format!("encode RPC request: {e}"))),
            }
        };
        match outcome {
            Ok(val) => Ok(val),
            Err(RpcCallError::Fatal(msg)) => {
                // Immediately drop (kill + reap) dead, timed-out, or desynchronized child process.
                self.proc = None;
                Err(msg)
            }
            Err(RpcCallError::JsonRpc(msg)) => Err(msg),
        }
    }
}

impl UpstreamMcpBackend for StdioUpstreamBackend {
    fn list_tools(&mut self) -> std::result::Result<Vec<serde_json::Value>, String> {
        let res = self.rpc_call("tools/list", serde_json::json!({}))?;
        res.get("tools")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .ok_or_else(|| {
                format!(
                    "upstream '{}' tools/list response missing 'tools' array",
                    self.spec.name
                )
            })
    }

    fn call_tool(
        &mut self,
        tool_name: &str,
        arguments: &serde_json::Value,
    ) -> std::result::Result<serde_json::Value, String> {
        self.rpc_call(
            "tools/call",
            serde_json::json!({
                "name": tool_name,
                "arguments": arguments,
            }),
        )
    }
}

fn handle_mcp_gateway(args: McpGatewayArgs) -> Result<()> {
    let policy_bytes = read_file_bounded(&args.policy, "gateway policy", MAX_POLICY_FILE_BYTES)?;
    let policy_raw = std::str::from_utf8(&policy_bytes).with_context(|| {
        format!(
            "gateway policy '{}' is not valid UTF-8",
            args.policy.display()
        )
    })?;
    let compiled = CompiledPolicy::from_toml_str(policy_raw)?;
    if !args.allow_workspace_control_files {
        enforce_control_file_firewall(
            &ControlFileChecks {
                pins: Some(&args.pins),
                gateway_config: args.config.as_deref(),
                vault: args.vault.as_deref(),
                ..ControlFileChecks::for_policy(&args.policy)
            },
            None,
            &compiled,
        )?;
    }
    let pin_store = ToolPinStore::load(&args.pins, args.strict_pins).map_err(anyhow::Error::msg)?;

    let mut specs = Vec::new();
    if let Some(ref cfg_path) = args.config {
        let cfg_raw = read_utf8_file_bounded(cfg_path, "gateway config", MAX_GATEWAY_CONFIG_BYTES)?;
        let cfg_file: GatewayConfigFile = serde_json::from_str(&cfg_raw)
            .with_context(|| format!("parsing gateway config '{}'", cfg_path.display()))?;
        specs.extend(cfg_file.servers);
    }
    for raw_srv in &args.servers {
        specs.push(parse_gateway_server_spec(raw_srv)?);
    }

    let base_dir = clean_canonical_cli(&std::env::current_dir()?);
    let mut anchored_policy = compiled.clone();
    anchor_compiled_policy_to_base(&mut anchored_policy, &base_dir);

    let mut gateway = McpGateway::new(compiled.clone(), pin_store)
        .with_block_poisoned_tools(!args.allow_poisoned);
    if let Some(ref vault_dir) = args.vault {
        let vault = VaultStore::open(vault_dir)
            .with_context(|| format!("opening vault '{}'", vault_dir.display()))?;
        let secrets: Vec<(String, Vec<u8>)> = vault
            .all_secrets_for_scrubbing()
            .with_context(|| {
                format!(
                    "loading vault secrets for scrubbing from '{}'",
                    vault_dir.display()
                )
            })?
            .into_iter()
            .map(|(grant_id, secret)| (grant_id, secret.as_bytes().to_vec()))
            .collect();
        gateway = gateway.with_scrub_secrets(secrets);
    }

    for mut spec in specs {
        if spec.command.trim().is_empty() || spec.command.contains('\0') {
            bail!(
                "invalid upstream command for gateway server '{}'",
                spec.name
            );
        }
        if spec.args.iter().any(|a| a.contains('\0')) {
            bail!(
                "invalid upstream argument containing NUL byte for gateway server '{}'",
                spec.name
            );
        }
        if spec
            .working_dir
            .as_deref()
            .is_some_and(|wd| wd.contains('\0'))
        {
            bail!(
                "invalid upstream working_dir containing NUL byte for gateway server '{}'",
                spec.name
            );
        }
        let wd_path =
            validate_gateway_working_dir(spec.working_dir.as_deref(), &base_dir, &anchored_policy)?;
        let wd_norm = normalize_host_lexical_path(&wd_path.to_string_lossy())
            .map_err(|e| anyhow::anyhow!("normalizing gateway working_dir: {e}"))?;
        spec.working_dir = Some(wd_norm);

        let is_bare =
            !Path::new(&spec.command).is_absolute() && !spec.command.contains(['\\', '/']);
        let (resolved_existing, eval_path) = resolve_gateway_executable(&spec.command, &wd_path)?;
        let binary_info = inspect_binary_file(&eval_path).ok();
        let pe_class = binary_info
            .as_ref()
            .map(|b| b.to_pe_class())
            .unwrap_or(PeClass::NotPe);
        let explained = evaluate_action_explained(
            &anchored_policy,
            &ActionRequest::ProcessExec {
                executable: eval_path.to_string_lossy().into_owned(),
                args: spec.args.clone(),
            },
            Some(ExecContext {
                host_os: TargetOs::host(),
                host_arch: TargetArch::host(),
                pe_class,
                binary_info,
            }),
        );
        match explained.decision {
            Decision::Allow => {}
            Decision::Deny { reason } => {
                bail!(
                    "gateway upstream server '{}' command '{}' denied by policy ({}): {reason}",
                    spec.name,
                    spec.command,
                    explained.matched_rule
                );
            }
            Decision::RequireApproval { reason, .. } => {
                bail!(
                    "gateway upstream server '{}' command '{}' requires operator approval ({}) and cannot be auto-spawned by MCP gateway: {reason}",
                    spec.name,
                    spec.command,
                    explained.matched_rule
                );
            }
        }
        let Some((exact_resolved, resolved_from_cwd)) = resolved_existing else {
            bail!(
                "gateway upstream server '{}' command '{}' did not resolve to an existing executable file",
                spec.name,
                spec.command
            );
        };
        if is_bare && resolved_from_cwd {
            bail!(
                "gateway upstream server '{}' bare command '{}' shadowed by working_dir '{}' is denied",
                spec.name,
                spec.command,
                wd_path.display()
            );
        }
        let exact_norm = normalize_host_lexical_path(&exact_resolved.to_string_lossy())
            .map_err(|e| anyhow::anyhow!("normalizing gateway executable path: {e}"))?;
        let trusted_sys = is_trusted_system_exec_path_cli(&exact_norm);
        if !anchored_policy.manifest.execution.allow_workspace_binaries && !trusted_sys {
            bail!(
                "gateway upstream server '{}' executable '{}' denied because [execution].allow_workspace_binaries = false and it is outside trusted system directories",
                spec.name,
                exact_norm
            );
        }
        if !trusted_sys {
            let fs_check = evaluate_action_explained(
                &anchored_policy,
                &ActionRequest::FsRead {
                    path: exact_norm.clone(),
                },
                None,
            );
            if anchored_policy.read_roots.is_empty() && anchored_policy.write_roots.is_empty() {
                if matches!(
                    fs_check.matched_rule.as_str(),
                    "operator_forbid.paths" | "filesystem.denied_prefixes"
                ) {
                    if let Decision::Deny { reason } = fs_check.decision {
                        bail!(
                            "gateway upstream server '{}' executable '{}' denied by filesystem policy ({}): {reason}",
                            spec.name,
                            exact_norm,
                            fs_check.matched_rule
                        );
                    }
                }
                let base_norm = normalize_host_lexical_path(&base_dir.to_string_lossy())
                    .map_err(|e| anyhow::anyhow!("normalizing gateway base_dir: {e}"))?;
                if !is_host_prefix_match(&exact_norm, &base_norm) {
                    bail!(
                        "gateway upstream server '{}' executable '{}' outside workspace base directory '{base_norm}'",
                        spec.name,
                        exact_norm
                    );
                }
            } else if let Decision::Deny { reason } = fs_check.decision {
                bail!(
                    "gateway upstream server '{}' executable '{}' denied by filesystem policy ({}): {reason}",
                    spec.name,
                    exact_norm,
                    fs_check.matched_rule
                );
            }
        }
        if anchored_policy.manifest.execution.isolation != IsolationLevel::Unisolated {
            let caps = probe_capabilities().map_err(|rc| {
                anyhow::anyhow!("capability probe failed (rc={rc}) for MCP gateway")
            })?;
            let l2_cfg = build_l2_runtime_config(&anchored_policy)?;
            select_backend_for_tier_configured(
                anchored_policy.manifest.execution.isolation,
                &caps,
                l2_cfg.as_ref(),
                anchored_policy
                    .manifest
                    .execution
                    .allow_degraded_linux_l1_without_userns,
            )?;
        }

        spec.command = exact_norm;
        let srv_cfg = GatewayServerConfig {
            name: spec.name.clone(),
            trusted: spec.trusted,
            allowed_tools: spec.allowed_tools.clone(),
            allow_when_tainted: spec.allow_when_tainted,
        };
        gateway
            .register_backend(
                srv_cfg,
                Box::new(StdioUpstreamBackend::new(spec, anchored_policy.clone())),
            )
            .map_err(anyhow::Error::msg)?;
    }

    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    gateway.run_stdio_loop(stdin, stdout)?;
    Ok(())
}

fn bind_addr_is_loopback(bind: &str) -> bool {
    use std::net::{SocketAddr, ToSocketAddrs};

    let trimmed = bind.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return sa.ip().is_loopback();
    }
    trimmed
        .to_socket_addrs()
        .ok()
        .map(|addrs| {
            let mut any = false;
            for sa in addrs {
                any = true;
                if !sa.ip().is_loopback() {
                    return false;
                }
            }
            any
        })
        .unwrap_or(false)
}

fn wait_until_shutdown(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) && !wardline_guard::shutdown_signal_received() {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn normalize_http_destination_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        Some(trimmed.to_string())
    } else {
        Some(format!("https://{trimmed}"))
    }
}

fn parse_replay_action(raw_action: &str) -> Option<ReplayAction> {
    let trimmed = raw_action.trim();
    if let Some(rest) = trimmed.strip_prefix("exec:") {
        let exe = rest.trim();
        if exe.is_empty() {
            return None;
        }
        return Some(ReplayAction::Exec {
            executable: exe.to_string(),
            args: Vec::new(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("fs_read:") {
        let path = rest.trim();
        if path.is_empty() {
            return None;
        }
        return Some(ReplayAction::FsRead {
            path: path.to_string(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("fs_write:") {
        let path = rest.trim();
        if path.is_empty() {
            return None;
        }
        return Some(ReplayAction::FsWrite {
            path: path.to_string(),
        });
    }
    if let Some(rest) = trimmed
        .strip_prefix("net:")
        .or_else(|| trimmed.strip_prefix("http:"))
    {
        let rest = rest.trim();
        if rest.is_empty() {
            return None;
        }
        if rest
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
            || rest
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        {
            return Some(ReplayAction::Http {
                method: NetMethod::Get,
                url: rest.to_string(),
            });
        }
        if let Some((method_part, url_part)) = rest.split_once(':') {
            if let Ok(method) = parse_net_method_token(method_part) {
                if let Some(url) = normalize_http_destination_url(url_part) {
                    return Some(ReplayAction::Http { method, url });
                }
            }
        }
        return normalize_http_destination_url(rest).map(|url| ReplayAction::Http {
            method: NetMethod::Get,
            url,
        });
    }
    None
}

fn action_targets_match(a: &str, b: &str) -> bool {
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    for prefix in ["fs_read:", "fs_write:"] {
        if let (Some(pa), Some(pb)) = (a.strip_prefix(prefix), b.strip_prefix(prefix)) {
            let na = pa.replace('\\', "/").to_ascii_lowercase();
            let nb = pb.replace('\\', "/").to_ascii_lowercase();
            let na = na.trim_start_matches("./");
            let nb = nb.trim_start_matches("./");
            if na == nb || nb.ends_with(&format!("/{na}")) || na.ends_with(&format!("/{nb}")) {
                return true;
            }
        }
    }
    false
}

fn frames_to_replay_records(frames: &[AuditFrame]) -> Vec<ReplayRecord> {
    let mut records = Vec::new();
    for (idx, frame) in frames.iter().enumerate() {
        match &frame.event {
            AuditEvent::PolicyDecision {
                action, decision, ..
            } => {
                if let Some(replay_action) = parse_replay_action(action) {
                    records.push(ReplayRecord {
                        seq: frame.seq,
                        timestamp_unix_ms: frame.timestamp_unix_ms,
                        action: replay_action,
                        original_decision: decision.clone(),
                    });
                }
            }
            AuditEvent::ActionOutcome {
                action, decision, ..
            } => {
                if decision.eq_ignore_ascii_case("error") {
                    continue;
                }
                let dup_prev = idx > 0
                    && matches!(
                        &frames[idx - 1].event,
                        AuditEvent::PolicyDecision {
                            action: prev_act,
                            decision: prev_dec,
                            ..
                        } if prev_dec.eq_ignore_ascii_case(decision)
                            && action_targets_match(action, prev_act)
                    );
                let dup_next = frames.get(idx + 1).is_some_and(|next| match &next.event {
                    AuditEvent::PolicyDecision {
                        action: next_act,
                        decision: next_dec,
                        ..
                    } => {
                        next_dec.eq_ignore_ascii_case(decision)
                            && action_targets_match(action, next_act)
                    }
                    AuditEvent::EgressRequest { destination, .. } => {
                        decision.eq_ignore_ascii_case("allow")
                            && action
                                .strip_prefix("net:")
                                .is_some_and(|u| u.eq_ignore_ascii_case(destination))
                    }
                    _ => false,
                });
                if dup_prev || dup_next {
                    continue;
                }
                if let Some(replay_action) = parse_replay_action(action) {
                    records.push(ReplayRecord {
                        seq: frame.seq,
                        timestamp_unix_ms: frame.timestamp_unix_ms,
                        action: replay_action,
                        original_decision: decision.clone(),
                    });
                }
            }
            AuditEvent::EgressRequest {
                method,
                destination,
                ..
            } => {
                let parsed_method = parse_net_method_token(method).unwrap_or(NetMethod::Get);
                if let Some(url) = normalize_http_destination_url(destination) {
                    records.push(ReplayRecord {
                        seq: frame.seq,
                        timestamp_unix_ms: frame.timestamp_unix_ms,
                        action: ReplayAction::Http {
                            method: parsed_method,
                            url,
                        },
                        original_decision: "allow".to_string(),
                    });
                }
            }
            _ => {}
        }
    }
    records
}

fn handle_proxy(args: ProxyArgs) -> Result<()> {
    let raw = read_utf8_file_bounded(&args.policy, "policy", MAX_POLICY_FILE_BYTES)?;
    let compiled = CompiledPolicy::from_toml_str(&raw)?;
    if !args.allow_workspace_control_files {
        enforce_control_file_firewall(
            &ControlFileChecks {
                vault: args.vault.as_deref(),
                budgets: args.budgets.as_deref(),
                token_file: args.token_file.as_deref(),
                ..ControlFileChecks::for_policy(&args.policy)
            },
            None,
            &compiled,
        )?;
    }
    let policy_name = compiled.manifest.name.clone();

    let vault = args
        .vault
        .as_deref()
        .map(VaultStore::open)
        .transpose()?
        .map(Arc::new);
    let budgets = args
        .budgets
        .as_deref()
        .map(BudgetStore::open)
        .transpose()?
        .map(Arc::new);

    let explicit_token = resolve_auth_token(
        args.token,
        args.token_file.as_deref(),
        args.token_env.as_deref(),
    )?;
    let allow_connect_tunnel = args.allow_connect || !args.no_connect;
    let (auth_token, token_generated) = match explicit_token {
        Some(tok) => (Some(tok), false),
        None if bind_addr_is_loopback(&args.bind) => {
            use rand::RngCore;
            let mut bytes = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            let tok = hex::encode(bytes);
            zeroize_bytes(&mut bytes);
            (Some(tok), true)
        }
        None => (None, false),
    };

    let cfg = ProxyConfig {
        bind_addr: args.bind,
        auth_token,
        allow_connect_tunnel,
        ..ProxyConfig::default()
    };

    let stop = Arc::new(AtomicBool::new(false));
    let _ = wardline_guard::install_shutdown_handler(Arc::clone(&stop));

    let handle = start_egress_proxy(Arc::new(compiled), vault, budgets, cfg)?;
    let bound = handle.bind_addr();
    let active_token = handle.auth_token().map(ToOwned::to_owned);
    let proxy_url = match &active_token {
        Some(tok) => format!("http://wardline:{tok}@{bound}"),
        None => format!("http://{bound}"),
    };
    let reverse_proxy_url = format!("http://{bound}/proxy/<alias>/...");

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "listening",
                "policy_name": policy_name,
                "bind_addr": bound.to_string(),
                "http_proxy": proxy_url,
                "https_proxy": proxy_url,
                "reverse_proxy_url": reverse_proxy_url,
                "bearer_token": active_token,
                "token_generated": token_generated,
                "allow_connect_tunnel": allow_connect_tunnel,
                "once_check": args.once_check,
            }))?
        );
    } else {
        println!(
            "Wardline egress proxy listening on http://{bound} (policy={policy_name}, connect_tunnel={allow_connect_tunnel})"
        );
        println!("  export HTTP_PROXY=\"{proxy_url}\"");
        println!("  export HTTPS_PROXY=\"{proxy_url}\"");
        println!("  reverse_proxy: {reverse_proxy_url}");
        if let Some(ref tok) = active_token {
            println!(
                "  bearer_token: {tok}{}",
                if token_generated { " (generated)" } else { "" }
            );
        }
    }
    flush_stdio();

    if args.once_check {
        handle.join();
        return Ok(());
    }
    wait_until_shutdown(&stop);
    handle.join();
    Ok(())
}

fn handle_mcp_serve_http(args: McpServeHttpArgs) -> Result<()> {
    let (operator_cert, holder_seed) =
        load_operator_cert_and_seed(args.cert.as_deref(), args.holder_key.as_deref())?;
    let auth_token = resolve_auth_token(
        args.token,
        args.token_file.as_deref(),
        args.token_env.as_deref(),
    )?;
    let mut server = McpServer::new(NamedPipeTransport::new(args.pipe.clone()));
    if let Some(chain) = operator_cert {
        server = server.with_operator_cert(chain, holder_seed);
    }

    let mut allowed_origins = McpHttpConfig::default().allowed_origins;
    for origin in args.allow_origin {
        if !allowed_origins
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&origin))
        {
            allowed_origins.push(origin);
        }
    }

    #[allow(clippy::needless_update)]
    let http_cfg = McpHttpConfig {
        bind_addr: args.bind,
        auth_token,
        allowed_origins,
        max_body_bytes: args.max_body_bytes,
        io_timeout_ms: args.io_timeout_ms,
        ..McpHttpConfig::default()
    };

    let stop = Arc::new(AtomicBool::new(false));
    let _ = wardline_guard::install_shutdown_handler(Arc::clone(&stop));

    let handle = start_mcp_http_server(Arc::new(Mutex::new(server)), http_cfg)
        .map_err(anyhow::Error::msg)?;
    let bound = handle.bind_addr();
    let url = format!("http://{bound}/mcp");
    let bearer = handle.auth_token().to_string();

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "listening",
                "bind_addr": bound.to_string(),
                "url": url,
                "protocol_version": MCP_HTTP_PROTOCOL_VERSION,
                "protocol_header": format!("MCP-Protocol-Version: {MCP_HTTP_PROTOCOL_VERSION}"),
                "auth_token": bearer,
                "pipe": args.pipe,
                "once_check": args.once_check,
            }))?
        );
    } else {
        println!("Wardline MCP Streamable HTTP listening on {url}");
        println!("  MCP-Protocol-Version: {MCP_HTTP_PROTOCOL_VERSION}");
        println!("  Authorization: Bearer {bearer}");
    }
    flush_stdio();

    if args.once_check {
        handle.shutdown();
        handle.join();
        return Ok(());
    }
    wait_until_shutdown(&stop);
    handle.shutdown();
    handle.join();
    Ok(())
}

fn handle_demo(json_out: bool) -> Result<()> {
    let demo_dir = std::env::temp_dir().join(format!("wardline_demo_{}", Uuid::new_v4()));
    let _ = std::fs::remove_dir_all(&demo_dir);
    std::fs::create_dir_all(&demo_dir)?;

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(demo_dir.clone());

    let (arch, abi) = wardline_sandbox::engine_identity();
    let caps = probe_capabilities().map_err(|rc| anyhow::anyhow!("probe failed rc={rc}"))?;

    let policy = CompiledPolicy::from_toml_str(
        "version = 1\nname = \"demo\"\n[execution]\nisolation = \"L1\"\ndeny_lolbins = true\ndeny_scripts = true\n[filesystem]\nworkspace_read = [\".\"]\n[network]\negress_mode = \"proxy_only\"\nallowed_destinations = [\"https://api.github.com/**\"]\n",
    )?;

    let lolbin = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: "powershell.exe".into(),
            args: vec![],
        },
        Some(ExecContext::default()),
    );
    let wrapper = evaluate_action_explained(
        &policy,
        &ActionRequest::ProcessExec {
            executable: "env".into(),
            args: vec!["-S".into(), "id".into()],
        },
        Some(ExecContext::default()),
    );
    let ssrf = evaluate_action_explained(
        &policy,
        &ActionRequest::NetworkRequest {
            method: NetMethod::Get,
            url: "http://169.254.169.254/latest/meta-data/".into(),
            grant_id: None,
        },
        None,
    );

    let root = CertAuthority::generate();
    let mid = CertAuthority::generate();
    let leaf = CertAuthority::generate();
    let now = unix_now_secs();
    let parent = root.issue_root(
        "orchestrator",
        mid.public_key_bytes(),
        now,
        now + 300,
        IsolationLevel::L1,
        None,
        3,
        vec![CapabilityScope::FsRead { root: ".".into() }],
    )?;
    let child = mid.delegate(
        &parent,
        "worker",
        leaf.public_key_bytes(),
        now,
        now + 120,
        IsolationLevel::L1,
        None,
        vec![CapabilityScope::FsRead { root: ".".into() }],
    )?;
    let mut rl = RevocationList::default();
    rl.add(parent.nodes[0].claim.cert_id);
    let subtree_blocked =
        verify_cert_chain_with_revocations(&root.public_key_bytes(), &child, None, Some(&rl), now)
            .is_err();

    #[cfg(windows)]
    let demo_spawn_cfg = {
        let cmd_exe = resolve_exec_for_eval("cmd.exe");
        let cmd_str = cmd_exe.to_string_lossy().into_owned();
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        SpawnConfig {
            executable: cmd_str.clone(),
            cmdline: format!("\"{cmd_str}\" /c echo wardline-demo"),
            working_dir: demo_dir.to_string_lossy().into_owned(),
            env_pairs: vec![
                ("SystemRoot".into(), sys_root),
                ("PATH".into(), r"C:\Windows\System32".into()),
            ],
            isolation: IsolationLevel::L0,
            timeout_ms: 5_000,
            max_memory_bytes: 256 * 1024 * 1024,
            max_processes: 8,
            cpu_rate_percent: 80,
            enable_acg: false,
            enable_cet: false,
            ..Default::default()
        }
    };
    #[cfg(unix)]
    let demo_spawn_cfg = {
        let echo_path = if Path::new("/bin/echo").is_file() {
            "/bin/echo".to_string()
        } else {
            resolve_exec_for_eval("echo").to_string_lossy().into_owned()
        };
        SpawnConfig {
            executable: echo_path.clone(),
            cmdline: format!("{echo_path}\0wardline-demo"),
            argv: Some(vec![echo_path, "wardline-demo".into()]),
            working_dir: demo_dir.to_string_lossy().into_owned(),
            env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
            isolation: IsolationLevel::L0,
            timeout_ms: 5_000,
            max_memory_bytes: 256 * 1024 * 1024,
            max_processes: 8,
            cpu_rate_percent: 80,
            ..Default::default()
        }
    };

    let spawn_out = spawn_isolated(&demo_spawn_cfg);
    let stdout_text = String::from_utf8_lossy(&spawn_out.stdout);
    let sandbox_spawn_ok = spawn_out.status == EngineStatus::Ok
        && spawn_out.exit_code == 0
        && stdout_text.contains("wardline-demo");
    let sandbox_exit_code = spawn_out.exit_code;

    let log_path = demo_dir.join("demo.wlog");
    let writer = WalWriter::new(&log_path, None, 1)?;
    let frame = writer.append(
        unix_now_ms(),
        AuditEvent::PolicyDecision {
            action: "demo".into(),
            decision: "allow".into(),
            reason: "demo check".into(),
            rule_id: None,
            cert_id: None,
        },
    )?;
    writer.append(
        unix_now_ms(),
        AuditEvent::SandboxSpawned {
            pid: spawn_out.pid,
            isolation: IsolationLevel::L0.as_str().to_string(),
            executable: demo_spawn_cfg.executable.clone(),
            emulation_prism: spawn_out.emulation_detected,
            acg_applied: spawn_out.acg_applied,
            effective_isolation: Some(IsolationLevel::L0.as_str().to_string()),
        },
    )?;
    writer.append(
        unix_now_ms(),
        AuditEvent::SandboxExited {
            pid: spawn_out.pid,
            exit_code: spawn_out.exit_code,
            timed_out: spawn_out.timed_out,
            oom_killed: spawn_out.oom_killed,
            peak_memory_bytes: spawn_out.peak_memory_bytes,
            stdout_truncated: spawn_out.stdout_truncated,
            stderr_truncated: spawn_out.stderr_truncated,
        },
    )?;
    let frames = read_log_frames(&log_path)?;
    let tree = MerkleTree::from_frames(&frames);
    let proof = tree
        .prove(0)
        .ok_or_else(|| anyhow::anyhow!("missing proof"))?;
    let merkle_ok = proof.verify_inclusion(&frame.record_hash, &tree.root());

    let tampered_path = demo_dir.join("tampered.wlog");
    let mut tampered_bytes = std::fs::read(&log_path)?;
    if tampered_bytes.len() >= 12 {
        let frame0_len = u32::from_le_bytes([
            tampered_bytes[4],
            tampered_bytes[5],
            tampered_bytes[6],
            tampered_bytes[7],
        ]) as usize;
        let flip_idx = (8 + (frame0_len / 2)).min(tampered_bytes.len() - 1);
        tampered_bytes[flip_idx] ^= 0x01;
    } else if let Some(last) = tampered_bytes.last_mut() {
        *last ^= 0x01;
    }
    std::fs::write(&tampered_path, &tampered_bytes)?;
    let tamper_detected = verify_log_file(&tampered_path, None).is_err();

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "distro": arch.distro_tag(),
                "abi_version": abi,
                "l1_supported": caps.supports_tier(IsolationLevel::L1),
                "lolbin_denied": matches!(lolbin.decision, Decision::Deny { .. }),
                "argv_shield_denied": matches!(wrapper.decision, Decision::Deny { .. }),
                "ssrf_denied": matches!(ssrf.decision, Decision::Deny { .. }),
                "cert_subtree_revoked": subtree_blocked,
                "sandbox_spawn_ok": sandbox_spawn_ok,
                "sandbox_exit_code": sandbox_exit_code,
                "merkle_inclusion_verified": merkle_ok,
                "tamper_detected": tamper_detected,
                "merkle_root_hex": hex::encode(tree.root()),
            }))?
        );
    } else {
        println!(
            "Wardline Demo OK distro={} abi={} lolbin_denied={} argv_denied={} ssrf_denied={} cert_subtree_revoked={} sandbox_spawn_ok={} sandbox_exit_code={} merkle_ok={} tamper_detected={}",
            arch.distro_tag(),
            abi,
            matches!(lolbin.decision, Decision::Deny { .. }),
            matches!(wrapper.decision, Decision::Deny { .. }),
            matches!(ssrf.decision, Decision::Deny { .. }),
            subtree_blocked,
            sandbox_spawn_ok,
            sandbox_exit_code,
            merkle_ok,
            tamper_detected
        );
    }
    Ok(())
}

fn main() {
    match run_main() {
        Ok(()) => {
            flush_stdio();
            std::process::exit(EXIT_OK);
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            flush_stdio();
            std::process::exit(EXIT_RUNTIME_ERROR);
        }
    }
}

struct GuardServeBgConfig<'a> {
    policy: &'a Path,
    pipe: &'a str,
    base_dir: Option<&'a Path>,
    state_dir: Option<&'a Path>,
    root_pubkey: Option<&'a str>,
    require_cert: bool,
    require_holder_pop: bool,
    seal_key_file: Option<&'a Path>,
    seal_key_env: Option<&'a str>,
    raw_seal_key_used: bool,
    revocation_file: Option<&'a Path>,
    policy_pubkey: Option<&'a str>,
    policy_sig: Option<&'a Path>,
    cedar: Option<&'a Path>,
    allow_workspace_control_files: bool,
}

fn build_guard_serve_background_args(
    cfg: &GuardServeBgConfig<'_>,
) -> (Vec<std::ffi::OsString>, bool) {
    use std::ffi::OsString;

    let mut argv: Vec<OsString> = vec![
        OsString::from("guard-serve"),
        OsString::from("--policy"),
        cfg.policy.as_os_str().to_os_string(),
        OsString::from("--pipe"),
        OsString::from(cfg.pipe),
    ];
    if let Some(b) = cfg.base_dir {
        argv.push(OsString::from("--base-dir"));
        argv.push(b.as_os_str().to_os_string());
    }
    if let Some(s) = cfg.state_dir {
        argv.push(OsString::from("--state-dir"));
        argv.push(s.as_os_str().to_os_string());
    }
    if let Some(pk) = cfg.root_pubkey {
        argv.push(OsString::from("--root-pubkey"));
        argv.push(OsString::from(pk));
    }
    if cfg.require_cert {
        argv.push(OsString::from("--require-cert"));
    }
    if cfg.require_holder_pop {
        argv.push(OsString::from("--require-holder-pop"));
    }
    let mut pass_seal_env = false;
    if let Some(skf) = cfg.seal_key_file {
        argv.push(OsString::from("--seal-key-file"));
        argv.push(skf.as_os_str().to_os_string());
    } else if let Some(ske) = cfg.seal_key_env {
        argv.push(OsString::from("--seal-key-env"));
        argv.push(OsString::from(ske));
    } else if cfg.raw_seal_key_used {
        argv.push(OsString::from("--seal-key-env"));
        argv.push(OsString::from("WARDLINE_SEAL_KEY"));
        pass_seal_env = true;
    }
    if let Some(rf) = cfg.revocation_file {
        argv.push(OsString::from("--revocation-file"));
        argv.push(rf.as_os_str().to_os_string());
    }
    if let Some(ppk) = cfg.policy_pubkey {
        argv.push(OsString::from("--policy-pubkey"));
        argv.push(OsString::from(ppk));
    }
    if let Some(ps) = cfg.policy_sig {
        argv.push(OsString::from("--policy-sig"));
        argv.push(ps.as_os_str().to_os_string());
    }
    if let Some(cp) = cfg.cedar {
        argv.push(OsString::from("--cedar"));
        argv.push(cp.as_os_str().to_os_string());
    }
    if cfg.allow_workspace_control_files {
        argv.push(OsString::from("--allow-workspace-control-files"));
    }
    (argv, pass_seal_env)
}

fn run_main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init(args) => init::run_init(*args)?,
        Commands::Integrate(args) => integrate::run_integrate(*args)?,
        Commands::Proxy(args) => handle_proxy(*args)?,
        Commands::Console(args) => {
            let args = *args;
            let (cert_chain, holder_seed) =
                load_operator_cert_and_seed(args.cert.as_deref(), args.holder_key.as_deref())?;
            let auth_token = resolve_auth_token(
                args.token,
                args.token_file.as_deref(),
                args.token_env.as_deref(),
            )?;
            let cfg = console::ConsoleConfig {
                bind_addr: args.bind,
                pipe_name: args.pipe,
                log_path: args.log,
                auth_token,
                cert_chain,
                holder_seed,
                tui_mode: args.tui,
                refresh_ms: args.refresh_ms,
                once: args.once,
            };
            console::run_console(cfg)?;
        }
        Commands::Hook { cmd } => handle_hook(cmd)?,
        Commands::Doctor { json } => handle_doctor(json)?,
        Commands::Run {
            policy,
            pipe,
            base_dir,
            state_dir,
            ticket,
            root_pubkey,
            cert,
            holder_key,
            seal_key,
            seal_key_file,
            seal_key_env,
            revocation_file,
            policy_pubkey,
            policy_sig,
            cedar,
            isolation,
            dry_run,
            unsafe_no_isolation,
            allow_workspace_control_files,
            learn,
            learn_out,
            json,
            executable,
            args,
        } => {
            if pipe.is_some() {
                let mut rejected_flags = Vec::new();
                if isolation.is_some() {
                    rejected_flags.push("--isolation");
                }
                if policy_pubkey.is_some() {
                    rejected_flags.push("--policy-pubkey");
                }
                if policy_sig.is_some() {
                    rejected_flags.push("--policy-sig");
                }
                if cedar.is_some() {
                    rejected_flags.push("--cedar");
                }
                if seal_key.is_some() || seal_key_file.is_some() || seal_key_env.is_some() {
                    rejected_flags.push("--seal-key/--seal-key-file/--seal-key-env");
                }
                if root_pubkey.is_some() {
                    rejected_flags.push("--root-pubkey");
                }
                if state_dir.is_some() {
                    rejected_flags.push("--state-dir");
                }
                if revocation_file.is_some() {
                    rejected_flags.push("--revocation-file");
                }
                if !rejected_flags.is_empty() {
                    bail!(
                        "local-only flag(s) {} cannot be combined with --pipe (guard daemon enforces its own policy and runtime configuration)",
                        rejected_flags.join(", ")
                    );
                }
            }
            if let Some(CliIsolation::Unisolated) = isolation {
                if !unsafe_no_isolation {
                    bail!("--isolation unisolated is forbidden unless --unsafe-no-isolation is explicitly set");
                }
            }
            if let Some(pipe_name) = pipe {
                if !dry_run {
                    if learn {
                        let mut rec = LearnRecorder::default();
                        rec.record_executable(&executable, &args);
                        let diff = rec.render_toml_diff(None);
                        if let Some(ref out_p) = learn_out {
                            write_secret_file_owner_only(out_p, diff.as_bytes())?;
                        } else {
                            eprintln!("{diff}");
                        }
                    }
                    let cert_chain = load_cert_optional(cert.as_deref())?;
                    let base_req = GuardRequest::RunTool {
                        executable,
                        args,
                        working_dir: None,
                        env_overrides: Vec::new(),
                        cert_chain: cert_chain.clone(),
                        approval_ticket_id: ticket,
                    };
                    let req = maybe_wrap_authenticated_request(
                        base_req,
                        cert_chain.as_ref(),
                        holder_key.as_deref(),
                    )?;
                    let resp = send_pipe_request(&pipe_name, &req)?;
                    print_guard_response(resp, json)?;
                    return Ok(());
                }
            }

            let loaded = load_and_verify_policy_bytes(
                &policy,
                policy_pubkey.as_deref(),
                policy_sig.as_deref(),
                cedar.as_deref(),
            )?;
            let policy_str = std::str::from_utf8(&loaded.policy_bytes)
                .with_context(|| format!("policy '{}' is not valid UTF-8", policy.display()))?;
            let compiled = CompiledPolicy::from_toml_str(policy_str)?;
            let cedar_eval =
                compile_cedar_optional(loaded.cedar_bytes.as_deref(), cedar.as_deref())?;
            if let Some(cli_iso) = isolation {
                let requested: IsolationLevel = cli_iso.into();
                let policy_iso = compiled.manifest.execution.isolation;
                if requested < policy_iso {
                    bail!(
                        "refusing to downgrade isolation from policy requirement {policy_iso:?} to {requested:?}"
                    );
                }
            }
            if !allow_workspace_control_files {
                enforce_control_file_firewall(
                    &ControlFileChecks {
                        cert: cert.as_deref(),
                        holder_key: holder_key.as_deref(),
                        revocation_file: revocation_file.as_deref(),
                        policy_sig: policy_sig.as_deref(),
                        policy_pubkey_set: policy_pubkey.is_some(),
                        cedar: cedar.as_deref(),
                        state_dir: state_dir.as_deref(),
                        seal_key_file: seal_key_file.as_deref(),
                        learn_out: if learn { learn_out.as_deref() } else { None },
                        check_runtime_state: !dry_run,
                        ..ControlFileChecks::for_policy(&policy)
                    },
                    base_dir.as_deref(),
                    &compiled,
                )?;
            }
            let baseline_manifest = compiled.manifest.clone();

            if learn {
                let mut rec = LearnRecorder::default();
                rec.record_executable(&executable, &args);
                let diff = rec.render_toml_diff(Some(&baseline_manifest));
                if let Some(ref out_p) = learn_out {
                    write_secret_file_owner_only(out_p, diff.as_bytes())?;
                } else {
                    eprintln!("{diff}");
                }
            }

            if dry_run {
                let resolved = resolve_exec_for_eval(&executable);
                let binary_info = inspect_binary_file(&resolved).ok();
                let pe_class = binary_info
                    .as_ref()
                    .map(|b| b.to_pe_class())
                    .unwrap_or(PeClass::NotPe);
                let action = ActionRequest::ProcessExec {
                    executable: resolved.to_string_lossy().into_owned(),
                    args,
                };
                let mut explained = evaluate_action_explained(
                    &compiled,
                    &action,
                    Some(ExecContext {
                        host_os: TargetOs::host(),
                        host_arch: TargetArch::host(),
                        pe_class,
                        binary_info,
                    }),
                );
                if let Some(ref cedar_evaluator) = cedar_eval {
                    if matches!(
                        explained.decision,
                        Decision::Allow | Decision::RequireApproval { .. }
                    ) {
                        let initial_phase = if compiled.manifest.session.is_some() {
                            "setup"
                        } else {
                            "run"
                        };
                        let effective_iso = isolation
                            .map(IsolationLevel::from)
                            .unwrap_or(compiled.manifest.execution.isolation);
                        let ctx = AbacContext {
                            principal: "agent".into(),
                            session_phase: initial_phase.into(),
                            isolation_tier: effective_iso.as_str().into(),
                            tainted: false,
                            host_os: std::env::consts::OS.into(),
                            host_arch: std::env::consts::ARCH.into(),
                        };
                        match cedar_evaluator.evaluate(&action, &ctx) {
                            Decision::Allow => {}
                            Decision::Deny { reason }
                            | Decision::RequireApproval { reason, .. } => {
                                explained.decision = Decision::Deny { reason };
                                explained.matched_rule = "cedar.abac".to_string();
                                explained.remediation = None;
                            }
                        }
                    }
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&explained)?);
                } else {
                    println!(
                        "dry_run decision={:?} rule={} unwrapped={:?}",
                        explained.decision, explained.matched_rule, explained.unwrapped_executable
                    );
                    if let Some(ref h) = explained.remediation {
                        println!("Remediation: {h}");
                    }
                }
                match explained.decision {
                    Decision::Allow => return Ok(()),
                    Decision::RequireApproval { .. } => {
                        flush_stdio();
                        std::process::exit(EXIT_APPROVAL_REQUIRED);
                    }
                    Decision::Deny { .. } => {
                        flush_stdio();
                        std::process::exit(EXIT_DENIED);
                    }
                }
            }

            if let Some(cli_iso) = isolation {
                let iso: IsolationLevel = cli_iso.into();
                if iso != IsolationLevel::Unisolated {
                    let caps = probe_capabilities()
                        .map_err(|rc| anyhow::anyhow!("capability probe failed rc={rc}"))?;
                    let l2_cfg = build_l2_runtime_config(&compiled)?;
                    select_backend_for_tier_configured(
                        iso,
                        &caps,
                        l2_cfg.as_ref(),
                        compiled
                            .manifest
                            .execution
                            .allow_degraded_linux_l1_without_userns,
                    )?;
                }
            }

            let seal_key_secret =
                load_seal_key_hex(seal_key, seal_key_file.as_deref(), seal_key_env.as_deref())?;
            let seal_key_hex_ref = seal_key_secret
                .as_ref()
                .map(|s| std::str::from_utf8(s.as_bytes()))
                .transpose()
                .context("seal key is not valid UTF-8")?;

            let cert_chain = load_cert_optional(cert.as_deref())?;
            let base_req = GuardRequest::RunTool {
                executable,
                args,
                working_dir: None,
                env_overrides: Vec::new(),
                cert_chain: cert_chain.clone(),
                approval_ticket_id: ticket,
            };
            let req = maybe_wrap_authenticated_request(
                base_req,
                cert_chain.as_ref(),
                holder_key.as_deref(),
            )?;
            let mut engine = init_guard_engine_with_policy_options(
                GuardInitOptions {
                    policy_path: &policy,
                    base_dir: base_dir.as_deref(),
                    state_dir: state_dir.as_deref(),
                    root_pubkey_hex: root_pubkey.as_deref(),
                    require_cert: cert.is_some() || root_pubkey.is_some(),
                    require_holder_pop: holder_key.is_some(),
                    seal_key_hex: seal_key_hex_ref,
                    revocation_file: revocation_file.as_deref(),
                },
                PolicySignatureOptions {
                    policy_pubkey: loaded.policy_pubkey,
                    policy_sig_path: policy_sig.as_deref(),
                    cedar_path: cedar.as_deref(),
                    preloaded_policy_bytes: Some(loaded.policy_bytes.as_slice()),
                    preloaded_cedar_bytes: loaded.cedar_bytes.as_deref(),
                },
            )?;
            drop(seal_key_secret);
            if let Some(cli_iso) = isolation {
                engine.set_isolation_override(cli_iso.into());
            }
            let resp = engine.handle_request(req);
            print_guard_response(resp, json)?;
        }
        Commands::Fetch {
            policy,
            pipe,
            base_dir,
            state_dir,
            method,
            grant,
            headers,
            body,
            ticket,
            root_pubkey,
            cert,
            holder_key,
            seal_key,
            seal_key_file,
            seal_key_env,
            revocation_file,
            allow_workspace_control_files,
            json,
            url,
        } => {
            if pipe.is_some() {
                let mut rejected_flags = Vec::new();
                if seal_key.is_some() || seal_key_file.is_some() || seal_key_env.is_some() {
                    rejected_flags.push("--seal-key/--seal-key-file/--seal-key-env");
                }
                if root_pubkey.is_some() {
                    rejected_flags.push("--root-pubkey");
                }
                if state_dir.is_some() {
                    rejected_flags.push("--state-dir");
                }
                if revocation_file.is_some() {
                    rejected_flags.push("--revocation-file");
                }
                if !rejected_flags.is_empty() {
                    bail!(
                        "local-only flag(s) {} cannot be combined with --pipe (guard daemon enforces its own policy and runtime configuration)",
                        rejected_flags.join(", ")
                    );
                }
            }
            let preloaded_policy_bytes = if pipe.is_none() {
                let bytes = read_file_bounded(&policy, "policy", MAX_POLICY_FILE_BYTES)?;
                let policy_str = std::str::from_utf8(&bytes)
                    .with_context(|| format!("policy '{}' is not valid UTF-8", policy.display()))?;
                let compiled = CompiledPolicy::from_toml_str(policy_str)?;
                if !allow_workspace_control_files {
                    enforce_control_file_firewall(
                        &ControlFileChecks {
                            cert: cert.as_deref(),
                            holder_key: holder_key.as_deref(),
                            revocation_file: revocation_file.as_deref(),
                            state_dir: state_dir.as_deref(),
                            seal_key_file: seal_key_file.as_deref(),
                            check_runtime_state: true,
                            ..ControlFileChecks::for_policy(&policy)
                        },
                        base_dir.as_deref(),
                        &compiled,
                    )?;
                }
                Some(bytes)
            } else {
                None
            };
            let parsed_hdrs = parse_headers(&headers)?;
            let body_b64 = body.map(|b| B64.encode(b.as_bytes()));
            let cert_chain = load_cert_optional(cert.as_deref())?;
            let base_req = GuardRequest::HttpFetch {
                method: method.into(),
                url,
                headers: parsed_hdrs,
                body_b64,
                grant_id: grant,
                timeout_ms: None,
                cert_chain: cert_chain.clone(),
                approval_ticket_id: ticket,
            };
            let req = maybe_wrap_authenticated_request(
                base_req,
                cert_chain.as_ref(),
                holder_key.as_deref(),
            )?;
            let resp = if let Some(pipe_name) = pipe {
                send_pipe_request(&pipe_name, &req)?
            } else {
                let seal_key_secret =
                    load_seal_key_hex(seal_key, seal_key_file.as_deref(), seal_key_env.as_deref())?;
                let seal_key_hex_ref = seal_key_secret
                    .as_ref()
                    .map(|s| std::str::from_utf8(s.as_bytes()))
                    .transpose()
                    .context("seal key is not valid UTF-8")?;
                let mut engine = init_guard_engine_with_policy_options(
                    GuardInitOptions {
                        policy_path: &policy,
                        base_dir: base_dir.as_deref(),
                        state_dir: state_dir.as_deref(),
                        root_pubkey_hex: root_pubkey.as_deref(),
                        require_cert: cert.is_some() || root_pubkey.is_some(),
                        require_holder_pop: holder_key.is_some(),
                        seal_key_hex: seal_key_hex_ref,
                        revocation_file: revocation_file.as_deref(),
                    },
                    PolicySignatureOptions {
                        preloaded_policy_bytes: preloaded_policy_bytes.as_deref(),
                        ..PolicySignatureOptions::default()
                    },
                )?;
                drop(seal_key_secret);
                engine.handle_request(req)
            };
            print_guard_response(resp, json)?;
        }
        Commands::CheckNet {
            policy,
            method,
            grant,
            json,
            url,
        } => handle_check_net(policy, method, grant, json, url)?,
        Commands::Policy(cmd) => handle_policy(cmd)?,
        Commands::Cert(cmd) => handle_cert(cmd)?,
        Commands::Vault(cmd) => handle_vault(cmd)?,
        Commands::Approve(cmd) => handle_approve(cmd)?,
        Commands::Audit(cmd) => handle_audit(cmd)?,
        Commands::Panic {
            log,
            reason,
            seal_key,
            seal_key_file,
            seal_key_env,
            json,
        } => handle_panic(log, reason, seal_key, seal_key_file, seal_key_env, json)?,
        Commands::Image(cmd) => handle_image(cmd)?,
        Commands::GuardServe {
            policy,
            pipe,
            base_dir,
            state_dir,
            root_pubkey,
            require_cert,
            require_holder_pop,
            seal_key,
            seal_key_file,
            seal_key_env,
            revocation_file,
            policy_pubkey,
            policy_sig,
            cedar,
            background,
            allow_workspace_control_files,
        } => {
            if require_holder_pop && root_pubkey.is_none() {
                bail!("--require-holder-pop requires --root-pubkey");
            }
            let loaded = load_and_verify_policy_bytes(
                &policy,
                policy_pubkey.as_deref(),
                policy_sig.as_deref(),
                cedar.as_deref(),
            )?;
            let policy_str = std::str::from_utf8(&loaded.policy_bytes)
                .with_context(|| format!("policy '{}' is not valid UTF-8", policy.display()))?;
            let compiled = CompiledPolicy::from_toml_str(policy_str)?;
            let _ = compile_cedar_optional(loaded.cedar_bytes.as_deref(), cedar.as_deref())?;
            if !allow_workspace_control_files {
                enforce_control_file_firewall(
                    &ControlFileChecks {
                        revocation_file: revocation_file.as_deref(),
                        policy_sig: policy_sig.as_deref(),
                        policy_pubkey_set: policy_pubkey.is_some(),
                        cedar: cedar.as_deref(),
                        state_dir: state_dir.as_deref(),
                        seal_key_file: seal_key_file.as_deref(),
                        check_runtime_state: true,
                        ..ControlFileChecks::for_policy(&policy)
                    },
                    base_dir.as_deref(),
                    &compiled,
                )?;
            }
            let raw_seal_key_used = seal_key.is_some();
            let seal_key_secret =
                load_seal_key_hex(seal_key, seal_key_file.as_deref(), seal_key_env.as_deref())?;
            if background {
                let exe = std::env::current_exe()?;
                let (bg_args, pass_seal_env) =
                    build_guard_serve_background_args(&GuardServeBgConfig {
                        policy: &policy,
                        pipe: &pipe,
                        base_dir: base_dir.as_deref(),
                        state_dir: state_dir.as_deref(),
                        root_pubkey: root_pubkey.as_deref(),
                        require_cert,
                        require_holder_pop,
                        seal_key_file: seal_key_file.as_deref(),
                        seal_key_env: seal_key_env.as_deref(),
                        raw_seal_key_used,
                        revocation_file: revocation_file.as_deref(),
                        policy_pubkey: policy_pubkey.as_deref(),
                        policy_sig: policy_sig.as_deref(),
                        cedar: cedar.as_deref(),
                        allow_workspace_control_files,
                    });
                let mut cmd = Command::new(exe);
                cmd.args(&bg_args);
                if pass_seal_env {
                    if let Some(ref sk_secret) = seal_key_secret {
                        let sk_str = std::str::from_utf8(sk_secret.as_bytes())
                            .context("seal key is not valid UTF-8")?;
                        cmd.env("WARDLINE_SEAL_KEY", sk_str);
                    }
                }
                let child = cmd
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;
                drop(seal_key_secret);
                println!("guard_daemon_pid={}", child.id());
                return Ok(());
            }
            let seal_key_hex_ref = seal_key_secret
                .as_ref()
                .map(|s| std::str::from_utf8(s.as_bytes()))
                .transpose()
                .context("seal key is not valid UTF-8")?;
            let mut engine = init_guard_engine_with_policy_options(
                GuardInitOptions {
                    policy_path: &policy,
                    base_dir: base_dir.as_deref(),
                    state_dir: state_dir.as_deref(),
                    root_pubkey_hex: root_pubkey.as_deref(),
                    require_cert: require_cert || require_holder_pop || root_pubkey.is_some(),
                    require_holder_pop,
                    seal_key_hex: seal_key_hex_ref,
                    revocation_file: revocation_file.as_deref(),
                },
                PolicySignatureOptions {
                    policy_pubkey: loaded.policy_pubkey,
                    policy_sig_path: policy_sig.as_deref(),
                    cedar_path: cedar.as_deref(),
                    preloaded_policy_bytes: Some(loaded.policy_bytes.as_slice()),
                    preloaded_cedar_bytes: loaded.cedar_bytes.as_deref(),
                },
            )?;
            drop(seal_key_secret);
            let stop = Arc::new(AtomicBool::new(false));
            let _ = wardline_guard::install_shutdown_handler(Arc::clone(&stop));
            eprintln!("{} serving {}", wardline_guard::guard_banner(), pipe);
            serve_hardened_pipe(&pipe, &mut engine, stop, None, None)?;
        }
        Commands::Mcp {
            action,
            pipe,
            cert,
            holder_key,
            learn,
            policy,
            learn_out,
        } => handle_mcp(action, pipe, cert, holder_key, learn, policy, learn_out)?,
        Commands::Escrow(cmd) => handle_escrow(cmd)?,
        Commands::Session(cmd) => handle_session(cmd)?,
        Commands::Scan {
            path,
            max_files,
            max_file_bytes,
            json,
            fail_on_findings,
        } => handle_scan(path, max_files, max_file_bytes, json, fail_on_findings)?,
        Commands::Subagent(cmd) => handle_subagent(cmd)?,
        Commands::Completion { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "wardline", &mut std::io::stdout());
        }
        Commands::Demo { json } => handle_demo(json)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_core_and_phase2_subcommands() {
        let cli = Cli::try_parse_from([
            "wardline",
            "run",
            "--policy",
            "schemas/wardline.v1.toml",
            "--pipe",
            r"\\.\pipe\wardline_guard",
            "--dry-run",
            "--isolation",
            "l1.5",
            "--learn",
            "--json",
            "C:\\Windows\\System32\\whoami.exe",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Run {
                json: true,
                dry_run: true,
                learn: true,
                pipe: Some(_),
                ..
            }
        ));

        for argv in [
            vec![
                "wardline",
                "policy",
                "show",
                "--policy",
                "schemas/wardline.v1.toml",
                "--json",
            ],
            vec![
                "wardline",
                "policy",
                "eval-exec",
                "--policy",
                "schemas/wardline.v1.toml",
                "whoami.exe",
            ],
            vec!["wardline", "policy", "schema"],
            vec!["wardline", "policy", "schema", "generate"],
            vec![
                "wardline",
                "policy",
                "schema",
                "check",
                "schemas/wardline.v1.toml",
                "--json",
            ],
            vec!["wardline", "policy", "generate", "--profile", "strict"],
            vec![
                "wardline", "policy", "diff", "old.toml", "new.toml", "--json",
            ],
            vec![
                "wardline",
                "policy",
                "reload",
                "--cert",
                "c.json",
                "--holder-key",
                "h.seed",
                "--json",
            ],
            vec![
                "wardline",
                "check-net",
                "--policy",
                "schemas/wardline.v1.toml",
                "https://api.github.com/user",
            ],
            vec!["wardline", "cert", "inspect", "--cert", "c.json"],
            vec!["wardline", "cert", "list", "--state-dir", ".wardline"],
            vec![
                "wardline",
                "cert",
                "issue",
                "--seed-file",
                "root.seed",
                "--holder-pubkey",
                "00",
                "--subject",
                "org/team-a",
                "--budget",
                "4096",
                "--methods",
                "GET,HEAD",
                "--scope",
                "net:https://api.github.com/**",
                "--out",
                "c.json",
            ],
            vec![
                "wardline",
                "cert",
                "delegate",
                "--seed-file",
                "mid.seed",
                "--parent",
                "p.json",
                "--holder-pubkey",
                "00",
                "--subject",
                "org/team-a/worker",
                "--budget",
                "2048",
                "--methods",
                "GET",
                "--scope",
                "net:GET:https://api.github.com/repos/**",
                "--out",
                "child.json",
            ],
            vec![
                "wardline",
                "cert",
                "revoke",
                "--state-dir",
                ".wardline",
                "--prefix",
                "org/team-a",
                "--reason",
                "offboarded",
            ],
            vec!["wardline", "vault", "rotate", "--state-dir", ".wardline"],
            vec![
                "wardline",
                "vault",
                "set",
                "--grant-id",
                "g",
                "--host",
                "api.github.com",
                "--value-file",
                "secret.txt",
            ],
            vec![
                "wardline",
                "vault",
                "revoke",
                "--state-dir",
                ".wardline",
                "--grant-id",
                "g",
                "--json",
            ],
            vec!["wardline", "approve", "watch", "--max-polls", "1", "--json"],
            vec!["wardline", "audit", "keygen", "--json"],
            vec![
                "wardline",
                "audit",
                "checkpoint",
                "--log",
                "a.wlog",
                "--out-dir",
                ".",
                "--json",
            ],
            vec![
                "wardline",
                "audit",
                "events",
                "--log",
                "a.wlog",
                "--rule",
                "execution.deny_lolbins",
                "--cert",
                "00000000-0000-0000-0000-000000000001",
                "--since",
                "5m",
                "--until",
                "1700000000000",
                "--limit",
                "5",
            ],
            vec!["wardline", "audit", "stats", "--log", "a.wlog", "--json"],
            vec![
                "wardline",
                "audit",
                "export",
                "--log",
                "a.wlog",
                "--format",
                "csv",
                "--event",
                "exec",
                "--decision",
                "deny",
                "--session-id",
                "s1",
                "--rule",
                "execution.deny_lolbins",
                "--cert",
                "00000000-0000-0000-0000-000000000001",
                "--since",
                "24h",
                "--limit",
                "10",
            ],
            vec![
                "wardline", "audit", "proof", "--log", "a.wlog", "--index", "0",
            ],
            vec![
                "wardline",
                "audit",
                "tail",
                "--log",
                "a.wlog",
                "--lines",
                "10",
                "--follow",
                "--max-polls",
                "2",
                "--interval-ms",
                "100",
                "--since-ms",
                "1",
                "--until-ms",
                "9",
                "--since",
                "1h",
                "--until",
                "2026-01-02T03:04:05Z",
                "--seal-pubkey",
                "00",
                "--session",
                "s1",
                "--action",
                "exec",
                "--decision",
                "deny",
                "--raw",
                "--no-color",
            ],
            vec![
                "wardline",
                "escrow",
                "begin",
                "--label",
                "refactor",
                "--cert",
                "c.json",
                "--holder-key",
                "h.seed",
                "--json",
            ],
            vec!["wardline", "escrow", "status", "--json"],
            vec![
                "wardline",
                "escrow",
                "commit",
                "--cert",
                "c.json",
                "--holder-key",
                "h.seed",
                "--json",
            ],
            vec![
                "wardline",
                "escrow",
                "rollback",
                "--cert",
                "c.json",
                "--holder-key",
                "h.seed",
                "--json",
            ],
            vec![
                "wardline",
                "session",
                "advance",
                "--cert",
                "c.json",
                "--holder-key",
                "h.seed",
                "run",
                "--json",
            ],
            vec!["wardline", "completion", "bash"],
            vec!["wardline", "completion", "powershell"],
            vec!["wardline", "panic", "--log", "a.wlog", "--reason", "drill"],
            vec![
                "wardline", "image", "verify", "--dir", "img", "--pubkey", "00",
            ],
            vec![
                "wardline",
                "mcp",
                "serve",
                "--pipe",
                r"\\.\pipe\wardline_guard",
                "--cert",
                "c.json",
                "--holder-key",
                "h.seed",
            ],
            vec!["wardline", "mcp", "--pipe", r"\\.\pipe\wardline_guard"],
            vec![
                "wardline",
                "mcp",
                "wrap",
                "--name",
                "demo",
                "--allow-unisolated-fallback",
                "--",
                "node",
                "srv.js",
            ],
            vec![
                "wardline",
                "mcp",
                "call",
                "--cert",
                "c.json",
                "--holder-key",
                "h.seed",
                "wardline_learn",
                "--args",
                "{}",
                "--json",
            ],
            vec![
                "wardline",
                "mcp",
                "call",
                "wardline_learn",
                "--args-json",
                "{}",
                "--json",
            ],
            vec!["wardline", "mcp", "servers", "list"],
            vec![
                "wardline",
                "guard-serve",
                "--policy",
                "schemas/wardline.v1.toml",
                "--require-holder-pop",
                "--allow-workspace-control-files",
            ],
            vec![
                "wardline",
                "fetch",
                "--policy",
                "schemas/wardline.v1.toml",
                "--holder-key",
                "h.seed",
                "--allow-workspace-control-files",
                "https://api.github.com/user",
            ],
            vec!["wardline", "demo", "--json"],
        ] {
            assert!(
                Cli::try_parse_from(argv.clone()).is_ok(),
                "failed parsing {argv:?}"
            );
        }

        let scope = parse_scope_spec("net:api.github.com:/repos").unwrap();
        assert_eq!(
            scope,
            CapabilityScope::Net {
                host_pattern: "api.github.com".into(),
                path_prefix: "/repos".into(),
                methods: Vec::new(),
            }
        );

        let url_scope = parse_scope_spec("net:https://api.github.com/**").unwrap();
        assert_eq!(
            url_scope,
            CapabilityScope::Net {
                host_pattern: "api.github.com".into(),
                path_prefix: "/".into(),
                methods: Vec::new(),
            }
        );

        let inline_scope =
            parse_scope_spec("net:GET,HEAD:https://api.github.com/repos/**").unwrap();
        assert_eq!(
            inline_scope,
            CapabilityScope::Net {
                host_pattern: "api.github.com".into(),
                path_prefix: "/repos".into(),
                methods: vec![NetMethod::Get, NetMethod::Head],
            }
        );

        let fallback_scope = parse_scope_spec_with_methods(
            "net:https://api.github.com/v1/**",
            &[NetMethod::Get, NetMethod::Post],
        )
        .unwrap();
        assert_eq!(
            fallback_scope,
            CapabilityScope::Net {
                host_pattern: "api.github.com".into(),
                path_prefix: "/v1".into(),
                methods: vec![NetMethod::Get, NetMethod::Post],
            }
        );

        let schema = generate_policy_schema_json();
        assert_eq!(
            schema["properties"]["filesystem"]["properties"]["workspace_mode"]["enum"][3],
            "escrow"
        );
        assert!(schema["properties"]["provenance"].is_object());
    }

    #[test]
    fn exit_code_classification_for_run_tool_and_mcp_errors() {
        assert_eq!(
            run_tool_exit_code(&serde_json::json!({
                "status": "Ok",
                "exit_code": 0,
                "timed_out": false,
                "oom_killed": false,
            })),
            Some(EXIT_OK)
        );
        assert_eq!(
            run_tool_exit_code(&serde_json::json!({
                "status": "Ok",
                "exit_code": 42,
                "timed_out": false,
                "oom_killed": false,
            })),
            Some(42)
        );
        assert_eq!(
            run_tool_exit_code(&serde_json::json!({
                "status": "TimeoutKilled",
                "exit_code": 0,
                "timed_out": true,
                "oom_killed": false,
            })),
            Some(124)
        );
        assert_eq!(
            run_tool_exit_code(&serde_json::json!({
                "status": "TimeoutKilled",
                "exit_code": 137,
                "timed_out": true,
                "oom_killed": false,
            })),
            Some(124)
        );
        assert_eq!(
            run_tool_exit_code(&serde_json::json!({
                "status": "TimeoutKilled",
                "exit_code": 0xC000_013Au64,
                "timed_out": true,
                "oom_killed": false,
            })),
            Some(124)
        );
        assert_eq!(
            run_tool_exit_code(&serde_json::json!({
                "status": "MemoryLimit",
                "exit_code": 0,
                "timed_out": false,
                "oom_killed": true,
            })),
            Some(137)
        );
        assert_eq!(
            run_tool_exit_code(&serde_json::json!({
                "status": "MemoryLimit",
                "exit_code": 1,
                "timed_out": false,
                "oom_killed": true,
            })),
            Some(137)
        );
        assert_eq!(
            run_tool_exit_code(&serde_json::json!({
                "status": "MemoryLimit",
                "exit_code": 0xC000_013Au64,
                "timed_out": false,
                "oom_killed": true,
            })),
            Some(137)
        );
        assert_eq!(
            run_tool_exit_code(&serde_json::json!({
                "status": "Spawn",
                "exit_code": 0,
                "timed_out": false,
                "oom_killed": false,
            })),
            Some(EXIT_RUNTIME_ERROR)
        );
        assert_eq!(
            run_tool_exit_code(&serde_json::json!({"status_code": 200})),
            None
        );

        assert_eq!(
            mcp_tool_error_exit_code(&serde_json::json!({
                "result": {
                    "isError": true,
                    "content": [{ "type": "text", "text": "{\"error_kind\":\"approval_required\"}" }]
                }
            })),
            EXIT_APPROVAL_REQUIRED
        );
        assert_eq!(
            mcp_tool_error_exit_code(&serde_json::json!({
                "result": {
                    "isError": true,
                    "content": [{ "type": "text", "text": "{\"error_kind\":\"denied\"}" }]
                }
            })),
            EXIT_DENIED
        );
        assert_eq!(
            mcp_tool_error_exit_code(&serde_json::json!({
                "result": {
                    "isError": true,
                    "content": [{ "type": "text", "text": "{\"error_kind\":\"runtime_error\"}" }]
                }
            })),
            EXIT_RUNTIME_ERROR
        );
    }

    #[test]
    fn parse_time_spec_ms_supports_epoch_relative_and_rfc3339() {
        let now_ms = 1_767_323_045_000u64;
        assert_eq!(
            parse_time_spec_ms("1700000000000", now_ms).unwrap(),
            1_700_000_000_000
        );
        assert_eq!(parse_time_spec_ms("30s", now_ms).unwrap(), now_ms - 30_000);
        assert_eq!(
            parse_time_spec_ms("5m", now_ms).unwrap(),
            now_ms - 5 * 60_000
        );
        assert_eq!(
            parse_time_spec_ms("24h", now_ms).unwrap(),
            now_ms - 24 * 3_600_000
        );
        assert_eq!(
            parse_time_spec_ms("7d", now_ms).unwrap(),
            now_ms - 7 * 86_400_000
        );

        // 2026-01-02T03:04:05Z == 1767323045000 ms
        assert_eq!(
            parse_time_spec_ms("2026-01-02T03:04:05Z", now_ms).unwrap(),
            1_767_323_045_000
        );
        // Fractional milliseconds
        assert_eq!(
            parse_time_spec_ms("2026-01-02T03:04:05.25Z", now_ms).unwrap(),
            1_767_323_045_250
        );
        // Positive offset: 08:34:05+05:30 == 03:04:05Z
        assert_eq!(
            parse_time_spec_ms("2026-01-02T08:34:05+05:30", now_ms).unwrap(),
            1_767_323_045_000
        );
        // Negative offset: 2026-01-01T22:04:05-05:00 == 2026-01-02T03:04:05Z
        assert_eq!(
            parse_time_spec_ms("2026-01-01T22:04:05-05:00", now_ms).unwrap(),
            1_767_323_045_000
        );
        // Leap day 2024-02-29 valid, 2026-02-29 invalid
        assert!(parse_time_spec_ms("2024-02-29T00:00:00Z", now_ms).is_ok());
        assert!(parse_time_spec_ms("2026-02-29T00:00:00Z", now_ms).is_err());
        assert!(parse_time_spec_ms("not-a-time", now_ms).is_err());
    }

    #[test]
    fn control_file_firewall_rejects_policy_and_cert_inside_write_root() {
        let root = std::env::temp_dir().join(format!("wardline_cf_fw_{}", Uuid::new_v4()));
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();

        let outside_policy = root.join("wardline.toml");
        let inside_policy = workspace.join("wardline.toml");
        let inside_cert = workspace.join("cert.json");
        let outside_cert = root.join("cert.json");

        let toml_src = r#"
version = 1
name = "cf-firewall-test"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#;
        std::fs::write(&outside_policy, toml_src).unwrap();
        std::fs::write(&inside_policy, toml_src).unwrap();
        std::fs::write(&inside_cert, "{}").unwrap();
        std::fs::write(&outside_cert, "{}").unwrap();

        let compiled = CompiledPolicy::from_toml_str(toml_src).unwrap();

        // Policy & cert outside workspace_write are allowed
        assert!(
            reject_control_files_in_workspace(&outside_policy, Some(&workspace), &compiled).is_ok()
        );
        assert!(reject_control_file_in_workspace(
            "cert",
            &outside_cert,
            Some(&workspace),
            &compiled
        )
        .is_ok());

        // Policy & cert inside workspace_write are rejected
        let err = reject_control_files_in_workspace(&inside_policy, Some(&workspace), &compiled)
            .unwrap_err();
        assert!(err.to_string().contains("--allow-workspace-control-files"));
        let cert_err =
            reject_control_file_in_workspace("cert", &inside_cert, Some(&workspace), &compiled)
                .unwrap_err();
        assert!(cert_err.to_string().contains("refusing to load cert"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn operator_cert_loader_supports_json_and_cbor_and_validates_holder_pubkey() {
        let dir = std::env::temp_dir().join(format!("wardline_op_cert_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let root_auth = CertAuthority::from_seed([0x11u8; 32]);
        let holder_seed = [0x22u8; 32];
        let holder_auth = CertAuthority::from_seed(holder_seed);
        let wrong_seed = [0x33u8; 32];

        let now = unix_now_secs();
        let chain = root_auth
            .issue_root(
                "mcp-op",
                holder_auth.public_key_bytes(),
                now,
                now + 3600,
                IsolationLevel::L1,
                None,
                1,
                vec![CapabilityScope::FsRead { root: ".".into() }],
            )
            .unwrap();

        let json_cert = dir.join("cert.json");
        let cbor_cert = dir.join("cert.cbor");
        let holder_seed_path = dir.join("holder.seed");
        let wrong_seed_path = dir.join("wrong.seed");

        std::fs::write(&json_cert, serde_json::to_vec_pretty(&chain).unwrap()).unwrap();
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(&chain, &mut cbor_bytes).unwrap();
        std::fs::write(&cbor_cert, &cbor_bytes).unwrap();
        std::fs::write(&holder_seed_path, hex::encode(holder_seed)).unwrap();
        std::fs::write(&wrong_seed_path, hex::encode(wrong_seed)).unwrap();

        let (loaded_json, seed_json) =
            load_operator_cert_and_seed(Some(&json_cert), Some(&holder_seed_path)).unwrap();
        assert_eq!(loaded_json.unwrap(), chain);
        assert_eq!(seed_json.unwrap(), holder_seed);

        let (loaded_cbor, seed_cbor) =
            load_operator_cert_and_seed(Some(&cbor_cert), Some(&holder_seed_path)).unwrap();
        assert_eq!(loaded_cbor.unwrap(), chain);
        assert_eq!(seed_cbor.unwrap(), holder_seed);

        let mismatch_err =
            load_operator_cert_and_seed(Some(&cbor_cert), Some(&wrong_seed_path)).unwrap_err();
        assert!(mismatch_err
            .to_string()
            .contains("does not match leaf WardCert holder_pubkey"));

        let missing_cert_err =
            load_operator_cert_and_seed(None, Some(&holder_seed_path)).unwrap_err();
        assert!(missing_cert_err
            .to_string()
            .contains("--holder-key requires --cert"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parses_v1_init_integrate_proxy_replay_http_and_console_subcommands() {
        for argv in [
            vec![
                "wardline",
                "init",
                "--workspace",
                ".",
                "--out",
                "out.toml",
                "--profile",
                "strict",
                "--dry-run",
                "--json",
            ],
            vec![
                "wardline",
                "integrate",
                "claude-code",
                "--policy",
                "p.toml",
                "--json",
            ],
            vec![
                "wardline",
                "integrate",
                "--agent",
                "cursor",
                "--policy",
                "p.toml",
                "--write",
                ".cursor/mcp.json",
            ],
            vec!["wardline", "integrate", "vscode", "--policy", "p.toml"],
            vec!["wardline", "integrate", "windsurf", "--policy", "p.toml"],
            vec!["wardline", "integrate", "codex", "--policy", "p.toml"],
            vec![
                "wardline",
                "proxy",
                "--policy",
                "p.toml",
                "--bind",
                "127.0.0.1:0",
                "--no-connect",
                "--once-check",
                "--json",
            ],
            vec![
                "wardline",
                "policy",
                "diff",
                "--old",
                "old.toml",
                "--new",
                "new.toml",
                "--semantic",
                "--fail-on-loosened",
                "--json",
            ],
            vec![
                "wardline",
                "policy",
                "replay",
                "--log",
                "audit.wlog",
                "--policy",
                "candidate.toml",
                "--fail-on-newly-denied",
                "--json",
            ],
            vec![
                "wardline",
                "mcp",
                "serve-http",
                "--bind",
                "127.0.0.1:0",
                "--allow-origin",
                "http://localhost:3000",
                "--once-check",
                "--json",
            ],
            vec![
                "wardline",
                "console",
                "--tui",
                "--once",
                "--log",
                "audit.wlog",
                "--refresh-ms",
                "500",
            ],
        ] {
            assert!(
                Cli::try_parse_from(argv.clone()).is_ok(),
                "failed parsing {argv:?}"
            );
        }
    }

    #[test]
    fn replay_frame_converter_parses_actions_and_deduplicates_paired_daemon_events() {
        let mk_frame = |seq: u64, event: AuditEvent| AuditFrame {
            seq,
            prev_hash: [0u8; 32],
            timestamp_unix_ms: 1_700_000_000_000 + seq,
            arch: TargetArch::host(),
            event,
            record_hash: [0u8; 32],
            seal_signature: None,
        };

        let frames = vec![
            mk_frame(
                0,
                AuditEvent::PolicyDecision {
                    action: "exec:powershell.exe".into(),
                    decision: "deny".into(),
                    reason: "lolbin".into(),
                    rule_id: None,
                    cert_id: None,
                },
            ),
            // Duplicate daemon outcome immediately following PolicyDecision -> deduplicated.
            mk_frame(
                1,
                AuditEvent::ActionOutcome {
                    action_id: "a1".into(),
                    session_id: "s1".into(),
                    action: "exec:powershell.exe".into(),
                    decision: "deny".into(),
                    reason: "lolbin".into(),
                    exit_code: None,
                    rule_id: None,
                    cert_id: None,
                },
            ),
            // Standalone allowed exec outcome -> kept.
            mk_frame(
                2,
                AuditEvent::ActionOutcome {
                    action_id: "a2".into(),
                    session_id: "s1".into(),
                    action: "exec:cargo".into(),
                    decision: "allow".into(),
                    reason: "ok".into(),
                    exit_code: Some(0),
                    rule_id: None,
                    cert_id: None,
                },
            ),
            // Paired net ActionOutcome + EgressRequest -> keep EgressRequest with exact POST method.
            mk_frame(
                3,
                AuditEvent::ActionOutcome {
                    action_id: "a3".into(),
                    session_id: "s1".into(),
                    action: "net:https://api.github.com/repos".into(),
                    decision: "allow".into(),
                    reason: "egress completed".into(),
                    exit_code: Some(200),
                    rule_id: None,
                    cert_id: None,
                },
            ),
            mk_frame(
                4,
                AuditEvent::EgressRequest {
                    method: "Post".into(),
                    destination: "https://api.github.com/repos".into(),
                    status: 200,
                    bytes_transferred: 64,
                    rule_id: None,
                    cert_id: None,
                },
            ),
            mk_frame(
                5,
                AuditEvent::PolicyDecision {
                    action: "fs_write:./out/report.txt".into(),
                    decision: "allow".into(),
                    reason: "ok".into(),
                    rule_id: None,
                    cert_id: None,
                },
            ),
        ];

        let records = frames_to_replay_records(&frames);
        assert_eq!(records.len(), 4);
        assert_eq!(
            records[0].action,
            ReplayAction::Exec {
                executable: "powershell.exe".into(),
                args: Vec::new(),
            }
        );
        assert_eq!(
            records[1].action,
            ReplayAction::Exec {
                executable: "cargo".into(),
                args: Vec::new(),
            }
        );
        assert_eq!(
            records[2].action,
            ReplayAction::Http {
                method: NetMethod::Post,
                url: "https://api.github.com/repos".into(),
            }
        );
        assert_eq!(
            records[3].action,
            ReplayAction::FsWrite {
                path: "./out/report.txt".into(),
            }
        );
    }

    #[test]
    fn cli_parses_v11_scan_subagent_policy_sig_test_bundle_siem_and_mcp_gateway_subcommands() {
        for argv in [
            vec![
                "wardline",
                "scan",
                ".",
                "--max-files",
                "100",
                "--max-file-bytes",
                "65536",
                "--json",
                "--fail-on-findings",
            ],
            vec![
                "wardline",
                "policy",
                "test",
                "--policy",
                "p.toml",
                "--suite",
                "tests.toml",
                "--json",
            ],
            vec![
                "wardline",
                "policy",
                "sign",
                "--policy",
                "p.toml",
                "--signing-key-file",
                "sign.seed",
                "--subject",
                "org-sec",
                "--cedar",
                "rules.cedar",
                "--ttl-secs",
                "3600",
                "--out",
                "p.toml.sig.json",
                "--json",
            ],
            vec![
                "wardline",
                "policy",
                "verify-sig",
                "--policy",
                "p.toml",
                "--pubkey-hex",
                "00",
                "--sig",
                "p.toml.sig.json",
                "--cedar",
                "rules.cedar",
                "--json",
            ],
            vec![
                "wardline",
                "run",
                "--policy",
                "p.toml",
                "--policy-pubkey",
                "00",
                "--policy-sig",
                "p.toml.sig.json",
                "--dry-run",
                "whoami.exe",
            ],
            vec![
                "wardline",
                "guard-serve",
                "--policy",
                "p.toml",
                "--policy-pubkey",
                "00",
                "--policy-sig",
                "p.toml.sig.json",
            ],
            vec![
                "wardline", "audit", "export", "--log", "a.wlog", "--format", "cef",
            ],
            vec![
                "wardline", "audit", "export", "--log", "a.wlog", "--format", "ocsf",
            ],
            vec![
                "wardline", "audit", "export", "--log", "a.wlog", "--format", "otlp",
            ],
            vec![
                "wardline", "audit", "export", "--log", "a.wlog", "--format", "syslog",
            ],
            vec![
                "wardline",
                "audit",
                "bundle",
                "create",
                "--log",
                "a.wlog",
                "--out",
                "b.json",
                "--signing-key-file",
                "sign.seed",
                "--policy",
                "p.toml",
                "--seal-pubkey-hex",
                "00",
                "--json",
            ],
            vec![
                "wardline",
                "audit",
                "bundle",
                "verify",
                "--bundle",
                "b.json",
                "--pubkey-hex",
                "00",
                "--json",
            ],
            vec![
                "wardline",
                "subagent",
                "spawn",
                "--label",
                "worker-1",
                "--parent",
                "root",
                "--max-actions",
                "50",
                "--phase",
                "setup",
                "--isolated-escrow",
                "--cert-file",
                "c.json",
                "--holder-key-file",
                "h.seed",
                "--json",
            ],
            vec![
                "wardline",
                "subagent",
                "list",
                "--cert-file",
                "c.json",
                "--holder-key-file",
                "h.seed",
                "--json",
            ],
            vec![
                "wardline",
                "subagent",
                "revoke",
                "--agent-id",
                "sub-1",
                "--reason",
                "done",
                "--cert-file",
                "c.json",
                "--holder-key-file",
                "h.seed",
                "--json",
            ],
            vec![
                "wardline",
                "mcp",
                "pins",
                "list",
                "--file",
                "pins.json",
                "--server",
                "docs",
                "--json",
            ],
            vec![
                "wardline",
                "mcp",
                "pins",
                "clear",
                "--file",
                "pins.json",
                "--server",
                "docs",
            ],
            vec![
                "wardline",
                "mcp",
                "gateway",
                "--policy",
                "p.toml",
                "--pins",
                "pins.json",
                "--vault",
                ".wardline/vault",
                "--strict-pins",
                "--allow-poisoned",
                "--server",
                "docs=node server.js",
            ],
        ] {
            assert!(
                Cli::try_parse_from(argv.clone()).is_ok(),
                "failed parsing v1.1 command {argv:?}"
            );
        }

        let spec = parse_gateway_server_spec("docs=node srv.js --port 8080").unwrap();
        assert_eq!(spec.name, "docs");
        assert_eq!(spec.command, "node");
        assert_eq!(spec.args, vec!["srv.js", "--port", "8080"]);
        assert!(parse_gateway_server_spec("no_equals").is_err());
        assert!(parse_gateway_server_spec("=node").is_err());
        assert!(parse_gateway_server_spec("docs=   ").is_err());
    }

    #[test]
    fn stdio_upstream_rpc_enforces_id_matching_server_request_reply_and_skip_cap() {
        // 1. Notifications (no id, or id:null + method) and server-initiated requests (method + id,
        //    even colliding with expected_id) are handled without returning premature Value::Null.
        let frames = concat!(
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"level\":\"info\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"notifications/progress\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"roots/list\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":\"srv-ping\",\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"ok\"}]}}\n"
        );
        let mut stdout_reader = std::io::Cursor::new(frames.as_bytes());
        let mut stdin_buf = Vec::new();
        let res = StdioUpstreamBackend::read_rpc_response_io(
            &mut stdout_reader,
            &mut stdin_buf,
            "demo",
            2,
        )
        .expect("must return matching id=2 response");
        assert_eq!(res["tools"][0]["name"], "ok");

        // Verify -32601 error replies were emitted for both server-initiated requests.
        let written = String::from_utf8(stdin_buf).expect("utf8 replies");
        let replies: Vec<serde_json::Value> = written
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json reply"))
            .collect();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["id"], 2);
        assert_eq!(replies[0]["error"]["code"], -32601);
        assert_eq!(replies[1]["id"], "srv-ping");
        assert_eq!(replies[1]["error"]["code"], -32601);

        // 2. Mismatched response ID fails closed with Fatal error.
        let mismatch = "{\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{}}\n";
        let mut mismatch_reader = std::io::Cursor::new(mismatch.as_bytes());
        let mut dummy_stdin = Vec::new();
        let err = StdioUpstreamBackend::read_rpc_response_io(
            &mut mismatch_reader,
            &mut dummy_stdin,
            "demo",
            2,
        )
        .expect_err("mismatched response id must fail closed");
        assert!(
            matches!(err, RpcCallError::Fatal(ref msg) if msg.contains("id mismatch")),
            "expected Fatal id mismatch, got {err:?}"
        );

        // 3. Exceeding MAX_SKIPPED_FRAMES fails closed with Fatal error.
        let mut flood = String::new();
        for _ in 0..=MAX_SKIPPED_FRAMES {
            flood.push_str("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\"}\n");
        }
        flood.push_str("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n");
        let mut flood_reader = std::io::Cursor::new(flood.as_bytes());
        let mut flood_stdin = Vec::new();
        let flood_err = StdioUpstreamBackend::read_rpc_response_io(
            &mut flood_reader,
            &mut flood_stdin,
            "demo",
            2,
        )
        .expect_err("exceeding MAX_SKIPPED_FRAMES must fail closed");
        assert!(
            matches!(flood_err, RpcCallError::Fatal(ref msg) if msg.contains("skipped frames")),
            "expected Fatal skipped-frame cap error, got {flood_err:?}"
        );
    }

    #[test]
    fn cli_parses_s5c_hook_secret_file_env_unpinned_bundle_and_default_ipc_endpoint() {
        let expected_pipe = wardline_guard::default_ipc_endpoint();

        let gs = Cli::try_parse_from(["wardline", "guard-serve", "--policy", "p.toml"]).unwrap();
        match gs.command {
            Commands::GuardServe { pipe, .. } => assert_eq!(pipe, expected_pipe),
            _ => panic!("expected GuardServe"),
        }

        let cons = Cli::try_parse_from(["wardline", "console", "--once"]).unwrap();
        match cons.command {
            Commands::Console(args) => assert_eq!(args.pipe, expected_pipe),
            _ => panic!("expected Console"),
        }

        for argv in [
            vec![
                "wardline",
                "hook",
                "pre-tool-use",
                "--policy",
                "p.toml",
                "--tool",
                "bash",
                "--command",
                "cargo test",
            ],
            vec![
                "wardline",
                "hook",
                "pre-tool-use",
                "--policy",
                "p.toml",
                "--base-dir",
                ".",
                "--tool",
                "write",
                "--path",
                "out/a.txt",
            ],
            vec![
                "wardline",
                "hook",
                "pre-tool-use",
                "--policy",
                "p.toml",
                "--tool",
                "webfetch",
                "--url",
                "https://api.github.com/user",
            ],
            vec![
                "wardline",
                "run",
                "--policy",
                "p.toml",
                "--seal-key-file",
                "seal.key",
                "--dry-run",
                "whoami",
            ],
            vec![
                "wardline",
                "fetch",
                "--policy",
                "p.toml",
                "--seal-key-env",
                "WARDLINE_SEAL_KEY",
                "https://api.github.com/user",
            ],
            vec![
                "wardline",
                "panic",
                "--log",
                "a.wlog",
                "--seal-key-file",
                "seal.key",
            ],
            vec![
                "wardline",
                "guard-serve",
                "--policy",
                "p.toml",
                "--seal-key-file",
                "seal.key",
            ],
            vec![
                "wardline",
                "audit",
                "checkpoint",
                "--log",
                "a.wlog",
                "--seal-key-env",
                "WARDLINE_SEAL_KEY",
            ],
            vec![
                "wardline",
                "audit",
                "bundle",
                "verify",
                "--bundle",
                "b.json",
                "--allow-unpinned-signer",
            ],
            vec![
                "wardline",
                "policy",
                "sign",
                "--policy",
                "p.toml",
                "--signing-key-env",
                "SIGN_SEED",
                "--subject",
                "ops",
            ],
            vec![
                "wardline",
                "audit",
                "bundle",
                "create",
                "--log",
                "a.wlog",
                "--out",
                "b.json",
                "--signing-key-env",
                "SIGN_SEED",
            ],
            vec![
                "wardline",
                "proxy",
                "--policy",
                "p.toml",
                "--token-file",
                "proxy.tok",
                "--allow-workspace-control-files",
            ],
            vec![
                "wardline",
                "console",
                "--token-env",
                "CONSOLE_TOKEN",
                "--once",
            ],
            vec![
                "wardline",
                "mcp",
                "serve-http",
                "--token-file",
                "http.tok",
                "--once-check",
            ],
            vec![
                "wardline",
                "mcp",
                "wrap",
                "--name",
                "demo",
                "--policy",
                "p.toml",
                "--isolation",
                "unisolated",
                "--unsafe-no-isolation",
                "--allow-workspace-control-files",
                "--",
                "node",
                "srv.js",
            ],
            vec![
                "wardline",
                "policy",
                "replay",
                "--log",
                "a.wlog",
                "--policy",
                "p.toml",
                "--seal-pubkey",
                "00",
            ],
        ] {
            assert!(
                Cli::try_parse_from(argv.clone()).is_ok(),
                "failed parsing {argv:?}"
            );
        }
    }

    #[test]
    fn s5c_h1_control_file_firewall_covers_nested_nonexistent_state_dir_audit_log_and_l2_dir() {
        let root = std::env::temp_dir().join(format!("wardline_cf_h1_{}", Uuid::new_v4()));
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();

        let outside_policy = root.join("wardline.toml");
        let toml_src = r#"
version = 1
name = "cf-h1-test"
[execution]
isolation = "L0"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#;
        std::fs::write(&outside_policy, toml_src).unwrap();
        let compiled = CompiledPolicy::from_toml_str(toml_src).unwrap();

        // Multi-level non-existent path inside workspace_write is rejected.
        let nested_nonexistent = workspace.join("a").join("b").join("c").join("policy.toml");
        assert!(reject_control_file_in_workspace(
            "policy",
            &nested_nonexistent,
            Some(&workspace),
            &compiled
        )
        .is_err());

        // Default state_dir (base/.wardline) and audit.log_path inside workspace_write are rejected when check_runtime_state=true.
        let runtime_err = enforce_control_file_firewall(
            &ControlFileChecks {
                check_runtime_state: true,
                ..ControlFileChecks::for_policy(&outside_policy)
            },
            Some(&workspace),
            &compiled,
        )
        .unwrap_err();
        assert!(
            runtime_err.to_string().contains("state-dir"),
            "unexpected error: {runtime_err}"
        );

        // Explicit --state-dir outside workspace still catches audit.log_path inside workspace.
        let outside_state = root.join("state");
        let audit_err = enforce_control_file_firewall(
            &ControlFileChecks {
                state_dir: Some(&outside_state),
                check_runtime_state: true,
                ..ControlFileChecks::for_policy(&outside_policy)
            },
            Some(&workspace),
            &compiled,
        )
        .unwrap_err();
        assert!(
            audit_err.to_string().contains("audit-log"),
            "unexpected error: {audit_err}"
        );

        // Explicit --learn-out inside workspace is rejected.
        let inside_learn = workspace.join("sub").join("learned.toml");
        let learn_err = enforce_control_file_firewall(
            &ControlFileChecks {
                learn_out: Some(&inside_learn),
                ..ControlFileChecks::for_policy(&outside_policy)
            },
            Some(&workspace),
            &compiled,
        )
        .unwrap_err();
        assert!(learn_err.to_string().contains("learn-out"));

        // l2_image_dir inside workspace is rejected.
        let l2_toml = r#"
version = 1
name = "cf-l2-test"
[execution]
isolation = "L0"
l2_image_dir = "images/vm"
[filesystem]
workspace_read = ["."]
workspace_write = ["."]
"#;
        let l2_compiled = CompiledPolicy::from_toml_str(l2_toml).unwrap();
        let l2_err = enforce_control_file_firewall(
            &ControlFileChecks::for_policy(&outside_policy),
            Some(&workspace),
            &l2_compiled,
        )
        .unwrap_err();
        assert!(l2_err.to_string().contains("l2-image-dir"));

        #[cfg(unix)]
        {
            // Symlink inside workspace pointing outside MUST be rejected.
            let link_in_ws = workspace.join("link_out.toml");
            std::os::unix::fs::symlink(&outside_policy, &link_in_ws).unwrap();
            assert!(reject_control_file_in_workspace(
                "policy",
                &link_in_ws,
                Some(&workspace),
                &compiled
            )
            .is_err());

            // Symlink outside workspace pointing inside MUST be rejected.
            let inside_real = workspace.join("real.toml");
            std::fs::write(&inside_real, toml_src).unwrap();
            let link_out_ws = root.join("link_in.toml");
            std::os::unix::fs::symlink(&inside_real, &link_out_ws).unwrap();
            assert!(reject_control_file_in_workspace(
                "policy",
                &link_out_ws,
                Some(&workspace),
                &compiled
            )
            .is_err());

            // Dangling relative symlink outside workspace pointing inside workspace MUST be rejected.
            let dangling_link = root.join("dangling_in.toml");
            std::os::unix::fs::symlink("workspace/nonexistent/future.toml", &dangling_link)
                .unwrap();
            assert!(reject_control_file_in_workspace(
                "policy",
                &dangling_link,
                Some(&workspace),
                &compiled
            )
            .is_err());
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn s5c_h7_guard_serve_background_never_passes_raw_seal_key_in_argv() {
        let base_cfg = GuardServeBgConfig {
            policy: Path::new("/etc/wardline/policy.toml"),
            pipe: "test_pipe",
            base_dir: None,
            state_dir: None,
            root_pubkey: None,
            require_cert: false,
            require_holder_pop: false,
            seal_key_file: None,
            seal_key_env: None,
            raw_seal_key_used: true,
            revocation_file: None,
            policy_pubkey: None,
            policy_sig: None,
            cedar: None,
            allow_workspace_control_files: false,
        };
        let (argv, pass_env) = build_guard_serve_background_args(&base_cfg);
        assert!(pass_env);
        let strings: Vec<String> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!strings.contains(&"--seal-key".to_string()));
        assert!(strings
            .windows(2)
            .any(|w| w == ["--seal-key-env", "WARDLINE_SEAL_KEY"]));

        let file_cfg = GuardServeBgConfig {
            seal_key_file: Some(Path::new("/etc/wardline/seal.key")),
            raw_seal_key_used: false,
            ..base_cfg
        };
        let (argv_file, pass_env_file) = build_guard_serve_background_args(&file_cfg);
        assert!(!pass_env_file);
        let file_strings: Vec<String> = argv_file
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(file_strings
            .windows(2)
            .any(|w| w == ["--seal-key-file", "/etc/wardline/seal.key"]));
        assert!(!file_strings.contains(&"--seal-key".to_string()));
    }

    #[test]
    fn s5c_l2_quoted_gateway_specs_and_rpc_read_timeout() {
        let win_spec = parse_gateway_server_spec(
            r#"docs="C:\Program Files\nodejs\node.exe" "my server.js" --port 8080"#,
        )
        .unwrap();
        assert_eq!(win_spec.name, "docs");
        assert_eq!(win_spec.command, r"C:\Program Files\nodejs\node.exe");
        assert_eq!(win_spec.args, vec!["my server.js", "--port", "8080"]);

        let posix_spec =
            parse_gateway_server_spec("tools='/opt/my tools/node' 'arg with spaces'").unwrap();
        assert_eq!(posix_spec.name, "tools");
        assert_eq!(posix_spec.command, "/opt/my tools/node");
        assert_eq!(posix_spec.args, vec!["arg with spaces"]);

        assert!(parse_gateway_server_spec("bad=\"unterminated").is_err());

        // Per-RPC read timeout fails closed with Fatal error when upstream stays silent.
        let (_tx, rx) = std::sync::mpsc::sync_channel::<UpstreamLineResult>(1);
        let mut dummy_stdin = Vec::new();
        let err = StdioUpstreamBackend::read_rpc_response_channel(
            &rx,
            &mut dummy_stdin,
            "stalled-srv",
            7,
            Duration::from_millis(40),
        )
        .expect_err("stalled upstream must time out");
        assert!(
            matches!(err, RpcCallError::Fatal(ref msg) if msg.contains("timed out")),
            "expected Fatal timeout, got {err:?}"
        );
    }

    #[test]
    fn s5b_h5_shell_argv_splitting_and_metacharacter_detection() {
        assert_eq!(
            split_quoted_argv("cargo test --lib").unwrap(),
            vec!["cargo", "test", "--lib"]
        );
        assert_eq!(
            split_quoted_argv(r#"git commit -m "hello \"world\"""#).unwrap(),
            vec!["git", "commit", "-m", "hello \"world\""]
        );
        assert!(split_quoted_argv("echo 'unterminated").is_err());

        assert!(!contains_shell_metacharacters("cargo test --lib"));
        for bad in [
            "cargo test; id",
            "cargo test | cat",
            "cargo test && id",
            "echo `whoami`",
            "echo $(whoami)",
            "echo hi > out.txt",
            "cat < /etc/passwd",
            "echo a\nid",
            "echo a\rid",
        ] {
            assert!(
                contains_shell_metacharacters(bad),
                "expected metacharacter detection for: {bad:?}"
            );
        }
    }

    #[test]
    fn s5c_m2_anchor_compiled_policy_anchors_denied_forbid_and_non_glob_approval_paths() {
        let root = std::env::temp_dir().join(format!("wardline_anchor_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let base = clean_canonical_cli(&root);
        let toml_src = r#"
version = 1
name = "anchor-test"
[execution]
isolation = "L0"
[operator_forbid]
paths = ["secrets", "/etc/shadow"]
[filesystem]
workspace_read = ["."]
workspace_write = ["out"]
denied_prefixes = [".wardline", "C:\\Windows\\System32\\config"]
[approvals]
require_on_write = false
[[approvals.require_for]]
action = "fs_write"
paths = ["out/prod", "out/*.lock"]
"#;
        let mut compiled = CompiledPolicy::from_toml_str(toml_src).unwrap();
        anchor_compiled_policy_to_base(&mut compiled, &base);

        let denied_target =
            normalize_host_lexical_path(&base.join(".wardline/audit.wlog").to_string_lossy())
                .unwrap();
        assert!(matches!(
            evaluate_action(
                &compiled,
                &ActionRequest::FsRead {
                    path: denied_target
                },
                None
            ),
            Decision::Deny { .. }
        ));

        let forbid_target =
            normalize_host_lexical_path(&base.join("secrets/key.pem").to_string_lossy()).unwrap();
        assert!(matches!(
            evaluate_action(
                &compiled,
                &ActionRequest::FsRead {
                    path: forbid_target
                },
                None
            ),
            Decision::Deny { .. }
        ));

        let prod_write =
            normalize_host_lexical_path(&base.join("out/prod/app.yaml").to_string_lossy()).unwrap();
        assert!(matches!(
            evaluate_action(
                &compiled,
                &ActionRequest::FsWrite { path: prod_write },
                None
            ),
            Decision::RequireApproval { .. }
        ));

        // Glob approval path remains a glob and absolute forbid path remains absolute.
        assert!(compiled.manifest.approvals.require_for[0]
            .paths
            .contains(&"out/*.lock".to_string()));
        assert!(compiled
            .manifest
            .operator_forbid
            .paths
            .contains(&"/etc/shadow".to_string()));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn s5c_m4_read_file_bounded_rejects_oversize_directory_and_symlink() {
        let dir = std::env::temp_dir().join(format!("wardline_rfb_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // Directory rejected.
        assert!(read_file_bounded(&dir, "test", 1024).is_err());

        // Oversize file rejected.
        let big = dir.join("big.txt");
        std::fs::write(&big, vec![b'a'; 64]).unwrap();
        assert!(read_file_bounded(&big, "test", 32).is_err());
        assert_eq!(read_file_bounded(&big, "test", 64).unwrap().len(), 64);

        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            std::os::unix::fs::symlink(&big, &link).unwrap();
            let err = read_file_bounded(&link, "test", 1024).unwrap_err();
            assert!(err.to_string().contains("symlink"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
