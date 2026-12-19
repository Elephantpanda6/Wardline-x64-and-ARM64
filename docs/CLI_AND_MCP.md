# Wardline CLI, MCP Bridge & Polyglot SDK Reference

Wardline builds **5 zero-dependency native binaries** across Windows, Linux, macOS, and FreeBSD (`x86_64` & `aarch64`) using pure-Rust `rustls` (zero OpenSSL):

1. `wardline` — Operator & agent CLI (`wardline.exe` on Windows)
2. `wardline-guard` — Hardened IPC broker & sandbox daemon
3. `wardline-mcp` — Zero-secret stdio MCP `2024-11-05` + Streamable HTTP `2025-03-26` server, sandboxed streaming `wrap` proxy (+ optional pure-Rust TLS/mTLS with `--features tls`), and `servers` registry CLI
4. `wardline-verify` — Independent offline audit `.wlog`, checkpoint, and Merkle proof verifier
5. `wardline-guest-agent` — Guest init/execution responder for `L1.5`/`L2` isolated environments

### Semantic Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Success (`Allow` / check passed / operation completed / child exited `0`) |
| `1` | Runtime, I/O, usage, transport, or verification error |
| `2` | Policy or security check **Denied** (with remediation hint when available) |
| `3` | **ApprovalRequired** — human-in-the-loop approval needed (`ticket_id`, `action_digest_hex`, `scope_key`) |
| `124` | Execution timeout (`wardline run` child terminated after `timeout_ms`) |
| `137` | Out-of-memory kill (`wardline run` child terminated on `max_memory_mb` OOM) |

> **Child exit propagation (`wardline run`):** When policy allows execution and the sandboxed child exits non-zero, `wardline run` propagates the child's exit code directly (mapping timeout kills to `124` and OOM kills to `137`).

---

## 1. Core `wardline` CLI Commands

### Host Diagnostics, Self-Test, Onboarding & Agent Integration
```powershell
wardline doctor [--json]
wardline demo [--json]
wardline completion <bash|zsh|fish|powershell|elvish>

# Read-only workspace profiler & policy generator (enforces control-file firewall outside write roots)
wardline init [--workspace <DIR>] [--out <TOML>] [--profile strict|balanced|ci] [--dry-run] [--force] [--json]

# Generate validated MCP/hook configuration for coding agents & IDEs
wardline integrate <claude-code|cursor|codex|vscode|windsurf> [--policy <TOML>] [--pipe <PIPE>] [--write <JSON>] [--json]

# Live loopback SOC web console (HTTP + SSE WAL tailing, HITL queue, escrow diff commit/rollback, panic freeze) or ANSI TUI
wardline console [--bind 127.0.0.1:8788] [--pipe <PIPE>] [--log <WLOG>] [--tui] [--cert <CERT> --holder-key <SEED>]

# Transparent HTTP/HTTPS/CONNECT & /proxy/<alias>/ egress proxy with SSE streaming + cross-chunk secret scrubbing
wardline proxy [--policy <TOML>] [--state-dir <DIR>] [--bind 127.0.0.1:8787] [--auth-token <TOKEN>]

# Deterministic pure-Rust 12-format secret scanner (never prints raw secret values; skips symlinks & binaries)
wardline scan [PATH] [--max-files 10000] [--max-file-bytes 1048576] [--fail-on-findings] [--json]
```
- `doctor` queries `C-ABI v4` capabilities + host `SiliconFamily`/`DeviceClass` telemetry (`appcontainer_supported`, `l2_available`, `kvm_available`, `runsc_path`, `runsc_version`, `firecracker_path`, `firecracker_version`, `seccomp_bpf`, `userns_pidns`, `landlock_abi`, `cgroup_v2`, `hcs_available`, `macos_vz`, `freebsd_bhyve`, `arm64_ext_flags` including PAC/BTI).
- `demo` executes an offline 5-pillar sanity suite proving `L1` availability, LOLBin denial, wrapper `argv_shield` denial, IMDS SSRF denial, `WardCert` subtree revocation, and BLAKE3 Merkle inclusion verification.
- `completion` generates shell completion scripts via `clap_complete`.

### Contained Execution, Network Egress & Session Ratchet
```powershell
wardline run [--policy <TOML>] [--pipe <PIPE>] [--base-dir <DIR>] [--state-dir <DIR>] `
  [--ticket <UUID>] [--root-pubkey <HEX>] [--cert <FILE>] [--holder-key <FILE>] `
  [--seal-key <HEX>] [--revocation-file <JSON>] [--isolation unisolated|l0|l1|l1.5|l2] `
  [--dry-run] [--unsafe-no-isolation] [--allow-workspace-control-files] `
  [--learn] [--learn-out <TOML>] [--json] <EXECUTABLE> [ARGS...]

wardline fetch [--policy <TOML>] [--pipe <PIPE>] [--base-dir <DIR>] [--state-dir <DIR>] `
  [--method GET|HEAD|POST|PUT|PATCH|DELETE] [--grant <ID>] [--header "K: V"]... [--body <STR>] `
  [--ticket <UUID>] [--root-pubkey <HEX>] [--cert <FILE>] [--holder-key <FILE>] `
  [--seal-key <HEX>] [--revocation-file <JSON>] [--allow-workspace-control-files] [--json] <URL>
wardline check-net [--policy <TOML>] [--method GET|HEAD|POST|PUT|PATCH|DELETE] [--grant <ID>] [--json] <URL_OR_ALIAS>

# Positional <PHASE> (e.g., `run`), irreversible one-way ratchet
wardline session advance [--pipe <PIPE>] [--cert <FILE>] [--holder-key <FILE>] [--json] <PHASE>

# Hierarchical multi-agent / subagent isolation with cascading subtree kill-switch
wardline subagent spawn --label <NAME> [--parent <AGENT_ID>] [--max-actions <N>] [--phase setup|run] [--isolated-escrow] [--pipe <PIPE>] [--cert <FILE> --holder-key <FILE>] [--json]
wardline subagent list [--pipe <PIPE>] [--cert <FILE> --holder-key <FILE>] [--json]
wardline subagent revoke --agent-id <AGENT_ID> [--reason <STR>] [--pipe <PIPE>] [--cert <FILE> --holder-key <FILE>] [--json]
```

### Policy Authoring, Diff, Hot-Reload, Delegation Certs & Golden Images
```powershell
wardline policy show [--policy <TOML>] [--json]
wardline policy validate <TOML> [--json]
wardline policy schema [generate | check <TOML> [--json]]
wardline policy generate [--profile <NAME>] [--out <TOML>]
wardline policy diff <OLD_TOML> <NEW_TOML> [--semantic] [--fail-on-loosened] [--json]
wardline policy replay --policy <TOML> --log <WLOG> [--fail-on-newly-denied] [--json]
wardline policy test --policy <TOML> --suite <SUITE.toml> [--json]
wardline policy sign --policy <TOML> (--signing-key-file <FILE> | --signing-key-hex <HEX>) --subject <NAME> [--cedar <FILE>] [--ttl-secs <N>] [--out <SIG.json>] [--json]
wardline policy verify-sig --policy <TOML> --pubkey-hex <HEX> [--sig <SIG.json>] [--cedar <FILE>] [--json]
wardline policy reload [--pipe <PIPE>] [--cert <FILE>] [--holder-key <FILE>] [--json]
wardline policy eval-fs --policy <TOML> [--base-dir <DIR>] [--write] <PATH>
wardline policy eval-exec --policy <TOML> <EXECUTABLE>
wardline policy eval-net --policy <TOML> [--method GET|HEAD|POST|PUT|PATCH|DELETE] [--grant <ID>] <URL>

wardline cert keygen [--out-seed <SEED_FILE>] [--json]
wardline cert issue --seed-file <FILE> --holder-pubkey <HEX> --subject <NAME> `
  [--ttl-secs <N>] [--arch any|x64|arm64] [--isolation l1] [--depth <N>] `
  [--budget <BYTES>] [--methods <GET,HEAD,...>] --scope <SCOPE> --out <CERT.json>
wardline cert delegate --seed-file <FILE> --parent <CERT.json> --holder-pubkey <HEX> --subject <SUBAGENT> `
  [--ttl-secs <N>] [--arch any|x64|arm64] [--isolation l1] `
  [--budget <BYTES>] [--methods <GET,HEAD,...>] --scope <SCOPE> --out <CHILD.json>
wardline cert inspect --cert <CERT.json> [--json]
wardline cert list [--state-dir <DIR>] [--crl-db <PATH>] [--revocation-file <JSON>] [--json]
wardline cert verify --root-pubkey <HEX> --cert <CERT.json> [--state-dir <DIR>] [--crl-db <PATH>] [--revocation-file <JSON>] [--json]
wardline cert revoke (--cert-id <UUID> | --prefix <PREFIX>) [--state-dir <DIR>] [--crl-db <PATH>] [--revocation-file <JSON>] [--reason <STR>]

wardline image sign --dir <DIR> --arch <ARCH> --kernel <PATH> --rootfs <PATH> [--snapshot <PATH>] --seed-file <FILE> [--json]
wardline image verify --dir <DIR> --pubkey <HEX> [--json]
```

**WardCert Security Flags & Scope Syntax:**
- **`--budget <BYTES>`**: Attaches a cumulative per-cert egress byte budget enforced monotonically across the entire delegation chain (child budgets cannot exceed parent budgets, and cumulative transfers across child sessions count toward ancestor budgets).
- **`--methods <GET,HEAD,...>` & inline `net:GET,HEAD:https://...` scopes**: Restricts permitted HTTP methods on network capability scopes either globally via `--methods` or per-scope inline (`--scope "net:GET,HEAD:https://api.github.com/repos/**"`).
- **`--prefix <PREFIX>` (`wardline cert revoke`)**: Performs hierarchical, segment-safe subject-prefix revocation (for example, `--prefix org/team-a` revokes `org/team-a` and `org/team-a/worker-1` without matching sibling `org/team-a2`). Can be used alongside or in place of `--cert-id <UUID>` lineage revocation.

### Vault Custody, HITL Approvals, Escrow, Audit & Panic Freeze
```powershell
# Secret custody requires --secret-env or owner-verified --value-file (inline --secret requires --unsafe-allow-cli-value)
wardline vault set [--state-dir <DIR>] --grant-id <ID> --host <HOST> [--path-prefix /] [--header Authorization] [--value-prefix "Bearer "] (--secret-env <VAR> | --value-file <PATH> | --secret <VAL> --unsafe-allow-cli-value)
wardline vault revoke [--state-dir <DIR>] --grant-id <ID> [--json]
wardline vault rotate [--state-dir <DIR>] [--json]
wardline vault list [--state-dir <DIR>] [--json]

wardline approve list [--state-dir <DIR>] [--store <PATH>] [--json]
wardline approve grant [--state-dir <DIR>] [--store <PATH>] --ticket <UUID> [--approver operator] [--ttl-secs <N>]
wardline approve deny [--state-dir <DIR>] [--store <PATH>] --ticket <UUID> [--approver operator]
wardline approve sweep [--state-dir <DIR>] [--store <PATH>]
wardline approve watch [--state-dir <DIR>] [--store <PATH>] [--interval-ms 500] [--max-polls <N>] [--json]
wardline approve snapshot [--state-dir <DIR>] [--store <PATH>] --out <FILE.json>

wardline escrow begin [--pipe <PIPE>] [--label <STR>] [--cert <FILE>] [--holder-key <FILE>] [--json]
wardline escrow status [--pipe <PIPE>] [--json]
wardline escrow commit [--pipe <PIPE>] [--ticket <UUID>] [--cert <FILE>] [--holder-key <FILE>] [--json]
wardline escrow rollback [--pipe <PIPE>] [--cert <FILE>] [--holder-key <FILE>] [--json]

wardline audit keygen [--out-seed <SEED_FILE>] [--json]
wardline audit verify --log <WLOG> [--seal-pubkey <HEX>] [--checkpoint <JSON>] [--checkpoint-pubkey <HEX>] [--json]
wardline audit checkpoint --log <WLOG> [--seal-key <HEX>] [--out-dir <DIR>] [--json]
wardline audit inspect --log <WLOG> [--json]
wardline audit events --log <WLOG> [--session-id <ID>] [--action <KIND>] [--decision <DECISION>] [--rule <RULE_ID>] [--cert <CERT_UUID>] [--since <RFC3339|15m|2h|7d>] [--until <RFC3339|15m|2h|7d>] [--limit <N>] [--json]
wardline audit stats --log <WLOG> [--json]
wardline audit export --log <WLOG> --format json|jsonl|csv|cef|ocsf|otlp|syslog [--out <FILE>] [--event <KIND>] [--decision <DECISION>] [--session-id <ID>] [--rule <RULE_ID>] [--cert <CERT_UUID>] [--since <RFC3339|15m|2h|7d>] [--until <RFC3339|15m|2h|7d>] [--limit <N>]
wardline audit bundle create --log <WLOG> --out <BUNDLE.json> (--signing-key-file <FILE> | --signing-key-hex <HEX>) [--policy <TOML>] [--seal-pubkey-hex <HEX>] [--json]
wardline audit bundle verify --bundle <BUNDLE.json> [--pubkey-hex <HEX>] [--json]
wardline audit proof --log <WLOG> --index <N> [--json]
wardline audit tail [--log <WLOG>] [-n|--lines <N>] [-f|--follow] [--max-polls <N>] [--interval-ms 250] [--since-ms <MS>] [--until-ms <MS>] [--since <RFC3339|15m|2h|7d>] [--until <RFC3339|15m|2h|7d>] [--seal-pubkey <HEX>] [--session <ID>]... [--action <KIND>]... [--decision <DECISION>]... [--raw] [--no-color]

wardline panic [--log <WLOG>] [--reason "operator panic freeze"] [--seal-key <HEX>] [--json]
wardline guard-serve [--policy <TOML>] [--pipe <PIPE>] [--base-dir <DIR>] [--state-dir <DIR>] `
  [--root-pubkey <HEX>] [--require-cert] [--require-holder-pop] [--seal-key <HEX>] `
  [--revocation-file <JSON>] [--background] [--allow-workspace-control-files]
```
- **Armed Guard Certificate Enforcement (`--root-pubkey` & `--require-holder-pop`)**: Whenever `wardline guard-serve` is started with `--root-pubkey <HEX>`, mandatory `WardCert` verification is **unconditionally enforced** on every action request (even if `--require-cert` is not repeated). Adding `--require-holder-pop` further requires every certified request to carry a valid Ed25519 Holder Proof-of-Possession signature verified against the leaf certificate's `holder_pubkey`.
- **Audit Rule & Cert Filters (`--rule`, `--cert`)**: Both `wardline audit events` and `wardline audit export` accept `--rule <RULE_ID>` and `--cert <CERT_UUID>` to isolate policy rule hits and certificate-chain activity.
- *(Offline verifier binary: `wardline-verify --log <WLOG> [--seal-pubkey <HEX>] [--checkpoint <JSON>] [--checkpoint-pubkey <HEX>] [--proof-index <N>] [--json]`.)*

---

## 2. MCP Stdio & Streamable HTTP (`2025-03-26`) Bridge, Sandboxed Wrapper & TLS (`wardline-mcp`)

`wardline-mcp` (and `wardline mcp`) enforce **`#![forbid(unsafe_code)]`**, **1 MiB** JSON-RPC frame limits (`MAX_RPC_FRAME_BYTES`), **256-byte** ID type bounds, silent notification handling, and mutual exclusion of `result`/`error` fields:

```powershell
# Native zero-secret MCP stdio server forwarding to wardline-guard
# Optional --cert + --holder-key pin an operator-bound session WardCert + Ed25519 Holder PoP
wardline-mcp serve --pipe \\.\pipe\wardline_guard [--cert <CERT.json>] [--holder-key <SEED_FILE>] [--learn --policy schemas/wardline.v1.toml --learn-out suggested.toml]

# MCP Streamable HTTP (2025-03-26) server with mandatory constant-time Bearer auth, strict Origin
# anti-DNS-rebinding checks, optional Holder PoP, and optional pure-Rust rustls TLS/mTLS (--features tls)
wardline mcp serve-http --bind 127.0.0.1:8790 --pipe \\.\pipe\wardline_guard [--auth-token <TOKEN>] [--allowed-origin http://127.0.0.1] [--cert <CERT.json> --holder-key <SEED_FILE>]

# Unified multi-server MCP gateway with tool-poisoning firewall, BLAKE3 schema pinning & cross-server taint tracking
wardline mcp gateway --policy schemas/wardline.v1.toml [--pins wardline-mcp-pins.json] [--strict-pins] [--allow-poisoned] [--server <SPEC>]... [--config <GATEWAY.toml>]

# Manage BLAKE3 MCP tool schema pin lockfiles (rug-pull protection)
wardline mcp pins list [--file wardline-mcp-pins.json] [--server <NAME>] [--json]
wardline mcp pins clear [--file wardline-mcp-pins.json] [--server <NAME>] [--json]

# Wrap an arbitrary third-party stdio MCP server inside full C-ABI v4 streaming kernel containment
wardline-mcp wrap --name github-mcp --policy schemas/wardline.v1.toml --isolation l1 --working-dir . --allow-tool search_code [--learn --learn-out diff.toml] -- <COMMAND> [ARGS...]

# Invoke an MCP tool directly from the CLI (positional <TOOL>)
wardline mcp call [--pipe <PIPE>] [--cert <CERT.json|CERT.cbor>] [--holder-key <SEED_FILE>] <TOOL> [--args|--args-json '{...}'] [--json]

# Manage approved MCP servers (binary path + SHA-256 registry checks)
wardline-mcp servers register --name <NAME> --registry <PATH> [--policy <TOML>] [--isolation l1] [--allow-tool <TOOL>] -- <CMD...>
wardline-mcp servers list [--registry <PATH>]
wardline-mcp servers check [--name <NAME>] [--registry <PATH>] [--policy <TOML>]
```

- **Operator-Bound MCP Session Cert & Holder PoP (`--cert` + `--holder-key`)**: Passing `--cert <PATH>` (JSON or CBOR) and `--holder-key <PATH>` (Ed25519 Holder Proof-of-Possession seed, validated at startup against the leaf certificate's `holder_pubkey`) to `wardline-mcp serve`, `wardline mcp serve`, or `wardline mcp call` binds the WardCert chain at the operator process boundary. Model-controlled JSON-RPC tool arguments cannot drop, downgrade, or swap the session certificate.
- **Optional Pure-Rust TLS/mTLS (`--features tls`)**: compile `wardline-mcp` with `--features tls` for pure-Rust `rustls` (`ring`) TLS and mutual-TLS transport without OpenSSL.
- **Built-in native tools exposed over MCP `2024-11-05` & Streamable HTTP `2025-03-26` (17 tools)**:
  - Execution, Egress & Brokered Filesystem (supports optional `agent_id` scoping): `wardline_exec`, `wardline_fetch`, `wardline_fs_read`, `wardline_fs_write`
  - Capability Discovery, Provenance & Opaque Handles: `wardline_learn`, `wardline_provenance_status`, `wardline_opaque_mint`, `wardline_opaque_inspect`
  - Session Ratchet & Policy Reload: `wardline_session_advance`, `wardline_policy_reload`
  - Copy-on-Write Shadow Escrow: `wardline_escrow_begin`, `wardline_escrow_status`, `wardline_escrow_commit`, `wardline_escrow_rollback`
  - Hierarchical Subagent Lifecycle & Kill-Switch: `wardline_subagent_spawn`, `wardline_subagent_list`, `wardline_subagent_revoke`

---

## 3. Polyglot Client SDKs (4-SDK Live Contract Parity)

All 4 client SDKs speak framed `[u32 LE <= 16 MiB][UTF-8 JSON]` over Windows Named Pipes (`\\.\pipe\wardline_guard`) or Unix Domain Sockets (`/tmp/wardline_guard.sock`), expose full PE-OCH opaque-handle, provenance, CoW shadow-escrow, session-ratchet, policy-reload, console snapshot (`console_snapshot`), HITL approval decision (`approval_decide`), CRL inspection (`cert_revoke_list`), hierarchical subagent lifecycle & scoped dispatch (`subagent_spawn`, `subagent_list`, `subagent_revoke`, `send_scoped`), and Ed25519 Holder Proof-of-Possession (`send_authenticated` / `Authenticated`) operations with zero third-party SDK dependencies, and distinguish exit code **`2`** (`DeniedError` with `reason` + `remediation`) and exit code **`3`** (`ApprovalRequiredError` with `ticket_id` & `action_digest_hex`):

- **Python**: [`clients/python/wardline_client/__init__.py`](../clients/python/wardline_client/__init__.py) & [`clients/python/wardline_client/adapters.py`](../clients/python/wardline_client/adapters.py) — `WardlineClient` (`subagent_spawn`, `subagent_list`, `subagent_revoke`, `send_scoped`, `console_snapshot`, `approval_decide`, `cert_revoke_list`, `send_authenticated`), `WardlineToolWrapper` (`wrap_exec`, `wrap_fetch`, `wrap_callable` for LangChain / OpenAI Agents / Anthropic with fail-closed enforcement), `DEFAULT_PIPE_NAME`, `EXIT_APPROVAL_REQUIRED`, `ApprovalRequiredError`, `DeniedError`
- **TypeScript**: [`clients/ts/src/index.ts`](../clients/ts/src/index.ts) — `WardlineClient` (`subagentSpawn`, `subagentList`, `subagentRevoke`, `sendScoped`), `GuardRequest`, `SubagentSummary`, `SubagentSpawnPayload`, `SubagentListPayload`, `SubagentRevokePayload`, `wrapGuardedTool`, `createWardlineToolMiddleware` (for Vercel AI SDK / OpenAI / Anthropic JS tool handlers), `CertProof`, `DEFAULT_PIPE_NAME`, `EXIT_APPROVAL_REQUIRED`, `GuardResponse`, `ApprovalRequiredError`, `DeniedError`
- **Go**: [`clients/go/wardline/client.go`](../clients/go/wardline/client.go) — `Client`, `NewClient`, `CertProof`, `SubagentSpawn`, `SubagentList`, `SubagentRevoke`, `SendScoped`, `ConsoleSnapshot`, `ApprovalDecide`, `CertRevokeList`, `SendAuthenticated`, `DefaultPipeName`, `EncodeIPCFrame`, `DecodeIPCFrame`, `GuardResponse`, `ApprovalRequiredError`, `DeniedError`
- **Rust**: [`clients/rust/wardline-client/src/lib.rs`](../clients/rust/wardline-client/src/lib.rs) — `#![forbid(unsafe_code)]`, `GuardRequest`, `WardlineClient` (`subagent_spawn`, `subagent_list`, `subagent_revoke`, `send_scoped`, `console_snapshot`, `approval_decide`, `cert_revoke_list`, `send_authenticated`), `GuardResponse`, `ClientError`, `encode_ipc_frame`, `read_ipc_frame`, `unwrap_checked`

Verify all 4 SDKs live against a running `wardline guard-serve` instance (including `subagent_spawn`/`list`/`send_scoped`/`revoke`, `console_snapshot`, and `cert_revoke_list` parity) with:
```powershell
python clients/contract_test_all.py --wardline-bin target/release/wardline.exe
```
