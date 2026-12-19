# Wardline Operator & Integration Guide

## 1. Prerequisites

- **Rust** toolchain (`1.85+` recommended; MSVC or GNU/LLVM on Windows, standard toolchain on Linux/macOS/FreeBSD)
- **Zig `0.17+`** (to build all 8 static OS × Arch `C-ABI v4` containment engines — or set `WARDLINE_PREBUILT_ENGINE_DIR` when linking prebuilt `.lib`/`.a` engine archives)
- **Zero OpenSSL required**: All TLS/mTLS (`wardline-egress` and `wardline-mcp --features tls`) uses pure-Rust `rustls` (`ring`). No `pkg-config` or `libssl-dev` is needed on Linux.
- Optional for polyglot 4-SDK contract checks: Python `3.10+`, Node.js `22.6+`/`24+` (TypeScript tests), Go `1.22+`

---

## 2. Installation, Building & Verification

### Prebuilt Release Installers & Package Manifests
- **Linux & macOS (`x64` & `ARM64`)**: [`scripts/install.sh`](../scripts/install.sh) verifies `SHA256SUMS` fail-closed and installs all 5 binaries into `${WARDLINE_INSTALL_DIR:-$HOME/.local/bin}` (supports `--version`, `--dry-run`, `--help`).
- **Windows (`x64` & `ARM64`, PowerShell 5.1+)**: [`scripts/install.ps1`](../scripts/install.ps1) verifies `SHA256SUMS` fail-closed via `Get-FileHash` into `$env:LOCALAPPDATA\Wardline\bin` (supports `-Version`, `-InstallDir`, `-DryRun`, `-Help`).
- **Package Managers & Release SBOM**: Homebrew Formula ([`packaging/homebrew/wardline.rb`](../packaging/homebrew/wardline.rb)), WinGet v1.6 manifest ([`packaging/winget/Elephantpanda6.Wardline.yaml`](../packaging/winget/Elephantpanda6.Wardline.yaml)), and CycloneDX 1.5 JSON SBOM (`wardline-sbom.cdx.json`) published on release tags via [`.github/workflows/release.yml`](../.github/workflows/release.yml).

### Build from Source

```powershell
# 1. Build all 8 Zig C-ABI v4 containment engines (win/linux/macos/freebsd x x64/arm64) & native L2 runners
zig build all-engines
zig build common-tests
zig build test
zig build hcs-runner   # Windows Hyper-V HCS L2 runner (wardline-hcs-runner.exe --check)

# 2. Lint & run full Rust workspace tests (default + pure-Rust TLS + live OS sandbox + I1-I8 invariants + fuzz corpus regression)
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p wardline-mcp --features tls --all-targets -- -D warnings
cargo test --workspace -- --test-threads=1
cargo test -p wardline-mcp --features tls -- --test-threads=1

# 3. Compile release binaries (wardline, wardline-guard, wardline-mcp, wardline-verify, wardline-guest-agent)
cargo build --release --bins

# 4. Run latency benchmarks (prints p50 / p95 / p99 in milliseconds)
.\scripts\bench.ps1 -Iterations 1000   # Windows PowerShell
./scripts/bench.sh 1000                # Linux / macOS / Unix
```

*(On macOS, build and probe the native `Virtualization.framework` L2 runner with `swiftc -O platforms/macos/wardline-vz-runner.swift -o target/wardline-vz-runner && ./target/wardline-vz-runner --check`. On Linux, build reproducible Firecracker golden ext4 images with `images/fetch-kernel.sh` and `images/build.sh`, then sign and verify via `wardline image sign` / `wardline image verify`.)*

*(On Linux/macOS/FreeBSD without local `zig`, export `WARDLINE_PREBUILT_ENGINE_DIR=/path/to/engine/dir` before running `cargo build` or `cargo test`.)*

---

## 3. Core Operator Workflows

### Probe Host Capabilities, Completions & Offline Demo
```powershell
wardline doctor --json
wardline demo --json
wardline completion powershell
```

### Validate, Test, Sign, Semantic-Diff, Replay, Bootstrap & Hot-Reload Policies
```powershell
wardline init --workspace . --profile balanced
wardline integrate claude-code --policy ../wardline.v1.toml
wardline scan . --fail-on-findings --json
wardline policy validate schemas/wardline.v1.toml --json
wardline policy test --policy schemas/wardline.v1.toml --suite tests/policy_suite.toml --json
wardline policy sign --policy schemas/wardline.v1.toml --signing-key-file .wardline/policy.seed --subject "secops-ci" --json
wardline policy verify-sig --policy schemas/wardline.v1.toml --pubkey-hex <HEX> --json
wardline policy show --policy schemas/wardline.v1.toml --json
wardline policy schema
wardline policy diff old.toml new.toml --semantic --fail-on-loosened --json
wardline policy replay --policy new.toml --log .wardline/audit.wlog --json
wardline policy reload --json
wardline check-net --policy schemas/wardline.v1.toml https://169.254.169.254/latest/meta-data --json
```

### Manage Subagents & Cascading Kill-Switch Isolation
```powershell
wardline subagent spawn --label worker-review --max-actions 25 --isolated-escrow --json
wardline subagent list --json
wardline subagent revoke --agent-id <AGENT_ID> --reason "completed" --json
```

### Live Operator SOC Console & Transparent Egress Proxy
```powershell
# Loopback-only hardened SOC web UI (HTTP + SSE WAL tailing, one-click HITL approvals, escrow commit/rollback, panic freeze)
wardline console --bind 127.0.0.1:8788 --log .wardline/audit.wlog
# Or interactive ANSI terminal dashboard
wardline console --tui --log .wardline/audit.wlog

# Transparent HTTP/HTTPS/CONNECT & /proxy/<alias>/ egress proxy with SSE streaming + secret scrubbing
wardline proxy --policy schemas/wardline.v1.toml --state-dir .wardline --bind 127.0.0.1:8787
```

### Manage Vault Secrets, Approvals & Contained Execution
```powershell
# Store destination-bound secret via environment variable or owner-only file (never raw --secret in production)
wardline vault set --state-dir .wardline --grant-id github_api --host api.github.com --secret-env MY_TOKEN

# Run with fail-closed containment (exit 0 = ok, 2 = denied, 3 = ApprovalRequired, 124 = timeout, 137 = OOM)
wardline run --policy schemas/wardline.v1.toml --isolation l1 --json whoami.exe

# Grant pending HITL ticket, rotate vault master key, or revoke a grant
wardline approve list --state-dir .wardline --json
wardline approve grant --state-dir .wardline --ticket <UUID>
wardline vault rotate --state-dir .wardline --json
wardline vault revoke --state-dir .wardline --grant-id github_api --json
```

### Offline Audit Verification, SIEM Export, Forensic Bundles, Keygen, Checkpoints & Panic Freeze
```powershell
wardline audit keygen --out-seed .wardline/audit.seed --json
wardline audit verify --log .wardline/audit.wlog --json
wardline audit events --log .wardline/audit.wlog --since 1h --json
wardline audit export --log .wardline/audit.wlog --format cef --out audit.cef
wardline audit export --log .wardline/audit.wlog --format ocsf --out audit.ocsf.jsonl
wardline audit export --log .wardline/audit.wlog --format otlp --out audit.otlp.json
wardline audit export --log .wardline/audit.wlog --format syslog --out audit.syslog
wardline audit bundle create --log .wardline/audit.wlog --signing-key-file .wardline/audit.seed --policy schemas/wardline.v1.toml --out incident.bundle.json --json
wardline audit bundle verify --bundle incident.bundle.json --pubkey-hex <HEX> --json
wardline audit checkpoint --log .wardline/audit.wlog --out-dir .wardline --json
wardline audit proof --log .wardline/audit.wlog --index 0 --json
wardline-verify --log .wardline/audit.wlog --proof-index 0 --json

# Emergency irreversible freeze (creates .tainted marker + WAL record)
wardline panic --log .wardline/audit.wlog --reason "incident containment" --json
```

---

## 4. MCP, Supply Chain & Fuzzing

- **Native MCP Bridge (Stdio & Streamable HTTP `2025-03-26`, 17 Tools)**: `wardline-mcp serve --pipe \\.\pipe\wardline_guard [--cert <CERT> --holder-key <SEED>]` and `wardline mcp serve-http --bind 127.0.0.1:8788` (strict `Origin` anti-DNS-rebinding, constant-time Bearer/PoP auth, optional pure-Rust `rustls` TLS/mTLS via `--features tls`). Exposes all 17 built-in Wardline MCP tools (including `wardline_subagent_spawn`, `wardline_subagent_list`, `wardline_subagent_revoke`, and `agent_id` scoping).
- **Multi-Server MCP Gateway & BLAKE3 Tool Pinning**: `wardline mcp gateway --policy schemas/wardline.v1.toml --pins wardline-mcp-pins.json --strict-pins --config gateway.toml` blocks poisoned tool descriptions (Unicode steganography, override directives, credential lures, padding bombs), stops schema rug-pulls via `wardline mcp pins list|clear`, and blocks cross-server confused-deputy taint pivots.
- **Sandboxed Streaming MCP Wrapper**: `wardline-mcp wrap --name tool --policy schemas/wardline.v1.toml --isolation l1 --allow-tool read_repo -- <EXE> [ARGS...]`.
- **Polyglot SDKs & Agent Adapters (4-SDK Live Contract)**: [`clients/python`](../clients/python/wardline_client/__init__.py) (including zero-dep `WardlineToolWrapper` in [`adapters.py`](../clients/python/wardline_client/adapters.py)), [`clients/ts`](../clients/ts/src/index.ts) (including `wrapGuardedTool` / `createWardlineToolMiddleware`), [`clients/go`](../clients/go/wardline/client.go), [`clients/rust/wardline-client`](../clients/rust/wardline-client/src/lib.rs) — all exposing `subagent_spawn`/`subagent_list`/`subagent_revoke`/`send_scoped`, `console_snapshot`, `approval_decide`, `cert_revoke_list`, and `send_authenticated` (Holder PoP), verified together by [`clients/contract_test_all.py`](../clients/contract_test_all.py).
- **Supply Chain, 15 Fuzz Harnesses & Deterministic Corpus Regression**: Zero ignored RustSec advisories (`deny.toml`, `audit.toml`), CycloneDX 1.5 JSON SBOM generated on release tags, **15 `cargo-fuzz` targets** with **75 adversarial seed corpora** under [`fuzz/`](../fuzz/Cargo.toml) (`fuzz_policy_toml`, `fuzz_argv_shield`, `fuzz_path_normalize`, `fuzz_http_destination`, `fuzz_cert_chain_cbor`, `fuzz_wal_frames`, `fuzz_mcp_jsonrpc`, `fuzz_pe_och_handles`, `fuzz_egress_http_response`, `fuzz_guest_agent_protocol`, `fuzz_guard_ipc_frame`, `fuzz_sse_parser`, `fuzz_mcp_http_parser`, `fuzz_mcp_tool_poisoning`, and `fuzz_secret_detector`), and deterministic `#![forbid(unsafe_code)]` zero-panic corpus regression tests in [`crates/wardline-core/tests/fuzz_corpus_regression.rs`](../crates/wardline-core/tests/fuzz_corpus_regression.rs).
