# Wardline Operator & Integration Guide

## 1. Prerequisites

- **Rust** toolchain (`1.85+` recommended; MSVC or GNU/LLVM on Windows, standard toolchain on Linux/macOS/FreeBSD)
- **Zig `0.17+`** (to build all 8 static OS × Arch `C-ABI v4` containment engines — or set `WARDLINE_PREBUILT_ENGINE_DIR` when linking prebuilt `.lib`/`.a` engine archives)
- **Zero OpenSSL required**: All TLS/mTLS (`wardline-egress` and `wardline-mcp --features tls`) uses pure-Rust `rustls` (`ring`). No `pkg-config` or `libssl-dev` is needed on Linux.
- Optional for polyglot 4-SDK contract checks: Python `3.10+`, Node.js `22.6+`/`24+` (TypeScript tests), Go `1.22+`

---

## 2. Building & Verification

```powershell
# 1. Build all 8 Zig C-ABI v4 containment engines (win/linux/macos/freebsd x x64/arm64) & run Zig tests
zig build all-engines
zig build common-tests
zig build test

# 2. Lint & run full Rust workspace tests (default + pure-Rust TLS + live OS sandbox + I1-I7 invariants)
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

*(On Linux/macOS/FreeBSD without local `zig`, export `WARDLINE_PREBUILT_ENGINE_DIR=/path/to/engine/dir` before running `cargo build` or `cargo test`.)*

---

## 3. Core Operator Workflows

### Probe Host Capabilities, Completions & Offline Demo
```powershell
wardline doctor --json
wardline demo --json
wardline completion powershell
```

### Validate, Diff, Generate & Hot-Reload Policies
```powershell
wardline policy validate schemas/wardline.v1.toml --json
wardline policy show --policy schemas/wardline.v1.toml --json
wardline policy schema
wardline policy diff old.toml new.toml --json
wardline policy reload --json
wardline check-net --policy schemas/wardline.v1.toml https://169.254.169.254/latest/meta-data --json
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

### Offline Audit Verification, Keygen, Checkpoints, Proofs & Panic Freeze
```powershell
wardline audit keygen --out-seed .wardline/audit.seed --json
wardline audit verify --log .wardline/audit.wlog --json
wardline audit events --log .wardline/audit.wlog --since 1h --json
wardline audit checkpoint --log .wardline/audit.wlog --out-dir .wardline --json
wardline audit proof --log .wardline/audit.wlog --index 0 --json
wardline-verify --log .wardline/audit.wlog --proof-index 0 --json

# Emergency irreversible freeze (creates .tainted marker + WAL record)
wardline panic --log .wardline/audit.wlog --reason "incident containment" --json
```

---

## 4. MCP, Supply Chain & Fuzzing

- **Native MCP Bridge**: `wardline-mcp serve --pipe \\.\pipe\wardline_guard [--cert <CERT> --holder-key <SEED>]` (`--learn --policy ... --learn-out ...` generates least-privilege TOML diffs; compile with `--features tls` for pure-Rust `rustls` TLS/mTLS). Exposes all 14 built-in Wardline MCP tools.
- **Sandboxed Streaming MCP Wrapper**: `wardline-mcp wrap --name tool --policy schemas/wardline.v1.toml --isolation l1 --allow-tool read_repo -- <EXE> [ARGS...]`.
- **Polyglot SDKs (4-SDK Live Contract)**: [`clients/python`](../clients/python/wardline_client/__init__.py), [`clients/ts`](../clients/ts/src/index.ts), [`clients/go`](../clients/go/wardline/client.go), [`clients/rust/wardline-client`](../clients/rust/wardline-client/src/lib.rs) — verified together by `clients/contract_test_all.py`.
- **Supply Chain & 11 Fuzz Harnesses**: Zero ignored RustSec advisories (`deny.toml`, `audit.toml`) and **11 `cargo-fuzz` targets** with seed corpora under [`fuzz/`](../fuzz/Cargo.toml):
  `fuzz_policy_toml`, `fuzz_argv_shield`, `fuzz_path_normalize`, `fuzz_http_destination`, `fuzz_cert_chain_cbor`, `fuzz_wal_frames`, `fuzz_mcp_jsonrpc`, `fuzz_pe_och_handles`, `fuzz_egress_http_response`, `fuzz_guest_agent_protocol`, and `fuzz_guard_ipc_frame`.
