# Contributing to Wardline (`x64` & `ARM64`)

Contributions to **Wardline (`x86_64` & `aarch64`)** are welcome. Please observe the architecture and safety invariants below before opening a pull request.

## Safety & Code Architecture Rules
- **12 + 1 `#![forbid(unsafe_code)]` Crates**: `wardline-core`, `wardline-policy`, `wardline-cert`, `wardline-approval`, `wardline-log`, `wardline-verify`, `wardline-vault`, `wardline-egress`, `wardline-guard`, `wardline-mcp`, `wardline-guest-agent`, `wardline-cli`, plus standalone **`clients/rust/wardline-client`** MUST retain `#![forbid(unsafe_code)]`.
- **FFI Quarantine**:
  - OS-specific Rust FFI belongs strictly inside **`crates/wardline-platform`** (behind audited safe wrappers).
  - Cross-OS sandbox kernel primitives belong in **`platforms/{common,windows,linux,macos,freebsd}`** (Zig `C-ABI v4`) and **`crates/wardline-sandbox`**.
- **Clean-Room & Zero-OpenSSL Standard**: Never introduce opaque binary blobs, OpenSSL / `native-tls` dependencies, unpinned external test fixtures, or undocumented bypass switches (`L0`–`L2` must fail closed when a requested tier cannot be provisioned).
- **Cross-Architecture Portability**: Verify that both `x86_64` and `aarch64` ABI assumptions remain portable across `win-{x64,arm64}`, `linux-{x64,arm64}`, `macos-{x64,arm64}`, and `freebsd-{x64,arm64}`.

## Local Build & Verification

### 1. Zig `C-ABI v4` Multi-OS & Multi-Arch Sandbox Engines
```bash
zig build all-engines
zig build common-tests
zig build test
```

### 2. Rust Workspace, Pure-Rust TLS & Fuzz Targets
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p wardline-mcp --features tls --all-targets -- -D warnings
cargo test --workspace -- --test-threads=1
cargo test -p wardline-mcp --features tls -- --test-threads=1
cargo check --manifest-path fuzz/Cargo.toml
```

### 3. Polyglot SDKs (`Python`, `Rust`, `TypeScript`, `Go`)
```bash
# Build release binaries first, then run the live 4-SDK contract suite
cargo build --release --bins
python3 clients/contract_test_all.py --wardline-bin target/release/wardline
```

### 4. Benchmarks & Supply-Chain Checks
- Run `./scripts/bench.sh 1000` (Linux/macOS) or `powershell -File scripts/bench.ps1 -Iterations 250` (Windows).
- Before submitting, ensure `cargo deny check` and `cargo audit` pass with zero advisories and zero ignored advisories, and that no plaintext secrets or hardcoded credentials exist in your changes.
