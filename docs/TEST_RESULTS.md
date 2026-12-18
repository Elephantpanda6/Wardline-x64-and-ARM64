# Wardline Verification & Test Results

> **Release Verification Status (`C-ABI v4`):** Verified across Windows 11 x64 (`win-x64`), Linux x64 (`ubuntu-24.04` / `ubuntu-latest`), Linux ARM64 (`ubuntu-24.04-arm`), and macOS x64 (`macos-15`) covering `clone3` PID/User/Net/Mount/IPC+UTS Linux namespaces, full socket/`AF_UNIX` + 50-syscall comptime `seccomp-bpf` filtering, Landlock ABI 1–6, armed-cert mandatory enforcement + Ed25519 Holder PoP, hierarchical `--prefix` revocation, cumulative `--budget` chains, exact `124`/`137` timeout/OOM exit codes, and dedicated `--release` microbenchmarks.

---

## 1. Windows x64 Native Verification (`win-x64`)

- **Host Environment**: Windows 11 x64 (`os_build_number = 26300`), 20 logical CPUs (`intel_x64`), `C-ABI v4` (`abi = 4`), `l1_mechanism = "Win32 AppContainer + JobObject"`, `l2_hypervisor = "Hyper-V HCS / WHPX"`.
- **Zig Build & C-ABI v4 Tests** (`zig build all-engines`, `zig build common-tests`, `zig build test`):
  - Emits 8 static OS × Arch engine archives (`win`/`linux`/`macos`/`freebsd` × `x64`/`arm64`) under `zig-out/`:
    - `zig-out/win-x64/wardline_engine_x64.lib` & `zig-out/win-arm64/wardline_engine_arm64.lib`
    - `zig-out/linux-x64/libwardline_engine_x64.a` & `zig-out/linux-arm64/libwardline_engine_arm64.a`
    - `zig-out/macos-x64/libwardline_engine_x64.a` & `zig-out/macos-arm64/libwardline_engine_arm64.a`
    - `zig-out/freebsd-x64/libwardline_engine_x64.a` & `zig-out/freebsd-arm64/libwardline_engine_arm64.a`
- **Rust Clippy**:
  - `cargo clippy --workspace --all-targets -- -D warnings` — **0 errors, 0 warnings**
  - `cargo clippy -p wardline-mcp --features tls --all-targets -- -D warnings` — **0 errors, 0 warnings**
- **Rust Workspace Test Suite** (`cargo test --workspace -j1` + `cargo test -p wardline-mcp --features tls -j1`):
  - **846 passed, 0 failed, 0 ignored** across 56 test suites covering all 14 workspace crates (`wardline-approval`, `wardline-cert`, `wardline-cli`, `wardline-core`, `wardline-egress`, `wardline-guard`, `wardline-guest-agent`, `wardline-log`, `wardline-mcp`, `wardline-platform`, `wardline-policy`, `wardline-sandbox`, `wardline-vault`, `wardline-verify`):
    - `wardline-cert`: `WardCert` lineage subtree & segment-safe `--prefix` revocation, `MAX_CHAIN_DEPTH = 8`, monotonic attenuation, cumulative `--budget` chains, HTTP `--methods` / `net:METHOD:...` scopes, Ed25519 Holder Proof-of-Possession, persistent CRL.
    - `wardline-policy`: chain-wide wrapper enforcement on `[operator_forbid]`, `deny_lolbins`, and `allow_binaries`; 8-depth recursive wrapper unwrap & `env -S` block; joint per-rule `[[network.destinations]]` host+method+path+wildcard matching; Cedar-syntax ABAC; RO-over-RW glob specificity; strict schema validation.
    - `wardline-guard` (`invariants_i1_i7`, `invariants_i8_pe_och`, `invariant_i8_provenance_escrow`, `canary_exfil`, `chaos`, `property_attenuation`): armed `--root-pubkey` mandatory cert + Holder PoP enforcement, secret custody/redaction/rotation, fail-closed isolation, 240+ adversarial bypass corpus, intent-before-dispatch & Merkle checkpoints, panic freeze, monotonic sessions, single-use approvals, shadow escrow.
    - `wardline-sandbox` (unit + `tests/live_sandbox.rs`): `C-ABI v4` struct layout, fail-closed tier gating, golden image signing/tamper, `gVisor` OCI spec, `Firecracker` REST/vsock mock UDS/vsock orchestration & zero-NIC cleanup, `HCS` / `VZ` specs, plus 8 live Windows kernel checks (AppContainer zero-network denial, AppContainer filesystem isolation, JobObject IOCP timeout & OOM enforcement, `FILE_FLAG_FIRST_PIPE_INSTANCE` anti-squatting, isolated desktop + ACG).
    - `wardline-log` & `wardline-verify`: odd-leaf BLAKE3 Merkle inclusion proofs, Ed25519 seals & checkpoints, concurrent WAL writers, `--rule`/`--cert` query/export filters, `.tainted` panic freeze.
    - `wardline-mcp`: JSON-RPC `2024-11-05` frame/ID bounds, operator-bound `--cert` + `--holder-key` session enforcement, sandboxed streaming `wrap`, `servers` registry, optional pure-Rust `rustls` `--features tls`.
- **Release Binaries (`cargo build --release --bin wardline`, PE `0x8664`)**:
  - Built and exercised end-to-end against `scripts/bench.ps1` and `clients/contract_test_all.py` (Python, Rust, TypeScript, Go live IPC contract suite: **4/4 passed**).
- **Live CLI Smoke Verification**:
  - `wardline.exe doctor --json`: `abi: 4`, `distro: "win-x64"`, `appcontainer_supported: 1`, `hyperv_hcs_available: 1` (exit `0`).
  - `wardline.exe demo --json`: verifies `l1_supported`, `lolbin_denied`, `argv_shield_denied`, `ssrf_denied`, `cert_subtree_revoked`, `merkle_inclusion_verified` (exit `0`).
  - `wardline.exe check-net --policy schemas/wardline.v1.toml https://169.254.169.254/latest/meta-data --json`: denied with semantic exit code **`2`** (`PolicyDenied`) and remediation hint.

---

## 2. Linux x64 Verification (`linux-x64`)

- **Host Environment**: WSL2 Ubuntu / Linux x64 linked against `zig-out/linux-x64/libwardline_engine_x64.a` (`C-ABI v4`).
- **Kernel Containment Verified (`live_sandbox` & `cgroup_e2e`)**:
  - Fail-closed `require_userns = true` default launching children via `clone3` inside isolated PID + User + Net + Mount + IPC + UTS namespaces, Landlock LSM ABI 1–6 enforcement, full socket/`AF_UNIX` + 50-syscall comptime `seccomp-bpf` filter, zero-race `cgroup v2` `go_pipe` barrier attachment, and explicit `L1_degraded(no_userns)` tagging only when `[execution].allow_degraded_linux_l1_without_userns = true` is set.
- **L2 MicroVM Boundary Note**:
  - Firecracker REST/vsock orchestration and signed golden-image verification are exercised via mock UDS/vsock unit/integration tests; live KVM execution requires `/dev/kvm` and an operator-supplied signed kernel + rootfs containing `wardline-guest-agent`.

---

## 3. Dedicated `--release` Microbenchmarks (`scripts/bench.ps1` / `scripts/bench.sh`)

Benchmark scripts precompile all `--release` binaries and microbenchmark test targets **once upfront (outside timing)**, then run dedicated internal `std::time::Instant` microbenchmarks alongside prebuilt release CLI latency sampling (including sandboxed `wardline run` execution via `cli_run_l0_ms` in `bench.ps1` and `cli_run_l1_ms` in `bench.sh`):

| Benchmark | Command (`--release`) | Metric | Windows 11 x64 (`bench.ps1`) | Linux x64 CI (`ubuntu-latest`) | Linux ARM64 CI (`ubuntu-24.04-arm`) |
|---|---|---|---|---|---|
| **`policy_timing`** | `cargo test --release -p wardline-policy --test timing -- --nocapture` | `n = 10,000` policy evals (`p50`/`p95`/`p99`/`max` µs) | `p50=10.1 µs`, `p95=16.5 µs`, `p99=22.6 µs`, `max=140.6 µs` | `p50=2.64 µs`, `p95=5.32 µs`, `p99=5.38 µs`, `max=23.96 µs` | `p50=2.65 µs`, `p95=5.25 µs`, `p99=5.32 µs`, `max=9.44 µs` |
| **`audit_throughput`** | `cargo test --release -p wardline-log --test throughput -- --nocapture` | Batch group-commit & single-append events/sec | Group commit: `51,939 eps`; single: `101.6 eps` | Group commit: `414,234 eps`; single: `839.7 eps` | Group commit: `504,147 eps`; single: `4,864 eps` |
| **`guard_rss`** | `cargo test --release -p wardline-guard --test memory_rss -- --nocapture` | Idle `wardline-guard` resident set size (MiB) | `10.57 MiB` (`10,820 KiB`) | `8.59 MiB` | `7.47 MiB` |
| **`cli_doctor_json`** | `wardline doctor --json` (prebuilt release) | End-to-end CLI `p50` ms | `p50=12.75 ms` (`p95=15.98 ms`, `p99=19.82 ms`) | `p50=14.25 ms` | `p50=11.92 ms` |
| **`cli_policy_validate_json`** | `wardline policy validate schemas/wardline.v1.toml --json` | End-to-end CLI `p50` ms | `p50=9.77 ms` (`p95=14.16 ms`, `p99=19.96 ms`) | `p50=12.73 ms` | `p50=10.92 ms` |
| **`cli_demo_json`** | `wardline demo --json` (prebuilt release) | End-to-end CLI `p50` ms | `p50=98.34 ms` (`p95=109.49 ms`, `p99=121.43 ms`) | `p50=18.58 ms` | `p50=18.79 ms` |

---

## 4. Polyglot Client SDKs, Fuzz Targets & Scope Caveats

| SDK / Component | Verification Method | Notes |
|---|---|---|
| **Python SDK** (`clients/python`) | `unittest` + `clients/contract_test_all.py` | IPC `[u32 LE][JSON]` frame roundtrip & `ApprovalRequiredError` (`3`) / `DeniedError` (`2`) mapping |
| **TypeScript SDK** (`clients/ts`) | `node --experimental-strip-types --test` + contract suite | Direct TypeScript execution on Node 22.6+/24+ across Windows and Linux |
| **Rust SDK** (`clients/rust/wardline-client`) | `cargo test --offline` + contract suite | `#![forbid(unsafe_code)]`; IPC framing & typed error handling |
| **Go SDK** (`clients/go/wardline`) | `go test ./...` + contract suite | `TestIPCFrameAndCheckedResponse` & live daemon contract checks |
| **macOS & FreeBSD Runtime** | Cross-compiled Zig `C-ABI v4` `.a` archives + CI (`macos-latest`) | macOS Seatbelt SBPL, `live_sandbox`, `invariants_i1_i7`, and `clippy` verified on GitHub Actions `macos-latest`; FreeBSD live Capsicum/bhyve tests require a native FreeBSD host |
| **Fuzz Targets** (`fuzz/`) | **11 libFuzzer harnesses** + seed corpora staged in `fuzz/fuzz_targets/` | `fuzz_argv_shield`, `fuzz_cert_chain_cbor`, `fuzz_egress_http_response`, `fuzz_guard_ipc_frame`, `fuzz_guest_agent_protocol`, `fuzz_http_destination`, `fuzz_mcp_jsonrpc`, `fuzz_path_normalize`, `fuzz_pe_och_handles`, `fuzz_policy_toml`, `fuzz_wal_frames` (nightly `cargo-fuzz` runs are executed separately on Linux fuzzing runners) |

---

## 5. Multi-OS GitHub Actions CI & Supply-Chain Verification

- **Supply-Chain Audit (`supply-chain`: `cargo-deny` + `rustsec/audit-check`)**: Pure-Rust `rustls` TLS (zero OpenSSL), zero ignored RustSec advisories (`advisories ok`, `bans ok`, `licenses ok`, `sources ok`).
- **Native Runner Matrices (`Multi-OS CI` & `Security Scan`)**: Configured across `windows-latest` (`win-x64`), `ubuntu-24.04` / `ubuntu-latest` (`linux-x64` + `bench` + `tier1-gvisor` `runsc` probe/tests + `tier2-firecracker` `v1.10.1` `firecracker`/`jailer` probe/tests), `ubuntu-24.04-arm` (`linux-arm64`), `macos-15` (`clippy`, workspace tests, `live_sandbox` Seatbelt SBPL, `invariants_i1_i7`), and `Zig 8-Target OS × Arch C-ABI v4 Engine Cross-Build`.
