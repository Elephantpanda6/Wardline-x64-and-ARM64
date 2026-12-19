# Wardline — x64 & ARM64

![Wardline Multi-OS x64 and ARM64 Banner](assets/banner.svg)

> **Unified Multi-OS & Multi-Arch Zero-Trust Capability Broker, Host-Sealed Secret Vault, Pure-Rust `rustls` Anti-SSRF Egress Proxy, Kernel Process Sandbox (`L0`–`L2`, `C-ABI v4`), Cedar-Syntax ABAC Engine, Provenance-Escrow & Opaque Capability Handles (PE-OCH), and Merkle Audit Runtime across Windows, Linux, macOS, and FreeBSD (`x86_64` & `aarch64`).**

[![Multi-OS & Multi-Arch CI](https://github.com/Elephantpanda6/Wardline-x64-and-ARM64/actions/workflows/ci.yml/badge.svg)](https://github.com/Elephantpanda6/Wardline-x64-and-ARM64/actions/workflows/ci.yml)
[![Security Scan](https://github.com/Elephantpanda6/Wardline-x64-and-ARM64/actions/workflows/security-scan.yml/badge.svg)](https://github.com/Elephantpanda6/Wardline-x64-and-ARM64/actions/workflows/security-scan.yml)
[![Rust Workspace](https://img.shields.io/badge/Rust-14%20crates%20(12%2B1%20forbid%20unsafe)-orange)](#architecture-summary)
[![Zig Native Engines](https://img.shields.io/badge/Zig-8%20OSxArch%20Engines%20(C--ABI%20v4)-f7a41d)](#cross-os--cross-arch-platform-matrix)
[![Pure Rust TLS](https://img.shields.io/badge/TLS-Pure%20Rust%20rustls%20(Zero%20OpenSSL)-brightgreen)](#architecture-summary)
[![SDKs](https://img.shields.io/badge/SDKs-Python%20%7C%20TypeScript%20%7C%20Go%20%7C%20Rust-blue)](docs/CLI_AND_MCP.md#3-polyglot-client-sdks)
[![Fuzz Targets](https://img.shields.io/badge/Fuzzing-15%20libFuzzer%20Targets%20(75%20Seeds)-purple)](docs/GUIDE.md#4-mcp-supply-chain--fuzzing)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-slate)](#license)

`Wardline` combines layered capability controls in a single unified `x86_64` + `aarch64` codebase — host-sealed vault custody with pure-Rust 12-format secret detection (`wardline scan`), hierarchical multi-agent/subagent isolation with cascading kill-switch revocation, MCP tool-poisoning firewall & BLAKE3 schema pinning (`wardline mcp gateway`), chain-wide `argv_shield` + LOLBin/wrapper filtering, segment-by-segment path containment, session provenance taint tracking & atomic Copy-on-Write workspace escrow (`PE-OCH`), sliding-window behavioral anomaly circuit breaking, Ed25519 signed policy envelopes & declarative policy unit testing (`wardline policy test`), fail-closed `L1`/`L1.5`/`L2` kernel isolation, pinned anti-SSRF egress proxying, and canonically verified BLAKE3/Ed25519 audit logs with enterprise SIEM exporters (`CEF`/`OCSF`/`OTLP`/`Syslog`) and signed forensic incident bundles — to sharply restrict what compromised prompts, untrusted tool calls, or hostile child processes can access or execute within explicit [trust boundaries](#residual-risks--trust-boundaries).

### What's New in `v1.1`
- **Hierarchical Multi-Agent & Subagent Isolation (`wardline subagent`, 17 MCP tools, 4-SDK parity)**: Spawn scoped subagent sessions with parent lineage, per-subagent action budgets, isolated PE-OCH taint/handles, optional isolated CoW shadow escrow, and cascading kill-switch revocation (`subagent_spawn`, `subagent_list`, `subagent_revoke`, `scoped`) that atomically rolls back child escrows and purges handles across every descendant.
- **MCP Tool-Poisoning Firewall, BLAKE3 Tool Pinning & Multi-Server Gateway (`wardline mcp gateway`, `wardline mcp pins`)**: Unified `<server>__<tool>` proxy scanning tool definitions for Unicode steganography (zero-width, BiDi overrides, Tag Plane), prompt-injection directives, credential exfiltration lures, and description padding bombs, enforcing BLAKE3 canonical schema lockfiles against rug-pulls and blocking cross-server confused-deputy taint propagation.
- **Pure-Rust 12-Format Secret Pattern Detector (`wardline scan`)**: Deterministic `O(N)` byte scanner covering 12 cloud/API/PEM/JWT/high-entropy secret classes without leaking raw values or touching symlinks/binary files, honoring `[WARDLINE_REDACTED]` and `wl://cap/...` opaque handles.
- **Sliding-Window Behavioral Anomaly Circuit Breaker**: Bounded ring-buffer detector inside `wardline-guard` catching deny bursts, identical retry loops, denied-host SSRF sprays, and secret-scrub bursts to automatically escalate to approval or lock down compromised agent loops.
- **Enterprise SIEM Exporters & Signed Forensic Incident Bundles**: `wardline audit export --format cef|ocsf|otlp|syslog` alongside `wardline audit bundle create|verify` packaging verified `.wlog` frames, RFC-6962 Merkle inclusion proofs for high-interest incidents, and policy digests under Ed25519 signatures.
- **Ed25519 Signed Policy Envelopes & Declarative Policy Testing**: `wardline policy sign` / `wardline policy verify-sig` bind policy TOML + optional Cedar files to trusted Ed25519 signers with expiry windows, and `wardline policy test` runs CI-grade TOML test suites against the live evaluator.
- **Expanded Fuzzing Coverage (`15` libFuzzer targets / `75` regression corpus seeds)**: Added `fuzz_sse_parser`, `fuzz_mcp_http_parser`, `fuzz_mcp_tool_poisoning`, and `fuzz_secret_detector` with deterministic `#![forbid(unsafe_code)]` corpus regression tests.

---

## System Architecture Diagrams (`x64` & `ARM64`)

### `x86_64` (`AMD64`) Architecture
![Wardline x64 Security Architecture](assets/architecture-x64.png)

*(Vector source: [`assets/architecture-x64.svg`](assets/architecture-x64.svg))*

### `aarch64` (`ARM64`) Architecture
![Wardline ARM64 Security Architecture](assets/architecture-arm64.png)

*(Vector source: [`assets/architecture-arm64.svg`](assets/architecture-arm64.svg))*

---

## Architecture Summary

Wardline separates execution into three hard privilege zones:

1. **Zone 1 — Untrusted Caller & Hardened IPC Boundary**:
   `wardline-mcp` (stateless MCP stdio `2024-11-05` + Streamable HTTP `2025-03-26` server exposing 17 built-in tools with strict `Origin` anti-DNS-rebinding and constant-time Bearer/PoP auth, unified multi-server `gateway` with tool-poisoning firewall and BLAKE3 rug-pull pinning, sandboxed streaming third-party `wrap` proxy, and optional pure-Rust `rustls` TLS/mTLS via `--features tls`, `#![forbid(unsafe_code)]`), `wardline proxy` (transparent HTTP/HTTPS/`CONNECT` + `/proxy/<alias>/` SSE egress proxy with cross-chunk secret scrubbing), `wardline console` (loopback-only SOC web + `--tui` operator dashboard with live SSE WAL tailing, subagent & behavioral circuit-breaker telemetry, one-click HITL approvals, PE-OCH escrow commit/rollback, and panic freeze), `wardline` CLI (`#![forbid(unsafe_code)]`, semantic exit codes `0`/`1`/`2`/`3`/`124`/`137`, plus `init`, `integrate`, `scan`, `subagent`, `policy diff --semantic --fail-on-loosened`, `policy replay`, `policy test`, `policy sign`/`verify-sig`, `audit export --format cef|ocsf|otlp|syslog`, and `audit bundle`), and live contract-tested Python, TypeScript, Go, and Rust SDKs (with `Subagent*`/`Scoped`, `Authenticated` Holder PoP / Console / Approval parity and zero-dependency Python & TypeScript agent adapters) talk to `wardline-guard` over a mutually authenticated local pipe:
   - **Windows (`x64` & `ARM64`)**: `\\.\pipe\wardline_guard` (`FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`, user + SYSTEM SDDL).
   - **Linux / macOS / FreeBSD (`x64` & `ARM64`)**: `0600` Unix Domain Socket verifying `SO_PEERCRED` / `LOCAL_PEERCRED` peer UID equality.
2. **Zone 2 — Trusted Computing Base (`wardline-guard`)**:
   Enforces immutable `[operator_forbid]` overrides first (preserved across atomic policy hot-reload), verifies optional Ed25519 signed policy envelopes, evaluates TOML v1 policy + zero-dependency `#![forbid(unsafe_code)]` Cedar-syntax ABAC rules (`[session]` one-way `Setup -> Run`, cross-OS globs with RO-over-RW specificity, control-dir & workspace-binary firewalls, recursive 8-layer `argv_shield` wrapper unwrapping, `Allow` / `NeedApproval` / `Deny`), enforces **Hierarchical Subagent Isolation** (bounded depth, per-subagent action budgets, isolated PE-OCH provenance/handles/escrows, and cascading kill-switch revocation), runs the **Sliding-Window Behavioral Anomaly Circuit Breaker** (deny bursts, retry loops, host sprays, secret-leak bursts), enforces **Provenance-Escrow & Opaque Capability Handles (`PE-OCH`)** against indirect prompt injection, verifies offline Ed25519 `WardCert` delegation chains with Holder Proof-of-Possession (`CertProof` + bounded anti-replay nonce cache) and segment-safe prefix CRLs, gates mutating actions behind single-use `redb` HITL approvals, injects credentials inside pure-Rust `rustls` `wardline-egress` (zero OpenSSL / `native-tls` dependency, zero ignored RustSec advisories) via single-lookup DNS pinning + cross-chunk secret scrubbing + pre-dial wire-level `redb` byte/request budgets, and records `ActionIntent` -> `ActionOutcome` in a locked canonical-CBOR `BLAKE3` + `Ed25519` `.wlog` WAL with RFC-6962 binary Merkle proofs, SIEM export (`CEF`/`OCSF`/`OTLP`/`Syslog`), Ed25519 signed forensic incident bundles, and irreversible `.tainted` panic freeze.
   Of the **14 workspace crates**, **12 enforce `#![forbid(unsafe_code)]`** (plus standalone `#![forbid(unsafe_code)]` `wardline-client`, **13 zero-unsafe crates total**); OS FFI and Zig FFI are quarantined solely inside `wardline-platform` and `wardline-sandbox`.
3. **Zone 3 — OS Kernel Containment (`Zig C-ABI v4`, `L0`–`L2`, 8 OS × Arch Targets)**:
   Strict fail-closed tier selection (`select_backend_for_tier_configured` never silently downgrades) spawning `wardline-guest-agent`, one-shot native executables, or streaming sandboxed children (`spawn_streaming`) across Windows, Linux, macOS, and FreeBSD (`x86_64` & `aarch64`):
   - **Linux (`x64` & `ARM64`)**: `clone3` PID+User+Net+Mount+IPC+UTS namespaces (`getpid()==1`), read-only `/usr`/`/bin`/`/lib`/`/lib64` bind-remounts, full socket/`AF_UNIX` seccomp-bpf cutoff (`EACCES`), Landlock ABI 1–6 (`SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL`), zero-race `cgroup v2` `go_pipe` barrier attachment, and ARM64 `PAC`/`BTI`/`MTE` telemetry + QEMU user-mode emulation firewall.
   - **Windows (`x64` & `ARM64`)**: Zero-network `AppContainer` + optional `LPAC` + hardened `JobObject` + IOCP + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + `ACG`/`CET` + native PE `0x8664`/`0xAA64` Prism emulation firewall.
   - **macOS (`x64` & `ARM64`)**: Hardened Seatbelt (`sandbox_init` SBPL) default-deny with `(deny sysctl*)` + `(deny sysctl-write)` before `(allow sysctl-read)`, network disabled, `rlimit`, and Apple Silicon Rosetta 2 firewall.
   - **FreeBSD (`x64` & `ARM64`)**: `rlimit` + closed FDs + Capsicum `cap_enter()` capability mode + `bhyve` adapter.

---

## Cross-OS × Cross-Arch Platform Matrix

| Target (`zig build all-engines`) | Static Zig Engine (`C-ABI v4`) | L1 Default Kernel Containment | L1.5 Hardened Profile | L2 Hypervisor Readiness (Fail-Closed) |
|---|---|---|---|---|
| **Windows x64** (`win-x64`) | `wardline_engine_x64.lib` | Zero-network `AppContainer` + optional `LPAC` + Hardened `JobObject` + IOCP + `HANDLE_LIST` + ACG/CET (`PE 0x8664`) | Adds `Win32kSystemCallDisable` + `BlockNonMicrosoftBinaries` | Native Hyper-V HCS runner (`wardline-hcs-runner.exe` via `zig build hcs-runner`) + signed golden image (`l2_hcs`) |
| **Windows ARM64** (`win-arm64`) | `wardline_engine_arm64.lib` | Zero-network `AppContainer` + optional `LPAC` + Hardened `JobObject` + IOCP + `HANDLE_LIST` + ACG + Prism x86-on-ARM64 firewall (`PE 0xAA64`) | Adds `Win32kSystemCallDisable` + `BlockNonMicrosoftBinaries` | Native Hyper-V HCS runner (`wardline-hcs-runner.exe` via `zig build hcs-runner`) + signed golden image (`l2_hcs`) |
| **Linux x64** (`linux-x64`) | `libwardline_engine_x64.a` | Fail-closed `require_userns = true`: `clone3` PID+User+Net+Mount+IPC+UTS namespaces + RO system bind-remounts + `cgroup v2` `go_pipe` barrier + Landlock ABI 1–6 + full socket/`AF_UNIX` `seccomp-bpf` block | Rootless zero-NIC `gVisor` `runsc` (`l15_gvisor`) | KVM + Firecracker REST/vsock zero-NIC pool (`l2_firecracker`) + reproducible ext4 golden image pipeline (`images/build.sh`, `images/fetch-kernel.sh`) |
| **Linux ARM64** (`linux-arm64`) | `libwardline_engine_arm64.a` | Same Linux L1 stack + hardware `PAC`/`BTI`/`MTE` posture probe + QEMU user-mode emulation firewall | Rootless zero-NIC `gVisor` `runsc` (`l15_gvisor`) | KVM + Firecracker REST/vsock zero-NIC pool (`l2_firecracker`) + reproducible ext4 golden image pipeline (`images/build.sh`, `images/fetch-kernel.sh`) |
| **macOS x64** (`macos-x64`) | `libwardline_engine_x64.a` | Hardened Seatbelt (`sandbox_init` SBPL) default-deny + network disabled + `rlimit` | Seatbelt + `(deny process-fork)` | Native Apple `Virtualization.framework` runner (`platforms/macos/wardline-vz-runner.swift`, virtio-vsock `l2_vz`) |
| **macOS ARM64** (`macos-arm64`) | `libwardline_engine_arm64.a` | Same macOS L1 stack + Apple Silicon `PAC` + Rosetta 2 firewall | Seatbelt + `(deny process-fork)` | Native Apple `Virtualization.framework` runner (`platforms/macos/wardline-vz-runner.swift`, virtio-vsock `l2_vz`) |
| **FreeBSD x64 & ARM64** (`freebsd-x64`, `freebsd-arm64`) | `libwardline_engine_{x64,arm64}.a` | `rlimit` + closed FDs + Capsicum `cap_enter()` capability mode | Strict syscall/process lockdown | FreeBSD `bhyve` adapter (`l2_bhyve`) |

---

## Verified CI Benchmarks (`x86_64` & `aarch64`)

Measured on GitHub Actions Linux runners (`--release` via [`scripts/bench.sh`](scripts/bench.sh); see [`docs/TEST_RESULTS.md`](docs/TEST_RESULTS.md) for full cross-OS results):

| Benchmark | Linux `x86_64` | Linux `aarch64` |
|---|---|---|
| Policy evaluation latency (`n = 10,000`) | `p50 = 2.23 µs` / `p99 = 8.36 µs` | `p50 = 3.98 µs` / `p99 = 8.36 µs` |
| Audit WAL group-commit throughput (Ed25519 sealed) | `345,687 events/sec` | `303,019 events/sec` |
| Idle `wardline-guard` Resident Set Size (RSS) | `8.55 MiB` (`8,752 KiB`) | `9.43 MiB` (`9,652 KiB`) |
| `wardline demo --json` end-to-end | `p50 = 17.47 ms` | `p50 = 29.86 ms` |
| `wardline run` L1 (`clone3` + seccomp + Landlock) | `p50 = 52.17 ms` (`p99 = 63.09 ms`) | `p50 = 54.38 ms` (`p99 = 68.66 ms`) |

---

## Residual Risks & Trust Boundaries

Wardline reduces blast radius through defense-in-depth, not magic invulnerability. Operators should plan around these explicit boundaries:

- **Argv Denylist Residuals**: `argv_shield` blocks known shells, LOLBins, script extensions, inline interpreter flags, and nested wrappers up to 8 layers deep across the full unwrapped command chain. However, denylists alone cannot anticipate every embedded execution escape inside general-purpose utilities or build toolchains (for example, `sed e`, `.git/hooks`, or custom build scripts inside allowlisted compilers/toolchains). Operators needing strict command boundaries should combine a narrow `[execution].allow_binaries` allowlist with `L1`/`L1.5`/`L2` kernel containment and shadow-escrow or read-only workspace rules.
- **Audit WAL External-Anchoring Caveat**: Canonical-CBOR decoding, per-interval Ed25519 seals, and BLAKE3 Merkle checkpoints detect every single-byte edit, frame reordering, and mid-session truncation inside `.wlog` files. Detecting whole-tail deletion of an entire trailing session (or wholesale rollback of the log file to an earlier valid checkpoint) requires verifying the log against an **externally anchored checkpoint** stored outside the host's mutable workspace (`wardline audit verify --checkpoint-pubkey <hex>`).
- **Linux `L1` Fail-Closed Default (`require_userns = true`)**: Linux `L1` launches children via `clone3` inside isolated PID, User, Net, Mount, IPC, and UTS namespaces with Landlock LSM ABI 1–6 and a full socket/`AF_UNIX` seccomp-bpf block, failing closed if unprivileged user namespaces are disabled by host sysctl/AppArmor. Operators who knowingly choose to run without user namespaces must opt in via `[execution].allow_degraded_linux_l1_without_userns = true`, which explicitly records runs as `L1_degraded(no_userns)`.
- **L2 MicroVM Status**: Firecracker REST/vsock orchestration, `wardline-guest-agent` wire protocol, and Ed25519 signed golden-image verification are implemented and verified with mock UDS/vsock and live `firecracker`/`jailer` probe tests in CI on both `x86_64` and `aarch64`. Live KVM microVM execution requires an operator-supplied Linux kernel and rootfs image containing `wardline-guest-agent`, signed via `wardline image sign` and pinned in policy (`[execution].l2_image_dir`, `[execution].l2_image_pubkey_hex`).
- **Security Disclosures**: Please report vulnerabilities responsibly following [`.github/SECURITY.md`](.github/SECURITY.md).

---

## Quick Start

### One-Line Prebuilt Release Installers (Fail-Closed SHA-256 Verified)
Release tags publish 6 OS × Arch archives, `SHA256SUMS`, and a CycloneDX 1.5 JSON SBOM (`wardline-sbom.cdx.json`) via [`.github/workflows/release.yml`](.github/workflows/release.yml), alongside Homebrew ([`packaging/homebrew/wardline.rb`](packaging/homebrew/wardline.rb)) and WinGet ([`packaging/winget/Elephantpanda6.Wardline.yaml`](packaging/winget/Elephantpanda6.Wardline.yaml)) manifests:

```bash
# Linux & macOS (x64 & ARM64) — verifies SHA256SUMS fail-closed into ~/.local/bin
curl -fsSL https://raw.githubusercontent.com/Elephantpanda6/Wardline-x64-and-ARM64/main/scripts/install.sh | bash
```

```powershell
# Windows (x64 & ARM64, PowerShell 5.1+) — verifies SHA256SUMS fail-closed into $env:LOCALAPPDATA\Wardline\bin
.\scripts\install.ps1 -Version latest
```

### Bootstrap Workspace & Connect Your Coding Agent
```bash
# 1. Profile workspace ecosystems & generate least-privilege policy outside writable workspace root
wardline init --workspace . --profile balanced

# 2. Generate MCP/hook config for Claude Code, Cursor, Codex, VS Code, or Windsurf
wardline integrate claude-code --policy ../wardline.v1.toml

# 3. Launch live loopback SOC console (web + SSE or ANSI --tui) & transparent egress proxy
wardline console --tui
wardline proxy --policy ../wardline.v1.toml --bind 127.0.0.1:8787
```

### Build from Source — Windows (`x64` & `ARM64` — PowerShell)
```powershell
# 1. Build all 8 (OS x Arch) Zig C-ABI v4 containment engines and run Zig tests
zig build all-engines
zig build common-tests
zig build test

# 2. Lint, test all 14 workspace crates (default + pure-Rust TLS + I1-I8 invariants), and build 5 release binaries
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p wardline-mcp --features tls --all-targets -- -D warnings
cargo test --workspace -- --test-threads=1
cargo test -p wardline-mcp --features tls -- --test-threads=1
cargo build --release --bins

# 3. Inspect host silicon/OS capabilities, run the offline 5-pillar demo, and validate policies
.\target\release\wardline.exe doctor --json
.\target\release\wardline.exe demo --json
.\target\release\wardline.exe policy validate .\schemas\wardline.v1.toml --json
.\target\release\wardline.exe check-net --policy .\schemas\wardline.v1.toml https://169.254.169.254/latest/meta-data --json
```

### Linux & macOS (`x64` & `ARM64` — bash / zsh)
```bash
# 1. Build all 8 (OS x Arch) Zig C-ABI v4 containment engines and run Zig tests
zig build all-engines
zig build common-tests
zig build test

# 2. Lint, test all 14 workspace crates (default + pure-Rust TLS), and build 5 release binaries
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p wardline-mcp --features tls --all-targets -- -D warnings
cargo test --workspace -- --test-threads=1
cargo test -p wardline-mcp --features tls -- --test-threads=1
cargo build --release --bins

# 3. Inspect host capabilities, run the offline demo, and run release microbenchmarks
./target/release/wardline doctor --json
./target/release/wardline demo --json
./scripts/bench.sh 1000
```

---

## Documentation Index

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — 14-crate workspace breakdown, `C-ABI v4` streaming contracts, pure-Rust `rustls` TLS, and binary hardening
- [`docs/PLATFORMS_AND_USECASES.md`](docs/PLATFORMS_AND_USECASES.md) — Multi-OS & multi-arch (`x64` + `ARM64`) matrix, silicon hardware extensions, and deployment use cases
- [`docs/POLICY.md`](docs/POLICY.md) — Declarative TOML v1 policy schema, Cedar-syntax ABAC, cross-OS globs, RO-over-RW specificity, atomic hot-reload, `[operator_forbid]`, `[session]`, and `L0`–`L2` tiers
- [`docs/RFC_PE_OCH.md`](docs/RFC_PE_OCH.md) — Provenance-Escrow & Opaque Capability Handles (PE-OCH) specification
- [`docs/CLI_AND_MCP.md`](docs/CLI_AND_MCP.md) — 5 release binaries, full CLI reference, semantic exit codes (`0`/`1`/`2`/`3`/`124`/`137`), sandboxed streaming `mcp wrap` + pure-Rust TLS/mTLS, and Python/TS/Go/Rust SDKs
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — Threat actors, `I1`–`I8` security invariants, structural mitigations, and residual risks
- [`docs/GUIDE.md`](docs/GUIDE.md) — Prerequisites (zero OpenSSL needed), native/cross compilation, operator runbook, benchmarks, and 15 `cargo-fuzz` targets (75 corpus seeds)
- [`docs/REVIEW.md`](docs/REVIEW.md) — Internal architecture & security self-review checklist
- [`docs/REDTEAM_REPORT.md`](docs/REDTEAM_REPORT.md) — Independent adversarial `PE-OCH` red-team verification report
- [`docs/VULNERABILITY_REPORT.md`](docs/VULNERABILITY_REPORT.md) — Hardening ledger
- [`docs/TEST_RESULTS.md`](docs/TEST_RESULTS.md) — Windows, Linux (`x64` & `ARM64`), macOS, SDK contract, and microbenchmark verification evidence
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Contributor safety invariants and local verification steps
- [`.github/SECURITY.md`](.github/SECURITY.md) — Responsible vulnerability disclosure policy

## License

Dual-licensed under [`MIT`](LICENSE-MIT) or [`Apache-2.0`](LICENSE-APACHE), at your option.
