# Changelog

All notable changes to **Wardline (Multi-OS `x86_64` & `ARM64`)** are documented in this file.

## [1.1.0] — Multi-Agent Containment, MCP Tool-Poisoning Firewall, Enterprise SIEM & Forensic Bundles

### Hierarchical Multi-Agent / Subagent Isolation & 4-SDK Parity
- **Scoped Subagent Sessions (`wardline-guard`)**: Added `SubagentSpawn`, `SubagentList`, `SubagentRevoke`, and `Scoped` IPC wire operations with bounded lineage depth, per-subagent action budgets, isolated PE-OCH taint/opaque-handle spaces, optional isolated CoW shadow escrow, and cascading subtree revocation (rolling back active child escrows and purging handles across all descendants).
- **CLI & MCP Parity (`14 -> 17` Built-In MCP Tools)**: Added `wardline subagent spawn|list|revoke`, exposed `wardline_subagent_spawn`, `wardline_subagent_list`, and `wardline_subagent_revoke` over MCP stdio and Streamable HTTP (`2025-03-26`), and enabled `agent_id` scoping on action tools.
- **4-SDK Subagent Parity**: Added `subagent_spawn` / `subagentSpawn` / `SubagentSpawn`, `subagent_list` / `subagentList` / `SubagentList`, `subagent_revoke` / `subagentRevoke` / `SubagentRevoke`, and `send_scoped` / `sendScoped` / `SendScoped` across Python, TypeScript, Go, and Rust (`#![forbid(unsafe_code)]`, typed `GuardRequest`) SDKs, verified live end-to-end in `clients/contract_test_all.py`.

### MCP Tool-Poisoning Firewall, BLAKE3 Tool Pinning & Multi-Server Gateway
- **Tool-Poisoning Scanner & Lockfile (`wardline-mcp`)**: Added deterministic scanning of MCP `name`, `description`, `inputSchema`, and `annotations` for zero-width/BiDi/Unicode Tag-plane smuggling, hidden override directives, credential exfiltration lures, invalid tool names, and description padding bombs, plus canonical domain-separated BLAKE3 schema digest pinning (`ToolPinStore`, `wardline mcp pins list|clear`) detecting mid-session rug-pulls fail-closed.
- **Unified Multi-Server MCP Gateway (`wardline mcp gateway`)**: Aggregates multiple named upstream MCP backends under `<server>__<tool>` routing with automatic tool-poisoning filtering, schema pinning, cross-server provenance taint tracking (blocking untrusted-to-privileged confused-deputy pivots), policy argument inspection, and vault response secret scrubbing.

### Pure-Rust Secret Pattern Detector, Behavioral Circuit Breaker & Signed Policy Envelopes
- **12-Format Secret Detector & Workspace Scanner (`wardline-vault`, `wardline scan`)**: Added an `O(N)` zero-regex deterministic byte scanner (`scan_bytes`, `redact_detected_secrets`, `scan_workspace_dir`) covering AWS, GitHub, Stripe, Anthropic, OpenAI, Slack, Google, npm, PyPI, PEM private keys, JWTs, and high-entropy assignments with `[WARDLINE_REDACTED]`/`wl://cap/...` suppression and symlink/binary skip safety.
- **Sliding-Window Behavioral Anomaly Circuit Breaker (`wardline-policy`, `wardline-guard`)**: Tracks denials and secret-scrub hits in a bounded `MAX_EVENTS = 1024` sliding ring buffer to detect deny bursts, identical retry loops, denied-host SSRF sprays, and secret-leak bursts, escalating to approval or locking down compromised sessions automatically (surfaced in `ConsoleSnapshot`).
- **Ed25519 Signed Policy Envelopes & Declarative Policy Unit Tests (`wardline-cert`, `wardline-policy`)**: Added `wardline policy sign` / `wardline policy verify-sig` (`SignedPolicyEnvelope` binding policy TOML + optional Cedar digests with expiry windows) and `wardline policy test` for deterministic TOML test suites (`exec`, `fs_read`, `fs_write`, `http`) in CI.

### Enterprise SIEM Exporters, Signed Forensic Bundles & Fuzzing Expansion (`11 -> 15` Targets)
- **SIEM Exporters (`wardline-log`)**: Extended `wardline audit export --format` with `cef`, `ocsf` (v1.3.0), `otlp` (JSON logs), and RFC 5424 `syslog` alongside `json`, `jsonl`, and `csv`.
- **Signed Forensic Incident Bundles (`wardline-verify`)**: Added `wardline audit bundle create|verify` producing self-contained Ed25519-signed evidence packages embedding verified `.wlog` frames, RFC-6962 BLAKE3 Merkle inclusion proofs for high-interest incidents, and policy digests for offline verification.
- **15 libFuzzer Targets & 75 Corpus Seeds (`fuzz/`)**: Added `#![forbid(unsafe_code)]` targets `fuzz_sse_parser`, `fuzz_mcp_http_parser`, `fuzz_mcp_tool_poisoning`, and `fuzz_secret_detector` with 20 new corpus seeds (`55 -> 75`) verified deterministically in `crates/wardline-core/tests/fuzz_corpus_regression.rs`.

## [1.0.0] — Production Multi-OS & Multi-Arch Release (`win`/`linux`/`macos`/`freebsd` × `x64`/`arm64`)

### Transparent Egress Proxy, SSE Streaming & MCP Streamable HTTP (`2025-03-26`)
- **`wardline proxy` (`wardline-egress`)**: Added a transparent HTTP/HTTPS/`CONNECT` and `/proxy/<alias>/` egress proxy backed by pure-Rust `rustls` TLS, SSRF-immune pinned DNS resolution, Server-Sent Events (`SSE`) streaming (`SseParser`), cross-chunk secret scrubbing (`StreamScrubber`), and pre-dial `redb` byte/request budgets.
- **`wardline mcp serve-http` (`wardline-mcp`)**: Implemented MCP Streamable HTTP (`2025-03-26`) transport alongside stdio `2024-11-05`, enforcing mandatory constant-time Bearer authentication (auto-minting CSPRNG loopback tokens), Ed25519 Holder Proof-of-Possession (`--cert` + `--holder-key`), strict `Origin` anti-DNS-rebinding validation, HTTP smuggling rejection, and optional pure-Rust `rustls` TLS/mTLS (`--features tls`).

### Live Operator Security Console, Policy Intelligence & Agent Onboarding
- **`wardline console`**: Added a loopback-only hardened SOC web dashboard (real-time SSE `.wlog` WAL tailing, CSRF `Origin`/`Sec-Fetch-Site` + CSP headers, one-click HITL approval decisions, PE-OCH shadow-escrow diff commit/rollback, panic freeze) and an interactive ANSI `--tui` terminal dashboard.
- **`wardline init` & `wardline integrate`**: Added read-only workspace profiling & policy generation (`strict`/`balanced`/`ci`, enforcing the control-file firewall outside workspace write roots) and validated integration config generation for `claude-code`, `cursor`, `codex`, `vscode`, and `windsurf`.
- **`wardline policy diff --semantic --fail-on-loosened` & `wardline policy replay`**: Added semantic policy monotonicity diffing (including Cedar rules) with CI gate exit support, plus historical `.wlog` audit WAL policy impact replay.

### Native L2 MicroVM Runners, Golden Images & Modular Guard IPC
- **Native L2 Runners**: Added Windows Hyper-V HCS runner (`platforms/win-hcs/wardline_hcs_runner.zig` via `zig build hcs-runner`, `--check`) and macOS `Virtualization.framework` runner (`platforms/macos/wardline-vz-runner.swift`, `--check`), both enforcing zero-NIC invariants fail-closed and verified in CI.
- **Firecracker Golden Images & Live gVisor**: Upgraded `images/build.sh` and added `images/fetch-kernel.sh` for reproducible ext4 rootfs + verified Linux kernel packaging with end-to-end `wardline image sign` / `wardline image verify` checks in CI, plus live `runsc` gVisor execution tests.
- **Guard Protocol & Modularization**: Decomposed `wardline-guard` into modular execution/egress/escrow handlers and added `ConsoleSnapshot`, `ApprovalDecide`, `CertRevokeList`, and `Authenticated` (Holder PoP) IPC wire operations.

### 4-SDK Parity, Agent Adapters, Release Packaging, SBOM & Fuzz Regression
- **4-SDK Wire Parity**: Added `console_snapshot`, `approval_decide`, `cert_revoke_list`, and `send_authenticated` (Holder PoP) across Python, TypeScript, Go, and Rust (`#![forbid(unsafe_code)]`) SDKs with zero new dependencies, verified live in `clients/contract_test_all.py`.
- **Zero-Dependency Agent Adapters**: Added Python `WardlineToolWrapper` (`clients/python/wardline_client/adapters.py`: `wrap_exec`, `wrap_fetch`, `wrap_callable`) and TypeScript `wrapGuardedTool` / `createWardlineToolMiddleware` (`clients/ts/src/index.ts`) for LangChain, OpenAI Agents, Anthropic, and Vercel AI SDK with automatic fail-closed enforcement on `denied`, `approval_required`, and `panic_frozen`.
- **Release Pipeline, Installers & Package Manifests**: Added fail-closed SHA-256 installers (`scripts/install.sh`, `scripts/install.ps1`), Homebrew Formula (`packaging/homebrew/wardline.rb`), WinGet v1.6 manifest (`packaging/winget/Elephantpanda6.Wardline.yaml`), and upgraded `.github/workflows/release.yml` with per-target archives, `SHA256SUMS`, zero-external-action CycloneDX 1.5 JSON SBOM (`wardline-sbom.cdx.json`), and automated `publish-release` GitHub Release publishing.
- **Fuzz Corpus Regression**: Expanded all 11 `fuzz/corpus/` targets to 5 adversarial seeds each (55 seeds total) and added deterministic `#![forbid(unsafe_code)]` regression tests in `crates/wardline-core/tests/fuzz_corpus_regression.rs`.

## [0.4.0] — `C-ABI v4` Multi-OS & Multi-Arch Hardening Release (`win`/`linux`/`macos`/`freebsd` × `x64`/`arm64`)

### Workspace & Architecture
- Verified **14 Rust workspace crates** (`wardline-core`, `wardline-platform`, `wardline-policy`, `wardline-cert`, `wardline-approval`, `wardline-log`, `wardline-verify`, `wardline-vault`, `wardline-egress`, `wardline-sandbox`, `wardline-guard`, `wardline-mcp`, `wardline-guest-agent`, `wardline-cli`) plus standalone **`wardline-client`** SDK, preserving `#![forbid(unsafe_code)]` on all 12 non-FFI workspace crates (and `wardline-client`), with bounded OS/C-ABI FFI quarantined in `wardline-platform` and `wardline-sandbox`.
- Pure-Rust `rustls` (`ring`) TLS/mTLS across `wardline-egress` and `wardline-mcp --features tls` with zero OpenSSL dependencies and zero ignored RustSec advisories.

### Zig `C-ABI v4` Sandbox Engines & Kernel Isolation (`L0`–`L2`)
- Upgraded static containment engines across all **8 OS × Arch targets** (`win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `macos-x64`, `macos-arm64`, `freebsd-x64`, `freebsd-arm64`) to **`C-ABI v4`** (`WARDLINE_ABI_VERSION = 4`), adding `stdout_truncated`, `stderr_truncated`, and `effective_degraded` telemetry fields to `WlSpawnResult`.
- **Linux (`linux-x64`, `linux-arm64`)**: `clone3` PID + User + Net + Mount + IPC + UTS namespaces with fail-closed `require_userns = true` default (explicit opt-in `[execution].allow_degraded_linux_l1_without_userns`), Landlock LSM ABI 1–6 enforcement, full socket/`AF_UNIX` + 50-syscall comptime `seccomp-bpf` filter, zero-race `cgroup v2` `go_pipe` attachment, `L1.5` gVisor (`runsc`) OCI runner, and `L2` Firecracker + `jailer` REST/vsock orchestration.
- **Diagnostics & Fail-Closed Selection**: Added `select_backend_for_tier_configured`, fixed `wardline doctor` `l2_available` to reflect `caps.supports_tier(IsolationLevel::L2)`, and added `firecracker_version` probing alongside `runsc_version`.

### Auth, Provenance, Audit, CLI & MCP Hardening
- **Exact Timeout / OOM Exit Codes**: `wardline run` unconditionally returns exit `124` on child timeout and `137` on OOM kill, flushing `stdout` and `stderr` prior to every process exit.
- **WardCert Custody & Holder PoP**: Armed `--root-pubkey` enforces mandatory `WardCert` verification; added `--cert` + `--holder-key` Holder Proof-of-Possession support across `wardline run`, `wardline fetch`, `wardline escrow` (`begin`/`commit`/`rollback`), `wardline session advance`, `wardline policy reload`, `wardline mcp serve`, and `wardline mcp call`, with startup leaf-pubkey validation, JSON/CBOR cert parsing, atomic `0600` bearer cert file creation in `cert issue`/`cert delegate`, cumulative `--budget` chains, HTTP `--methods` scopes, and segment-safe `--prefix` revocation.
- **PE-OCH Provenance, Opaque Handles & CoW Escrow**: Full taint tracking, sink-confined opaque capability handles, Copy-on-Write shadow-escrow workspace transactions, fail-closed policy hot-reload, and all **14 built-in MCP `2024-11-05` tools**.
- **Audit & Policy Fixes**: Fail-closed sibling checkpoint discovery when `wardline audit verify` is given `--checkpoint-pubkey` without `--checkpoint`, `wardline audit checkpoint --json`, exact dual same-host alias matching in `wardline check-net`, and control-file workspace firewall enforcement.
- **Benchmarks & CI**: Expanded to **11 `cargo-fuzz` targets**, dedicated `--release` microbenchmarks (`policy_timing`, `audit_throughput`, `guard_rss`, plus sandboxed `cli_run_l0_ms`/`cli_run_l1_ms`), dynamic arch detection in `scripts/bench.ps1`, and live `tier1-gvisor` (`runsc`) and `tier2-firecracker` (`v1.10.1`) CI jobs.

## [0.2.0] — Multi-OS & Phase 2 Architecture Release (`win-x64`, `linux-x64`, `macos-x64`, `freebsd-x64`)

### Architecture & Workspace Restructuring
- Expanded the workspace to **14 Rust crates** plus the standalone **`wardline-client`** SDK crate:
  - **12 `#![forbid(unsafe_code)]` Rust crates**: `wardline-core`, `wardline-policy`, `wardline-secrets`, `wardline-audit`, `wardline-fs`, `wardline-egress`, `wardline-auth`, `wardline-sandbox`, `wardline-attest`, `wardline-mcp`, `wardline-cli`, and `wardline-guest-agent`.
  - **`wardline-platform`**: Quarantined OS FFI boundary (including Windows DPAPI & ACL helpers, POSIX credential/filesystem checks, and platform detection).
  - **`wardline-sandbox`**: Unified Zig `C-ABI v2` FFI shim dispatching cleanly across OS sandbox engines.
- Introduced **`assets/architecture-x64.svg`** and **`assets/architecture-x64.png`** (`3600x2400`) along with multi-OS documentation across `README.md` and `docs/*.md`.

### Multi-OS Zig `C-ABI v2` Sandbox Engines & Isolation Tiers (`L0`–`L2`)
- **Windows x64 (`win-x64`)**: `AppContainer`, restricted Job Objects, PE `0x8664` + CET validation, DPAPI secret sealing, and `-OReleaseFast` + `ntdll` Zig static linkage.
- **Linux x64 (`linux-x64`)**: Unprivileged user namespaces with Ubuntu 24.04 AppArmor restriction detection (`probeUsernsEnabled()`), Landlock LSM path enforcement, and a 22-syscall / socket-family `seccomp-bpf` policy.
- **macOS x64 (`macos-x64`)**: Seatbelt (`sandbox-exec`) profile builder with `/private` symlink alias emission and POSIX `rusage` peak memory accounting.
- **FreeBSD amd64 (`freebsd-x64`)**: `Capsicum` capability mode, `procdesc`, and `rctl` resource limits.
- **Fail-Closed Isolation Tiers**: Added `L0` (Direct Process Broker), `L1` (OS Kernel Sandbox via Zig `C-ABI v2`), `L1.5` (`gVisor`), and `L2` (MicroVM via `Firecracker` / `HCS` / `VZ` paired with `wardline-guest-agent`).

### Security, Policy, Egress & Audit Enhancements
- **Operator Governance**: Added `[operator_forbid]` non-overridable ceiling rules and two-phase `[session]` (`Setup -> Run`) execution lifecycles.
- **Deep Command Shielding**: Added 8-depth `argv_shield` wrapper and interpreter inspection to block chained shell/interpreter bypasses.
- **Delegation & Revocation**: Implemented `WardCert` hierarchical Ed25519 capability tokens (`MAX_CHAIN_DEPTH = 8`) with cascading subtree CRL revocation.
- **Host-Sealed Vault**: Added `--value-file` secret ingestion and live `rotate_master_key()` re-encryption across host-sealed stores.
- **Persistent Egress Accounting**: Added `redb`-backed egress `BudgetStore` tracking alongside pinned anti-SSRF DNS resolution.
- **Cryptographic Attestation**: Added `WLG1` `BLAKE3` Merkle inclusion proofs, signed Ed25519 checkpoints, and `.tainted` panic freeze protection.
- **MCP Broker & Auto-Learning**: Added `wardline-mcp` `serve`, `wrap`, `servers`, and `--learn` policy synthesis.
- **Verification & SDKs**: Expanded to **4 SDKs** (`Rust`, `Python`, `TypeScript`, `Go`), **7 formal security invariants (`I1`–`I7`)**, and **7 `cargo-fuzz` targets**, verified by multi-OS CI across Windows, Linux, and macOS.

## [0.1.0] — Initial Clean-Room Release (`win-x64`)

### Added
- Clean-room 12-crate Rust control plane with `#![forbid(unsafe_code)]` across workspace logic crates.
- Native Zig `C-ABI v1` sandbox engine (`engine_x64`) enforcing Win32 PE `0x8664` binary gates, Job Objects, and `AppContainer` tokens.
- Host-sealed DPAPI vault (`wardline vault`), brokered NTFS access (`wardline fs`), DNS-pinned anti-SSRF HTTP proxy (`wardline egress`), Ed25519 capability tokens (`wardline-auth`), and hash-chained `BLAKE3` + Ed25519 audit logs (`wardline audit`).
- Python and TypeScript zero-dependency SDKs.
