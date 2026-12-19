# Wardline Threat Model & Security Invariants

## 1. Security Objective

Ensure that untrusted AI agents, generated tool invocations, wrapped third-party MCP servers, and fetched remote content cannot execute arbitrary host binaries, escape their workspace, exfiltrate host credentials, pivot into loopback/cloud metadata/LAN endpoints, downgrade sandbox containment, or tamper undetected with the audit trail — across Windows, Linux, macOS, and FreeBSD on both x64 and ARM64.

---

## 2. Structural Defenses

| Threat Vector | Mitigation & Code Location |
|---|---|
| Ambient secret exposure & hardcoded workspace credentials | Secrets live only inside `wardline-vault` (`VirtualLock`/`mlock` + zeroize-on-drop `SecretBytes`, DPAPI or `0600 WLV1`, owner-ACL `--value-file` input, atomic `rotate_master_key`); spawned children & MCP servers receive `env_clear()` + safe allowlist only; stdout/stderr and HTTP/SSE responses pass through cross-chunk `StreamingScrubber`/`StreamScrubber`; `wardline-vault/src/detector.rs` (`wardline scan`) detects 12 secret formats deterministically in `O(N)` without emitting raw values. |
| MCP tool-poisoning, schema rug-pulls & cross-server confused-deputy | `wardline-mcp/src/poisoning.rs` scans every upstream tool `name`, `description`, `inputSchema`, and `annotations` for zero-width/BiDi/Tag-plane Unicode smuggling, override directives, credential lures, and padding bombs; `ToolPinStore` pins canonical BLAKE3 tool digests to detect mid-session rug-pulls fail-closed; `wardline-mcp/src/gateway.rs` tracks cross-server taint so untrusted upstream MCP servers cannot pivot into privileged servers. |
| Compromised subagent lateral movement & runaway loops | `wardline-guard` isolates spawned subagents with bounded parent lineage depth, per-subagent action budgets, isolated PE-OCH taint/opaque-handle registries, and optional isolated CoW shadow escrows; `SubagentRevoke` cascades deterministically across all descendants, rolling back child escrows and purging handles. `wardline-policy/src/anomaly.rs` runs a bounded sliding-window behavioral circuit breaker (`DenyBurst`, `IdenticalDenyLoop`, `HostSpray`, `SecretLeakBurst`) that escalates or locks down runaway/probing agents with clock-skew-safe monotonic cooldowns. |
| Unsigned or tampered policy rollouts | `wardline-cert/src/policy_sig.rs` (`wardline policy sign` / `verify-sig`) binds policy TOML and optional Cedar files to trusted Ed25519 signers with domain separation and validity windows; `wardline policy test` verifies policy invariants deterministically in CI; `wardline-guard` preserves immutable `[operator_forbid]` rules across hot-reloads. |
| Shell / interpreter / nested wrapper evasion | `wardline-core/src/lolbin.rs` blocks 25 Windows + 34 Unix LOLBins and 19 Win + 14 Unix script extensions; `wardline-policy/src/argv_shield.rs` recursively unwraps nested wrappers (depth 8), blocks `env -S` & inline flags, enforces `[operator_forbid]`, `deny_lolbins`, and `allow_binaries` across every link in the unwrapped chain, and keeps `[operator_forbid]` ahead of policy/cert allowlists. |
| Symlink / NTFS junction / ADS escape | `wardline-core/src/path.rs` rejects raw prefixes & `:`; `wardline-guard/src/file_broker.rs` (via `wardline-platform/src/fs_safe.rs`) walks every path segment from `base_dir` checking `FILE_ATTRIBUTE_REPARSE_POINT` (Win) or `O_NOFOLLOW` (Unix). |
| Sandbox downgrade or kernel escape | `wardline-sandbox/src/driver.rs` (`select_backend_for_tier`, `C-ABI v4`) fails closed on `unisolated`/`L0`/`L1`/`L1.5`/`L2`; Linux `L1` enforces `require_userns = true` via `clone3` PID+User+Net+Mount+IPC+UTS namespaces, Landlock LSM ABI 1–6, and a full socket/`AF_UNIX` `seccomp-bpf` cutoff; Windows `L1.5` enforces Win32k & Non-MS-Binary blocks; macOS `L1.5` denies `process-fork`. |
| Sandbox network escape & SSRF | `L1` child runs with `0` AppContainer network capabilities (Windows), isolated `CLONE_NEWNET` + full socket/`AF_UNIX` `seccomp-bpf` cutoff (Linux), or Seatbelt `(deny network*)` (macOS); `wardline-egress` enforces single-lookup DNS pinning, joint per-rule `[[network.destinations]]` host+method+path matching, RFC 9110 method/target checks, connect/max timeouts, and durable `redb` transfer budgets. |
| Delegated cert chain replay, bypass, or parent compromise | Whenever `wardline guard-serve` is armed with `--root-pubkey`, `WardCert` verification is unconditionally mandatory; `--require-holder-pop` (and operator-bound `wardline-mcp serve --cert --holder-key`) enforces Ed25519 Holder Proof-of-Possession so untrusted clients/models cannot drop or swap certs. `wardline-cert` binds `lineage: Vec<Uuid>` (`MAX_CHAIN_DEPTH = 8`), enforces monotonic cumulative `--budget` limits, and supports both UUID lineage and hierarchical segment-safe `--prefix` subject revocation in `CrlStore` / `RevocationList`. |
| IPC squatting & frame DoS | Windows `\\.\pipe\wardline_guard` requires `FIRST_PIPE_INSTANCE`, `REJECT_REMOTE_CLIENTS`, and user+SYSTEM SDDL; Unix UDS enforces `0600` mode and `SO_PEERCRED`/`LOCAL_PEERCRED` peer UID equality; frames capped at `16 MiB` (IPC) / `1 MiB` (MCP JSON-RPC). |
| Cross-ISA bypass on ARM64 / foreign ELF/PE | `binary.rs` + Zig engines enforce `StrictNative` by default and block foreign/emulated ISAs fail-closed unless explicitly opted in. |
| Audit tampering, incident forensics & partial execution logging | `wardline-log` locks via `LockFileEx`/`flock`, fsyncs `ActionIntent` before dispatch, guarantees `ActionOutcome` on every exit path, signs Ed25519 checkpoints, proves leaves via BLAKE3 Merkle trees, exports standardized SIEM streams (`CEF`, `OCSF`, `OTLP`, RFC 5424 `Syslog`), packages offline-verifiable Ed25519 `SignedIncidentBundle` archives (`wardline-verify/src/bundle.rs`), and locks down permanently via `.tainted` panic freeze (`wardline panic`). |

---

## 3. Verified Invariants (`I1`–`I7`, `crates/wardline-guard/tests/invariants_i1_i7.rs`)

- **I1**: Zero secret custody in child/MCP processes, cross-chunk HTTP/stream redaction, and atomic `rotate_master_key()`.
- **I2**: Fail-closed isolation tiers (`L2`/`L1.5`/`L1`/`L0`) never silently downgrade when requested.
- **I3**: 240+ adversarial bypass inputs (`cmd`/`bash`/wrappers/`env -S`/ADS/UNC/`..`/IMDS/IPv6-mapped v4/RFC 9110 smuggling) denied fail-closed.
- **I4**: Ed25519 `WardCert` depth cap (`8`) and automatic ancestor `lineage` subtree revocation across CRL stores.
- **I5**: Intent-before-dispatch ordering, `ActionOutcome` completeness on early denials, Ed25519 Merkle checkpoint verification, and irreversible `.tainted` panic freeze.
- **I6**: Sub-millisecond policy evaluation throughput + persistent `redb` egress byte/request cap enforcement across restart.
- **I7**: Monotonic session transitions (`Setup -> Run` irreversible), single-use replay-resistant HITL approvals, and IPC/`MCP` frame size caps.

---

## 4. Residual Risks & Known Boundaries

Wardline's guarantees are strictly bounded by the layers below. Operators deploying in high-assurance environments must account for each residual risk:

1. **Argv Denylist Residuals**:
   While `argv_shield` blocks known shells, LOLBins, script extensions, inline interpreter flags, and 8-depth nested wrappers across the entire unwrapped chain, a denylist cannot exhaustively cover every sub-command execution mechanism inside legitimate general-purpose utilities or developer toolchains (e.g., `sed e`, `.git/hooks`, or build scripts invoked by allowlisted compilers/package managers). Strict command containment requires pairing a minimal `[execution].allow_binaries` allowlist with `L1`/`L1.5`/`L2` kernel isolation (and read-only workspace or shadow-escrow controls).
2. **Audit WAL External-Anchoring Caveat**:
   Per-interval Ed25519 seals and BLAKE3 Merkle checkpoints protect `.wlog` files against in-place tampering, frame reordering, and mid-session truncation. However, a host attacker with write access to the log directory who deletes an **entire trailing session** (truncating cleanly back to an earlier sealed checkpoint boundary) can only be detected by verifying the WAL against an **externally anchored checkpoint** (`wardline audit verify --checkpoint <EXTERNAL_JSON> --checkpoint-pubkey <HEX>`) replicated outside the local mutable host state.
3. **Linux `L1` Fail-Closed Default (`C-ABI v4`, `require_userns = true`)**:
   By default on Linux, `L1` creates isolated `clone3` PID + User + Net + Mount + IPC + UTS namespaces, attaches zero-race `cgroup v2` limits, enforces Landlock LSM ABI 1–6, and applies a full socket/`AF_UNIX` `seccomp-bpf` cutoff. On hosts where unprivileged user namespaces are disabled (e.g., restricted container/Ubuntu AppArmor profiles), `L1` fails closed rather than silently weakening isolation. Operators who explicitly set `[execution].allow_degraded_linux_l1_without_userns = true` accept degraded namespace isolation, and Wardline visibly tags every such execution as `L1_degraded(no_userns)`.
4. **`L2` MicroVM Readiness Boundary**:
   Firecracker REST/vsock control-plane orchestration and Ed25519 signed golden-image verification (`wardline image sign` / `verify`) are implemented and verified with mock UDS/vsock tests. Live KVM microVM execution is not bundled with a prebuilt kernel/rootfs and requires an operator-supplied Linux kernel + rootfs image containing `wardline-guest-agent`, pinned via `[execution].l2_image_dir` and `[execution].l2_image_pubkey_hex`.
5. **Compromised Host OS Kernel or Elevated Administrator/`root` Attacker**:
   Wardline protects host integrity *against* sandboxed agents, wrapped MCP servers, and untrusted inputs; multi-tenant workloads requiring isolation against a compromised host kernel require `L2` hardware MicroVMs on a trusted hypervisor host.
6. **Authorized Actions Within Policy**:
   An action allowed by `[operator_forbid]`, compiled policy, armed `WardCert` (+ Holder PoP when enabled), and HITL approval can modify permitted paths inside `--base-dir`.

For responsible vulnerability reporting and disclosure timelines, see [`.github/SECURITY.md`](../.github/SECURITY.md).
