# Wardline Architecture & Crate Layout

Wardline organizes its workspace into **14 crates**, enforcing `#![forbid(unsafe_code)]` across **12 non-FFI workspace crates** (plus standalone `#![forbid(unsafe_code)]` Rust client SDK `wardline-client` — **13 zero-unsafe crates**), while quarantining bounded `unsafe` OS syscalls and C-ABI calls inside `wardline-platform` and `wardline-sandbox`.

All TLS/mTLS transport across `wardline-egress` and `wardline-mcp` uses **pure-Rust `rustls` (`ring` crypto provider)** with **zero OpenSSL / `native-tls` dependencies** and **zero ignored RustSec advisories**. Release and debug targets are hardened in `.cargo/config.toml` (`/DYNAMICBASE`, `/NXCOMPAT`, `/HIGHENTROPYVA`, `/GUARD:CF`, `/CETCOMPAT` on Windows x64; `/GUARD:CF` on Windows ARM64; `-Wl,-z,relro,-z,now` on Linux x64/ARM64).

---

## 1. Workspace Crate Map (14 Crates)

| Crate | Responsibility | Unsafe Policy |
|---|---|---|
| `wardline-core` | Path canonicalization/jail checks, cross-OS globs, PE-OCH opaque handle tokens & provenance lattice, 25 Win + 34 Unix LOLBin & script shield, multi-format binary inspector (`PE`, `ELF`, `Mach-O`, `MachOFat`), host `TargetOs`/`DeviceClass`/`SiliconFamily` detection | `#![forbid(unsafe_code)]` |
| `wardline-platform` | Audited OS FFI quarantine crate: `mlock`/`VirtualLock` memory pinning, `LockFileEx`/`flock` advisory locking, owner-only ACLs/DPAPI/`0600` file custody, `O_NOFOLLOW`/NTFS reparse-point symlink traversal guard, CoW shadow-escrow helpers, hardened Named Pipe/`SO_PEERCRED` UDS transport | Bounded OS FFI (`unsafe`) |
| `wardline-policy` | Schema v1 TOML compiler, JSON Schema & starter policy generator, policy diff & monotonicity verifier, immutable `[operator_forbid]` rules, zero-dependency Cedar-syntax ABAC engine (`cedar`), cross-OS globs with RO-over-RW specificity, one-way `[session]` (`Setup -> Run`), 8-depth `argv_shield`, remediation hints | `#![forbid(unsafe_code)]` |
| `wardline-cert` | Ed25519 CBOR capability certificates (`"wardline.cert.v1\0"`), embedded `lineage: Vec<Uuid>` (`MAX_CHAIN_DEPTH = 8`), monotonic attenuation verification, scope matcher (`fs-read`, `fs-write`, `fs-delete`, `exec`, `net`, `vault`), durable `redb` `CrlStore` + subtree revocation | `#![forbid(unsafe_code)]` |
| `wardline-approval` | Single-use HITL approval tickets persisted in `redb` (`approvals.redb`), bound to `BLAKE3("wardline.approval.v1\0" || action)` | `#![forbid(unsafe_code)]` |
| `wardline-log` | Append-only binary WAL (`audit.wlog`) using `"WLG1"` frames, `BLAKE3` hash chain (`"wardline.wlog.v1\0"`), `ActionIntent` before dispatch + `ActionOutcome` on every exit path, Ed25519 checkpoints, RFC-6962 binary Merkle inclusion proofs, RFC3339/relative time filters, `.tainted` panic freeze | `#![forbid(unsafe_code)]` |
| `wardline-verify` | Independent zero-trust offline CLI verifier recomputing every `BLAKE3` chain link, Ed25519 seal/checkpoint, and binary Merkle proof (`--proof-index`) in `audit.wlog` | `#![forbid(unsafe_code)]` |
| `wardline-vault` | Host-sealed secret vault (`DPAPI` on Windows; machine-bound `ChaCha20Poly1305` on Unix), grant revocation, master-key rotation (`rotate_master_key`), memory-pinned/zeroized `SecretBytes`, cross-chunk `StreamingScrubber` | `#![forbid(unsafe_code)]` |
| `wardline-egress` | Pure-Rust `rustls` SSRF-immune HTTP(S) proxy dialer (zero OpenSSL; blocks loopback/`RFC1918`/`CGNAT`/`IMDS`/`*.local`/`*.internal`, single pinned DNS lookup), RFC 9110 method/target & chunked transfer validation, vault header injection, streaming scrub, durable `redb` `BudgetStore` caps | `#![forbid(unsafe_code)]` |
| `wardline-sandbox` | Zig `C-ABI v4` engine bridge (`wl_probe_capabilities`, `wl_spawn_isolated`, streaming `spawn_streaming`/`WlStreamHandle`), fail-closed `select_backend_for_tier` / `select_backend_for_tier_configured`, Linux `cgroup v2` resource scopes, `L1.5` `gVisor` OCI builder (`l15_gvisor`), `L2` `Firecracker`/`HCS`/`VZ`/`bhyve` adapters (`l2_*`), Ed25519 golden image sign/verify (`golden_image`) | Bounded C-ABI FFI (`unsafe`) |
| `wardline-guard` | Central policy broker & IPC daemon: `GuardEngine`, control-dir & workspace-binary firewalls, atomic policy hot-reload (rejecting `[operator_forbid]` weakening), `file_broker`, PE-OCH `OpaqueHandleRegistry`, CoW shadow-escrow transactions, hardened Named Pipe / `0600` UDS peer-UID server | `#![forbid(unsafe_code)]` |
| `wardline-mcp` | Zero-secret stdio MCP JSON-RPC `2024-11-05` server (`serve`), sandboxed streaming third-party MCP wrapper (`wrap` via `spawn_streaming`), optional pure-Rust `rustls` TLS/mTLS transport (`--features tls`), server registry (`servers`), `LearnRecorder` TOML least-privilege diff generator (`1 MiB` frame cap, strict ID bounds) | `#![forbid(unsafe_code)]` |
| `wardline-guest-agent` | Clean-room guest init/execution responder over `virtio-vsock` / Hyper-V socket streams (`L1.5`/`L2`), validating frame bounds, confining workspace paths without symlink traversal, and accepting `secret:<grant_id>` placeholders without raw vault custody | `#![forbid(unsafe_code)]` |
| `wardline-cli` | Operator CLI (`wardline`) with semantic exit codes (`0`/`1`/`2`/`3`/`124`/`137`), shell `completion`, `doctor`, `run`, `fetch`, `check-net`, `policy` (`show`/`validate`/`eval-*`/`schema`/`generate`/`diff`/`reload`), `cert`, `vault`, `approve`, `audit`, `session`, `escrow`, `panic`, `image`, `guard-serve`/`serve`, `mcp`, and `demo` | `#![forbid(unsafe_code)]` |

---

## 2. Zig Kernel Containment Engines & `C-ABI v4`

Wardline compiles **8 static containment engines** (`4 OS × 2 Arch`: `win-x64`, `win-arm64`, `linux-x64`, `linux-arm64`, `macos-x64`, `macos-arm64`, `freebsd-x64`, `freebsd-arm64`) via Zig (`build.zig`, `platforms/common/`, and OS drivers under `platforms/{win-x64,win-arm64,linux,macos,bsd}/`):

- **Struct Layout Contract (`C-ABI v4`, `WARDLINE_ABI_VERSION = 4`)**:
  - `HostCapabilitiesRaw`: reports `abi_version`, `struct_size`, `os_kind`, `arch`, `os_build_number`, `page_size`, `tier_support_mask`, `feature_flags`, `landlock_abi`, `cgroup_v2_available`, `appcontainer_supported`, `job_object_iocp_supported`, `hyperv_hcs_available`, `is_wow64_emulated`, `cet_shadow_stack_supported`, `pac_bti_available`, and `arm64_ext_flags` (PAC, BTI, MTE, SVE, SVE2, large pages).
  - `WlSpawnRequest`: passes explicit isolation tier (`L0`/`L1`/`L1.5`/`L2`), executable, argv (`argv_count`), cleared environment allowlist, read/write root lists, memory/CPU/process/timeout caps, `cgroup_procs_path_utf8`, `enable_lpac`, `require_userns`, and ACG/CET/emulation flags.
  - `WlSpawnResult`: returns structured status code (including `WL_ERR_ISOLATION_UNAVAILABLE`), OS error code, child PID, exit code, `timed_out`, `oom_killed`, `emulation_detected`, `acg_applied`, peak RSS, CPU time, `stdout_truncated`, `stderr_truncated`, and `effective_degraded`.
  - **Streaming Child Handles (`WlStreamHandle` / `WlStreamExit`)**: enables `wardline-sandbox::spawn_streaming` so long-lived children (such as wrapped third-party MCP servers) execute inside full OS kernel containment while streaming framed stdin/stdout/stderr back to `wardline-mcp`.
- **Fail-Closed Guarantees**:
  - `select_backend_for_tier` / `select_backend_for_tier_configured` refuses to downgrade (`L2 -> L1.5 -> L1 -> L0 -> unisolated`).
  - **Linux**: zero-race `cgroup v2` `go_pipe` synchronization barrier attaches the child PID to its cgroup *before* `execve`, fails closed (`WL_ERR_ISOLATION_UNAVAILABLE`) when `landlock_abi < 1`, enforces a full socket/`AF_UNIX` + 50-syscall comptime `seccomp-bpf` filter alongside `clone3` `PID`/`UserNS`/`NetNS`/`Mount`/`IPC`/`UTS` namespaces, and probes ARM64 PAC/BTI hardware flags.
  - **Windows**: `AppContainer` + optional `LPAC` (`enable_lpac`) + Hardened `JobObject` + `CREATE_SUSPENDED` + `HANDLE_LIST` + ACG/CET; `L1.5` adds `Win32kSystemCallDisable` and `BlockNonMicrosoftBinaries`.
  - **macOS**: hardened Seatbelt (`sandbox_init` SBPL) default-deny profile with network disabled and `rlimit` caps; `L1.5` appends `(deny process-fork)`.
  - **FreeBSD**: Capsicum `cap_enter()` capability mode + `fexecve()` + `rlimit` + closed FDs, plus `L2` `bhyve` adapter (`l2_bhyve`).
