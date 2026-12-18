# Wardline Policy Schema v1 & Cedar ABAC Reference

Wardline policies are declarative TOML manifests compiled by `wardline-policy` (`schemas/wardline.v1.toml`, JSON Schema emitted by `wardline policy schema`). Anything not explicitly permitted is denied fail-closed.

---

## 1. Execution, Immutable Operator Guardrails & Isolation (`[operator_forbid]`, `[architecture]`, `[execution]`)

```toml
version = 1
name = "default-windows-sandbox"

# Immutable operator guardrails evaluated BEFORE allowlists, Cedar ABAC, or WardCert scopes.
# Atomic policy hot-reload (`policy reload`) rejects any reload that removes or weakens these rules.
[operator_forbid]
binaries = ["sudo", "doas", "pkexec", "passwd", "mkfs"]
hosts = ["169.254.169.254", "metadata.google.internal"]
paths = ["~/.ssh/**", "~/.aws/**"]

[architecture]
mode = "strict_native"               # "strict_native" | "allow_arm64ec" | "allow_prism_x64"

[execution]
isolation = "L1"                     # "unisolated" | "L0" | "L1" | "L1.5" | "L2" (fail-closed; never downgrades)
working_dir = "."
inherit_env = false
allowed_env = ["PATH", "HOME", "LANG", "LC_ALL"]
deny_scripts = true                  # Blocks 19 Win + 14 Unix script extensions
deny_lolbins = true                  # Blocks 25 Win + 34 Unix LOLBins across every link of unwrapped wrapper chains
allow_binaries = []                  # Optional strict executable allowlist enforced across every link of unwrapped wrapper chains
allow_inline_shell = false           # Blocks -c / -e / -m / inline interpreter execution by default
allow_degraded_linux_l1_without_userns = false  # Default fail-closed (require_userns=true); opt-in tags runs L1_degraded(no_userns)
l2_image_dir = "/var/lib/wardline/l2-image"     # Optional: directory containing signed L2 kernel + rootfs manifest
l2_image_pubkey_hex = ""             # Optional: pinned 64-hex-char Ed25519 verifying key for L2 golden images
l2_vsock_port = 5000                 # Optional: guest virtio-vsock port for wardline-guest-agent inside L2 MicroVMs
timeout_ms = 60000
max_memory_mb = 2048
max_processes = 32
cpu_rate_percent = 80
acg = true
cet_shadow_stack = true
```

### Isolation Tiers (`[execution].isolation`, `C-ABI v4`)
- **`unisolated`**: Explicit zero-kernel mode (opt-in only; refuses silent downgrade from higher tiers).
- **`L0`**: Restricted token + Low integrity (Windows) or `PR_SET_NO_NEW_PRIVS` + `PR_SET_DUMPABLE=0` + `rlimit` (POSIX).
- **`L1`** (default):
  - **Windows**: Zero-network `AppContainer` + optional `LPAC` + Hardened `JobObject` + `CREATE_SUSPENDED` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + ACG/CET + IOCP reaper.
  - **Linux**: Fail-closed `require_userns = true` default — spawns via `clone3` inside isolated PID + User + Net + Mount + IPC + UTS namespaces + zero-race `cgroup v2` `go_pipe` barrier + `PR_SET_NO_NEW_PRIVS` + Landlock LSM ABI 1–6 + full socket/`AF_UNIX` `seccomp-bpf` cutoff + ARM64 PAC/BTI telemetry. Setting `[execution].allow_degraded_linux_l1_without_userns = true` explicitly permits running on hosts without unprivileged user namespaces, visibly marking every such execution `L1_degraded(no_userns)`.
  - **macOS**: Hardened Seatbelt SBPL default-deny profile with network disabled and `rlimit` caps.
  - **FreeBSD**: Capsicum `cap_enter()` capability mode + `fexecve()` + `rlimit`.
- **`L1.5`**:
  - **Windows**: `L1` plus `MITIGATION_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON` & `MITIGATION_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON`.
  - **Linux**: Rootless zero-NIC `gVisor` `runsc` OCI containment.
  - **macOS**: Seatbelt SBPL plus `(deny process-fork)`.
- **`L2`**: Hardware microVM isolation (`Hyper-V HCS` / `Firecracker` / Apple `Virtualization.framework` / FreeBSD `bhyve`); requires an operator-supplied signed golden image (`l2_image_dir`, `l2_image_pubkey_hex`, `l2_vsock_port`) containing `wardline-guest-agent` and fails closed when the hypervisor or verified guest image is absent.

---

## 2. Filesystem Globs, Specificity, Control-Dir Firewalls & Atomic Hot-Reload

```toml
[filesystem]
workspace_read = [".", "src/**/*.rs"]
workspace_write = ["./out/**"]
denied_prefixes = []
workspace_mode = "in_place"          # "in_place" | "session-copy"

[network]
egress_mode = "proxy_only"           # "blocked" | "proxy_only" | "direct_allowed"
allow_ipv6 = false
allow_private_ips = false
allow_metadata_ips = false
connect_timeout_ms = 5000            # TCP/TLS dial connect timeout per egress request
max_timeout_ms = 30000               # Hard end-to-end wall-clock timeout ceiling per egress request
allowed_destinations = ["https://api.github.com/**"]

[[network.destinations]]
alias = "github_ro"
host = "api.github.com"              # Exact host or wildcard pattern (e.g., "*.github.com")
methods = ["GET", "HEAD"]
paths = ["/repos/**"]
bind_grant = "github_api"
max_bytes_total = 10485760
max_requests = 100

[approvals]
require_on_write = true
require_on_network_post = true
default_ttl_secs = 300

[[approvals.require_for]]
action = "exec"
binaries = ["git", "cargo"]
reason = "Require HITL approval for vcs/build operations"

[session.setup]
egress_mode = "proxy_only"
allow_binaries = ["cargo"]

[session.run]
egress_mode = "blocked"              # One-way Setup -> Run transition cannot reopen blocked egress
```

### Filesystem, Network & Policy Enforcement Guarantees
- **Per-Rule Joint `[[network.destinations]]` Matching**: Each `[[network.destinations]]` entry evaluates `host` (exact hostnames and wildcard patterns such as `*.example.com`), `methods`, `paths` (prefix/glob patterns), and optional `bind_grant` **jointly** on the same rule. A request is allowed only when a single destination rule simultaneously matches the target host, HTTP method, and path (preventing cross-rule mix-and-match confusion), bounded by `[network].connect_timeout_ms` and `[network].max_timeout_ms`.
- **Cross-OS Globs & RO-over-RW Specificity**: Path matchers normalize separators across Windows and Unix (`*`, `**`, `?`). When a narrower read-only rule overlaps a broader write root (e.g., `workspace_write = ["."]` with a more specific read-only or denied prefix), the more specific read-only/deny rule takes precedence so writes fail closed.
- **Control-Directory & Workspace-Binary Firewalls**: `wardline-guard` automatically blocks agent reads/writes/execs targeting Wardline state/control directories (`.wardline`, policy manifests, audit WALs, vault databases, CRLs) and prevents untrusted execution of newly written or unapproved workspace binaries.
- **Atomic Policy Hot-Reload**: Sending `PolicyReload` (`wardline policy reload`) compiles and validates the replacement TOML off the hot path, checks `check_operator_forbid_monotonic` to guarantee `[operator_forbid]` is never weakened, and swaps the active `CompiledPolicy` atomically (rejecting invalid or weakened policies without disrupting the running daemon).
- **Starter Profiles & Diffing**: Generate starter policies with `wardline policy generate`, compare revisions with `wardline policy diff old.toml new.toml`, or use templates under [`schemas/profiles/`](../schemas/profiles/) (`x64-workstation.toml`, `x64-server.toml`, `arm64-laptop.toml`, `arm64-server.toml`, `arm64-edge-sbc.toml`).

---

## 3. Zero-Dependency Cedar-Syntax ABAC Engine (`wardline-policy::cedar`)

Wardline embeds a pure-Rust, zero-dependency, `#![forbid(unsafe_code)]` **Cedar-syntax ABAC evaluator** (`CedarEvaluator`, bounded by `MAX_CEDAR_POLICIES`):

- Supports `permit(...)` and `forbid(...)` statements with `principal`, `action`, `resource`, and `when` / `unless` attribute predicates over `AbacContext` (subject, session phase, provenance confidentiality/integrity, isolation tier, destination host, path, binary).
- Follows strict **forbid-overrides-permit** and **default-deny** semantics, evaluated inside the policy decision pipeline *after* immutable `[operator_forbid]` guardrails so ABAC rules can further restrict (never bypass) operator boundaries.

---

## 4. Built-In Anti-LOLBin, Chain-Wide Wrapper Enforcement & Path Shield

- **Chain-Wide Recursive Wrapper Defense (`argv_shield.rs`)**: Unwraps nested `env`, `timeout`, `nice`, `nohup`, `stdbuf`, `sudo`, `doas`, and `busybox` invocations up to 8 layers deep, blocks `env -S` / `--split-string`, blocks inline `-c`/`-e`/`python -m`/`awk` execution (`allow_inline_shell = false`), enforces RFC 9110 HTTP method/target validation, and matches binary names version-tolerantly (`python3.12` matches `python3` without prefix confusion). **Every executable and wrapper link across the full unwrapped chain** is checked against `[operator_forbid].binaries`, `deny_lolbins`, and `[execution].allow_binaries` (so neither a forbidden outer wrapper nor a hidden inner target can bypass allowlist or forbid enforcement).
- **Windows LOLBins blocked (25 executables / 50 patterns)** & **19 Windows script extensions** (`.bat`, `.cmd`, `.ps1`, `.vbs`, `.hta`, `.lnk`, `.msc`, …).
- **Unix LOLBins blocked (34)** & **14 Unix script extensions** (`.sh`, `.bash`, `.py`, `.pl`, `.rb`, `.php`, `.lua`, …).
- **Path normalization (`path.rs`)**: Rejects `..` parent escapes, NUL bytes, NT device prefixes (`\\?\`, `\\.\`, `\??\`), UNC shares, and NTFS Alternate Data Streams (`:`).
- **Residual Note**: Denylist inspection cannot cover every embedded command-execution primitive inside allowlisted general-purpose utilities or build toolchains (such as `sed e`, git hooks, or compiler build scripts). Pair narrow `[execution].allow_binaries` rules with `L1`/`L1.5`/`L2` containment when strict execution boundaries are required.
