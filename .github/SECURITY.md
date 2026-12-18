# Security Policy (`Wardline — x64 & ARM64`)

## Supported Targets & Isolation Tiers

| Target Platform | Architecture | Zig `C-ABI v4` Engine | Isolation Tiers | Status |
| :--- | :--- | :--- | :--- | :--- |
| Windows x64 (`win-x64`) | `x86_64` (`PE 0x8664` + CET/ACG) | `engine_windows` | `L0`, `L1` (AppContainer/LPAC/Job), `L2` (`HCS`) | Supported |
| Windows on ARM64 (`win-arm64`) | `aarch64` (`PE 0xAA64`, Prism Firewall) | `engine_windows` | `L0`, `L1` (AppContainer/LPAC/Job), `L2` (`HCS`) | Supported |
| Linux x64 (`linux-x64`) | `x86_64` | `engine_linux` | `L0`, `L1` (`clone3` UserNS/PID/Net/Mount/Landlock/Seccomp), `L1.5` (`gVisor`), `L2` (`Firecracker`) | Supported |
| Linux ARM64 (`linux-arm64`) | `aarch64` (`PAC`/`BTI`/`MTE`, QEMU Firewall) | `engine_linux` | `L0`, `L1` (`clone3` UserNS/PID/Net/Mount/Landlock/Seccomp), `L1.5` (`gVisor`), `L2` (`Firecracker`) | Supported |
| macOS x64 (`macos-x64`) | `x86_64` | `engine_macos` | `L0`, `L1` (Seatbelt), `L2` (`VZ`) | Supported |
| macOS Apple Silicon (`macos-arm64`) | `arm64` (`PAC`, Rosetta 2 Firewall) | `engine_macos` | `L0`, `L1` (Seatbelt), `L2` (`VZ`) | Supported |
| FreeBSD x64 & ARM64 (`freebsd-x64`, `freebsd-arm64`) | `amd64` / `arm64` | `engine_freebsd` | `L0`, `L1` (`Capsicum` + `procdesc` + `rctl`), `L2` (`bhyve`) | Supported |

## Core Security Guarantees
- **Control Plane Safety**: 12 workspace crates plus `wardline-client` enforce `#![forbid(unsafe_code)]`; OS FFI is isolated in `wardline-platform` and Zig `C-ABI v4` in `wardline-sandbox`.
- **Native Binary & Hardware Protections (`x64` & `ARM64`)**: Rejects translated/emulated child binaries (Prism x86-on-ARM64, Rosetta 2, QEMU user-mode) by default, preserves hardware `CET`/`ACG` (x64) and `PAC`/`BTI`/`MTE` (ARM64) posture where supported.
- **Fail-Closed Execution & Ceiling Rules**: `[operator_forbid]` rules cannot be relaxed by user policies or hot-reloads, 8-depth `argv_shield` inspects wrapped shells/interpreters across the entire unwrapped command chain, and requested `L0`–`L2` isolation tiers fail closed if unavailable.
- **Delegation, PoP & Revocation**: `WardCert` Ed25519 capability chains (`MAX_CHAIN_DEPTH = 8`) enforce Holder Proof-of-Possession (`CertProof` + bounded anti-replay nonce cache) and cascading segment-safe prefix CRL revocation.
- **Vault & Egress Protection**: Secrets are host-sealed (`DPAPI` / host keyring + `--value-file` + `rotate_master_key()`) and never exposed raw inside sandboxed child environments; pure-Rust `rustls` egress enforces single-lookup DNS pinning, CRLF header validation, cross-chunk secret scrubbing, and `redb`-persisted wire-level byte/request quotas.
- **Tamper-Evident Audit**: `WLG1` canonical-CBOR audit logs combine `BLAKE3` Merkle inclusion proofs, Ed25519 checkpoints, and `.tainted` panic freeze protection (detecting every single-byte mutation).

## Reporting a Vulnerability
Please report suspected vulnerabilities responsibly via **GitHub Private Vulnerability Reporting** (`Security` tab -> `Report a vulnerability`). Do **not** file public issues for unpatched privilege escalations, cross-ABI emulation bypasses, sandbox escapes, secret leaks, DNS rebinding / SSRF bypasses, or audit log forgery.

We acknowledge vulnerability reports within **48 hours** and provide an initial remediation timeline once reproduced.
