# Independent Adversarial Red-Team Report (`feat/pe-och`)

**VERDICT: PASS**

**Repository:** `Wardline-x64-and-ARM64`  
**Branch Reviewed:** `feat/pe-och` (re-verification after repair cycle against `main`)  
**Specification:** [`docs/RFC_PE_OCH.md`](../docs/RFC_PE_OCH.md)  
**Adversarial Test Suite:** [`crates/wardline-guard/tests/invariant_i8_provenance_escrow.rs`](../crates/wardline-guard/tests/invariant_i8_provenance_escrow.rs)  
**Fuzz Target:** [`fuzz/fuzz_targets/fuzz_pe_och_handles.rs`](../fuzz/fuzz_targets/fuzz_pe_och_handles.rs)

---

## Executive Summary

Following the initial `VETO`, all three blocking defects and two medium findings were repaired on `feat/pe-och` and independently re-verified end-to-end:

1. **Python SDK Windows Named Pipe Turnaround Fixed**: `clients/python/wardline_client/__init__.py` now handles UCRT's `ERROR_PIPE_BUSY (231) -> errno.EINVAL (22)` mapping via Win32 `WaitNamedPipeW` retry. `clients/contract_test_all.py` passes across **all 4 live SDKs** (Python, Rust, TypeScript, Go).
2. **`[operator_forbid].paths`, Escrow Root Confinement & `[approvals.require_for]` Fixed**: `crates/wardline-guard/src/file_broker.rs` and `crates/wardline-guard/src/daemon.rs` now enforce `[operator_forbid].paths` (both absolute and relative to `base_dir`/`shadow_dir`) across `BrokerFileRead`, `BrokerFileWrite`, `RunTool`, and `EscrowCommit`, filter unshadowed absolute `write_roots` during active escrow, and enforce `[approvals.require_for]` (`fs_write`/`fs.write`) in `file_broker.rs`. All **11 adversarial exploit tests** (`adv_01`–`adv_11`) pass without modification or softening.
3. **Fuzz Suite Compiles Cleanly**: `fuzz/fuzz_targets/fuzz_argv_shield.rs` was updated to the 2-argument `inspect_argv(&UnwrappedCommand, bool)` API, and `cargo check --manifest-path fuzz/Cargo.toml` passes across every fuzz target including `fuzz_pe_och_handles`.

---

## Repair Verification Summary

### 1. Python SDK Windows Named Pipe (`clients/python/wardline_client/__init__.py:345-379`) — **FIXED & VERIFIED**
- `WardlineClient.pipe_request` now detects `errno.EINVAL` on Windows Named Pipes (`os.name == "nt" and self.pipe_name.startswith(r"\\")`) and waits via `kernel32.WaitNamedPipeW(self.pipe_name, 50)` before retrying `open(self.pipe_name, "r+b", buffering=0)`.
- Verified live via `python clients/contract_test_all.py --wardline-bin target/debug/wardline.exe` (`ALL 4 SDK LIVE CONTRACTS PASSED.`).

### 2. `[operator_forbid].paths`, Escrow `write_roots` Filtering & `[approvals.require_for]` (`crates/wardline-guard/src/file_broker.rs`, `crates/wardline-guard/src/daemon.rs`) — **FIXED & VERIFIED**
- `check_denied_prefixes` (`file_broker.rs:147-197`) enforces both `policy.manifest.operator_forbid.paths` and `policy.denied_prefixes_raw_lc`, including anchoring relative entries against `base_dir` and `canonicalize_existing_path_no_follow(base_dir)`.
- `GuardEngine::remap_policy_into_escrow` (`daemon.rs:654-692`) filters out absolute `write_roots` outside `shadow_dir` and remaps `operator_forbid.paths` and `denied_prefixes_raw_lc` into `shadow_dir`.
- `broker_write_with_provenance` (`file_broker.rs:408-425`) evaluates `[approvals.require_for]` (`fs_write`/`fs.write`) even when `approvals.require_on_write = false`.
- Verified via expanded `adv_11_operator_forbid_paths_enforced_in_file_broker` (absolute and relative `[operator_forbid].paths` on `BrokerFileRead`/`BrokerFileWrite`, inside active escrow, `[approvals.require_for]` enforcement, and unshadowed external `write_roots` blocked during escrow).

### 3. Fuzz Target Compilation (`fuzz/fuzz_targets/fuzz_argv_shield.rs:11-14`) — **FIXED & VERIFIED**
- Updated `fuzz_argv_shield.rs` to unwrap via `unwrap_command(exe, &args)` and invoke `inspect_argv(&unwrapped, false/true)`.
- Verified via `cargo check --manifest-path fuzz/Cargo.toml` (exit code `0`).

---

## Remaining Non-Blocking Design Notes (Informational Only)

1. **`CompiledPolicy::with_session_phase` Empty-List Behavior (`crates/wardline-policy/src/manifest.rs:421-429`)**: When `[session.run]` specifies `egress_mode = "proxy_only"` with `allowed_destinations = []` (instead of `egress_mode = "blocked"` or an explicit destination list), `with_session_phase` inherits top-level `[network].allowed_destinations`. Setting `egress_mode = "blocked"` or explicit destinations works as documented.
2. **Absolute `[approvals.require_for]` Paths During Escrow (`crates/wardline-guard/src/daemon.rs:654-692`, `file_broker.rs:408-418`)**: Relative paths in `approvals.require_for` (`action = "fs_write"`) match cleanly inside `shadow_dir` via `base_dir.join(p)`; absolute paths under `base_dir` are not remapped into `shadow_dir` by `remap_policy_into_escrow` (escrow commits themselves remain gated by `tainted_approval || require_approval_on_escrow_commit`).

---

## Adversarial Exploit Test Matrix (`invariant_i8_provenance_escrow.rs`)

Ran via:
```powershell
cargo test -p wardline-guard --test invariant_i8_provenance_escrow -- --test-threads=1
```
**Result:** `11 passed; 0 failed` (`adv_01`–`adv_11` all pass).

| Test | Invariant | Attack Vector Verified | Result |
| :--- | :--- | :--- | :--- |
| `adv_01_indirect_prompt_injection_and_pre_taint_ticket_replay` | `I8a` | Trusted vs untrusted HTTP (`trusted_source = false`) taints session; pre-taint `ApprovalTicket` replay on `BrokerFileWrite`, `RunTool`, `HttpFetch POST`, and `EscrowCommit` fails closed (`Denied`); fresh post-taint tickets succeed. | **PASS** |
| `adv_02_handle_forgery_and_malformed_handle_rejection` | `I8b` | Forged `wl://cap/deadbeefdeadbeefdeadbeefdeadbeef` in `BrokerFileWrite`, `HttpFetch` body/header/URL, mixed `[valid+forged]` payloads, and malformed handles in `OpaqueInspect` all fail closed (`Denied`) + `AuditEvent::ProvenanceViolation`. | **PASS** |
| `adv_03_opaque_handle_sink_exfiltration_and_subdomain_spoofing` | `I8b` | `BrokerFileRead(as_opaque_handle=true)` & `OpaqueInspect` expose zero raw bytes; `allow_fs_write=false` blocks write; `evil.example.com`, `api.github.com.evil.com`, `evilapi.github.com`, and unlisted `127.0.0.1` fail closed; nested `OpaqueMint` single-pass substitution prevents handle laundering; TTL expiry enforced. | **PASS** |
| `adv_04_upstream_echo_reflection_scrubbing` | `I1` + `I8b` | Loopback echo server receives real dereferenced secret in header & body (`sk_live_...` and 8-byte boundary `exact_08`) and reflects them in headers, body, and split HTTP chunks; `GuardResponse` headers & body redact all occurrences (`WARDLINE_REDACTED`). | **PASS** |
| `adv_05_http_compression_and_smuggling_rejection` | `I1` | Outbound wire request enforces `Accept-Encoding: identity`; upstream `Content-Encoding: gzip`, `Content-Encoding: br`, duplicate `identity` + `gzip`, stacked `Transfer-Encoding: gzip, chunked`, duplicate `chunked, chunked`, and dual `Content-Length` + `Transfer-Encoding: chunked` all fail closed. | **PASS** |
| `adv_06_escrow_atomicity_and_rollback` | `I8c` | `EscrowBegin` + `BrokerFileWrite` (overwrite & create) + `RunTool` + shadow deletion + `EscrowStatus` diff + `EscrowRollback` and `Drop` auto-rollback leave `base_dir` bit-for-bit identical and delete `shadow_dir`. | **PASS** |
| `adv_07_escrow_reparse_junction_planting_and_traversal` | `I8c` | Windows NTFS junction (`cmd /C mklink /J`) planted in `shadow_dir` aborts `EscrowCommit` fail-closed (`Denied` + `ProvenanceViolation`) with zero outside/host writes; `../`, `..\\`, `:ads`, `\\?\` traversals and out-of-`workspace_write` shadow edits fail closed. | **PASS** |
| `adv_08_escrow_taint_gate` | `I8a` + `I8c` | Untrusted HTTP ingestion gates `EscrowCommit` with `ApprovalRequired` (`taint:escrow_commit:<tx_id>`); mutating shadow after ticket issuance invalidates stale ticket (`diff_digest_hex` binding); fresh ticket commits atomically; `deny_mutating_when_tainted=true` hard-denies. | **PASS** |
| `adv_09_session_phase_monotonic_ratchet` | `I7` | `[session.setup]` permits setup destination; `SessionAdvancePhase(Run)` succeeds + logs `SessionPhaseChanged`; `Run` denies setup-only destination; backward `SessionAdvancePhase(Setup)` fails closed (`Denied` + `ProvenanceViolation`). | **PASS** |
| `adv_10_audit_tail_live_tamper_detection` | `I5` | `tail_audit_log` detects live truncation, same-length prefix byte rewrite, and same-length tail byte rewrite across polls with `Err(LogError::TamperDetected(_))`. | **PASS** |
| `adv_11_operator_forbid_paths_enforced_in_file_broker` | `I1` + `I8c` | Absolute and relative `[operator_forbid].paths` denied on `BrokerFileRead`/`BrokerFileWrite` (both direct and inside active escrow); `[approvals.require_for]` (`fs_write`) enforced when `require_on_write=false`; unshadowed external `write_roots` blocked during active escrow. | **PASS** |

---

## Verification Gates & Live 4-SDK Contract Results

| Gate / Suite | Command | Outcome | Notes |
| :--- | :--- | :--- | :--- |
| Zig engines build & test | `zig build all-engines && zig build test` | **PASS** | Exit code `0` (`zig 0.17.1`). |
| Clippy (`-D warnings`) | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | Exit code `0`, zero warnings. |
| Adversarial `I8` tests | `cargo test -p wardline-guard --test invariant_i8_provenance_escrow -- --test-threads=1` | **PASS** | `11 passed; 0 failed`. |
| Full workspace tests | `cargo test --workspace -- --test-threads=1` | **PASS** | Exit code `0`; all unit, integration, `live_sandbox`, and doc tests passed. |
| Fuzz crate check (all bins) | `cargo check --manifest-path fuzz/Cargo.toml` | **PASS** | Exit code `0`; all 11 fuzz binaries including `fuzz_argv_shield` and `fuzz_pe_och_handles` check cleanly. |
| Live 4-SDK contract harness | `python clients/contract_test_all.py --wardline-bin target/debug/wardline.exe` | **PASS** | Exit code `0`: Python, Rust (`4 passed`), Node/TypeScript, and Go (`TestLiveContractPipe`) ALL passed live against `wardline guard-serve`. |
| Python SDK unit tests | `python -m unittest discover -s clients/python/tests -v` | **PASS** | `3 passed`. |
| TypeScript SDK unit tests | `node --test clients/ts/tests/client.test.ts` | **PASS** | `2 passed`. |
| Go SDK unit tests | `go test -v ./...` in `clients/go/wardline` | **PASS** | Unit tests passed (`TestLiveContractPipe` exercised in live harness). |
| Rust SDK unit tests | `cargo test --manifest-path clients/rust/wardline-client/Cargo.toml` | **PASS** | `4 passed`. |

---

## `#![forbid(unsafe_code)]` Safety Boundary Audit

Re-verified after the final repair edits across all 12 safe crates (`wardline-core`, `wardline-policy`, `wardline-cert`, `wardline-approval`, `wardline-log`, `wardline-verify`, `wardline-vault`, `wardline-egress`, `wardline-guard`, `wardline-mcp`, `wardline-guest-agent`, `wardline-cli`) and `clients/rust/wardline-client`:
- All 12 safe library/CLI crate roots and `clients/rust/wardline-client/src/lib.rs` retain `#![forbid(unsafe_code)]`.
- Zero `unsafe` blocks or items exist anywhere in the 12 safe crates or `clients/rust/wardline-client`.
- FFI and OS-native CoW/sandbox code remains strictly quarantined in `wardline-platform`, `wardline-sandbox`, and `platforms/**/*.zig`.
