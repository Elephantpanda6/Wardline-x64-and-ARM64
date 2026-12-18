# RFC: Wardline Provenance-Escrow & Opaque Capability Handles (PE-OCH)

**Status:** Active Engineering Specification (`v1.0`)  
**Applies To:** `Wardline-x64-and-ARM64` (`Windows`, `Linux`, `macOS`, `FreeBSD` × `x86_64`, `aarch64`)  
**Safety Boundary:** Core PE-OCH logic is 100% `#![forbid(unsafe_code)]`; OS-native Copy-on-Write (CoW) and peer-credential FFI remain strictly quarantined inside `wardline-platform`, `wardline-sandbox`, and `platforms/**/*.zig`.

---

## 1. Problem Statement

Conventional OS sandboxes (containers, microVMs, Landlock, seccomp, AppContainer, Seatbelt, Capsicum) enforce **static process containment** (*"can this binary run or open a socket?"*) but are blind to **cross-boundary data provenance** and leave mutating tool side-effects irreversible:

1. **Indirect Prompt Injection / Confused Deputy**: An agent reads untrusted external data through an *allowed* `GET` request or third-party MCP tool, gets hijacked, and invokes an *allowed* mutating tool (`RunTool`, `BrokerFileWrite`, or `HttpFetch POST`) to exfiltrate private workspace data or corrupt local repositories.
2. **Raw Secret / Sensitive Data Exposure to Reasoning Context**: Passing sensitive workspace files or tokens as raw plaintext forces agents and intermediate tools to handle secrets they only need to forward to a bounded sink.
3. **Irreversible Local Side-Effects**: Autonomous tool calls mutate host workspaces directly without an atomic pre-commit diff, policy re-check, or sub-second rollback boundary across Windows, Linux, macOS, and FreeBSD.

---

## 2. Core Primitives

### 2.1 Dual-Axis Provenance Taint Lattice (`wardline-core::provenance`)

PE-OCH models session and object provenance as a deterministic two-dimensional join-semilattice (`IntegrityLevel × ConfidentialityLevel`):

* **`IntegrityLevel`** (Biba integrity — monotonic downward ratchet):
  * `Trusted` (initial state)
  * `Untrusted` (entered whenever untrusted external bytes are ingested)
  * Join rule: `Trusted ⊔ Trusted = Trusted`; any join with `Untrusted` yields `Untrusted`.
* **`ConfidentialityLevel`** (Bell-LaPadula secrecy — monotonic upward ratchet):
  * `Public < WorkspaceConfidential < VaultSecret`
  * Join rule: `max(a, b)`.
* **`ProvenanceLabel`**:
  * Fields: `integrity: IntegrityLevel`, `confidentiality: ConfidentialityLevel`, `sources: BTreeSet<String>` (bounded at `MAX_PROVENANCE_SOURCES = 32` entries to prevent unbounded memory/digest growth; overflow recorded via deterministic sentinel `"__overflow__"`).
  * Cryptographic commitment: `digest_hex()` computes `BLAKE3` over domain separator `"wardline.pe_och.prov.v1\0"`, integrity tag, confidentiality tag, and length-prefixed sorted source strings.

### 2.2 Opaque Capability Handles (`wl://cap/<32-hex-keyed-blake3>`)

Instead of returning raw bytes of sensitive files or secrets to an agent, Wardline mints an unforgeable **Opaque Capability Handle**:

* **Handle Syntax**: `wl://cap/<32 lowercase hex chars>` (128-bit keyed MAC).
* **Unforgeability**: Each `GuardEngine` generates a fresh 32-byte CSPRNG session key (`OsRng`) at startup. Handle IDs are derived via `blake3::keyed_hash(&session_key, counter || nonce || payload_hash)` truncated to 16 bytes (32 hex chars). Callers cannot guess or forge valid handle IDs.
* **Resource Bounds & Memory Safety**:
  * Max `4,096` active handles per `GuardEngine` and max `64 MiB` aggregate raw payload bytes.
  * Raw handle payloads are stored in `Zeroize`-backed buffers and zeroized on expiration, eviction, or engine drop.
  * Each handle carries: `label: ProvenanceLabel`, `allow_fs_write: bool`, `allowed_hosts: Vec<String>`, and `expires_at_secs: u64`.
* **Strict Sink Dereferencing**:
  * `BrokerFileRead { as_opaque_handle: true, .. }` returns `opaque_handle: Some("wl://cap/...")` with `content_b64: ""` — raw file bytes never cross IPC.
  * `OpaqueInspect { handle }` returns metadata only (`byte_len`, `label`, `allowed_hosts`, `allow_fs_write`, `expires_at_secs`) — never raw bytes.
  * `BrokerFileWrite` scans decoded bytes for `wl://cap/[0-9a-f]{32}`. Every handle must exist, be unexpired, and have `allow_fs_write == true`; otherwise the write fails closed (`Denied` + `AuditEvent::ProvenanceViolation`).
  * `HttpFetch` scans header values and body bytes for `wl://cap/[0-9a-f]{32}`. Every handle must exist, be unexpired, and match the canonical target host against `allowed_hosts`; otherwise the request fails closed (`Denied` + `AuditEvent::ProvenanceViolation`).
  * **Echo Scrubbing**: Any dereferenced handle payload of length `>= 8` bytes is injected into `wardline-egress`'s `StreamingScrubber` (`extra_scrub_secrets`) for that request so an echoing upstream server cannot reflect the opaque secret back into the agent's context.

### 2.3 Cross-OS Transactional Shadow-Escrow (`wardline-platform::cow`)

Mutating operations (`BrokerFileWrite`, `RunTool`) can execute inside an isolated Copy-on-Write shadow workspace (`ShadowWorkspace`):

| Host OS | Native Fast Path (`CowStrategy`) | Fallback |
| :--- | :--- | :--- |
| **Windows (`x64` / `ARM64`)** | ReFS Block Cloning (`FSCTL_DUPLICATE_EXTENTS_TO_FILE` `0x00098344`) | `SafeCopyFallback` (NTFS) |
| **macOS (`x64` / `ARM64`)** | APFS `clonefile(2)` | `SafeCopyFallback` |
| **Linux (`x64` / `ARM64`)** | `ioctl(FICLONE)` (`0x40049409`) reflink (Btrfs/XFS/bcachefs) | `SafeCopyFallback` |
| **FreeBSD (`x64` / `ARM64`)** | `copy_file_range(2)` | `SafeCopyFallback` |

* **Isolation**: Active escrow redirects `BrokerFileRead`, `BrokerFileWrite`, and `RunTool` (`working_dir` and `rw_paths`) to `shadow_dir`, leaving `base_dir` untouched until commit.
* **Deterministic Diff**: `diff()` compares baseline `BLAKE3` hashes captured at `create()` against current `shadow_dir` state, producing `WorkspaceDiff { added, modified, deleted, diff_digest_hex }`.
* **Symlink / Junction / Reparse Firewall**: Both `diff()` and `commit()` inspect every path component in `shadow_dir` and target `base_dir` without following links (`FILE_ATTRIBUTE_REPARSE_POINT` + `open_no_follow` on Windows; `symlink_metadata` / `O_NOFOLLOW` on Unix). Any symlink, junction, or reparse point aborts fail-closed with `PlatformError::ReparseBlocked` before modifying any host file.
* **Atomic Two-Phase Commit & Rollback**: `commit()` backs up overwritten/deleted originals to a temporary journal directory and restores them if any write/delete fails mid-commit. `rollback()` (and `Drop` of an uncommitted `ShadowWorkspace`) removes `shadow_dir` leaving `base_dir` bit-for-bit untouched.

---

## 3. Guard IPC Wire Protocol Extensions (`op` tag)

All `GuardRequest` variants use `#[serde(tag = "op", rename_all = "snake_case")]`:

* `provenance_status` — returns active `ProvenanceLabel` + `provenance_digest_hex` + active handle count + session phase.
* `session_advance_phase { target_phase }` — monotonic `setup -> run` ratchet (`run -> setup` denied fail-closed).
* `opaque_mint { content_b64, allowed_hosts, allow_fs_write, ttl_secs, cert_chain? }` — mints a `wl://cap/<32hex>` handle.
* `opaque_inspect { handle }` — returns metadata only (never raw bytes).
* `escrow_begin { label?, cert_chain? }` — opens a `ShadowWorkspace` transaction.
* `escrow_status` — returns active `tx_id`, `strategy`, and `WorkspaceDiff`.
* `escrow_commit { approval_ticket_id?, cert_chain? }` — policy-checks + taint/approval-gates + commits shadow diff atomically.
* `escrow_rollback` — discards active shadow workspace without modifying host `base_dir`.

---

## 4. Invariant `I8` (PE-OCH Non-Bypass & Escrow Atomicity)

1. **`I8a` — Taint-Bound Monotonic Ratchet**: Once a session ingests `IntegrityLevel::Untrusted` (from any `HttpFetch` destination where `trusted_source == false`), subsequent mutating actions (`RunTool`, `BrokerFileWrite`, `EscrowCommit`, and mutating `HttpFetch` methods `POST`/`PUT`/`PATCH`/`DELETE`) MUST either be hard-denied (if `provenance.deny_mutating_when_tainted == true`) or require a fresh single-use `ApprovalTicket` whose `action_digest` cryptographically binds `provenance.digest_hex()`. Any ticket minted prior to tainting MUST fail verification once the session becomes tainted.
2. **`I8b` — Handle Unforgeability & Sink Confinement**: Forged, unknown, expired, or sink-mismatched `wl://cap/...` handles MUST fail closed (`Denied` + `AuditEvent::ProvenanceViolation`) and never dereference. Dereferenced opaque payloads (`>= 8` bytes) MUST be scrubbed from HTTP responses.
3. **`I8c` — Escrow Atomicity & Reparse Resistance**: Rolled-back or dropped escrow transactions leave zero byte or metadata changes in `base_dir`. Any symlink, NTFS junction, or reparse point planted inside `shadow_dir` or `base_dir` aborts `EscrowCommit` fail-closed before any host write occurs.

---

## 5. Audit & Telemetry Events (`WLG1`)

All PE-OCH state transitions append domain-separated, hash-chained `WLG1` CBOR frames (`ProvenanceRatcheted`, `ProvenanceViolation`, `OpaqueHandleMinted`, `OpaqueHandleDereferenced`, `EscrowStarted`, `EscrowCommitted`, `EscrowRolledBack`, `SessionPhaseChanged`), streamable in real time via `wardline audit tail` with live chain-continuity and truncation/rewrite tamper detection.
