#!/usr/bin/env python3
"""Cross-language live IPC contract harness for all 4 Wardline SDKs (Python, Rust, TS, Go)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PYTHON_SDK_ROOT = REPO_ROOT / "clients" / "python"
RUST_MANIFEST = REPO_ROOT / "clients" / "rust" / "wardline-client" / "Cargo.toml"
TS_INDEX = REPO_ROOT / "clients" / "ts" / "src" / "index.ts"
GO_MODULE_DIR = REPO_ROOT / "clients" / "go" / "wardline"

if str(PYTHON_SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(PYTHON_SDK_ROOT))

from wardline_client import DeniedError, WardlineClient, WardlineError  # noqa: E402

SECRET_PAYLOAD = "TOP_SECRET_PE_OCH_PAYLOAD_42"


def discover_wardline_bin(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"--wardline-bin does not exist: {p}")
        return p

    exe_name = "wardline.exe" if os.name == "nt" else "wardline"
    candidates = [
        REPO_ROOT / "target" / "debug" / exe_name,
        REPO_ROOT / "target" / "release" / exe_name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate

    which_hit = shutil.which("wardline")
    if which_hit:
        return Path(which_hit)

    raise FileNotFoundError(
        "Could not auto-discover wardline binary in target/debug, target/release, or PATH; "
        "pass --wardline-bin <path>"
    )


def make_unique_pipe(tmp_dir: Path) -> str:
    tag = f"wardline_contract_{os.getpid()}_{int(time.time() * 1000)}"
    if os.name == "nt":
        return rf"\\.\pipe\{tag}"
    return str(tmp_dir / f"{tag}.sock")


def write_contract_policy(policy_path: Path, audit_log_path: Path) -> None:
    audit_toml = audit_log_path.as_posix()
    policy_path.write_text(
        f"""version = 1
name = "pe-och-live-contract"

[execution]
isolation = "L0"
working_dir = "."

[filesystem]
workspace_read = ["."]
workspace_write = ["."]

[network]
egress_mode = "blocked"
allowed_destinations = []

[approvals]
require_on_write = false
require_on_network_post = true
default_ttl_secs = 300

[audit]
log_path = "{audit_toml}"
lock_mode = "exclusive_blocking"
seal_interval_events = 64

[session.setup]
egress_mode = "blocked"
allowed_destinations = []
allow_binaries = []

[session.run]
egress_mode = "blocked"
allowed_destinations = []
allow_binaries = []

[provenance]
enabled = true
""",
        encoding="utf-8",
    )


def _read_log_file(log_path: Path | None) -> str:
    if log_path is None or not log_path.exists():
        return ""
    return log_path.read_text(encoding="utf-8", errors="replace")


def _dump_guard_logs(stdout_log: Path, stderr_log: Path) -> None:
    stdout_text = _read_log_file(stdout_log)
    stderr_text = _read_log_file(stderr_log)
    if stdout_text:
        print(f"=== guard-serve stdout ({stdout_log.name}) ===\n{stdout_text}", file=sys.stderr)
    if stderr_text:
        print(f"=== guard-serve stderr ({stderr_log.name}) ===\n{stderr_text}", file=sys.stderr)


def wait_for_guard_ready(
    client: WardlineClient,
    proc: subprocess.Popen[str],
    timeout_secs: float = 15.0,
    stdout_log: Path | None = None,
    stderr_log: Path | None = None,
) -> None:
    deadline = time.monotonic() + timeout_secs
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            stdout = _read_log_file(stdout_log)
            stderr = _read_log_file(stderr_log)
            raise RuntimeError(
                f"wardline guard-serve exited prematurely (code={rc})\n"
                f"stdout:\n{stdout}\nstderr:\n{stderr}"
            )
        try:
            resp = client.health()
            if resp.get("status") == "ok":
                return
        except Exception as exc:  # noqa: BLE001 - polling until pipe opens
            last_err = exc
        time.sleep(0.15)
    raise TimeoutError(
        f"Timed out waiting for guard-serve health(): {last_err}\n"
        f"stdout:\n{_read_log_file(stdout_log)}\nstderr:\n{_read_log_file(stderr_log)}"
    )


def verify_python_sdk(client: WardlineClient, workspace: Path) -> None:
    print("[1/4] Verifying Python SDK...")
    health = client.health()
    assert health["status"] == "ok", f"unexpected health: {health}"

    learn = client.learn()
    assert learn["status"] == "ok", f"unexpected learn: {learn}"

    prov = client.provenance_status()
    assert prov["status"] == "ok", f"unexpected provenance_status: {prov}"

    # Escrow + opaque handle + rollback cycle
    client.escrow_begin(label="py-rollback")
    opaque_resp = client.fs_read_opaque(
        "secret_note.txt", allowed_hosts=[], allow_fs_write=True
    )
    opaque_payload = opaque_resp.get("payload", {})
    handle = opaque_payload.get("opaque_handle") or opaque_payload.get("handle")
    assert isinstance(handle, str) and handle.startswith("wl://cap/"), (
        f"expected wl://cap/... handle, got: {opaque_resp}"
    )
    assert opaque_payload.get("content_b64", "") == "", (
        f"raw content_b64 leaked in fs_read_opaque: {opaque_resp}"
    )

    inspected = client.opaque_inspect(handle)
    inspected_json = json.dumps(inspected)
    assert SECRET_PAYLOAD not in inspected_json, (
        f"raw secret bytes exposed in opaque_inspect: {inspected_json}"
    )

    target_rel = "escrow_output.txt"
    target_host = workspace / target_rel
    client.fs_write(target_rel, handle, append=False)

    status_resp = client.escrow_status()
    assert status_resp["status"] == "ok", f"unexpected escrow_status: {status_resp}"

    client.escrow_rollback()
    assert not target_host.exists(), (
        f"target file {target_host} must NOT exist on host after escrow_rollback"
    )

    # Escrow + handle dereference + commit cycle
    client.escrow_begin(label="py-commit")
    client.fs_write(target_rel, handle, append=False)
    client.escrow_commit()
    assert target_host.is_file(), f"expected {target_host} to exist after escrow_commit"
    actual = target_host.read_text(encoding="utf-8")
    assert actual == SECRET_PAYLOAD, f"expected {SECRET_PAYLOAD!r}, got {actual!r}"

    # Session phase monotonic ratchet: setup -> run succeeds, run -> setup denied
    client.session_advance_phase("run")
    try:
        client.session_advance_phase("setup")
    except (DeniedError, WardlineError):
        pass
    else:
        raise AssertionError("session_advance_phase('setup') from 'run' should be denied")

    reload_resp = client.policy_reload()
    assert reload_resp["status"] == "ok", f"unexpected policy_reload: {reload_resp}"

    snap_resp = client.console_snapshot()
    assert snap_resp["status"] == "ok", f"unexpected console_snapshot: {snap_resp}"
    snap_payload = snap_resp.get("payload", {})
    assert "policy_name" in snap_payload and "panic_frozen" in snap_payload, (
        f"missing expected fields in console_snapshot payload: {snap_resp}"
    )

    crl_resp = client.cert_revoke_list()
    assert crl_resp["status"] == "ok", f"unexpected cert_revoke_list: {crl_resp}"
    crl_payload = crl_resp.get("payload", {})
    assert "revoked_certs" in crl_payload and "revoked_prefixes" in crl_payload, (
        f"missing expected fields in cert_revoke_list payload: {crl_resp}"
    )

    try:
        client.http_fetch("get", "https://example.com/", timeout_ms=2000)
    except DeniedError:
        pass
    else:
        raise AssertionError("http_fetch('get', 'https://example.com/') should raise DeniedError when egress is blocked")

    # Subagent spawn -> list -> scoped provenance_status -> revoke -> post-revoke fail-closed
    spawn_resp = client.subagent_spawn("py-live-worker", max_actions=10)
    assert spawn_resp["status"] == "ok", f"unexpected subagent_spawn: {spawn_resp}"
    spawn_payload = spawn_resp.get("payload", {})
    agent_id = spawn_payload.get("agent_id") or (
        spawn_payload.get("subagent", {}).get("agent_id")
        if isinstance(spawn_payload.get("subagent"), dict)
        else None
    )
    assert isinstance(agent_id, str) and len(agent_id) > 0, (
        f"missing agent_id in subagent_spawn payload: {spawn_resp}"
    )

    list_resp = client.subagent_list()
    assert list_resp["status"] == "ok", f"unexpected subagent_list: {list_resp}"
    assert agent_id in json.dumps(list_resp.get("payload")), (
        f"spawned subagent {agent_id!r} missing from subagent_list: {list_resp}"
    )

    scoped_resp = client.send_scoped(agent_id, {"op": "provenance_status"})
    assert scoped_resp["status"] == "ok", f"unexpected send_scoped: {scoped_resp}"
    scoped_payload = scoped_resp.get("payload", {})
    assert isinstance(scoped_payload, dict) and (
        "session_phase" in scoped_payload or "phase" in scoped_payload
    ), f"unexpected scoped provenance_status payload: {scoped_resp}"

    revoke_resp = client.subagent_revoke(agent_id, reason="py contract cleanup")
    assert revoke_resp["status"] == "ok", f"unexpected subagent_revoke: {revoke_resp}"

    try:
        client.send_scoped(agent_id, {"op": "provenance_status"})
    except (DeniedError, WardlineError):
        pass
    else:
        raise AssertionError(
            f"revoked subagent {agent_id!r} scoped provenance_status should fail closed"
        )
    print("  [PASS] Python SDK live contract verified.")


def verify_rust_sdk(pipe_name: str) -> None:
    print("[2/4] Verifying Rust SDK (cargo test with WARDLINE_LIVE_TEST_PIPE)...")
    env = os.environ.copy()
    env["WARDLINE_LIVE_TEST_PIPE"] = pipe_name
    subprocess.run(
        [
            "cargo",
            "test",
            "--manifest-path",
            str(RUST_MANIFEST),
            "--",
            "--nocapture",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
    )
    print("  [PASS] Rust SDK live contract verified.")


def verify_ts_sdk(wardline_bin: Path, pipe_name: str) -> None:
    print("[3/4] Verifying Node / TypeScript SDK...")
    ts_uri = TS_INDEX.as_uri()
    script = f"""
import assert from "node:assert/strict";
import {{ DeniedError, WardlineClient }} from {json.dumps(ts_uri)};

const client = new WardlineClient({json.dumps(str(wardline_bin))}, {json.dumps(pipe_name)});
const health = await client.health();
assert.equal(health.status, "ok");
const learn = await client.learn();
assert.equal(learn.status, "ok");
const prov = await client.provenanceStatus();
assert.equal(prov.status, "ok");
const reloaded = await client.policyReload();
assert.equal(reloaded.status, "ok");
const snap = await client.consoleSnapshot();
assert.equal(snap.status, "ok");
assert.ok(snap.payload && typeof snap.payload === "object" && "policy_name" in snap.payload);
const crl = await client.certRevokeList();
assert.equal(crl.status, "ok");
assert.ok(crl.payload && typeof crl.payload === "object" && "revoked_certs" in crl.payload);
await assert.rejects(
  () => client.httpFetch("get", "https://example.com/", {{ timeoutMs: 2000 }}),
  (err) => err instanceof DeniedError,
);
await client.escrowBegin("ts-contract");
await client.escrowRollback();

const spawned = await client.subagentSpawn("ts-live-worker", {{ maxActions: 10 }});
assert.equal(spawned.status, "ok");
const spawnPayload =
  spawned.payload && typeof spawned.payload === "object" ? spawned.payload : {{}};
const nestedSub =
  spawnPayload.subagent && typeof spawnPayload.subagent === "object"
    ? spawnPayload.subagent
    : null;
const agentId =
  typeof spawnPayload.agent_id === "string"
    ? spawnPayload.agent_id
    : nestedSub && typeof nestedSub.agent_id === "string"
      ? nestedSub.agent_id
      : "";
assert.ok(agentId.length > 0, `missing agent_id in subagentSpawn: ${{JSON.stringify(spawned)}}`);

const listed = await client.subagentList();
assert.equal(listed.status, "ok");
assert.ok(JSON.stringify(listed.payload).includes(agentId));

const scopedProv = await client.sendScoped(agentId, {{ op: "provenance_status" }});
assert.equal(scopedProv.status, "ok");

const revoked = await client.subagentRevoke(agentId, {{ reason: "ts contract cleanup" }});
assert.equal(revoked.status, "ok");

await assert.rejects(
  () => client.sendScoped(agentId, {{ op: "provenance_status" }}),
);
console.log("  TS live checks passed.");
"""
    subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(REPO_ROOT),
        check=True,
    )
    print("  [PASS] Node / TypeScript SDK live contract verified.")


def verify_go_sdk(pipe_name: str) -> None:
    print("[4/4] Verifying Go SDK (go test -v ./...)...")
    env = os.environ.copy()
    env["WARDLINE_LIVE_TEST_PIPE"] = pipe_name
    subprocess.run(
        ["go", "test", "-v", "./..."],
        cwd=str(GO_MODULE_DIR),
        env=env,
        check=True,
    )
    print("  [PASS] Go SDK live contract verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Wardline cross-language live contract harness")
    parser.add_argument(
        "--wardline-bin",
        default=None,
        help="Path to wardline binary (auto-discovers target/debug/wardline(.exe) if omitted)",
    )
    args = parser.parse_args()

    wardline_bin = discover_wardline_bin(args.wardline_bin)
    print(f"Using wardline binary: {wardline_bin}")

    with tempfile.TemporaryDirectory(prefix="wardline-contract-") as tmp:
        tmp_path = Path(tmp)
        workspace = tmp_path / "workspace"
        state_dir = tmp_path / "state"
        workspace.mkdir(parents=True, exist_ok=True)
        state_dir.mkdir(parents=True, exist_ok=True)

        (workspace / "secret_note.txt").write_text(SECRET_PAYLOAD, encoding="utf-8")
        policy_path = tmp_path / "wardline.toml"
        write_contract_policy(policy_path, state_dir / "audit.wlog")
        pipe_name = make_unique_pipe(tmp_path)
        stdout_log = tmp_path / "guard_serve.stdout.log"
        stderr_log = tmp_path / "guard_serve.stderr.log"

        try:
            with (
                stdout_log.open("w", encoding="utf-8") as stdout_fh,
                stderr_log.open("w", encoding="utf-8") as stderr_fh,
            ):
                proc = subprocess.Popen(
                    [
                        str(wardline_bin),
                        "guard-serve",
                        "--policy",
                        str(policy_path),
                        "--base-dir",
                        str(workspace),
                        "--state-dir",
                        str(state_dir),
                        "--pipe",
                        pipe_name,
                    ],
                    cwd=str(workspace),
                    stdout=stdout_fh,
                    stderr=stderr_fh,
                    text=True,
                )
                try:
                    client = WardlineClient(wardline_bin=str(wardline_bin), pipe_name=pipe_name)
                    wait_for_guard_ready(
                        client, proc, stdout_log=stdout_log, stderr_log=stderr_log
                    )
                    verify_python_sdk(client, workspace)
                    verify_rust_sdk(pipe_name)
                    verify_ts_sdk(wardline_bin, pipe_name)
                    verify_go_sdk(pipe_name)
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=5)
                    stdout_fh.flush()
                    stderr_fh.flush()
        except BaseException:
            _dump_guard_logs(stdout_log, stderr_log)
            raise

    print("ALL 4 SDK LIVE CONTRACTS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
