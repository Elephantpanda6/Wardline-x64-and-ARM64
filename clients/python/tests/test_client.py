import base64
import json
import os
import stat
import struct
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

_PKG_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PKG_ROOT not in sys.path:
    sys.path.insert(0, _PKG_ROOT)

from wardline_client import (
    ApprovalRequiredError,
    DEFAULT_TIMEOUT_SECS,
    DeniedError,
    EXIT_APPROVAL_REQUIRED,
    EXIT_DENIED,
    MAX_IPC_FRAME_BYTES,
    WardlineClient,
    WardlineError,
    WardlineToolWrapper,
    _IPC_READ_CHUNK_BYTES,
    _read_exact,
    _recv_exact_socket,
    _run_json_cli,
    _unwrap_checked_response,
    _verify_unix_peer_cred,
    _verify_unix_socket_path,
    decode_ipc_frame,
    default_pipe_name,
    encode_ipc_frame,
    validate_pipe_name,
)
from wardline_client.adapters import WardlineToolWrapper as AdapterToolWrapper


class _RecordingClient(WardlineClient):
    def __init__(self, responses: list[dict] | None = None) -> None:
        super().__init__()
        self.recorded: list[dict] = []
        self._responses = list(responses or [])

    def pipe_request(self, payload: dict) -> dict:
        self.recorded.append(payload)
        if self._responses:
            return self._responses.pop(0)
        return {"status": "ok", "payload": payload}


class ClientTests(unittest.TestCase):
    def test_frame_roundtrip_and_typed_errors(self) -> None:
        raw = encode_ipc_frame({"op": "health"})
        self.assertEqual(decode_ipc_frame(raw), {"op": "health"})

        with self.assertRaises(ApprovalRequiredError) as app:
            _unwrap_checked_response(
                {
                    "status": "approval_required",
                    "ticket_id": "11111111-1111-1111-1111-111111111111",
                    "action_digest_hex": "abcd",
                    "scope_key": "fs_write:x",
                    "reason": "gate",
                }
            )
        self.assertEqual(app.exception.scope_key, "fs_write:x")

        with self.assertRaises(DeniedError) as den:
            _unwrap_checked_response(
                {
                    "status": "denied",
                    "reason": "LOLBin blocked",
                    "remediation": "Use bounded binary",
                }
            )
        self.assertEqual(den.exception.remediation, "Use bounded binary")

        c = WardlineClient()
        self.assertTrue(bool(c.pipe_name))

    def test_wire_protocol_ops_and_content_b64(self) -> None:
        c = _RecordingClient()

        c.health()
        c.learn()
        c.fs_read("README.md", max_bytes=256)
        c.fs_read_opaque("secret.txt", allowed_hosts=["api.github.com"], allow_fs_write=True)
        c.fs_write("out.txt", "foobar", append=True, approval_ticket_id="t-1")
        c.fs_write("bin.dat", b"\x00\xff\x80", append=False)
        c.provenance_status()
        c.session_advance_phase("run")
        c.opaque_mint(b"secret", allowed_hosts=["api.example.com"], allow_fs_write=False, ttl_secs=90)
        c.opaque_inspect("wl://cap/0123456789abcdef0123456789abcdef")
        c.escrow_begin(label="tx-py")
        c.escrow_status()
        c.escrow_commit(approval_ticket_id="t-2")
        c.escrow_rollback()

        self.assertEqual(
            c.recorded,
            [
                {"op": "health"},
                {"op": "capability_learn"},
                {"op": "broker_file_read", "path": "README.md", "max_bytes": 256},
                {
                    "op": "broker_file_read",
                    "path": "secret.txt",
                    "as_opaque_handle": True,
                    "allowed_hosts": ["api.github.com"],
                    "allow_fs_write": True,
                },
                {
                    "op": "broker_file_write",
                    "path": "out.txt",
                    "content_b64": base64.b64encode(b"foobar").decode("ascii"),
                    "append": True,
                    "approval_ticket_id": "t-1",
                },
                {
                    "op": "broker_file_write",
                    "path": "bin.dat",
                    "content_b64": "AP+A",
                    "append": False,
                },
                {"op": "provenance_status"},
                {"op": "session_advance_phase", "target_phase": "run"},
                {
                    "op": "opaque_mint",
                    "content_b64": base64.b64encode(b"secret").decode("ascii"),
                    "allowed_hosts": ["api.example.com"],
                    "allow_fs_write": False,
                    "ttl_secs": 90,
                },
                {
                    "op": "opaque_inspect",
                    "handle": "wl://cap/0123456789abcdef0123456789abcdef",
                },
                {"op": "escrow_begin", "label": "tx-py"},
                {"op": "escrow_status"},
                {"op": "escrow_commit", "approval_ticket_id": "t-2"},
                {"op": "escrow_rollback"},
            ],
        )

    def test_approve_ticket_cli_args(self) -> None:
        c = WardlineClient(wardline_bin="wardline")
        fake_proc = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="approved ticket=123 status=Approved digest=abc\n", stderr=""
        )
        with patch("wardline_client.subprocess.run", return_value=fake_proc) as mock_run:
            res = c.approve_ticket("11111111-1111-1111-1111-111111111111")
            self.assertEqual(res["status"], "ok")
            mock_run.assert_called_once_with(
                [
                    "wardline",
                    "approve",
                    "grant",
                    "--state-dir",
                    ".wardline",
                    "--ticket",
                    "11111111-1111-1111-1111-111111111111",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=DEFAULT_TIMEOUT_SECS,
            )

        with patch("wardline_client.subprocess.run", return_value=fake_proc) as mock_run:
            c.approve_ticket("22222222-2222-2222-2222-222222222222", store="custom.json")
            mock_run.assert_called_once_with(
                [
                    "wardline",
                    "approve",
                    "grant",
                    "--state-dir",
                    ".wardline",
                    "--ticket",
                    "22222222-2222-2222-2222-222222222222",
                    "--store",
                    "custom.json",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=DEFAULT_TIMEOUT_SECS,
            )

    def test_console_approval_crl_and_authenticated_ops(self) -> None:
        c = _RecordingClient()
        cert = {"nodes": []}
        proof = {
            "nonce": [1] * 16,
            "timestamp_unix": 1750000000,
            "signature": [2] * 64,
        }

        c.console_snapshot()
        c.console_snapshot(cert_chain=cert)
        c.approval_decide("11111111-1111-1111-1111-111111111111", True)
        c.approval_decide(
            "22222222-2222-2222-2222-222222222222",
            False,
            approver="secops",
            cert_chain=cert,
        )
        c.cert_revoke_list()
        c.cert_revoke_list(cert_chain=cert)
        c.send_authenticated({"op": "console_snapshot", "cert_chain": cert}, proof)

        self.assertEqual(
            c.recorded,
            [
                {"op": "console_snapshot"},
                {"op": "console_snapshot", "cert_chain": cert},
                {
                    "op": "approval_decide",
                    "ticket_id": "11111111-1111-1111-1111-111111111111",
                    "approve": True,
                },
                {
                    "op": "approval_decide",
                    "ticket_id": "22222222-2222-2222-2222-222222222222",
                    "approve": False,
                    "approver": "secops",
                    "cert_chain": cert,
                },
                {"op": "cert_revoke_list"},
                {"op": "cert_revoke_list", "cert_chain": cert},
                {
                    "op": "authenticated",
                    "request": {"op": "console_snapshot", "cert_chain": cert},
                    "cert_proof": proof,
                },
            ],
        )

        with self.assertRaises(ValueError):
            c.send_authenticated(
                {"op": "authenticated", "request": {"op": "health"}, "cert_proof": proof},
                proof,
            )

    def test_subagent_and_scoped_ops(self) -> None:
        c = _RecordingClient()
        cert = {"nodes": []}

        c.subagent_spawn("worker-a")
        c.subagent_spawn(
            "worker-b",
            parent_agent_id="parent-1",
            max_actions=10,
            initial_phase="run",
            isolated_escrow=True,
            cert_chain=cert,
        )
        c.subagent_list()
        c.subagent_list(cert_chain=cert)
        c.send_scoped("agent-1", {"op": "provenance_status"})
        c.subagent_revoke("agent-1")
        c.subagent_revoke("agent-1", reason="task finished", cert_chain=cert)

        self.assertEqual(
            c.recorded,
            [
                {
                    "op": "subagent_spawn",
                    "label": "worker-a",
                    "isolated_escrow": False,
                },
                {
                    "op": "subagent_spawn",
                    "label": "worker-b",
                    "parent_agent_id": "parent-1",
                    "max_actions": 10,
                    "initial_phase": "run",
                    "isolated_escrow": True,
                    "cert_chain": cert,
                },
                {"op": "subagent_list"},
                {"op": "subagent_list", "cert_chain": cert},
                {
                    "op": "scoped",
                    "agent_id": "agent-1",
                    "request": {"op": "provenance_status"},
                },
                {"op": "subagent_revoke", "agent_id": "agent-1"},
                {
                    "op": "subagent_revoke",
                    "agent_id": "agent-1",
                    "reason": "task finished",
                    "cert_chain": cert,
                },
            ],
        )

        with self.assertRaises(ValueError):
            c.send_scoped(
                "agent-1",
                {"op": "scoped", "agent_id": "agent-2", "request": {"op": "health"}},
            )

    def test_tool_wrapper_adapters_and_fail_closed_enforcement(self) -> None:
        self.assertIs(WardlineToolWrapper, AdapterToolWrapper)

        client = _RecordingClient()
        wrapper = WardlineToolWrapper(client, default_working_dir=".")

        git_tool = wrapper.wrap_exec("git", default_args=["status"], name="git_status")
        self.assertEqual(git_tool.name, "git_status")
        res_exec = git_tool("--short")
        self.assertEqual(res_exec["status"], "ok")

        fetch_tool = wrapper.wrap_fetch(
            "post",
            "https://api.github.com/issues",
            grant_id="gh",
            timeout_ms=3000,
        )
        res_fetch = fetch_tool("hello")
        self.assertEqual(res_fetch["status"], "ok")

        self.assertEqual(
            client.recorded,
            [
                {
                    "op": "run_tool",
                    "executable": "git",
                    "args": ["status", "--short"],
                    "env_overrides": [],
                    "working_dir": ".",
                },
                {
                    "op": "http_fetch",
                    "method": "POST",
                    "url": "https://api.github.com/issues",
                    "headers": [],
                    "body_b64": base64.b64encode(b"hello").decode("ascii"),
                    "grant_id": "gh",
                    "timeout_ms": 3000,
                },
            ],
        )

        # Denied fails closed without running wrapped callable
        called = False

        def side_effect(x: int) -> int:
            nonlocal called
            called = True
            return x + 1

        denied_client = _RecordingClient(
            [{"status": "denied", "reason": "policy forbid", "remediation": "remove rule"}]
        )
        denied_wrapper = WardlineToolWrapper(denied_client)
        guarded_fn = denied_wrapper.wrap_callable("calc", side_effect)
        with self.assertRaises(DeniedError):
            guarded_fn(41)
        self.assertFalse(called)

        # Panic-frozen guard snapshot fails closed without running wrapped callable
        frozen_client = _RecordingClient(
            [{"status": "ok", "payload": {"policy_name": "p", "panic_frozen": True}}]
        )
        frozen_fn = WardlineToolWrapper(frozen_client).wrap_callable("calc", side_effect)
        with self.assertRaises(DeniedError):
            frozen_fn(41)
        self.assertFalse(called)

        # ApprovalRequired fails closed by default
        approval_client = _RecordingClient(
            [
                {
                    "status": "approval_required",
                    "ticket_id": "33333333-3333-3333-3333-333333333333",
                    "action_digest_hex": "deadbeef",
                    "scope_key": "exec:cargo",
                    "reason": "needs HITL",
                }
            ]
        )
        tool_no_cb = WardlineToolWrapper(approval_client).wrap_exec("cargo")
        with self.assertRaises(ApprovalRequiredError):
            tool_no_cb("build")

        # Approval callback returning a ticket retries once with approval_ticket_id
        retry_client = _RecordingClient(
            [
                {
                    "status": "approval_required",
                    "ticket_id": "44444444-4444-4444-4444-444444444444",
                    "action_digest_hex": "cafebabe",
                    "scope_key": "exec:cargo",
                    "reason": "needs HITL",
                },
                {"status": "ok", "payload": {"exit_code": 0}},
            ]
        )
        retry_wrapper = WardlineToolWrapper(
            retry_client, on_approval_required=lambda err: err.ticket_id
        )
        res_retry = retry_wrapper.wrap_exec("cargo")("test")
        self.assertEqual(res_retry["status"], "ok")
        self.assertEqual(
            retry_client.recorded[1]["approval_ticket_id"],
            "44444444-4444-4444-4444-444444444444",
        )

        # Healthy guard allows wrapped callable to execute
        ok_client = _RecordingClient(
            [{"status": "ok", "payload": {"policy_name": "p", "panic_frozen": False}}]
        )
        ok_fn = WardlineToolWrapper(ok_client).wrap_callable("calc", side_effect)
        self.assertEqual(ok_fn(41), 42)
        self.assertTrue(called)

    def test_s5d_h1_default_pipe_name_and_unix_socket_verification(self) -> None:
        # Windows default
        self.assertEqual(
            default_pipe_name(platform_is_windows=True),
            r"\\.\pipe\wardline_guard",
        )
        # Unix with absolute XDG_RUNTIME_DIR
        self.assertEqual(
            default_pipe_name(
                platform_is_windows=False,
                env={"XDG_RUNTIME_DIR": "/run/user/1000"},
                euid=1000,
            ),
            "/run/user/1000/wardline/guard.sock",
        )
        # Unix with relative or empty XDG_RUNTIME_DIR falls back to per-euid /tmp path
        self.assertEqual(
            default_pipe_name(
                platform_is_windows=False,
                env={"XDG_RUNTIME_DIR": "relative/dir"},
                euid=1000,
            ),
            "/tmp/wardline-1000/guard.sock",
        )
        self.assertEqual(
            default_pipe_name(
                platform_is_windows=False,
                env={},
                euid=4242,
            ),
            "/tmp/wardline-4242/guard.sock",
        )

        # Unix lstat security checks: symlink, non-socket, wrong uid, unsafe mode
        with patch("wardline_client.os.geteuid", return_value=1000, create=True):
            with patch(
                "wardline_client.os.lstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o600, st_uid=1000),
            ):
                with self.assertRaises(PermissionError):
                    _verify_unix_socket_path("/run/user/1000/wardline/guard.sock")

            with patch(
                "wardline_client.os.lstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1000),
            ):
                with self.assertRaises(PermissionError):
                    _verify_unix_socket_path("/run/user/1000/wardline/guard.sock")

            with patch(
                "wardline_client.os.lstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=9999),
            ):
                with self.assertRaises(PermissionError):
                    _verify_unix_socket_path("/run/user/1000/wardline/guard.sock")

            with patch(
                "wardline_client.os.lstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=1000),
            ):
                with self.assertRaises(PermissionError):
                    _verify_unix_socket_path("/run/user/1000/wardline/guard.sock")

            with patch(
                "wardline_client.os.lstat",
                return_value=SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=1000),
            ):
                _verify_unix_socket_path("/run/user/1000/wardline/guard.sock")

            # Linux SO_PEERCRED UID verification
            fake_sock = MagicMock()
            fake_sock.getsockopt.return_value = struct.pack("3i", 1234, 1000, 1000)
            with (
                patch("wardline_client.sys.platform", "linux"),
                patch("wardline_client.socket.SO_PEERCRED", 17, create=True),
            ):
                _verify_unix_peer_cred(fake_sock)

            fake_sock.getsockopt.return_value = struct.pack("3i", 1234, 2000, 2000)
            with (
                patch("wardline_client.sys.platform", "linux"),
                patch("wardline_client.socket.SO_PEERCRED", 17, create=True),
            ):
                with self.assertRaises(PermissionError):
                    _verify_unix_peer_cred(fake_sock)

            # Unix pipe_request applies timeout_secs via sock.settimeout and aborts before sendall on peer UID mismatch
            mock_sock = MagicMock()
            mock_sock.__enter__.return_value = mock_sock
            mock_sock.getsockopt.return_value = struct.pack("3i", 1234, 9999, 9999)
            with (
                patch("wardline_client.os.name", "posix"),
                patch("wardline_client.sys.platform", "linux"),
                patch("wardline_client.socket.AF_UNIX", 1, create=True),
                patch("wardline_client.socket.SO_PEERCRED", 17, create=True),
                patch(
                    "wardline_client.os.lstat",
                    return_value=SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=1000),
                ),
                patch("wardline_client.socket.socket", return_value=mock_sock),
            ):
                unix_client = WardlineClient(
                    pipe_name="/run/user/1000/wardline/guard.sock",
                    timeout_secs=12.5,
                )
                with self.assertRaises(PermissionError):
                    unix_client.pipe_request({"op": "health"})
                mock_sock.settimeout.assert_called_once_with(12.5)
                mock_sock.connect.assert_called_once_with("/run/user/1000/wardline/guard.sock")
                mock_sock.sendall.assert_not_called()

    def test_s5d_h3_pipe_name_validation_blocks_unc_and_file_overwrite(self) -> None:
        # Valid Windows local named pipes
        self.assertEqual(
            validate_pipe_name(r"\\.\pipe\wardline_guard", platform_is_windows=True),
            r"\\.\pipe\wardline_guard",
        )
        self.assertEqual(
            validate_pipe_name(r"\\.\pipe\wardline.v1-test_0", platform_is_windows=True),
            r"\\.\pipe\wardline.v1-test_0",
        )

        # Invalid Windows paths: remote UNC, device namespace, traversal, local file overwrite
        bad_win_pipes = [
            r"\\attacker\pipe\wardline_guard",
            r"\\192.0.2.10\pipe\x",
            r"\\?\pipe\wardline_guard",
            r"C:\Users\victim\important.txt",
            "/tmp/wardline_guard.sock",
            "\\\\.\\pipe\\",
            r"\\.\pipe\..",
            r"\\.\pipe\.",
            r"\\.\pipe\foo..bar",
            r"\\.\pipe\sub\pipe",
            r"\\.\pipe\sub/pipe",
            r"\\.\pipe\foo:bar",
            "\\\\.\\pipe\\foo\x00bar",
            "\\\\.\\pipe\\foo\n",
            "",
        ]
        for bad in bad_win_pipes:
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                validate_pipe_name(bad, platform_is_windows=True)

        # Invalid Unix paths
        for bad in ["", "   ", "/tmp/bad\x00.sock"]:
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                validate_pipe_name(bad, platform_is_windows=False)

        # pipe_request on Windows rejects UNC/local file before ever calling open()
        with (
            patch("wardline_client.os.name", "nt"),
            patch("builtins.open") as mock_open,
        ):
            bad_client = WardlineClient(pipe_name=r"\\attacker\pipe\x")
            with self.assertRaises(ValueError):
                bad_client.pipe_request({"op": "health"})
            mock_open.assert_not_called()

        # On Unix, pipe_name starting with \\ MUST NOT fall through to open()
        with (
            patch("wardline_client.os.name", "posix"),
            patch("wardline_client.os.lstat", side_effect=FileNotFoundError("no such socket")),
            patch("builtins.open") as mock_open,
        ):
            unix_client = WardlineClient(pipe_name=r"\\attacker\share\file")
            with self.assertRaises(FileNotFoundError):
                unix_client.pipe_request({"op": "health"})
            mock_open.assert_not_called()

    def test_s5d_h2_fail_closed_unwrap_run_tool_checked_and_behavioral_lockdown(self) -> None:
        # _unwrap_checked_response fails closed on non-dict, missing status, unknown status
        for bad_resp in [
            None,
            ["ok"],
            "ok",
            {},
            {"payload": {}},
            {"status": "unknown_state"},
            {"status": "Ok"},
            {"status": 200},
        ]:
            with self.assertRaises(WardlineError, msg=f"expected fail-closed for {bad_resp!r}"):
                _unwrap_checked_response(bad_resp)

        # run_tool_checked inspects RunToolPayload explicitly
        client = WardlineClient()

        ok_proc = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=json.dumps(
                {
                    "status": "Ok",
                    "exit_code": 0,
                    "timed_out": False,
                    "oom_killed": False,
                    "emulation_detected": False,
                }
            ),
            stderr="",
        )
        with patch("wardline_client.subprocess.run", return_value=ok_proc):
            res = client.run_tool_checked("echo", ["hi"])
            self.assertEqual(res["status"], "Ok")

        # Sandbox kills & denials raise WardlineError / DeniedError
        kill_cases = [
            (
                124,
                {"status": "TimeoutKilled", "timed_out": True, "detail": "deadline"},
                WardlineError,
            ),
            (
                137,
                {"status": "MemoryLimit", "oom_killed": True, "detail": "oom"},
                WardlineError,
            ),
            (
                1,
                {"status": "PrismBlocked", "emulation_detected": True, "detail": "x64 emu"},
                DeniedError,
            ),
            (
                1,
                {"status": "IsolationUnavailable", "detail": "no userns"},
                WardlineError,
            ),
            (
                0,
                {"status": "Ok", "timed_out": True},
                WardlineError,
            ),
            (
                0,
                {"status": "Ok", "oom_killed": True},
                WardlineError,
            ),
            (
                0,
                {"status": "Ok", "emulation_detected": True},
                DeniedError,
            ),
            (
                EXIT_DENIED,
                {"status": "denied", "reason": "LOLBin blocked"},
                DeniedError,
            ),
            (
                EXIT_APPROVAL_REQUIRED,
                {
                    "status": "approval_required",
                    "ticket_id": "t-99",
                    "action_digest_hex": "aa",
                    "scope_key": "exec:foo",
                    "reason": "gate",
                },
                ApprovalRequiredError,
            ),
        ]
        for rc, payload, exc_cls in kill_cases:
            proc = subprocess.CompletedProcess(
                args=[], returncode=rc, stdout=json.dumps(payload), stderr=""
            )
            with patch("wardline_client.subprocess.run", return_value=proc):
                with self.assertRaises(exc_cls, msg=f"rc={rc} payload={payload!r}"):
                    client.run_tool_checked("tool")

        # Behavioral lockdown & missing/non-bool panic_frozen fail closed in wrap_callable
        called = False

        def work(v: int) -> int:
            nonlocal called
            called = True
            return v * 2

        lockdown_snapshots = [
            {"status": "ok", "payload": None},
            {"status": "ok", "payload": {"policy_name": "p"}},  # missing panic_frozen
            {"status": "ok", "payload": {"policy_name": "p", "panic_frozen": 0}},  # non-bool
            {
                "status": "ok",
                "payload": {
                    "policy_name": "p",
                    "panic_frozen": False,
                    "behavioral_status": {"tripped": True},
                },
            },
            {
                "status": "ok",
                "payload": {
                    "policy_name": "p",
                    "panic_frozen": False,
                    "behavioral_status": {},  # missing tripped=False
                },
            },
            {
                "status": "ok",
                "payload": {
                    "policy_name": "p",
                    "panic_frozen": False,
                    "behavioral_status": "corrupt",
                },
            },
        ]
        for snap in lockdown_snapshots:
            called = False
            guarded = WardlineToolWrapper(_RecordingClient([snap])).wrap_callable("work", work)
            with self.assertRaises(DeniedError, msg=f"expected lockdown for {snap!r}"):
                guarded(21)
            self.assertFalse(called)

        # Explicit panic_frozen=False and behavioral_status.tripped=False permits execution
        armed_snap = {
            "status": "ok",
            "payload": {
                "policy_name": "p",
                "panic_frozen": False,
                "behavioral_status": {"tripped": False},
            },
        }
        guarded_ok = WardlineToolWrapper(_RecordingClient([armed_snap])).wrap_callable("work", work)
        self.assertEqual(guarded_ok(21), 42)
        self.assertTrue(called)

    def test_s5d_m1_m3_m5_timeouts_cert_chain_and_cli_checked(self) -> None:
        # S5D-M3: cert_chain parity on policy_reload, escrow_rollback, session_advance_phase
        c = _RecordingClient()
        cert = {"nodes": [{"id": "c-1"}]}
        c.policy_reload()
        c.policy_reload(cert_chain=cert)
        c.escrow_rollback()
        c.escrow_rollback(cert_chain=cert)
        c.session_advance_phase("run")
        c.session_advance_phase("run", cert_chain=cert)
        self.assertEqual(
            c.recorded,
            [
                {"op": "policy_reload"},
                {"op": "policy_reload", "cert_chain": cert},
                {"op": "escrow_rollback"},
                {"op": "escrow_rollback", "cert_chain": cert},
                {"op": "session_advance_phase", "target_phase": "run"},
                {"op": "session_advance_phase", "target_phase": "run", "cert_chain": cert},
            ],
        )

        # S5D-M1: timeout_secs validation and propagation to subprocess.run
        with self.assertRaises(ValueError):
            WardlineClient(timeout_secs=0)
        with self.assertRaises(ValueError):
            WardlineClient(timeout_secs=-1.0)
        with self.assertRaises(ValueError):
            WardlineClient(timeout_secs=float("nan"))

        timed_client = WardlineClient(timeout_secs=7.5)
        ok_doctor = subprocess.CompletedProcess(
            args=[], returncode=0, stdout='{"ok": true}', stderr=""
        )
        with patch("wardline_client.subprocess.run", return_value=ok_doctor) as mock_run:
            self.assertEqual(timed_client.doctor(), {"ok": True})
            self.assertEqual(mock_run.call_args.kwargs["timeout"], 7.5)

        # S5D-M5: _run_json_cli and unchecked fetch/run_tool DO NOT swallow non-zero exits
        denied_proc = subprocess.CompletedProcess(
            args=[],
            returncode=EXIT_DENIED,
            stdout='{"status": "denied", "reason": "blocked host"}',
            stderr="",
        )
        with patch("wardline_client.subprocess.run", return_value=denied_proc):
            with self.assertRaises(subprocess.CalledProcessError):
                _run_json_cli(["wardline", "doctor", "--json"])
            with self.assertRaises(subprocess.CalledProcessError):
                timed_client.fetch("https://example.com/")
            with self.assertRaises(subprocess.CalledProcessError):
                timed_client.run_tool("evil")
            # Checked helpers unwrap into typed DeniedError
            with self.assertRaises(DeniedError):
                timed_client.fetch_checked("https://example.com/")

        # fetch_checked accepts valid EgressResponse payload on exit 0
        egress_proc = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout='{"status_code": 200, "bytes_received": 5, "body_utf8_lossy": "hello", "headers": []}',
            stderr="",
        )
        with patch("wardline_client.subprocess.run", return_value=egress_proc):
            fetched = timed_client.fetch_checked("https://example.com/")
            self.assertEqual(fetched["status_code"], 200)

        # fetch_checked fails closed on malformed exit-0 JSON without status or EgressResponse fields
        bad_fetch_proc = subprocess.CompletedProcess(
            args=[], returncode=0, stdout='{"unexpected": 1}', stderr=""
        )
        with patch("wardline_client.subprocess.run", return_value=bad_fetch_proc):
            with self.assertRaises(WardlineError):
                timed_client.fetch_checked("https://example.com/")

    def test_ipc_decoder_hardening_trailing_bytes_recursion_and_chunked_reads(self) -> None:
        # Trailing bytes after a valid IPC frame must be rejected (matches TS SDK).
        valid = encode_ipc_frame({"status": "ok", "payload": {}})
        with self.assertRaises(ValueError):
            decode_ipc_frame(valid + b"EXTRA")
        with self.assertRaises(ValueError):
            decode_ipc_frame(valid + b"\x00")

        # Deeply nested JSON (1,500 nested arrays) must raise ValueError, NOT RecursionError.
        deep_body = (b"[" * 1500) + (b"]" * 1500)
        deep_frame = struct.pack("<I", len(deep_body)) + deep_body
        with self.assertRaises(ValueError):
            decode_ipc_frame(deep_frame)

        # Even if json.loads itself raises RecursionError, it must be converted to ValueError.
        with patch("wardline_client.json.loads", side_effect=RecursionError("depth")):
            with self.assertRaises(ValueError):
                decode_ipc_frame(valid)

        # Strings containing many bracket characters must NOT false-positive on nesting depth.
        bracket_str = "[" * 300 + '\\"[' * 50 + "]" * 300
        bracket_frame = encode_ipc_frame({"status": "ok", "payload": {"text": bracket_str}})
        self.assertEqual(
            decode_ipc_frame(bracket_frame)["payload"]["text"],
            bracket_str,
        )

        # Chunked _read_exact caps each read() call to _IPC_READ_CHUNK_BYTES (64 KiB).
        class _RecordingPipe:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload
                self._pos = 0
                self.read_sizes: list[int] = []

            def read(self, n: int) -> bytes:
                self.read_sizes.append(n)
                if self._pos >= len(self._payload):
                    return b""
                end = min(len(self._payload), self._pos + n)
                out = self._payload[self._pos : end]
                self._pos = end
                return out

        # Truncated 16 MiB frame requests only 64 KiB on first read and fails with EOFError.
        truncated_pipe = _RecordingPipe(b"")
        with self.assertRaises(EOFError):
            _read_exact(truncated_pipe, MAX_IPC_FRAME_BYTES)
        self.assertEqual(truncated_pipe.read_sizes, [_IPC_READ_CHUNK_BYTES])

        # Multi-chunk payload > 64 KiB reads strictly in <= 64 KiB chunks.
        payload_150k = b"A" * 150_000
        big_pipe = _RecordingPipe(payload_150k)
        got = _read_exact(big_pipe, len(payload_150k))
        self.assertEqual(got, payload_150k)
        self.assertTrue(all(sz <= _IPC_READ_CHUNK_BYTES for sz in big_pipe.read_sizes))
        self.assertEqual(big_pipe.read_sizes, [65536, 65536, 150_000 - 2 * 65536])

        # _recv_exact_socket similarly caps recv() chunk size to 64 KiB.
        class _RecordingSocket:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload
                self._pos = 0
                self.recv_sizes: list[int] = []

            def settimeout(self, _val: float) -> None:
                pass

            def recv(self, n: int) -> bytes:
                self.recv_sizes.append(n)
                if self._pos >= len(self._payload):
                    return b""
                end = min(len(self._payload), self._pos + n)
                out = self._payload[self._pos : end]
                self._pos = end
                return out

        truncated_sock = _RecordingSocket(b"")
        with self.assertRaises(EOFError):
            _recv_exact_socket(truncated_sock, MAX_IPC_FRAME_BYTES)
        self.assertEqual(truncated_sock.recv_sizes, [_IPC_READ_CHUNK_BYTES])

        big_sock = _RecordingSocket(payload_150k)
        got_sock = _recv_exact_socket(big_sock, len(payload_150k))
        self.assertEqual(got_sock, payload_150k)
        self.assertEqual(big_sock.recv_sizes, [65536, 65536, 150_000 - 2 * 65536])


if __name__ == "__main__":
    unittest.main()
