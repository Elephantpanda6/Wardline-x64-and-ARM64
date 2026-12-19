import base64
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

_PKG_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PKG_ROOT not in sys.path:
    sys.path.insert(0, _PKG_ROOT)

from wardline_client import (
    ApprovalRequiredError,
    DeniedError,
    WardlineClient,
    WardlineToolWrapper,
    decode_ipc_frame,
    encode_ipc_frame,
    _unwrap_checked_response,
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


if __name__ == "__main__":
    unittest.main()
