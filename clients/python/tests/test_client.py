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
    decode_ipc_frame,
    encode_ipc_frame,
    _unwrap_checked_response,
)


class _RecordingClient(WardlineClient):
    def __init__(self) -> None:
        super().__init__()
        self.recorded: list[dict] = []

    def pipe_request(self, payload: dict) -> dict:
        self.recorded.append(payload)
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


if __name__ == "__main__":
    unittest.main()
