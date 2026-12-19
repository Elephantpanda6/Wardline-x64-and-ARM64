from __future__ import annotations

import base64
import errno
import json
import os
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from typing import Any

DEFAULT_PIPE_NAME = (
    r"\\.\pipe\wardline_guard" if os.name == "nt" else "/tmp/wardline_guard.sock"
)
MAX_IPC_FRAME_BYTES = 16 * 1024 * 1024
ERROR_PIPE_BUSY = 231
PIPE_BUSY_MAX_RETRIES = 40
EXIT_APPROVAL_REQUIRED = 3


def _pipe_busy_backoff_secs(attempt: int) -> float:
    if attempt < 10:
        return 0.025
    if attempt < 25:
        return 0.050
    return 0.100


class WardlineError(RuntimeError):
    """Base error raised by WardlineClient checked helpers."""


class ApprovalRequiredError(WardlineError):
    def __init__(
        self,
        ticket_id: str,
        action_digest_hex: str,
        scope_key: str,
        reason: str,
    ) -> None:
        super().__init__(f"approval required ({ticket_id}): {reason}")
        self.ticket_id = ticket_id
        self.action_digest_hex = action_digest_hex
        self.scope_key = scope_key
        self.reason = reason


class DeniedError(WardlineError):
    def __init__(self, reason: str, remediation: str | None = None) -> None:
        msg = f"denied: {reason}" if not remediation else f"denied: {reason} ({remediation})"
        super().__init__(msg)
        self.reason = reason
        self.remediation = remediation


def _encode_b64(content: str | bytes) -> str:
    raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    return base64.b64encode(raw).decode("ascii")


def _run_json_cli(cmd: list[str], allow_exit_codes: tuple[int, ...] = (0,)) -> Any:
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if proc.returncode in allow_exit_codes or (
        proc.stdout and proc.stdout.strip().startswith(("{", "["))
    ):
        try:
            payload = json.loads(proc.stdout)
            if isinstance(payload, (dict, list)):
                return payload
        except json.JSONDecodeError:
            pass
    if proc.returncode != 0:
        raise subprocess.CalledProcessError(
            proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr
        )
    return json.loads(proc.stdout)


def encode_ipc_frame(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    if len(body) > MAX_IPC_FRAME_BYTES:
        raise ValueError(f"IPC request exceeds max {MAX_IPC_FRAME_BYTES} bytes")
    return struct.pack("<I", len(body)) + body


def decode_ipc_frame(buf: bytes) -> dict[str, Any]:
    if len(buf) < 4:
        raise ValueError("truncated IPC frame header")
    length = struct.unpack("<I", buf[:4])[0]
    if length == 0 or length > MAX_IPC_FRAME_BYTES or len(buf) < 4 + length:
        raise ValueError(f"invalid IPC response length {length}")
    return json.loads(buf[4 : 4 + length].decode("utf-8"))


@dataclass(frozen=True)
class WardlineClient:
    wardline_bin: str = "wardline"
    pipe_name: str = DEFAULT_PIPE_NAME

    def doctor(self) -> dict[str, Any]:
        return _run_json_cli([self.wardline_bin, "doctor", "--json"])

    def policy_show(self, policy: str = "schemas/wardline.v1.toml") -> dict[str, Any]:
        return _run_json_cli([self.wardline_bin, "policy", "show", "--policy", policy, "--json"])

    def run_tool(
        self,
        executable: str,
        args: list[str] | None = None,
        policy: str = "schemas/wardline.v1.toml",
        isolation: str | None = None,
        approval_ticket: str | None = None,
    ) -> dict[str, Any]:
        cmd = [self.wardline_bin, "run", "--policy", policy, "--json"]
        if isolation:
            cmd.extend(["--isolation", isolation])
        if approval_ticket:
            cmd.extend(["--approval-ticket", approval_ticket])
        cmd.extend(["--", executable])
        if args:
            cmd.extend(args)
        return _run_json_cli(cmd, allow_exit_codes=(0, EXIT_APPROVAL_REQUIRED))

    def run_tool_checked(
        self,
        executable: str,
        args: list[str] | None = None,
        policy: str = "schemas/wardline.v1.toml",
        isolation: str | None = None,
        approval_ticket: str | None = None,
    ) -> dict[str, Any]:
        resp = self.run_tool(
            executable,
            args=args,
            policy=policy,
            isolation=isolation,
            approval_ticket=approval_ticket,
        )
        return _unwrap_checked_response(resp)

    def fetch(
        self,
        url: str,
        method: str = "get",
        grant: str | None = None,
        policy: str = "schemas/wardline.v1.toml",
    ) -> dict[str, Any]:
        cmd = [self.wardline_bin, "fetch", "--policy", policy, "--method", method, "--json"]
        if grant:
            cmd.extend(["--grant", grant])
        cmd.extend(["--", url])
        return _run_json_cli(cmd, allow_exit_codes=(0, EXIT_APPROVAL_REQUIRED))

    def check_net(
        self,
        url: str,
        method: str = "get",
        grant: str | None = None,
        policy: str = "schemas/wardline.v1.toml",
    ) -> dict[str, Any]:
        cmd = [self.wardline_bin, "check-net", "--policy", policy, "--method", method, "--json"]
        if grant:
            cmd.extend(["--grant", grant])
        cmd.extend(["--", url])
        return _run_json_cli(cmd)

    def health(self) -> dict[str, Any]:
        return _unwrap_checked_response(self.pipe_request({"op": "health"}))

    def learn(self) -> dict[str, Any]:
        return _unwrap_checked_response(self.pipe_request({"op": "capability_learn"}))

    def run_tool_ipc(
        self,
        executable: str,
        args: list[str] | None = None,
        working_dir: str | None = None,
        env_overrides: list[tuple[str, str]] | None = None,
        approval_ticket_id: str | None = None,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "op": "run_tool",
            "executable": executable,
            "args": list(args or []),
            "env_overrides": [[k, v] for k, v in (env_overrides or [])],
        }
        if working_dir is not None:
            req["working_dir"] = working_dir
        if approval_ticket_id is not None:
            req["approval_ticket_id"] = approval_ticket_id
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def http_fetch(
        self,
        method: str,
        url: str,
        headers: list[tuple[str, str]] | None = None,
        body: str | bytes | None = None,
        grant_id: str | None = None,
        timeout_ms: int | None = None,
        approval_ticket_id: str | None = None,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "op": "http_fetch",
            "method": method.strip().upper(),
            "url": url,
            "headers": [[k, v] for k, v in (headers or [])],
        }
        if body is not None:
            req["body_b64"] = _encode_b64(body)
        if grant_id is not None:
            req["grant_id"] = grant_id
        if timeout_ms is not None:
            req["timeout_ms"] = timeout_ms
        if approval_ticket_id is not None:
            req["approval_ticket_id"] = approval_ticket_id
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def policy_reload(self) -> dict[str, Any]:
        return _unwrap_checked_response(self.pipe_request({"op": "policy_reload"}))

    def console_snapshot(
        self,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {"op": "console_snapshot"}
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def approval_decide(
        self,
        ticket_id: str,
        approve: bool,
        approver: str | None = None,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "op": "approval_decide",
            "ticket_id": ticket_id,
            "approve": bool(approve),
        }
        if approver is not None:
            req["approver"] = approver
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def cert_revoke_list(
        self,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {"op": "cert_revoke_list"}
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def send_authenticated(
        self,
        inner_request: dict[str, Any],
        cert_proof: dict[str, Any],
    ) -> dict[str, Any]:
        if inner_request.get("op") == "authenticated":
            raise ValueError("nested Authenticated request wrapper is not allowed")
        req: dict[str, Any] = {
            "op": "authenticated",
            "request": inner_request,
            "cert_proof": cert_proof,
        }
        return _unwrap_checked_response(self.pipe_request(req))

    def subagent_spawn(
        self,
        label: str,
        parent_agent_id: str | None = None,
        max_actions: int | None = None,
        initial_phase: str | None = None,
        isolated_escrow: bool = False,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "op": "subagent_spawn",
            "label": label,
            "isolated_escrow": bool(isolated_escrow),
        }
        if parent_agent_id is not None:
            req["parent_agent_id"] = parent_agent_id
        if max_actions is not None:
            req["max_actions"] = max_actions
        if initial_phase is not None:
            req["initial_phase"] = initial_phase
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def subagent_list(
        self,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {"op": "subagent_list"}
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def subagent_revoke(
        self,
        agent_id: str,
        reason: str | None = None,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "op": "subagent_revoke",
            "agent_id": agent_id,
        }
        if reason is not None:
            req["reason"] = reason
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def send_scoped(
        self,
        agent_id: str,
        request: dict[str, Any],
    ) -> dict[str, Any]:
        if request.get("op") == "scoped":
            raise ValueError("nested Scoped request wrapper is not allowed")
        req: dict[str, Any] = {
            "op": "scoped",
            "agent_id": agent_id,
            "request": request,
        }
        return _unwrap_checked_response(self.pipe_request(req))

    def fs_read(
        self,
        path: str,
        max_bytes: int | None = None,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {"op": "broker_file_read", "path": path}
        if max_bytes is not None:
            req["max_bytes"] = max_bytes
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def fs_read_opaque(
        self,
        path: str,
        allowed_hosts: list[str] | None = None,
        allow_fs_write: bool = False,
        max_bytes: int | None = None,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "op": "broker_file_read",
            "path": path,
            "as_opaque_handle": True,
            "allowed_hosts": list(allowed_hosts or []),
            "allow_fs_write": allow_fs_write,
        }
        if max_bytes is not None:
            req["max_bytes"] = max_bytes
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def fs_write(
        self,
        path: str,
        content: str | bytes,
        append: bool = False,
        approval_ticket_id: str | None = None,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "op": "broker_file_write",
            "path": path,
            "content_b64": _encode_b64(content),
            "append": append,
        }
        if approval_ticket_id:
            req["approval_ticket_id"] = approval_ticket_id
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def provenance_status(self) -> dict[str, Any]:
        return _unwrap_checked_response(self.pipe_request({"op": "provenance_status"}))

    def session_advance_phase(self, target_phase: str) -> dict[str, Any]:
        return _unwrap_checked_response(
            self.pipe_request({"op": "session_advance_phase", "target_phase": target_phase})
        )

    def opaque_mint(
        self,
        content: str | bytes,
        allowed_hosts: list[str] | None = None,
        allow_fs_write: bool = False,
        ttl_secs: int | None = None,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "op": "opaque_mint",
            "content_b64": _encode_b64(content),
            "allowed_hosts": list(allowed_hosts or []),
            "allow_fs_write": allow_fs_write,
        }
        if ttl_secs is not None:
            req["ttl_secs"] = ttl_secs
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def opaque_inspect(self, handle: str) -> dict[str, Any]:
        return _unwrap_checked_response(
            self.pipe_request({"op": "opaque_inspect", "handle": handle})
        )

    def escrow_begin(
        self,
        label: str | None = None,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {"op": "escrow_begin"}
        if label is not None:
            req["label"] = label
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def escrow_status(self) -> dict[str, Any]:
        return _unwrap_checked_response(self.pipe_request({"op": "escrow_status"}))

    def escrow_commit(
        self,
        approval_ticket_id: str | None = None,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {"op": "escrow_commit"}
        if approval_ticket_id is not None:
            req["approval_ticket_id"] = approval_ticket_id
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def escrow_rollback(self) -> dict[str, Any]:
        return _unwrap_checked_response(self.pipe_request({"op": "escrow_rollback"}))

    def audit_stats(self, log_path: str = "wardline_audit.wlog") -> dict[str, Any]:
        return _run_json_cli([self.wardline_bin, "audit", "stats", "--log", log_path, "--json"])

    def audit_events(
        self,
        log_path: str = "wardline_audit.wlog",
        session_id: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        cmd = [self.wardline_bin, "audit", "events", "--log", log_path, "--json"]
        if session_id:
            cmd.extend(["--session-id", session_id])
        if limit is not None:
            cmd.extend(["--limit", str(limit)])
        return _run_json_cli(cmd)

    def approve_list(
        self,
        store: str | None = None,
        state_dir: str = ".wardline",
    ) -> Any:
        cmd = [self.wardline_bin, "approve", "list", "--state-dir", state_dir, "--json"]
        if store:
            cmd.extend(["--store", store])
        return _run_json_cli(cmd)

    def approve_ticket(
        self,
        ticket_id: str,
        store: str | None = None,
        state_dir: str = ".wardline",
    ) -> dict[str, Any]:
        cmd = [
            self.wardline_bin,
            "approve",
            "grant",
            "--state-dir",
            state_dir,
            "--ticket",
            ticket_id,
        ]
        if store:
            cmd.extend(["--store", store])
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if proc.stdout and proc.stdout.strip().startswith("{"):
            try:
                parsed = json.loads(proc.stdout)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
        if proc.returncode != 0:
            raise subprocess.CalledProcessError(
                proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr
            )
        return {"status": "ok", "output": proc.stdout.strip()}

    def panic(
        self,
        reason: str,
        log_path: str = "wardline_audit.wlog",
    ) -> dict[str, Any]:
        return _run_json_cli(
            [self.wardline_bin, "panic", "--log", log_path, "--reason", reason, "--json"]
        )

    def pipe_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        frame = encode_ipc_frame(payload)

        if os.name != "nt" and not self.pipe_name.startswith(r"\\"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.connect(self.pipe_name)
                sock.sendall(frame)
                hdr = _recv_exact_socket(sock, 4)
                resp_len = struct.unpack("<I", hdr)[0]
                if resp_len == 0 or resp_len > MAX_IPC_FRAME_BYTES:
                    raise ValueError(f"invalid IPC response length {resp_len}")
                resp_bytes = _recv_exact_socket(sock, resp_len)
                return json.loads(resp_bytes.decode("utf-8"))

        def _read_exact(pipe: Any, n: int) -> bytes:
            chunks = bytearray()
            while len(chunks) < n:
                chunk = pipe.read(n - len(chunks))
                if not chunk:
                    raise EOFError("short read on Wardline pipe frame")
                chunks.extend(chunk)
            return bytes(chunks)

        pipe_fh = None
        wait_named_pipe = None
        if os.name == "nt" and self.pipe_name.startswith(r"\\"):
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            kernel32.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
            kernel32.WaitNamedPipeW.restype = ctypes.c_int
            wait_named_pipe = kernel32.WaitNamedPipeW

        for attempt in range(PIPE_BUSY_MAX_RETRIES + 1):
            try:
                pipe_fh = open(self.pipe_name, "r+b", buffering=0)
                break
            except OSError as exc:
                # On Windows, UCRT maps Win32 ERROR_PIPE_BUSY (231) to errno.EINVAL (22)
                # with exc.winerror == None when opening a single-instance named pipe
                # during DisconnectNamedPipe -> ConnectNamedPipe turnaround.
                winerr = getattr(exc, "winerror", None)
                is_busy = (
                    winerr == ERROR_PIPE_BUSY
                    or exc.errno == errno.EBUSY
                    or (
                        os.name == "nt"
                        and self.pipe_name.startswith(r"\\")
                        and exc.errno == errno.EINVAL
                    )
                )
                if is_busy and attempt < PIPE_BUSY_MAX_RETRIES:
                    backoff_s = _pipe_busy_backoff_secs(attempt)
                    if wait_named_pipe is not None:
                        if not wait_named_pipe(self.pipe_name, int(backoff_s * 1000)):
                            time.sleep(backoff_s)
                    else:
                        time.sleep(backoff_s)
                    continue
                raise

        assert pipe_fh is not None
        with pipe_fh as pipe:
            view = memoryview(frame)
            written = 0
            while written < len(frame):
                n = pipe.write(view[written:])
                if not n:
                    raise OSError("short write on Wardline pipe frame")
                written += n
            raw_len = _read_exact(pipe, 4)
            resp_len = struct.unpack("<I", raw_len)[0]
            if resp_len == 0 or resp_len > MAX_IPC_FRAME_BYTES:
                raise ValueError(f"invalid IPC response length {resp_len}")
            resp_bytes = _read_exact(pipe, resp_len)
        return json.loads(resp_bytes.decode("utf-8"))


def _unwrap_checked_response(resp: dict[str, Any]) -> dict[str, Any]:
    status = resp.get("status")
    if status == "ok":
        return resp
    if status == "approval_required":
        raise ApprovalRequiredError(
            ticket_id=str(resp.get("ticket_id", "")),
            action_digest_hex=str(resp.get("action_digest_hex", "")),
            scope_key=str(resp.get("scope_key", "")),
            reason=str(resp.get("reason", "")),
        )
    if status == "denied":
        raise DeniedError(
            reason=str(resp.get("reason", "denied")),
            remediation=resp.get("remediation"),
        )
    if status == "error":
        raise WardlineError(f"{resp.get('code', 'error')}: {resp.get('message', '')}")
    return resp


def _recv_exact_socket(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        chunk = sock.recv(n - len(chunks))
        if not chunk:
            raise EOFError("short read on Wardline Unix socket frame")
        chunks.extend(chunk)
    return bytes(chunks)


from .adapters import WardlineToolWrapper  # noqa: E402

__all__ = [
    "ApprovalRequiredError",
    "DEFAULT_PIPE_NAME",
    "DeniedError",
    "EXIT_APPROVAL_REQUIRED",
    "MAX_IPC_FRAME_BYTES",
    "WardlineClient",
    "WardlineError",
    "WardlineToolWrapper",
    "decode_ipc_frame",
    "encode_ipc_frame",
]
