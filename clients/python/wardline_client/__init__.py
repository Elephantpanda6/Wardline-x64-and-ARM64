from __future__ import annotations

import base64
from collections.abc import Mapping
import errno
import json
import math
import os
import posixpath
import re
import socket
import stat
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any

_WIN_PIPE_PREFIX = "\\\\.\\pipe\\"
_WIN_PIPE_COMPONENT_RE = re.compile(r"[A-Za-z0-9._-]+", re.ASCII)
MAX_IPC_FRAME_BYTES = 16 * 1024 * 1024
_IPC_READ_CHUNK_BYTES = 65536
_MAX_IPC_JSON_DEPTH = 128
_JSON_DEPTH_TOKEN_RE = re.compile(r'\\.|["{\[\]}]')
DEFAULT_TIMEOUT_SECS = 30.0
ERROR_PIPE_BUSY = 231
PIPE_BUSY_MAX_RETRIES = 40
EXIT_RUNTIME_ERROR = 1
EXIT_DENIED = 2
EXIT_APPROVAL_REQUIRED = 3
_RUN_TOOL_DENIED_STATUSES = frozenset(
    {"PrismBlocked", "PeDisallowedArch", "NotSupportedArch", "PeInvalid"}
)


def default_pipe_name(
    *,
    platform_is_windows: bool | None = None,
    env: Mapping[str, str] | None = None,
    euid: int | None = None,
) -> str:
    """Return the platform-appropriate per-user default Wardline IPC endpoint."""
    is_win = (os.name == "nt") if platform_is_windows is None else platform_is_windows
    if is_win:
        return r"\\.\pipe\wardline_guard"
    env_map = os.environ if env is None else env
    xdg = env_map.get("XDG_RUNTIME_DIR", "").strip()
    if xdg and "\x00" not in xdg and posixpath.isabs(xdg):
        return posixpath.join(xdg, "wardline", "guard.sock")
    if euid is None:
        geteuid = getattr(os, "geteuid", None)
        if geteuid is None:
            raise RuntimeError("os.geteuid() is unavailable on this platform")
        uid = int(geteuid())
    else:
        uid = int(euid)
    return f"/tmp/wardline-{uid}/guard.sock"


DEFAULT_PIPE_NAME = default_pipe_name()


def validate_pipe_name(
    pipe_name: str,
    *,
    platform_is_windows: bool | None = None,
) -> str:
    """Validate an IPC endpoint before connecting/opening (prevents UNC leaks & file overwrite)."""
    if not isinstance(pipe_name, str):
        raise ValueError(f"pipe_name must be a str, got {type(pipe_name).__name__}")
    is_win = (os.name == "nt") if platform_is_windows is None else platform_is_windows
    if is_win:
        if "\x00" in pipe_name or not pipe_name.startswith(_WIN_PIPE_PREFIX):
            raise ValueError(
                f"invalid Windows named pipe {pipe_name!r}: must start with { _WIN_PIPE_PREFIX!r }"
            )
        suffix = pipe_name[len(_WIN_PIPE_PREFIX) :]
        if (
            not suffix
            or suffix == "."
            or ".." in suffix
            or _WIN_PIPE_COMPONENT_RE.fullmatch(suffix) is None
        ):
            raise ValueError(
                f"invalid Windows named pipe component in {pipe_name!r}: "
                "must be a single safe component matching ^[A-Za-z0-9._-]+$ without '..'"
            )
        return pipe_name

    if not pipe_name or not pipe_name.strip() or "\x00" in pipe_name:
        raise ValueError(f"invalid Unix socket path {pipe_name!r}")
    return pipe_name


def _validate_timeout_secs(timeout_secs: float) -> float:
    if (
        isinstance(timeout_secs, bool)
        or not isinstance(timeout_secs, (int, float))
        or not math.isfinite(timeout_secs)
        or timeout_secs <= 0
    ):
        raise ValueError(f"timeout_secs must be a positive finite number, got {timeout_secs!r}")
    return float(timeout_secs)


def _verify_unix_socket_path(path: str) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"refusing to connect to symlinked Unix socket: {path!r}")
    if not stat.S_ISSOCK(st.st_mode):
        raise PermissionError(f"refusing to connect to non-socket path: {path!r}")
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None:
        euid = geteuid()
        if st.st_uid != euid:
            raise PermissionError(
                f"refusing to connect to Unix socket owned by uid {st.st_uid} (expected {euid})"
            )
    if (st.st_mode & 0o077) != 0:
        raise PermissionError(
            f"refusing to connect to Unix socket with unsafe permissions "
            f"{oct(stat.S_IMODE(st.st_mode))}"
        )


def _verify_unix_peer_cred(sock: socket.socket) -> None:
    if sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"):
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        _pid, uid, _gid = struct.unpack("3i", creds)
        geteuid = getattr(os, "geteuid", None)
        if geteuid is not None:
            euid = geteuid()
            if uid != euid:
                raise PermissionError(
                    f"Unix socket peer UID mismatch: peer={uid}, expected={euid}"
                )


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


def _run_json_cli(
    cmd: list[str],
    allow_exit_codes: tuple[int, ...] = (0,),
    timeout_secs: float | None = DEFAULT_TIMEOUT_SECS,
) -> Any:
    if timeout_secs is not None:
        _validate_timeout_secs(timeout_secs)
    proc = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout_secs,
    )
    if proc.returncode not in allow_exit_codes:
        raise subprocess.CalledProcessError(
            proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr
        )
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        if proc.returncode != 0:
            raise subprocess.CalledProcessError(
                proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr
            ) from None
        raise


def _check_json_nesting_depth(text: str, max_depth: int = _MAX_IPC_JSON_DEPTH) -> None:
    if text.count("{") + text.count("[") <= max_depth:
        return
    depth = 0
    in_str = False
    for match in _JSON_DEPTH_TOKEN_RE.finditer(text):
        tok = match.group(0)
        if in_str:
            if tok == '"':
                in_str = False
        else:
            if tok == '"':
                in_str = True
            elif tok == "{" or tok == "[":
                depth += 1
                if depth > max_depth:
                    raise ValueError(
                        f"IPC JSON payload exceeded maximum nesting depth ({max_depth})"
                    )
            elif tok == "}" or tok == "]":
                if depth > 0:
                    depth -= 1


def _parse_ipc_json(raw_bytes: bytes) -> dict[str, Any]:
    text = raw_bytes.decode("utf-8")
    _check_json_nesting_depth(text)
    try:
        return json.loads(text)
    except RecursionError as exc:
        raise ValueError("IPC JSON payload exceeded maximum nesting depth") from exc


def encode_ipc_frame(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    if len(body) > MAX_IPC_FRAME_BYTES:
        raise ValueError(f"IPC request exceeds max {MAX_IPC_FRAME_BYTES} bytes")
    return struct.pack("<I", len(body)) + body


def decode_ipc_frame(buf: bytes) -> dict[str, Any]:
    if len(buf) < 4:
        raise ValueError("truncated IPC frame header")
    length = struct.unpack("<I", buf[:4])[0]
    if length == 0 or length > MAX_IPC_FRAME_BYTES:
        raise ValueError(f"invalid IPC response length {length}")
    expected_total = 4 + length
    if len(buf) < expected_total:
        raise ValueError(f"invalid IPC response length {length}")
    if len(buf) > expected_total:
        raise ValueError(
            f"IPC response frame has {len(buf) - expected_total} trailing bytes after declared length {length}"
        )
    return _parse_ipc_json(buf[4:expected_total])


@dataclass(frozen=True)
class WardlineClient:
    wardline_bin: str = "wardline"
    pipe_name: str = field(default_factory=default_pipe_name)
    timeout_secs: float = DEFAULT_TIMEOUT_SECS

    def __post_init__(self) -> None:
        _validate_timeout_secs(self.timeout_secs)

    def doctor(self) -> dict[str, Any]:
        return _run_json_cli(
            [self.wardline_bin, "doctor", "--json"],
            timeout_secs=self.timeout_secs,
        )

    def policy_show(self, policy: str = "schemas/wardline.v1.toml") -> dict[str, Any]:
        return _run_json_cli(
            [self.wardline_bin, "policy", "show", "--policy", policy, "--json"],
            timeout_secs=self.timeout_secs,
        )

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
        return _run_json_cli(cmd, allow_exit_codes=(0,), timeout_secs=self.timeout_secs)

    def run_tool_checked(
        self,
        executable: str,
        args: list[str] | None = None,
        policy: str = "schemas/wardline.v1.toml",
        isolation: str | None = None,
        approval_ticket: str | None = None,
    ) -> dict[str, Any]:
        try:
            resp = self.run_tool(
                executable,
                args=args,
                policy=policy,
                isolation=isolation,
                approval_ticket=approval_ticket,
            )
        except subprocess.CalledProcessError as exc:
            if (
                exc.returncode
                in (EXIT_RUNTIME_ERROR, EXIT_DENIED, EXIT_APPROVAL_REQUIRED, 124, 137)
                and exc.output
            ):
                try:
                    parsed = json.loads(exc.output)
                except json.JSONDecodeError:
                    raise exc from None
                if isinstance(parsed, dict):
                    _unwrap_run_tool_response(parsed)
            raise
        return _unwrap_run_tool_response(resp)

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
        return _run_json_cli(cmd, allow_exit_codes=(0,), timeout_secs=self.timeout_secs)

    def fetch_checked(
        self,
        url: str,
        method: str = "get",
        grant: str | None = None,
        policy: str = "schemas/wardline.v1.toml",
    ) -> dict[str, Any]:
        try:
            resp = self.fetch(url, method=method, grant=grant, policy=policy)
        except subprocess.CalledProcessError as exc:
            if (
                exc.returncode in (EXIT_RUNTIME_ERROR, EXIT_DENIED, EXIT_APPROVAL_REQUIRED)
                and exc.output
            ):
                try:
                    parsed = json.loads(exc.output)
                except json.JSONDecodeError:
                    raise exc from None
                if isinstance(parsed, dict) and parsed.get("status") in (
                    "denied",
                    "approval_required",
                    "error",
                ):
                    _unwrap_checked_response(parsed)
            raise
        return _unwrap_fetch_response(resp)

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
        return _run_json_cli(cmd, timeout_secs=self.timeout_secs)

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

    def policy_reload(
        self,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {"op": "policy_reload"}
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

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

    def session_advance_phase(
        self,
        target_phase: str,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "op": "session_advance_phase",
            "target_phase": target_phase,
        }
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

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

    def escrow_rollback(
        self,
        cert_chain: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {"op": "escrow_rollback"}
        if cert_chain is not None:
            req["cert_chain"] = cert_chain
        return _unwrap_checked_response(self.pipe_request(req))

    def audit_stats(self, log_path: str = "wardline_audit.wlog") -> dict[str, Any]:
        return _run_json_cli(
            [self.wardline_bin, "audit", "stats", "--log", log_path, "--json"],
            timeout_secs=self.timeout_secs,
        )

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
        return _run_json_cli(cmd, timeout_secs=self.timeout_secs)

    def approve_list(
        self,
        store: str | None = None,
        state_dir: str = ".wardline",
    ) -> Any:
        cmd = [self.wardline_bin, "approve", "list", "--state-dir", state_dir, "--json"]
        if store:
            cmd.extend(["--store", store])
        return _run_json_cli(cmd, timeout_secs=self.timeout_secs)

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
        proc = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=self.timeout_secs,
        )
        if proc.returncode != 0:
            raise subprocess.CalledProcessError(
                proc.returncode, cmd, output=proc.stdout, stderr=proc.stderr
            )
        if proc.stdout and proc.stdout.strip().startswith("{"):
            try:
                parsed = json.loads(proc.stdout)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass
        return {"status": "ok", "output": proc.stdout.strip()}

    def panic(
        self,
        reason: str,
        log_path: str = "wardline_audit.wlog",
    ) -> dict[str, Any]:
        return _run_json_cli(
            [self.wardline_bin, "panic", "--log", log_path, "--reason", reason, "--json"],
            timeout_secs=self.timeout_secs,
        )

    def pipe_request(
        self,
        payload: dict[str, Any],
        timeout_secs: float | None = None,
    ) -> dict[str, Any]:
        effective_timeout = _validate_timeout_secs(
            self.timeout_secs if timeout_secs is None else timeout_secs
        )
        validate_pipe_name(self.pipe_name)
        frame = encode_ipc_frame(payload)

        if os.name != "nt":
            deadline = time.monotonic() + effective_timeout
            _verify_unix_socket_path(self.pipe_name)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(effective_timeout)
                sock.connect(self.pipe_name)
                _verify_unix_peer_cred(sock)
                sock.sendall(frame)
                hdr = _recv_exact_socket(sock, 4, deadline=deadline)
                resp_len = struct.unpack("<I", hdr)[0]
                if resp_len == 0 or resp_len > MAX_IPC_FRAME_BYTES:
                    raise ValueError(f"invalid IPC response length {resp_len}")
                resp_bytes = _recv_exact_socket(sock, resp_len, deadline=deadline)
                return _parse_ipc_json(resp_bytes)

        pipe_fh = None
        wait_named_pipe = None
        if os.name == "nt":
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            kernel32.WaitNamedPipeW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
            kernel32.WaitNamedPipeW.restype = ctypes.c_int
            wait_named_pipe = kernel32.WaitNamedPipeW

        deadline = time.monotonic() + effective_timeout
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
                    or (os.name == "nt" and exc.errno == errno.EINVAL)
                )
                if is_busy and attempt < PIPE_BUSY_MAX_RETRIES:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(
                            f"timed out waiting for Wardline named pipe {self.pipe_name!r}"
                        ) from exc
                    backoff_s = min(_pipe_busy_backoff_secs(attempt), remaining)
                    if wait_named_pipe is not None:
                        wait_ms = max(1, int(backoff_s * 1000))
                        if not wait_named_pipe(self.pipe_name, wait_ms):
                            sleep_s = min(backoff_s, max(0.0, deadline - time.monotonic()))
                            if sleep_s > 0:
                                time.sleep(sleep_s)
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
        return _parse_ipc_json(resp_bytes)


def _unwrap_checked_response(resp: Any) -> dict[str, Any]:
    if not isinstance(resp, dict):
        raise WardlineError(f"invalid Wardline response type: {type(resp).__name__}")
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
    raise WardlineError(f"unexpected or missing Wardline response status: {status!r}")


def _check_run_tool_payload(payload: dict[str, Any]) -> None:
    engine_status = payload.get("status")
    detail = str(payload.get("detail") or "").strip()
    suffix = f": {detail}" if detail else ""
    if engine_status in _RUN_TOOL_DENIED_STATUSES or bool(payload.get("emulation_detected")):
        raise DeniedError(
            f"sandbox blocked execution ({engine_status}){suffix}",
        )
    if engine_status == "TimeoutKilled" or bool(payload.get("timed_out")):
        raise WardlineError(f"sandbox timed out execution ({engine_status}){suffix}")
    if engine_status == "MemoryLimit" or bool(payload.get("oom_killed")):
        raise WardlineError(
            f"sandbox killed execution due to memory limit ({engine_status}){suffix}"
        )
    if engine_status != "Ok":
        raise WardlineError(
            f"sandbox execution failed with status {engine_status!r}{suffix}"
        )


def _unwrap_run_tool_response(resp: Any) -> dict[str, Any]:
    if not isinstance(resp, dict):
        raise WardlineError(f"invalid run_tool response type: {type(resp).__name__}")
    status = resp.get("status")
    if status in ("approval_required", "denied", "error"):
        return _unwrap_checked_response(resp)
    if status == "ok":
        inner = resp.get("payload")
        if isinstance(inner, dict) and any(
            k in inner for k in ("status", "timed_out", "oom_killed", "emulation_detected")
        ):
            _check_run_tool_payload(inner)
        return resp
    _check_run_tool_payload(resp)
    return resp


def _unwrap_fetch_response(resp: Any) -> dict[str, Any]:
    if not isinstance(resp, dict):
        raise WardlineError(f"invalid fetch response type: {type(resp).__name__}")
    if "status" in resp:
        return _unwrap_checked_response(resp)
    status_code = resp.get("status_code")
    bytes_received = resp.get("bytes_received")
    if (
        isinstance(status_code, int)
        and not isinstance(status_code, bool)
        and isinstance(bytes_received, int)
        and not isinstance(bytes_received, bool)
    ):
        return resp
    return _unwrap_checked_response(resp)


def _read_exact(pipe: Any, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        want = min(_IPC_READ_CHUNK_BYTES, n - len(chunks))
        chunk = pipe.read(want)
        if not chunk:
            raise EOFError("short read on Wardline pipe frame")
        chunks.extend(chunk)
    return bytes(chunks)


def _recv_exact_socket(
    sock: socket.socket, n: int, deadline: float | None = None
) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("timed out reading Wardline Unix socket frame")
            sock.settimeout(remaining)
        want = min(_IPC_READ_CHUNK_BYTES, n - len(chunks))
        chunk = sock.recv(want)
        if not chunk:
            raise EOFError("short read on Wardline Unix socket frame")
        chunks.extend(chunk)
    return bytes(chunks)


from .adapters import WardlineToolWrapper  # noqa: E402

__all__ = [
    "ApprovalRequiredError",
    "DEFAULT_PIPE_NAME",
    "DEFAULT_TIMEOUT_SECS",
    "DeniedError",
    "EXIT_APPROVAL_REQUIRED",
    "EXIT_DENIED",
    "EXIT_RUNTIME_ERROR",
    "MAX_IPC_FRAME_BYTES",
    "WardlineClient",
    "WardlineError",
    "WardlineToolWrapper",
    "decode_ipc_frame",
    "default_pipe_name",
    "encode_ipc_frame",
    "validate_pipe_name",
]
