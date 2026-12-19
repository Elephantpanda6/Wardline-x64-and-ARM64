"""Zero-dependency agent framework adapters for Wardline.

Provides :class:`WardlineToolWrapper` for wrapping executable invocations,
egress fetches, and arbitrary Python callables so they can be passed directly
to LangChain, OpenAI Agents SDK, Anthropic tool registries, or custom agent
loops with automatic fail-closed enforcement on ``denied`` and
``approval_required`` responses.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass
from typing import Any, Callable, TypeVar

from . import (
    ApprovalRequiredError,
    DeniedError,
    WardlineClient,
    _unwrap_checked_response,
)

T = TypeVar("T")


@dataclass(frozen=True)
class WardlineToolWrapper:
    """Zero-dependency fail-closed tool wrapper for Python AI agent frameworks."""

    client: WardlineClient
    default_working_dir: str | None = None
    default_cert_chain: dict[str, Any] | None = None
    on_approval_required: Callable[[ApprovalRequiredError], str | None] | None = None

    def _enforce_call(
        self,
        invoke: Callable[[str | None], T],
        initial_ticket_id: str | None = None,
    ) -> T:
        try:
            return invoke(initial_ticket_id)
        except DeniedError:
            raise
        except ApprovalRequiredError as exc:
            if initial_ticket_id is None and self.on_approval_required is not None:
                approved_ticket = self.on_approval_required(exc)
                if isinstance(approved_ticket, str) and approved_ticket.strip():
                    return invoke(approved_ticket.strip())
            raise

    def wrap_exec(
        self,
        executable: str,
        default_args: list[str] | None = None,
        *,
        working_dir: str | None = None,
        env_overrides: list[tuple[str, str]] | None = None,
        cert_chain: dict[str, Any] | None = None,
        name: str | None = None,
        description: str | None = None,
    ) -> Callable[..., dict[str, Any]]:
        """Wrap a fixed executable as a fail-closed agent tool backed by ``run_tool_ipc``."""
        tool_name = name or f"wardline_exec_{executable}"
        tool_desc = description or f"Run '{executable}' inside Wardline kernel containment."
        base_args = list(default_args or [])
        effective_wd = working_dir if working_dir is not None else self.default_working_dir
        effective_cert = cert_chain if cert_chain is not None else self.default_cert_chain

        def guarded_exec(
            *extra_args: str,
            args: list[str] | None = None,
            approval_ticket_id: str | None = None,
        ) -> dict[str, Any]:
            combined_args = list(base_args)
            if args is not None:
                combined_args.extend(args)
            else:
                combined_args.extend(extra_args)

            return self._enforce_call(
                lambda ticket: self.client.run_tool_ipc(
                    executable,
                    args=combined_args,
                    working_dir=effective_wd,
                    env_overrides=env_overrides,
                    approval_ticket_id=ticket,
                    cert_chain=effective_cert,
                ),
                initial_ticket_id=approval_ticket_id,
            )

        guarded_exec.__name__ = tool_name
        guarded_exec.__doc__ = tool_desc
        guarded_exec.name = tool_name  # type: ignore[attr-defined]
        guarded_exec.description = tool_desc  # type: ignore[attr-defined]
        guarded_exec.wardline_guarded = True  # type: ignore[attr-defined]
        return guarded_exec

    def wrap_fetch(
        self,
        method: str,
        url: str,
        *,
        headers: list[tuple[str, str]] | None = None,
        grant_id: str | None = None,
        timeout_ms: int | None = None,
        cert_chain: dict[str, Any] | None = None,
        name: str | None = None,
        description: str | None = None,
    ) -> Callable[..., dict[str, Any]]:
        """Wrap a destination-pinned HTTP request as a fail-closed agent tool."""
        normalized_method = method.strip().upper()
        tool_name = name or f"wardline_fetch_{normalized_method.lower()}"
        tool_desc = (
            description
            or f"Perform a Wardline-brokered {normalized_method} request to {url}."
        )
        base_headers = list(headers or [])
        effective_cert = cert_chain if cert_chain is not None else self.default_cert_chain

        def guarded_fetch(
            body: str | bytes | None = None,
            *,
            headers: list[tuple[str, str]] | None = None,
            approval_ticket_id: str | None = None,
        ) -> dict[str, Any]:
            merged_headers = list(base_headers)
            if headers:
                merged_headers.extend(headers)

            return self._enforce_call(
                lambda ticket: self.client.http_fetch(
                    normalized_method,
                    url,
                    headers=merged_headers,
                    body=body,
                    grant_id=grant_id,
                    timeout_ms=timeout_ms,
                    approval_ticket_id=ticket,
                    cert_chain=effective_cert,
                ),
                initial_ticket_id=approval_ticket_id,
            )

        guarded_fetch.__name__ = tool_name
        guarded_fetch.__doc__ = tool_desc
        guarded_fetch.name = tool_name  # type: ignore[attr-defined]
        guarded_fetch.description = tool_desc  # type: ignore[attr-defined]
        guarded_fetch.wardline_guarded = True  # type: ignore[attr-defined]
        return guarded_fetch

    def wrap_callable(
        self,
        name: str,
        fn: Callable[..., T],
        *,
        preflight: Callable[[WardlineClient, tuple[Any, ...], dict[str, Any], str | None], Any]
        | None = None,
        description: str | None = None,
        cert_chain: dict[str, Any] | None = None,
        check_guard_state: bool = True,
    ) -> Callable[..., T]:
        """Wrap an arbitrary Python callable with fail-closed Wardline preflight enforcement."""
        effective_cert = cert_chain if cert_chain is not None else self.default_cert_chain
        tool_desc = description or fn.__doc__ or f"Wardline-guarded tool '{name}'."

        @functools.wraps(fn)
        def guarded_callable(*args: Any, **kwargs: Any) -> T:
            def _run_preflight(ticket: str | None) -> None:
                if preflight is not None:
                    res = preflight(self.client, args, kwargs, ticket)
                    if isinstance(res, dict) and "status" in res:
                        _unwrap_checked_response(res)
                elif check_guard_state:
                    snap = self.client.console_snapshot(cert_chain=effective_cert)
                    payload = snap.get("payload") if isinstance(snap, dict) else None
                    if not isinstance(payload, dict) or payload.get("panic_frozen") is not False:
                        if isinstance(payload, dict) and payload.get("panic_frozen") is True:
                            raise DeniedError(
                                f"guard panic_frozen: tool '{name}' blocked",
                                remediation="Resolve panic freeze before resuming agent tool execution.",
                            )
                        raise DeniedError(
                            f"guard snapshot invalid or missing explicit panic_frozen=false: tool '{name}' blocked",
                            remediation="Verify guard daemon console_snapshot response before resuming execution.",
                        )
                    if "behavioral_status" in payload and payload["behavioral_status"] is not None:
                        behavioral_status = payload["behavioral_status"]
                        if (
                            not isinstance(behavioral_status, dict)
                            or behavioral_status.get("tripped") is not False
                        ):
                            raise DeniedError(
                                f"behavioral guard lockdown/tripped: tool '{name}' blocked",
                                remediation="Resolve behavioral anomaly lockdown before resuming agent tool execution.",
                            )

            self._enforce_call(_run_preflight)
            return fn(*args, **kwargs)

        guarded_callable.__name__ = name
        guarded_callable.__doc__ = tool_desc
        guarded_callable.name = name  # type: ignore[attr-defined]
        guarded_callable.description = tool_desc  # type: ignore[attr-defined]
        guarded_callable.wardline_guarded = True  # type: ignore[attr-defined]
        return guarded_callable


__all__ = ["WardlineToolWrapper"]
