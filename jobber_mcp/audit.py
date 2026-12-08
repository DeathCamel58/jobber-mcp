"""Audit trail: one record per MCP tool call, attributed to the Jobber user behind it.

Each call is written to the ``audit_log`` table (queryable, see the README) and
to the ``jobber_mcp.audit`` logger (so it also lands in the journal). Auditing
is strictly best-effort: a failure to record never affects the tool call.
"""

import functools
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token

from jobber_mcp.token_store import TokenStore

audit_logger = logging.getLogger("jobber_mcp.audit")
logger = logging.getLogger(__name__)

MAX_ARGS_CHARS = 1000
MAX_ERROR_CHARS = 300


def classify(tool: str, kwargs: dict, write: bool) -> str:
    """Return ``"write"`` or ``"read"`` for a call.

    The create tools are always writes. For ``execute_graphql`` it depends on the
    document: anything that is not a plain query (or that we cannot parse) counts
    as a write, so the log errs on the side of flagging it.
    """
    if write:
        return "write"
    if tool == "execute_graphql":
        query = kwargs.get("query")
        if not isinstance(query, str):
            return "write"
        stripped = re.sub(r"(?:^|\n)\s*#[^\n]*", "", query).lstrip()
        if stripped.startswith("{") or re.match(r"query\b", stripped, re.IGNORECASE):
            # A document may still define a mutation after the first operation.
            return "write" if re.search(r"\bmutation\b", stripped, re.IGNORECASE) else "read"
        return "write"
    return "read"


def summarize_result(result: Any) -> tuple[str, str | None]:
    """Reduce a tool result to ``(outcome, error message)``.

    Outcomes: ``ok``; ``error`` (GraphQL/transport errors, including a Jobber
    session that needs reconnecting); ``user_errors`` (a mutation Jobber refused
    with validation messages).
    """
    if not isinstance(result, dict):
        return "ok", None
    errors = result.get("errors")
    if errors:
        first = errors[0] if isinstance(errors, list) else errors
        message = first.get("message") if isinstance(first, dict) else str(first)
        return "error", _clip(message, MAX_ERROR_CHARS)
    data = result.get("data")
    if isinstance(data, dict):
        for value in data.values():
            if isinstance(value, dict) and value.get("userErrors"):
                messages = "; ".join(
                    str(e.get("message", e)) if isinstance(e, dict) else str(e)
                    for e in value["userErrors"]
                )
                return "user_errors", _clip(messages, MAX_ERROR_CHARS)
    return "ok", None


def _clip(text: Any, limit: int) -> str | None:
    if text is None:
        return None
    text = str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


class Auditor:
    def __init__(self, store: TokenStore) -> None:
        self.store = store

    def wrap(
        self, fn: Callable[..., Awaitable[Any]], *, write: bool = False
    ) -> Callable[..., Awaitable[Any]]:
        """Wrap an async tool so every call is recorded. Keeps the tool's signature."""
        tool = fn.__name__

        @functools.wraps(fn)
        async def audited(*args: Any, **kwargs: Any) -> Any:
            # Resolve the caller first: if the call finds the Jobber session dead it
            # revokes this connection, and we still want that event attributed.
            identity = await self._identity()
            started = time.monotonic()
            outcome, error = "exception", None
            try:
                result = await fn(*args, **kwargs)
                outcome, error = summarize_result(result)
                return result
            except BaseException as exc:
                error = _clip(f"{type(exc).__name__}: {exc}", MAX_ERROR_CHARS)
                raise
            finally:
                # No await may escape from here: it would replace the tool's result/exception.
                await self._record(
                    identity=identity,
                    tool=tool,
                    kind=classify(tool, kwargs, write),
                    kwargs=kwargs,
                    outcome=outcome,
                    error=error,
                    duration_ms=int((time.monotonic() - started) * 1000),
                )

        return audited

    async def _identity(self) -> dict:
        unknown = {"grant_id": None, "user_id": None, "user_name": None, "account_id": None}
        try:
            mcp_token = get_access_token()
            if mcp_token:
                return await self.store.get_caller_identity(mcp_token.token)
        except Exception:
            logger.exception("Failed to resolve caller identity for audit")
        return unknown

    async def _record(
        self,
        *,
        identity: dict,
        tool: str,
        kind: str,
        kwargs: dict,
        outcome: str,
        error: str | None,
        duration_ms: int,
    ) -> None:
        try:
            connection = identity["grant_id"][:8] if identity["grant_id"] else None
            args_json = _clip(json.dumps(kwargs, default=str, ensure_ascii=False), MAX_ARGS_CHARS) or ""

            audit_logger.info(
                "tool=%s kind=%s outcome=%s user=%r user_id=%s account=%s connection=%s ms=%d args=%s%s",
                tool,
                kind,
                outcome,
                identity["user_name"],
                identity["user_id"],
                identity["account_id"],
                connection,
                duration_ms,
                args_json,
                f" error={error!r}" if error else "",
            )
            await self.store.record_audit(
                connection=connection,
                user_id=identity["user_id"],
                user_name=identity["user_name"],
                account_id=identity["account_id"],
                tool=tool,
                kind=kind,
                outcome=outcome,
                error=error,
                duration_ms=duration_ms,
                args_json=args_json,
            )
        except Exception:
            logger.exception("Failed to record audit entry for tool %s", tool)
