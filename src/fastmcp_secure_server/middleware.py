"""Middleware stack: audit logging, generic errors, per-subject rate limit, response limit.

``build_middleware`` returns, **in this order** (first = outermost):

1. ``AuditLoggingMiddleware`` — one JSON log line per MCP *request*: ``method``, ``tool`` (for
   ``tools/call``), ``subject`` (verified token subject, truncated to 64 chars; ``anon`` without a
   token), ``outcome`` (``ok``/``error``), ``duration_ms``, and ``arg_bytes``/``result_bytes``.
   Arguments and results are **never** logged, only their serialized sizes. Failed requests add
   ``error_type`` and, for JSON-RPC errors, ``error_code`` (ADR 0004/0006 want scope denials and
   rate-limit hits visible in the audit log because HTTP status never shows them). It sits
   outside the error middleware so it records the error code the client actually received.
2. ``SanitizedErrorMiddleware`` — FastMCP's ``ErrorHandlingMiddleware`` with *generic*
   client-facing messages (``Invalid params``, ``Internal error`` ...) instead of
   ``f"...: {error}"``; the details (never request arguments) go to the log only.
   ``MCPError`` (deliberate protocol errors such as the rate limit) and ``ToolError`` (deliberate
   tool messages, e.g. "note quota exceeded"; wrapped unexpected exceptions are masked by the
   server's ``mask_error_details=True``, which Task 8 must set) pass through unchanged.
3. ``SubjectRateLimitingMiddleware`` — FastMCP's token-bucket ``RateLimitingMiddleware`` with a
   custom ``get_client_id``: bucket key ``sub:<verified subject>`` from ``get_access_token()``;
   shared fallback bucket ``anon`` when there is no token (stdio, or any path without one; over
   HTTP unauthenticated requests are rejected with 401 before reaching the limiter). ADR 0006.
4. ``ResponseLimitingMiddleware`` — caps serialized tool responses at ``max_response_bytes``.

Observed limit-hit behaviour (spike notes §5, ADR 0006 §4)
---------------------------------------------------------
* **Rate limit:** HTTP **200** with JSON-RPC error **-32000** ``Rate limit exceeded for client:
  <key>`` — *not* HTTP 429 and without ``Retry-After``. Monitor the audit log
  (``outcome=error``, ``error_code=-32000``) or inspect JSON-RPC bodies. Limits are per process
  and per instance; the in-memory token bucket resets on restart.
* **Response limit:** the library *truncates* rather than errors. An oversize tool result is
  replaced by a single text block cut to fit ``max_response_bytes`` plus the suffix
  ``[Response truncated due to size limit]``; ``structuredContent`` is dropped. The middleware also
  hides tool ``outputSchema`` in ``tools/list`` (the output shape may change when truncated).
  Truncation is logged by FastMCP at WARNING with the tool name and sizes only.

Order note: ADR 0006 §5 lists the error middleware outermost, then logging. This module follows
the Task 7 brief (audit outermost, then errors) so the audit line carries the final JSON-RPC
error code; both layers see every request, so protections are the same.

This module takes plain keyword arguments and does **not** depend on ``config.py``; ``server.py``
(Task 8) wires the configured values in.
"""

from __future__ import annotations

import logging
import math
import time
from typing import Any

import pydantic_core
from fastmcp.exceptions import NotFoundError, ToolError
from fastmcp.exceptions import ValidationError as FastMCPValidationError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.server.middleware.error_handling import ErrorHandlingMiddleware
from fastmcp.server.middleware.rate_limiting import RateLimitingMiddleware
from fastmcp.server.middleware.response_limiting import ResponseLimitingMiddleware
from mcp import MCPError

__all__ = [
    "AuditLoggingMiddleware",
    "SanitizedErrorMiddleware",
    "SubjectRateLimitingMiddleware",
    "build_middleware",
    "subject_client_id",
]

ANON_BUCKET = "anon"
SUBJECT_KEY_PREFIX = "sub:"
AUDIT_FIELD_MAX = 64
ERROR_DETAIL_MAX = 300

audit_logger = logging.getLogger("fastmcp_secure_server.audit")
error_logger = logging.getLogger("fastmcp_secure_server.errors")


def _clip(value: Any, limit: int = AUDIT_FIELD_MAX) -> str:
    return str(value)[:limit]


def _verified_subject() -> str | None:
    """The verified token subject, or ``None`` (stdio / no token / token without a subject)."""
    token = get_access_token()
    if token is None:
        return None
    subject = token.subject
    return subject if isinstance(subject, str) and subject else None


def subject_client_id(_context: MiddlewareContext[Any]) -> str:
    """Rate-limit bucket key: ``sub:<subject>`` or the shared ``anon`` fallback (ADR 0006)."""
    subject = _verified_subject()
    return f"{SUBJECT_KEY_PREFIX}{subject}" if subject is not None else ANON_BUCKET


def _json_size(value: Any) -> int | None:
    try:
        return len(pydantic_core.to_json(value, fallback=str))
    except Exception:
        return None


# --- 1. audit logging --------------------------------------------------------------------------


class AuditLoggingMiddleware(Middleware):
    """One structured, payload-free log line per MCP request."""

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self.logger = logger or audit_logger

    async def on_request(
        self, context: MiddlewareContext[Any], call_next: CallNext[Any, Any]
    ) -> Any:
        method = context.method or "unknown"
        fields: dict[str, Any] = {
            "event": "mcp_request",
            "method": _clip(method),
            "subject": _clip(_verified_subject() or ANON_BUCKET),
        }
        if method == "tools/call":
            fields["tool"] = _clip(getattr(context.message, "name", None))
            arguments = getattr(context.message, "arguments", None)
            fields["arg_bytes"] = _json_size(arguments) if arguments else 0

        start = time.perf_counter()
        try:
            result = await call_next(context)
        except Exception as exc:
            fields["outcome"] = "error"
            fields["error_type"] = type(exc).__name__
            code = getattr(exc, "code", None)
            if isinstance(code, int) and not isinstance(code, bool):
                fields["error_code"] = code
            fields["duration_ms"] = round((time.perf_counter() - start) * 1000, 3)
            self.logger.warning("mcp request failed", extra=fields)
            raise

        fields["outcome"] = "ok"
        fields["duration_ms"] = round((time.perf_counter() - start) * 1000, 3)
        size = _json_size(result)
        if size is not None:
            fields["result_bytes"] = size
        self.logger.info("mcp request", extra=fields)
        return result


# --- 2. generic errors -------------------------------------------------------------------------


def _error_detail(error: BaseException) -> str:
    """Log-safe description of ``error``: validation failures list field+type, never the input."""
    cause = error.__cause__ or error
    errors = getattr(cause, "errors", None)
    if callable(errors):
        try:
            items = errors(include_input=False, include_url=False, include_context=False)
            return "validation: " + "; ".join(
                f"{'.'.join(str(p) for p in item.get('loc', ()))}:{item.get('type')}"
                for item in items
            )
        except Exception:
            return "validation failed"
    if isinstance(error, FastMCPValidationError):
        return "validation failed"
    return str(error)[:ERROR_DETAIL_MAX]


class SanitizedErrorMiddleware(ErrorHandlingMiddleware):
    """``ErrorHandlingMiddleware`` that never echoes exception text to the client."""

    def __init__(self, logger: logging.Logger | None = None) -> None:
        super().__init__(
            logger=logger or error_logger, include_traceback=False, transform_errors=True
        )

    def _log_error(self, error: Exception, context: MiddlewareContext[Any]) -> None:
        error_type = type(error).__name__
        method = context.method or "unknown"
        key = f"{error_type}:{method}"
        if key in self.error_counts or len(self.error_counts) < 999:
            self.error_counts[key] = self.error_counts.get(key, 0) + 1
        else:  # keep the stats map bounded: method names are client-controlled
            self.error_counts["<other>"] = self.error_counts.get("<other>", 0) + 1

        level = logging.WARNING if isinstance(error, MCPError | ToolError) else logging.ERROR
        self.logger.log(
            level,
            "request error",
            extra={
                "event": "mcp_error",
                "method": _clip(method),
                "error_type": error_type,
                "detail": _error_detail(error),
            },
        )

    def _transform_error(self, error: Exception, context: MiddlewareContext[Any]) -> Exception:
        if isinstance(error, MCPError | ToolError) or not self.transform_errors:
            return error  # deliberate, already client-safe (see module docstring)

        kind = type(error.__cause__) if error.__cause__ else type(error)
        method = context.method or ""
        if issubclass(kind, ValueError | TypeError | FastMCPValidationError):
            return MCPError(code=-32602, message="Invalid params")
        if issubclass(kind, FileNotFoundError | KeyError | NotFoundError):
            if method.startswith("resources/"):
                return MCPError(code=-32002, message="Resource not found")
            message = "Not found: Unknown tool" if method == "tools/call" else "Not found"
            return MCPError(code=-32001, message=message)
        if issubclass(kind, PermissionError):
            return MCPError(code=-32000, message="Permission denied")
        if issubclass(kind, TimeoutError):
            return MCPError(code=-32000, message="Request timeout")
        return MCPError(code=-32603, message="Internal error")


# --- 3. per-subject rate limit -----------------------------------------------------------------


class SubjectRateLimitingMiddleware(RateLimitingMiddleware):
    """Token-bucket limiter keyed by verified subject (``anon`` shared fallback)."""

    def __init__(self, *, requests_per_second: float, burst: int) -> None:
        super().__init__(
            max_requests_per_second=requests_per_second,
            burst_capacity=burst,
            get_client_id=subject_client_id,
            global_limit=False,
        )


# --- factory -----------------------------------------------------------------------------------


def _check_number(name: str, value: Any) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int | float)
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a finite number > 0, got {value!r}")


def _check_int(name: str, value: Any, minimum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {value!r}")


def build_middleware(
    *,
    rate_limit_per_second: float,
    rate_limit_burst: int,
    max_response_bytes: int = 262144,
) -> list[Middleware]:
    """Build the ordered middleware list (outermost first); ``ValueError`` on bad limits."""
    _check_number("rate_limit_per_second", rate_limit_per_second)
    _check_int("rate_limit_burst", rate_limit_burst, 1)
    _check_int("max_response_bytes", max_response_bytes, 1)
    return [
        AuditLoggingMiddleware(),
        SanitizedErrorMiddleware(),
        SubjectRateLimitingMiddleware(
            requests_per_second=float(rate_limit_per_second), burst=rate_limit_burst
        ),
        ResponseLimitingMiddleware(max_size=max_response_bytes),
    ]
