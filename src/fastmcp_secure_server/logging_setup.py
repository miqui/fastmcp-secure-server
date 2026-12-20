"""Redacted, stderr-only, JSON-lines logging (threat model T11/T12/T13, ADR 0005 §5).

Why this exists
---------------
* **stdout is the stdio protocol channel.** Any stray byte there corrupts JSON-RPC, so every
  handler installed here writes to ``sys.stderr`` (or an explicit stream that is *not* stdout;
  ``configure_logging`` refuses stdout).
* **Logs must never contain credentials.** A filter on the handler scrubs ``Authorization``
  header values, ``Bearer <token>`` strings, JWT-shaped strings, PEM private-key blocks and
  ``password|secret|token|api_key = value`` pairs from messages, structured ``extra`` fields and
  tracebacks. Redaction is best-effort defence in depth; code must still not log secrets.
* **FastMCP / uvicorn log through us.** FastMCP installs a Rich handler (non-JSON, unredacted) on
  its ``fastmcp`` logger at import and stops propagation; uvicorn installs its own handlers (its
  access log goes to *stdout* by default). ``configure_logging`` strips those handlers, lets the
  library loggers propagate to the root logger and puts a single redacting JSON handler there, so
  each record is emitted exactly once.
* **No untrusted ``iss``/``aud`` echo.** FastMCP's JWT verifier warns with the *offending* issuer /
  audience of a rejected token (``issuer mismatch (got %r, expected %r)``). Messages from the
  verifier logger have the ``got ...`` value replaced (spike notes §5).

Operational notes for the server wiring (Task 8)
------------------------------------------------
* Call ``configure_logging`` before anything else logs, and again after anything that rebuilds
  FastMCP's logging: ``FastMCP.run(..., log_level=...)`` wraps the run in
  ``temporary_log_level`` which re-installs FastMCP's Rich handler (so do not pass ``log_level``
  to ``run``), and uvicorn applies its own ``log_config`` unless ``log_config=None`` is passed via
  ``uvicorn_config``.
* Foreign handlers that someone attached to the *root* logger are left alone.

Calling ``configure_logging`` repeatedly replaces the previous handler; it never stacks them.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import IO, Any

__all__ = [
    "REDACTED",
    "JsonFormatter",
    "RedactingFilter",
    "configure_logging",
    "redact_text",
]

REDACTED = "[REDACTED]"

MAX_MESSAGE_CHARS = 4096
MAX_EXC_CHARS = 8192

# Loggers FastMCP / the ASGI server own. Their handlers are replaced and they propagate to root.
_LIBRARY_LOGGERS = ("fastmcp", "FastMCP", "mcp", "uvicorn")
_LIBRARY_CHILDREN_NOTSET = ("uvicorn.error", "uvicorn.access")
_LIBRARY_PREFIXES = tuple(f"{name}." for name in _LIBRARY_LOGGERS)

# FastMCP's JWT verifier logger (``get_logger(__name__)`` in providers/jwt.py).
_JWT_LOGGER_PREFIX = "fastmcp.server.auth"

_HANDLER_MARK = "_fmss_handler"

_LEVELS = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}

# --- redaction ---------------------------------------------------------------------------------

_FLAGS = re.IGNORECASE

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r"[\s\S]*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    _FLAGS,
)
_AUTH_HEADER_RE = re.compile(r"""(authorization["']?\s*[:=]\s*["']?)[^\r\n"']*""", _FLAGS)
# "Bearer token rejected ..." is prose, not a credential: skip the word "token(s)".
_BEARER_RE = re.compile(r"\bbearer\s+(?!tokens?\b)[A-Za-z0-9._~+/=-]+", _FLAGS)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", _FLAGS)

_SENSITIVE_WORDS = r"(?:password|passwd|secret|token|api[_-]?key)"
# The lookbehind makes the scan start only at the beginning of a word run (keeps it linear).
_KV_RE = re.compile(
    rf"""(?<![\w-])(?P<key>[\w-]*{_SENSITIVE_WORDS}[\w-]*)"""
    r"""(?P<sep>["']?\s*[:=]\s*)"""
    r"""(?!\[REDACTED\])(?P<val>"[^"]*"|'[^']*'|[^\s,;&}\]"']+)""",
    _FLAGS,
)
_SENSITIVE_KEY_RE = re.compile(rf"{_SENSITIVE_WORDS}|authorization", _FLAGS)

# JWT-verifier-only scrubbing of untrusted iss/aud values.
_GOT_RE = re.compile(r"\(got .*, expected ", re.DOTALL)
_CLAIM_KV_RE = re.compile(
    r"""\b(?P<key>iss|aud|issuer|audience)\b(?P<sep>["']?\s*[:=]\s*)"""
    r"""(?:"[^"]*"|'[^']*'|\[[^\]]*\])""",
    _FLAGS,
)


def _redact_kv(match: re.Match[str]) -> str:
    val = match.group("val")
    quote = val[0] if val[0] in "\"'" else ""
    return f"{match.group('key')}{match.group('sep')}{quote}{REDACTED}{quote}"


def redact_text(text: str) -> str:
    """Scrub credentials from ``text``. Idempotent; leaves ordinary prose untouched."""
    if not text:
        return text
    text = _PEM_RE.sub(REDACTED, text)
    text = _AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
    text = _BEARER_RE.sub(f"Bearer {REDACTED}", text)
    text = _JWT_RE.sub(REDACTED, text)
    return _KV_RE.sub(_redact_kv, text)


def _scrub_untrusted_claims(text: str) -> str:
    """Drop the raw (attacker-influenced) ``iss``/``aud`` values the JWT verifier echoes."""
    text = _GOT_RE.sub(f"(got {REDACTED}, expected ", text)
    return _CLAIM_KV_RE.sub(lambda m: f"{m.group('key')}{m.group('sep')}{REDACTED}", text)


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


def _sanitize(key: str, value: Any, depth: int = 0) -> Any:
    """Make an ``extra`` value JSON-safe and credential-free."""
    if _SENSITIVE_KEY_RE.search(key):
        return REDACTED
    if value is None or isinstance(value, bool | int | float):
        return value
    if depth >= 4:
        return REDACTED
    if isinstance(value, str):
        return _truncate(redact_text(value), MAX_MESSAGE_CHARS)
    if isinstance(value, dict):
        return {str(k): _sanitize(str(k), v, depth + 1) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_sanitize(key, v, depth + 1) for v in value]
    return _truncate(redact_text(str(value)), MAX_MESSAGE_CHARS)


# Attributes every LogRecord has; anything else on the record came from ``extra=``.
_RESERVED = frozenset(logging.LogRecord("n", logging.INFO, "p", 1, "m", None, None).__dict__) | {
    "message",
    "asctime",
    "taskName",
}


def _extras(record: logging.LogRecord) -> dict[str, Any]:
    return {
        k: v for k, v in record.__dict__.items() if k not in _RESERVED and not k.startswith("_")
    }


class RedactingFilter(logging.Filter):
    """Handler filter that scrubs credentials from the message, extras and tracebacks."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # malformed %-args must never break logging
            message = f"<unformattable log message: {record.msg!r}>"
        if record.name.startswith(_JWT_LOGGER_PREFIX):
            message = _scrub_untrusted_claims(message)
        record.msg = _truncate(redact_text(message), MAX_MESSAGE_CHARS)
        record.args = None

        for key, value in _extras(record).items():
            setattr(record, key, _sanitize(key, value))

        if record.exc_info and record.exc_info[0] is not None:
            record.exc_text = _truncate(
                redact_text(logging.Formatter().formatException(record.exc_info)), MAX_EXC_CHARS
            )
        elif record.exc_text:
            record.exc_text = _truncate(redact_text(record.exc_text), MAX_EXC_CHARS)
        if record.stack_info:
            record.stack_info = _truncate(redact_text(record.stack_info), MAX_EXC_CHARS)
        return True


class JsonFormatter(logging.Formatter):
    """One JSON object per line: ``ts``, ``level``, ``logger``, ``msg`` plus ``extra`` fields."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {k: _sanitize(k, v) for k, v in _extras(record).items()}
        ts = datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds")
        payload["ts"] = ts.replace("+00:00", "Z")
        payload["level"] = record.levelname
        payload["logger"] = record.name
        payload["msg"] = _truncate(redact_text(record.getMessage()), MAX_MESSAGE_CHARS)
        if record.exc_text:
            payload["exc"] = record.exc_text
        elif record.exc_info and record.exc_info[0] is not None:
            payload["exc"] = _truncate(
                redact_text(self.formatException(record.exc_info)), MAX_EXC_CHARS
            )
        if record.stack_info:
            payload["stack"] = _truncate(redact_text(record.stack_info), MAX_EXC_CHARS)
        return json.dumps(payload, default=str, ensure_ascii=True)


# --- handler / configuration -------------------------------------------------------------------


class _StderrHandler(logging.StreamHandler):  # type: ignore[type-arg]
    """Writes to whatever ``sys.stderr`` is at emit time (survives test/runtime swaps)."""

    def __init__(self) -> None:
        logging.Handler.__init__(self)

    @property
    def stream(self) -> IO[str]:  # type: ignore[override]
        return sys.stderr


def _is_stdout(stream: IO[str]) -> bool:
    if stream is sys.stdout or stream is sys.__stdout__:
        return True
    try:
        return stream.fileno() == 1
    except (AttributeError, OSError, ValueError):
        return False


def _parse_level(level: str) -> int:
    try:
        return _LEVELS[str(level).strip().upper()]
    except KeyError:
        raise ValueError(
            f"invalid log level {level!r}; expected one of {', '.join(_LEVELS)}"
        ) from None


def _build_handler(stream: IO[str] | None) -> logging.Handler:
    if stream is None:
        handler: logging.Handler = _StderrHandler()
    else:
        if _is_stdout(stream):
            raise ValueError("refusing to log to stdout: it is the stdio protocol channel")
        handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactingFilter())
    setattr(handler, _HANDLER_MARK, True)
    return handler


def _is_ours(handler: logging.Handler) -> bool:
    return bool(getattr(handler, _HANDLER_MARK, False))


def _library_loggers() -> list[logging.Logger]:
    names = set(_LIBRARY_LOGGERS) | set(_LIBRARY_CHILDREN_NOTSET)
    for name, candidate in list(logging.root.manager.loggerDict.items()):
        if isinstance(candidate, logging.Logger) and name.startswith(_LIBRARY_PREFIXES):
            names.add(name)
    return [logging.getLogger(n) for n in sorted(names)]


def configure_logging(level: str, *, stream: IO[str] | None = None) -> None:
    """Install the redacting JSON handler (stderr by default) and route library loggers to it.

    Idempotent: a previous call's handler is replaced, never duplicated. ``stream`` must not be
    stdout (``ValueError``). ``level`` is a standard level name (case-insensitive).
    """
    levelno = _parse_level(level)
    handler = _build_handler(stream)  # validate before mutating any global state

    root = logging.getLogger()
    for existing in [h for h in root.handlers if _is_ours(h)]:
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(levelno)

    for lg in _library_loggers():
        for existing in list(lg.handlers):  # FastMCP's Rich handlers, uvicorn's stream handlers
            lg.removeHandler(existing)
        lg.propagate = True
        if lg.name in _LIBRARY_LOGGERS:
            lg.setLevel(levelno)
        elif lg.name in _LIBRARY_CHILDREN_NOTSET:
            lg.setLevel(logging.NOTSET)
