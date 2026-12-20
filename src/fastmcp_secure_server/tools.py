"""Demo tools: ``whoami``, ``echo``, ``note_add``, ``note_list``.

Security properties (see docs/threat-model.md T7, T8, T13 and ADR 0004):

* Each tool is gated by a per-tool ``require_scopes(...)`` check. A caller whose token lacks the
  scope does not see the tool and gets "Unknown tool" (JSON-RPC -32001), not a 403.
* The caller's identity (``subject``) comes ONLY from the verified access token
  (``get_access_token()``), never from a tool argument.
* Over HTTP a missing token fails closed (``ToolError('unauthenticated')``); it never becomes a
  shared identity. Only the explicit stdio mode uses the fixed subject ``local-stdio``.
* Every argument is length/charset constrained; notes are stored in memory, per subject, with a
  quota.
"""

from __future__ import annotations

import secrets
import threading
import unicodedata
from typing import Annotated, Any

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import require_scopes
from fastmcp.server.dependencies import get_access_token
from pydantic import AfterValidator, Field

SCOPE_SERVER_READ = "server:read"
SCOPE_NOTES_READ = "notes:read"
SCOPE_NOTES_WRITE = "notes:write"
ALL_SCOPES = (SCOPE_NOTES_READ, SCOPE_NOTES_WRITE, SCOPE_SERVER_READ)

STDIO_SUBJECT = "local-stdio"

MAX_ECHO_CHARS = 500
MAX_NOTE_CHARS = 1000
DEFAULT_NOTE_QUOTA = 100

_ALLOWED_CONTROL = frozenset("\n\t")


class QuotaExceededError(ValueError):
    """Raised when a subject already holds the maximum number of notes."""


def _reject_control_chars(value: str) -> str:
    """Reject control characters (Unicode category Cc) other than newline and tab."""
    for ch in value:
        if ch not in _ALLOWED_CONTROL and unicodedata.category(ch) == "Cc":
            raise ValueError("must not contain control characters (only newline and tab allowed)")
    return value


EchoMessage = Annotated[
    str,
    Field(min_length=1, max_length=MAX_ECHO_CHARS, description="Text to return unchanged."),
    AfterValidator(_reject_control_chars),
]
NoteText = Annotated[
    str,
    Field(min_length=1, max_length=MAX_NOTE_CHARS, description="Text of the note to store."),
    AfterValidator(_reject_control_chars),
]


class NoteStore:
    """In-memory, thread-safe note storage keyed by subject.

    Notes are lost on restart (accepted; threat model T8). Callers must pass a subject taken
    from a verified token.
    """

    def __init__(self, max_notes_per_subject: int = DEFAULT_NOTE_QUOTA) -> None:
        if max_notes_per_subject < 1:
            raise ValueError("max_notes_per_subject must be >= 1")
        self._max = max_notes_per_subject
        self._lock = threading.Lock()
        self._notes: dict[str, list[dict[str, str]]] = {}

    def add(self, subject: str, text: str) -> str:
        """Store ``text`` for ``subject`` and return the new random note id."""
        if not subject:
            raise ValueError("subject must not be empty")
        if not 1 <= len(text) <= MAX_NOTE_CHARS:
            raise ValueError(f"note text must be 1..{MAX_NOTE_CHARS} characters")
        with self._lock:
            notes = self._notes.setdefault(subject, [])
            if len(notes) >= self._max:
                raise QuotaExceededError(f"note quota exceeded (max {self._max} notes)")
            note_id = secrets.token_urlsafe(12)
            notes.append({"id": note_id, "text": text})
            return note_id

    def list(self, subject: str) -> list[dict[str, str]]:
        """Return a copy of the notes belonging to ``subject`` (oldest first)."""
        with self._lock:
            return [dict(n) for n in self._notes.get(subject, [])]


def _caller(stdio_mode: bool) -> tuple[str, list[str]]:
    """Return ``(subject, scopes)`` for the current caller; fail closed over HTTP."""
    token = get_access_token()
    if token is None:
        if stdio_mode:
            return STDIO_SUBJECT, sorted(ALL_SCOPES)
        raise ToolError("unauthenticated")
    if not token.subject:
        raise ToolError("unauthenticated")
    return token.subject, sorted(token.scopes)


def register_tools(
    mcp: FastMCP, *, store: NoteStore | None = None, stdio_mode: bool = False
) -> NoteStore:
    """Register the four demo tools on ``mcp`` and return the note store they use."""
    notes = store if store is not None else NoteStore()

    @mcp.tool(auth=require_scopes(SCOPE_SERVER_READ))
    async def whoami() -> dict[str, Any]:
        """Return the caller's subject, granted scopes and the transport in use."""
        subject, scopes = _caller(stdio_mode)
        return {
            "subject": subject,
            "scopes": scopes,
            "transport": "stdio" if stdio_mode else "http",
        }

    @mcp.tool(auth=require_scopes(SCOPE_SERVER_READ))
    async def echo(message: EchoMessage) -> dict[str, str]:
        """Return the given message unchanged (1-500 characters)."""
        _caller(stdio_mode)
        return {"message": message}

    @mcp.tool(auth=require_scopes(SCOPE_NOTES_WRITE))
    async def note_add(text: NoteText) -> dict[str, str]:
        """Store a short note (1-1000 characters) for the caller and return its id."""
        subject, _ = _caller(stdio_mode)
        try:
            note_id = notes.add(subject, text)
        except QuotaExceededError as exc:
            raise ToolError(str(exc)) from exc
        return {"id": note_id}

    @mcp.tool(auth=require_scopes(SCOPE_NOTES_READ))
    async def note_list() -> dict[str, list[dict[str, str]]]:
        """List the caller's own notes (id and text)."""
        subject, _ = _caller(stdio_mode)
        return {"notes": notes.list(subject)}

    return notes
