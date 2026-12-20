"""Tests for the notes/whoami/echo tools (plan Task 6, ADR 0004, threat model T7/T8/T13).

How a token is injected
-----------------------
The tools run in-process behind ``fastmcp.Client(mcp)`` (in-memory transport, no HTTP, no
JWT). FastMCP reads the caller's token through ``fastmcp.server.dependencies.get_access_token``,
which falls back to the MCP SDK's ``auth_context_var`` ContextVar. That is exactly the variable
the real HTTP auth middleware sets after JWT verification, so the ``as_token`` helper below sets
it to an ``AuthenticatedUser`` wrapping a stub ``AccessToken`` *before* the client connects (the
in-memory server task inherits the context). This exercises the real per-tool ``require_scopes``
filtering and the real ``get_access_token`` path with no monkeypatching. Real JWT + HTTP
behaviour is covered separately (Task 5 / Task 9).

Missing-scope behaviour asserted here is the *actual* FastMCP 4.2.10 one (spike notes §2): the
tool is hidden from ``tools/list`` and calling it is "Unknown tool" (JSON-RPC -32001 on the
wire), never a 403.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AccessToken
from fastmcp.server.context import reset_transport, set_transport
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

from fastmcp_secure_server.tools import NoteStore, register_tools

ALL_SCOPES = ["notes:read", "notes:write", "server:read"]


@contextmanager
def as_token(subject: str | None, scopes: list[str] | None = None) -> Iterator[None]:
    """Run the enclosed block as an authenticated caller (stub verified token)."""
    token = AccessToken(
        token="stub-not-a-real-token",  # noqa: S106 - test stub, not a credential
        client_id=subject or "client",
        scopes=ALL_SCOPES if scopes is None else scopes,
        subject=subject,
    )
    reset = auth_context_var.set(AuthenticatedUser(token))
    try:
        yield
    finally:
        auth_context_var.reset(reset)


@contextmanager
def stdio_transport() -> Iterator[None]:
    """Mark the enclosed block as running over stdio (FastMCP then skips component auth)."""
    reset = set_transport("stdio")
    try:
        yield
    finally:
        reset_transport(reset)


def make_server(
    *, stdio_mode: bool = False, store: NoteStore | None = None
) -> tuple[FastMCP, NoteStore]:
    mcp = FastMCP("test", strict_input_validation=True, mask_error_details=True)
    used = register_tools(mcp, store=store, stdio_mode=stdio_mode)
    return mcp, used


async def call(mcp: FastMCP, name: str, args: dict | None = None) -> dict:
    async with Client(mcp) as client:
        result = await client.call_tool(name, args or {})
    assert result.structured_content is not None
    return result.structured_content


async def tool_names(mcp: FastMCP) -> set[str]:
    async with Client(mcp) as client:
        return {t.name for t in await client.list_tools()}


# --- tool surface / scopes -------------------------------------------------------------------


async def test_exact_tool_surface_with_all_scopes() -> None:
    mcp, _ = make_server()
    with as_token("alice"):
        assert await tool_names(mcp) == {"whoami", "echo", "note_add", "note_list"}


async def test_register_tools_returns_store_and_uses_given_store() -> None:
    store = NoteStore()
    mcp, used = make_server(store=store)
    assert used is store
    with as_token("alice"):
        await call(mcp, "note_add", {"text": "x"})
    assert len(store.list("alice")) == 1


@pytest.mark.parametrize(
    ("scopes", "visible"),
    [
        (["notes:read"], {"note_list"}),
        (["notes:write"], {"note_add"}),
        (["server:read"], {"whoami", "echo"}),
        ([], set()),
    ],
)
async def test_tools_hidden_without_scope(scopes: list[str], visible: set[str]) -> None:
    mcp, _ = make_server()
    with as_token("alice", scopes):
        assert await tool_names(mcp) == visible


async def test_missing_scope_call_is_unknown_tool_not_forbidden() -> None:
    mcp, _ = make_server()
    with as_token("alice", ["notes:read"]):
        async with Client(mcp) as client:
            with pytest.raises(ToolError, match=r"(?i)unknown tool"):
                await client.call_tool("note_add", {"text": "nope"})
            # the tool must not have run
    assert mcp is not None


async def test_missing_scope_does_not_write_note() -> None:
    mcp, store = make_server()
    with as_token("alice", ["notes:read"]):
        async with Client(mcp) as client:
            with pytest.raises(ToolError):
                await client.call_tool("note_add", {"text": "nope"})
    assert store.list("alice") == []


# --- whoami ----------------------------------------------------------------------------------


async def test_whoami_http_reports_subject_scopes_transport() -> None:
    mcp, _ = make_server()
    with as_token("alice", ["server:read", "notes:read"]):
        data = await call(mcp, "whoami")
    assert data == {
        "subject": "alice",
        "scopes": ["notes:read", "server:read"],
        "transport": "http",
    }


async def test_whoami_stdio_fixed_subject_and_all_scopes() -> None:
    mcp, _ = make_server(stdio_mode=True)
    with stdio_transport():
        data = await call(mcp, "whoami")  # no token over stdio
    assert data["subject"] == "local-stdio"
    assert data["transport"] == "stdio"
    assert sorted(data["scopes"]) == sorted(ALL_SCOPES)


async def test_whoami_takes_no_arguments_for_identity() -> None:
    mcp, _ = make_server()
    with as_token("alice"), pytest.raises(ToolError):
        await call(mcp, "whoami", {"subject": "bob"})


# --- fail closed / stdio subject ---------------------------------------------------------------


async def test_http_mode_without_token_fails_closed() -> None:
    """A missing token over HTTP must never become a shared identity.

    The per-tool scope check already hides the tools in this situation; additionally the
    tool bodies refuse. Both layers are exercised: the first via the client, the second by
    calling the registered tool functions directly with no token.
    """
    mcp, store = make_server(stdio_mode=False)
    # Layer 1: FastMCP hides the tools from an unauthenticated caller.
    assert await tool_names(mcp) == set()
    # Layer 2: tool bodies themselves raise 'unauthenticated' when no token is present.
    calls = [
        ("whoami", {}),
        ("echo", {"message": "x"}),
        ("note_add", {"text": "x"}),
        ("note_list", {}),
    ]
    with as_token("alice"):  # only to look the tools up; the calls below run with no token
        tools = {name: await mcp.get_tool(name) for name, _ in calls}
    for name, args in calls:
        tool = tools[name]
        assert tool is not None
        with pytest.raises(ToolError, match="unauthenticated"):
            await tool.fn(**args)
    assert store.list("local-stdio") == []


async def test_http_mode_token_without_subject_fails_closed() -> None:
    mcp, store = make_server()
    with as_token(None):
        tool = await mcp.get_tool("note_add")
        assert tool is not None
        with pytest.raises(ToolError, match="unauthenticated"):
            await tool.fn(text="x")
    assert store.list("client") == []


async def test_stdio_mode_notes_use_fixed_local_subject() -> None:
    mcp, store = make_server(stdio_mode=True)
    with stdio_transport():
        await call(mcp, "note_add", {"text": "local note"})
        data = await call(mcp, "note_list")
    assert [n["text"] for n in store.list("local-stdio")] == ["local note"]
    assert [n["text"] for n in data["notes"]] == ["local note"]


# --- echo validation -------------------------------------------------------------------------


async def test_echo_returns_message() -> None:
    mcp, _ = make_server()
    with as_token("alice"):
        assert await call(mcp, "echo", {"message": "hi\tthere\nfriend"}) == {
            "message": "hi\tthere\nfriend"
        }


@pytest.mark.parametrize(
    "message",
    ["", "a" * 501, "bad\x00nul", "bell\x07", "esc\x1b[31m", "cr\rlf", "del\x7f", "c1\x85"],
)
async def test_echo_rejects_invalid_message(message: str) -> None:
    mcp, _ = make_server()
    with as_token("alice"), pytest.raises(ToolError):
        await call(mcp, "echo", {"message": message})


async def test_echo_accepts_boundary_lengths() -> None:
    mcp, _ = make_server()
    with as_token("alice"):
        assert (await call(mcp, "echo", {"message": "a"}))["message"] == "a"
        assert len((await call(mcp, "echo", {"message": "a" * 500}))["message"]) == 500


async def test_echo_rejects_non_string_no_coercion() -> None:
    mcp, _ = make_server()
    with as_token("alice"), pytest.raises(ToolError):
        await call(mcp, "echo", {"message": 123})


async def test_strict_validation_rejects_extra_arguments() -> None:
    mcp, _ = make_server()
    with as_token("alice"):
        with pytest.raises(ToolError):
            await call(mcp, "echo", {"message": "hi", "subject": "bob"})
        with pytest.raises(ToolError):
            await call(mcp, "note_add", {"text": "hi", "subject": "bob"})
        with pytest.raises(ToolError):
            await call(mcp, "note_list", {"subject": "bob"})


# --- notes -----------------------------------------------------------------------------------


@pytest.mark.parametrize("text", ["", "a" * 1001, "bad\x00nul", "ctl\x1b"])
async def test_note_add_rejects_invalid_text(text: str) -> None:
    mcp, store = make_server()
    with as_token("alice"), pytest.raises(ToolError):
        await call(mcp, "note_add", {"text": text})
    assert store.list("alice") == []


async def test_note_add_and_list_roundtrip() -> None:
    mcp, _ = make_server()
    with as_token("alice"):
        added = await call(mcp, "note_add", {"text": "first"})
        await call(mcp, "note_add", {"text": "a" * 1000})
        data = await call(mcp, "note_list")
    assert set(added) == {"id"}
    assert data["notes"][0] == {"id": added["id"], "text": "first"}
    assert len(data["notes"]) == 2
    assert all(set(n) == {"id", "text"} for n in data["notes"])


async def test_note_ids_random_and_urlsafe() -> None:
    store = NoteStore()
    ids = [store.add("alice", f"n{i}") for i in range(50)]
    assert len(set(ids)) == 50
    for note_id in ids:
        assert re.fullmatch(r"[A-Za-z0-9_-]{16}", note_id)  # token_urlsafe(12) -> 16 chars


async def test_cross_subject_isolation() -> None:
    mcp, _ = make_server()
    with as_token("alice"):
        await call(mcp, "note_add", {"text": "alice secret"})
    with as_token("bob"):
        bob_before = await call(mcp, "note_list")
        await call(mcp, "note_add", {"text": "bob note"})
        bob_after = await call(mcp, "note_list")
    with as_token("alice"):
        alice = await call(mcp, "note_list")
    assert bob_before["notes"] == []
    assert [n["text"] for n in bob_after["notes"]] == ["bob note"]
    assert [n["text"] for n in alice["notes"]] == ["alice secret"]


async def test_subject_never_taken_from_arguments() -> None:
    mcp, store = make_server()
    with as_token("alice"), pytest.raises(ToolError):
        await call(mcp, "note_add", {"text": "x", "subject": "bob"})
    assert store.list("bob") == []


def test_store_quota_default_100_and_per_subject() -> None:
    store = NoteStore()
    for i in range(100):
        store.add("alice", f"n{i}")
    with pytest.raises(ValueError, match="quota"):
        store.add("alice", "one too many")
    # another subject is unaffected
    store.add("bob", "fine")
    assert len(store.list("alice")) == 100


def test_store_custom_quota_and_text_limit() -> None:
    store = NoteStore(max_notes_per_subject=2)
    store.add("a", "1")
    store.add("a", "2")
    with pytest.raises(ValueError, match="quota"):
        store.add("a", "3")
    with pytest.raises(ValueError):
        store.add("b", "")
    with pytest.raises(ValueError):
        store.add("b", "x" * 1001)


def test_store_list_returns_copy() -> None:
    store = NoteStore()
    store.add("a", "1")
    snapshot = store.list("a")
    snapshot.clear()
    assert len(store.list("a")) == 1


async def test_quota_surfaces_as_clear_tool_error() -> None:
    store = NoteStore(max_notes_per_subject=1)
    mcp, _ = make_server(store=store)
    with as_token("alice"):
        await call(mcp, "note_add", {"text": "one"})
        with pytest.raises(ToolError, match="(?i)quota"):
            await call(mcp, "note_add", {"text": "two"})


def test_store_is_thread_safe() -> None:
    import threading

    store = NoteStore(max_notes_per_subject=1000)

    def worker() -> None:
        for _ in range(50):
            store.add("alice", "x")

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    notes = store.list("alice")
    assert len(notes) == 400
    assert len({n["id"] for n in notes}) == 400


# --- descriptions ----------------------------------------------------------------------------


async def test_tool_descriptions_are_plain_and_present() -> None:
    mcp, _ = make_server()
    with as_token("alice"):
        async with Client(mcp) as client:
            tools = await client.list_tools()
    assert len(tools) == 4
    for tool in tools:
        desc = tool.description or ""
        assert 10 < len(desc) < 200
        assert not re.search(r"(?i)ignore|instruction|you must|always|system prompt|<", desc)
