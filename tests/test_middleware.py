"""Tests for the middleware stack (plan Task 7, ADR 0004/0006, threat model T3/T9/T10/T11/T12).

Token injection follows tests/test_tools.py: ``as_token`` sets the MCP SDK ``auth_context_var``
(the variable the real HTTP auth layer sets after JWT verification) before an in-memory
``fastmcp.Client`` connects, so the real ``get_access_token()`` path is exercised.

Rate-limit arithmetic is tested by driving the limiter directly with a fake monotonic clock
(no sleeping). A few end-to-end tests go through ``Client`` and check the real JSON-RPC error.
Note an in-memory ``Client`` connect itself costs one request (``server/discover``) and the first
``call_tool`` also issues a ``tools/list``; the e2e tests use ``list_tools`` for exact counts.
"""

from __future__ import annotations

import inspect
import io
import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AccessToken
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.server.middleware.error_handling import ErrorHandlingMiddleware
from fastmcp.server.middleware.rate_limiting import RateLimitingMiddleware
from fastmcp.server.middleware.response_limiting import ResponseLimitingMiddleware
from mcp import MCPError
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

from fastmcp_secure_server import middleware as mw
from fastmcp_secure_server.logging_setup import configure_logging
from fastmcp_secure_server.middleware import build_middleware, subject_client_id
from fastmcp_secure_server.tools import NoteStore, register_tools

pytestmark = pytest.mark.usefixtures("isolated_logging")

ALL_SCOPES = ["notes:read", "notes:write", "server:read"]
STUB_TOKEN = "stub-not-a-real-token"  # noqa: S105 - test stub, not a credential


@contextmanager
def as_token(subject: str | None, scopes: list[str] | None = None) -> Iterator[None]:
    token = AccessToken(
        token=STUB_TOKEN,
        client_id=subject or "client",
        scopes=ALL_SCOPES if scopes is None else scopes,
        subject=subject,
    )
    reset = auth_context_var.set(AuthenticatedUser(token))
    try:
        yield
    finally:
        auth_context_var.reset(reset)


class Boom(Middleware):
    """Innermost test middleware that raises whatever the test asks for."""

    def __init__(self, exc: Exception, method: str = "tools/list") -> None:
        self.exc = exc
        self.method = method

    async def on_request(self, context: MiddlewareContext, call_next: Any) -> Any:
        if context.method == self.method:
            raise self.exc
        return await call_next(context)


def make_server(
    *,
    rate: float = 1000.0,
    burst: int = 1000,
    max_bytes: int = 262144,
    store: NoteStore | None = None,
    extra: list[Middleware] | None = None,
) -> FastMCP:
    stack = build_middleware(
        rate_limit_per_second=rate, rate_limit_burst=burst, max_response_bytes=max_bytes
    )
    mcp = FastMCP(
        "test",
        strict_input_validation=True,
        mask_error_details=True,
        middleware=[*stack, *(extra or [])],
    )
    register_tools(mcp, store=store)
    return mcp


def audit_lines(buf: io.StringIO) -> list[dict]:
    recs = [json.loads(ln) for ln in buf.getvalue().splitlines() if ln.strip()]
    return [r for r in recs if r.get("event") == "mcp_request"]


# --- build_middleware ---------------------------------------------------------------------------


def test_build_middleware_order_and_types() -> None:
    stack = build_middleware(rate_limit_per_second=5, rate_limit_burst=10)
    assert isinstance(stack[0], mw.AuditLoggingMiddleware)
    assert isinstance(stack[1], mw.SanitizedErrorMiddleware)
    assert isinstance(stack[1], ErrorHandlingMiddleware)
    assert isinstance(stack[2], mw.SubjectRateLimitingMiddleware)
    assert isinstance(stack[2], RateLimitingMiddleware)
    assert isinstance(stack[3], ResponseLimitingMiddleware)
    assert len(stack) == 4


def test_build_middleware_parameters_are_applied() -> None:
    stack = build_middleware(rate_limit_per_second=2.5, rate_limit_burst=7, max_response_bytes=4096)
    rl = stack[2]
    assert isinstance(rl, RateLimitingMiddleware)
    assert rl.max_requests_per_second == 2.5
    assert rl.burst_capacity == 7
    assert rl.global_limit is False
    assert rl.get_client_id is not None
    resp = stack[3]
    assert isinstance(resp, ResponseLimitingMiddleware)
    assert resp.max_size == 4096


def test_default_max_response_bytes_is_256_kib() -> None:
    sig = inspect.signature(build_middleware)
    assert sig.parameters["max_response_bytes"].default == 262144
    stack = build_middleware(rate_limit_per_second=5, rate_limit_burst=10)
    resp = stack[3]
    assert isinstance(resp, ResponseLimitingMiddleware)
    assert resp.max_size == 262144


@pytest.mark.parametrize(
    "kwargs",
    [
        {"rate_limit_per_second": 0, "rate_limit_burst": 10},
        {"rate_limit_per_second": -1, "rate_limit_burst": 10},
        {"rate_limit_per_second": float("nan"), "rate_limit_burst": 10},
        {"rate_limit_per_second": float("inf"), "rate_limit_burst": 10},
        {"rate_limit_per_second": True, "rate_limit_burst": 10},
        {"rate_limit_per_second": 5, "rate_limit_burst": 0},
        {"rate_limit_per_second": 5, "rate_limit_burst": -3},
        {"rate_limit_per_second": 5, "rate_limit_burst": 2.5},
        {"rate_limit_per_second": 5, "rate_limit_burst": True},
        {"rate_limit_per_second": 5, "rate_limit_burst": 10, "max_response_bytes": 0},
        {"rate_limit_per_second": 5, "rate_limit_burst": 10, "max_response_bytes": -1},
    ],
)
def test_build_middleware_rejects_bad_parameters(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"rate_limit|max_response"):
        build_middleware(**kwargs)


def test_middleware_module_does_not_depend_on_config() -> None:
    source = inspect.getsource(mw)
    assert "Settings" not in source
    assert "from fastmcp_secure_server.config" not in source
    assert "from .config" not in source


# --- subject_client_id (ADR 0006 §1-2) ---------------------------------------------------------


def _ctx() -> MiddlewareContext:
    return MiddlewareContext(message=None, method="tools/list")


def test_client_id_is_verified_subject() -> None:
    with as_token("alice"):
        assert subject_client_id(_ctx()) == "sub:alice"
    with as_token("bob"):
        assert subject_client_id(_ctx()) == "sub:bob"


def test_client_id_falls_back_to_shared_anon_bucket_without_token() -> None:
    assert subject_client_id(_ctx()) == "anon"


def test_client_id_falls_back_to_anon_when_token_has_no_subject() -> None:
    with as_token(None):
        assert subject_client_id(_ctx()) == "anon"
    with as_token(""):
        assert subject_client_id(_ctx()) == "anon"


def test_client_id_does_not_key_on_token_string_or_client_id() -> None:
    token = AccessToken(token="t-1", client_id="same-client", scopes=[], subject="alice")  # noqa: S106
    other = AccessToken(token="t-2", client_id="other-client", scopes=[], subject="alice")  # noqa: S106
    keys = []
    for t in (token, other):
        reset = auth_context_var.set(AuthenticatedUser(t))
        try:
            keys.append(subject_client_id(_ctx()))
        finally:
            auth_context_var.reset(reset)
    assert keys == ["sub:alice", "sub:alice"]


# --- rate limiting: bucket arithmetic with a fake clock ---------------------------------------


class FakeTime:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeTime:
    from fastmcp.server.middleware import rate_limiting

    fake = FakeTime()
    monkeypatch.setattr(rate_limiting, "time", fake)
    return fake


async def hit(rl: RateLimitingMiddleware) -> bool:
    """Drive one request through the limiter; True if admitted, False if rejected (-32000)."""

    async def call_next(_ctx: MiddlewareContext) -> str:
        return "ok"

    try:
        await rl.on_request(_ctx(), call_next)
    except MCPError as exc:
        assert exc.code == -32000
        return False
    return True


def limiter(rate: float, burst: int) -> RateLimitingMiddleware:
    stack = build_middleware(rate_limit_per_second=rate, rate_limit_burst=burst)
    assert isinstance(stack[2], RateLimitingMiddleware)
    return stack[2]


async def test_burst_is_allowed_then_requests_are_limited(clock: FakeTime) -> None:
    rl = limiter(1.0, 3)
    with as_token("alice"):
        results = [await hit(rl) for _ in range(6)]
    assert results == [True, True, True, False, False, False]


async def test_alice_exhausting_her_bucket_does_not_throttle_bob(clock: FakeTime) -> None:
    rl = limiter(1.0, 3)
    with as_token("alice"):
        assert [await hit(rl) for _ in range(5)] == [True, True, True, False, False]
    with as_token("bob"):
        assert [await hit(rl) for _ in range(4)] == [True, True, True, False]
    with as_token("alice"):
        assert await hit(rl) is False
    assert set(rl.limiters) == {"sub:alice", "sub:bob"}


async def test_bucket_refills_over_time(clock: FakeTime) -> None:
    rl = limiter(2.0, 2)  # 2 tokens/s, capacity 2
    with as_token("alice"):
        assert [await hit(rl) for _ in range(3)] == [True, True, False]
        clock.now += 0.5  # +1 token
        assert await hit(rl) is True
        assert await hit(rl) is False
        clock.now += 10  # refill is capped at the burst capacity
        assert [await hit(rl) for _ in range(3)] == [True, True, False]


async def test_unauthenticated_callers_share_one_anon_bucket(clock: FakeTime) -> None:
    rl = limiter(1.0, 2)
    assert await hit(rl) is True  # no token: stdio / pre-auth path
    assert await hit(rl) is True
    assert await hit(rl) is False
    with as_token("alice"):  # a real subject is not affected by the anon bucket
        assert await hit(rl) is True
    assert set(rl.limiters) == {"anon", "sub:alice"}


async def test_custom_client_id_is_used_not_global_bucket(clock: FakeTime) -> None:
    rl = limiter(1.0, 1)
    with as_token("alice"):
        assert await hit(rl) is True
        assert await hit(rl) is False
    assert "global" not in rl.limiters


# --- rate limiting: end to end through the MCP client ------------------------------------------


async def test_limit_hit_surfaces_jsonrpc_32000_and_isolates_subjects() -> None:
    """Spike §5 / ADR 0006 §4: JSON-RPC -32000 (HTTP 200 on the wire), not 429."""
    mcp = make_server(rate=0.001, burst=3)  # connect=1 token, then 2 list calls fit
    with as_token("alice"):
        async with Client(mcp) as alice:
            await alice.list_tools()
            await alice.list_tools()
            with pytest.raises(MCPError) as excinfo:
                await alice.list_tools()
    assert excinfo.value.code == -32000
    assert "Rate limit exceeded" in str(excinfo.value)

    with as_token("bob"):
        async with Client(mcp) as bob:
            assert len(await bob.list_tools()) == 4
            assert len(await bob.list_tools()) == 4


# --- response limit ------------------------------------------------------------------------------


async def test_oversize_tool_response_is_truncated_to_the_limit() -> None:
    """ResponseLimitingMiddleware truncates (does not error): text is cut, suffix appended."""
    mcp = make_server(max_bytes=2000)
    with as_token("alice"):
        async with Client(mcp) as client:
            for i in range(5):
                await client.call_tool("note_add", {"text": f"{i}" + "x" * 999})
            result = await client.call_tool("note_list", {})
    text = "".join(getattr(b, "text", "") for b in result.content)
    assert len(text) < 2000
    assert text.endswith("[Response truncated due to size limit]")
    assert "x" * 1500 not in text
    assert result.structured_content is None


async def test_small_responses_pass_untouched() -> None:
    mcp = make_server(max_bytes=2000)
    with as_token("alice"):
        async with Client(mcp) as client:
            await client.call_tool("note_add", {"text": "short"})
            result = await client.call_tool("note_list", {})
    assert result.structured_content is not None
    assert result.structured_content["notes"][0]["text"] == "short"


# --- error masking -----------------------------------------------------------------------------


async def test_unexpected_errors_are_generic_to_client_but_detailed_in_logs() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    mcp = make_server(extra=[Boom(RuntimeError("boom-internal-detail /etc/shadow"))])
    with as_token("alice"):
        async with Client(mcp) as client:
            with pytest.raises(MCPError) as excinfo:
                await client.list_tools()
    err = excinfo.value
    assert err.code == -32603
    assert "boom-internal-detail" not in str(err)
    assert "/etc/shadow" not in str(err)
    assert str(err.message) == "Internal error"
    assert "boom-internal-detail" in buf.getvalue()  # details live in the log only


@pytest.mark.parametrize(
    ("exc", "code", "message"),
    [
        (ValueError("value-leak-1"), -32602, "Invalid params"),
        (TypeError("value-leak-2"), -32602, "Invalid params"),
        (KeyError("value-leak-3"), -32001, "Not found"),
        (PermissionError("value-leak-4 /root"), -32000, "Permission denied"),
        (TimeoutError("value-leak-5"), -32000, "Request timeout"),
        (OSError("value-leak-6 /var/run"), -32603, "Internal error"),
    ],
)
async def test_error_classes_map_to_generic_messages(
    exc: Exception, code: int, message: str
) -> None:
    mcp = make_server(extra=[Boom(exc)])
    with as_token("alice"):
        async with Client(mcp) as client:
            with pytest.raises(MCPError) as excinfo:
                await client.list_tools()
    assert excinfo.value.code == code
    assert excinfo.value.message == message
    assert "leak" not in str(excinfo.value)


async def test_validation_errors_do_not_echo_the_offending_input() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    mcp = make_server()
    with as_token("alice"):
        async with Client(mcp) as client:
            with pytest.raises(MCPError) as excinfo:
                await client.call_tool("echo", {"message": {"k": "leaky-input-sentinel"}})
    assert excinfo.value.code == -32602
    assert "leaky-input-sentinel" not in str(excinfo.value)
    assert "leaky-input-sentinel" not in buf.getvalue()


async def test_tool_exceptions_stay_masked() -> None:
    mcp = make_server()

    @mcp.tool
    async def boom() -> str:
        raise RuntimeError("secret-internal-detail /etc/passwd")

    with as_token("alice"):
        async with Client(mcp) as client:
            with pytest.raises(ToolError) as excinfo:
                await client.call_tool("boom", {})
    assert "secret-internal-detail" not in str(excinfo.value)
    assert "/etc/passwd" not in str(excinfo.value)


async def test_deliberate_tool_errors_still_reach_the_client() -> None:
    mcp = make_server(store=NoteStore(max_notes_per_subject=1))
    with as_token("alice"):
        async with Client(mcp) as client:
            await client.call_tool("note_add", {"text": "one"})
            with pytest.raises(ToolError, match="quota"):
                await client.call_tool("note_add", {"text": "two"})


async def test_rate_limit_errors_pass_through_error_middleware_unchanged() -> None:
    mcp = make_server(rate=0.001, burst=2)
    with as_token("alice"):
        async with Client(mcp) as c:
            await c.list_tools()
            with pytest.raises(MCPError) as excinfo:
                await c.list_tools()
    assert excinfo.value.code == -32000
    assert "Rate limit exceeded" in excinfo.value.message


# --- audit logging -----------------------------------------------------------------------------


NOTE_SENTINEL = "NOTE-TEXT-SENTINEL-do-not-log"


async def test_audit_line_has_tool_subject_outcome_duration_but_no_payload() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    mcp = make_server()
    with as_token("alice"):
        async with Client(mcp) as client:
            await client.call_tool("note_add", {"text": NOTE_SENTINEL})
            await client.call_tool("note_list", {})
            await client.call_tool("echo", {"message": NOTE_SENTINEL})

    out = buf.getvalue()
    assert NOTE_SENTINEL not in out  # neither arguments nor results are ever logged
    assert STUB_TOKEN not in out

    calls = [r for r in audit_lines(buf) if r["method"] == "tools/call"]
    assert [r["tool"] for r in calls] == ["note_add", "note_list", "echo"]  # one line per request
    for rec in calls:
        assert rec["subject"] == "alice"
        assert rec["outcome"] == "ok"
        assert isinstance(rec["duration_ms"], int | float)
        assert rec["duration_ms"] >= 0
        assert isinstance(rec["result_bytes"], int)
        assert rec["logger"] == "fastmcp_secure_server.audit"
    assert calls[0]["arg_bytes"] >= len(NOTE_SENTINEL)  # sizes only
    assert calls[1]["arg_bytes"] == 0 or calls[1]["arg_bytes"] <= 2
    assert not any(k in calls[0] for k in ("arguments", "args", "result", "text", "payload"))


async def test_audit_covers_non_tool_requests_without_tool_field() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    mcp = make_server()
    with as_token("alice"):
        async with Client(mcp) as client:
            await client.list_tools()
    listing = [r for r in audit_lines(buf) if r["method"] == "tools/list"]
    assert len(listing) == 1
    assert listing[0]["outcome"] == "ok"
    assert listing[0].get("tool") is None
    assert listing[0]["subject"] == "alice"


async def test_audit_subject_is_truncated_to_64_chars() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    mcp = make_server()
    long_subject = "s" * 200
    with as_token(long_subject):
        async with Client(mcp) as client:
            await client.list_tools()
    recs = audit_lines(buf)
    assert recs
    assert all(len(r["subject"]) == 64 for r in recs)
    assert long_subject not in buf.getvalue()


async def test_audit_subject_is_anon_without_a_token() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    mcp = make_server()
    async with Client(mcp) as client:
        await client.list_tools()
    assert {r["subject"] for r in audit_lines(buf)} == {"anon"}


async def test_audit_records_error_outcome_and_code_for_rate_limit_hit() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    mcp = make_server(rate=0.001, burst=2)
    with as_token("alice"):
        async with Client(mcp) as c:
            await c.list_tools()
            with pytest.raises(MCPError):
                await c.list_tools()
    recs = [r for r in audit_lines(buf) if r["method"] == "tools/list"]
    assert [r["outcome"] for r in recs] == ["ok", "error"]
    assert recs[1]["error_code"] == -32000
    assert recs[1]["subject"] == "alice"


async def test_audit_records_error_for_failed_tool_call_without_message_text() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    mcp = make_server()
    with as_token("alice"):
        async with Client(mcp) as client:
            with pytest.raises(Exception, match="Unknown tool|Not found"):
                await client.call_tool("no_such_tool", {})
    rec = next(r for r in audit_lines(buf) if r["method"] == "tools/call")
    assert rec["outcome"] == "error"
    assert rec["tool"] == "no_such_tool"
    assert "error_type" in rec


async def test_audit_tool_name_is_truncated() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    mcp = make_server()
    with as_token("alice"):
        async with Client(mcp) as client:
            with pytest.raises(Exception):  # noqa: B017 - any error is fine, we inspect the log
                await client.call_tool("t" * 500, {})
    rec = next(r for r in audit_lines(buf) if r["method"] == "tools/call")
    assert len(rec["tool"]) <= 64


async def test_middleware_logging_goes_to_stderr_only(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("INFO")
    mcp = make_server()
    with as_token("alice"):
        async with Client(mcp) as client:
            await client.call_tool("whoami", {})
    out, err = capsys.readouterr()
    assert out == ""
    parsed = [json.loads(ln) for ln in err.splitlines()]
    assert any(r.get("event") == "mcp_request" and r.get("tool") == "whoami" for r in parsed)
