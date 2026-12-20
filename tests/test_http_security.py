"""HTTP security regression suite (plan Task 9; docs/threat-model.md).

These tests drive the *real* ASGI stack built by ``build_server`` / ``build_http_app`` (Host/Origin
guard -> body cap -> JWT verifier -> middleware -> per-tool scope check) through
``httpx.ASGITransport``, plus real ``python -m fastmcp_secure_server`` subprocesses for process
level behaviour. Every status code asserted is the *observed* FastMCP 4.2.10 behaviour recorded in
``docs/spike-notes.md``:

* 401 (+ bare ``WWW-Authenticate: Bearer``) for every authentication failure,
* 403 for a bad ``Origin`` and 421 for a bad ``Host`` — both **before** auth,
* 413 for an oversize body,
* scope / rate-limit / validation failures are **HTTP 200 + JSON-RPC errors**
  (``-32001`` unknown tool, ``-32000`` rate limit, ``-32602`` invalid params) — never 403/429.

Areas (numbers match the Task 9 brief): 1 unauthenticated, 2 token matrix, 3 Host/Origin,
4 body cap, 5 scopes, 6 subject isolation, 7 rate limit, 8 stateless, 9 /health + 404,
10 logging, 11 subprocess, 12 real ``fastmcp.Client``. Keys and tokens exist only in memory or
under pytest's ``tmp_path``.
"""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from fastmcp import Client, FastMCP
from fastmcp.client.transports import StreamableHttpTransport

from fastmcp_secure_server.logging_setup import configure_logging
from fastmcp_secure_server.server import build_http_app, build_server
from tests.helpers import (
    INIT,
    MCP_HEADERS,
    KeyPair,
    free_port,
    hs256_confusion_token,
    http_server_env,
    http_settings,
    make_keypair,
    mint_token,
    parse_body,
    rpc,
    serve_asgi,
    sign_claims,
    stop_process,
    unsigned_token,
    valid_claims,
    wait_for_health,
    write_public_key,
)

PROTOCOL = "2025-11-25"
ServeFactory = Callable[..., AbstractAsyncContextManager[httpx.AsyncClient]]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import os

    for name in list(os.environ):
        if name.startswith("FSS_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


@pytest.fixture(scope="module")
def keys() -> KeyPair:
    return make_keypair()


@pytest.fixture
def serve(tmp_path: Path, keys: KeyPair) -> ServeFactory:
    """``serve(**settings_overrides)`` -> async context manager yielding an in-process client."""

    @asynccontextmanager
    async def _serve(**overrides: Any) -> AsyncIterator[httpx.AsyncClient]:
        settings = http_settings(tmp_path, keys, **overrides)
        async with serve_asgi(build_http_app(settings, build_server(settings))) as client:
            yield client

    return _serve


def bearer(token: str, **extra: str) -> dict[str, str]:
    return {
        **MCP_HEADERS,
        "Authorization": f"Bearer {token}",
        "MCP-Protocol-Version": PROTOCOL,
        **extra,
    }


def token_for(
    keys: KeyPair, subject: str = "alice", scope: str = "server:read notes:read notes:write"
) -> str:
    return sign_claims(keys, valid_claims(subject=subject, scope=scope))


async def mcp_post(
    client: httpx.AsyncClient, token: str, method: str, params: dict[str, Any] | None = None
) -> httpx.Response:
    return await client.post("/mcp", json=rpc(method, params), headers=bearer(token))


async def tool_names(client: httpx.AsyncClient, token: str) -> set[str]:
    response = await mcp_post(client, token, "tools/list")
    assert response.status_code == 200
    return {t["name"] for t in parse_body(response)["result"]["tools"]}


async def call_tool(
    client: httpx.AsyncClient, token: str, name: str, arguments: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Call a tool; assert the HTTP layer says 200 (all tool-level failures are JSON-RPC errors)."""
    response = await mcp_post(
        client, token, "tools/call", {"name": name, "arguments": arguments or {}}
    )
    assert response.status_code == 200, response.text
    return parse_body(response)


def short(token: str) -> str:
    return token[:12] + "..."


# --- 1. unauthenticated -------------------------------------------------------------------------


async def test_valid_token_control_is_accepted(serve: ServeFactory, keys: KeyPair) -> None:
    """Positive control: the rejection tests below are not vacuous."""
    async with serve() as client:
        response = await client.post("/mcp", json=INIT, headers=bearer(token_for(keys)))
    assert response.status_code == 200


async def test_unauthenticated_post_is_401_with_bare_bearer_challenge(serve: ServeFactory) -> None:
    """Spike §5: 401, ``www-authenticate: Bearer`` (no realm/resource_metadata), empty body."""
    async with serve() as client:
        response = await client.post("/mcp", json=INIT, headers=MCP_HEADERS)
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.content == b""


@pytest.mark.parametrize("method", ["GET", "DELETE"])
async def test_other_methods_on_mcp_without_token_never_serve_anything(
    serve: ServeFactory, method: str
) -> None:
    """Observed (stateless mode): GET (SSE stream) is not routed at all -> 405 before auth;
    DELETE (session teardown) reaches the auth layer -> 401. Neither returns MCP data.
    """
    expected = {"GET": 405, "DELETE": 401}[method]
    async with serve() as client:
        response = await client.request(method, "/mcp", headers=MCP_HEADERS)
    assert response.status_code == expected
    assert "mcp-session-id" not in response.headers
    assert b"jsonrpc" not in response.content
    if expected == 401:
        assert response.headers["www-authenticate"].startswith("Bearer")


async def test_unauthenticated_tools_call_is_401_and_does_not_reach_tools(
    serve: ServeFactory,
) -> None:
    call = rpc("tools/call", {"name": "note_add", "arguments": {"text": "x"}})
    async with serve() as client:
        response = await client.post("/mcp", json=call, headers=MCP_HEADERS)
    assert response.status_code == 401
    assert response.content == b""


# --- 2. token rejection matrix ------------------------------------------------------------------


def _claims(keys: KeyPair, **changes: Any) -> dict[str, Any]:
    """Valid claims with ``changes`` applied; a ``None`` value removes the claim."""
    claims = valid_claims()
    for key, value in changes.items():
        if value is None:
            claims.pop(key, None)
        else:
            claims[key] = value
    return claims


def _expired(keys: KeyPair) -> str:
    now = int(time.time())
    return sign_claims(keys, _claims(keys, iat=now - 400, exp=now - 100))


def _ttl_too_long(keys: KeyPair) -> str:
    now = int(time.time())
    return sign_claims(keys, _claims(keys, iat=now, exp=now + 901))


REJECTED_TOKENS: dict[str, Callable[[KeyPair], str]] = {
    "expired": _expired,
    "wrong_aud": lambda k: sign_claims(k, _claims(k, aud="some-other-resource")),
    "wrong_iss": lambda k: sign_claims(k, _claims(k, iss="https://evil-issuer.example")),
    "alg_none": lambda k: unsigned_token(_claims(k)),
    "hs256_public_key_as_secret": lambda k: hs256_confusion_token(k, _claims(k)),
    "signed_by_other_rsa_key": lambda k: sign_claims(make_keypair(), _claims(k)),
    "missing_exp": lambda k: sign_claims(k, _claims(k, exp=None)),
    "ttl_over_900s": _ttl_too_long,
    "missing_sub": lambda k: sign_claims(k, _claims(k, sub=None)),
    "garbage": lambda k: "this-is-not-a-jwt",
}


@pytest.mark.parametrize("case", list(REJECTED_TOKENS))
async def test_bad_token_is_401_over_http(serve: ServeFactory, keys: KeyPair, case: str) -> None:
    """ADR 0005 / spike §1: every verifier rejection surfaces as HTTP 401 (T4, T5, T6)."""
    token = REJECTED_TOKENS[case](keys)
    async with serve() as client:
        response = await client.post("/mcp", json=INIT, headers=bearer(token))
        tools = await client.post("/mcp", json=rpc("tools/list"), headers=bearer(token))
    for r in (response, tools):
        assert r.status_code == 401, (case, r.text)
        assert r.headers["www-authenticate"].startswith("Bearer")
        assert token not in r.text  # the token is never echoed back
        assert "Traceback" not in r.text
        assert len(r.content) < 600  # generic body, not a diagnostic dump


# (headers, query params) variants of the credential itself, built from a *valid* token so the
# only defect is how it is presented.
CREDENTIAL_VARIANTS: dict[str, Callable[[str], tuple[dict[str, str], dict[str, str]]]] = {
    "basic_scheme": lambda t: ({"Authorization": f"Basic {t}"}, {}),
    "empty_bearer": lambda t: ({"Authorization": "Bearer "}, {}),
    "bearer_no_space": lambda t: ({"Authorization": "Bearer"}, {}),
    "token_without_scheme": lambda t: ({"Authorization": t}, {}),
    "token_in_query_string": lambda t: ({}, {"access_token": t}),
    "token_in_other_header": lambda t: ({"X-Access-Token": t}, {}),
}


@pytest.mark.parametrize("case", list(CREDENTIAL_VARIANTS))
async def test_wrongly_presented_credential_is_401(
    serve: ServeFactory, keys: KeyPair, case: str
) -> None:
    token = token_for(keys)
    headers, params = CREDENTIAL_VARIANTS[case](token)
    async with serve() as client:
        response = await client.post(
            "/mcp", json=INIT, headers={**MCP_HEADERS, **headers}, params=params
        )
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")


@pytest.mark.parametrize("scheme", ["bearer", "BEARER", "bEaReR"])
async def test_lowercase_scheme_with_bad_token_is_401(
    serve: ServeFactory, keys: KeyPair, scheme: str
) -> None:
    """A non-canonical scheme spelling never turns a bad token into an accepted one."""
    bad = sign_claims(make_keypair(), valid_claims())
    async with serve() as client:
        response = await client.post(
            "/mcp", json=INIT, headers={**MCP_HEADERS, "Authorization": f"{scheme} {bad}"}
        )
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")


async def test_lowercase_scheme_with_valid_token_is_accepted_rfc_9110(
    serve: ServeFactory, keys: KeyPair
) -> None:
    """DEVIATION from the Task 9 brief (which expected 401): the mcp SDK bearer backend matches
    the scheme case-insensitively, as RFC 9110 §11.1 requires. This is not a bypass — signature,
    iss/aud/exp/ttl/sub are all still enforced (see the test above) — so we assert what is
    observed rather than force a stricter-than-RFC rejection. Empty credentials stay 401.
    """
    token = token_for(keys)
    async with serve() as client:
        ok = await client.post(
            "/mcp", json=INIT, headers={**MCP_HEADERS, "Authorization": f"bearer {token}"}
        )
        empty = await client.post(
            "/mcp", json=INIT, headers={**MCP_HEADERS, "Authorization": "bearer "}
        )
    assert ok.status_code == 200
    assert empty.status_code == 401


# --- 3. Host / Origin guard ---------------------------------------------------------------------


async def test_bad_origin_is_403_without_any_token(serve: ServeFactory) -> None:
    """Spike §4: guard runs BEFORE auth, so no token is needed to see the 403 (T2)."""
    async with serve() as client:
        response = await client.post(
            "/mcp", json=INIT, headers={**MCP_HEADERS, "Origin": "http://evil.example"}
        )
    assert response.status_code == 403
    assert "www-authenticate" not in response.headers  # not an auth failure


async def test_bad_origin_is_403_even_with_valid_token(serve: ServeFactory, keys: KeyPair) -> None:
    async with serve() as client:
        response = await client.post(
            "/mcp", json=INIT, headers=bearer(token_for(keys), Origin="http://evil.example")
        )
    assert response.status_code == 403


@pytest.mark.parametrize(
    "origin", ["null", "http://127.0.0.1.evil.example", "http://localhost.evil.example"]
)
async def test_tricky_origins_are_403(serve: ServeFactory, origin: str) -> None:
    async with serve() as client:
        response = await client.post("/mcp", json=INIT, headers={**MCP_HEADERS, "Origin": origin})
    assert response.status_code == 403


async def test_bad_host_is_421_without_any_token(serve: ServeFactory) -> None:
    """Spike §4 / plan correction 2: bad Host is 421 ``Misdirected Request``, not 403 (T2)."""
    async with serve() as client:
        response = await client.post(
            "/mcp", json=INIT, headers={**MCP_HEADERS, "Host": "evil.example"}
        )
    assert response.status_code == 421
    assert "www-authenticate" not in response.headers


async def test_bad_host_is_421_even_with_valid_token(serve: ServeFactory, keys: KeyPair) -> None:
    async with serve() as client:
        response = await client.post(
            "/mcp", json=INIT, headers=bearer(token_for(keys), Host="host.docker.internal:8000")
        )
    assert response.status_code == 421


async def test_allowed_origin_passes_guard_and_reaches_auth(
    serve: ServeFactory, keys: KeyPair
) -> None:
    async with serve(allowed_origins=["https://app.example"]) as client:
        anon = await client.post(
            "/mcp", json=INIT, headers={**MCP_HEADERS, "Origin": "https://app.example"}
        )
        authed = await client.post(
            "/mcp", json=INIT, headers=bearer(token_for(keys), Origin="https://app.example")
        )
        other = await client.post(
            "/mcp", json=INIT, headers=bearer(token_for(keys), Origin="https://other.example")
        )
    assert anon.status_code == 401  # got past the guard; stopped by auth, not 403
    assert authed.status_code == 200
    assert other.status_code == 403  # not in the allow-list


async def test_origin_not_in_allow_list_is_403_without_configuration(
    serve: ServeFactory, keys: KeyPair
) -> None:
    """With no ``allowed_origins`` a non-loopback browser origin is refused."""
    async with serve() as client:
        response = await client.post(
            "/mcp", json=INIT, headers=bearer(token_for(keys), Origin="https://app.example")
        )
    assert response.status_code == 403


async def test_loopback_origin_on_any_port_passes_guard_residual_risk(
    serve: ServeFactory, keys: KeyPair
) -> None:
    """ACCEPTED RESIDUAL RISK (threat model T2, spike §4): loopback Origins on *any* port pass.

    Even with ``allowed_origins`` set to something else, ``Origin: http://localhost:3000`` is
    accepted when the Host is loopback. A web page served from another loopback port can
    therefore reach the endpoint; it is still stopped by the bearer token (401 without it).
    If FastMCP ever tightens this, update the threat model and this test together.
    """
    for allowed in ([], ["https://app.example"]):
        async with serve(allowed_origins=allowed) as client:
            origin = {"Origin": "http://localhost:3000"}
            anon = await client.post("/mcp", json=INIT, headers={**MCP_HEADERS, **origin})
            authed = await client.post("/mcp", json=INIT, headers=bearer(token_for(keys), **origin))
        assert anon.status_code == 401  # passed the guard, rejected by auth
        assert authed.status_code == 200


async def test_host_port_is_not_enforced_residual_risk(serve: ServeFactory, keys: KeyPair) -> None:
    """Spike §4: ports in ``Host`` are ignored (``127.0.0.1:9999`` passes). Documented T2 risk."""
    async with serve() as client:
        response = await client.post(
            "/mcp", json=INIT, headers=bearer(token_for(keys), Host="127.0.0.1:9999")
        )
    assert response.status_code == 200


async def test_http_app_passes_host_origin_protection_true_explicitly(
    tmp_path: Path, keys: KeyPair, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression: ``http_app()`` defaults the guard to OFF (spike §4) so we must opt in."""
    captured: dict[str, Any] = {}
    original = FastMCP.http_app

    def spy(self: FastMCP, *args: Any, **kwargs: Any) -> Any:
        captured.update(kwargs)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(FastMCP, "http_app", spy)
    settings = http_settings(tmp_path, keys)
    build_http_app(settings, build_server(settings))
    assert captured["host_origin_protection"] is True
    assert captured["stateless_http"] is True
    assert captured["max_request_body_size"] == settings.max_body_bytes


async def test_control_library_default_http_app_has_no_guard(tmp_path: Path, keys: KeyPair) -> None:
    """Control for the regression above: a bare ``http_app()`` lets a bad Origin through to auth."""
    settings = http_settings(tmp_path, keys)
    app = build_server(settings).http_app(path="/mcp", stateless_http=True)
    async with serve_asgi(app) as client:
        response = await client.post(
            "/mcp", json=INIT, headers={**MCP_HEADERS, "Origin": "http://evil.example"}
        )
    assert response.status_code == 401  # NOT 403: this is the hole build_http_app closes


# --- 4. body size cap ---------------------------------------------------------------------------


def _echo_body(message_len: int, pad: int = 0) -> bytes:
    call = rpc("tools/call", {"name": "echo", "arguments": {"message": "x" * message_len}})
    return json.dumps(call).encode() + b" " * pad  # trailing JSON whitespace keeps it valid


async def test_body_over_cap_is_413_and_just_under_succeeds(
    serve: ServeFactory, keys: KeyPair
) -> None:
    """Spike §5 / T10: > ``max_body_bytes`` -> 413 (with a valid token); just under -> 200."""
    cap = len(_echo_body(500))  # the largest echo message the tool accepts
    async with serve(max_body_bytes=cap) as client:
        headers = bearer(token_for(keys))
        at_cap = await client.post("/mcp", content=_echo_body(500), headers=headers)
        under = await client.post("/mcp", content=_echo_body(499), headers=headers)
        over = await client.post("/mcp", content=_echo_body(500, pad=1), headers=headers)
        far_over = await client.post("/mcp", content=_echo_body(500, pad=10_000), headers=headers)
    assert len(_echo_body(499)) == cap - 1 and len(_echo_body(500, pad=1)) == cap + 1
    assert under.status_code == 200
    assert parse_body(under)["result"]["structuredContent"] == {"message": "x" * 499}
    assert at_cap.status_code == 200  # the cap is inclusive
    assert over.status_code == 413
    assert far_over.status_code == 413
    assert "x" * 50 not in over.text  # body is not reflected


async def test_chunked_oversize_body_without_content_length_is_413(
    serve: ServeFactory, keys: KeyPair
) -> None:
    """Closes the threat-model T10 "not tested" gap: the cap also holds when the client sends
    ``Transfer-Encoding: chunked`` (no ``Content-Length`` to pre-check).
    """
    cap = len(_echo_body(500))
    payload = _echo_body(500, pad=5000)

    async def chunks() -> AsyncIterator[bytes]:
        for i in range(0, len(payload), 700):
            yield payload[i : i + 700]

    async with serve(max_body_bytes=cap) as client:
        request = client.build_request(
            "POST", "/mcp", content=chunks(), headers=bearer(token_for(keys))
        )
        assert "content-length" not in request.headers  # genuinely chunked
        response = await client.send(request)
    assert response.status_code == 413


async def test_oversize_body_without_token_is_401_not_413(serve: ServeFactory) -> None:
    """Spike §5: auth runs before the cap is consulted for unauthenticated callers."""
    async with serve(max_body_bytes=500) as client:
        response = await client.post("/mcp", content=_echo_body(500, pad=2000), headers=MCP_HEADERS)
    assert response.status_code == 401


# --- 5. scope enforcement -----------------------------------------------------------------------


async def test_read_only_server_scope_hides_and_blocks_note_tools(
    serve: ServeFactory, keys: KeyPair
) -> None:
    """Spike §2 / ADR 0004 / T7: hidden from tools/list; call -> HTTP 200 + JSON-RPC -32001."""
    token = token_for(keys, scope="server:read")
    async with serve() as client:
        names = await tool_names(client, token)
        add = await call_tool(client, token, "note_add", {"text": "nope"})
        listed = await call_tool(client, token, "note_list")
        who = await call_tool(client, token, "whoami")
    assert names == {"whoami", "echo"}
    assert "note_add" not in names and "note_list" not in names
    for body in (add, listed):
        assert "result" not in body
        assert body["error"]["code"] == -32001
        assert "Unknown tool" in body["error"]["message"]
    assert who["result"]["structuredContent"]["scopes"] == ["server:read"]


async def test_token_without_scopes_lists_no_tools_but_can_initialize(
    serve: ServeFactory, keys: KeyPair
) -> None:
    token = token_for(keys, scope="")
    async with serve() as client:
        init = await client.post("/mcp", json=INIT, headers=bearer(token))
        names = await tool_names(client, token)
        call = await call_tool(client, token, "whoami")
    assert init.status_code == 200  # scopes are per-tool, not verifier-level (spike §2)
    assert names == set()
    assert call["error"]["code"] == -32001


async def test_notes_write_only_can_add_but_not_list(serve: ServeFactory, keys: KeyPair) -> None:
    token = token_for(keys, scope="notes:write")
    async with serve() as client:
        names = await tool_names(client, token)
        added = await call_tool(client, token, "note_add", {"text": "write-only"})
        listed = await call_tool(client, token, "note_list")
    assert names == {"note_add"}
    assert re.fullmatch(r"[A-Za-z0-9_-]{16,}", added["result"]["structuredContent"]["id"])
    assert listed["error"]["code"] == -32001


async def test_notes_read_only_can_list_but_not_add(serve: ServeFactory, keys: KeyPair) -> None:
    token = token_for(keys, scope="notes:read")
    async with serve() as client:
        names = await tool_names(client, token)
        added = await call_tool(client, token, "note_add", {"text": "nope"})
        listed = await call_tool(client, token, "note_list")
    assert names == {"note_list"}
    assert added["error"]["code"] == -32001
    assert listed["result"]["structuredContent"] == {"notes": []}


async def test_unknown_scopes_grant_nothing(serve: ServeFactory, keys: KeyPair) -> None:
    token = token_for(keys, scope="admin notes:* *")
    async with serve() as client:
        assert await tool_names(client, token) == set()


# --- 6. cross-subject isolation -----------------------------------------------------------------


async def test_notes_are_isolated_between_subjects(serve: ServeFactory, keys: KeyPair) -> None:
    """T8: ``sub`` comes from the verified token; bob never sees alice's notes."""
    alice, bob = token_for(keys, "alice"), token_for(keys, "bob")
    async with serve() as client:
        first = await call_tool(client, alice, "note_add", {"text": "alice-secret-1"})
        second = await call_tool(client, alice, "note_add", {"text": "alice-secret-2"})
        bob_before = await call_tool(client, bob, "note_list")
        await call_tool(client, bob, "note_add", {"text": "bob-note"})
        bob_after = await call_tool(client, bob, "note_list")
        alice_list = await call_tool(client, alice, "note_list")

    ids = [first["result"]["structuredContent"]["id"], second["result"]["structuredContent"]["id"]]
    assert all(re.fullmatch(r"[A-Za-z0-9_-]{16,}", i) for i in ids)  # url-safe, >= 16 chars
    assert ids[0] != ids[1]
    assert bob_before["result"]["structuredContent"] == {"notes": []}
    bob_texts = {n["text"] for n in bob_after["result"]["structuredContent"]["notes"]}
    assert bob_texts == {"bob-note"}
    assert "alice-secret" not in json.dumps(bob_after)
    alice_texts = {n["text"] for n in alice_list["result"]["structuredContent"]["notes"]}
    assert alice_texts == {"alice-secret-1", "alice-secret-2"}
    assert {n["id"] for n in alice_list["result"]["structuredContent"]["notes"]} == set(ids)


@pytest.mark.parametrize("field", ["subject", "sub", "client_id", "user"])
async def test_subject_in_tool_arguments_is_rejected_as_invalid_params(
    serve: ServeFactory, keys: KeyPair, field: str
) -> None:
    """Spike §5 ``strict_input_validation``: unknown args -> -32602; identity is never an arg."""
    alice, bob = token_for(keys, "alice"), token_for(keys, "bob")
    async with serve() as client:
        await call_tool(client, alice, "note_add", {"text": "alice-private"})
        spoof_list = await call_tool(client, bob, "note_list", {field: "alice"})
        spoof_add = await call_tool(client, bob, "note_add", {"text": "planted", field: "alice"})
        alice_list = await call_tool(client, alice, "note_list")
        bob_list = await call_tool(client, bob, "note_list")
    for body in (spoof_list, spoof_add):
        assert body["error"]["code"] == -32602
        assert "alice-private" not in json.dumps(body)
    assert [n["text"] for n in alice_list["result"]["structuredContent"]["notes"]] == [
        "alice-private"
    ]  # nothing planted into alice's notes
    assert bob_list["result"]["structuredContent"] == {"notes": []}


# --- 7. per-subject rate limit ------------------------------------------------------------------


async def test_rate_limit_is_per_subject_and_a_json_rpc_error(
    serve: ServeFactory, keys: KeyPair
) -> None:
    """Spike §5 / ADR 0006 / T9: HTTP 200 + -32000 (not 429); bob has his own bucket."""
    alice, bob = token_for(keys, "alice"), token_for(keys, "bob")
    async with serve(rate_limit_burst=3, rate_limit_per_second=0.001) as client:
        responses = [
            await mcp_post(client, alice, "tools/call", {"name": "whoami", "arguments": {}})
            for _ in range(6)
        ]
        bob_response = await mcp_post(
            client, bob, "tools/call", {"name": "whoami", "arguments": {}}
        )
    assert [r.status_code for r in responses] == [200] * 6  # never 429
    assert all("retry-after" not in r.headers for r in responses)
    bodies = [parse_body(r) for r in responses]
    assert all("result" in b for b in bodies[:3])
    for body in bodies[3:]:
        assert body["error"]["code"] == -32000
        assert "Rate limit exceeded" in body["error"]["message"]
    assert bob_response.status_code == 200
    assert parse_body(bob_response)["result"]["structuredContent"]["subject"] == "bob"


async def test_unauthenticated_flood_does_not_consume_a_subjects_budget(
    serve: ServeFactory, keys: KeyPair
) -> None:
    """Auth runs first (spike §5): 401s never reach the limiter, so they cannot starve alice."""
    alice = token_for(keys, "alice")
    async with serve(rate_limit_burst=3, rate_limit_per_second=0.001) as client:
        for _ in range(10):
            flood = await client.post("/mcp", json=INIT, headers=MCP_HEADERS)
            assert flood.status_code == 401
        bad = bearer(sign_claims(make_keypair(), valid_claims()))
        for _ in range(10):
            assert (await client.post("/mcp", json=INIT, headers=bad)).status_code == 401
        ok = [
            await mcp_post(client, alice, "tools/call", {"name": "whoami", "arguments": {}})
            for _ in range(3)
        ]
    assert all("result" in parse_body(r) for r in ok)


# --- 8. stateless -------------------------------------------------------------------------------


async def test_initialize_is_stateless_and_accepts_2025_11_25(
    serve: ServeFactory, keys: KeyPair
) -> None:
    """ADR 0003 / spike §3 (T8): no ``Mcp-Session-Id``; 2025-11-25 is negotiated as-is."""
    async with serve() as client:
        response = await client.post("/mcp", json=INIT, headers=bearer(token_for(keys)))
    assert response.status_code == 200
    assert "mcp-session-id" not in response.headers
    result = parse_body(response)["result"]
    assert result["protocolVersion"] == "2025-11-25"
    assert result["serverInfo"]["name"] == "fastmcp-secure-server"


async def test_older_and_unknown_protocol_versions_negotiate_down(
    serve: ServeFactory, keys: KeyPair
) -> None:
    """Spike §3: 2025-06-18 is honoured; an unknown/future version gets 2025-11-25."""
    token = token_for(keys)
    seen: dict[str, str] = {}
    async with serve() as client:
        for wanted in ("2025-06-18", "2026-07-28", "1999-01-01"):
            init = rpc(
                "initialize",
                {
                    "protocolVersion": wanted,
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "0"},
                },
            )
            headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}
            response = await client.post("/mcp", json=init, headers=headers)
            assert response.status_code == 200
            assert "mcp-session-id" not in response.headers
            seen[wanted] = parse_body(response)["result"]["protocolVersion"]
    assert seen == {
        "2025-06-18": "2025-06-18",
        "2026-07-28": "2025-11-25",
        "1999-01-01": "2025-11-25",
    }


async def test_tool_calls_work_without_any_session_header(
    serve: ServeFactory, keys: KeyPair
) -> None:
    async with serve() as client:
        response = await mcp_post(
            client, token_for(keys), "tools/call", {"name": "whoami", "arguments": {}}
        )
    assert response.status_code == 200
    assert "mcp-session-id" not in response.headers


# --- 9. /health and unknown paths ---------------------------------------------------------------


async def test_health_is_public_exact_body_and_leaks_nothing(serve: ServeFactory) -> None:
    """T19 / spike §5: unauthenticated 200 ``{"status":"ok"}``; no version-bearing headers."""
    async with serve() as client:
        response = await client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.content.replace(b" ", b"") == b'{"status":"ok"}'
    names = {k.lower() for k in response.headers}
    assert "server" not in names
    assert "x-powered-by" not in names
    assert "www-authenticate" not in names


async def test_post_health_is_405(serve: ServeFactory) -> None:
    async with serve() as client:
        response = await client.post("/health", json={})
    assert response.status_code == 405


async def test_health_is_host_and_origin_guarded(serve: ServeFactory) -> None:
    """The guard covers custom routes too (spike §4): bad Host 421, bad Origin 403."""
    async with serve() as client:
        bad_host = await client.get("/health", headers={"Host": "evil.example"})
        bad_origin = await client.get("/health", headers={"Origin": "http://evil.example"})
    assert bad_host.status_code == 421
    assert bad_origin.status_code == 403


@pytest.mark.parametrize(
    "path", ["/nope", "/admin", "/mcp/../etc/passwd", "/.well-known/oauth-protected-resource"]
)
async def test_unknown_path_is_404_without_stack_trace(serve: ServeFactory, path: str) -> None:
    async with serve() as client:
        response = await client.get(path)
    assert response.status_code == 404
    for needle in ("Traceback", 'File "', "/Users/", "site-packages", "fastmcp"):
        assert needle not in response.text


async def test_unknown_path_with_bad_host_is_still_421(serve: ServeFactory) -> None:
    async with serve() as client:
        response = await client.get("/nope", headers={"Host": "evil.example"})
    assert response.status_code == 421


# --- 10. logging over the real stack ------------------------------------------------------------


async def test_logs_never_contain_tokens_headers_or_note_text(
    serve_logged: tuple[ServeFactory, io.StringIO], keys: KeyPair
) -> None:
    """T12 / T11: stderr-style JSON logs hold subject + tool name, never secrets or payloads."""
    serve, buf = serve_logged
    good = token_for(keys, "alice")
    wrong_iss = sign_claims(keys, _claims(keys, iss="https://untrusted-issuer.example"))
    garbage = "garbage-" + "A1b2C3d4" * 6
    expired = _expired(keys)
    note_body = "my-very-private-note-text-31415"
    async with serve() as client:
        add = await call_tool(client, good, "note_add", {"text": note_body})
        assert "result" in add
        for bad in (wrong_iss, garbage, expired):
            response = await client.post("/mcp", json=INIT, headers=bearer(bad))
            assert response.status_code == 401
        await call_tool(client, good, "note_list")
        await call_tool(client, good, "no_such_tool")

    text = buf.getvalue()
    assert text.strip(), "expected log output"
    records = [json.loads(line) for line in text.splitlines() if line.strip()]  # all JSON lines

    for secret in (good, wrong_iss, garbage, expired):
        assert secret not in text, short(secret)
    assert "eyJ" not in text
    assert f"Bearer {good[:20]}" not in text
    assert not re.search(r"bearer\s+[A-Za-z0-9._~+/=-]{15,}", text, re.IGNORECASE)
    assert "untrusted-issuer.example" not in text  # offending iss is scrubbed (spike §5)
    assert note_body not in text  # note payload is never logged

    audit = [r for r in records if r["logger"] == "fastmcp_secure_server.audit"]
    adds = [r for r in audit if r.get("tool") == "note_add"]
    assert len(adds) == 1
    assert adds[0]["subject"] == "alice"
    assert adds[0]["method"] == "tools/call"
    assert adds[0]["outcome"] == "ok"
    assert "arg_bytes" in adds[0]  # size only, not content
    assert any(r.get("tool") == "note_list" and r["subject"] == "alice" for r in audit)
    unknown = [r for r in audit if r.get("tool") == "no_such_tool"]
    assert unknown and unknown[0]["outcome"] == "error"
    assert unknown[0].get("error_code") == -32001
    # the rejected tokens left a trace for operators, without the token itself
    assert any("rejected" in r["msg"].lower() for r in records)


@pytest.fixture
def serve_logged(serve: ServeFactory, isolated_logging: None) -> tuple[ServeFactory, io.StringIO]:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)  # before the app is built, like ``__main__`` does
    return serve, buf


# --- 11 + 12. real subprocess -------------------------------------------------------------------


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _spawn(
    tmp_path: Path, env: dict[str, str], *args: str
) -> tuple[subprocess.Popen[Any], Path, Path]:
    out_path, err_path = tmp_path / "server.stdout", tmp_path / "server.stderr"
    with out_path.open("w") as out_f, err_path.open("w") as err_f:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, test-controlled
            [sys.executable, "-m", "fastmcp_secure_server", *args],
            stdout=out_f,
            stderr=err_f,
            env=env,
            cwd=tmp_path,
        )
    return proc, out_path, err_path


def _json_lines(text: str) -> list[dict[str, Any]]:
    lines = [line for line in text.splitlines() if line.strip()]
    return [json.loads(line) for line in lines]  # raises on any non-JSON stderr line


def test_subprocess_stdout_empty_stderr_json_and_no_secret_in_logs(
    tmp_path: Path, keys: KeyPair
) -> None:
    key_file = write_public_key(tmp_path, keys)
    port = free_port()
    good = token_for(keys, "alice")
    bad = sign_claims(make_keypair(), valid_claims())
    note_body = "subprocess-private-note-27182"
    base = f"http://127.0.0.1:{port}"
    proc, out_path, err_path = _spawn(tmp_path, http_server_env(key_file, port))
    try:
        wait_for_health(proc, port)
        h = {**bearer(good), "Accept": "application/json, text/event-stream"}
        call = rpc("tools/call", {"name": "note_add", "arguments": {"text": note_body}})
        assert httpx.post(f"{base}/mcp", json=call, headers=h, timeout=10).status_code == 200
        assert (
            httpx.post(f"{base}/mcp", json=INIT, headers=bearer(bad), timeout=10).status_code == 401
        )
        assert (
            httpx.post(f"{base}/mcp", json=INIT, headers=MCP_HEADERS, timeout=10).status_code == 401
        )
        health = httpx.get(f"{base}/health", timeout=5)
        assert "server" not in {k.lower() for k in health.headers}  # uvicorn Server header off
    finally:
        stop_process(proc)

    assert _read(out_path) == ""  # nothing on stdout, including uvicorn access logs
    err = _read(err_path)
    records = _json_lines(err)
    assert all({"ts", "level", "logger", "msg"} <= r.keys() for r in records)
    for secret in (good, bad):
        assert secret not in err
    assert "eyJ" not in err
    assert note_body not in err
    assert any(
        r["logger"] == "fastmcp_secure_server.audit"
        and r.get("tool") == "note_add"
        and r.get("subject") == "alice"
        for r in records
    )


def test_subprocess_refuses_nonloopback_bind_without_flag(tmp_path: Path, keys: KeyPair) -> None:
    """T1 / ADR 0002: ``FSS_HOST=0.0.0.0`` without ``--allow-nonloopback`` exits 2, no server."""
    key_file = write_public_key(tmp_path, keys)
    port = free_port()
    proc = subprocess.run(  # noqa: S603 - fixed argv, test-controlled
        [sys.executable, "-m", "fastmcp_secure_server"],
        env=http_server_env(key_file, port, host="0.0.0.0"),  # noqa: S104 - the point of the test
        capture_output=True,
        text=True,
        timeout=60,
        cwd=tmp_path,
        check=False,
    )
    assert proc.returncode == 2
    assert proc.stdout == ""
    assert proc.stderr.startswith("error:")
    assert "FSS_ALLOW_NONLOOPBACK" in proc.stderr
    assert str(key_file) not in proc.stderr  # settings are named, values are not echoed
    with pytest.raises(httpx.TransportError):
        httpx.get(f"http://127.0.0.1:{port}/health", timeout=1)


def test_subprocess_nonloopback_with_flag_warns_cleartext_and_keeps_guard_on(
    tmp_path: Path, keys: KeyPair
) -> None:
    """With the flag it starts, warns on stderr, and the Host/Origin guard still applies.

    ``host_origin_protection="auto"`` would leave the guard off on a ``0.0.0.0`` bind
    (spike §4, source-read); this proves the explicit ``True`` holds in the real process.
    """
    key_file = write_public_key(tmp_path, keys)
    port = free_port()
    env = http_server_env(key_file, port, host="0.0.0.0")  # noqa: S104 - the point of the test
    proc, out_path, err_path = _spawn(tmp_path, env, "--allow-nonloopback")
    base = f"http://127.0.0.1:{port}"
    try:
        wait_for_health(proc, port)
        evil_origin = httpx.post(
            f"{base}/mcp", json=INIT, headers={**MCP_HEADERS, "Origin": "http://evil.example"}
        )
        evil_host = httpx.get(f"{base}/health", headers={"Host": "evil.example"})
        anon = httpx.post(f"{base}/mcp", json=INIT, headers=MCP_HEADERS)
    finally:
        stop_process(proc)

    assert (evil_origin.status_code, evil_host.status_code, anon.status_code) == (403, 421, 401)
    assert _read(out_path) == ""
    records = _json_lines(_read(err_path))
    warnings = [r for r in records if r["level"] == "WARNING" and "CLEARTEXT" in r["msg"]]
    assert len(warnings) == 1
    assert any(r["msg"] == "listening" and r.get("port") == port for r in records)


async def test_fastmcp_client_against_real_subprocess_server(tmp_path: Path, keys: KeyPair) -> None:
    """Modern ``fastmcp.Client`` over real HTTP: bearer token via ``auth=``, list tools, whoami.

    Observation (this venv, fastmcp 4.2.10 / mcp 2.4.0): ``Client.protocol_version`` is exposed and
    the client negotiates **2026-07-28** (the handshake-less per-request wire, spike §3) against
    this server; list_tools/call_tool work, and ``whoami`` reports the token's subject.
    """
    key_file = write_public_key(tmp_path, keys)
    port = free_port()
    token = token_for(keys, "carol")
    proc, out_path, _ = _spawn(tmp_path, http_server_env(key_file, port))
    try:
        wait_for_health(proc, port)
        transport = StreamableHttpTransport(f"http://127.0.0.1:{port}/mcp", auth=token)
        async with Client(transport) as client:
            tools = await client.list_tools()
            who = await client.call_tool("whoami")
            protocol = client.protocol_version
            added = await client.call_tool("note_add", {"text": "from fastmcp client"})
            notes = await client.call_tool("note_list")
    finally:
        stop_process(proc)

    assert {t.name for t in tools} == {"whoami", "echo", "note_add", "note_list"}
    assert who.structured_content is not None
    assert who.structured_content["subject"] == "carol"
    assert who.structured_content["transport"] == "http"
    assert added.structured_content is not None and notes.structured_content is not None
    assert [n["id"] for n in notes.structured_content["notes"]] == [added.structured_content["id"]]
    assert protocol == "2026-07-28"
    assert _read(out_path) == ""


async def test_fastmcp_client_with_bad_token_is_rejected(tmp_path: Path, keys: KeyPair) -> None:
    key_file = write_public_key(tmp_path, keys)
    port = free_port()
    proc, _, _ = _spawn(tmp_path, http_server_env(key_file, port))
    try:
        wait_for_health(proc, port)
        wrong = mint_token(make_keypair())
        transport = StreamableHttpTransport(f"http://127.0.0.1:{port}/mcp", auth=wrong)
        with pytest.raises(Exception) as excinfo:  # noqa: B017, PT011 - type is library-specific
            async with Client(transport) as client:
                await client.list_tools()
    finally:
        stop_process(proc)
    assert wrong not in str(excinfo.value)
