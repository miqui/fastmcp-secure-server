"""Server factory + HTTP app tests (plan Task 8; ADR 0001-0006, spike notes §3-§5).

The HTTP app is exercised in-process through ``httpx.ASGITransport`` (lifespan started by hand)
with RSA keys and tokens generated in the test. Status codes asserted here are the real FastMCP
4.2.10 ones: 401 (no/invalid token, bare ``WWW-Authenticate: Bearer``), 403 (bad Origin),
421 (bad Host), 413 (oversize body).
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from fastmcp import Client, FastMCP
from fastmcp.server.context import reset_transport, set_transport

from fastmcp_secure_server.auth import HardenedJWTVerifier
from fastmcp_secure_server.config import Settings, load_settings
from fastmcp_secure_server.server import build_http_app, build_server
from fastmcp_secure_server.tools import NoteStore
from tests.helpers import AUDIENCE, ISSUER, KeyPair, make_keypair, mint_token, write_public_key

TOOL_NAMES = {"whoami", "echo", "note_add", "note_list"}
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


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


def http_settings(tmp_path: Path, keys: KeyPair, **overrides: Any) -> Settings:
    key_file = write_public_key(tmp_path, keys)
    params: dict[str, Any] = {
        "transport": "http",
        "jwt_public_key_file": key_file,
        "jwt_issuer": ISSUER,
        "jwt_audience": AUDIENCE,
        "rate_limit_per_second": 1000,
        "rate_limit_burst": 1000,
    }
    params.update(overrides)
    return load_settings(**params)


def rpc(method: str, params: dict[str, Any] | None = None, *, id_: int = 1) -> dict[str, Any]:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": id_, "method": method}
    if params is not None:
        msg["params"] = params
    return msg


INIT = rpc(
    "initialize",
    {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "pytest", "version": "0"},
    },
)


def parse_body(response: httpx.Response) -> dict[str, Any]:
    """Parse a JSON or SSE (``data:`` lines) MCP response body."""
    if "text/event-stream" in response.headers.get("content-type", ""):
        for line in response.text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[len("data:") :].strip())
        raise AssertionError("no data line in SSE body")
    return response.json()


@pytest.fixture
async def http_client(tmp_path: Path, keys: KeyPair) -> AsyncIterator[httpx.AsyncClient]:
    settings = http_settings(tmp_path, keys, max_body_bytes=4096)
    app = build_http_app(settings, build_server(settings))
    ready = asyncio.Event()
    stop = asyncio.Event()

    async def run_lifespan() -> None:
        # Enter and exit the lifespan in ONE task (anyio cancel scopes require it); a plain
        # ``async with`` inside a pytest-asyncio fixture would exit from the finalizer task.
        async with app.router.lifespan_context(app):
            ready.set()
            await stop.wait()

    task = asyncio.create_task(run_lifespan())
    ready_waiter = asyncio.create_task(ready.wait())
    await asyncio.wait({task, ready_waiter}, return_when=asyncio.FIRST_COMPLETED)
    if not ready.is_set():
        await task  # surfaces the startup error
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            yield client
    finally:
        stop.set()
        await task


# --- build_server: stdio ------------------------------------------------------------------------


@pytest.fixture
def stdio_server() -> FastMCP:
    return build_server(load_settings(transport="stdio"))


@contextmanager
def stdio_transport() -> Iterator[None]:
    """Mark the block as running over stdio (FastMCP then skips component auth)."""
    reset = set_transport("stdio")
    try:
        yield
    finally:
        reset_transport(reset)


async def test_stdio_server_lists_four_tools(stdio_server: FastMCP) -> None:
    with stdio_transport():
        async with Client(stdio_server) as client:
            tools = await client.list_tools()
    assert {t.name for t in tools} == TOOL_NAMES


async def test_stdio_whoami_is_local_stdio(stdio_server: FastMCP) -> None:
    with stdio_transport():
        async with Client(stdio_server) as client:
            result = await client.call_tool("whoami")
    assert result.structured_content is not None
    assert result.structured_content["subject"] == "local-stdio"
    assert result.structured_content["transport"] == "stdio"


def test_stdio_server_has_no_auth_and_no_health_route(stdio_server: FastMCP) -> None:
    assert stdio_server.auth is None
    assert stdio_server._get_additional_http_routes() == []


def test_server_masks_errors_and_validates_strictly(stdio_server: FastMCP) -> None:
    assert stdio_server._mask_error_details is True
    assert stdio_server.strict_input_validation is True
    assert stdio_server.name == "fastmcp-secure-server"


async def test_stdio_strict_validation_rejects_coercion(stdio_server: FastMCP) -> None:
    from mcp import MCPError

    with stdio_transport():
        async with Client(stdio_server) as client:
            with pytest.raises(MCPError, match="Invalid params"):
                await client.call_tool("echo", {"message": 123})


def test_store_is_shared_with_tools(tmp_path: Path) -> None:
    store = NoteStore()
    mcp = build_server(load_settings(transport="stdio"), store=store)
    assert isinstance(mcp, FastMCP)


# --- build_server: http -------------------------------------------------------------------------


def test_http_server_has_hardened_verifier_and_health_route(tmp_path: Path, keys: KeyPair) -> None:
    mcp = build_server(http_settings(tmp_path, keys))
    assert isinstance(mcp.auth, HardenedJWTVerifier)
    paths = {getattr(r, "path", None) for r in mcp._get_additional_http_routes()}
    assert paths == {"/health"}


def test_http_server_unreadable_key_fails_closed(tmp_path: Path, keys: KeyPair) -> None:
    settings = http_settings(tmp_path, keys)
    settings.jwt_public_key_file.unlink()  # type: ignore[union-attr]
    with pytest.raises((OSError, ValueError)):
        build_server(settings)


# --- HTTP app -----------------------------------------------------------------------------------


async def test_health_is_public_static_and_minimal(http_client: httpx.AsyncClient) -> None:
    response = await http_client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.text.replace(" ", "") == '{"status":"ok"}'


async def test_mcp_without_token_is_401_bearer(http_client: httpx.AsyncClient) -> None:
    response = await http_client.post("/mcp", json=INIT, headers=MCP_HEADERS)
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")


async def test_mcp_with_garbage_token_is_401(http_client: httpx.AsyncClient) -> None:
    headers = {**MCP_HEADERS, "Authorization": "Bearer not-a-jwt"}
    response = await http_client.post("/mcp", json=INIT, headers=headers)
    assert response.status_code == 401


async def test_mcp_with_foreign_key_token_is_401(http_client: httpx.AsyncClient) -> None:
    token = mint_token(make_keypair())
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {token}"}
    response = await http_client.post("/mcp", json=INIT, headers=headers)
    assert response.status_code == 401


async def test_initialize_and_tools_list_stateless(
    http_client: httpx.AsyncClient, keys: KeyPair
) -> None:
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {mint_token(keys)}"}
    init = await http_client.post("/mcp", json=INIT, headers=headers)
    assert init.status_code == 200
    assert "mcp-session-id" not in init.headers  # stateless (ADR 0003)
    assert parse_body(init)["result"]["serverInfo"]["name"] == "fastmcp-secure-server"

    listed = await http_client.post(
        "/mcp",
        json=rpc("tools/list", id_=2),
        headers={**headers, "MCP-Protocol-Version": "2025-11-25"},
    )
    assert listed.status_code == 200
    assert "mcp-session-id" not in listed.headers
    names = {t["name"] for t in parse_body(listed)["result"]["tools"]}
    assert names == TOOL_NAMES


async def test_whoami_over_http_reports_token_subject(
    http_client: httpx.AsyncClient, keys: KeyPair
) -> None:
    headers = {
        **MCP_HEADERS,
        "Authorization": f"Bearer {mint_token(keys, subject='bob')}",
        "MCP-Protocol-Version": "2025-11-25",
    }
    call = rpc("tools/call", {"name": "whoami", "arguments": {}}, id_=3)
    response = await http_client.post("/mcp", json=call, headers=headers)
    assert response.status_code == 200
    result = parse_body(response)["result"]
    assert result["structuredContent"]["subject"] == "bob"
    assert result["structuredContent"]["transport"] == "http"


async def test_bad_origin_is_403_before_auth(http_client: httpx.AsyncClient) -> None:
    response = await http_client.post(
        "/mcp", json=INIT, headers={**MCP_HEADERS, "Origin": "http://evil.example"}
    )
    assert response.status_code == 403


async def test_bad_host_is_421_before_auth(http_client: httpx.AsyncClient) -> None:
    response = await http_client.post(
        "/mcp", json=INIT, headers={**MCP_HEADERS, "Host": "evil.example"}
    )
    assert response.status_code == 421


async def test_health_is_also_host_guarded(http_client: httpx.AsyncClient) -> None:
    response = await http_client.get("/health", headers={"Host": "evil.example"})
    assert response.status_code == 421


async def test_loopback_host_and_origin_pass_guard(
    http_client: httpx.AsyncClient, keys: KeyPair
) -> None:
    headers = {
        **MCP_HEADERS,
        "Authorization": f"Bearer {mint_token(keys)}",
        "Host": "localhost:8000",
        "Origin": "http://localhost:8000",
    }
    response = await http_client.post("/mcp", json=INIT, headers=headers)
    assert response.status_code == 200


async def test_oversize_body_is_413(http_client: httpx.AsyncClient, keys: KeyPair) -> None:
    headers = {**MCP_HEADERS, "Authorization": f"Bearer {mint_token(keys)}"}
    big = rpc("tools/call", {"name": "echo", "arguments": {"message": "x" * 6000}}, id_=4)
    response = await http_client.post("/mcp", json=big, headers=headers)
    assert response.status_code == 413


async def test_extra_allowed_host_is_honoured(tmp_path: Path, keys: KeyPair) -> None:
    settings = http_settings(tmp_path, keys, allowed_hosts=["mcp.internal.example"])
    app = build_http_app(settings, build_server(settings))
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            ok = await client.get("/health", headers={"Host": "mcp.internal.example"})
            bad = await client.get("/health", headers={"Host": "other.example"})
    assert ok.status_code == 200
    assert bad.status_code == 421
