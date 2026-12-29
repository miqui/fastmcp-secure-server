"""Server factory, HTTP app builder and HTTP runner (plan Task 8; ADR 0001-0006).

* ``build_server`` wires the hardened pieces together: ``mask_error_details=True`` (unexpected
  tool exceptions never reach the client), ``strict_input_validation=True`` (no argument
  coercion), the Task 7 middleware stack and the four demo tools.
* stdio: **no** auth object (process trust, ADR 0001); tools run as the fixed ``local-stdio``
  subject. No HTTP routes are registered.
* http: a ``HardenedJWTVerifier`` is attached (config guarantees exactly one key source plus
  issuer and audience) and a public, static ``/health`` route is added. ``/health`` returns
  ``{"status": "ok"}`` and nothing else (no version, config or hostnames).
* ``build_http_app`` passes ``host_origin_protection=True`` explicitly (``http_app`` defaults to
  *off*; ``"auto"`` would not guard a ``0.0.0.0`` bind — ADR 0002), ``stateless_http=True``
  (ADR 0003) and the request body cap.
* ``serve_http`` runs the ASGI app under uvicorn directly rather than ``FastMCP.run``:
  ``run_http_async`` has no ``max_request_body_size`` parameter, so using it would drop the body
  cap. ``log_config=None`` keeps uvicorn from installing its own handlers (its access log would
  otherwise go to *stdout*); records propagate to the redacting JSON handler on stderr that
  ``configure_logging`` installed. The ``Server`` response header is disabled.
"""

from __future__ import annotations

from typing import Any

import uvicorn
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

from fastmcp_secure_server import __version__
from fastmcp_secure_server.auth import build_token_verifier
from fastmcp_secure_server.config import Settings
from fastmcp_secure_server.middleware import build_middleware
from fastmcp_secure_server.tools import NoteStore, register_tools

__all__ = ["SERVER_NAME", "build_http_app", "build_server", "serve_http"]

SERVER_NAME = "fastmcp-secure-server"
MCP_PATH = "/mcp"
HEALTH_PATH = "/health"
_HEALTH_BODY = {"status": "ok"}


def build_server(settings: Settings, *, store: NoteStore | None = None) -> FastMCP:
    """Build the FastMCP server for ``settings.transport`` (auth + /health only for http)."""
    stdio = settings.transport == "stdio"

    auth = None
    if not stdio:
        key_file = settings.jwt_public_key_file
        public_key_pem = key_file.read_text(encoding="utf-8") if key_file is not None else None
        auth = build_token_verifier(
            public_key_pem=public_key_pem,
            jwks_uri=settings.jwt_jwks_uri,
            issuer=settings.jwt_issuer or "",
            audience=settings.jwt_audience or "",
            max_ttl_seconds=settings.max_token_ttl_seconds,
        )

    mcp = FastMCP(
        SERVER_NAME,
        version=__version__,  # default is FastMCP's own version
        auth=auth,
        middleware=build_middleware(
            rate_limit_per_second=settings.rate_limit_per_second,
            rate_limit_burst=settings.rate_limit_burst,
        ),
        mask_error_details=True,
        strict_input_validation=True,
    )
    register_tools(mcp, store=store, stdio_mode=stdio)

    if not stdio:

        @mcp.custom_route(HEALTH_PATH, methods=["GET"])
        async def health(_request: Request) -> JSONResponse:
            return JSONResponse(dict(_HEALTH_BODY))

    return mcp


def build_http_app(settings: Settings, mcp: FastMCP) -> Any:
    """Return the ASGI app: stateless, Host/Origin guard on, body size capped."""
    return mcp.http_app(
        path=MCP_PATH,
        stateless_http=True,
        host_origin_protection=True,
        allowed_hosts=list(settings.allowed_hosts),
        allowed_origins=list(settings.allowed_origins),
        max_request_body_size=settings.max_body_bytes,
    )


def serve_http(settings: Settings, app: Any) -> None:
    """Serve ``app`` with uvicorn until interrupted. Blocks."""
    config = uvicorn.Config(
        app,
        host=settings.host,
        port=settings.port,
        log_config=None,  # never let uvicorn install its own (stdout) handlers
        log_level=settings.log_level.lower(),
        server_header=False,
        proxy_headers=False,
        lifespan="on",
        ws="none",
        timeout_graceful_shutdown=2,
    )
    uvicorn.Server(config).run()
