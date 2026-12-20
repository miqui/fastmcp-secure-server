"""Command-line entry point: ``fastmcp-secure-server`` / ``python -m fastmcp_secure_server``.

Order of operations (each step matters for security):

1. Parse flags; only flags the user actually supplied override the ``FSS_*`` environment.
2. Load settings. ``ConfigError`` -> ``error: <message>`` on stderr, exit code 2. The message
   names settings only, never values, and is printed before any logging is configured.
3. ``configure_logging`` (redacting JSON lines on **stderr**) before anything else logs.
4. stdio: ``mcp.run(transport="stdio", show_banner=False)`` — stdout carries JSON-RPC only.
   Never pass ``log_level`` to ``run`` (it would reinstall FastMCP's Rich handler).
5. http: warn loudly when bound beyond loopback (cleartext, ADR 0002), log one ``listening``
   line (host and port only), then serve via :func:`fastmcp_secure_server.server.serve_http`.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from typing import Any

from fastmcp_secure_server.config import ConfigError, load_settings
from fastmcp_secure_server.logging_setup import configure_logging
from fastmcp_secure_server.server import build_http_app, build_server, serve_http

__all__ = ["main"]

logger = logging.getLogger("fastmcp_secure_server")

EXIT_OK = 0
EXIT_CONFIG = 2

_CLEARTEXT_WARNING = (
    "Serving plain HTTP on a non-loopback address (--allow-nonloopback): bearer tokens and "
    "all traffic are CLEARTEXT and can be read or altered on the network. Put a "
    "TLS-terminating reverse proxy in front before any off-host use (ADR 0002)."
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fastmcp-secure-server",
        description="Secure FastMCP server (stdio or bearer-JWT HTTP). Settings come from "
        "FSS_* environment variables; flags override them.",
    )
    parser.add_argument(
        "--transport", choices=("stdio", "http"), help="transport (env: FSS_TRANSPORT)"
    )
    parser.add_argument("--host", help="HTTP bind address (env: FSS_HOST; default 127.0.0.1)")
    parser.add_argument("--port", type=int, help="HTTP port (env: FSS_PORT; default 8000)")
    parser.add_argument(
        "--allow-nonloopback",
        action="store_const",
        const=True,
        default=None,
        help="permit a non-loopback --host (cleartext HTTP; env: FSS_ALLOW_NONLOOPBACK)",
    )
    parser.add_argument(
        "--log-level",
        type=str.upper,
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        help="log level (env: FSS_LOG_LEVEL)",
    )
    return parser


def _overrides(args: argparse.Namespace) -> dict[str, Any]:
    supplied = {
        "transport": args.transport,
        "host": args.host,
        "port": args.port,
        "allow_nonloopback": args.allow_nonloopback,
        "log_level": args.log_level,
    }
    return {k: v for k, v in supplied.items() if v is not None}


def main(argv: Sequence[str] | None = None) -> int:
    """Run the server; returns a process exit code (2 = configuration error)."""
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:  # argparse already printed usage/help
        return exc.code if isinstance(exc.code, int) else EXIT_CONFIG

    try:
        settings = load_settings(**_overrides(args))
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CONFIG

    configure_logging(settings.log_level)

    try:
        mcp = build_server(settings)
    except (OSError, ValueError) as exc:
        # Type only: the message could carry a path or other configured value.
        print(f"error: could not build server ({type(exc).__name__})", file=sys.stderr)
        return EXIT_CONFIG

    if settings.transport == "stdio":
        logger.info("starting", extra={"transport": "stdio"})
        mcp.run(transport="stdio", show_banner=False)
        return EXIT_OK

    if settings.cleartext_warning_required:
        logger.warning(_CLEARTEXT_WARNING)
    app = build_http_app(settings, mcp)
    logger.info("listening", extra={"host": settings.host, "port": settings.port})
    serve_http(settings, app)
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
