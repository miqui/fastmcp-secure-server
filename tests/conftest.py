"""Shared fixtures."""

from __future__ import annotations

import logging
from collections.abc import Iterator

import pytest

# Loggers whose handlers/levels/propagation ``configure_logging`` rewrites.
_TOUCHED = ("", "fastmcp", "FastMCP", "mcp", "uvicorn", "uvicorn.error", "uvicorn.access")


@pytest.fixture
def isolated_logging() -> Iterator[None]:
    """Snapshot and restore global logging state around a test that calls configure_logging."""
    saved = []
    for name in _TOUCHED:
        lg = logging.getLogger(name)
        saved.append((lg, list(lg.handlers), lg.propagate, lg.level))
    try:
        yield
    finally:
        for lg, handlers, propagate, level in saved:
            for h in list(lg.handlers):
                if h not in handlers:
                    lg.removeHandler(h)
            for h in handlers:
                if h not in lg.handlers:
                    lg.addHandler(h)
            lg.propagate = propagate
            lg.setLevel(level)
