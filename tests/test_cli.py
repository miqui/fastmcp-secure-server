"""CLI entrypoint tests (plan Task 8; ADR 0002, 0003, 0005).

In-process tests stub the blocking ``serve_http`` / ``FastMCP.run`` calls; the two subprocess
tests at the bottom run the real ``python -m fastmcp_secure_server`` for stdio and HTTP.
Subprocesses are always stopped with ``Popen.terminate()`` / ``wait()`` in a ``finally``.
"""

from __future__ import annotations

import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from fastmcp import FastMCP

from fastmcp_secure_server import __main__ as cli
from fastmcp_secure_server.config import Settings
from tests.helpers import (
    AUDIENCE,
    ISSUER,
    KeyPair,
    clean_fss_env,
    make_keypair,
    mint_token,
    write_public_key,
)

SENTINEL_ISS = "https://issuer.cli-sentinel-value.example"
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in list(os.environ):
        if name.startswith("FSS_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


@pytest.fixture(scope="module")
def keys() -> KeyPair:
    return make_keypair()


@pytest.fixture
def http_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, keys: KeyPair) -> Path:
    key_file = write_public_key(tmp_path, keys)
    monkeypatch.setenv("FSS_JWT_PUBLIC_KEY_FILE", str(key_file))
    monkeypatch.setenv("FSS_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("FSS_JWT_AUDIENCE", AUDIENCE)
    return key_file


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> list[Settings]:
    """Replace the blocking HTTP server with a recorder."""
    calls: list[Settings] = []

    def fake_serve(settings: Settings, app: Any) -> None:
        calls.append(settings)

    monkeypatch.setattr(cli, "serve_http", fake_serve)
    return calls


def stderr_records(text: str) -> list[dict[str, Any]]:
    """Parse stderr as JSON lines; any non-JSON line is a test failure (nothing else may log)."""
    return [json.loads(line) for line in text.splitlines() if line.strip()]


# --- refusals (exit code 2, message names settings only) ----------------------------------------


def test_http_without_auth_config_refuses_to_start(
    capsys: pytest.CaptureFixture[str], served: list[Settings]
) -> None:
    rc = cli.main(["--transport", "http"])
    err = capsys.readouterr().err
    assert rc == 2
    assert err.startswith("error: ")
    assert "FSS_JWT_PUBLIC_KEY_FILE" in err
    assert "FSS_JWT_ISSUER" in err
    assert served == []


def test_default_transport_is_http_and_fails_closed(
    capsys: pytest.CaptureFixture[str], served: list[Settings]
) -> None:
    assert cli.main([]) == 2
    assert "FSS_JWT_" in capsys.readouterr().err
    assert served == []


def test_nonloopback_without_flag_is_refused(
    http_env: Path, capsys: pytest.CaptureFixture[str], served: list[Settings]
) -> None:
    rc = cli.main(["--transport", "http", "--host", "0.0.0.0"])  # noqa: S104
    err = capsys.readouterr().err
    assert rc == 2
    assert "FSS_HOST" in err
    assert "FSS_ALLOW_NONLOOPBACK" in err
    assert served == []


def test_config_error_never_echoes_secret_values(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    served: list[Settings],
) -> None:
    monkeypatch.setenv("FSS_JWT_ISSUER", SENTINEL_ISS)
    monkeypatch.setenv("FSS_JWT_JWKS_URI", "http://plain.cli-sentinel-jwks.example/jwks")
    rc = cli.main(["--transport", "http"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "sentinel" not in err
    assert "FSS_JWT_JWKS_URI" in err


def test_invalid_port_flag_is_config_error(
    http_env: Path, capsys: pytest.CaptureFixture[str], served: list[Settings]
) -> None:
    rc = cli.main(["--transport", "http", "--port", "80"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "FSS_PORT" in err
    assert served == []


def test_unknown_flag_and_bad_choice_return_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--transport", "carrier-pigeon"]) == 2
    assert cli.main(["--log-level", "TRACE"]) == 2
    assert cli.main(["--no-such-flag"]) == 2
    capsys.readouterr()


# --- successful wiring --------------------------------------------------------------------------


def test_http_serves_with_loopback_defaults_and_logs_listening(
    http_env: Path,
    capsys: pytest.CaptureFixture[str],
    served: list[Settings],
    isolated_logging: None,
) -> None:
    rc = cli.main(["--transport", "http"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out == ""
    assert len(served) == 1
    assert served[0].host == "127.0.0.1"
    assert served[0].port == 8000
    records = stderr_records(captured.err)
    listening = [r for r in records if r["msg"] == "listening"]
    assert len(listening) == 1
    assert listening[0]["level"] == "INFO"
    assert listening[0]["host"] == "127.0.0.1"
    assert listening[0]["port"] == 8000
    assert not any("cleartext" in r["msg"].lower() for r in records)
    # Only host/port in the line: no key path, issuer, audience.
    assert str(http_env) not in captured.err
    assert ISSUER not in captured.err


def test_cli_flags_override_env_and_unsupplied_flags_do_not(
    http_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    served: list[Settings],
    isolated_logging: None,
) -> None:
    monkeypatch.setenv("FSS_PORT", "9000")
    monkeypatch.setenv("FSS_LOG_LEVEL", "WARNING")
    assert cli.main(["--transport", "http"]) == 0
    assert (served[-1].port, served[-1].log_level) == (9000, "WARNING")
    assert cli.main(["--transport", "http", "--port", "9100", "--log-level", "DEBUG"]) == 0
    assert (served[-1].port, served[-1].log_level) == (9100, "DEBUG")


def test_transport_from_env_is_respected(
    http_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    served: list[Settings],
    isolated_logging: None,
) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "http")
    monkeypatch.setenv("FSS_HOST", "localhost")
    assert cli.main([]) == 0
    assert served[-1].host == "localhost"


def test_nonloopback_with_flag_logs_cleartext_warning(
    http_env: Path,
    capsys: pytest.CaptureFixture[str],
    served: list[Settings],
    isolated_logging: None,
) -> None:
    rc = cli.main(["--transport", "http", "--host", "0.0.0.0", "--allow-nonloopback"])  # noqa: S104
    captured = capsys.readouterr()
    assert rc == 0
    assert served[0].allow_nonloopback is True
    warnings = [r for r in stderr_records(captured.err) if r["level"] == "WARNING"]
    assert len(warnings) == 1
    text = warnings[0]["msg"].lower()
    assert "cleartext" in text
    assert "tls" in text


def test_stdio_runs_without_banner_and_without_log_level(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    isolated_logging: None,
) -> None:
    calls: list[dict[str, Any]] = []

    def fake_run(self: FastMCP, *args: Any, **kwargs: Any) -> None:
        calls.append({"args": args, "kwargs": kwargs})

    monkeypatch.setattr(FastMCP, "run", fake_run)
    rc = cli.main(["--transport", "stdio"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out == ""
    assert len(calls) == 1
    kwargs = calls[0]["kwargs"]
    assert kwargs == {"transport": "stdio", "show_banner": False}
    assert calls[0]["args"] == ()


def test_logging_is_configured_before_anything_else_logs(
    monkeypatch: pytest.MonkeyPatch, isolated_logging: None
) -> None:
    order: list[str] = []
    real = cli.configure_logging

    def spy(level: str, **kw: Any) -> None:
        order.append(f"configure:{level}")
        real(level, **kw)

    monkeypatch.setattr(cli, "configure_logging", spy)
    monkeypatch.setattr(FastMCP, "run", lambda self, *a, **k: order.append("run"))
    assert cli.main(["--transport", "stdio", "--log-level", "ERROR"]) == 0
    assert order == ["configure:ERROR", "run"]


# --- real subprocesses --------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pump(stream: Any, out: queue.Queue[str]) -> None:
    for line in iter(stream.readline, ""):
        out.put(line)


def _stop(proc: subprocess.Popen[Any]) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover - last resort, still no shell kill
        proc.terminate()
        proc.wait(timeout=10)


def test_module_subprocess_stdio_stdout_is_only_jsonrpc(tmp_path: Path) -> None:
    env = clean_fss_env()
    env["PYTHONUNBUFFERED"] = "1"
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, test-controlled
        [sys.executable, "-m", "fastmcp_secure_server", "--transport", "stdio"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=tmp_path,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None
    assert proc.stderr is not None
    out_q: queue.Queue[str] = queue.Queue()
    err_q: queue.Queue[str] = queue.Queue()
    threads = [
        threading.Thread(target=_pump, args=(proc.stdout, out_q), daemon=True),
        threading.Thread(target=_pump, args=(proc.stderr, err_q), daemon=True),
    ]
    for t in threads:
        t.start()
    stdout_lines: list[str] = []
    try:

        def send(message: dict[str, Any]) -> None:
            assert proc.stdin is not None
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()

        def wait_for_id(wanted: int) -> dict[str, Any]:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                try:
                    line = out_q.get(timeout=0.5)
                except queue.Empty:
                    continue
                stdout_lines.append(line)
                msg = json.loads(line)
                if msg.get("id") == wanted:
                    return msg
            raise AssertionError(f"no response with id {wanted}; stdout so far: {stdout_lines!r}")

        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "0"},
                },
            }
        )
        init = wait_for_id(1)
        assert init["result"]["serverInfo"]["name"] == "fastmcp-secure-server"
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        listed = wait_for_id(2)
        names = {t["name"] for t in listed["result"]["tools"]}
        assert names == {"whoami", "echo", "note_add", "note_list"}
        send(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "whoami", "arguments": {}},
            }
        )
        who = wait_for_id(3)
        assert who["result"]["structuredContent"]["subject"] == "local-stdio"
    finally:
        _stop(proc)
        for t in threads:
            t.join(timeout=5)

    while not out_q.empty():
        stdout_lines.append(out_q.get_nowait())
    assert stdout_lines
    for line in stdout_lines:
        msg = json.loads(line)  # every stdout line must be JSON ...
        assert msg.get("jsonrpc") == "2.0"  # ... and JSON-RPC
    stderr_lines = []
    while not err_q.empty():
        stderr_lines.append(err_q.get_nowait())
    records = stderr_records("".join(stderr_lines))
    assert records, f"expected JSON log lines on stderr, got {stderr_lines!r}"
    assert all({"ts", "level", "logger", "msg"} <= r.keys() for r in records)


def test_module_subprocess_http_smoke(tmp_path: Path, keys: KeyPair) -> None:
    key_file = write_public_key(tmp_path, keys)
    port = _free_port()
    env = clean_fss_env()
    env.update(
        {
            "FSS_TRANSPORT": "http",
            "FSS_HOST": "127.0.0.1",
            "FSS_PORT": str(port),
            "FSS_JWT_PUBLIC_KEY_FILE": str(key_file),
            "FSS_JWT_ISSUER": ISSUER,
            "FSS_JWT_AUDIENCE": AUDIENCE,
            "PYTHONUNBUFFERED": "1",
        }
    )
    out_path = tmp_path / "http.stdout"
    err_path = tmp_path / "http.stderr"
    token = mint_token(keys)
    with out_path.open("w") as out_f, err_path.open("w") as err_f:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, test-controlled
            [sys.executable, "-m", "fastmcp_secure_server"],
            stdout=out_f,
            stderr=err_f,
            env=env,
            cwd=tmp_path,
        )
        base = f"http://127.0.0.1:{port}"
        try:
            deadline = time.monotonic() + 15
            health = None
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    health = httpx.get(f"{base}/health", timeout=1.0)
                    break
                except httpx.TransportError:
                    time.sleep(0.2)
            assert health is not None, "server did not come up"
            assert health.status_code == 200
            assert health.json() == {"status": "ok"}
            assert "server" not in {k.lower() for k in health.headers}

            init = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "0"},
                },
            }
            anon = httpx.post(f"{base}/mcp", json=init, headers=MCP_HEADERS, timeout=5)
            assert anon.status_code == 401
            authed = httpx.post(
                f"{base}/mcp",
                json=init,
                headers={**MCP_HEADERS, "Authorization": f"Bearer {token}"},
                timeout=5,
            )
            assert authed.status_code == 200
            assert "mcp-session-id" not in authed.headers
            evil = httpx.get(f"{base}/health", headers={"Origin": "http://evil.example"})
            assert evil.status_code == 403
        finally:
            _stop(proc)

    assert out_path.read_text() == ""  # nothing (incl. uvicorn access log) on stdout
    err_text = err_path.read_text()
    assert token not in err_text
    assert "eyJ" not in err_text
    records = stderr_records(err_text)
    assert any(r["msg"] == "listening" and r.get("port") == port for r in records)
