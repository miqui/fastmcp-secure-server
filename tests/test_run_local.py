"""Shell-level tests for scripts/run-local.sh using a stubbed ``uv`` (no server is started)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")


@pytest.fixture
def sandbox(tmp_path: Path) -> Path:
    """A fake repo root holding a copy of run-local.sh, .env.example and a stub ``uv``."""
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scripts" / "run-local.sh", tmp_path / "scripts" / "run-local.sh")
    shutil.copy(ROOT / ".env.example", tmp_path / ".env.example")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    uv = bin_dir / "uv"
    uv.write_text('#!/bin/sh\nenv | grep "^FSS_" | sort\necho "ARGS: $*"\n')
    uv.chmod(0o755)
    return tmp_path


def _run(sandbox: Path, mode: str, **extra_env: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("FSS_")}
    env["PATH"] = f"{sandbox / 'bin'}{os.pathsep}{env['PATH']}"
    env.update(extra_env)
    assert BASH is not None
    return subprocess.run(  # noqa: S603 - fixed argv, test sandbox
        [BASH, str(sandbox / "scripts" / "run-local.sh"), mode],
        capture_output=True,
        text=True,
        env=env,
        cwd=sandbox,
        timeout=30,
        check=False,
    )


def _exported(proc: subprocess.CompletedProcess[str]) -> dict[str, str]:
    return dict(line.split("=", 1) for line in proc.stdout.splitlines() if line.startswith("FSS_"))


def test_default_key_file_kept_when_no_jwks(sandbox: Path) -> None:
    (sandbox / ".keys").mkdir()
    (sandbox / ".keys" / "public.pem").write_text("public\n")
    proc = _run(sandbox, "http")
    assert proc.returncode == 0, proc.stderr
    assert _exported(proc)["FSS_JWT_PUBLIC_KEY_FILE"] == "./.keys/public.pem"
    assert "FSS_JWT_JWKS_URI" not in _exported(proc)


def test_missing_default_key_still_fails_preflight(sandbox: Path) -> None:
    proc = _run(sandbox, "http")
    assert proc.returncode == 1
    assert "public key not found" in proc.stderr


def test_jwks_from_env_suppresses_key_file_default(sandbox: Path) -> None:
    proc = _run(sandbox, "http", FSS_JWT_JWKS_URI="https://idp.example/jwks.json")
    assert proc.returncode == 0, proc.stderr
    exported = _exported(proc)
    assert exported["FSS_JWT_JWKS_URI"] == "https://idp.example/jwks.json"
    assert "FSS_JWT_PUBLIC_KEY_FILE" not in exported


def test_jwks_from_defaults_file_suppresses_key_file_default(sandbox: Path) -> None:
    path = sandbox / ".env.example"
    path.write_text(
        path.read_text().replace(
            "FSS_JWT_JWKS_URI=\n", "FSS_JWT_JWKS_URI=https://idp.example/jwks.json\n"
        )
    )
    proc = _run(sandbox, "http")
    assert proc.returncode == 0, proc.stderr
    exported = _exported(proc)
    assert exported["FSS_JWT_JWKS_URI"] == "https://idp.example/jwks.json"
    assert "FSS_JWT_PUBLIC_KEY_FILE" not in exported


def test_explicit_both_sources_are_passed_through_for_server_to_reject(sandbox: Path) -> None:
    proc = _run(
        sandbox,
        "http",
        FSS_JWT_JWKS_URI="https://idp.example/jwks.json",
        FSS_JWT_PUBLIC_KEY_FILE="/explicit/public.pem",
    )
    assert proc.returncode == 0, proc.stderr
    exported = _exported(proc)
    assert exported["FSS_JWT_JWKS_URI"] == "https://idp.example/jwks.json"
    assert exported["FSS_JWT_PUBLIC_KEY_FILE"] == "/explicit/public.pem"


def test_empty_jwks_env_counts_as_not_configured(sandbox: Path) -> None:
    (sandbox / ".keys").mkdir()
    (sandbox / ".keys" / "public.pem").write_text("public\n")
    proc = _run(sandbox, "http", FSS_JWT_JWKS_URI="")
    assert proc.returncode == 0, proc.stderr
    assert _exported(proc)["FSS_JWT_PUBLIC_KEY_FILE"] == "./.keys/public.pem"
