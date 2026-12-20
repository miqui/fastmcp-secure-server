"""Fast pure-unit tests for scripts/container_checks.py helpers (no docker needed)."""
# ruff: noqa: S108  (the "/tmp" strings are container paths, not host temp files)

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "container_checks.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("container_checks", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["container_checks"] = module
    spec.loader.exec_module(module)
    return module


cc = _load()

PROC_STATUS = """Name:\tcat
Umask:\t0022
NoNewPrivs:\t1
Seccomp:\t2
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t0000000000000000
CapAmb:\t0000000000000000
"""


def test_parse_proc_status_and_caps() -> None:
    status = cc.parse_proc_status(PROC_STATUS)
    assert status["NoNewPrivs"] == "1"
    assert status["CapEff"] == "0000000000000000"
    assert cc.caps_are_zero(status["CapBnd"])
    assert not cc.caps_are_zero("00000000a80425fb")
    assert not cc.caps_are_zero("not-hex")


def test_parse_id_output() -> None:
    assert cc.parse_id_output("uid=10001(fss) gid=10001(fss) groups=10001(fss)\n") == (10001, 10001)
    assert cc.parse_id_output("uid=0(root) gid=0(root) groups=0(root)") == (0, 0)
    assert cc.parse_id_output("garbage") is None


def test_parse_kv_lines_keeps_value_after_first_equals() -> None:
    kv = cc.parse_kv_lines("a=0\nb=x=y\nnot a pair\nc=")
    assert kv == {"a": "0", "b": "x=y", "c": ""}


def test_parse_mounts() -> None:
    text = (
        "overlay / overlay ro,relatime,lowerdir=/x 0 0\n"
        "tmpfs /tmp tmpfs rw,nosuid,noexec,relatime,size=16384k 0 0\n"
    )
    mounts = cc.parse_mounts(text)
    assert "ro" in mounts["/"]
    assert {"noexec", "nosuid"} <= mounts["/tmp"]


def test_aggregate_exit_codes() -> None:
    ok = cc.Result(1, "a", cc.PASS, "fine")
    skipped = cc.Result(2, "b", cc.SKIP, "no LAN")
    bad = cc.Result(3, "c", cc.FAIL, "broken")
    assert cc.aggregate([ok, skipped]) == (0, "1 passed, 0 failed, 1 skipped")
    assert cc.aggregate([ok, skipped, bad]) == (1, "1 passed, 1 failed, 1 skipped")
    assert cc.aggregate([])[0] == 0
    assert bad.line() == "[FAIL] 03 c: broken"


def test_suspicious_env_allowlist() -> None:
    env = [
        "PATH=/usr/bin",
        "GPG_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "FSS_JWT_PUBLIC_KEY_FILE=/run/keys/public.pem",
        "API_TOKEN=abc",
        "DB_PASSWORD=hunter2",
    ]
    offenders, allowed = cc.suspicious_env(env)
    assert offenders == ["API_TOKEN", "DB_PASSWORD"]
    assert allowed == ["GPG_KEY", "FSS_JWT_PUBLIC_KEY_FILE"]


def test_suspicious_env_flags_key_material_values_even_if_name_is_allowed() -> None:
    offenders, _ = cc.suspicious_env(["GPG_KEY=-----BEGIN PRIVATE KEY-----"])
    assert len(offenders) == 1 and offenders[0].startswith("GPG_KEY")
    offenders, _ = cc.suspicious_env(["FOO=eyJhbGciOiJSUzI1NiJ9.abc"])
    assert offenders


@pytest.mark.parametrize("keep", [True, False])
def test_hardening_args_rm_iff_not_keep(keep: bool) -> None:
    args = cc.hardening_args(keep)
    assert ("--rm" in args) is (not keep)
    for flag in ("--read-only", "--tmpfs", "--cap-drop", "--security-opt", "--pids-limit"):
        assert flag in args
    assert args[args.index("--cap-drop") + 1] == "ALL"
    assert "no-new-privileges:true" in args
    assert args[args.index("--tmpfs") + 1] == "/tmp:noexec,nosuid,size=16m"
    assert args[args.index("--pids-limit") + 1] == "128"
    assert args[args.index("--memory") + 1] == "256m"
    assert args[args.index("--user") + 1] == "10001:10001"


def test_hardening_args_user_override() -> None:
    assert "--user" not in cc.hardening_args(True, user=None)
    args = cc.hardening_args(True, user="0:0")
    assert args[args.index("--user") + 1] == "0:0"


@pytest.mark.parametrize("keep", [True, False])
def test_docker_run_cmd_shape(keep: bool) -> None:
    cmd = cc.docker_run_cmd(
        "img:tag",
        "task11-x-abc",
        keep_containers=keep,
        entrypoint="timeout",
        command=["5", "true"],
        detach=True,
        extra=["-p", "127.0.0.1::8000"],
    )
    assert cmd[:4] == ["docker", "run", "--name", "task11-x-abc"]
    assert ("--rm" in cmd) is (not keep)
    assert cmd.count("--rm") <= 1
    # image comes after all options, followed by the command
    assert cmd[-3:] == ["img:tag", "5", "true"] or cmd[-4:-2] == ["timeout", "img:tag"]
    assert cmd[cmd.index("--entrypoint") + 1] == "timeout"
    assert cmd.index("img:tag") > cmd.index("--cap-drop")
    assert cmd[-3] == "img:tag"
    assert "-d" in cmd


def test_docker_run_cmd_unhardened_still_honours_rm_rule() -> None:
    assert "--rm" in cc.docker_run_cmd("i", "n", keep_containers=False, hardened=False)
    assert "--rm" not in cc.docker_run_cmd("i", "n", keep_containers=True, hardened=False)
    assert "--read-only" not in cc.docker_run_cmd("i", "n", keep_containers=True, hardened=False)


def test_hardening_flags_match_run_docker_script() -> None:
    script = (ROOT / "scripts" / "run-docker.sh").read_text()
    compose = (ROOT / "compose.yaml").read_text()
    for needle in ("--read-only", "--cap-drop ALL", "no-new-privileges:true", "--pids-limit 128"):
        assert needle in script
    assert "/tmp:noexec,nosuid,size=16m" in script
    assert "/tmp:noexec,nosuid,size=16m" in compose
    assert "--memory 256m" in script
    assert "--cpus 1.0" in script


def test_container_names_are_unique_per_purpose() -> None:
    names = {cc.container_name("task11", p, "ab12cd") for p in ("id", "http", "stdio")}
    assert len(names) == 3
    assert cc.container_name("task11", "http", "ab12cd") == "task11-http-ab12cd"


def test_port_bindings_loopback_only() -> None:
    ok = {"8000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "49153"}]}
    assert cc.port_bindings_loopback_only(ok, "8000/tcp") is None
    wide = {"8000/tcp": [{"HostIp": "0.0.0.0", "HostPort": "49153"}]}  # noqa: S104
    assert "non-loopback" in (cc.port_bindings_loopback_only(wide, "8000/tcp") or "")
    mixed = {
        "8000/tcp": [
            {"HostIp": "127.0.0.1", "HostPort": "1"},
            {"HostIp": "::", "HostPort": "1"},
        ]
    }
    assert cc.port_bindings_loopback_only(mixed, "8000/tcp") is not None
    assert cc.port_bindings_loopback_only({}, "8000/tcp") is not None
    assert cc.port_bindings_loopback_only(None, "8000/tcp") is not None


def test_check_resource_limits() -> None:
    good = {"PidsLimit": 128, "Memory": 256 * 1024 * 1024, "NanoCpus": 1_000_000_000}
    assert cc.check_resource_limits(good) == []
    problems = cc.check_resource_limits({"PidsLimit": 0, "Memory": 0, "NanoCpus": 0})
    assert len(problems) == 3


def test_jsonrpc_stdout_problems() -> None:
    good = ['{"jsonrpc":"2.0","id":1,"result":{}}\n', "\n", '{"jsonrpc":"2.0","method":"n"}\n']
    assert cc.jsonrpc_stdout_problems(good) == []
    bad = cc.jsonrpc_stdout_problems(["hello banner\n", '{"id":1}\n', "[1,2]\n"])
    assert len(bad) == 3


def test_truncate_token_and_parse_only() -> None:
    assert cc.truncate_token("eyJhbGciOiJSUzI1NiJ9.payload.sig") == "eyJhbGciOiJS..."
    assert cc.parse_only("1, 3,8") == {1, 3, 8}
    assert cc.parse_only(None) is None


def test_argument_defaults() -> None:
    args = cc.parse_args([])
    assert args.image == "fastmcp-secure-server:local"
    assert args.keep_containers is False
    assert cc.parse_args(["--keep-containers"]).keep_containers is True
