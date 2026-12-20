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


# --- check_image_contents: fail-closed scanning ------------------------------------------------

CTL_FIND_OUT = "/app/.venv/lib/python3.12/site-packages/foo/tests\n"
FIND_MISSING = "".join(
    f"find: '{d}': No such file or directory\n"
    for d in ("/run", "/home", "/root", "/srv", "/opt", "/mnt", "/nonexistent")
)


class FakeCtx:
    """Stands in for ``cc.Ctx``: canned ``Proc`` per probe purpose, records the user used."""

    image = "img:test"

    def __init__(self, overrides: dict[str, object] | None = None) -> None:
        self.procs: dict[str, object] = {
            "find-app": cc.Proc(1, "", FIND_MISSING),
            "find-pkg": cc.Proc(0, "", ""),
            "grep-key": cc.Proc(2, "", FIND_MISSING.replace("find:", "grep:")),
            "grep-pkg": cc.Proc(1, "", ""),
            "ctl-find": cc.Proc(0, CTL_FIND_OUT, ""),
            "ctl-grep": cc.Proc(0, "/app/.venv/lib/python3.12/x.py\n", ""),
        }
        self.procs.update(overrides or {})
        self.users: dict[str, object] = {}

    def probe(self, purpose: str, entrypoint: str, command, **kw):  # type: ignore[no-untyped-def]
        self.users[purpose] = kw.get("user", "default")
        return self.procs[purpose]


@pytest.fixture
def image_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cc, "run", lambda *a, **k: cc.Proc(0, '["PATH=/usr/bin"]', ""))


def test_image_contents_clean_when_optional_dirs_absent(image_env: None) -> None:
    ctx = FakeCtx()
    status, reason = cc.check_image_contents(ctx)  # type: ignore[arg-type]
    assert status == cc.PASS, reason
    # scans read with root (read-only, cap-drop ALL, no-new-privileges via the hardened flags)
    assert {ctx.users[p] for p in ("find-app", "find-pkg", "grep-key", "grep-pkg")} == {"0:0"}


@pytest.mark.parametrize(
    ("purpose", "proc"),
    [
        ("find-app", cc.Proc(1, "", "find: '/root': Permission denied\n")),
        ("find-app", cc.Proc(1, "", "find: '/app': No such file or directory\n")),  # required
        ("find-app", cc.Proc(1, "", "")),  # nonzero with no diagnostics
        ("find-app", cc.Proc(124, "", "timed out after 60.0s: docker run")),
        ("find-pkg", cc.Proc(1, "", "find: '/app/.venv/lib': Permission denied\n")),
        ("grep-key", cc.Proc(2, "", "grep: /root: Permission denied\n")),
        ("grep-key", cc.Proc(124, "", "timed out after 60.0s: docker run")),
        ("grep-key", cc.Proc(2, "", "")),
        ("ctl-find", cc.Proc(1, "", "find: '/app/.venv/lib': Permission denied\n")),
    ],
)
def test_image_contents_fails_closed_on_incomplete_scan(
    image_env: None, purpose: str, proc: object
) -> None:
    status, reason = cc.check_image_contents(FakeCtx({purpose: proc}))  # type: ignore[arg-type]
    assert status == cc.FAIL
    assert "incomplete" in reason or "blind" in reason or "timed out" in reason


def test_image_contents_still_detects_key_marker_in_app(image_env: None) -> None:
    ctx = FakeCtx({"grep-key": cc.Proc(0, "/app/leaked.txt\n", "")})
    status, reason = cc.check_image_contents(ctx)  # type: ignore[arg-type]
    assert status == cc.FAIL
    assert "/app/leaked.txt" in reason


def test_scan_problems_helper() -> None:
    optional = {"/root"}
    ok = cc.Proc(1, "", "find: '/root': No such file or directory\n")
    assert cc.scan_problems("x", ok, optional, ok_codes=(0,)) == []
    assert cc.scan_problems("x", cc.Proc(0, "", ""), optional, ok_codes=(0,)) == []
    assert cc.scan_problems("x", cc.Proc(1, "", ""), optional, ok_codes=(0, 1)) == []
    assert cc.scan_problems("x", cc.Proc(1, "", ""), optional, ok_codes=(0,))
    bad = cc.Proc(1, "", "grep: /srv: No such file or directory\n")
    assert cc.scan_problems("x", bad, optional, ok_codes=(0, 1))  # /srv is not optional here


PKG_DIR = "/app/.venv/lib/python3.12/site-packages/fastmcp_secure_server"


def test_image_contents_detects_key_marker_in_project_package(image_env: None) -> None:
    ctx = FakeCtx({"grep-pkg": cc.Proc(0, f"{PKG_DIR}/config.py\n", "")})
    status, reason = cc.check_image_contents(ctx)  # type: ignore[arg-type]
    assert status == cc.FAIL
    assert f"{PKG_DIR}/config.py" in reason
    assert "installed package" in reason


def test_image_contents_package_grep_targets_project_package_only(image_env: None) -> None:
    ctx = FakeCtx({"grep-pkg": cc.Proc(1, "", "")})
    seen: list[list[str]] = []
    orig = ctx.probe

    def spy(purpose: str, entrypoint: str, command, **kw):  # type: ignore[no-untyped-def]
        if purpose == "grep-pkg":
            seen.append(list(command))
        return orig(purpose, entrypoint, command, **kw)

    ctx.probe = spy  # type: ignore[method-assign]
    assert cc.check_image_contents(ctx)[0] == cc.PASS  # type: ignore[arg-type]
    assert len(seen) == 1
    assert seen[0][-1] == PKG_DIR
    assert "PRIVATE KEY-----" in seen[0]
    assert not any(a.startswith("--exclude-dir") for a in seen[0])


@pytest.mark.parametrize(
    "proc",
    [
        cc.Proc(2, "", f"grep: {PKG_DIR}: No such file or directory\n"),  # required, not optional
        cc.Proc(2, "", f"grep: {PKG_DIR}/config.py: Permission denied\n"),
        cc.Proc(124, "", "timed out after 60.0s: docker run"),
    ],
)
def test_image_contents_package_grep_fails_closed(image_env: None, proc: object) -> None:
    status, reason = cc.check_image_contents(FakeCtx({"grep-pkg": proc}))  # type: ignore[arg-type]
    assert status == cc.FAIL
    assert "grep-pkg" in reason


# Real GNU find/grep (UTF-8 locale) quote paths with U+2018/U+2019; other locales use ASCII.
LQ, RQ = "\u2018", "\u2019"


@pytest.mark.parametrize(
    ("line", "prog"),
    [
        (f"find: {LQ}/nonexistent{RQ}: No such file or directory", "find"),
        (f"find: {LQ}/root{RQ}: No such file or directory", "find"),
        ("find: '/nonexistent': No such file or directory", "find"),
        ('find: "/nonexistent": No such file or directory', "find"),
        ("find: `/nonexistent': No such file or directory", "find"),
        ("grep: /root: No such file or directory", "grep"),
        (f"grep: {LQ}/mnt{RQ}: No such file or directory", "grep"),
    ],
)
def test_scan_problems_tolerates_absent_optional_dirs_in_any_quote_style(
    line: str, prog: str
) -> None:
    # find exits 1 when only ENOENT errors occurred; grep exits 2. Both must be accepted.
    code = 1 if prog == "find" else 2
    proc = cc.Proc(code, "", line + "\n")
    assert cc.scan_problems(prog, proc, cc.OPTIONAL_SCAN_DIRS, ok_codes=(0,)) == []


def test_scan_problems_accepts_real_find_stderr_block_with_exit_1() -> None:
    err = "".join(
        f"find: {LQ}{d}{RQ}: No such file or directory\n"
        for d in ("/run", "/home", "/root", "/srv", "/opt", "/mnt", "/nonexistent")
    )
    proc = cc.Proc(1, "/app/x/.env\n", err)
    assert cc.scan_problems("find-app", proc, cc.OPTIONAL_SCAN_DIRS, ok_codes=(0,)) == []


@pytest.mark.parametrize(
    "line",
    [
        f"find: {LQ}/root{RQ}: Permission denied",
        "find: '/root': Permission denied",
        "grep: /root: Permission denied",
        f"find: {LQ}/app{RQ}: No such file or directory",  # required dir
        f"find: {LQ}/app/.venv/lib{RQ}: No such file or directory",  # required dir
        f"find: {LQ}/etc/passwd{RQ}: No such file or directory",  # not an optional dir
        f"find: {LQ}/root/x{RQ}: No such file or directory",  # not the optional dir itself
        "find: unknown option -- z",
        "docker: Error response from daemon: boom",
    ],
)
def test_scan_problems_still_rejects_everything_else(line: str) -> None:
    proc = cc.Proc(1, "", line + "\n")
    assert cc.scan_problems("x", proc, cc.OPTIONAL_SCAN_DIRS, ok_codes=(0, 1))


def test_scan_problems_rejects_permission_error_mixed_with_tolerated_enoent() -> None:
    err = (
        f"find: {LQ}/nonexistent{RQ}: No such file or directory\n"
        f"find: {LQ}/root{RQ}: Permission denied\n"
    )
    proc = cc.Proc(1, "", err)
    assert cc.scan_problems("x", proc, cc.OPTIONAL_SCAN_DIRS, ok_codes=(0,))
