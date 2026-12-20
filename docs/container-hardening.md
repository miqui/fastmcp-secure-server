---
title: Container hardening verification
status: accepted
date: 2026-12-20
owner: miguel
slug: container-hardening
related:
  - threat-model.md
  - decisions/0007-docker-hardening.md
  - decisions/0002-plain-http-posture.md
---

# Container hardening verification

## Purpose

[ADR 0007](decisions/0007-docker-hardening.md) specifies how the image must be built and run;
the threat model ([T14, T15](threat-model.md)) says Task 11 proves the controls hold.
`scripts/container_checks.py` does that: it starts throw-away containers from a built image, probes
them from the inside (`/proc`, `id`, `find`, write attempts) and the outside (`docker inspect`,
HTTP, LAN connect) and prints one `PASS` / `FAIL` / `SKIP` line per check with a one-line reason.
It exits `1` if any check fails, `2` if docker or the image is missing.

It tests the **image plus the run flags from `scripts/run-docker.sh` / `compose.yaml`**. A
hardening flag silently dropped from those files is not caught by the script (a unit test only
checks that the script's flag list still matches `run-docker.sh` and `compose.yaml` text).

## How to run

Prerequisite: the image exists (`scripts/run-docker.sh build` → `fastmcp-secure-server:local`).

```sh
# CI / interactive: containers use `docker run --rm` and are stopped when their check ends
uv run scripts/container_checks.py [--image fastmcp-secure-server:local]

# Unattended local use: no --rm, unique names printed at the end for later `docker rm`
uv run scripts/container_checks.py --keep-containers
```

Other options: `--only 1,3,8` (run a subset), `--name-prefix` (default `task11`),
`--tmp-dir DIR` (parent of the throw-away key directory).

Notes:

- A fresh RSA-3072 keypair and a 15-minute RS256 token are generated in a temp dir that is deleted
  on exit. Only the **public** key is mounted (read-only); the private key never enters a container;
  tokens are never printed in full.
- Every long-running container is started through `timeout N …` (45 s, 60 s for the healthcheck
  check, 40 s for stdio), so nothing outlives the run for long even if the script is interrupted.
  In `--keep-containers` mode the script never stops or removes anything; clean up afterwards with
  `docker rm $(docker ps -aq --filter name=task11-)` (once the self-terminating ones have exited).
- Containers are named `<prefix>-<purpose>-<runid>`, e.g. `task11-http-0c085b`.
- Each check is independent: an exception in one becomes a `FAIL` for that check only.
- HTTP containers publish on an **ephemeral** host port (`127.0.0.1::8000`), so no fixed port can clash.
- Fast unit tests of the script's parsing/building helpers live in
  `tests/test_container_checks_unit.py` (no docker needed).

## What each check proves

| # | Check | Evidence it relies on |
|---|-------|-----------------------|
| 1 | Runs as uid/gid 10001, not root | `id` in a container started **without** `--user`, so it tests the image's default `USER`, not only the flag |
| 2 | Read-only rootfs; `/tmp` writable but `noexec` | As uid 10001: writes to `/app/x` and `/etc/x` fail; `/proc/mounts` shows `/` as `ro` and `/tmp` as tmpfs with `noexec,nosuid`; copying `/bin/true` to `/tmp` works but executing it gives *Permission denied*. Also as **root** (same flags): `touch /etc/x` must fail with *Read-only file system*, which isolates the read-only mount from ordinary file permissions |
| 3 | All capabilities dropped | `CapInh/CapPrm/CapEff/CapBnd/CapAmb` in `/proc/self/status` are all zero for the default user **and** for root (root is the case where `--cap-drop ALL` actually matters) |
| 4 | `no-new-privileges` | `NoNewPrivs: 1` in `/proc/self/status` |
| 5 | Resource limits applied | `docker inspect` of a running HTTP container: `PidsLimit=128`, `Memory=256 MiB`, `NanoCpus=1e9`; additionally not privileged, `ReadonlyRootfs`, `CapDrop=[ALL]`, `no-new-privileges` in `SecurityOpt`, no `docker.sock` mount |
| 6 | Published on loopback only | `NetworkSettings.Ports` and `docker port` show only `127.0.0.1`; `/health` is reachable there; connecting to the machine's LAN IPv4 on the same port must fail (refused). `SKIP` with a reason if no non-loopback IPv4 exists |
| 7 | No keys/.env/tests/docs in the image; clean env | Shell-free `find` for `.env*`, `*.pem`, `*.key`, `id_rsa*`, `.git`, `.keys`, `tests`, `test`, `docs`, `*.md` in `/app` (excluding third-party `site-packages`, which legitimately ship such files), `/run`, `/home`, `/root`, `/srv`, `/opt`, `/mnt`; the same search inside the installed `fastmcp_secure_server` package; `grep` for `PRIVATE KEY-----` text in the same locations and, separately, inside the installed `fastmcp_secure_server` package (excluded from the first `grep` together with third-party packages); **positive controls** (the same `find`/`grep` must match something inside `site-packages`, so an empty result cannot be a blind probe). The scan probes run as root (same read-only/cap-drop/no-new-privileges flags) and fail closed: a timeout, permission error, missing required path (`/app`, `/app/.venv/lib`), other stderr, or nonzero exit without diagnostics is reported as an incomplete scan (FAIL), never as clean; only "No such file" for the optional directories (`/run`, `/home`, `/root`, `/srv`, `/opt`, `/mnt`) is tolerated. `Config.Env` names matching `KEY/TOKEN/SECRET/PASSWORD/CREDENTIAL` fail unless allow-listed: `GPG_KEY` (base-image public GPG fingerprint, also checked to be 40 hex chars) and `FSS_JWT_PUBLIC_KEY_FILE` (a *path* to the public key mount). Values that look like PEM or JWT material fail regardless of name |
| 8 | HTTP behaviour inside the hardened container | `GET /health` 200; `POST /mcp` without token 401; with a valid token 200; with a valid token but `Origin: http://evil.example` 403; with a valid token but `Host: evil.example` 421 |
| 9 | stdio with `--network none` | `docker run -i --network none … --transport stdio`: `initialize` and `tools/list` succeed, and every stdout line is a JSON-RPC 2.0 object (no banner or log bytes on the protocol channel) |
| 10 | Fail-closed without the key mount | Starting the HTTP server with no `/run/keys/public.pem` exits non-zero (not 0, not the `timeout` code), the output names `FSS_JWT_PUBLIC_KEY_FILE`, and contains no PEM/JWT-looking material |
| 11 | HEALTHCHECK turns healthy | Polls `State.Health.Status` of a running container for up to 40 s; fails on `unhealthy`, a missing HEALTHCHECK or timeout |

Not covered (see ADR 0007 consequences): seccomp/AppArmor profile strength, user-namespace
remapping, image signing, CVE scanning of the base image. The `--rm` code path (default mode)
is covered by unit tests of the argument builder; the real run below used `--keep-containers`.

## Captured output

Real run on 2026-12-20, Docker 29.7.2 on macOS (Docker Desktop), image
`fastmcp-secure-server:local` built from the Task 10 Dockerfile:

```text
$ uv run scripts/container_checks.py --keep-containers
image: fastmcp-secure-server:local  mode: keep-containers (no --rm)
throw-away public key mounted from temp dir; sample token eyJhbGciOiJS...
[PASS] 01 runs as uid/gid 10001, not root: default image user is uid=10001 gid=10001 (not root): uid=10001(fss) gid=10001(fss) groups=10001(fss)
[PASS] 02 read-only rootfs, /tmp writable but noexec: / is ro; as uid 10001: /app,/etc writes fail; as root /etc write -> 'touch: cannot touch '/etc/x': Read-only file system'; /tmp writable but exec -> 'sh: 1: /tmp/t: Permission denied' (tmpfs nodev,noexec,nosuid,relatime,rw,size=16384k)
[PASS] 03 all capabilities dropped: CapInh/CapPrm/CapEff/CapBnd/CapAmb all 0000000000000000 for both the default user and root under --cap-drop ALL
[PASS] 04 no-new-privileges set: NoNewPrivs: 1
[PASS] 05 pids/memory/cpu limits applied: PidsLimit=128, Memory=256MiB, NanoCpus=1000000000 (1.0 CPU), not privileged, no docker.sock
[PASS] 06 published on host loopback only: bound 127.0.0.1:63202 only; 192.168.1.65:63202 -> connection refused
[PASS] 07 no keys/.env/tests/docs/secret env in image: no .env/*.pem/*.key/id_rsa*/.git/tests/docs/*.md and no private-key text in /app (outside third-party site-packages), none in the installed package; env names clean (allow-listed: GPG_KEY, FSS_JWT_PUBLIC_KEY_FILE)
[PASS] 08 HTTP behaviour in hardened container: GET /health -> 200; POST /mcp no token -> 401; POST /mcp valid token -> 200; POST /mcp bad Origin -> 403; POST /mcp bad Host -> 421
[PASS] 09 stdio with --network none: initialize + tools/list OK (echo, note_add, note_list, whoami); all 2 stdout lines are JSON-RPC 2.0
[PASS] 10 fail-closed without key mount: exit 2, fail-closed; message: 'error: invalid configuration: FSS_JWT_PUBLIC_KEY_FILE must point to an existing, readable file'
[PASS] 11 HEALTHCHECK becomes healthy: State.Health.Status=healthy after 7s

SUMMARY: 11 passed, 0 failed, 0 skipped
containers left behind (remove with `docker rm`):
  task11-id-0c085b
  task11-rofs-0c085b
  task11-rofs-root-0c085b
  task11-caps-default-0c085b
  task11-caps-root-0c085b
  task11-nnp-0c085b
  task11-limits-0c085b
  task11-publish-0c085b
  task11-find-app-0c085b
  task11-find-pkg-0c085b
  task11-grep-key-0c085b
  task11-ctl-find-0c085b
  task11-ctl-grep-0c085b
  task11-http-0c085b
  task11-stdio-0c085b
  task11-nokey-0c085b
  task11-health-0c085b
```

Observations:

- Check 11 reported healthy after 7 s, earlier than the 30 s `--interval` would suggest; Docker
  evidently runs the first probe shortly after start. The script only requires "healthy within 40 s".
- The LAN probe used this machine's `192.168.1.65`; on a host with no non-loopback IPv4 address
  check 6 reports `SKIP` for that sub-probe (the inspect/`docker port` part still ran).
