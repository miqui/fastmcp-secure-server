---
title: "ADR 0007: Docker hardening"
status: accepted
date: 2026-12-19
owner: miguel
slug: 0007-docker-hardening
related:
  - ../threat-model.md
  - ../spike-notes.md
  - 0002-plain-http-posture.md
---

# ADR 0007: Docker hardening

Threat model: [../threat-model.md](../threat-model.md) (T1, T14, T15, T2).

## Context

The server ships as a container so the host needs only Docker (TBD-1, resolved: the image bundles pinned runtime deps, including JWT/crypto libs). A container that runs as root with a writable filesystem and all default capabilities turns any server or dependency bug into a stronger foothold. Plain HTTP ([ADR 0002](0002-plain-http-posture.md)) means the network exposure must be minimised at publish time.

Spike evidence ([spike-notes.md](../spike-notes.md) §4): a container bound `0.0.0.0:8000` inside and published `127.0.0.1:PORT:8000` worked with `host_origin_protection=True` and no `allowed_hosts` (host curl OK, `host.docker.internal` → 421, evil Origin → 403); an in-container Python `urllib` healthcheck against `http://127.0.0.1:8000/health` returned 200. Base image `python:3.12-slim` pulled and `pip install fastmcp==4.2.10` built in ~20 s. `mcpjam server doctor` against the container and Docker stdio via mcpjam were **not run** (Tasks 11/13).

## Decision

Dockerfile / `compose.yaml` (Tasks 10–11):

1. **Multi-stage build**; final image contains only the venv and source; `uv sync --frozen --no-dev` (lockfile enforced, no dev tools in the runtime image).
2. **Base `python:3.12-slim` pinned by digest** (`FROM python:3.12-slim@sha256:…`), refreshed deliberately; digest recorded in the Dockerfile with a comment.
3. **Non-root user UID/GID 10001**, no login shell, `USER 10001:10001`.
4. **Read-only root filesystem** (`read_only: true`) with **tmpfs `/tmp`** (`noexec,nosuid`, size-limited).
5. **`cap_drop: [ALL]`** and **`security_opt: [no-new-privileges:true]`**; no `privileged`, no Docker socket, no host networking.
6. **Resource limits:** `pids_limit` (e.g. 128) and `mem_limit` (e.g. 256m) with CPU cap.
7. **HEALTHCHECK in Python** (`urllib` to `http://127.0.0.1:8000/health`, no `curl` installed); interval/timeout/retries set.
8. **Key material mounted read-only as a file** (`./.keys/public.pem:/run/keys/public.pem:ro`); only the **public** key is ever mounted; private signing key never enters the image or container. No secrets in `ENV`/build args/layers.
9. **`.dockerignore`** excludes `.env`, keys, `.git`, tests, `.venv`, caches.
10. **Publish only on host loopback:** `127.0.0.1:8000:8000`; container binds `0.0.0.0` internally with `host_origin_protection=True` explicit.
11. The image entrypoint is `fastmcp-secure-server`; `--transport stdio` works with `docker run -i`.

Status: Accepted.

Governs: plan Task 10 (Dockerfile, compose, run scripts, `docker inspect` verification), Task 11 (negative checks: cannot write rootfs, non-root, no caps), Task 12 (CI: hadolint, build, hardened run, mcpjam smoke), Task 13 (mcpjam against container), plus supply chain controls in the threat model (T15).

## Status

Accepted (2026-12-19, owner: miguel).

## Consequences

- Smaller blast radius for T14; attackers cannot persist on the rootfs or acquire capabilities via setuid.
- Runtime code must not write outside `/tmp` (notes are in-memory); Python needs `PYTHONDONTWRITEBYTECODE=1` or pre-compiled bytecode on a read-only rootfs.
- Digest pins go stale; need a refresh routine (and `pip-audit` / image scans) — supply chain residual risk is Medium (T15).
- `docker run -i` stdio grants whoever can run Docker full trust (T13).
- The healthcheck depends on `127.0.0.1` being an allowed Host (it is, by default).
- No seccomp/AppArmor beyond Docker defaults, no user-namespace remapping, no image signing in this iteration.

## Alternatives considered

1. **Distroless or `python:3.12-alpine`.** Distroless complicates the Python healthcheck and debugging; alpine/musl has wheel compatibility risk for `cryptography`. `slim` chosen for compatibility; revisit later.
2. **Tag-only base image (`python:3.12-slim`).** Rejected: mutable; digest pin gives reproducibility.
3. **`curl` healthcheck.** Rejected: extra binary in the image; Python is already present.
4. **Run as root inside, rely on `cap_drop`.** Rejected: root + writable rootfs defeats the model.
5. **Publish on `0.0.0.0:8000`.** Rejected: cleartext tokens exposed to the LAN ([ADR 0002](0002-plain-http-posture.md)).
6. **`pip install` in the image instead of `uv sync --frozen`.** Rejected: bypasses the lockfile.
