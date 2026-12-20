---
title: "ADR 0002: Plain-HTTP posture"
status: accepted
date: 2026-12-19
owner: miguel
slug: 0002-plain-http-posture
related:
  - ../threat-model.md
  - ../spike-notes.md
  - 0001-bearer-jwt-resource-server.md
  - 0007-docker-hardening.md
---

# ADR 0002: Plain-HTTP posture

Threat model: [../threat-model.md](../threat-model.md) (T1, T2, T10, T19).

## Context

The requirement is a server that speaks plain HTTP (no TLS). Bearer tokens over cleartext HTTP are sniffable by any on-path observer, which cannot be eliminated under that requirement. The transport spec (2025-11-25) says servers MUST validate the `Origin` header to prevent DNS-rebinding attacks and SHOULD bind to localhost only when running locally.

Spike evidence ([spike-notes.md](../spike-notes.md) §4):
- `http_app()` called without `host_origin_protection` has the guard **off**: `Origin: http://evil.example` → 200 and `Host: evil.example` → 200.
- With `host_origin_protection=True`: bad Origin → **403**, bad Host → **421** (not 403), both before auth, `/health` also guarded.
- Ports in `allowed_hosts` are **ignored**; `Host: 127.0.0.1:9999` passes.
- Loopback Origins on **any port** pass even when `allowed_origins` is set.
- `"auto"` only guards when the bind address is loopback (source-read); a Docker `0.0.0.0` bind would be unguarded.
- Docker: bind `0.0.0.0` in the container, publish `-p 127.0.0.1:PORT:8000`, `host_origin_protection=True`: host curl works; `host.docker.internal` → 421; evil Origin → 403; in-container healthcheck on `127.0.0.1` → 200.
- `max_request_body_size=65536`: 70000 bytes → 413 (spike §5).

## Decision

1. **Default bind `127.0.0.1`.** Binding any non-loopback host requires the explicit flag `--allow-nonloopback`, and the process logs a cleartext-transport warning at startup. Config validation rejects non-loopback hosts without the flag (fail closed).
2. **`host_origin_protection=True` is always passed explicitly**, in both `run()` and `http_app()` paths and in Docker. Never rely on the default or `"auto"`.
3. `allowed_hosts` lists **bare hostnames** only (no ports — they are not enforced); defaults (`127.0.0.1`, `localhost`, `::1`) always apply. `allowed_origins` is only for non-loopback browser origins and is a dev-only setting documented as such; documentation must state that loopback origins pass regardless.
4. **Token TTL ≤ 15 minutes**: `mint_token.py` caps `--ttl` at 900 s; server-side validation also rejects tokens with a lifetime longer than the configured maximum ([ADR 0005](0005-token-validation-hardening.md)).
5. **Docker publishes `127.0.0.1` only** (`127.0.0.1:8000:8000`); the container binds `0.0.0.0` internally ([ADR 0007](0007-docker-hardening.md)). The in-container healthcheck uses `127.0.0.1` as Host.
6. **A TLS-terminating reverse proxy is required for any off-host use.** README production checklist says so; the proxy should also add an IP-level rate limit and a body cap.
7. `max_request_body_size=65536` on `http_app`.
8. HTTP mode refuses to start without verifier config ([ADR 0001](0001-bearer-jwt-resource-server.md), [ADR 0005](0005-token-validation-hardening.md)); there is no "auth off" flag.

Status: Accepted.

Governs: plan Task 4 (loopback check, `--allow-nonloopback`), Task 8 (entrypoint, warning, `/health`), Task 9 (Origin 403 / Host 421 / 413 tests), Task 10 (Docker publish address), Task 11, Task 15 (README cleartext warning, production checklist).

## Status

Accepted (2026-12-19, owner: miguel).

## Consequences

- Cleartext token exposure off-host is **documented, not eliminated**; operators who ignore the warning accept it.
- Tests must expect 421 for bad Host and 403 for bad Origin; HTTP-level tests do not rely on a 403 for scope or rate-limit ([ADR 0004](0004-scope-model-and-failure-semantics.md), [ADR 0006](0006-rate-limiting-per-subject.md)).
- Browser pages on other loopback ports can reach the endpoint with a valid token; accepted residual risk (T2).
- Reaching the container by another hostname (e.g. `host.docker.internal`) returns 421 unless that bare name is added to `allowed_hosts`.
- The Inspector UI works from loopback origins without extra config; non-loopback Inspector origins need `allowed_origins` and CORS (CORS untested in the spike).

## Alternatives considered

1. **Terminate TLS in the server (self-signed/uvicorn certs).** Rejected: out of the stated requirement, shifts certificate management into the image; a proxy does it better.
2. **`host_origin_protection="auto"`.** Rejected: leaves the guard off for `0.0.0.0` binds, i.e. exactly the Docker case.
3. **Rely on the default (off).** Rejected: spike showed evil Origin/Host accepted.
4. **Bind `0.0.0.0` by default.** Rejected: exposes cleartext tokens to the LAN by default; transport spec recommends localhost.
5. **Pin the port in `allowed_hosts`.** Rejected: ports are ignored by the library, so it would give false assurance.
6. **Write a custom Origin allow-list middleware to close the loopback-any-port gap.** Deferred: the bearer token remains the primary control; revisit if the residual risk is judged too high.
