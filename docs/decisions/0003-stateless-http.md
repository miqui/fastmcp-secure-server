---
title: "ADR 0003: Stateless HTTP"
status: accepted
date: 2026-12-19
owner: miguel
slug: 0003-stateless-http
related:
  - ../threat-model.md
  - ../spike-notes.md
  - 0002-plain-http-posture.md
---

# ADR 0003: Stateless HTTP

Threat model: [../threat-model.md](../threat-model.md) (T3, T8).

## Context

MCP's spec calls out "State Handle Hijacking" (guessing/replaying session or object ids). The server should not depend on a server-side session identifier for authorization.

Spike evidence ([spike-notes.md](../spike-notes.md) §3):
- **The default is stateful**, even for `mcp.run(transport="http")` and `http_app()`: `initialize` returns `mcp-session-id`. With `stateless_http=True` no `Mcp-Session-Id` is issued in either mode.
- **Protocol versions served:** a legacy `initialize` is answered with `2025-11-25` (client asking `2026-07-28` or an unknown version gets `2025-11-25`; asking `2025-06-18` gets `2025-06-18`). `2026-07-28` is **not** negotiated through `initialize`; it is a separate, handshake-less per-request wire (headers `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method`, optional `Mcp-Name`, and `params._meta` with protocol version/client capabilities), with no session id. An unsupported modern version returns 400 `-32022` with `data.supported == ["2026-07-28"]`. It works in both stateful and stateless configs.
- `fastmcp.Client("http://…/mcp", auth=<token>)` negotiates `2026-07-28` against the server.
- **mcpjam 3.13.0** limits: `server doctor` always negotiates **2025-11-25**; `doctor` and `tools list/call` have no protocol flag; `server probe --protocol-version` accepts `2025-03-26`, `2025-06-18`, `2025-11-25` and rejects `2026-07-28` with `USAGE_ERROR`. mcpjam 7.5.0 exists but is untested.

## Decision

1. Pass **`stateless_http=True` explicitly** to both `run(transport="http", …)` and `http_app(…)`. No behaviour depends on `Mcp-Session-Id`.
2. Authorization data comes only from the verified bearer token on every request; notes are keyed `<sub>:<id>` with `sub` from the token ([threat model T8](../threat-model.md)).
3. Serve both wires and **test both**:
   - **2025-11-25** (and 2025-06-18): via mcpjam (`server doctor`, `tools list`, `tools call`) and curl `initialize`.
   - **2026-07-28**: via `fastmcp.Client` (asserting `client.protocol_version == "2026-07-28"`) and/or raw curl using the per-request `_meta` envelope. mcpjam 3.13.0 cannot be used for this; docs and README say so and do not claim mcpjam covers 2026-07-28.
4. Tests assert **no `mcp-session-id` header** in responses for both wires.

Status: Accepted.

Governs: plan Task 8 (server + entrypoints, `stateless_http=True`; in-process `fastmcp.Client` over both transports), Task 9 (HTTP tests incl. no session header and both protocol wires), Task 13 (mcpjam procedure and its documented limits), Task 15 (README wording).

## Status

Accepted (2026-12-19, owner: miguel).

## Consequences

- No server-side session to hijack, expire, or store; horizontal scaling and restarts are trivial.
- Features that need server-held state (SSE resumption via event store, server-to-client requests/sampling tied to a session) are not supported. GET/DELETE/SSE-resume behaviour was not exercised in the spike.
- Per-request auth and per-subject rate limiting ([ADR 0006](0006-rate-limiting-per-subject.md)) are the only state-like mechanisms; counters are in-process.
- mcpjam-based CI/manual checks cover 2025-11-25 only; 2026-07-28 coverage depends on our own client/curl tests.
- If mcpjam ≥ 7.x adds 2026-07-28 support, the procedure can be upgraded; until verified it is not documented as such.

## Alternatives considered

1. **Stateful sessions (library default).** Rejected: introduces `Mcp-Session-Id` as an extra handle to protect and expire, with no feature we need.
2. **Stateful with session-bound-to-subject checks.** Rejected: more code and state for no functional gain.
3. **Only support 2025-11-25.** Rejected: the library already serves both; testing both costs little and avoids a blind spot.
4. **Upgrade to mcpjam 7.5.0 now.** Deferred: untested; plan pins `@mcpjam/cli@3.13.0` for reproducibility.
