---
title: Threat model — fastmcp-secure-server
status: accepted
date: 2026-12-19
owner: miguel
slug: threat-model
related:
  - spike-notes.md
  - decisions/0001-bearer-jwt-resource-server.md
  - decisions/0002-plain-http-posture.md
  - decisions/0003-stateless-http.md
  - decisions/0004-scope-model-and-failure-semantics.md
  - decisions/0005-token-validation-hardening.md
  - decisions/0006-rate-limiting-per-subject.md
  - decisions/0007-docker-hardening.md
  - container-hardening.md
---

# Threat model — fastmcp-secure-server

Scope: a small MCP server built on FastMCP 4.2.12 that serves **stdio** and **plain HTTP** (no TLS) and ships as a hardened Docker image. Evidence for library behaviour comes from [spike-notes.md](spike-notes.md) (run against FastMCP 4.2.10 / mcp 2.4.0, 2026-12-19; the test suite re-checks the behaviour it covers on the locked version); section references like "spike §4" point there. Where the original plan text and the spike disagree, the spike wins (plan §7b).

Reference documents: MCP [Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices) and the [2025-11-25 transport spec](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) (Origin validation, localhost binding, authentication of all connections).

Decision records (each governs part of this model):

| ADR | Topic |
|---|---|
| [0001](decisions/0001-bearer-jwt-resource-server.md) | Bearer-JWT resource server, no OAuth flow |
| [0002](decisions/0002-plain-http-posture.md) | Plain-HTTP posture, loopback bind, Origin/Host guard |
| [0003](decisions/0003-stateless-http.md) | Stateless HTTP, protocol versions, mcpjam limits |
| [0004](decisions/0004-scope-model-and-failure-semantics.md) | Scope model and real failure semantics |
| [0005](decisions/0005-token-validation-hardening.md) | Required `exp`/`iss`/`aud`, fail-closed config |
| [0006](decisions/0006-rate-limiting-per-subject.md) | Per-subject rate limiting |
| [0007](decisions/0007-docker-hardening.md) | Docker hardening |

Plan task numbers below refer to the implementation plan (Phase B core: 4 config, 5 auth, 6 tools, 7 middleware + logging, 8 server + entrypoints, 9 HTTP security tests; Phase C: 10 Dockerfile, 11 container negative checks; Phase D: 12 CI, 13 mcpjam run, 14 security review).

## 1. Assets

| Asset | Why it matters |
|---|---|
| Bearer access tokens (JWTs) | Possession = access; sniffable on cleartext HTTP |
| JWT verification key / JWKS configuration | Integrity of every authorization decision |
| Private signing key (dev only, `./.keys/`) | Anyone holding it can mint any token; never present in the image |
| Per-subject notes (`<sub>:<id>`) | The only user data the demo server holds |
| Server availability | A shared rate-limit bucket or oversize body could deny service to all callers |
| Host (developer machine / Docker host) | Must not be reachable through the server (no shell/fs tools) |
| Logs | Must never contain `Authorization` values or key material |

## 2. Actors

| Actor | Capability assumed |
|---|---|
| Legitimate client | Holds a valid, short-lived JWT with some subset of scopes |
| Read-only / under-scoped client | Valid token, fewer scopes than the attacker wants |
| Network attacker (on-path) | Reads/modifies cleartext HTTP off-host |
| Malicious web page | Runs in the user's browser, can send requests to `127.0.0.1` / DNS-rebound names |
| Foreign token holder | Valid token from the same or another issuer, but not minted for this audience |
| Other local user / process | Can connect to loopback ports on a shared host |
| Compromised dependency / base image | Supply-chain adversary |
| Operator | Trusted, but can misconfigure (non-loopback bind, missing iss/aud) |

## 3. Trust boundaries

```
 [ stdio client ] ══ pipe (process trust) ══► [ server process ]        B1: no auth, no network
 [ HTTP client  ] ── plain HTTP + Bearer ───► [ Host/Origin guard → body cap → JWT → middleware → tool scope ]
                                                                         B2: loopback only by default
 [ docker host  ] ── 127.0.0.1:8000 publish ─► [ container 0.0.0.0:8000, non-root, ro rootfs ]
                                                                         B3: host loopback ⇄ container netns
 [ IdP / JWKS   ] ── HTTPS (prod only) ──────► [ verifier ]              B4: only outbound network call
```

- **B1 stdio.** The client launches the server as a child process; trust is inherited from whoever can execute it. FastMCP applies no auth and skips component scope checks; `get_access_token()` returns `None` (spike §2, §6). Safe only because the tool surface has no host-access tools.
- **B2 HTTP.** Everything arriving on the socket is untrusted until it passes, in order: Host/Origin guard (runs *before* auth, spike §4), body-size cap, JWT verification, middleware, per-tool scope check.
- **B3 container.** Inside the container the server binds `0.0.0.0` (required for publish); exposure is limited by the host publish address (`127.0.0.1`) and by `host_origin_protection=True` set explicitly (spike §4, Docker run).
- **B4 JWKS (prod).** The only outbound request the server may make is the JWKS fetch; `ssrf_safe` is on. Not exercised in the spike.

## 4. Threat list (STRIDE-style)

Legend — **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege. "Verified by" cites plan task numbers; test names are indicative and will be fixed when those tasks land.

### T1. Cleartext HTTP token sniffing — I, S

- **Threat:** Plain HTTP exposes `Authorization: Bearer …` to any on-path observer off-host; stolen token = full access until `exp`.
- **Mitigation:** Default bind `127.0.0.1`; non-loopback requires `--allow-nonloopback` and logs a cleartext warning; token TTL ≤ 15 min enforced at mint time and capped by validation (ADR 0005); Docker publishes `127.0.0.1` only; README requires a TLS-terminating proxy for any off-host use. See [ADR 0002](decisions/0002-plain-http-posture.md).
- **Residual risk:** **High if the operator ignores the warning** and exposes the port; **not eliminable** under the "plain HTTP" constraint. Same-host users on loopback can still sniff with sufficient privilege.
- **Verified by:** Task 4 (loopback check / flag tests), Task 10 (`docker inspect` published address), Task 14 (review notes cleartext as accepted-with-docs).

### T2. DNS rebinding / cross-origin browser access — S, I, E

- **Threat:** A web page rebinds a hostname to `127.0.0.1` or posts directly to the loopback port, using the browser as a confused client. Transport spec: servers MUST validate `Origin` and SHOULD bind to localhost.
- **Mitigation:** `host_origin_protection=True` passed explicitly (the `http_app()` default is **off**: spike §4, port 65482 returned 200 for `Origin: http://evil.example`; `"auto"` would not guard a `0.0.0.0` bind, source-read). Bad Origin → **403**, bad Host → **421**, both before auth (spike §4). A bearer token is still required, so a rebound page without the token gets 401 at best. See [ADR 0002](decisions/0002-plain-http-posture.md).
- **Residual risk (spike finding):** **Loopback Origins on any port pass even with `allowed_origins` set** (e.g. `Origin: http://localhost:3000` → 200 when `allowed_origins=[http://127.0.0.1:65478]`; spike §4). `allowed_origins` is therefore not an allow-list for loopback pages: any web page served from another loopback port can reach the endpoint, still gated by the bearer token. Also, **ports in `allowed_hosts` are ignored** (`Host: 127.0.0.1:9999` → 200), so Host checks do not pin the port. Medium-low; token still required.
- **Verified by:** Task 9 (Origin 403, Host 421, `/health` guarded, loopback-other-port Origin documented as *accepted* in a test), Task 10/11 (Docker matrix), Task 13 (curl negatives).

### T3. Token replay / theft — S, I

- **Threat:** A captured or leaked valid token is replayed until expiry; no revocation list.
- **Mitigation:** Short TTL (≤ 15 min), mandatory `exp` (T6), per-subject rate limiting limits blast radius ([ADR 0006](decisions/0006-rate-limiting-per-subject.md)), tokens never logged (T12), `jti` logged for correlation. Stateless HTTP means no server-side session to hijack ([ADR 0003](decisions/0003-stateless-http.md)).
- **Residual risk:** **Medium.** Within TTL a stolen token is fully usable; no revocation/`jti` denylist is implemented (accepted; IdP-side revocation and short TTL are the control).
- **Verified by:** Task 5 (expired token rejected), Task 7 (no token in captured logs), Task 14.

### T4. Wrong-audience / foreign-token acceptance (token passthrough) — S, E

- **Threat:** The server accepts a token minted for another resource (MCP spec: servers MUST NOT accept tokens not issued for them; token passthrough is forbidden). Spike: a verifier built **without** `issuer`/`audience` accepts a foreign token (spike §1, `True`).
- **Mitigation:** Config layer fails closed when `iss` or `aud` is unset; verifier built with both; wrong `aud` / wrong `iss` / missing `aud` / missing `iss` all rejected (spike §1; 401 over HTTP, spike §1 q5). The server makes no downstream calls, so there is nothing to pass a token through to. See [ADR 0005](decisions/0005-token-validation-hardening.md), [ADR 0001](decisions/0001-bearer-jwt-resource-server.md).
- **Residual risk:** Low. A *list* `aud` containing our audience is accepted (spike §1) — correct per RFC 7519, but IdP-side audience hygiene is outside our control.
- **Verified by:** Task 4 (missing iss/aud → exit non-zero), Task 5 (wrong aud/iss tests), Task 13 (mcpjam/curl negatives).

### T5. `alg=none` / algorithm confusion — S, E

- **Threat:** Unsigned token, or HS256 token signed with the public-key PEM as HMAC secret.
- **Mitigation:** `JWTVerifier(public_key=…, algorithm="RS256")` pinned. Spike §1: `alg=none` REJECT, HS256-with-PEM REJECT, RS384 vs pinned RS256 REJECT, wrong key REJECT; constructor itself rejects `algorithm="none"` and HS* with a PEM key. Same results as HTTP 401 (spike §1 q5). See [ADR 0001](decisions/0001-bearer-jwt-resource-server.md), [ADR 0005](decisions/0005-token-validation-hardening.md).
- **Residual risk:** Low. JWKS mode and EC/PS algorithms were **not run** in the spike; algorithm pin applies there too and must be tested in Task 5.
- **Verified by:** Task 5 (alg=none, HS256 confusion, wrong key, RS384), Task 13.

### T6. Missing-`exp` tokens, fail-open `iss`/`aud` — S, E

- **Threat (spike finding):** `JWTVerifier` does **not** require `exp`: a validly signed token with no `exp` was ACCEPTed (HTTP 200) and would be valid forever (spike §1). `iss`/`aud` fail open when unset (T4).
- **Mitigation:** Our own enforcement on top of the library: subclass/wrap `JWTVerifier.load_access_token` and return `None` when `expires_at is None`; reject tokens whose `exp - iat` exceeds the max TTL; require `iss`/`aud` configured. This fix is **not yet verified** (spike §1 "Implication") and is the main thing Task 5 must prove. See [ADR 0005](decisions/0005-token-validation-hardening.md).
- **Residual risk:** Low once tested; **High until Task 5 lands** (library default is unsafe). Clock skew: `exp` has no leeway in the library (spike §1) — an operational annoyance, not a risk.
- **Verified by:** Task 5 (no-`exp` token → rejected, `exp`-too-far → rejected), Task 9 (HTTP 401).

### T7. Scope escalation / confusing failure semantics — E

- **Threat:** A read-only token invokes `note_add`. Additionally, clients/tests expecting HTTP 403 will misread results (spike finding: **there is no HTTP 403** for missing scope).
- **Mitigation:** Per-tool `auth=require_scopes(...)` with least-privilege scopes `notes:read`, `notes:write`, `server:read`; no wildcards. Observed: tool is **hidden** from `tools/list` and `tools/call` returns **HTTP 200 + JSON-RPC `-32001 "Unknown tool"`** (spike §2). Per-tool scopes are *not* placed in verifier `required_scopes` (that yields 401 on every request, spike §2). Tests assert the real codes. See [ADR 0004](decisions/0004-scope-model-and-failure-semantics.md).
- **Residual risk:** Low. Operators/log analysts must know denials are JSON-RPC errors inside HTTP 200 (documented). A token with all scopes is a god-token for the demo tools; issuers should mint least-privilege.
- **Verified by:** Task 5 (missing scope), Task 6 (tool tests), Task 9 (read-only token cannot see/call `note_add`: -32001, not 403), Task 13.

### T8. State-handle hijacking — S, I

- **Threat:** Client supplies an id/session handle and reads another subject's notes (MCP spec "State Handle Hijacking").
- **Mitigation:** Notes keyed `<sub>:<id>`, `sub` taken from the verified token (`get_access_token().subject`), never from tool arguments; ids generated with `secrets.token_urlsafe`; no `Mcp-Session-Id` dependence (`stateless_http=True`; spike §3: default is stateful and issues `mcp-session-id`). Per-subject notes quota. See [ADR 0003](decisions/0003-stateless-http.md).
- **Residual risk:** Low. In stdio all calls share one fixed local subject (T13). Notes are in-memory and lost on restart (accepted).
- **Verified by:** Task 6 (cross-subject isolation test), Task 8 (no session header in either transport mode).

### T9. Rate-limit bypass / starvation — D

- **Threat:** Default `RateLimitingMiddleware` uses one global bucket (`"global"`): one noisy caller exhausts it for everyone, and unauthenticated floods could burn the budget of legitimate users (spike §5). Limit hit surfaces as **HTTP 200 + JSON-RPC `-32000`**, not 429, so naive monitoring will not see it.
- **Mitigation:** Custom `get_client_id` keyed by token `sub`; shared bucket fallback for unauthenticated/stdio. Auth runs first, so unauthenticated requests receive 401 before reaching the limiter (spike §5). See [ADR 0006](decisions/0006-rate-limiting-per-subject.md).
- **Residual risk:** Medium-low. The `get_client_id` variant was **not run** in the spike. A subject with many valid tokens/`sub`s defeats it; there is no IP-level limit (needs a reverse proxy). In-process, per-instance counters only.
- **Verified by:** Task 7 (two subjects, one throttled, other unaffected; -32000 asserted), Task 9.

### T10. Oversize / malformed bodies — D

- **Threat:** Large request bodies exhaust memory or CPU.
- **Mitigation:** `max_request_body_size=65536` on `http_app`: 60000-byte payload OK, 70000/200000 → **413** (spike §5). Auth runs first, so unauthenticated oversize body gets 401 (spike §5). Pydantic length/charset constraints per tool arg, `strict_input_validation=True` (spike §5), `ResponseLimitingMiddleware` caps output (truncation verified, spike §5), per-subject notes quota. See [ADR 0004](decisions/0004-scope-model-and-failure-semantics.md) (limits) and [ADR 0002](decisions/0002-plain-http-posture.md).
- **Residual risk:** Low-medium. **Chunked requests without `Content-Length` were not tested** (spike §5); reverse proxy should also cap. Slowloris-style attacks are a uvicorn/proxy concern.
- **Verified by:** Task 6 (arg limits), Task 7 (response limit), Task 9 (413), Task 13.

### T11. Error and validation-message leakage — I

- **Threat:** Exceptions reveal paths/secrets.
- **Mitigation:** `mask_error_details=True`: a tool raising `ValueError("secret-internal-detail /etc/passwd")` returned only `-32602 "Error calling tool 'boom'"` (spike §5). Detail goes to the server log only.
- **Residual risk:** Low. Pydantic validation errors (`-32602`) still echo the client's *own* offending input (spike §5) — acceptable. The library's JWT-rejection warnings print the offending `iss`/`aud` values (spike §5) and must be routed through our redacting handler (T12).
- **Verified by:** Task 7 (masking test), Task 9.

### T12. Log leakage of `Authorization` / tokens — I

- **Threat:** Bearer tokens or key material land in logs (repudiation/disclosure).
- **Mitigation:** Structured JSON to **stderr only**; `Authorization`, tokens, key bytes never logged; only `sub`/`jti`; `include_payloads=False` (default; payload redaction untested, spike §5 — keep off); library's non-JSON, rich-formatted JWT warnings routed through our handler. Spike §5: `eyJ` absent from all captured server logs. Docs files are scanned for private-key blocks/JWTs (task-3 verify script) and `betterleaks dir .` runs before any push.
- **Residual risk:** Low. Third-party library log lines are a moving target; uvicorn access logs record request lines but not headers.
- **Verified by:** Task 7 (captured-log assertion: no `Bearer`, no `eyJ`), Task 14.

### T13. stdio trust model — S, E

- **Threat:** stdio has no authentication; anyone who can spawn the process has all capabilities. Scope checks are skipped, `get_access_token()` is `None`, `whoami` returns `subject: null`, and `note_add` succeeds (spike §2, §6). Stray stdout bytes corrupt the protocol channel.
- **Mitigation:** Accepted by design: same tool set, no host-access tools, fixed local subject for `note_*`; logs to stderr; `show_banner=False` (default untested, spike §6); Docker stdio uses `docker run -i`, which grants whoever runs Docker the same trust. Tools tolerate a `None` token. See [ADR 0001](decisions/0001-bearer-jwt-resource-server.md).
- **Residual risk:** Medium by nature, **bounded** by the minimal tool surface. Any future tool with host access would make stdio a local code-execution vector and requires a new ADR.
- **Verified by:** Task 8 (in-process stdio client; stdout contains only JSON-RPC, like spike `q6_stdio.py`), Task 6 (None-token handling), Task 13 (mcpjam stdio doctor).

### T14. Container escape / over-privileged container — E

- **Threat:** A bug in the server or a dependency becomes host compromise; writable rootfs lets an attacker persist.
- **Mitigation:** Non-root UID 10001, read-only rootfs + tmpfs `/tmp`, `cap_drop: ALL`, `no-new-privileges`, pids and memory limits, no Docker socket, key mounted read-only, no secrets baked in, `.dockerignore` excludes `.env`/keys/tests. See [ADR 0007](decisions/0007-docker-hardening.md).
- **Residual risk:** Low-medium: shared kernel; no seccomp/AppArmor profile beyond Docker's default; no user-namespace remapping.
- **Verified by:** Task 10 (`docker inspect` user/readonly/caps), Task 11 (cannot write rootfs, non-root, no caps; repeatable via `scripts/container_checks.py`, see [container-hardening.md](container-hardening.md)).

### T15. Supply chain — T, E

- **Threat:** Malicious or vulnerable dependency/base image/CI action.
- **Mitigation:** `uv.lock` committed, `uv sync --frozen`, `pip-audit` in CI (non-blocking on pull requests; also runs weekly), weekly Dependabot updates for Python packages, actions and base images, Dependabot alerts and security updates enabled in the repo settings, base images pinned by digest in literal `FROM` lines (Dependabot skips images set through an `ARG`), CI actions pinned by SHA with `permissions: contents: read`, no secrets in repo or image. See [ADR 0007](decisions/0007-docker-hardening.md).
- **Residual risk:** Medium: transitive deps (`fastmcp` pulls many) cannot be fully audited; `pip-audit` misses advisories that have not reached its database (GHSA-6hqr-xhrp-282v, 2026-12-29); Dependabot alerts do not cover base images, so digest pins go stale until the weekly Dependabot PRs are merged.
- **Verified by:** Task 10 (frozen sync, digest in Dockerfile), Task 11 (no keys/.env/secret env in the image, check 7 of [container-hardening.md](container-hardening.md)), Task 12 (CI `audit`, `docker` jobs).

### T16. SSRF — I, E

- **Threat:** The server is induced to fetch internal URLs.
- **Mitigation:** **No outbound-fetch tools** exist. The only outbound request is the JWKS fetch in prod mode, with `ssrf_safe=True` and a configured (not client-supplied) `JWKS_URI`. The JWT `jku`/`x5u` headers are not honoured (key source is config only).
- **Residual risk:** Low. **JWKS mode and `ssrf_safe` were not run in the spike** (spike §1 "Unverified"); a misconfigured `JWKS_URI` is an operator risk. Config validation requires `JWKS_URI` to be `https://` and not loopback/private unless an explicit dev flag is set.
- **Verified by:** Task 4 (config validation of `JWKS_URI`), Task 5 (JWKS-mode test with a local JWKS), Task 14.

### T17. Local server compromise via tools — E

- **Threat:** A tool call yields code execution or file access on the host.
- **Mitigation:** Tool surface is `whoami`, `echo`, `note_add`, `note_list` — **no shell, filesystem, or network tools**; inputs constrained by pydantic; strict validation. Spec "Local MCP Server Compromise" risks are thereby avoided rather than mitigated.
- **Residual risk:** Low. Dependency-level RCE falls under T15/T14.
- **Verified by:** Task 6 (tool tests, tool list assertion: exactly these tools), Task 14 (review of tool surface).

### T18. Confused deputy — N/A

- **Threat:** MCP proxy servers with static OAuth client IDs, dynamic client registration, and consent cookies.
- **Mitigation / status:** **Not applicable.** This server is not an OAuth proxy, has no downstream API, no client registration, and issues no tokens ([ADR 0001](decisions/0001-bearer-jwt-resource-server.md)). Revisit if a proxy/downstream call is ever added.
- **Residual risk:** None for the current design.
- **Verified by:** Task 14 (confirm no outbound calls or proxy code paths).

### T19. Unauthenticated surface (`/health`, challenge responses) — I

- **Threat:** The public health endpoint or 401 challenge leaks information or is abused.
- **Mitigation:** `/health` returns a static `{"status":"ok"}` only (spike §5), still behind the Host/Origin guard (421 for bad Host, spike §4); 401 challenge body is empty / generic (spike §5).
- **Residual risk:** Low: existence/liveness is disclosed to anyone who can reach the port.
- **Verified by:** Task 8 (/health body), Task 9, Task 10 (container healthcheck).

## 5. Summary matrix

| # | Threat | Primary control | Residual | Tasks |
|---|---|---|---|---|
| T1 | Cleartext token sniffing | Loopback bind, TTL, warning | High if exposed | 4, 10, 14 |
| T2 | DNS rebinding / Origin | `host_origin_protection=True` | Med-low (loopback origins any port) | 9, 10, 11, 13 |
| T3 | Token replay | Short TTL, rate limit | Medium | 5, 7, 14 |
| T4 | Foreign/wrong-aud token | Required `iss`/`aud` | Low | 4, 5, 13 |
| T5 | alg=none / confusion | Pinned RS256 | Low | 5, 13 |
| T6 | Missing `exp` | Own `exp` check | High until Task 5 | 5, 9 |
| T7 | Scope escalation | Per-tool `require_scopes` | Low | 5, 6, 9, 13 |
| T8 | State-handle hijack | `sub`-keyed notes, stateless | Low | 6, 8 |
| T9 | Rate-limit bypass | Per-subject limiter | Med-low | 7, 9 |
| T10 | Oversize bodies | 64 KiB cap → 413 | Low-med | 6, 7, 9, 13 |
| T11 | Error leakage | `mask_error_details` | Low | 7, 9 |
| T12 | Log leakage | stderr JSON redaction | Low | 7, 14 |
| T13 | stdio trust | No host tools | Medium (bounded) | 6, 8, 13 |
| T14 | Container escape | Hardening flags | Low-med | 10, 11 |
| T15 | Supply chain | Lockfile, digest, audit | Medium | 10, 12 |
| T16 | SSRF | No fetch tools, `ssrf_safe` | Low | 4, 5, 14 |
| T17 | Tool-based compromise | No shell/fs tools | Low | 6, 14 |
| T18 | Confused deputy | N/A | None | 14 |
| T19 | Public endpoints | Static body, guard | Low | 8, 9, 10 |

## 6. Out of scope / accepted risks

- **OAuth flow, Dynamic Client Registration, Protected Resource Metadata discovery.** Not implemented ([ADR 0001](decisions/0001-bearer-jwt-resource-server.md)). Clients obtain tokens out-of-band. Consequently `mcpjam server probe` reports `oauth_required` for unauthenticated calls and will 404 on `/.well-known/oauth-protected-resource` (spike §3); this is expected.
- **TLS termination.** Not provided. Plain HTTP is a stated requirement; any off-host use needs an external TLS proxy (T1, [ADR 0002](decisions/0002-plain-http-posture.md)).
- **Multi-tenant IdP / tenant isolation / user management.** One configured issuer and audience; no tenant model, no token issuance service, no revocation list.
- **HTTP-level 403 for missing scope.** Would need custom ASGI middleware; deliberately not built ([ADR 0004](decisions/0004-scope-model-and-failure-semantics.md)).
- **Loopback-origin pages on other ports** can reach the endpoint with a valid token (T2).
- **Token revocation / `jti` denylist**, **IP-based rate limiting**, **persistent or encrypted notes storage**, **audit-log shipping/tamper-proofing**.
- **Untested in the spike** (carried to Tasks 10/13): `mcpjam doctor` against Docker, JWKS mode, Docker stdio via mcpjam, default `show_banner`, CORS headers, chunked-body cap, IPv6 published ports, `host_origin_protection="auto"` on `0.0.0.0` (source-read only).
