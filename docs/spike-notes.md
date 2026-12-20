---
title: Spike notes — FastMCP 4.2.10 (Task 1)
status: accepted
date: 2026-12-19
owner: miguel
slug: spike-notes
related:
  - threat-model.md
  - decisions/0003-stateless-http.md
---

# Spike notes — FastMCP 4.2.10 (Task 1)

Env: venv `/Users/miqui/.hermes/cache/scratch/fm/.venv` (Python 3.12; fastmcp 4.2.10, mcp 2.4.0), `mcpjam` 3.13.0, Docker 29.7.2, run 2026-12-19.
All code is throwaway, under `/Users/miqui/.hermes/cache/scratch/spike/` (`server.py` = spike server driven by env vars; `raw.py`, `q1_jwt.py`, `q4.sh`, `q5.py`, `q6_stdio.py` = test drivers; `*_out.txt`/`q*_*.txt` = captured output). Everything below was run unless labelled **(source-read, not run)** or **(not run)**. Tokens are never written here; the RSA keypair lives only in `spike/.keys/` (0700/0600) and is not quoted.

Servers used (all killed unless noted in "Cleanup"): `mcp.run(transport="http")` on 65477 / 65483; `mcp.http_app()` under `uvicorn.run` on 65478-65482, 65484, 65486; one Docker container on 127.0.0.1:65485.

---

## 1. JWTVerifier

**Finding**
- Import: `from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair`.
- Signature (real, via `inspect`): `JWTVerifier(*, public_key: str|bytes|None=None, jwks_uri: str|None=None, issuer: str|list[str]|None=None, audience: str|list[str]|None=None, algorithm: str|None=None, required_scopes: list[str]|None=None, base_url=None, ssrf_safe: bool=False, http_client=None, jwks_refresh_interval: float=30.0)`. Exactly one of `public_key` / `jwks_uri` (else `ValueError`). `algorithm` default `"RS256"`; ctor rejects unsupported values (`"none"` -> `ValueError: Unsupported algorithm: none.`) and rejects `HS*` with a PEM public key.
- `RSAKeyPair.generate()` -> object with `.public_key` (PEM str) and `.private_key` (SecretStr; `.get_secret_value()`); `.create_token(subject='fastmcp-user', issuer='https://fastmcp.example.com', audience=None, scopes=None, expires_in_seconds=3600, additional_claims=None, kid=None)`. Scopes go into a space-separated `scope` claim.
- Verifier behaviour with `JWTVerifier(public_key=…, issuer=ISS, audience=AUD, algorithm="RS256", required_scopes=["notes:read"])`:

| case | result |
|---|---|
| valid | ACCEPT |
| `alg=none` (unsigned) | REJECT |
| HS256 signed with the public-key PEM as secret (alg confusion) | REJECT |
| wrong `aud` / wrong `iss` | REJECT / REJECT |
| missing `aud` / missing `iss` (when configured) | REJECT / REJECT |
| expired | REJECT |
| signed by a different RSA key | REJECT |
| RS384 token vs pinned RS256 | REJECT |
| `nbf` in future | REJECT |
| missing required scope | REJECT |
| **token with NO `exp` claim (valid signature)** | **ACCEPT** |
| `aud` as list containing ours | ACCEPT |
| **verifier built without `issuer`/`audience`, foreign token** | **ACCEPT** |

**Evidence** — `cd spike && $VENV/bin/python q1_jwt.py` (saved `q1_out.txt`):
```
valid                                  -> ACCEPT sub=alice scopes=['notes:read']
alg=none                               -> REJECT
HS256 signed w/ public key PEM         -> REJECT
wrong aud                              -> REJECT
wrong iss                              -> REJECT
expired (-10s)                         -> REJECT
signed by wrong key                    -> REJECT
missing required scope                 -> REJECT
no exp claim (RS256 valid sig)         -> ACCEPT sub=alice scopes=['notes:read']
no aud claim                           -> REJECT
no iss claim                           -> REJECT
RS384 token vs pinned RS256            -> REJECT
nbf in future                          -> REJECT
verifier w/o iss/aud accepts foreign token: True
ctor ERR ['public_key', 'algorithm'] ValueError Unsupported algorithm: none.
ctor ERR ['public_key', 'algorithm'] ValueError Symmetric HS* algorithms require a shared secret, not a public key.
```
Same results over real HTTP (`python q5.py 65478 …`, `q5_out.txt`): expired / wrong aud / wrong iss / alg=none / HS256-confusion / wrong key / garbage -> **401** with `WWW-Authenticate: Bearer error="invalid_token", error_description="Authentication failed. …"`; **no-`exp` token -> 200**.

**Implication**
- Pinning `algorithm="RS256"` + `public_key` is sound against none/HS256 confusion.
- `issuer` and `audience` are optional in the library -> our config layer MUST fail closed if either is unset (unit test: missing iss/aud -> exit non-zero). Plan already says this; keep.
- **`exp` is not enforced**: a validly signed token without `exp` is accepted forever. We must add our own check (e.g. subclass `JWTVerifier`, override `load_access_token`, return `None` when `token.expires_at is None`; and optionally cap `exp - iat`). That fix is **not yet verified** — Task 5 must test it.
- Clock skew: `exp` compared with `time.time()` with no leeway; `nbf` has a small internal skew constant.

**Unverified:** JWKS mode (`jwks_uri`, `ssrf_safe`) not run (no JWKS server); EC/PS algorithms not run.

---

## 2. Per-tool scope enforcement and reading the subject

**Finding**
- `from fastmcp.server.auth import require_scopes` (also `fastmcp.utilities.authorization`). Usage `@mcp.tool(auth=require_scopes("notes:write"))` (AND semantics for several scopes). Global alternative: `from fastmcp.server.middleware import AuthMiddleware; FastMCP(middleware=[AuthMiddleware(auth=require_scopes("x"))])`.
- **There is no HTTP 403 for missing scope in any of the three mechanisms.** Observed:
  1. Per-tool `auth=require_scopes(...)`: tool is **hidden** from `tools/list` and `tools/call` returns HTTP **200** with JSON-RPC error `-32001 "Not found: Unknown tool: 'note_add'"` (same on legacy and 2026-07-28 wire).
  2. Global `AuthMiddleware(auth=require_scopes("notes:write"))` (placed after `ErrorHandlingMiddleware`): `tools/list` -> empty list; `tools/call echo` -> HTTP **200** JSON-RPC error `-32603 "Internal error: Authorization failed for tool 'echo': insufficient scope (required: notes:write)"`.
  3. Verifier-level `JWTVerifier(required_scopes=["notes:write"])`: a token lacking it gets HTTP **401** `invalid_token` (+ `scope="notes:write"` in `WWW-Authenticate`) for *every* request, including `initialize`.
- Reading the subject: `from fastmcp.server.dependencies import get_access_token`; `t = get_access_token()` -> `AccessToken(token, client_id, scopes, expires_at, subject, claims)`. `subject` = `sub` claim, `client_id` = `client_id`/`azp`/`sub`, `claims` = full claim dict. Over stdio it returns `None` and component auth is skipped.

**Evidence**
`python raw.py modern 65478` (`q2q3_modern_65478.txt`):
```
--- modern whoami (full-scope token)
  status=200 … "structuredContent":{"subject":"alice","client_id":"alice","scopes":["notes:read","notes:write","server:read"],"claims_keys":["aud","exp","iat","iss","jti","scope","sub"],"expires_at":1797732220}
--- modern note_add with read-only token (no notes:write)
  status=200 … body='{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"Not found: Unknown tool: \'note_add\'"}}'
```
`python q2b.py 65480` (AuthMiddleware) / `65479` (verifier required_scopes) (`q2b_65480.txt`, `q2b_65479.txt`):
```
65480 read-only token, echo (modern) status=200 … "error":{"code":-32603,"message":"Internal error: Authorization failed for tool 'echo': insufficient scope (required: notes:write)"}
65480 read-only token tools/list -> "tools":[]
65479 read-only token, echo (modern) status=401 www-authenticate='Bearer error="invalid_token", … scope="notes:write"'
```

**Implication**
- Tests/docs for "insufficient scope" must assert the JSON-RPC error (`-32001 Unknown tool` for per-tool auth), **not HTTP 403**. Per-tool `auth=` is the least-privilege choice and also hides the tool (good: no enumeration), but `mcpjam tools call` will show a tool-not-found error rather than "forbidden".
- Do NOT put per-tool scopes into `JWTVerifier(required_scopes=…)` (it 401s the whole endpoint, tokens with only other scopes can't even `initialize`).
- A real HTTP 403 `insufficient_scope` would require custom ASGI middleware — recommend not doing it; document the behaviour instead.
- Tools must tolerate `get_access_token() is None` (stdio) and use a fixed local subject there.

**Unverified:** whether the `-32603` (vs a more specific code) for `AuthMiddleware` is caused by our `ErrorHandlingMiddleware` being outermost (not tested with it removed).

---

## 3. HTTP serving, stateless, protocol revisions, mcpjam

**Finding**
- Both `mcp.run(transport="http", host="127.0.0.1", port=P, stateless_http=True, …)` and `uvicorn.run(mcp.http_app(stateless_http=True, …), …)` work. `run_http_async`/`run` accept `stateless_http` (and alias `stateless`), `json_response`, `host_origin_protection`, `allowed_hosts`, `allowed_origins`; `http_app` additionally `max_request_body_size`, `session_idle_timeout`, `event_store`, `auth=`.
- **Default is stateful**: legacy `initialize` returns `mcp-session-id` in both `run()` and `http_app()`. With `stateless_http=True` **no** `Mcp-Session-Id` in either mode (checked `run` on 65483 and `http_app` on 65478/65484).
- Protocol: the server answers a legacy `initialize` with `protocolVersion` `2025-11-25` (client sends `2026-07-28` or `1999-01-01` -> server replies `2025-11-25`; sends `2025-06-18` -> replies `2025-06-18`). **2026-07-28 is not negotiated via `initialize`**; it is a separate per-request wire: no handshake, no session id, headers `MCP-Protocol-Version: 2026-07-28` + `Mcp-Method: <method>` (+ `Mcp-Name` for tools/call) and `params._meta` carrying `io.modelcontextprotocol/protocolVersion` and `…/clientCapabilities`. Works in both stateful and stateless configs. Unsupported modern version -> HTTP 400 `-32022 "Unsupported protocol version"`, `data.supported == ["2026-07-28"]`.
- `fastmcp.Client("http://…/mcp", auth=<token>)` negotiates `2026-07-28` against both servers (`c.protocol_version == '2026-07-28'`), list_tools/call_tool succeed.
- **mcpjam 3.13.0** `server doctor --url … --access-token …`: works, exit 0, `status: ready`, 6 tools discovered, negotiates **2025-11-25** in both stateful and stateless modes. `doctor`, `tools list/call` have **no** protocol flag. Only `server probe --protocol-version <v>` exists: accepts `2025-03-26`, `2025-06-18`, `2025-11-25`; `2026-07-28` -> `{"error":{"code":"USAGE_ERROR","message":"Invalid protocol version \"2026-07-28\"."}}`; `2024-11-05` produced no JSON. Note the probe's flag is a "hint": hint `2025-06-18` / `2025-03-26` actually sent `initialize` with `2024-11-05` in the captured request body.
- Unauthenticated `mcpjam server probe` -> `status: "oauth_required"` (it saw 401 + bare `Bearer`, then tried `/.well-known/oauth-protected-resource/mcp` -> 404).
- mcpjam prints `Update available: @mcpjam/cli 3.13.0 -> 7.5.0` on stderr.

**Evidence**
```
$ bash q3.sh 65477   (stateful run())    -> initialize 2026-07-28 : 200, mcp-session-id: 642b6a86…, result.protocolVersion "2025-11-25"
$ bash q3.sh 65478   (stateless http_app)-> initialize 2026-07-28 : 200, NO mcp-session-id, result.protocolVersion "2025-11-25"
$ bash q3.sh 65483 | grep -ci mcp-session-id  -> 0    (run(), stateless_http=True)
$ python raw.py modern 65478
  modern tools/list ver=2026-07-28 -> 200 application/json (no session id)
  modern tools/list ver=2026-12-31 -> 400 {"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":["2026-07-28"],"requested":"2026-12-31"}}}
  modern tools/list NO token       -> 401 www-authenticate: Bearer
$ python q3_client.py 65478   ->  tools: [...6 tools]  echo -> hello  protocol_version 2026-07-28
$ mcpjam server doctor --url http://127.0.0.1:65478/mcp --access-token "$TOKEN" --format json
  exit=0  status=ready  initInfo.protocolVersion=2025-11-25 transport=streamable-http  checks.tools: "6 tools discovered."
$ mcpjam server probe --url … --access-token "$TOKEN" --protocol-version 2026-07-28 --format json
  {"error":{"code":"USAGE_ERROR","message":"Invalid protocol version \"2026-07-28\"."}}
$ mcpjam server probe --url http://127.0.0.1:65478/mcp --quiet --format json   (no token)
  {"protocolVersion":"2025-11-25","status":"oauth_required", … "response":{"status":401,… "www-authenticate":"Bearer"} …, resource_metadata attempt -> 404}
```

**Implication**
- Use `stateless_http=True` for both entrypoints; it removes `Mcp-Session-Id` for the 2025-11-25 era and the 2026-07-28 wire is stateless by construction. Test BOTH wires: 2025-11-25 via mcpjam/curl `initialize`; 2026-07-28 via `fastmcp.Client`, or raw curl with the `_meta` envelope (see `raw.py::modern`).
- State-handle hijacking section of the plan is satisfied by never trusting client-provided ids; keep `sub`-keyed notes.
- `mcpjam` docs/tests must say: doctor negotiates 2025-11-25 only.

**Unverified:** mcpjam 7.5.0 (newer) might support 2026-07-28 — not installed/run. `mcpjam server doctor` against the Docker container **not run** (the command was blocked by the sandbox approval prompt; the curl matrix against the same container did run). GET/DELETE/SSE-resume behaviours not exercised.

---

## 4. Host / Origin guard

**Finding**
- Parameters on both `http_app()` and `run()`: `host_origin_protection: True|False|"auto"`, `allowed_hosts`, `allowed_origins`.
- **`http_app()` default (param omitted) = guard OFF**: on 65482 `Origin: http://evil.example` -> 200, `Host: evil.example` -> 200 (matches the plan note).
- With `host_origin_protection=True`: **bad Origin -> 403 `Forbidden Origin`; bad Host -> 421 `Misdirected Request`** (not 403). Guard runs *before* auth (bad Origin/Host get 403/421 even with no token; `/health` also guarded).
- **Ports are ignored in Host matching.** `allowed_hosts=["127.0.0.1"]` and `["127.0.0.1:65481"]` behave identically; `Host: 127.0.0.1:9999` (wrong port) is accepted (source `_normalize_host` strips `:port`, confirmed behaviourally). So list bare hostnames; port entries are accepted but the port is not enforced.
- `DEFAULT_HOSTS = ("127.0.0.1","localhost","::1")` are always allowed when the guard is on, plus the bound host unless it is `0.0.0.0`/unspecified. `allowed_hosts` only *adds* names.
- **Origins on loopback**: with a loopback `Host`, an Origin on a *different loopback port* (`http://localhost:3000`) is accepted even when `allowed_origins=[…only 127.0.0.1:PORT…]` (same-origin/loopback fallback). `Origin: null`, `http://evil.example`, `http://127.0.0.1.evil.example` -> 403.
- **Docker**: container bound `0.0.0.0:8000`, published `-p 127.0.0.1:65485:8000`, `host_origin_protection=True` and NO `allowed_hosts`: host `curl` to `127.0.0.1:65485` and `localhost:65485` works; `Host: host.docker.internal:65485` -> 421; evil Origin -> 403; in-container healthcheck `python urllib → http://127.0.0.1:8000/health` -> 200. (Docker daemon pulled `python:3.12-slim`; `pip install fastmcp==4.2.10` build took ~20 s.)
- **(source-read, not run)** `"auto"` only validates when the *server's* bind address is loopback; a `0.0.0.0` bind with `"auto"` would leave the guard off -> in Docker set `host_origin_protection=True` explicitly. `run()` defaults to `"auto"` for loopback binds, off otherwise (`_resolve_host_origin_protection_for_run`).

**Evidence** (`bash q4.sh PORT`; files `q4_65478.txt`, `q4_65481.txt`, `q4_65482.txt`, `q4_65484.txt`, `q4_docker_65485.txt`):
```
### 65478 (http_app, guard=True, hosts=[127.0.0.1,localhost], origins=[http://127.0.0.1:65478])
Origin: http://evil.example (token)        -> 403  Forbidden Origin
Origin: http://evil.example (NO token)     -> 403  Forbidden Origin
Origin: http://localhost:3000              -> 200
Origin: null                               -> 403  Forbidden Origin
Host: evil.example (NO token)              -> 421  Misdirected Request
Host: 127.0.0.1:9999 (wrong port)          -> 200
Host: host.docker.internal:65478           -> 421
### 65481 (allowed_hosts WITH ports "127.0.0.1:65481","localhost:65481") -> identical results to 65478
### 65482 (guard param omitted)
Origin: http://evil.example (token)        -> 200
Host: evil.example (token)                 -> 200
### 65485 (Docker, 0.0.0.0 inside, published 127.0.0.1 only) -> same matrix as 65478; baseline 200, localhost:65485 200, evil Origin 403, host.docker.internal 421
health via host: 200   |   Host: host.docker.internal:65485 -> /health 421
```

**Implication**
- Always pass `host_origin_protection=True` (never rely on default/auto), including in Docker. Bad-Host test expects **421**, bad-Origin **403**.
- Port-less `allowed_hosts`; add only extra non-loopback names (e.g. a reverse-proxy hostname). Don't document "port must match" — it isn't enforced.
- `allowed_origins` is only needed for non-loopback browser origins; loopback Inspector origins (any port) pass without it. The README "dev-only Origin allow-list" wording should say so. CORS preflight/headers were not tested.
- Healthcheck must hit `127.0.0.1`/`localhost` as Host.
- Residual risk to record in threat model: any web page served from another loopback port can call the endpoint (still needs a valid bearer token).

**Unverified:** `host_origin_protection="auto"` behaviour on 0.0.0.0 (source-read only); IPv6 published ports; Host header with trailing dot / uppercase.

---

## 5. Limits & middleware

**Finding** (import paths and ctor args from `inspect.signature`; behaviours run on 65478/65486)
| module | class(args) |
|---|---|
| `fastmcp.server.middleware.rate_limiting` | `RateLimitingMiddleware(max_requests_per_second=10.0, burst_capacity=None, get_client_id=None, global_limit=False)` (token bucket); `SlidingWindowRateLimitingMiddleware(max_requests, window_minutes=1, get_client_id=None)` |
| `fastmcp.server.middleware.response_limiting` | `ResponseLimitingMiddleware(*, max_size=1_000_000, truncation_suffix='\n\n[Response truncated due to size limit]', tools=None)` |
| `fastmcp.server.middleware.error_handling` | `ErrorHandlingMiddleware(logger=None, include_traceback=False, error_callback=None, transform_errors=True)`; `RetryMiddleware(...)` |
| `fastmcp.server.middleware.logging` | `LoggingMiddleware(*, logger, log_level=20, include_payloads=False, include_payload_length=False, estimate_payload_tokens=False, max_payload_length=1000, methods=None, payload_serializer=None)`; `StructuredLoggingMiddleware(*, logger, log_level, include_payloads=False, include_payload_length, estimate_payload_tokens, methods, payload_serializer)` |
| `FastMCP(...)` kwargs | `middleware=[...]`, `auth=`, `mask_error_details`, `strict_input_validation`, `list_page_size`, … |

- **Rate limiter default client id is the constant `"global"`** (one shared bucket for all callers). Per-subject limiting needs `get_client_id=lambda ctx: (get_access_token().subject if get_access_token() else "anon")`. Exceeded -> HTTP **200** with JSON-RPC `-32000 "Rate limit exceeded for client: global"` (no 429). The `get_client_id` variant was NOT run.
- `max_request_body_size` (arg of `http_app`): limit 65536 -> 60000-byte text OK (200), 70000 / 200000 -> **413 `Request body too large`**. Unauthenticated oversize body -> 401 (auth runs first).
- `mask_error_details=True`: tool raising `ValueError("secret-internal-detail /etc/passwd")` returns `-32602 "Invalid params: Error calling tool 'boom'"` — no internal text leaked (HTTP 200).
- `strict_input_validation=True`: `echo(text=123)` and `big(n="5")` rejected with `-32602` (no coercion); unknown extra argument rejected; unknown tool -> `-32001`.
- Response limiting: `max_size=2000`, tool returns 5000 chars -> text truncated to 1844 chars + `\n\n[Response truncated due to size limit]`, `structuredContent` dropped.
- Logging: `StructuredLoggingMiddleware(logger=logging.getLogger("audit"))` emits `{"event": "request_start", "method": "tools/call", "source": "client"}` / `request_success` + `duration_ms`; no payloads by default; no token (`eyJ` absent from all server logs). The library's own JWT rejection warnings (rich-formatted, not JSON) print client `sub` and the *offending `iss`/`aud` values* to the root logger — route them through our JSON/redacting handler.
- Unauthenticated `/mcp` (POST) -> **401, `www-authenticate: Bearer`**, `content-length: 0` (bare challenge, no `resource_metadata`/realm). Invalid token -> 401 `Bearer error="invalid_token", error_description="…"` + JSON body. `Authorization: Basic …` -> 401 `Bearer`.
- `@mcp.custom_route("/health", methods=["GET"])` is **unauthenticated** (200 `{"status":"ok"}`) in both `run()` and `http_app()`, but still behind the Host/Origin guard.

**Evidence**
```
$ bash: curl -si -X POST http://127.0.0.1:65477/mcp -d '<initialize>'   (no token)
HTTP/1.1 401 Unauthorized … content-length: 0 … www-authenticate: Bearer
$ curl -si http://127.0.0.1:65478/health     -> HTTP/1.1 200 OK  {"status":"ok"}
$ python q5.py 65478 65486  (q5_out.txt)
text size   60000 -> 200 …      text size   70000 -> 413 'Request body too large'
200000 bytes, NO token -> 401
boom {}   -> 200 {"error":{"code":-32602,"message":"Invalid params: Error calling tool 'boom'"}}
echo {"text": 123} -> {"error":{"code":-32602,"message":"Invalid params: 1 validation error for call[echo]\ntext\n  Input should be a valid string …
rate limit (RPS=1, burst=3): requests 0-2 -> 200 result; 3-7 -> 200 {"error":{"code":-32000,"message":"Rate limit exceeded for client: global"}}
$ python q5b.py: status 200 text length 1844 tail: '…xxxx\n\n[Response truncated due to size limit]'; token prefix 'eyJ' in server logs: False
```

**Implication**
- Custom `get_client_id` (by `sub`) is mandatory, else one noisy client starves everyone. Rate-limit/auth-scope/validation failures are JSON-RPC errors inside HTTP 200 — HTTP-level tests only get real status codes for: 401 (auth), 403 (Origin), 421 (Host), 413 (body).
- Middleware order matters: `ErrorHandling` outermost, then logging/rate-limit; keep `ResponseLimiting` for tools; set `max_request_body_size=65536` on `http_app`.
- `mask_error_details` masks tool exceptions, but pydantic validation messages (`-32602`) still echo the offending input value (`input_value=123`) — echoes only the client's own input; acceptable but note it.
- Health check only needs `/health` (static body) — stays public, no data.

**Unverified:** `SlidingWindowRateLimitingMiddleware`, `RetryMiddleware`, `LoggingMiddleware` (non-structured), `include_payloads=True` redaction (not run; keep off). Body cap for chunked requests without Content-Length not tested. Default `show_banner` behaviour not tested (see §6).

---

## 6. stdio

**Finding**
- `mcp.run(transport="stdio", show_banner=False)` works; with `logging.basicConfig(stream=sys.stderr)` stdout carried only JSON-RPC (5 lines, all valid `jsonrpc: 2.0`), 14 log lines went to stderr.
- `mcpjam server doctor --command $VENV/bin/python --args …/server.py -e MODE=stdio --cwd …/spike --format json` -> exit 0, `status: "ready"`, `connection: connected`, 6 tools. For stdio the doctor JSON has no `protocolVersion` field in `initInfo` (only transport/capabilities/serverVersion).
- In stdio, `require_scopes` component checks are not applied: `tools/list` shows all 6 tools, `note_add` succeeds, `whoami` returns `subject: null` (no token).

**Evidence**
```
$ python q6_stdio.py   (q6_out.txt)
stdout lines: 5 | non-JSON-RPC stdout lines: []
stderr lines: 14 | first: [12/19/26 21:03:26] INFO     Starting MCP server 'spike' with   transport.py:295
id2 tools: ['whoami','note_add','note_list','echo','big','boom']
id 4 isError= False structured= {"result": "added"}
id 5 … structured= {"subject": null, "client_id": null, "scopes": null, "claims_keys": null, "expires_at": null}
$ mcpjam server doctor --command $VENV/bin/python --args …/server.py -e MODE=stdio --cwd … --format json
  exit=0 ; status "ready" ; connection {"status":"connected","detail":"Connected and initialized successfully."}
```

**Implication**
- stdio entrypoint must pass `show_banner=False` (we did; default untested) and configure logging to stderr before anything prints; add a test like `q6_stdio.py` (stdin kept open — closing stdin right after the writes drops in-flight responses; first attempt showed `Connection closed`).
- Tools must handle `get_access_token() is None` -> fixed local subject.
- Doctor syntax: `--args` is variadic, env via `-e KEY=VAL`; for a Docker stdio test use `--command docker --args run -i --rm IMAGE …`.

**Unverified:** default `show_banner=True` stdout/stderr destination (the check command was blocked by the sandbox approval prompt); Docker stdio via mcpjam **not run**.

---

## Plan corrections

1. **§5.6 "read-only scope calling `note_add` (403/insufficient_scope)" is wrong.** FastMCP 4.2.10 returns HTTP **200** + JSON-RPC `-32001 Unknown tool` (per-tool `auth=require_scopes`, tool also hidden from `tools/list`) or `-32603 … insufficient scope` (global `AuthMiddleware`); verifier-level `required_scopes` gives **401**. No HTTP 403 exists without custom ASGI code. Update tests, README expected output and §9.
2. **§5.6 "bad `Host`" — status is 421 `Misdirected Request`, not 403.** Bad `Origin` is 403 as assumed. Both fire before auth.
3. **`allowed_hosts` and ports:** port is ignored (stripped) — `127.0.0.1` and `127.0.0.1:8000` are equivalent, wrong port still passes. TBD-5 resolved: Docker `0.0.0.0` bind + `127.0.0.1:PORT` publish works with just `host_origin_protection=True` (defaults cover 127.0.0.1/localhost/::1); `host.docker.internal` etc. -> 421 unless added.
4. **§5.6 / §5 "both `--protocol-version` revisions" with mcpjam is not possible with 3.13.0:** `doctor`/`tools` have no such flag; `server probe --protocol-version` accepts only 2025-03-26/2025-06-18/2025-11-25 and rejects 2026-07-28. mcpjam always negotiates 2025-11-25. Test 2026-07-28 with `fastmcp.Client` or raw curl envelope (`spike/raw.py::modern`), or evaluate a newer mcpjam (7.5.0 exists; unverified). TBD-4 resolved accordingly: server serves **2025-11-25 and 2025-06-18 via `initialize`, and 2026-07-28 via the handshake-less per-request wire**; `initialize` with 2026-07-28 yields 2025-11-25.
5. **Stateless is NOT the default** (even for `run(transport="http")`); `Mcp-Session-Id` is issued unless `stateless_http=True`. With it set, no session header in either run mode or `http_app` mode.
6. **§2 "JWTVerifier … required `iss`, `aud`, `exp`" overstated:** library makes `iss`/`aud` optional (fail-open if omitted) and does **not** require `exp` (token without `exp` accepted). Our config must enforce iss/aud and we need an extra `exp`-required check (to be built and tested in Task 5).
7. **§2 rate limiting:** `RateLimitingMiddleware` default bucket is one global `"global"` key, not per-subject; need custom `get_client_id`. Limit hits surface as HTTP 200 JSON-RPC `-32000`, not 429.
8. **§5.8 Inspector needs `allowed_origins`:** only for non-loopback origins; any loopback-origin (any port) is already accepted when Host is loopback — even when an explicit `allowed_origins` list is set (weaker allow-list than the plan implies; document as residual risk). CORS headers untested.
9. **Docker guard:** `host_origin_protection="auto"` would not guard a `0.0.0.0` bind (source-read) — set `True` explicitly; `http_app()` default is OFF (plan assumption confirmed).
10. **§5.3 unauth probe expectation:** `mcpjam server probe` reports `status: "oauth_required"` (with underlying 401 + bare `WWW-Authenticate: Bearer`, then 404 on `/.well-known/oauth-protected-resource/mcp`); the 401 body is empty. Expected-output docs must show that.
11. **§5.7 stdio:** doctor works (`ready`), but the doctor JSON for stdio has no negotiated protocol version; scope checks are skipped over stdio (subject `null`).
12. Minor: mcpjam 3.13.0 prints an "Update available … 7.5.0" notice on stderr — mention in docs; `--format json` output is on stdout.

## Cleanup status
- All 9 spike `uvicorn`/`mcp.run` processes were killed via `process_manage kill` (listed as exited, code -15).
- **One Docker container is STILL RUNNING:** `spike-fm-1` (image `spike-fm:local`, published `127.0.0.1:65485->8000`). `docker stop spike-fm-1` was blocked by the sandbox approval prompt (no user response) and, per the block instruction, was not retried. Please run: `docker stop spike-fm-1 && docker rmi spike-fm:local` (container was started with `--rm`).
- Several other shell commands were also blocked by approval prompts and were skipped (not retried): doctor-against-Docker, `show_banner` default check, a final port probe.
