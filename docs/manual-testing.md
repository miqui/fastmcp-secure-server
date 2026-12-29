---
title: Manual testing guide
status: accepted
date: 2026-12-20
owner: miguel
slug: manual-testing
related:
  - threat-model.md
  - spike-notes.md
  - container-hardening.md
  - decisions/0004-scope-model-and-failure-semantics.md
---

# Manual testing guide

How to start the server (stdio and plain HTTP, locally and in the hardened Docker container)
and exercise it by hand with `curl` and [mcpjam](https://docs.mcpjam.com). Every command below
was run against this repository
(`fastmcp-secure-server` 0.1.0, FastMCP 4.2.10, mcpjam CLI 3.13.0, macOS). The `initialize`
outputs in [5.1](#51-initialize-and-toolslist) and [section 7](#7-docker) were captured again on
FastMCP 4.2.12. Outputs are copied from those runs, trimmed where noted. Values that change on
every run (dates, note ids, tokens) are shortened or elided.

Conventions used throughout:

- Run everything from the repository root.
- The HTTP examples use port **8765** (the default is 8000) so they do not collide with
  something already listening there.
- Tokens are kept in shell variables (`$TOKEN`, ...) and never printed in full. They are
  RS256 JWTs of about 800 characters that start with `eyJhbGciOiJSUzI`.

## 1. Prerequisites

| Tool | Needed for | Check |
|---|---|---|
| [uv](https://docs.astral.sh/uv/) | running the server, tests and `mint_token.py` | `uv --version` |
| `openssl` | `scripts/gen_keys.sh` (already on macOS/Linux) | `openssl version` |
| `curl` | raw HTTP tests | `curl --version` |
| `jq` (optional) | pretty-printing JSON in the examples below | `jq --version` |
| Node.js + npm/npx | the mcpjam CLI | `node --version` |
| Docker (optional) | only for [section 7](#7-docker) | `docker --version` |

Install the dependencies, and install the mcpjam CLI with npm (`npm install -g @mcpjam/cli`) or
run it ad hoc with `npx @mcpjam/cli ...`:

```bash
uv sync
mcpjam --version
```

The examples were run with mcpjam **3.13.0**. A newer release exists and the CLI says so on
stderr (see [section 6](#6-mcpjam-against-http)); the commands below are written for 3.13.0,
so pin that version if you want identical output.

If `mcpjam` is not on your `PATH`, prepend the directory that holds it, for example
`export PATH="$HOME/.hermes/node/bin:$PATH"`.

## 2. Generate dev keys and mint tokens

The server only verifies tokens; it never issues them. For development you generate a local RSA
keypair and mint tokens with the private key.

```bash
scripts/gen_keys.sh
```

Expected output (the keys go to git-ignored `.keys/`, mode 0700 for the directory and 0600 for
the private key; contents are never printed):

```text
private key: .keys/private.pem
public key:  .keys/public.pem
```

Running it again refuses to overwrite (`refusing to overwrite existing keys in .keys (use
--force)`, exit 1).

Mint tokens. `mint_token.py` prints only the token on stdout; warnings go to stderr. Options:
`uv run scripts/mint_token.py --help`. The defaults match `.env.example`: issuer
`http://127.0.0.1/issuer`, audience `fastmcp-secure-server`, lifetime 900 s (the server's
maximum).

```bash
# valid, all scopes (subject alice)
export TOKEN=$(uv run scripts/mint_token.py --sub alice --scopes server:read,notes:read,notes:write)
# valid but limited: only server:read (subject reader)
export TOKEN_RO=$(uv run scripts/mint_token.py --sub reader --scopes server:read)
# deliberately invalid tokens the server must reject
export TOKEN_EXPIRED=$(uv run scripts/mint_token.py --expired)
export TOKEN_BADAUD=$(uv run scripts/mint_token.py --wrong-audience)
export TOKEN_NOEXP=$(uv run scripts/mint_token.py --no-exp)
export TOKEN_LONG=$(uv run scripts/mint_token.py --ttl 3600 --allow-long-ttl)
echo "${TOKEN:0:15}... (${#TOKEN} chars)"
```

Expected output (the four warnings are on stderr; the last line is the only stdout):

```text
warning: --expired mints a token the server should reject
warning: --wrong-audience mints a token the server should reject
warning: --no-exp mints a token the server should reject
warning: long TTL; the server will reject it unless configured
eyJhbGciOiJSUzI... (813 chars)
```

`mint_token.py` cannot produce an `alg=none` token, so build one by hand (header
`{"alg":"none"}`, a payload with otherwise valid claims, empty signature):

```bash
b64url() { base64 | tr -d '=\n' | tr '+/' '-_'; }
NOW=$(date +%s)
HDR=$(printf '%s' '{"alg":"none","typ":"JWT"}' | b64url)
PAY=$(printf '{"iss":"http://127.0.0.1/issuer","aud":"fastmcp-secure-server","sub":"mallory","iat":%s,"exp":%s,"scope":"server:read notes:read notes:write"}' "$NOW" "$((NOW + 600))" | b64url)
export TOKEN_ALGNONE="$HDR.$PAY."
echo "${TOKEN_ALGNONE:0:15}... (unsigned, ends with a dot)"
```

```text
eyJhbGciOiJub25l... (unsigned, ends with a dot)
```

`mint_token.py` argument errors (these never touch the key):

```bash
uv run scripts/mint_token.py --ttl 3600 >/dev/null; echo "exit=$?"
uv run scripts/mint_token.py --private-key .keys/nope.pem >/dev/null; echo "exit=$?"
```

```text
error: --ttl 3600 exceeds the 900s maximum (pass --allow-long-ttl to override)
exit=2
error: cannot read private key .keys/nope.pem: No such file or directory
exit=1
```

Tokens expire after 15 minutes. If requests start failing with 401 later, mint a fresh `$TOKEN`.

## 3. stdio mode

stdio has **no authentication** by design: trust comes from the client launching the process.
Tools run as the fixed subject `local-stdio` with all scopes. Logs are JSON lines on stderr;
stdout carries only JSON-RPC.

Start it (it waits for JSON-RPC on stdin and exits 0 when stdin closes):

```bash
scripts/run-local.sh stdio
```

Talk to it by hand through a pipe. The `sleep` keeps stdin open long enough for the replies to be
written (closing stdin immediately drops in-flight responses). Notification lines
(`notifications/initialized`) get no reply. `2>/dev/null` hides the stderr log lines and `jq`
keeps the output short:

```bash
(printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"manual","version":"0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"whoami","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"note_add","arguments":{"text":"hello"}}}' \
  '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"note_list","arguments":{}}}'; sleep 3) \
  | scripts/run-local.sh stdio 2>/dev/null \
  | jq -c '{id, protocol: .result.protocolVersion, tools: [.result.tools[]?.name], result: .result.structuredContent}'
```

Expected output (the note id is random):

```text
{"id":1,"protocol":"2025-11-25","tools":[],"result":null}
{"id":2,"protocol":null,"tools":["whoami","echo","note_add","note_list"],"result":null}
{"id":3,"protocol":null,"tools":[],"result":{"subject":"local-stdio","scopes":["notes:read","notes:write","server:read"],"transport":"stdio"}}
{"id":4,"protocol":null,"tools":[],"result":{"id":"JnkgbWH5Vx0bRYrO"}}
{"id":5,"protocol":null,"tools":[],"result":{"notes":[{"id":"JnkgbWH5Vx0bRYrO","text":"hello"}]}}
```

The process exits 0 when stdin closes. To see the stderr log too, drop `2>/dev/null`; the first
line is `{"transport": "stdio", ... "msg": "starting"}`.

With mcpjam (spawns the server itself, runs a full diagnostic sweep). `--args` takes the
arguments after the command; `--cwd` makes the relative paths resolve:

```bash
mcpjam server doctor --command "$PWD/scripts/run-local.sh" --args stdio --cwd "$PWD" --format json 2>/dev/null \
  | jq -c '{status, connection, tools: .checks.tools, transport: .initInfo.transport}'
```

```text
{"status":"ready","connection":{"status":"connected","detail":"Connected and initialized successfully."},"tools":{"status":"ok","detail":"4 tools discovered."},"transport":"stdio"}
```

Exit status of the doctor is 0 when ready, 1 otherwise. For stdio the doctor JSON has no
negotiated protocol version.

## 4. HTTP mode

HTTP mode refuses to start without a public key and issuer/audience (all supplied by
`.env.example` defaults, which `scripts/run-local.sh` reads as plain `KEY=VALUE` text; it never
sources the file and loads no secrets). It binds `127.0.0.1` only. Any `FSS_*` variable already
in your environment wins over the defaults; extra arguments are passed to the server.

Run it in its own terminal (foreground):

```bash
scripts/run-local.sh http --port 8765
```

Expected output on stderr (JSON log lines, trimmed to the interesting fields):

```text
{"host": "127.0.0.1", "port": 8765, ..., "level": "INFO", "logger": "fastmcp_secure_server", "msg": "listening"}
{... "logger": "uvicorn.error", "msg": "Started server process [71642]"}
{... "logger": "uvicorn.error", "msg": "Application startup complete."}
{... "logger": "uvicorn.error", "msg": "Uvicorn running on http://127.0.0.1:8765 (Press CTRL+C to quit)"}
```

From another terminal, check liveness. `/health` is public and static, but still behind the
Host/Origin guard:

```bash
curl -si http://127.0.0.1:8765/health | tr -d '\r' | grep -v '^date'
```

```text
HTTP/1.1 200 OK
content-length: 15
content-type: application/json

{"status":"ok"}
```

To see which process is listening: `lsof -nP -iTCP:8765 -sTCP:LISTEN`. Stopping the server is
covered in [section 9](#9-stop-and-clean-up).

## 5. Manual HTTP tests with curl

The endpoint is `POST /mcp` with a bearer token. Replies come back as `text/event-stream` (one
`data:` line), so the helpers below strip it down to the JSON. Paste this setup block once per
shell (it assumes the tokens from section 2):

```bash
MCP_URL=http://127.0.0.1:8765/mcp
rpc() { curl -s -X POST "$MCP_URL" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" "$@"; }
data() { sed -n 's/^data: //p'; }
code() { rpc -o /dev/null -w '%{http_code}\n' "$@"; }
LIST='{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

The server is stateless (no `Mcp-Session-Id`), so you can call any method directly. The
`Accept` header must list both `application/json` and `text/event-stream`; see
[troubleshooting](#8-troubleshooting) for the 406 you get otherwise.

### 5.1 initialize and tools/list

```bash
rpc -H "Authorization: Bearer $TOKEN" -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}' | data | jq -c '.result | {protocolVersion, serverInfo}'
rpc -H "Authorization: Bearer $TOKEN" -d "$LIST" | data | jq -c '.result.tools[] | {name, required: .inputSchema.required}'
```

```text
{"protocolVersion":"2025-11-25","serverInfo":{"name":"fastmcp-secure-server","version":"0.1.0"}}
{"name":"whoami","required":null}
{"name":"echo","required":["message"]}
{"name":"note_add","required":["text"]}
{"name":"note_list","required":null}
```

The server answers with protocol version `2025-11-25`.

### 5.2 tools/call, one per tool

| Tool | Scope | Arguments |
|---|---|---|
| `whoami` | `server:read` | none |
| `echo` | `server:read` | `message` (1-500 chars) |
| `note_add` | `notes:write` | `text` (1-1000 chars, 100 notes per subject) |
| `note_list` | `notes:read` | none |

```bash
rpc -H "Authorization: Bearer $TOKEN" -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whoami","arguments":{}}}' | data | jq -c '.result.structuredContent'
rpc -H "Authorization: Bearer $TOKEN" -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hello"}}}' | data | jq -c '.result.structuredContent'
rpc -H "Authorization: Bearer $TOKEN" -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"note_add","arguments":{"text":"remember the milk"}}}' | data | jq -c '.result.structuredContent'
rpc -H "Authorization: Bearer $TOKEN" -d '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"note_list","arguments":{}}}' | data | jq -c '.result.structuredContent'
```

```text
{"subject":"alice","scopes":["notes:read","notes:write","server:read"],"transport":"http"}
{"message":"hello"}
{"id":"XscpNCQlkxjUu_-A"}
{"notes":[{"id":"XscpNCQlkxjUu_-A","text":"remember the milk"}]}
```

The subject comes from the token's `sub`, never from arguments. Notes are in memory, per
subject, and are lost on restart.

### 5.3 Negative cases: authentication (HTTP 401)

No token. The challenge is a bare `Bearer` with an empty body:

```bash
rpc -i -d "$LIST" | tr -d '\r' | grep -v '^date'
```

```text
HTTP/1.1 401 Unauthorized
content-length: 0
www-authenticate: Bearer
```

Bad tokens (all must be 401):

```bash
echo -n "garbage:   "; code -H "Authorization: Bearer not-a-jwt" -d "$LIST"
echo -n "expired:   "; code -H "Authorization: Bearer $TOKEN_EXPIRED" -d "$LIST"
echo -n "wrong aud: "; code -H "Authorization: Bearer $TOKEN_BADAUD" -d "$LIST"
echo -n "no exp:    "; code -H "Authorization: Bearer $TOKEN_NOEXP" -d "$LIST"
echo -n "ttl>900:   "; code -H "Authorization: Bearer $TOKEN_LONG" -d "$LIST"
echo -n "alg=none:  "; code -H "Authorization: Bearer $TOKEN_ALGNONE" -d "$LIST"
```

```text
garbage:   401
expired:   401
wrong aud: 401
no exp:    401
ttl>900:   401
alg=none:  401
```

All of them carry the same generic challenge, so a client learns nothing about why. The reason is
in the server log (for example `token expired`, `missing exp`, `ttl exceeds maximum`,
`audience mismatch`):

```bash
rpc -i -H "Authorization: Bearer $TOKEN_EXPIRED" -d "$LIST" | tr -d '\r' | grep -E '^(HTTP|www-authenticate)' | cut -c1-110
```

```text
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer error="invalid_token", error_description="Authentication failed. The provided bearer 
```

### 5.4 Negative cases: Host, Origin, size (403 / 421 / 413)

The Host/Origin guard runs before authentication. A bad `Origin` is 403, a bad `Host` is 421
(not 403). A loopback Origin on any port is accepted (a known residual risk, see the
[threat model](threat-model.md)).

```bash
rpc -i -H "Origin: http://evil.example" -H "Authorization: Bearer $TOKEN" -d "$LIST" | tr -d '\r' | grep -v '^date'; echo
rpc -i -H "Host: evil.example" -H "Authorization: Bearer $TOKEN" -d "$LIST" | tr -d '\r' | grep -v '^date'; echo
echo -n "loopback Origin on another port: "; code -H "Origin: http://localhost:3000" -H "Authorization: Bearer $TOKEN" -d "$LIST"
```

```text
HTTP/1.1 403 Forbidden
content-length: 16

Forbidden Origin

HTTP/1.1 421 Misdirected Request
content-length: 19

Misdirected Request

loopback Origin on another port: 200
```

Oversized body (limit 64 KiB; this sends about 70 KB):

```bash
BIG=$(head -c 70000 /dev/zero | tr '\0' a)
rpc -i -H "Authorization: Bearer $TOKEN" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"message\":\"$BIG\"}}}" | tr -d '\r' | grep -v '^date'; echo
```

```text
HTTP/1.1 413 Request Entity Too Large
content-length: 22

Request body too large
```

### 5.5 Negative cases: JSON-RPC errors inside HTTP 200

Scope, validation and rate-limit failures are **JSON-RPC errors in an HTTP 200**, not 403 or
429 (ADR 0004).

Missing scope: `$TOKEN_RO` only has `server:read`. The tools it lacks are hidden from
`tools/list`, and calling one returns `-32001` "Unknown tool" (the server does not reveal that
the tool exists):

```bash
rpc -H "Authorization: Bearer $TOKEN_RO" -d "$LIST" | data | jq -c '[.result.tools[].name]'
rpc -i -H "Authorization: Bearer $TOKEN_RO" -d '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"note_add","arguments":{"text":"x"}}}' | tr -d '\r' | grep -E '^(HTTP|data)'
```

```text
["whoami","echo"]
HTTP/1.1 200 OK
data: {"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"Not found: Unknown tool"}}
```

Invalid arguments (`-32602`, details masked; the reason is only in the server log):

```bash
rpc -H "Authorization: Bearer $TOKEN" -d '{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"message":""}}}' | data | jq -c .
```

```text
{"jsonrpc":"2.0","id":9,"error":{"code":-32602,"message":"Invalid params"}}
```

Rate limit (per subject; defaults: 5 requests/s, burst 10). Use a fresh subject so the earlier
calls do not count. Requests 1-10 pass, then the bucket is empty:

```bash
export TOKEN_BURST=$(uv run scripts/mint_token.py --sub burst --scopes server:read)
for i in $(seq 1 15); do
  rpc -H "Authorization: Bearer $TOKEN_BURST" -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hi"}}}' | data | jq -c 'if .error then .error else "ok" end'
done
rpc -i -H "Authorization: Bearer $TOKEN_BURST" -d "$LIST" | tr -d '\r' | grep -E '^(HTTP|data)'
```

```text
"ok"
"ok"
"ok"
"ok"
"ok"
"ok"
"ok"
"ok"
"ok"
"ok"
{"code":-32000,"message":"Rate limit exceeded for client: sub:burst"}
{"code":-32000,"message":"Rate limit exceeded for client: sub:burst"}
{"code":-32000,"message":"Rate limit exceeded for client: sub:burst"}
{"code":-32000,"message":"Rate limit exceeded for client: sub:burst"}
{"code":-32000,"message":"Rate limit exceeded for client: sub:burst"}
HTTP/1.1 200 OK
data: {"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Rate limit exceeded for client: sub:burst"}}
```

The bucket refills at 5 requests/s, so wait a few seconds before the next test with that token.

## 6. mcpjam against HTTP

All commands take `--url` and `--access-token`. `--format json` puts machine-readable output on
stdout; mcpjam prints an update notice on **stderr**, so redirect `2>/dev/null` when piping to
`jq` (the notice may not appear on every run):

```text
Update available: @mcpjam/cli 3.13.0 -> 7.5.0
Run npm install -g @mcpjam/cli to update
```

Each mcpjam run sends several requests (a `doctor` sweep alone is about 7 rate-limited calls).
The rate limit is per subject (burst 10, 5 per second), so use a dedicated token for the
mcpjam runs and pause between them. Without that, `doctor` can report `"status":"partial"`
with a `-32000` rate-limit error on one of its list calls, and a later `tools call` can come
back with a rate-limit error (both observed). Mint a token for subject `mcpjam` (all scopes):

```bash
export TOKEN_MJ=$(uv run scripts/mint_token.py --sub mcpjam --scopes server:read,notes:read,notes:write)
```

Full diagnostic sweep:

```bash
mcpjam server doctor --url "$MCP_URL" --access-token "$TOKEN_MJ" --format json 2>/dev/null \
  | jq -c '{status, connection, tools: .checks.tools, transport: .initInfo.transport, protocolVersion: .initInfo.protocolVersion}'
```

```text
{"status":"ready","connection":{"status":"connected","detail":"Connected and initialized successfully."},"tools":{"status":"ok","detail":"4 tools discovered."},"transport":"streamable-http","protocolVersion":"2025-11-25"}
```

`doctor` has no protocol-version flag and negotiates **2025-11-25 only**. The server's
handshake-less 2026-07-28 wire is not reachable through mcpjam 3.13.0 (see
[spike notes](spike-notes.md) section 3).

Probe without a token. The server answers 401 with a bare `Bearer` challenge, so mcpjam reports
**`oauth_required`**; this is expected, because this server is a resource server with no OAuth
discovery endpoints (it then tries `/.well-known/oauth-protected-resource` and gets 404). With a
token the probe reports `ready`:

```bash
sleep 2
mcpjam server probe --url "$MCP_URL" --quiet --format json 2>/dev/null | jq -c '{status, protocolVersion, wwwAuthenticate: .oauth.wwwAuthenticate, discoveryError: .oauth.discoveryError}'
mcpjam server probe --url "$MCP_URL" --access-token "$TOKEN_MJ" --quiet --format json 2>/dev/null | jq -c '{status, protocolVersion, selected: .transport.selected}'
```

```text
{"status":"oauth_required","protocolVersion":"2025-11-25","wwwAuthenticate":"Bearer","discoveryError":"Resource server does not implement OAuth 2.0 Protected Resource Metadata."}
{"status":"ready","protocolVersion":"2025-11-25","selected":"streamable-http"}
```

Both probes exit 0. `--protocol-version` accepts only `2025-03-26`, `2025-06-18` and
`2025-11-25` (default `2025-11-25`).

A rejected token makes `doctor` exit 1:

```bash
sleep 2
mcpjam server doctor --url "$MCP_URL" --access-token "$TOKEN_EXPIRED" --format json 2>/dev/null | jq -c '{status, connection: .connection.status}'
echo "exit=${PIPESTATUS[0]}"
```

```text
{"status":"error","connection":"error"}
exit=1
```

List and call tools:

```bash
sleep 2
mcpjam tools list --url "$MCP_URL" --access-token "$TOKEN_MJ" --format json 2>/dev/null | jq -c '[.tools[].name]'
sleep 2
mcpjam tools call --url "$MCP_URL" --access-token "$TOKEN_MJ" --tool-name whoami --tool-args '{}' --format json 2>/dev/null | jq -c .structuredContent
sleep 2
mcpjam tools call --url "$MCP_URL" --access-token "$TOKEN_MJ" --tool-name echo --tool-args '{"message":"hello"}' --format json 2>/dev/null | jq -c .structuredContent
sleep 2
mcpjam tools call --url "$MCP_URL" --access-token "$TOKEN_MJ" --tool-name note_add --tool-args '{"text":"from mcpjam"}' --format json 2>/dev/null | jq -c .structuredContent
sleep 2
mcpjam tools call --url "$MCP_URL" --access-token "$TOKEN_MJ" --tool-name note_list --tool-args '{}' --format json 2>/dev/null | jq -c .structuredContent
```

```text
["whoami","echo","note_add","note_list"]
{"subject":"mcpjam","scopes":["notes:read","notes:write","server:read"],"transport":"http"}
{"message":"hello"}
{"id":"OMkfTfITleDT_L5A"}
{"notes":[{"id":"OMkfTfITleDT_L5A","text":"from mcpjam"}]}
```

(Note ids are random. `note_list` shows only subject `mcpjam`'s note, not the note that `alice`
added in section 5.2, because notes are keyed by the token's `sub`. If you run this block more
than once against the same server process, earlier `mcpjam` notes are listed too.)

A tool the token's scopes do not allow fails with exit 1. The error JSON is printed on stderr, so
keep `2>&1` here and filter the update notice:

```bash
sleep 2
mcpjam tools call --url "$MCP_URL" --access-token "$TOKEN_RO" --tool-name note_add --tool-args '{"text":"x"}' --format json 2>&1 | grep -v -e '^Update' -e '^Run npm'
echo "exit=${PIPESTATUS[0]}"
```

```text
{"error":{"code":"INTERNAL_ERROR","message":"Not found: Unknown tool"}}
exit=1
```

## 7. Docker

The hardened container runs the same server as `scripts/run-local.sh`, with the run flags from
`scripts/run-docker.sh` (read-only root filesystem, all capabilities dropped, non-root user,
resource limits; see [container hardening](container-hardening.md) and ADR 0007). Everything in
sections 5 and 6 works against it; only the URL changes. Docker is optional for the rest of this
guide.

The Docker commands in 7.1, 7.2 and 7.4 were run by hand for this guide. The `curl`, `jq` and
`mcpjam` commands in 7.3 were run against the container started in 7.2 (published on host port
**8780** here, so it does not collide with the 8765 server of section 4). Container names in
`docker ps` are random.

### 7.1 Build

```bash
scripts/run-docker.sh build
```

Expected output (the last lines of the build log; the first part of the log is trimmed):

```text
#19 naming to docker.io/library/fastmcp-secure-server:local done
#19 DONE 0.0s
```

The image is tagged `fastmcp-secure-server:local` (override with `FSS_IMAGE`) and is about
342 MB on disk (`docker image ls fastmcp-secure-server`).

### 7.2 Run HTTP

The container needs the **public** key only, mounted read-only. Generate the dev keys first if you
skipped [section 2](#2-generate-dev-keys-and-mint-tokens): `scripts/gen_keys.sh`. The private key
never enters the container.

Run it in its own terminal (foreground, like section 4):

```bash
FSS_PORT=8780 scripts/run-docker.sh http
```

Expected output on stderr (JSON log lines, trimmed):

```text
{... "level": "WARNING", ... "msg": "Serving plain HTTP on a non-loopback address (--allow-nonloopback): bearer tokens and all traffic are CLEARTEXT ..."}
{"host": "0.0.0.0", "port": 8000, ..., "msg": "listening"}
{... "msg": "Application startup complete."}
{... "msg": "Uvicorn running on http://0.0.0.0:8000 (Press CTRL+C to quit)"}
```

Two things to know about this output:

- **The WARNING is expected.** Inside the container the server must bind `0.0.0.0` to be reachable
  through the published port, and a non-loopback bind requires `--allow-nonloopback`, which the
  script always passes. The server then logs the cleartext warning (plain HTTP, no TLS; see
  [ADR 0002](decisions/0002-plain-http-posture.md)). The exposure is limited by the *host* side of
  the port mapping: the script publishes `127.0.0.1:<FSS_PORT>:8000`, never `0.0.0.0`.
- **Environment knobs** (all optional): `FSS_PORT` (host port, default 8000, 1024-65535),
  `FSS_IMAGE`, `FSS_KEY_FILE` (public key, default `./.keys/public.pem`), `FSS_JWT_ISSUER` and
  `FSS_JWT_AUDIENCE` (defaults match the dev tokens of section 2).

### 7.3 Test it

Mint tokens as in [section 2](#2-generate-dev-keys-and-mint-tokens) (they are minted on the host
with the private key; they work against the container because the container holds the matching
public key and the same issuer/audience defaults). Then reuse the helpers of
[section 5](#5-manual-http-tests-with-curl) with a different URL:

```bash
export TOKEN=$(uv run scripts/mint_token.py --sub alice --scopes server:read,notes:read,notes:write)
MCP_URL=http://127.0.0.1:8780/mcp
rpc() { curl -s -X POST "$MCP_URL" -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" "$@"; }
data() { sed -n 's/^data: //p'; }
LIST='{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Liveness, then initialize, tools/list and one tools/call ([5.1](#51-initialize-and-toolslist),
[5.2](#52-toolscall-one-per-tool)):

```bash
curl -si http://127.0.0.1:8780/health | tr -d '\r' | grep -v '^date'
rpc -H "Authorization: Bearer $TOKEN" -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}' | data | jq -c '.result | {protocolVersion, serverInfo}'
rpc -H "Authorization: Bearer $TOKEN" -d "$LIST" | data | jq -c '.result.tools[] | {name, required: .inputSchema.required}'
rpc -H "Authorization: Bearer $TOKEN" -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"message":"hello"}}}' | data | jq -c '.result.structuredContent'
```

```text
HTTP/1.1 200 OK
content-length: 15
content-type: application/json

{"status":"ok"}
{"protocolVersion":"2025-11-25","serverInfo":{"name":"fastmcp-secure-server","version":"0.1.0"}}
{"name":"whoami","required":null}
{"name":"echo","required":["message"]}
{"name":"note_add","required":["text"]}
{"name":"note_list","required":null}
{"message":"hello"}
```

The guards behave as in [5.3](#53-negative-cases-authentication-http-401) and
[5.4](#54-negative-cases-host-origin-size-403--421--413): no token is 401, a bad `Origin` is 403
and a bad `Host` is 421. The Host/Origin guard is active inside the container as well:

```bash
rpc -i -d "$LIST" | tr -d '\r' | grep -v '^date'
rpc -i -H "Origin: http://evil.example" -H "Authorization: Bearer $TOKEN" -d "$LIST" | tr -d '\r' | grep -v '^date'; echo
rpc -i -H "Host: evil.example" -H "Authorization: Bearer $TOKEN" -d "$LIST" | tr -d '\r' | grep -v '^date'; echo
```

```text
HTTP/1.1 401 Unauthorized
content-length: 0
www-authenticate: Bearer

HTTP/1.1 403 Forbidden
content-length: 16

Forbidden Origin

HTTP/1.1 421 Misdirected Request
content-length: 19

Misdirected Request

```

mcpjam, with a dedicated subject token and a pause between runs (see
[section 6](#6-mcpjam-against-http) for why):

```bash
export TOKEN_MJ=$(uv run scripts/mint_token.py --sub mcpjam --scopes server:read,notes:read,notes:write)
sleep 2
mcpjam server doctor --url "$MCP_URL" --access-token "$TOKEN_MJ" --format json 2>/dev/null \
  | jq -c '{status, connection, tools: .checks.tools, transport: .initInfo.transport, protocolVersion: .initInfo.protocolVersion}'
```

```text
{"status":"ready","connection":{"status":"connected","detail":"Connected and initialized successfully."},"tools":{"status":"ok","detail":"4 tools discovered."},"transport":"streamable-http","protocolVersion":"2025-11-25"}
```

The doctor exits 0 when ready. A tool call through mcpjam (use a fresh `sleep 2` first):

```bash
sleep 2
mcpjam tools call --url "$MCP_URL" --access-token "$TOKEN_MJ" --tool-name whoami --tool-args '{}' --format json 2>/dev/null | jq -c .structuredContent
```

```text
{"subject":"mcpjam","scopes":["notes:read","notes:write","server:read"],"transport":"http"}
```

Notes live in the container's memory and are lost when it stops.

### 7.4 Verify hardening

From another terminal. Container name, port mapping and health:

```bash
docker ps --format '{{.Names}} | {{.Ports}} | {{.Status}}'
```

```text
modest_shtern | 127.0.0.1:8780->8000/tcp | Up 6 seconds (healthy)
```

The port is published on `127.0.0.1` only. `healthy` comes from the image's own `HEALTHCHECK`
(it calls `/health` inside the container). The security settings, read back from Docker (use the
name from `docker ps`):

```bash
docker inspect modest_shtern --format 'user={{.Config.User}} readonly={{.HostConfig.ReadonlyRootfs}} capdrop={{.HostConfig.CapDrop}} secopt={{.HostConfig.SecurityOpt}} pids={{.HostConfig.PidsLimit}} mem={{.HostConfig.Memory}} privileged={{.HostConfig.Privileged}} health={{.State.Health.Status}}'
```

```text
user=10001:10001 readonly=true capdrop=[ALL] secopt=[no-new-privileges:true] pids=128 mem=268435456 privileged=false health=healthy
```

The server must not be reachable from the LAN. Use this machine's own LAN address (shown here as
`<LAN-IP>`; on macOS `ipconfig getifaddr en0`):

```bash
curl -s -m 3 -o /dev/null -w '%{http_code}\n' http://<LAN-IP>:8780/health; echo "curl exit=$?"
curl -s -m 3 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8780/health; echo "curl exit=$?"
```

```text
000
curl exit=7
200
curl exit=0
```

`000` with exit 7 means connection refused: nothing listens on the LAN address. Loopback answers
200.

The full automated check starts its own containers (it does not touch the one above) and covers
more: non-root user, read-only root with a `noexec` tmpfs, dropped capabilities,
`no-new-privileges`, resource limits, loopback-only publishing, no keys or docs in the image,
HTTP behaviour, stdio with no network, fail-closed startup without the key mount, and the
HEALTHCHECK. It needs Docker and the dev keys:

```bash
uv run scripts/container_checks.py
```

```text
SUMMARY: 11 passed, 0 failed, 0 skipped
```

The per-check output and what each check proves is in [container hardening](container-hardening.md).

### 7.5 stdio in Docker

stdio mode in the container uses `docker run -i` with `--network none`: no network and no key
mount (stdio has no authentication, as in [section 3](#3-stdio-mode)). Let mcpjam spawn it:

```bash
mcpjam server doctor --command "$PWD/scripts/run-docker.sh" --args stdio --format json 2>/dev/null \
  | jq -c '{status, connection, tools: .checks.tools}'
```

```text
{"status":"ready","connection":{"status":"connected","detail":"Connected and initialized successfully."},"tools":{"status":"ok","detail":"4 tools discovered."}}
```

Exit status 0. You can also pipe JSON-RPC by hand as in section 3, replacing
`scripts/run-local.sh stdio` with `scripts/run-docker.sh stdio`.

### 7.6 Docker Compose

[`compose.yaml`](../compose.yaml) describes the same hardened service: it builds the image as
`fastmcp-secure-server:local`, publishes `127.0.0.1:8000:8000` (host loopback only), mounts only
`./.keys/public.pem` read-only, and sets the same read-only/`cap_drop: ALL`/`no-new-privileges`/
pids/memory limits as the script. `docker compose up` would therefore start the container on host
port 8000 (the script defaults to the same port). **Not run for this guide**; the outputs above
come from `scripts/run-docker.sh`.

### 7.7 Stop

Press Ctrl-C in the terminal that runs `scripts/run-docker.sh http`; the container was started
with `--rm`, so it is removed when it stops. From another terminal, stop it by name:

```bash
docker stop modest_shtern
```

Then unset the tokens as in [section 9](#9-stop-and-clean-up).

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `error: invalid configuration: ...` and **exit code 2** | Configuration error. The message names the settings (never their values). Exit 2 is also used for argparse errors (unknown flag, bad `--port` type) and by `scripts/run-local.sh` for an unknown mode. |
| `public key not found: ./.keys/missing.pem` plus `Generate a dev keypair first: scripts/gen_keys.sh ...` (exit 1) | `scripts/run-local.sh http` found no public key at `FSS_JWT_PUBLIC_KEY_FILE` (default `./.keys/public.pem`). Run `scripts/gen_keys.sh`. |
| `error: cannot read private key .keys/private.pem` from `mint_token.py` | Same cause: no keypair yet, or `--private-key` points at the wrong file. |
| `[Errno 48] error while attempting to bind on address ('127.0.0.1', 8765): address already in use`, exit **3** | The port is taken. Pick another with `--port`, or find the owner with `lsof -nP -iTCP:8765 -sTCP:LISTEN`. Note that a `"msg": "listening"` log line is printed *before* the bind is attempted, so it does not prove the server is up. |
| `error: invalid configuration: FSS_PORT: Input should be greater than or equal to 1024` | Ports below 1024 are rejected. |
| `error: invalid configuration: FSS_HOST must be a loopback address unless FSS_ALLOW_NONLOOPBACK is set (cleartext HTTP, see ADR 0002)` (exit 2) | Non-loopback binds need `--allow-nonloopback`. |
| Log line `Serving plain HTTP on a non-loopback address (--allow-nonloopback): bearer tokens and all traffic are CLEARTEXT ...` | The cleartext warning, logged at WARNING level when you opt in to a non-loopback bind. Plain HTTP exposes bearer tokens to anyone on the path; put a TLS-terminating reverse proxy in front before any off-host use ([ADR 0002](decisions/0002-plain-http-posture.md)). |
| HTTP 406 `Not Acceptable: Client must accept both application/json and text/event-stream` | Send `-H "Accept: application/json, text/event-stream"` as the `rpc` helper does. |
| HTTP 401 on everything | Missing, malformed, expired (15 min) or wrong-issuer/audience token. Re-mint `$TOKEN`; check the server log line (`token expired`, `audience mismatch`, `missing exp`, `ttl exceeds maximum`). |
| HTTP 421 / 403 on a valid token | Host or Origin guard. Only `127.0.0.1`, `localhost` (plus `FSS_ALLOWED_HOSTS`) are accepted as Host. |
| JSON-RPC `-32001 Unknown tool` for a tool you know exists | Your token lacks the tool's scope; the tool is hidden, not forbidden. |
| JSON-RPC `-32000 Rate limit exceeded for client: sub:...` | Per-subject limit. Wait a few seconds, or use a different `--sub`. |
| `mcpjam` prints nothing but exits 1 | You redirected stderr. Drop `2>/dev/null` to see the error. |
| `mcpjam` is not found | Add its install directory to `PATH` or use `npx @mcpjam/cli ...`. |
| `Error: typer is required. Install with 'pip install mcp[cli]'` | A shell function named `mcp` shadowed or collided with the `mcp` CLI. The examples use `rpc` for this reason. |

## 9. Stop and clean up

Foreground server: press Ctrl-C. It shuts down gracefully (`Application shutdown complete.`)
and then prints a Python `KeyboardInterrupt` traceback and exits 130; that is cosmetic.

Server running in another terminal or in the background: send it the same signal by port
(this kills whatever listens on that port, so only use it for the port you started):

```bash
kill -INT $(lsof -ti tcp:8765 -sTCP:LISTEN)
sleep 2
lsof -nP -iTCP:8765 -sTCP:LISTEN; echo "lsof exit=$?"
```

```text
lsof exit=1
```

(`lsof` exit 1 with no output means nothing is listening any more.) Notes are in memory only, so
stopping the server discards them.

Drop the tokens from your shell:

```bash
unset TOKEN TOKEN_RO TOKEN_EXPIRED TOKEN_BADAUD TOKEN_NOEXP TOKEN_LONG TOKEN_ALGNONE TOKEN_BURST TOKEN_MJ
```

Remove the development keys if you no longer need them (they are git-ignored and only valid for
your local server; delete the whole directory to start over with `scripts/gen_keys.sh`):

```bash
rm -r .keys
```
