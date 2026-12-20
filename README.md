# fastmcp-secure-server

A secure reference MCP server in Python, built on [FastMCP](https://gofastmcp.com). It serves
both **stdio** and **plain HTTP** (no TLS) and follows MCP security best practices: bearer-JWT
validation, per-tool scopes, Host/Origin protection, request and response limits, and redacted
logging.

> **Status: work in progress.** Nothing here is production-ready.

## What it does

A deliberately small tool surface that exists to demonstrate the security controls:

- `whoami` (scope `server:read`): the caller's verified subject and scopes.
- `echo` (scope `server:read`): returns a validated message.
- `note_add` (scope `notes:write`): stores a short note for the caller (quota-limited).
- `note_list` (scope `notes:read`): lists only the caller's own notes.

There are no shell, filesystem or outbound-fetch tools. Notes live in memory and are lost on
restart. `GET /health` (HTTP only) returns a static `{"status":"ok"}`.

## Security model (summary)

The server is an OAuth-style **resource server**: it validates bearer tokens, it never issues
them. Full detail: [docs/threat-model.md](docs/threat-model.md) and
[docs/decisions/](docs/decisions/).

- **HTTP authentication:** RS256 JWTs only. Issuer, audience, `exp`, `iat` and `sub` are required;
  lifetime is capped (default 15 minutes). `alg=none`, key-confusion and foreign-audience tokens
  are rejected. HTTP mode refuses to start without auth configuration.
- **Authorization:** per-tool scopes (`server:read`, `notes:read`, `notes:write`). A caller
  without the scope does not see the tool.
- **Host/Origin guard:** enabled explicitly (bad Origin is 403, bad Host is 421). A loopback
  Origin on any port is accepted, a known residual risk recorded in the threat model.
- **Network:** binds to `127.0.0.1` by default. A non-loopback bind needs
  `--allow-nonloopback` and logs a cleartext warning.
- **Limits:** 64 KiB request cap, per-subject rate limiting, 256 KiB response cap, strict input
  validation, masked error details.
- **State isolation:** notes are keyed by the token's `sub`, never by client input. HTTP is
  stateless (no `Mcp-Session-Id`).
- **Logging:** JSON lines on stderr only (stdout is the stdio protocol channel), with bearer
  tokens, JWTs, keys and `Authorization` values redacted.
- **stdio:** no auth, by design: trust comes from the client launching the process. The tool
  surface has no host-access tools.

### Important limitations

- **Plain HTTP means cleartext.** Bearer tokens can be read off the network. Keep the default
  loopback bind; any off-host use needs a TLS-terminating reverse proxy in front.
- **No OAuth flow.** Tokens are issued out of band: a local mint script for development, or an
  external issuer's JWKS in production.
- Rate-limit hits are returned as HTTP 200 with JSON-RPC error `-32000`, not 429. Scope failures
  are JSON-RPC `-32001`, not 403.

## Development

Requires [uv](https://docs.astral.sh/uv/) (Python 3.12 is managed by uv).

```bash
uv sync
uv run ruff check .
uv run pytest -q
```

Tests include a real stdio subprocess, a real HTTP subprocess and an HTTP security regression
suite (Origin/Host, token rejection matrix, scopes, isolation, rate limit, size caps, log
redaction).

Configuration is environment-only (`FSS_*`); see [.env.example](.env.example). Helper scripts:
`scripts/gen_keys.sh` (local dev RSA keypair into git-ignored `.keys/`) and
`scripts/mint_token.py` (dev bearer tokens, including deliberately invalid ones for negative
testing).

Manual testing (stdio, HTTP and Docker; curl and mcpjam): [docs/manual-testing.md](docs/manual-testing.md).

## Layout

```
src/fastmcp_secure_server/   config, auth, tools, middleware, logging_setup, server, __main__
tests/                       unit, in-process, subprocess and HTTP security tests
scripts/                     gen_keys.sh, mint_token.py
docs/                        threat-model.md, decisions/ (ADRs), spike-notes.md
```
