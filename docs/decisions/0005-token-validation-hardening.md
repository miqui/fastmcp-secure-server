---
title: "ADR 0005: Token validation hardening"
status: accepted
date: 2026-12-19
owner: miguel
slug: 0005-token-validation-hardening
related:
  - ../threat-model.md
  - ../spike-notes.md
  - 0001-bearer-jwt-resource-server.md
  - 0002-plain-http-posture.md
---

# ADR 0005: Token validation hardening

Threat model: [../threat-model.md](../threat-model.md) (T3, T4, T5, T6, T16).

## Context

Spike findings ([spike-notes.md](../spike-notes.md) §1) on `JWTVerifier(public_key=…, issuer=…, audience=…, algorithm="RS256")`:

- Correctly rejects `alg=none`, HS256 signed with the public key PEM, wrong key, RS384 vs pinned RS256, wrong/missing `aud`, wrong/missing `iss` (when configured), expired, future `nbf`, missing required scope.
- **Fails open on config:** built without `issuer`/`audience`, it accepts a foreign token.
- **Does not require `exp`:** a validly signed token with no `exp` is ACCEPTed (HTTP 200 over the wire) and would never expire.
- `exp` compared with no leeway; `aud` as a list containing ours is accepted.
- Library JWT-rejection warnings are rich-formatted and print offending `iss`/`aud` values to the root logger.
- JWKS mode and `ssrf_safe` were not run.

## Decision

1. **Config fails closed** (Task 4): HTTP mode exits non-zero unless exactly one of `PUBLIC_KEY`/`JWKS_URI`, plus `ISSUER` and `AUDIENCE`, are set. No "auth off" flag. `JWKS_URI` must be `https://` (loopback/`http` only with an explicit dev flag). `algorithm` is pinned to RS256 in code, not configurable to `none`/`HS*`.
2. **Our own verifier subclass** on top of `JWTVerifier` (Task 5), overriding `load_access_token` to additionally:
   - return `None` (reject) when `expires_at is None` (**`exp` required**);
   - reject when `exp - iat` exceeds `MAX_TOKEN_TTL_SECONDS` (default 900, matching [ADR 0002](0002-plain-http-posture.md)), and when `iat` is missing or unreasonably in the future;
   - re-assert `iss` and `aud` match configuration (defence in depth: do not rely on library optionality);
   - require a non-empty `sub`.
3. Required claims: `exp`, `iat`, `iss`, `aud`, `sub`; `jti` is expected and logged when present.
4. Key source is configuration only; `jku`/`x5u`/`jwk` headers in the token are never honoured. JWKS fetch uses `ssrf_safe=True`.
5. Rejection logging: route library warnings through our JSON/redacting handler; log reason class, `sub`/`jti` if parseable — never the token, never the raw offending `iss`/`aud` from untrusted input beyond a truncated, sanitized form.
6. Tests (Task 5/9) must cover every row in the spike §1 table plus: no-`exp`, `exp` too far, missing `sub`, JWKS mode with a local JWKS server.

**The `exp` enforcement is not yet verified** (spike §1 "Implication"); Task 5 must prove it with a failing test first.

Status: Accepted.

Governs: plan Task 4 (fail-closed config tests), Task 5 (verifier subclass, mint script TTL cap, all token tests), Task 9 (401 over HTTP), Task 13 (mcpjam/curl negatives), Task 14.

## Status

Accepted (2026-12-19, owner: miguel).

## Consequences

- Tokens from issuers that omit `exp`, `iat` or `sub` are rejected; the IdP must be configured accordingly (documented in the production checklist).
- Max-TTL check couples server config to the issuer's TTL policy; an IdP minting 1-hour tokens needs `MAX_TOKEN_TTL_SECONDS` raised deliberately.
- Subclassing relies on the `load_access_token` interface of FastMCP 4.2.x; `fastmcp` is capped `<5` in `pyproject.toml` and tests will detect interface drift.
- Clock skew: no leeway by default; operators with skewed clocks see 401s (troubleshooting entry). A small configurable leeway may be added later.
- Rejection reasons are not revealed to clients beyond the generic 401 `invalid_token`.

## Alternatives considered

1. **Trust `JWTVerifier` defaults.** Rejected: fails open on `iss`/`aud` and accepts no-`exp` tokens (spike).
2. **Use PyJWT directly with `options={"require": [...]}`.** Considered: simple and strict, but forgoes FastMCP's `AccessToken` integration, `get_access_token()` and scope plumbing; a subclass keeps both.
3. **Reject at ASGI middleware before FastMCP.** Rejected: duplicates the auth layer and may diverge from what tools see.
4. **Token introspection / revocation list.** Rejected for now: needs IdP connectivity or state; short TTL is the control (threat model T3).
5. **Per-claim leeway for skew by default.** Rejected: widens the replay window; opt-in later if needed.
