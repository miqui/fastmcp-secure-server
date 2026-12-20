---
title: "ADR 0001: Bearer-JWT resource server (no OAuth flow)"
status: accepted
date: 2026-12-19
owner: miguel
slug: 0001-bearer-jwt-resource-server
related:
  - ../threat-model.md
  - ../spike-notes.md
  - 0005-token-validation-hardening.md
---

# ADR 0001: Bearer-JWT resource server (no OAuth flow)

Threat model: [../threat-model.md](../threat-model.md) (T4, T5, T13, T16, T18).

## Context

The MCP authorization spec is built on OAuth 2.1 with Protected Resource Metadata (PRM) discovery and Dynamic Client Registration (DCR, deprecated as of 2026-07-28). OAuth 2.1 requires HTTPS for authorization endpoints and redirect URIs except on loopback. The stated requirement here is plain HTTP, including a container reachable by other tooling, so a full OAuth flow cannot be implemented honestly. The server still needs authenticated HTTP access and must not accept tokens issued for other resources (spec: no token passthrough). It makes no downstream calls and holds no OAuth client state.

Spike evidence ([spike-notes.md](../spike-notes.md) §1): `JWTVerifier(public_key=…, algorithm="RS256", issuer=…, audience=…)` rejects `alg=none`, HS256-with-public-key-PEM confusion, wrong key, wrong `iss`/`aud`, expired and RS384 tokens, over real HTTP (401). The library also fails open on unset `iss`/`aud` and does not require `exp` (handled in [ADR 0005](0005-token-validation-hardening.md)).

## Decision

The server is a **pure OAuth 2.0 resource server using bearer JWTs**:

- No authorization endpoints, no DCR, no PRM discovery document, no token issuance in the server.
- Clients obtain tokens **out-of-band**.
  - **Dev/test:** `scripts/mint_token.py` signs tokens with a locally generated RSA keypair (`scripts/gen_keys.sh`, keys in git-ignored `./.keys/`).
  - **Prod:** an external IdP issues tokens; the server verifies them against `JWKS_URI` (`ssrf_safe=True`), or a configured `PUBLIC_KEY`.
- Verification uses FastMCP `JWTVerifier` with a **pinned asymmetric algorithm (RS256)**; `none` and `HS*` are never accepted. The verifier key is either a PEM public key or a JWKS URI (exactly one).
- Required claims/hardening are specified in [ADR 0005](0005-token-validation-hardening.md); scopes in [ADR 0004](0004-scope-model-and-failure-semantics.md).
- Over **stdio** no auth is applied (process trust); documented in the threat model (T13).
- The server is not an OAuth proxy, so the confused-deputy class does not apply (T18).

Status: Accepted.

Governs: plan Task 4 (config: key/JWKS/iss/aud settings), Task 5 (auth wiring, `mint_token.py`, `gen_keys.sh`), Task 8 (HTTP entrypoint), Task 14 (review).

## Status

Accepted (2026-12-19, owner: miguel).

## Consequences

- Positive: small attack surface; no redirect/consent/DCR code; fits plain HTTP; algorithm pinned.
- Negative: no interactive login. Unauthenticated `mcpjam server probe` reports `oauth_required` and tries `/.well-known/oauth-protected-resource/mcp` → 404 (spike §3); docs must say this is expected.
- Clients/hosts that only speak the full MCP OAuth flow cannot connect without being handed a token. The mcpjam Inspector UI needs a custom `Authorization: Bearer` header.
- Token lifetime/revocation is delegated to the issuer; the server relies on short TTL (≤ 15 min, [ADR 0002](0002-plain-http-posture.md)).
- Revisit if the server ever proxies to a third-party API or is exposed behind TLS with a real AS.

## Alternatives considered

1. **Full OAuth 2.1 with PRM + DCR (FastMCP auth providers).** Rejected: needs HTTPS off loopback, adds consent/redirect/DCR attack surface, contradicts the plain-HTTP requirement; DCR is deprecated in the newest spec.
2. **Static shared API key / opaque bearer token.** Rejected: no expiry, audience, scope or subject claims; weaker for scope/state-handle design; same sniffing exposure without any bounded lifetime.
3. **HS256 shared-secret JWTs.** Rejected: verifier holds the signing secret (any compromise of the server mints tokens), alg-confusion risk; asymmetric RS256 keeps the private key out of the image.
4. **Run unauthenticated on loopback.** Rejected: any local process or browser page (DNS rebinding, loopback origins on other ports, [threat model T2](../threat-model.md)) could call tools.
5. **mTLS.** Rejected: requires TLS, which is out of scope for this server.
