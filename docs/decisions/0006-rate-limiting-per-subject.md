---
title: "ADR 0006: Per-subject rate limiting"
status: accepted
date: 2026-12-19
owner: miguel
slug: 0006-rate-limiting-per-subject
related:
  - ../threat-model.md
  - ../spike-notes.md
  - 0004-scope-model-and-failure-semantics.md
---

# ADR 0006: Per-subject rate limiting

Threat model: [../threat-model.md](../threat-model.md) (T3, T9).

## Context

Spike evidence ([spike-notes.md](../spike-notes.md) §5): `RateLimitingMiddleware(max_requests_per_second=10.0, burst_capacity=None, get_client_id=None, global_limit=False)` uses the constant client id **`"global"`** by default, i.e. one shared bucket for all callers; a single noisy client starves everyone. With `RPS=1, burst=3`, requests 0–2 succeeded and 3–7 returned **HTTP 200** with JSON-RPC **`-32000 "Rate limit exceeded for client: global"`** — not HTTP 429. Authentication runs before the limiter, so unauthenticated requests get 401 and never consume buckets. The `get_client_id` variant was **not run** in the spike.

## Decision

1. Use `RateLimitingMiddleware` with a **custom `get_client_id`** keyed by the verified token subject, e.g. `get_access_token().subject` → `"sub:<sub>"`.
2. **Fallback shared bucket** `"anon"` when there is no token: stdio (process trust, single client) and any path where `get_access_token()` returns `None`. Over HTTP, unauthenticated requests are already rejected with 401 before reaching the limiter.
3. Parameters from config with safe defaults (initial proposal: 5 requests/s, burst 10), validated at startup; non-positive values rejected.
4. **Behaviour on hit:** the JSON-RPC error `-32000` in HTTP 200 is accepted as the library's behaviour; we do not build a 429 layer. Each hit is logged as a structured audit event with `sub` (never the token) and the error code so operators can alert on it. Tests assert `-32000`, not 429.
5. Middleware order: `ErrorHandlingMiddleware` outermost, then logging, then rate limiting, with `ResponseLimitingMiddleware` for tool responses ([spike §5](../spike-notes.md)).
6. Limits are **in-process and per instance**; documented. IP-level limiting is delegated to the TLS/reverse proxy (production checklist).

Status: Accepted.

Governs: plan Task 7 (middleware: two-subject isolation test, anon fallback test, `-32000` assertion), Task 9 (HTTP behaviour), Task 15 (production checklist: proxy rate limit).

## Status

Accepted (2026-12-19, owner: miguel).

## Consequences

- One subject cannot exhaust another's budget; a stolen token's blast radius is bounded per subject (T3, T9).
- An attacker holding many valid `sub`s (or an issuer that mints per-request subjects) bypasses it; accepted, no IP-level control in-process.
- Clients see HTTP 200 with an error object rather than 429/`Retry-After`; HTTP-level monitoring must inspect JSON-RPC errors or the audit log.
- stdio users share one `anon` bucket, which only throttles a single local client.
- Counters reset on restart and are not shared across replicas.
- Behaviour of the `get_client_id` callable under a missing context/token must be unit-tested because it was not exercised in the spike.

## Alternatives considered

1. **Library default (global bucket).** Rejected: trivially starves all users (spike).
2. **Key by IP/`client_id` claim.** Rejected: IP is unreliable behind Docker/proxies; `sub` is the identity we already trust.
3. **`SlidingWindowRateLimitingMiddleware`.** Not exercised in the spike; token bucket permits bursts, which suits interactive MCP clients. Revisit if smoother limits are wanted.
4. **Custom ASGI limiter returning 429.** Rejected: duplicates security code and must precede auth parsing to see `sub`.
5. **No limiting (rely on the proxy).** Rejected: the container must be safe standalone on loopback.
