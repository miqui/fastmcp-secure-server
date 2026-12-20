---
title: "ADR 0004: Scope model and failure semantics"
status: accepted
date: 2026-12-19
owner: miguel
slug: 0004-scope-model-and-failure-semantics
related:
  - ../threat-model.md
  - ../spike-notes.md
  - 0005-token-validation-hardening.md
---

# ADR 0004: Scope model and failure semantics

Threat model: [../threat-model.md](../threat-model.md) (T7, T10, T11).

## Context

Least privilege requires per-tool authorization. The plan assumed a missing scope yields HTTP 403 `insufficient_scope`. The spike disproved that ([spike-notes.md](../spike-notes.md) §2): there is **no HTTP 403** for missing scope in FastMCP 4.2.10. Observed, all three mechanisms:

| Mechanism | Result for a token lacking the scope |
|---|---|
| Per-tool `@mcp.tool(auth=require_scopes("notes:write"))` | Tool **hidden** from `tools/list`; `tools/call` → HTTP **200** + JSON-RPC **`-32001` "Not found: Unknown tool"** (legacy and 2026-07-28 wires) |
| Global `AuthMiddleware(auth=require_scopes(...))` | `tools/list` empty; `tools/call` → HTTP 200 + **`-32603`** "Authorization failed … insufficient scope" |
| `JWTVerifier(required_scopes=[...])` | **HTTP 401** `invalid_token` (with `scope=` in `WWW-Authenticate`) for **every** request including `initialize` |

Other real status codes in this server: 401 (auth), 403 (bad Origin), 421 (bad Host), 413 (body too large). Validation errors are `-32602`; rate limits `-32000` ([ADR 0006](0006-rate-limiting-per-subject.md)). All JSON-RPC errors arrive inside HTTP 200. Over stdio `require_scopes` is skipped and `get_access_token()` is `None` (spike §6).

## Decision

1. **Scopes** (no wildcards, no hierarchy):
   - `notes:read` — `note_list`
   - `notes:write` — `note_add`
   - `server:read` — `whoami`, `echo`
2. **Per-tool `auth=require_scopes(...)`** is the enforcement mechanism (AND semantics if several). It is least-privilege and hides tools from callers lacking the scope (no enumeration).
3. **Do not** set per-tool scopes in `JWTVerifier(required_scopes=…)`; it would 401 whole sessions for tokens carrying only other scopes. The verifier requires only a valid token ([ADR 0005](0005-token-validation-hardening.md)).
4. **Do not** build custom ASGI middleware to emit a real 403; document behaviour instead.
5. **Documented failure codes (tests assert exactly these):**
   - Missing/invalid/expired token → HTTP **401**, `WWW-Authenticate: Bearer…`.
   - Bad Origin → **403**; bad Host → **421**; oversize body → **413**.
   - Valid token without the tool's scope → HTTP **200** + JSON-RPC **`-32001`** (tool not found/hidden).
   - Argument validation failure (`strict_input_validation=True`) → **`-32602`**.
   - Rate limit → **`-32000`** (HTTP 200).
6. Tools must tolerate `get_access_token() is None` (stdio) and use a fixed local subject. Over stdio all tools are visible; documented in the threat model (T13).
7. Input limits: pydantic length/charset constraints on every argument, `strict_input_validation=True`, `ResponseLimitingMiddleware`, per-subject notes quota.
8. `mask_error_details=True`; unexpected tool errors surface as generic `-32602`.

Status: Accepted.

Governs: plan Task 5 (missing-scope tests), Task 6 (tools, scopes, limits, None-token handling), Task 7 (response limit/masking), Task 9 (HTTP assertions on real codes), Task 13 (mcpjam shows "tool not found", not "forbidden"), Task 15 (README expected output).

## Status

Accepted (2026-12-19, owner: miguel).

## Consequences

- A read-only token calling `note_add` sees "Unknown tool" in mcpjam, not "forbidden"; docs/README must explain this and not promise 403.
- HTTP-level monitoring cannot detect scope denials or rate-limit hits by status code; they are JSON-RPC errors inside HTTP 200. The audit log should record the JSON-RPC error code.
- Hiding tools prevents enumeration but makes debugging a mis-scoped token harder (troubleshooting section in README).
- An unverified detail: whether `AuthMiddleware`'s `-32603` is caused by `ErrorHandlingMiddleware` ordering (spike §2); irrelevant to the chosen per-tool approach.
- A token carrying all three scopes can use every tool; issuers should mint narrower tokens.

## Alternatives considered

1. **Verifier-level `required_scopes`.** Rejected: coarse (all-or-nothing endpoint), 401s `initialize`.
2. **Global `AuthMiddleware`.** Rejected: leaks tool existence in some paths differently, coarser, and returns the vaguer `-32603`.
3. **Custom ASGI middleware to return HTTP 403 `insufficient_scope`.** Rejected: bespoke security code, must parse JSON-RPC bodies to know the tool; high bug risk for little benefit.
4. **Single `mcp` scope / wildcard scopes.** Rejected: violates least privilege.
5. **Scope checks inside tool bodies.** Rejected: easy to forget, tool still listed; declarative decorator is auditable.
