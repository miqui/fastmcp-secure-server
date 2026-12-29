"""Bearer-JWT verification, hardened per ADR 0005 and spike-notes §1.

FastMCP's ``JWTVerifier`` correctly rejects ``alg=none``, HS256 key confusion, wrong
algorithm, wrong key, bad ``iss``/``aud`` and expired tokens, but (spike on FastMCP 4.2.10,
re-checked on 4.2.12):

* it does **not** require ``exp`` (a validly signed token without ``exp`` is accepted forever);
* ``iss``/``aud`` checks are optional in the library (fail open when unset).

``HardenedJWTVerifier`` pins RS256, always configures ``iss``/``aud`` and, after the library
has verified signature/``exp``/``nbf``/``iss``/``aud``, additionally enforces:

* ``exp`` present;
* ``iat`` present, not unreasonably in the future, and ``0 < exp - iat <= max_ttl_seconds``;
* ``iss`` and ``aud`` re-asserted (defence in depth);
* a non-empty string ``sub``.

Key material comes from configuration only; ``jku``/``x5u``/``jwk`` headers are never used.
Rejections are logged as a reason class plus a truncated ``sub``/``jti`` — never the token
and never raw untrusted ``iss``/``aud`` values.

Scopes are whatever ``JWTVerifier`` surfaces on ``AccessToken.scopes``: the space-delimited
``scope`` claim (or list), falling back to ``scp``.

This module takes plain keyword arguments and does not depend on ``config.py``.
"""

from __future__ import annotations

import time
from typing import Any, TypeGuard

from fastmcp.server.auth import AccessToken, TokenVerifier
from fastmcp.server.auth.providers.jwt import JWTVerifier

__all__ = ["HardenedJWTVerifier", "build_token_verifier"]

ALGORITHM = "RS256"

# ``iat`` may be this far ahead of our clock before the token is rejected (issuer clock skew).
IAT_FUTURE_SKEW_SECONDS = 30

_LOG_VALUE_MAX = 64


def _safe(value: Any) -> str:
    """Truncated, single-line rendering of an untrusted claim for logs."""
    text = str(value).replace("\r", " ").replace("\n", " ")
    return text[:_LOG_VALUE_MAX] + ("..." if len(text) > _LOG_VALUE_MAX else "")


def _is_number(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, int | float) and not isinstance(value, bool)


class HardenedJWTVerifier(JWTVerifier):
    """``JWTVerifier`` plus the extra checks mandated by ADR 0005."""

    def __init__(
        self,
        *,
        public_key_pem: str | None,
        jwks_uri: str | None,
        issuer: str,
        audience: str,
        max_ttl_seconds: int = 900,
    ) -> None:
        super().__init__(
            public_key=public_key_pem,
            jwks_uri=jwks_uri,
            issuer=issuer,
            audience=audience,
            algorithm=ALGORITHM,
            ssrf_safe=True,
        )
        self.max_ttl_seconds = max_ttl_seconds

    async def load_access_token(self, token: str) -> AccessToken | None:
        access = await super().load_access_token(token)
        if access is None:
            return None  # signature/alg/exp/nbf/iss/aud failures are logged by the library

        reason = self._extra_checks(access)
        if reason is not None:
            claims = access.claims or {}
            self.logger.warning(
                "Bearer token rejected: %s (sub=%s jti=%s)",
                reason,
                _safe(claims.get("sub")),
                _safe(claims.get("jti")),
            )
            return None
        return access

    def _extra_checks(self, access: AccessToken) -> str | None:
        """Return a rejection reason class, or ``None`` when the token passes."""
        claims = access.claims or {}

        exp = claims.get("exp")
        if access.expires_at is None or not _is_number(exp):
            return "missing exp"

        iat = claims.get("iat")
        if not _is_number(iat):
            return "missing iat"
        if float(iat) > time.time() + IAT_FUTURE_SKEW_SECONDS:
            return "iat in the future"

        ttl = float(exp) - float(iat)
        if ttl <= 0:
            return "exp not after iat"
        if ttl > self.max_ttl_seconds:
            return "ttl exceeds maximum"

        if claims.get("iss") != self.issuer:
            return "issuer mismatch"
        aud = claims.get("aud")
        if not (aud == self.audience or (isinstance(aud, list) and self.audience in aud)):
            return "audience mismatch"

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            return "missing sub"
        return None


def _require_text(name: str, value: str | None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be set to a non-empty string")
    return value


def build_token_verifier(
    *,
    public_key_pem: str | None,
    jwks_uri: str | None,
    issuer: str,
    audience: str,
    max_ttl_seconds: int = 900,
) -> TokenVerifier:
    """Build the verifier; fails closed (``ValueError``) on any incomplete configuration."""
    has_key = bool(public_key_pem and public_key_pem.strip())
    has_jwks = bool(jwks_uri and jwks_uri.strip())
    if has_key == has_jwks:
        raise ValueError("exactly one of public_key_pem or jwks_uri must be provided")
    if has_jwks and not (jwks_uri or "").strip().lower().startswith("https://"):
        raise ValueError("jwks_uri must use https://")

    issuer = _require_text("issuer", issuer)
    audience = _require_text("audience", audience)
    if isinstance(max_ttl_seconds, bool) or not isinstance(max_ttl_seconds, int):
        raise ValueError("max_ttl_seconds must be an integer")
    if max_ttl_seconds <= 0:
        raise ValueError("max_ttl_seconds must be positive")

    return HardenedJWTVerifier(
        public_key_pem=public_key_pem if has_key else None,
        jwks_uri=jwks_uri.strip() if has_jwks and jwks_uri else None,
        issuer=issuer,
        audience=audience,
        max_ttl_seconds=max_ttl_seconds,
    )
