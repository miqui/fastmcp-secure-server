"""Tests for the hardened JWT verifier (ADR 0005, spike-notes §1).

All keys are generated in memory at test time; nothing is read from or written to disk.
`verify_token` returns ``None`` for every rejected token (FastMCP ``TokenVerifier`` API).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastmcp.server.auth import AccessToken

from fastmcp_secure_server.auth import build_token_verifier

ISS = "http://127.0.0.1/issuer"
AUD = "fastmcp-secure-server"
MAX_TTL = 900


@dataclass(frozen=True)
class KeyPair:
    private_pem: str
    public_pem: str


def _make_keypair() -> KeyPair:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    public_pem = (
        key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    return KeyPair(private_pem, public_pem)


@pytest.fixture(scope="module")
def keys() -> KeyPair:
    return _make_keypair()


@pytest.fixture(scope="module")
def other_keys() -> KeyPair:
    return _make_keypair()


@pytest.fixture
def verifier(keys: KeyPair):
    return build_token_verifier(
        public_key_pem=keys.public_pem,
        jwks_uri=None,
        issuer=ISS,
        audience=AUD,
        max_ttl_seconds=MAX_TTL,
    )


def _claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISS,
        "aud": AUD,
        "sub": "alice",
        "iat": now,
        "exp": now + 600,
        "jti": "test-jti",
        "scope": "notes:read server:read",
    }
    for name, value in overrides.items():
        if value is None:
            claims.pop(name, None)  # None means "omit this claim"
        else:
            claims[name] = value
    return claims


def _sign(claims: dict[str, Any], private_pem: str, alg: str = "RS256") -> str:
    return jwt.encode(claims, private_pem, algorithm=alg)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _hs256_with_public_pem(claims: dict[str, Any], public_pem: str) -> str:
    """Algorithm-confusion token, hand-built (PyJWT refuses to sign HS256 with a PEM)."""
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(json.dumps(claims).encode())
    signing_input = f"{header}.{payload}".encode()
    sig = hmac.new(public_pem.encode(), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64(sig)}"


# --------------------------------------------------------------------- accept


async def test_valid_token_returns_access_token(verifier, keys: KeyPair) -> None:
    claims = _claims()
    result = await verifier.verify_token(_sign(claims, keys.private_pem))

    assert isinstance(result, AccessToken)
    assert result.subject == "alice"
    assert result.client_id == "alice"
    assert result.scopes == ["notes:read", "server:read"]
    assert result.expires_at == claims["exp"]
    assert result.claims["jti"] == "test-jti"


async def test_scp_list_claim_surfaces_as_scopes(verifier, keys: KeyPair) -> None:
    token = _sign(_claims(scope=None, scp=["a", "b"]), keys.private_pem)
    result = await verifier.verify_token(token)

    assert result is not None
    assert result.scopes == ["a", "b"]


async def test_audience_list_containing_ours_is_accepted(verifier, keys: KeyPair) -> None:
    token = _sign(_claims(aud=[AUD, "other"]), keys.private_pem)
    assert await verifier.verify_token(token) is not None


async def test_ttl_exactly_at_max_is_accepted(verifier, keys: KeyPair) -> None:
    now = int(time.time())
    token = _sign(_claims(iat=now, exp=now + MAX_TTL), keys.private_pem)
    assert await verifier.verify_token(token) is not None


# ------------------------------------------------- rejected: spike §1 table rows


async def test_rejects_alg_none(verifier) -> None:
    token = jwt.encode(_claims(), None, algorithm="none")
    assert await verifier.verify_token(token) is None


async def test_rejects_hs256_signed_with_public_key_pem(verifier, keys: KeyPair) -> None:
    token = _hs256_with_public_pem(_claims(), keys.public_pem)
    assert await verifier.verify_token(token) is None


async def test_rejects_rs384_when_pinned_to_rs256(verifier, keys: KeyPair) -> None:
    token = _sign(_claims(), keys.private_pem, alg="RS384")
    assert await verifier.verify_token(token) is None


async def test_rejects_wrong_signing_key(verifier, other_keys: KeyPair) -> None:
    assert await verifier.verify_token(_sign(_claims(), other_keys.private_pem)) is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "other-service"},
        {"aud": None},
        {"aud": ["other-service"]},
        {"iss": "http://evil.example/issuer"},
        {"iss": None},
    ],
    ids=["wrong-aud", "missing-aud", "aud-list-without-ours", "wrong-iss", "missing-iss"],
)
async def test_rejects_bad_iss_or_aud(verifier, keys: KeyPair, overrides) -> None:
    token = _sign(_claims(**overrides), keys.private_pem)
    assert await verifier.verify_token(token) is None


async def test_rejects_expired_token(verifier, keys: KeyPair) -> None:
    now = int(time.time())
    token = _sign(_claims(iat=now - 700, exp=now - 100), keys.private_pem)
    assert await verifier.verify_token(token) is None


async def test_rejects_nbf_in_future(verifier, keys: KeyPair) -> None:
    token = _sign(_claims(nbf=int(time.time()) + 3600), keys.private_pem)
    assert await verifier.verify_token(token) is None


@pytest.mark.parametrize("junk", ["", "garbage", "a.b.c", "Bearer x"])
async def test_rejects_garbage_tokens(verifier, junk: str) -> None:
    assert await verifier.verify_token(junk) is None


# ------------------------------------------------------- rejected: ADR 0005 extras


async def test_rejects_token_without_exp(verifier, keys: KeyPair) -> None:
    """The library accepts these (spike §1); our subclass must not."""
    token = _sign(_claims(exp=None), keys.private_pem)
    assert await verifier.verify_token(token) is None


async def test_rejects_ttl_longer_than_max(verifier, keys: KeyPair) -> None:
    now = int(time.time())
    token = _sign(_claims(iat=now, exp=now + MAX_TTL + 1), keys.private_pem)
    assert await verifier.verify_token(token) is None


async def test_rejects_one_hour_token(verifier, keys: KeyPair) -> None:
    now = int(time.time())
    token = _sign(_claims(iat=now, exp=now + 3600), keys.private_pem)
    assert await verifier.verify_token(token) is None


async def test_ttl_is_exp_minus_iat_not_exp_minus_now(verifier, keys: KeyPair) -> None:
    """Old iat with long-ago-issued 15-min window is fine; a back-dated iat can't stretch it."""
    now = int(time.time())
    # exp is 800s away but iat claims 1000s ago -> exp-iat = 1800 > max: reject.
    token = _sign(_claims(iat=now - 1000, exp=now + 800), keys.private_pem)
    assert await verifier.verify_token(token) is None


async def test_rejects_missing_iat(verifier, keys: KeyPair) -> None:
    token = _sign(_claims(iat=None), keys.private_pem)
    assert await verifier.verify_token(token) is None


async def test_rejects_iat_far_in_future(verifier, keys: KeyPair) -> None:
    now = int(time.time())
    token = _sign(_claims(iat=now + 3600, exp=now + 3600 + 600), keys.private_pem)
    assert await verifier.verify_token(token) is None


@pytest.mark.parametrize("sub", [None, "", "   ", 123])
async def test_rejects_missing_or_invalid_sub(verifier, keys: KeyPair, sub) -> None:
    token = _sign(_claims(sub=sub), keys.private_pem)
    assert await verifier.verify_token(token) is None


async def test_custom_max_ttl_is_enforced(keys: KeyPair) -> None:
    strict = build_token_verifier(
        public_key_pem=keys.public_pem,
        jwks_uri=None,
        issuer=ISS,
        audience=AUD,
        max_ttl_seconds=60,
    )
    now = int(time.time())
    assert (
        await strict.verify_token(_sign(_claims(iat=now, exp=now + 61), keys.private_pem)) is None
    )
    assert (
        await strict.verify_token(_sign(_claims(iat=now, exp=now + 60), keys.private_pem))
        is not None
    )


# ------------------------------------------------------------- config fail-closed


def _build(**overrides: Any):
    kwargs: dict[str, Any] = {
        "public_key_pem": None,
        "jwks_uri": None,
        "issuer": ISS,
        "audience": AUD,
    }
    kwargs.update(overrides)
    return build_token_verifier(**kwargs)


def test_neither_key_source_raises(keys: KeyPair) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        _build()


@pytest.mark.parametrize("empty", ["", "   "])
def test_blank_key_source_counts_as_unset(empty: str) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        _build(public_key_pem=empty)


def test_both_key_sources_raise(keys: KeyPair) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        _build(public_key_pem=keys.public_pem, jwks_uri="https://idp.example/jwks.json")


@pytest.mark.parametrize(
    "uri",
    ["http://idp.example/jwks.json", "ftp://idp.example/jwks", "idp.example/jwks", "file:///x"],
)
def test_non_https_jwks_uri_rejected(uri: str) -> None:
    with pytest.raises(ValueError, match="https"):
        _build(jwks_uri=uri)


@pytest.mark.parametrize("field", ["issuer", "audience"])
@pytest.mark.parametrize("value", ["", "  ", None])
def test_missing_issuer_or_audience_raises(keys: KeyPair, field: str, value) -> None:
    with pytest.raises(ValueError, match=field):
        _build(public_key_pem=keys.public_pem, **{field: value})


@pytest.mark.parametrize("ttl", [0, -5])
def test_non_positive_max_ttl_raises(keys: KeyPair, ttl: int) -> None:
    with pytest.raises(ValueError, match="max_ttl_seconds"):
        _build(public_key_pem=keys.public_pem, max_ttl_seconds=ttl)


def test_algorithm_is_pinned_to_rs256_and_ssrf_safe_jwks() -> None:
    v = _build(jwks_uri="https://idp.example/jwks.json")
    assert v.algorithm == "RS256"
    assert v.ssrf_safe is True
    assert v.issuer == ISS
    assert v.audience == AUD


# --------------------------------------------------------------------- JWKS mode


async def test_jwks_mode_verifies_with_kid_and_rejects_unknown_kid(
    keys: KeyPair, other_keys: KeyPair, monkeypatch: pytest.MonkeyPatch
) -> None:
    from jwt.algorithms import RSAAlgorithm

    pub = serialization.load_pem_public_key(keys.public_pem.encode())
    jwk = json.loads(RSAAlgorithm.to_jwk(pub))  # type: ignore[arg-type]
    jwk.update({"kid": "k1", "use": "sig", "alg": "RS256"})

    v = _build(jwks_uri="https://idp.example/jwks.json")

    async def fake_fetch() -> dict[str, Any]:
        return {"keys": [jwk]}

    monkeypatch.setattr(v, "_fetch_jwks", fake_fetch)

    good = jwt.encode(_claims(), keys.private_pem, algorithm="RS256", headers={"kid": "k1"})
    assert await v.verify_token(good) is not None

    unknown_kid = jwt.encode(_claims(), keys.private_pem, algorithm="RS256", headers={"kid": "zz"})
    assert await v.verify_token(unknown_kid) is None

    wrong_key = jwt.encode(
        _claims(), other_keys.private_pem, algorithm="RS256", headers={"kid": "k1"}
    )
    assert await v.verify_token(wrong_key) is None

    # Our extra checks apply in JWKS mode too.
    no_exp = jwt.encode(
        _claims(exp=None), keys.private_pem, algorithm="RS256", headers={"kid": "k1"}
    )
    assert await v.verify_token(no_exp) is None
