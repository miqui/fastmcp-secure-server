"""Shared test helpers: throw-away RSA keys, token minting, FSS_* environment hygiene.

Keys are generated per test run and only ever written under pytest's ``tmp_path``.
"""

from __future__ import annotations

import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "http://127.0.0.1/test-issuer"
AUDIENCE = "fastmcp-secure-server-tests"
ALL_SCOPES = "server:read notes:read notes:write"


@dataclass(frozen=True)
class KeyPair:
    private_pem: str
    public_pem: str


def make_keypair() -> KeyPair:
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


def write_public_key(tmp_path: Path, keys: KeyPair) -> Path:
    path = tmp_path / "public.pem"
    path.write_text(keys.public_pem)
    path.chmod(0o600)
    return path


def mint_token(
    keys: KeyPair,
    *,
    subject: str = "alice",
    scope: str = ALL_SCOPES,
    ttl: int = 300,
) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": subject,
        "scope": scope,
        "iat": now,
        "exp": now + ttl,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, keys.private_pem, algorithm="RS256")


def clean_fss_env() -> dict[str, str]:
    """Return a copy of ``os.environ`` without any ``FSS_*`` variables."""
    return {k: v for k, v in os.environ.items() if not k.startswith("FSS_")}
