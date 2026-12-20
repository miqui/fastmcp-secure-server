#!/usr/bin/env python3
"""Mint a development RS256 bearer token. Prints ONLY the token to stdout.

Usage: uv run scripts/mint_token.py [--scopes notes:read,notes:write] [--ttl 900]

The negative-testing flags (--expired, --wrong-audience, --no-exp) produce tokens that the
server must reject. Warnings go to stderr.
"""

from __future__ import annotations

import argparse
import sys
import time
import uuid
from pathlib import Path

import jwt

MAX_TTL_SECONDS = 900


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--private-key", default=".keys/private.pem", type=Path)
    p.add_argument("--sub", default="dev-user")
    p.add_argument("--scopes", default="server:read", help="comma-separated list")
    p.add_argument("--ttl", type=int, default=MAX_TTL_SECONDS, help="lifetime in seconds")
    p.add_argument("--allow-long-ttl", action="store_true", help=f"allow --ttl > {MAX_TTL_SECONDS}")
    p.add_argument("--issuer", default="http://127.0.0.1/issuer")
    p.add_argument("--audience", default="fastmcp-secure-server")
    p.add_argument("--expired", action="store_true", help="mint an already-expired token")
    p.add_argument("--wrong-audience", action="store_true", help="set aud=other-service")
    p.add_argument("--no-exp", action="store_true", help="omit exp (negative testing)")
    return p.parse_args(argv)


def build_claims(args: argparse.Namespace, now: int) -> dict[str, object]:
    scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
    claims: dict[str, object] = {
        "iss": args.issuer,
        "aud": "other-service" if args.wrong_audience else args.audience,
        "sub": args.sub,
        "iat": now,
        "exp": now + args.ttl,
        "jti": uuid.uuid4().hex,
        "scope": " ".join(scopes),
    }
    if args.expired:
        claims["iat"] = now - args.ttl - 60
        claims["exp"] = now - 60
    if args.no_exp:
        del claims["exp"]
    return claims


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.ttl <= 0:
        print("error: --ttl must be positive", file=sys.stderr)
        return 2
    if args.ttl > MAX_TTL_SECONDS and not args.allow_long_ttl:
        print(
            f"error: --ttl {args.ttl} exceeds the {MAX_TTL_SECONDS}s maximum "
            "(pass --allow-long-ttl to override)",
            file=sys.stderr,
        )
        return 2
    if args.ttl > MAX_TTL_SECONDS:
        print("warning: long TTL; the server will reject it unless configured", file=sys.stderr)
    for flag, on in (
        ("--expired", args.expired),
        ("--wrong-audience", args.wrong_audience),
        ("--no-exp", args.no_exp),
    ):
        if on:
            print(f"warning: {flag} mints a token the server should reject", file=sys.stderr)

    try:
        private_pem = args.private_key.read_text()
    except OSError as exc:
        print(f"error: cannot read private key {args.private_key}: {exc.strerror}", file=sys.stderr)
        return 1

    token = jwt.encode(build_claims(args, int(time.time())), private_pem, algorithm="RS256")
    print(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
