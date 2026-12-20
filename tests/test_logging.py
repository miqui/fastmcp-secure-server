"""Tests for redacted, stderr-only JSON logging (plan Task 7; threat model T11-T13; ADR 0005 §5).

Secret-shaped fixtures (JWTs, PEM blocks) are assembled at runtime so no credential-looking
literal sits in the repo (secret scanners run before any push).
"""

from __future__ import annotations

import base64
import io
import json
import logging
import sys
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from fastmcp_secure_server.auth import build_token_verifier
from fastmcp_secure_server.logging_setup import configure_logging, redact_text

pytestmark = pytest.mark.usefixtures("isolated_logging")

JWT_LOGGER = "fastmcp.server.auth.providers.jwt"


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def fake_jwt() -> str:
    """A JWT-shaped string (valid base64url segments, junk signature)."""
    return ".".join([_b64({"alg": "RS256", "typ": "JWT"}), _b64({"sub": "alice"}), "c2lnLXZhbHVl"])


def fake_pem() -> str:
    begin = "-----BEGIN " + "PRIVATE KEY-----"
    end = "-----END " + "PRIVATE KEY-----"
    return f"{begin}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\nabcdef0123456789\n{end}"


def lines(buf: io.StringIO) -> list[dict]:
    return [json.loads(ln) for ln in buf.getvalue().splitlines() if ln.strip()]


# --- format / destination ----------------------------------------------------------------------


def test_json_line_has_core_fields_and_extras() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    logging.getLogger("demo.thing").info("hello %s", "world", extra={"request_id": 7, "ok": True})
    (rec,) = lines(buf)
    assert rec["msg"] == "hello world"
    assert rec["level"] == "INFO"
    assert rec["logger"] == "demo.thing"
    assert rec["request_id"] == 7
    assert rec["ok"] is True
    assert isinstance(rec["ts"], str)
    assert rec["ts"].endswith("Z")


def test_extra_cannot_overwrite_core_fields() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    logging.getLogger("demo").info("real", extra={"level": "FAKE", "ts": "FAKE", "logger": "FAKE"})
    (rec,) = lines(buf)
    assert rec["level"] == "INFO"
    assert rec["ts"] != "FAKE"
    assert rec["logger"] == "demo"


def test_default_stream_is_stderr_never_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("INFO")
    logging.getLogger("demo").info("on stderr")
    logging.getLogger("fastmcp.server.foo").warning("library line")
    logging.getLogger("uvicorn.error").info("uvicorn line")
    out, err = capsys.readouterr()
    assert out == ""
    msgs = [json.loads(ln)["msg"] for ln in err.splitlines()]
    assert msgs == ["on stderr", "library line", "uvicorn line"]


def test_refuses_stdout_as_destination(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(ValueError, match="stdout"):
        configure_logging("INFO", stream=sys.stdout)
    with pytest.raises(ValueError, match="stdout"):
        configure_logging("INFO", stream=sys.__stdout__)


def test_newlines_in_messages_cannot_forge_log_lines() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    logging.getLogger("demo").info('a\n{"msg": "forged", "level": "ERROR"}')
    recs = lines(buf)
    assert len(recs) == 1
    assert recs[0]["msg"].startswith("a\n")


def test_overlong_messages_are_truncated() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    logging.getLogger("demo").info("x" * 100_000)
    (rec,) = lines(buf)
    assert len(rec["msg"]) < 5000
    assert rec["msg"].endswith("[truncated]")


def test_level_filtering_and_validation() -> None:
    buf = io.StringIO()
    configure_logging("warning", stream=buf)
    log = logging.getLogger("demo")
    log.info("quiet")
    log.warning("loud")
    assert [r["msg"] for r in lines(buf)] == ["loud"]
    with pytest.raises(ValueError, match="level"):
        configure_logging("CHATTY", stream=buf)


# --- idempotency / library loggers -------------------------------------------------------------


def test_configure_twice_does_not_duplicate_lines_or_handlers() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    configure_logging("INFO", stream=buf)
    logging.getLogger("demo").info("once")
    logging.getLogger("fastmcp.x").info("once-lib")
    assert [r["msg"] for r in lines(buf)] == ["once", "once-lib"]
    ours = [h for h in logging.getLogger().handlers if getattr(h, "_fmss_handler", False)]
    assert len(ours) == 1


def test_reconfigure_switches_destination_without_duplicates() -> None:
    first, second = io.StringIO(), io.StringIO()
    configure_logging("INFO", stream=first)
    configure_logging("INFO", stream=second)
    logging.getLogger("demo").info("x")
    assert first.getvalue() == ""
    assert len(lines(second)) == 1


@pytest.mark.parametrize(
    "name",
    [
        "fastmcp",
        "fastmcp.server.auth.providers.jwt",
        "FastMCP.thing",
        "mcp.server",
        "uvicorn.error",
    ],
)
def test_library_loggers_emit_exactly_one_json_line(name: str) -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    logging.getLogger(name).warning("library says hi")
    recs = lines(buf)
    assert [r["msg"] for r in recs] == ["library says hi"]
    assert recs[0]["logger"] == name


def test_fastmcp_rich_handler_is_replaced_and_propagates() -> None:
    configure_logging("INFO", stream=io.StringIO())
    fm = logging.getLogger("fastmcp")
    assert fm.propagate is True
    assert not any("Rich" in type(h).__name__ for h in fm.handlers)
    assert fm.handlers == []


def test_uvicorn_access_logs_are_routed_too() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    logging.getLogger("uvicorn.access").info("GET /mcp 200")
    assert [r["msg"] for r in lines(buf)] == ["GET /mcp 200"]


# --- redaction ---------------------------------------------------------------------------------

SECRET = "s3cr3tvalue99"  # noqa: S105 - test fixture, not a credential


@pytest.mark.parametrize(
    "text",
    [
        f"headers={{'authorization': 'Bearer {SECRET}'}}",
        f"Authorization: Bearer {SECRET}",
        f'"Authorization": "Bearer {SECRET}"',
        f"AUTHORIZATION: Basic {SECRET}",
        f"authorization={SECRET}",
        f"Proxy-Authorization: Basic {SECRET}",
        f"got bearer {SECRET} in request",
        f"BEARER {SECRET}",
        f"password={SECRET}",
        f"PASSWORD: {SECRET}",
        f"secret={SECRET}",
        f'{{"client_secret": "{SECRET}"}}',
        f"token={SECRET}",
        f'access_token: "{SECRET}"',
        f"api_key={SECRET}",
        f"API-KEY: {SECRET}",
        f"ApiKey={SECRET}",
        f"password='{SECRET}'",
    ],
)
def test_redact_text_scrubs_credentials(text: str) -> None:
    out = redact_text(text)
    assert SECRET not in out
    assert "[REDACTED]" in out


def test_redact_text_scrubs_jwt_shaped_strings() -> None:
    tok = fake_jwt()
    out = redact_text(f"saw {tok} in request")
    assert tok not in out
    assert "eyJ" not in out
    assert "[REDACTED]" in out


def test_redact_text_scrubs_unsigned_jwt_with_empty_signature() -> None:
    tok = fake_jwt().rsplit(".", 1)[0] + "."
    assert "eyJ" not in redact_text(f"x {tok} y")


def test_redact_text_scrubs_pem_private_key_blocks() -> None:
    pem = fake_pem()
    out = redact_text(f"loaded key:\n{pem}\nok")
    assert "MIIEvQIBADANBg" not in out
    assert "abcdef0123456789" not in out
    assert "PRIVATE KEY" not in out
    assert out.startswith("loaded key:")
    assert out.endswith("ok")


def test_redact_text_scrubs_truncated_pem_block_to_end() -> None:
    begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    out = redact_text(f"x {begin}\nMIIEowIBAAKCAQEA9999 and more")
    assert "MIIEowIBAAKCAQEA9999" not in out


@pytest.mark.parametrize(
    "text",
    [
        "Bearer token rejected for client alice: issuer mismatch",
        "Bearer token rejected: missing exp (sub=alice jti=abc)",
        "Token validation failed: JWT signature/format invalid",
        "token not yet valid (nbf)",
        "plain message with no secrets",
        "Request tools/call completed",
    ],
)
def test_redact_text_leaves_ordinary_messages_alone(text: str) -> None:
    assert redact_text(text) == text


def test_redact_text_is_idempotent() -> None:
    once = redact_text(f"Authorization: Bearer {SECRET} password=hunter2")
    assert redact_text(once) == once


@pytest.mark.parametrize(
    "build",
    [
        lambda s: f"Authorization: Bearer {s}",
        lambda s: f"password={s}",
        lambda s: f"jwt {s}",
    ],
)
def test_logged_secrets_never_reach_output(build) -> None:
    buf = io.StringIO()
    configure_logging("DEBUG", stream=buf)
    value = fake_jwt()
    logging.getLogger("demo").info(build(value))
    logging.getLogger("demo").info("%s", build(value))
    logging.getLogger("demo").info("arg", extra={"detail": build(value)})
    out = buf.getvalue()
    assert value not in out
    assert "eyJ" not in out
    assert "Bearer" not in out or "Bearer [REDACTED]" in out
    assert len(lines(buf)) == 3


def test_jwt_and_bearer_in_message_args_never_appear() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    tok = fake_jwt()
    logging.getLogger("demo").warning("bad request %s / %r", f"Bearer {tok}", tok)
    out = buf.getvalue()
    assert tok not in out
    assert "eyJ" not in out
    assert "Bearer eyJ" not in out


def test_extra_fields_with_sensitive_keys_or_values_are_redacted() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    logging.getLogger("demo").info(
        "x",
        extra={
            "token": SECRET,
            "client_secret": SECRET,
            "nested": {"password": SECRET, "ok": "fine"},
            "items": ["Bearer " + SECRET, 3],
            "note": f"jwt={fake_jwt()}",
            "obj": object(),
        },
    )
    out = buf.getvalue()
    assert SECRET not in out
    assert "eyJ" not in out
    (rec,) = lines(buf)
    assert rec["token"] == "[REDACTED]"  # noqa: S105 - asserting the redaction marker
    assert rec["nested"]["ok"] == "fine"
    assert rec["items"][1] == 3
    assert "object object" in rec["obj"]


def test_exception_tracebacks_are_redacted() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    try:
        raise RuntimeError(f"boom password={SECRET} Bearer {fake_jwt()}")
    except RuntimeError:
        logging.getLogger("demo").exception("failed")
    (rec,) = lines(buf)
    assert "RuntimeError" in rec["exc"]
    assert SECRET not in buf.getvalue()
    assert "eyJ" not in buf.getvalue()


def test_library_traceback_logs_are_json_and_redacted() -> None:
    """The fastmcp logger used to carry a Rich traceback handler; it must now be JSON."""
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    try:
        raise ValueError(f"api_key={SECRET}")
    except ValueError:
        logging.getLogger("fastmcp.server.server").exception("Error calling tool")
    (rec,) = lines(buf)
    assert rec["msg"] == "Error calling tool"
    assert SECRET not in buf.getvalue()


# --- JWT verifier iss/aud echo (spike §5, ADR 0005 §5) -----------------------------------------


def test_jwt_logger_issuer_mismatch_does_not_echo_untrusted_value() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    evil = "https://evil.example/" + "A" * 500 + "\nINJECT"
    logging.getLogger(JWT_LOGGER).warning(
        "Bearer token rejected for client %s: issuer mismatch (got %r, expected %r)",
        "alice",
        evil,
        "https://issuer.test",
    )
    out = buf.getvalue()
    (rec,) = lines(buf)
    assert "evil.example" not in out
    assert "AAAA" not in out
    assert "INJECT" not in out
    assert "issuer mismatch" in rec["msg"]
    assert "https://issuer.test" in rec["msg"]  # our own configured value is fine
    assert len(out) < 600


def test_jwt_logger_audience_mismatch_list_value_not_echoed() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    logging.getLogger(JWT_LOGGER).warning(
        "Bearer token rejected for client %s: audience mismatch (got %r, expected %r)",
        "alice",
        ["https://other-api.example", "attacker-aud"],
        "fastmcp-secure-server",
    )
    out = buf.getvalue()
    assert "other-api" not in out
    assert "attacker-aud" not in out
    assert "audience mismatch" in out
    assert "fastmcp-secure-server" in out


def test_non_jwt_loggers_keep_got_expected_text() -> None:
    buf = io.StringIO()
    configure_logging("INFO", stream=buf)
    logging.getLogger("demo").warning("mismatch (got %r, expected %r)", "a", "b")
    assert "got 'a', expected 'b'" in lines(buf)[0]["msg"]


def _keypair() -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    pub = (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    return priv, pub


async def test_real_verifier_rejection_does_not_leak_token_or_raw_iss_aud() -> None:
    buf = io.StringIO()
    configure_logging("DEBUG", stream=buf)
    priv, pub = _keypair()
    verifier = build_token_verifier(
        public_key_pem=pub, jwks_uri=None, issuer="https://good.example", audience="our-aud"
    )
    now = int(time.time())
    base = {"sub": "alice", "iat": now, "exp": now + 300, "aud": "our-aud"}

    wrong_iss = jwt.encode({**base, "iss": "https://leaky-issuer.example"}, priv, algorithm="RS256")
    wrong_aud = jwt.encode(
        {**base, "iss": "https://good.example", "aud": "leaky-audience"}, priv, algorithm="RS256"
    )
    for tok in (wrong_iss, wrong_aud):
        assert await verifier.verify_token(tok) is None

    out = buf.getvalue()
    assert out, "the library should have logged a rejection"
    assert "leaky-issuer" not in out
    assert "leaky-audience" not in out
    assert wrong_iss not in out
    assert wrong_aud not in out
    assert "eyJ" not in out
