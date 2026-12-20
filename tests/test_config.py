"""Fail-closed configuration tests (plan Task 4; ADR 0002, 0005, 0006, 0007)."""

from pathlib import Path

import pytest

from fastmcp_secure_server.config import ConfigError, Settings, load_settings

ISSUER = "https://issuer.sentinel-iss.example"
AUDIENCE = "aud-sentinel-value"
JWKS = "https://idp.sentinel-jwks.example/.well-known/jwks.json"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Remove any FSS_* variables and run from an empty cwd (no stray .env)."""
    import os

    for name in list(os.environ):
        if name.startswith("FSS_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def key_file(tmp_path: Path) -> Path:
    path = tmp_path / "public.pem"
    path.write_text("placeholder, not key material\n")
    return path


def http_env(monkeypatch: pytest.MonkeyPatch, key_file: Path) -> None:
    monkeypatch.setenv("FSS_JWT_PUBLIC_KEY_FILE", str(key_file))
    monkeypatch.setenv("FSS_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("FSS_JWT_AUDIENCE", AUDIENCE)


# --- defaults -----------------------------------------------------------------------------


def test_defaults_stdio_needs_no_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    s = load_settings()
    assert isinstance(s, Settings)
    assert s.transport == "stdio"
    assert s.host == "127.0.0.1"
    assert s.port == 8000
    assert s.jwt_public_key_file is None
    assert s.jwt_jwks_uri is None
    assert s.allowed_hosts == ["127.0.0.1", "localhost"]
    assert s.allowed_origins == []
    assert s.log_level == "INFO"
    assert s.max_token_ttl_seconds == 900
    assert s.max_body_bytes == 65536
    assert s.rate_limit_per_second == 5.0
    assert s.rate_limit_burst == 10
    assert s.allow_nonloopback is False
    assert s.cleartext_warning_required is False


def test_stdio_works_with_no_env_at_all() -> None:
    assert load_settings(transport="stdio").transport == "stdio"


def test_http_valid_with_key_file(monkeypatch: pytest.MonkeyPatch, key_file: Path) -> None:
    http_env(monkeypatch, key_file)
    s = load_settings()
    assert s.transport == "http"
    assert s.jwt_public_key_file == key_file
    assert s.jwt_issuer == ISSUER
    assert s.jwt_audience == AUDIENCE
    assert s.cleartext_warning_required is False


def test_http_valid_with_https_jwks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FSS_JWT_JWKS_URI", JWKS)
    monkeypatch.setenv("FSS_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("FSS_JWT_AUDIENCE", AUDIENCE)
    s = load_settings()
    assert s.jwt_jwks_uri == JWKS
    assert s.jwt_public_key_file is None


def test_key_material_is_not_read_into_settings(
    monkeypatch: pytest.MonkeyPatch, key_file: Path
) -> None:
    http_env(monkeypatch, key_file)
    s = load_settings()
    assert "placeholder" not in repr(s)
    assert "placeholder" not in s.model_dump_json()


# --- HTTP auth fail-closed ----------------------------------------------------------------


def test_http_with_nothing_set_is_refused() -> None:
    with pytest.raises(ConfigError) as exc:
        load_settings()
    msg = str(exc.value)
    for name in (
        "FSS_JWT_PUBLIC_KEY_FILE",
        "FSS_JWT_JWKS_URI",
        "FSS_JWT_ISSUER",
        "FSS_JWT_AUDIENCE",
    ):
        assert name in msg


def test_http_requires_issuer(monkeypatch: pytest.MonkeyPatch, key_file: Path) -> None:
    http_env(monkeypatch, key_file)
    monkeypatch.delenv("FSS_JWT_ISSUER")
    with pytest.raises(ConfigError, match="FSS_JWT_ISSUER"):
        load_settings()


def test_http_requires_audience(monkeypatch: pytest.MonkeyPatch, key_file: Path) -> None:
    http_env(monkeypatch, key_file)
    monkeypatch.delenv("FSS_JWT_AUDIENCE")
    with pytest.raises(ConfigError, match="FSS_JWT_AUDIENCE"):
        load_settings()


@pytest.mark.parametrize("name", ["FSS_JWT_ISSUER", "FSS_JWT_AUDIENCE"])
def test_empty_string_counts_as_unset(
    monkeypatch: pytest.MonkeyPatch, key_file: Path, name: str
) -> None:
    http_env(monkeypatch, key_file)
    monkeypatch.setenv(name, "")
    with pytest.raises(ConfigError, match=name):
        load_settings()


def test_whitespace_only_counts_as_unset(monkeypatch: pytest.MonkeyPatch, key_file: Path) -> None:
    http_env(monkeypatch, key_file)
    monkeypatch.setenv("FSS_JWT_ISSUER", "   ")
    with pytest.raises(ConfigError, match="FSS_JWT_ISSUER"):
        load_settings()


def test_empty_key_file_and_jwks_count_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FSS_JWT_PUBLIC_KEY_FILE", "")
    monkeypatch.setenv("FSS_JWT_JWKS_URI", "")
    monkeypatch.setenv("FSS_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("FSS_JWT_AUDIENCE", AUDIENCE)
    with pytest.raises(ConfigError, match="FSS_JWT_PUBLIC_KEY_FILE"):
        load_settings()


def test_empty_jwks_with_valid_key_file_is_ok(
    monkeypatch: pytest.MonkeyPatch, key_file: Path
) -> None:
    # Mirrors .env.example, where FSS_JWT_JWKS_URI= is present but empty.
    http_env(monkeypatch, key_file)
    monkeypatch.setenv("FSS_JWT_JWKS_URI", "")
    assert load_settings().jwt_jwks_uri is None


def test_both_key_file_and_jwks_refused(monkeypatch: pytest.MonkeyPatch, key_file: Path) -> None:
    http_env(monkeypatch, key_file)
    monkeypatch.setenv("FSS_JWT_JWKS_URI", JWKS)
    with pytest.raises(ConfigError, match="exactly one"):
        load_settings()


def test_missing_key_file_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("FSS_JWT_PUBLIC_KEY_FILE", str(tmp_path / "nope.pem"))
    monkeypatch.setenv("FSS_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("FSS_JWT_AUDIENCE", AUDIENCE)
    with pytest.raises(ConfigError, match="FSS_JWT_PUBLIC_KEY_FILE"):
        load_settings()


def test_key_path_that_is_a_directory_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("FSS_JWT_PUBLIC_KEY_FILE", str(tmp_path))
    monkeypatch.setenv("FSS_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("FSS_JWT_AUDIENCE", AUDIENCE)
    with pytest.raises(ConfigError, match="FSS_JWT_PUBLIC_KEY_FILE"):
        load_settings()


def test_unreadable_key_file_refused(monkeypatch: pytest.MonkeyPatch, key_file: Path) -> None:
    import os

    http_env(monkeypatch, key_file)
    key_file.chmod(0o000)
    try:
        if os.access(key_file, os.R_OK):
            pytest.skip("running with privileges that ignore file modes")
        with pytest.raises(ConfigError, match="FSS_JWT_PUBLIC_KEY_FILE"):
            load_settings()
    finally:
        key_file.chmod(0o600)


@pytest.mark.parametrize(
    "uri",
    [
        "http://idp.example/jwks.json",
        "ftp://idp.example/jwks.json",
        "file:///etc/jwks.json",
        "idp.example/jwks.json",
        "https://",
    ],
)
def test_jwks_must_be_https(monkeypatch: pytest.MonkeyPatch, uri: str) -> None:
    monkeypatch.setenv("FSS_JWT_JWKS_URI", uri)
    monkeypatch.setenv("FSS_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("FSS_JWT_AUDIENCE", AUDIENCE)
    with pytest.raises(ConfigError, match="https"):
        load_settings()


def test_stdio_ignores_missing_auth_but_still_validates_other_fields() -> None:
    with pytest.raises(ConfigError, match="FSS_PORT"):
        load_settings(transport="stdio", port=80)


# --- loopback -----------------------------------------------------------------------------


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "localhost"])
def test_loopback_hosts_accepted(
    monkeypatch: pytest.MonkeyPatch, key_file: Path, host: str
) -> None:
    http_env(monkeypatch, key_file)
    monkeypatch.setenv("FSS_HOST", host)
    s = load_settings()
    assert s.host == host
    assert s.cleartext_warning_required is False


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "example.com", "::"])  # noqa: S104
def test_nonloopback_refused_without_flag(
    monkeypatch: pytest.MonkeyPatch, key_file: Path, host: str
) -> None:
    http_env(monkeypatch, key_file)
    monkeypatch.setenv("FSS_HOST", host)
    with pytest.raises(ConfigError, match="FSS_ALLOW_NONLOOPBACK"):
        load_settings()


def test_nonloopback_accepted_with_flag_and_warns(
    monkeypatch: pytest.MonkeyPatch, key_file: Path
) -> None:
    http_env(monkeypatch, key_file)
    monkeypatch.setenv("FSS_HOST", "0.0.0.0")  # noqa: S104
    monkeypatch.setenv("FSS_ALLOW_NONLOOPBACK", "true")
    s = load_settings()
    assert s.host == "0.0.0.0"  # noqa: S104
    assert s.allow_nonloopback is True
    assert s.cleartext_warning_required is True


def test_flag_with_loopback_host_needs_no_warning(
    monkeypatch: pytest.MonkeyPatch, key_file: Path
) -> None:
    http_env(monkeypatch, key_file)
    monkeypatch.setenv("FSS_ALLOW_NONLOOPBACK", "true")
    assert load_settings().cleartext_warning_required is False


# --- numeric bounds -----------------------------------------------------------------------


@pytest.mark.parametrize("ttl", ["901", "3600", "0", "-1"])
def test_ttl_out_of_range_refused(monkeypatch: pytest.MonkeyPatch, ttl: str) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_MAX_TOKEN_TTL_SECONDS", ttl)
    with pytest.raises(ConfigError, match="FSS_MAX_TOKEN_TTL_SECONDS"):
        load_settings()


@pytest.mark.parametrize("ttl", ["1", "900"])
def test_ttl_bounds_accepted(monkeypatch: pytest.MonkeyPatch, ttl: str) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_MAX_TOKEN_TTL_SECONDS", ttl)
    assert load_settings().max_token_ttl_seconds == int(ttl)


@pytest.mark.parametrize("port", ["0", "80", "1023", "65536", "abc"])
def test_port_out_of_range_refused(monkeypatch: pytest.MonkeyPatch, port: str) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_PORT", port)
    with pytest.raises(ConfigError, match="FSS_PORT"):
        load_settings()


@pytest.mark.parametrize("port", ["1024", "65535"])
def test_port_bounds_accepted(monkeypatch: pytest.MonkeyPatch, port: str) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_PORT", port)
    assert load_settings().port == int(port)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("FSS_MAX_BODY_BYTES", "0"),
        ("FSS_RATE_LIMIT_PER_SECOND", "0"),
        ("FSS_RATE_LIMIT_PER_SECOND", "-1"),
        ("FSS_RATE_LIMIT_BURST", "0"),
    ],
)
def test_non_positive_limits_refused(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError, match=name):
        load_settings()


def test_invalid_transport_and_log_level_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "websocket")
    with pytest.raises(ConfigError, match="FSS_TRANSPORT"):
        load_settings()
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_LOG_LEVEL", "TRACE")
    with pytest.raises(ConfigError, match="FSS_LOG_LEVEL"):
        load_settings()


@pytest.mark.parametrize("level", ["DEBUG", "INFO", "WARNING", "ERROR"])
def test_log_levels_accepted(monkeypatch: pytest.MonkeyPatch, level: str) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_LOG_LEVEL", level)
    assert load_settings().log_level == level


# --- allow-lists --------------------------------------------------------------------------


def test_allowed_hosts_and_origins_comma_separated_and_stripped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_ALLOWED_HOSTS", " 127.0.0.1 , localhost,proxy.internal ,, ")
    monkeypatch.setenv("FSS_ALLOWED_ORIGINS", "https://a.example, https://b.example")
    s = load_settings()
    assert s.allowed_hosts == ["127.0.0.1", "localhost", "proxy.internal"]
    assert s.allowed_origins == ["https://a.example", "https://b.example"]


def test_empty_allowed_origins_is_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_ALLOWED_ORIGINS", "")
    assert load_settings().allowed_origins == []


def test_empty_allowed_hosts_falls_back_to_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_ALLOWED_HOSTS", "")
    assert load_settings().allowed_hosts == ["127.0.0.1", "localhost"]


@pytest.mark.parametrize("value", ["*", "https://*.example.com", "good.example, *"])
def test_wildcard_origin_refused(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_ALLOWED_ORIGINS", value)
    with pytest.raises(ConfigError, match="FSS_ALLOWED_ORIGINS"):
        load_settings()


@pytest.mark.parametrize("value", ["*", "*.example.com"])
def test_wildcard_host_refused(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "stdio")
    monkeypatch.setenv("FSS_ALLOWED_HOSTS", value)
    with pytest.raises(ConfigError, match="FSS_ALLOWED_HOSTS"):
        load_settings()


# --- overrides, error hygiene -------------------------------------------------------------


def test_overrides_take_precedence_over_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FSS_TRANSPORT", "http")
    s = load_settings(transport="stdio")
    assert s.transport == "stdio"


def test_unknown_override_refused() -> None:
    with pytest.raises(ConfigError):
        load_settings(transport="stdio", auth_disabled=True)


def test_config_error_is_plain_exception_not_pydantic() -> None:
    assert issubclass(ConfigError, Exception)
    with pytest.raises(ConfigError) as exc:
        load_settings()
    assert exc.value.__cause__ is None
    assert type(exc.value).__module__ == "fastmcp_secure_server.config"


def test_error_messages_never_echo_values(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    secret_path = tmp_path / "sentinel-path-xyz" / "missing.pem"
    monkeypatch.setenv("FSS_JWT_PUBLIC_KEY_FILE", str(secret_path))
    monkeypatch.setenv("FSS_JWT_JWKS_URI", "http://sentinel-jwks-host.example/k")
    monkeypatch.setenv("FSS_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("FSS_JWT_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("FSS_HOST", "sentinel-host.example")
    monkeypatch.setenv("FSS_MAX_TOKEN_TTL_SECONDS", "999999")
    monkeypatch.setenv("FSS_ALLOWED_ORIGINS", "https://sentinel-origin.example/*")
    monkeypatch.setenv("FSS_LOG_LEVEL", "sentinel-level")
    with pytest.raises(ConfigError) as exc:
        load_settings()
    msg = str(exc.value) + repr(exc.value)
    for leaked in (
        "sentinel-path-xyz",
        str(tmp_path),
        "sentinel-jwks-host",
        "sentinel-iss",
        ISSUER,
        AUDIENCE,
        "sentinel-host",
        "999999",
        "sentinel-origin",
        "sentinel-level",
    ):
        assert leaked not in msg
    # Field names are allowed and expected (field-level problems only here; the cross-field
    # rules run once every field is individually valid, see the next test).
    assert "FSS_ALLOWED_ORIGINS" in msg
    assert "FSS_MAX_TOKEN_TTL_SECONDS" in msg


def test_cross_field_error_messages_never_echo_values(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret_path = tmp_path / "sentinel-path-xyz" / "missing.pem"
    monkeypatch.setenv("FSS_JWT_PUBLIC_KEY_FILE", str(secret_path))
    monkeypatch.setenv("FSS_JWT_JWKS_URI", "http://sentinel-jwks-host.example/k")
    monkeypatch.setenv("FSS_JWT_ISSUER", ISSUER)
    monkeypatch.setenv("FSS_JWT_AUDIENCE", AUDIENCE)
    monkeypatch.setenv("FSS_HOST", "sentinel-host.example")
    with pytest.raises(ConfigError) as exc:
        load_settings()
    msg = str(exc.value) + repr(exc.value)
    for leaked in (
        "sentinel-path-xyz",
        str(tmp_path),
        "sentinel-jwks-host",
        "sentinel-iss",
        ISSUER,
        AUDIENCE,
        "sentinel-host",
    ):
        assert leaked not in msg
    assert "FSS_JWT_PUBLIC_KEY_FILE" in msg
    assert "FSS_JWT_JWKS_URI" in msg
    assert "FSS_HOST" in msg


def test_error_reports_all_field_problems_at_once() -> None:
    with pytest.raises(ConfigError) as exc:
        load_settings(transport="stdio", port=80, max_token_ttl_seconds=5000)
    msg = str(exc.value)
    assert "FSS_PORT" in msg
    assert "FSS_MAX_TOKEN_TTL_SECONDS" in msg
