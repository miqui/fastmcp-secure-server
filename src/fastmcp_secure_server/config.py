"""Environment-only, fail-closed configuration (plan Task 4).

Design rules (ADR 0002, 0005, 0006, 0007; threat model T1, T4, T5, T16):

* HTTP mode refuses to start without exactly one verifier key source (public key *file path*
  or an ``https://`` JWKS URI) plus a non-empty issuer and audience. There is no "auth off"
  switch.
* Only the key file *path* is held here; key material is never read into settings.
* Non-loopback binds need an explicit ``allow_nonloopback`` flag and then require a cleartext
  warning from the caller (``Settings.cleartext_warning_required``).
* ``ConfigError`` messages name settings only; they never echo configured values.
* Empty / whitespace-only values count as unset.  No ``.env`` file is loaded.
* JWKS URIs are https-only; ADR 0005 mentions a dev flag for http/loopback JWKS that is
  intentionally not implemented.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlparse

from pydantic import Field, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from pydantic_settings.exceptions import SettingsError

ENV_PREFIX = "FSS_"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost")
MAX_TOKEN_TTL_CEILING = 900  # ADR 0002 / 0005: tokens live at most 15 minutes.


class ConfigError(Exception):
    """Invalid configuration. The message lists problems by setting name, never by value."""


def _env_name(field: str) -> str:
    return f"{ENV_PREFIX}{field.upper()}"


def _is_loopback(host: str) -> bool:
    return host.strip().lower() in LOOPBACK_HOSTS


def _split_list(value: Any) -> Any:
    """Comma-separated string -> stripped, non-empty items. Other types pass through."""
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple)):
        return [item.strip() if isinstance(item, str) else item for item in value]
    return value


def _reject_wildcards(items: list[str]) -> list[str]:
    if any("*" in item for item in items):
        raise ValueError("wildcards ('*') are not accepted")
    return items


class Settings(BaseSettings):
    """Validated server settings, sourced from ``FSS_*`` environment variables."""

    model_config = SettingsConfigDict(
        env_prefix=ENV_PREFIX,
        env_file=None,
        env_ignore_empty=True,
        extra="forbid",
        frozen=True,
    )

    transport: Literal["stdio", "http"] = "http"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1024, le=65535)

    jwt_public_key_file: Path | None = None
    jwt_jwks_uri: str | None = None
    jwt_issuer: str | None = None
    jwt_audience: str | None = None

    allowed_hosts: Annotated[list[str], NoDecode] = list(DEFAULT_ALLOWED_HOSTS)
    allowed_origins: Annotated[list[str], NoDecode] = []

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    max_token_ttl_seconds: int = Field(
        default=MAX_TOKEN_TTL_CEILING, ge=1, le=MAX_TOKEN_TTL_CEILING
    )
    max_body_bytes: int = Field(default=65536, ge=1)
    rate_limit_per_second: float = Field(default=5.0, gt=0)
    rate_limit_burst: int = Field(default=10, ge=1)

    allow_nonloopback: bool = False

    # -- normalisation -------------------------------------------------------------------

    @field_validator(
        "jwt_public_key_file", "jwt_jwks_uri", "jwt_issuer", "jwt_audience", mode="before"
    )
    @classmethod
    def _blank_is_unset(cls, value: Any) -> Any:
        if isinstance(value, str):
            value = value.strip()
            return value or None
        return value

    @field_validator("host", mode="before")
    @classmethod
    def _strip_host(cls, value: Any) -> Any:
        return value.strip() if isinstance(value, str) else value

    @field_validator("allowed_hosts", mode="before")
    @classmethod
    def _parse_hosts(cls, value: Any) -> Any:
        items = _split_list(value)
        return items if items else list(DEFAULT_ALLOWED_HOSTS)

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _parse_origins(cls, value: Any) -> Any:
        return _split_list(value)

    @field_validator("allowed_hosts", "allowed_origins")
    @classmethod
    def _no_wildcards(cls, value: list[str]) -> list[str]:
        return _reject_wildcards(value)

    # -- cross-field, fail-closed rules ----------------------------------------------------

    @model_validator(mode="after")
    def _fail_closed(self) -> Settings:
        if self.transport != "http":
            return self  # stdio: process trust, no network auth config needed.

        problems: list[str] = []

        has_key = self.jwt_public_key_file is not None
        has_jwks = self.jwt_jwks_uri is not None
        if has_key == has_jwks:
            problems.append(
                f"exactly one of {_env_name('jwt_public_key_file')} or "
                f"{_env_name('jwt_jwks_uri')} must be set for transport=http"
            )
        if has_key:
            path = self.jwt_public_key_file
            if path is None or not path.is_file() or not os.access(path, os.R_OK):
                problems.append(
                    f"{_env_name('jwt_public_key_file')} must point to an existing, readable file"
                )
        if has_jwks:
            parsed = urlparse(self.jwt_jwks_uri or "")
            if parsed.scheme != "https" or not parsed.netloc:
                problems.append(f"{_env_name('jwt_jwks_uri')} must be an https:// URL")

        if self.jwt_issuer is None:
            problems.append(f"{_env_name('jwt_issuer')} is required for transport=http")
        if self.jwt_audience is None:
            problems.append(f"{_env_name('jwt_audience')} is required for transport=http")

        if not _is_loopback(self.host) and not self.allow_nonloopback:
            problems.append(
                f"{_env_name('host')} must be a loopback address unless "
                f"{_env_name('allow_nonloopback')} is set (cleartext HTTP, see ADR 0002)"
            )

        if problems:
            raise ValueError("; ".join(problems))
        return self

    @property
    def cleartext_warning_required(self) -> bool:
        """True when HTTP is deliberately exposed beyond loopback (caller must log a warning)."""
        return self.transport == "http" and not _is_loopback(self.host)


def _describe(error: Any) -> str:
    """One problem line built from the error type/message only; never from the input value."""
    loc = error.get("loc") or ()
    name = _env_name(str(loc[0])) if loc else "settings"
    if error["type"] == "extra_forbidden":
        return f"{name}: unknown setting"
    if error["type"] == "value_error":
        detail = str(error.get("ctx", {}).get("error", "invalid value"))
    else:
        detail = error["msg"]
    return detail if not loc else f"{name}: {detail}"


def load_settings(**overrides: Any) -> Settings:
    """Build ``Settings`` from the environment (plus keyword overrides).

    Raises ``ConfigError`` listing every problem by setting name; values are never echoed.
    """
    try:
        return Settings(**overrides)
    except ValidationError as exc:
        problems = [_describe(err) for err in exc.errors(include_input=False)]
    except SettingsError:
        problems = ["settings: environment could not be parsed"]
    # Raised outside the except blocks so the pydantic error (which embeds inputs) is not chained.
    raise ConfigError("invalid configuration: " + "; ".join(problems))
