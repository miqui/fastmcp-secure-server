# syntax=docker/dockerfile:1
#
# Hardened image for fastmcp-secure-server (ADR 0007, threat model T14/T15).
#
# Base image: python:3.12-slim pinned by digest (multi-arch index digest), shared by the builder
# and runtime stages. Keep the reference literal: Dependabot skips images set through an ARG.
#   To refresh by hand, put the digest printed by this command in the FROM line below, rebuild
#   and run scripts/container_checks.py:
#     docker buildx imagetools inspect python:3.12-slim --format '{{.Manifest.Digest}}'
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS python-base

# uv 0.14.0 (multi-arch index digest, resolved 2026-12-20 with
#   docker buildx imagetools inspect ghcr.io/astral-sh/uv:0.14.0). Only used in the builder stage.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

# ---------------------------------------------------------------------------------------------
# Builder: resolve the venv strictly from uv.lock (no dev dependencies).
# ---------------------------------------------------------------------------------------------
FROM python-base AS builder

COPY --from=uv /uv /usr/local/bin/uv

ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PYTHON_DOWNLOADS=0 \
    UV_PROJECT_ENVIRONMENT=/app/.venv

WORKDIR /app

# Layer 1: third-party dependencies only (cached until pyproject.toml / uv.lock change).
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    uv sync --frozen --no-dev --no-install-project

# Layer 2: the project itself, installed non-editable so the runtime needs no source tree.
COPY pyproject.toml uv.lock ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

# ---------------------------------------------------------------------------------------------
# Runtime: venv only, non-root, no shell login, nothing writable at runtime except /tmp (tmpfs).
# ---------------------------------------------------------------------------------------------
FROM python-base AS runtime

LABEL org.opencontainers.image.title="fastmcp-secure-server" \
      org.opencontainers.image.description="Secure FastMCP server (stdio + HTTP) with bearer-JWT auth" \
      org.opencontainers.image.source="https://github.com/miqui/fastmcp-secure-server"

RUN groupadd --system --gid 10001 fss \
    && useradd --system --uid 10001 --gid 10001 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin fss

# Root-owned and therefore read-only for the service user.
COPY --from=builder /app/.venv /app/.venv

WORKDIR /app

# FSS_HOST=0.0.0.0 is the bind address INSIDE the container (required for port publishing).
# Exposure is limited by the host publish address (127.0.0.1:8000:8000 in compose.yaml and
# scripts/run-docker.sh); the CMD passes --allow-nonloopback explicitly and the server logs a
# cleartext warning at startup (ADR 0002). Never publish on 0.0.0.0 without a TLS proxy.
# Only the PUBLIC verifier key is read, from a read-only bind mount at runtime; no secrets here.
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    FSS_TRANSPORT=http \
    FSS_HOST=0.0.0.0 \
    FSS_PORT=8000 \
    FSS_JWT_PUBLIC_KEY_FILE=/run/keys/public.pem

USER 10001:10001

EXPOSE 8000

# Stdlib-only probe (no curl/wget in the image). 127.0.0.1 is always an allowed Host.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('FSS_PORT', '8000') + '/health', timeout=3).status == 200 else 1)"]

ENTRYPOINT ["fastmcp-secure-server"]
CMD ["--allow-nonloopback"]
