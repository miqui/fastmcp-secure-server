#!/usr/bin/env bash
# Run the server from the working tree with uv (no Docker).
#
#   scripts/run-local.sh http  [extra server args...]   # loopback bind, needs .keys/public.pem
#   scripts/run-local.sh stdio [extra server args...]
#
# Defaults come from .env.example (FSS_* lines only, parsed as plain KEY=VALUE text, never
# sourced). Variables already set in your environment win. No .env file is read and no secrets
# are loaded; only the PUBLIC key file path is configured.
set -euo pipefail

usage() {
  echo "usage: scripts/run-local.sh {http|stdio} [server args...]" >&2
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

command -v uv >/dev/null 2>&1 || {
  echo "uv not found (https://docs.astral.sh/uv/)" >&2
  exit 1
}

if [[ $# -lt 1 ]]; then
  usage
  exit 2
fi
mode="$1"
shift

case "$mode" in
  http | stdio) ;;
  -h | --help | help)
    usage
    exit 0
    ;;
  *)
    echo "unknown mode: $mode" >&2
    usage
    exit 2
    ;;
esac

defaults_file=".env.example"
if [[ -f "$defaults_file" ]]; then
  # A JWKS URI (environment first, else the defaults file) replaces the public-key-file
  # default: exporting both would make the server reject the config (exactly one key source).
  jwks_configured=0
  if [[ -n "${FSS_JWT_JWKS_URI:-}" ]]; then
    jwks_configured=1
  elif grep -Eq '^FSS_JWT_JWKS_URI=.' "$defaults_file"; then
    jwks_configured=1
  fi
  while IFS='=' read -r key value; do
    [[ "$key" =~ ^FSS_[A-Z_]+$ ]] || continue
    [[ -n "$value" ]] || continue
    if [[ "$key" == "FSS_JWT_PUBLIC_KEY_FILE" && "$jwks_configured" == 1 ]]; then
      continue
    fi
    if [[ -z "${!key:-}" ]]; then
      export "$key=$value"
    fi
  done <"$defaults_file"
fi

if [[ "$mode" == "http" ]]; then
  key_file="${FSS_JWT_PUBLIC_KEY_FILE:-.keys/public.pem}"
  if [[ -z "${FSS_JWT_JWKS_URI:-}" && ! -f "$key_file" ]]; then
    echo "public key not found: $key_file" >&2
    echo "Generate a dev keypair first: scripts/gen_keys.sh (creates .keys/public.pem)." >&2
    exit 1
  fi
  # Loopback bind by default (FSS_HOST=127.0.0.1 from .env.example); no --allow-nonloopback.
  exec uv run fastmcp-secure-server --transport http "$@"
fi

exec uv run fastmcp-secure-server --transport stdio "$@"
