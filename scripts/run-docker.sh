#!/usr/bin/env bash
# Build and run the hardened container (same flags as compose.yaml; ADR 0002, ADR 0007).
#
#   scripts/run-docker.sh build
#   scripts/run-docker.sh http  [extra server args...]   # foreground; host loopback publish only
#   scripts/run-docker.sh stdio [extra server args...]   # docker run -i, no network
#
# Environment (all optional):
#   FSS_IMAGE          image tag            (default fastmcp-secure-server:local)
#   FSS_PORT           host loopback port   (default 8000)
#   FSS_KEY_FILE       PUBLIC key file      (default ./.keys/public.pem)
#   FSS_JWT_ISSUER     expected issuer      (default http://127.0.0.1/issuer)
#   FSS_JWT_AUDIENCE   expected audience    (default fastmcp-secure-server)
#
# Never prints key contents. Only the PUBLIC key is ever mounted, read-only.
set -euo pipefail

usage() {
  echo "usage: scripts/run-docker.sh {build|http|stdio} [server args...]" >&2
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
image="${FSS_IMAGE:-fastmcp-secure-server:local}"

command -v docker >/dev/null 2>&1 || {
  echo "docker not found" >&2
  exit 1
}

if [[ $# -lt 1 ]]; then
  usage
  exit 2
fi
cmd="$1"
shift

# Hardening shared by http and stdio (mirrors compose.yaml).
hardening=(
  --rm
  --read-only
  --tmpfs "/tmp:noexec,nosuid,size=16m"
  --cap-drop ALL
  --security-opt no-new-privileges:true
  --pids-limit 128
  --memory 256m
  --cpus 1.0
  --user 10001:10001
)

case "$cmd" in
  build)
    exec docker build -t "$image" "$repo_root" "$@"
    ;;

  http)
    port="${FSS_PORT:-8000}"
    if [[ ! "$port" =~ ^[0-9]+$ ]] || ((port < 1024 || port > 65535)); then
      echo "FSS_PORT must be a number between 1024 and 65535" >&2
      exit 2
    fi

    key_file="${FSS_KEY_FILE:-$repo_root/.keys/public.pem}"
    if [[ ! -f "$key_file" || ! -r "$key_file" ]]; then
      echo "public key not found or unreadable: $key_file" >&2
      echo "Generate a dev keypair first: scripts/gen_keys.sh (creates .keys/public.pem)," >&2
      echo "or point FSS_KEY_FILE at an existing PUBLIC key file." >&2
      exit 1
    fi
    key_dir="$(cd "$(dirname "$key_file")" && pwd)"
    key_abs="$key_dir/$(basename "$key_file")"

    # The container binds 0.0.0.0 internally; exposure is limited to host loopback here.
    # --allow-nonloopback is passed explicitly because extra args replace the image CMD.
    exec docker run "${hardening[@]}" \
      -p "127.0.0.1:${port}:8000" \
      -v "${key_abs}:/run/keys/public.pem:ro" \
      -e "FSS_JWT_ISSUER=${FSS_JWT_ISSUER:-http://127.0.0.1/issuer}" \
      -e "FSS_JWT_AUDIENCE=${FSS_JWT_AUDIENCE:-fastmcp-secure-server}" \
      "$image" --allow-nonloopback "$@"
    ;;

  stdio)
    # No ports, no network, no key mount: stdio is process-trust (ADR 0001, threat model T13).
    exec docker run -i "${hardening[@]}" \
      --network none \
      "$image" --transport stdio "$@"
    ;;

  -h | --help | help)
    usage
    exit 0
    ;;

  *)
    echo "unknown subcommand: $cmd" >&2
    usage
    exit 2
    ;;
esac
