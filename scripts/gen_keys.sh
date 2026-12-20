#!/usr/bin/env bash
# Generate a local development RSA-3072 keypair in ./.keys (git-ignored).
# Prints only file paths, never key contents. Refuses to overwrite unless --force.
set -euo pipefail

force=0
for arg in "$@"; do
  case "$arg" in
    --force) force=1 ;;
    -h | --help)
      echo "usage: scripts/gen_keys.sh [--force]"
      exit 0
      ;;
    *)
      echo "unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

command -v openssl >/dev/null 2>&1 || {
  echo "openssl not found" >&2
  exit 1
}

keys_dir=".keys"
private_key="$keys_dir/private.pem"
public_key="$keys_dir/public.pem"

if [[ $force -eq 0 && (-e "$private_key" || -e "$public_key") ]]; then
  echo "refusing to overwrite existing keys in $keys_dir (use --force)" >&2
  exit 1
fi

umask 077
mkdir -p "$keys_dir"
chmod 700 "$keys_dir"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$private_key" 2>/dev/null
chmod 600 "$private_key"
openssl pkey -in "$private_key" -pubout -out "$public_key"
chmod 644 "$public_key"

echo "private key: $private_key"
echo "public key:  $public_key"
