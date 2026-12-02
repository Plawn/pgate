#!/usr/bin/env bash
# Generates the development TLS material of the *target* PostgreSQL:
# a private CA and a server certificate, into dev/certs/ (git-ignored).
# Idempotent: existing files are kept unless --force is given.
set -euo pipefail

dir="$(cd "$(dirname "$0")" && pwd)/certs"
if [[ "${1:-}" == "--force" ]]; then rm -rf "$dir"; fi
mkdir -p "$dir"
if [[ -f "$dir/target.crt" ]]; then
  echo "dev certs already present in $dir (use --force to regenerate)"
  exit 0
fi

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$dir/target-ca.key" -out "$dir/target-ca.crt" -days 3650 \
  -subj "/CN=pgate dev target CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$dir/target.key" -out "$dir/target.csr" \
  -subj "/CN=postgres-target" 2>/dev/null

openssl x509 -req -in "$dir/target.csr" -days 825 \
  -CA "$dir/target-ca.crt" -CAkey "$dir/target-ca.key" -CAcreateserial \
  -out "$dir/target.crt" \
  -extfile <(printf '%s\n' \
    "subjectAltName=DNS:localhost,DNS:postgres-target,IP:127.0.0.1" \
    "basicConstraints=CA:FALSE" \
    "keyUsage=critical,digitalSignature" \
    "extendedKeyUsage=serverAuth") 2>/dev/null

rm -f "$dir/target.csr" "$dir/target-ca.srl"
chmod 600 "$dir"/*.key
echo "dev certs written to $dir"
