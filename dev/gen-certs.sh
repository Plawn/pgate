#!/usr/bin/env bash
# Generates the development TLS material into dev/certs/ (git-ignored):
# - the *target* PostgreSQL: a private CA and a server certificate;
# - pgated: the self-signed server certificate of its PostgreSQL port;
# - the *database CA*: signs the client certificates pgated presents to the
#   target for the roles that log in by `cert` (never the user CA).
# Idempotent: existing files are kept unless --force is given.
set -euo pipefail

dir="$(cd "$(dirname "$0")" && pwd)/certs"
if [[ "${1:-}" == "--force" ]]; then rm -rf "$dir"; fi
mkdir -p "$dir"

if [[ ! -f "$dir/pgated.crt" ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$dir/pgated.key" -out "$dir/pgated.crt" -days 825 \
    -subj "/CN=pgated dev" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=serverAuth" 2>/dev/null
  chmod 600 "$dir/pgated.key"
  echo "pgated server certificate written to $dir"
fi

if [[ ! -f "$dir/db-ca.crt" ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$dir/db-ca.key" -out "$dir/db-ca.crt" -days 3650 \
    -subj "/CN=pgate dev database CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  chmod 600 "$dir/db-ca.key"
  echo "database CA written to $dir"
fi

if [[ -f "$dir/target.crt" ]]; then
  echo "target certs already present in $dir (use --force to regenerate)"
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
echo "target certs written to $dir"
