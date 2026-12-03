#!/bin/sh
# First thing run in a client container: libpq and others refuse a private
# key that is not 0600, which a bind mount cannot promise. Copies the
# credentials, points the PGSSL* variables at the copy, then runs the client.
set -eu
if [ -d /share ] && [ "${PGSSLMODE:-}" != disable ]; then
  mkdir -p /creds
  cp /share/* /creds/
  chmod 600 /creds/*
  export PGSSLCERT=/creds/cert.pem PGSSLKEY=/creds/key.pem PGSSLROOTCERT=/creds/server-ca.pem
  export E2E_SSLKEY_DER=/creds/key.pk8
fi
exec "$@"
