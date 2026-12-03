#!/bin/sh
# PostgreSQL refuses a private key it does not own with mode 0600, which a
# bind mount cannot guarantee: copy the dev certs before starting.
set -eu
install -d -o postgres -g postgres -m 700 /tls
install -o postgres -g postgres -m 600 /certs/target.key /tls/server.key
install -o postgres -g postgres -m 644 /certs/target.crt /tls/server.crt
# The CA of the client certificates pgated presents (`cert` lines of pg_hba).
install -o postgres -g postgres -m 644 /certs/db-ca.crt /tls/client-ca.crt
exec docker-entrypoint.sh postgres \
  -c ssl=on \
  -c ssl_cert_file=/tls/server.crt \
  -c ssl_key_file=/tls/server.key \
  -c ssl_ca_file=/tls/client-ca.crt \
  -c hba_file=/etc/pgate/pg_hba.conf \
  -c password_encryption=scram-sha-256 \
  -c max_connections=500
