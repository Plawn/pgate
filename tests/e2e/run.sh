#!/usr/bin/env bash
# End-to-end suite: the real `pgated` and `pgate` binaries, the Keycloak and
# the PostgreSQL of docker-compose, and the clients people use.
#
#   dev/gen-certs.sh        # once
#   tests/e2e/run.sh
#
# What it does:
#   1. starts the docker-compose stack, creates a database `e2e` on the target
#      and a store of its own, starts `pgated` (and a second one that signs
#      15-second certificates);
#   2. logs alice, bob and carol in with `pgate login`, curl playing the browser;
#   3. runs every client of tests/e2e/clients twice: straight to pgated with
#      the certificate (mTLS), and through `pgate db proxy`;
#   4. plays the refusals: no certificate, unknown CA, database or role not
#      granted, lock and expiry during a session, expired certificate;
#   5. compares pgbench through pgated with pgbench straight to PostgreSQL,
#      then holds several hundred sessions at once.
#
# The report is written to target/e2e/report.md; the exit status is 1 when a
# scenario failed.
#
#   E2E_CLIENTS="psql pgx"   only these clients
#   E2E_SKIP="security load" leave these parts out
#   E2E_SESSIONS=300         sessions held at once by the load test
#   E2E_CARGO_PROFILE=dev    build profile of the binaries (default: release)
#   E2E_KEEP=1               leave pgated and the tunnel running at the end
#
# Needs: docker (compose v2), cargo, curl, openssl, python3. Clients other
# than the Rust ones run in containers and download their driver there.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/tests/e2e"
work="${E2E_WORK:-$root/target/e2e}"
clients="${E2E_CLIENTS:-psql pgjdbc tokio-postgres sqlx node-postgres psycopg pgx}"
skip=" ${E2E_SKIP:-} "
sessions="${E2E_SESSIONS:-300}"
cargo_profile="${E2E_CARGO_PROFILE:-release}"

api_port=18080 pg_port=16432      # pgated
short_api_port=18081 short_pg_port=16433 short_ttl=15
tunnel_port=16440
keycloak="http://localhost:8081"
gateway=host.docker.internal      # the host, seen from a client container
pg_image=postgres:17-alpine

say() { printf '\n== %s\n' "$*"; }
die() { echo "e2e: $*" >&2; exit 1; }
skipped() { [[ "$skip" == *" $1 "* ]]; }

compose() { docker compose -f "$root/docker-compose.yml" "$@"; }

pids=()
cleanup() {
  [[ -n "${E2E_KEEP:-}" ]] && return
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  docker rm -f "e2e-held-$$" >/dev/null 2>&1 || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

rm -rf "$work"
mkdir -p "$work"/{logs,out,creds,home,pgated,pgated-short}
results="$work/results.tsv"
: >"$results"
export PGATE_HOME="$work/home" PGATE_TOKEN_STORE=file

# ---------------------------------------------------------------- the stack

[[ -f "$root/dev/certs/target-ca.crt" ]] || die "run dev/gen-certs.sh first"

say "docker-compose stack"
compose up -d --wait
for _ in $(seq 1 180); do
  curl -sf -o /dev/null "$keycloak/realms/pgate/.well-known/openid-configuration" && break
  sleep 1
done
curl -sf -o /dev/null "$keycloak/realms/pgate/.well-known/openid-configuration" \
  || die "Keycloak does not answer on $keycloak"

target_sql() { compose exec -T postgres-target psql -X -q -v ON_ERROR_STOP=1 -U postgres "$@"; }

# Several hundred sessions need more than the 100 connections of a stock
# PostgreSQL; the entrypoint asks for 500, a container started before that
# change has to start again to read it.
if [[ "$(target_sql -At -d postgres -c 'show max_connections')" -lt 400 ]]; then
  compose restart postgres-target
  compose up -d --wait postgres-target
fi

target_sql -d postgres <<'SQL'
DROP DATABASE IF EXISTS e2e WITH (FORCE);
DROP ROLE IF EXISTS e2e_rw;
CREATE ROLE e2e_rw LOGIN PASSWORD 'e2e_rw';
CREATE DATABASE e2e OWNER e2e_rw;
SQL
compose exec -T postgres-state psql -X -q -v ON_ERROR_STOP=1 -U pgate -d pgate \
  -c 'DROP DATABASE IF EXISTS pgate_e2e WITH (FORCE)' -c 'CREATE DATABASE pgate_e2e'

# ------------------------------------------------------------------ binaries

say "build ($cargo_profile)"
target_dir="$(cd "$root" && cargo metadata --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
bin_dir="$target_dir/$([[ "$cargo_profile" == dev ]] && echo debug || echo "$cargo_profile")"
(cd "$root" && cargo build --locked --profile "$cargo_profile" -p pgate-proxy -p pgate-cli)
pgated="$bin_dir/pgated" pgate="$bin_dir/pgate"

rust_client=""
if [[ " $clients " == *" tokio-postgres "* || " $clients " == *" sqlx "* ]]; then
  cargo build --locked --release --manifest-path "$here/clients/rust/Cargo.toml" \
    --target-dir "$target_dir/e2e-clients"
  rust_client="$target_dir/e2e-clients/release/pgate-e2e-rust"
fi

# -------------------------------------------------------------------- pgated

# The certificate of the PostgreSQL port: clients on the host say `localhost`,
# clients in a container say `host.docker.internal`.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=pgated e2e" \
  -addext "subjectAltName=DNS:localhost,DNS:$gateway,IP:127.0.0.1" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" \
  -keyout "$work/pgated.key" -out "$work/pgated.crt" 2>/dev/null
"$pgated" ca init --cert "$work/user-ca.crt" --key "$work/user-ca.key" >/dev/null

config() { # api port, pg port, certificate lifetime
  cat <<YAML
server:
  host: 127.0.0.1
  port: $1
  drain-timeout: 2s
tracing:
  format: json
pgate:
  listener:
    listen: 0.0.0.0:$2
    tls_cert: $work/pgated.crt
    tls_key: $work/pgated.key
    tls_ca: $work/pgated.crt
    public_host: ""
    proxy_protocol: false
    max_sessions: 1024
    handshake_timeout_secs: 20
    drain_timeout_secs: 1
    shutdown_timeout_secs: 2
  auth:
    issuer: $keycloak/realms/pgate
    jwks_url: ""
    audience: pgate-api
    admin_role: pgate-admin
    cli_client_id: pgate-cli
    leeway_secs: 30
    allow_insecure_jwks_url: true
  api:
    trust_forwarded_for: false
    cert_rate_limit:
      max: 0
      window_secs: 60
  ca:
    cert: $work/user-ca.crt
    key: $work/user-ca.key
    cert_ttl_secs: $3
  databases:
    demo:
      host: localhost
      port: 5441
      dbname: demo
      tls: verify-full
      tls_ca: $root/dev/certs/target-ca.crt
      roles:
        demo_ro: { password: demo_ro }
        demo_rw: { password: demo_rw }
    e2e:
      host: localhost
      port: 5441
      dbname: e2e
      tls: verify-full
      tls_ca: $root/dev/certs/target-ca.crt
      log_queries: false
      roles:
        e2e_rw: { password: e2e_rw }
  policy:
    file: ""
    rules:
      - { group: db-app-read, database: demo, roles: [demo_ro] }
      - { group: db-app-write, database: demo, roles: [demo_ro, demo_rw] }
      - { group: db-app-write, database: e2e, roles: [e2e_rw] }
  keycloak_sync:
    client_id: pgate-sync
    client_secret: pgate-sync-dev-secret
    interval_secs: 30
    timeout_secs: 5
    admin_url: ""
  audit:
    store: true
    retention_days: 1
  store:
    url: postgres://pgate:pgate@localhost:5442/pgate_e2e
YAML
}

start_pgated() { # directory, api port, pg port, certificate lifetime
  config "$2" "$3" "$4" >"$work/$1/application.yaml"
  (
    cd "$work/$1"
    ulimit -n 8192 2>/dev/null || ulimit -n "$(ulimit -Hn)" 2>/dev/null || true
    exec "$pgated" >"$work/logs/$1.log" 2>&1
  ) &
  pids+=($!)
  for _ in $(seq 1 150); do
    curl -sf -o /dev/null "http://127.0.0.1:$2/readyz" && return
    kill -0 $! 2>/dev/null || { tail -20 "$work/logs/$1.log" >&2; die "$1 exited"; }
    sleep 0.2
  done
  tail -20 "$work/logs/$1.log" >&2
  die "$1 is not ready"
}

say "pgated"
start_pgated pgated "$api_port" "$pg_port" 28800
start_pgated pgated-short "$short_api_port" "$short_pg_port" "$short_ttl"

# --------------------------------------------------------------------- login

login() { # profile, user, [api port]
  "$here/login.sh" "$pgate" "http://localhost:${3:-$api_port}" "$1" "$2"
  local profile="$work/home/profiles/$1" creds="$work/creds/$1"
  mkdir -p "$creds"
  cp "$profile/cert.pem" "$profile/key.pem" "$profile/server-ca.pem" "$creds/"
  # pgjdbc reads a PKCS#8 key in DER, not in PEM.
  openssl pkcs8 -topk8 -nocrypt -inform PEM -outform DER \
    -in "$creds/key.pem" -out "$creds/key.pk8"
  chmod 600 "$creds"/key.*
}

say "login"
for user in alice bob carol; do login "$user" "$user"; done
"$pgate" --profile bob status

# ------------------------------------------------------------------- helpers

# Runs a command in a client container: `in_container <image> <credentials
# directory or -> [NAME=value…] -- command…`.
in_container() {
  local image="$1" creds="$2"
  shift 2
  local args=(--rm --add-host="$gateway:host-gateway" -v "$here/clients:/clients:ro")
  [[ "$creds" == - ]] || args+=(-v "$creds:/share:ro")
  while [[ "$1" != -- ]]; do
    if [[ "$1" == --* ]]; then args+=("$1"); else args+=(-e "$1"); fi
    shift
  done
  shift
  docker run "${args[@]}" "$image" sh /clients/entry.sh "$@"
}

direct_env() { # database, role
  echo "PGHOST=$gateway PGPORT=$pg_port PGDATABASE=$1 PGUSER=$2 PGSSLMODE=verify-full"
}

record() { # client, mode, scenario, status, detail
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "${5:-}" >>"$results"
  printf '   %-16s %-7s %-22s %s %s\n' "$1" "$2" "$3" "$4" "${5:-}"
}

# ------------------------------------------------------------------- clients

client_image() {
  case "$1" in
    psql) echo "$pg_image" ;;
    psycopg) echo python:3.13-slim ;;
    node-postgres) echo node:22-alpine ;;
    pgx) echo golang:1.24-alpine ;;
    pgjdbc) echo eclipse-temurin:21-jdk ;;
  esac
}

client_command() {
  case "$1" in
    psql) echo "sh /clients/psql/run.sh" ;;
    psycopg) echo "pip install -q --disable-pip-version-check --root-user-action=ignore -r /clients/psycopg/requirements.txt && python /clients/psycopg/client.py" ;;
    node-postgres) echo "cp -r /clients/node-postgres /app && cd /app && npm install --silent --no-audit --no-fund && node client.mjs" ;;
    pgx) echo "cp -r /clients/pgx /app && cd /app && go run -mod=mod . 2>&1" ;;
    pgjdbc) echo "sh /clients/pgjdbc/run.sh" ;;
  esac
}

run_client() { # client, mode
  local client="$1" mode="$2" log="$work/out/$1-$2.log" prefix
  prefix="$(echo "${1}_$2" | tr -c 'a-z0-9\n' '_')"
  local env
  if [[ "$mode" == direct ]]; then
    env="PGDATABASE=e2e PGUSER=e2e_rw PGSSLMODE=verify-full PGPORT=$pg_port"
  else
    env="PGDATABASE=e2e PGUSER=e2e_rw PGSSLMODE=disable PGPORT=$tunnel_port"
  fi
  case "$client" in
    tokio-postgres | sqlx)
      # shellcheck disable=SC2086
      env $env PGHOST=localhost E2E_PREFIX="$prefix" \
        PGSSLCERT="$work/creds/bob/cert.pem" PGSSLKEY="$work/creds/bob/key.pem" \
        PGSSLROOTCERT="$work/creds/bob/server-ca.pem" \
        "$rust_client" "$client" >"$log" 2>&1 || true
      ;;
    *)
      # shellcheck disable=SC2086
      in_container "$(client_image "$client")" "$work/creds/bob" \
        $env PGHOST="$gateway" E2E_PREFIX="$prefix" -- \
        sh -c "$(client_command "$client")" >"$log" 2>&1 || true
      ;;
  esac
  local seen=0
  while read -r tag scenario status detail; do
    [[ "$tag" == RESULT ]] || continue
    record "$client" "$mode" "$scenario" "$status" "$detail"
    seen=1
  done <"$log"
  if [[ "$seen" == 0 ]]; then
    record "$client" "$mode" start fail "$(tail -3 "$log" | tr '\n\t' '  ' | cut -c1-300)"
  fi
}

say "tunnel"
"$pgate" --profile bob db proxy e2e --port "$tunnel_port" --bind 0.0.0.0 --allow-remote \
  >"$work/logs/tunnel.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 50); do
  (exec 3<>"/dev/tcp/127.0.0.1/$tunnel_port") 2>/dev/null && break
  sleep 0.1
done

say "clients"
for client in $clients; do
  run_client "$client" direct
  run_client "$client" tunnel
done

# ------------------------------------------------------------------ refusals

# `refused <scenario> <words expected in the error> -- command…`: the command
# must fail, and say why.
refused() {
  local scenario="$1" expected="$2" out
  shift 3
  if out="$("$@" 2>&1)"; then
    record security direct "$scenario" fail "was let in: $(echo "$out" | head -1)"
  elif echo "$out" | grep -qiE "$expected"; then
    record security direct "$scenario" ok "$(echo "$out" | grep -iE "$expected" | head -1 | cut -c1-160)"
  else
    record security direct "$scenario" fail "$(echo "$out" | tr '\n' ' ' | cut -c1-300)"
  fi
}

psql_as() { # credentials directory, database, role, psql arguments…
  local creds="$1" db="$2" role="$3"
  shift 3
  # shellcheck disable=SC2046
  in_container "$pg_image" "$creds" $(direct_env "$db" "$role") -- \
    psql -X -At -v ON_ERROR_STOP=1 "$@"
}

if ! skipped security; then
  say "refusals"

  mkdir -p "$work/creds/nobody" "$work/creds/stranger"
  cp "$work/creds/alice/server-ca.pem" "$work/creds/nobody/"
  refused no_certificate 'pgate login|certificate' -- \
    psql_as "$work/creds/nobody" demo demo_ro -c 'select 1'

  cp "$work/creds/alice/server-ca.pem" "$work/creds/stranger/"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=alice" -keyout "$work/creds/stranger/key.pem" \
    -out "$work/creds/stranger/cert.pem" 2>/dev/null
  refused unknown_ca 'certificate|unknown ca|alert' -- \
    psql_as "$work/creds/stranger" demo demo_ro -c 'select 1'

  if out="$(psql_as "$work/creds/alice" demo demo_ro -c 'select count(*) > 0 from widgets' 2>&1)" \
    && [[ "$out" == t ]]; then
    record security direct granted_access ok "alice reads demo as demo_ro"
  else
    record security direct granted_access fail "$out"
  fi
  refused database_not_granted 'not allowed|denied|permission|access' -- \
    psql_as "$work/creds/alice" e2e e2e_rw -c 'select 1'
  refused role_not_granted 'not allowed|denied|permission|access' -- \
    psql_as "$work/creds/alice" demo demo_rw -c 'select 1'
  refused unknown_database 'not allowed|denied|permission|access|unknown' -- \
    psql_as "$work/creds/alice" nowhere demo_ro -c 'select 1'

  # A session held open in the background, and what ends it.
  hold() { # credentials directory, seconds
    # shellcheck disable=SC2046
    in_container "$pg_image" "$1" --name="e2e-held-$$" $(direct_env demo demo_ro) -- \
      psql -X -At -v ON_ERROR_STOP=1 -c "select pg_sleep($2)" >"$work/out/held.log" 2>&1
  }
  ended() { # scenario, pid, started at, at most this many seconds, expected words
    local status=0
    wait "$2" || status=$?
    local took=$(($(date +%s) - $3))
    if [[ "$status" != 0 && "$took" -le "$4" ]] && grep -qiE "$5" "$work/out/held.log"; then
      record security direct "$1" ok "closed after ${took}s: $(grep -iE "$5" "$work/out/held.log" | head -1 | cut -c1-120)"
    else
      record security direct "$1" fail "status $status after ${took}s: $(tr '\n' ' ' <"$work/out/held.log" | cut -c1-200)"
    fi
  }

  started=$(date +%s)
  hold "$work/creds/alice" 40 &
  held=$!
  sleep 5
  "$pgate" --profile carol admin lock alice --reason "e2e: lock during a session" >/dev/null
  ended lock_during_session "$held" "$started" 25 'lock|terminat|closed'
  refused locked_user 'lock' -- psql_as "$work/creds/alice" demo demo_ro -c 'select 1'
  "$pgate" --profile carol admin unlock alice >/dev/null
  if out="$(psql_as "$work/creds/alice" demo demo_ro -c 'select 1' 2>&1)" && [[ "$out" == 1 ]]; then
    record security direct unlocked_user ok
  else
    record security direct unlocked_user fail "$out"
  fi

  # A certificate of $short_ttl seconds, from the second pgated; the first one
  # trusts the same CA.
  login alice-short alice "$short_api_port"
  started=$(date +%s)
  hold "$work/creds/alice-short" 60 &
  held=$!
  ended expiry_during_session "$held" "$started" $((short_ttl + 20)) 'expir'
  refused expired_certificate 'expir|certificate' -- \
    psql_as "$work/creds/alice-short" demo demo_ro -c 'select 1'
fi

# ---------------------------------------------------------------------- load

bench() { # label, sessions, seconds, environment…
  local label="$1" n="$2" seconds="$3" creds=- out
  shift 3
  [[ "$1" == creds ]] && { creds="$work/creds/bob"; shift; }
  local threads=$((n < 8 ? n : 8))
  if ! out="$(in_container "$pg_image" "$creds" --ulimit=nofile=8192:8192 "$@" PGDATABASE=e2e PGUSER=e2e_rw -- \
    pgbench -n -S -c "$n" -j "$threads" -T "$seconds" 2>&1)"; then
    record load direct "$label" fail "$(echo "$out" | tail -2 | tr '\n' ' ' | cut -c1-300)"
    return
  fi
  echo "$out" >"$work/out/pgbench-$label.log"
  local latency tps connect failed
  latency="$(echo "$out" | sed -n 's/^latency average = \([0-9.]*\) ms.*/\1/p')"
  tps="$(echo "$out" | sed -n 's/^tps = \([0-9.]*\) (without.*/\1/p')"
  connect="$(echo "$out" | sed -n 's/^initial connection time = \([0-9.]*\) ms.*/\1/p')"
  failed="$(echo "$out" | sed -n 's/^number of failed transactions: \([0-9]*\).*/\1/p')"
  if [[ -n "$latency" && "${failed:-0}" == 0 ]]; then
    record load direct "$label" ok "sessions=$n latency_ms=$latency tps=$tps connect_ms=$connect"
  else
    record load direct "$label" fail "$(echo "$out" | tail -3 | tr '\n' ' ' | cut -c1-300)"
  fi
}

if ! skipped load; then
  say "load"
  postgres_env="PGHOST=$gateway PGPORT=5441 PGSSLMODE=require PGPASSWORD=e2e_rw"
  pgated_env="PGHOST=$gateway PGPORT=$pg_port PGSSLMODE=verify-full"
  # shellcheck disable=SC2086
  in_container "$pg_image" - $postgres_env PGDATABASE=e2e PGUSER=e2e_rw -- \
    pgbench -i -q -s 5 >"$work/out/pgbench-init.log" 2>&1 || die "pgbench -i failed"
  # shellcheck disable=SC2086
  {
    bench postgres_8 8 15 $postgres_env
    bench pgated_8 8 15 creds $pgated_env
    bench postgres_many "$sessions" 20 $postgres_env
    bench pgated_many "$sessions" 20 creds $pgated_env
  }
fi

# -------------------------------------------------------------------- report

say "report"
python3 "$here/report.py" "$results" "$work/report.md"
