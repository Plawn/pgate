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
#      granted, lock and expiry during a session, expired certificate, a
#      role asked for, approved by somebody else, and the end of that access,
#      a recorded session replayed by an administrator, a database that
#      asks for a stronger login than the realm gives, the web console and
#      what its token may read; pgate db query, db schema, run and mcp (cli.sh);
#   5. compares pgbench through pgated with pgbench straight to PostgreSQL,
#      then holds several hundred sessions at once.
#
# The report is written to target/e2e/report.md; the exit status is 1 when a
# scenario failed.
#
#   E2E_CLIENTS="psql pgx"   only these clients
#   E2E_SKIP="security cli-agent cli-run mcp load" leave these parts out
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
access_ttl=20                     # seconds a requested role is held
keycloak="http://localhost:8081"
minio="http://localhost:9002" recording_bucket=pgate-e2e-recordings
gateway=host.docker.internal      # the host, seen from a client container
pg_image=postgres:17-alpine

say() { printf '\n== %s\n' "$*"; }
die() { echo "e2e: $*" >&2; exit 1; }
skipped() { [[ "$skip" == *" $1 "* ]]; }

compose() { docker compose -f "$root/docker-compose.yml" "$@"; }

# config, start_pgated, login, the client runners, refused, psql_as, bench,
# recorded, stepped_up.
# shellcheck source=tests/e2e/lib.sh
. "$root/tests/e2e/lib.sh"
# console: the web console.
# shellcheck source=tests/e2e/console.sh
. "$root/tests/e2e/console.sh"
# cli: pgate db query, db schema, run and mcp.
# shellcheck source=tests/e2e/cli.sh
. "$root/tests/e2e/cli.sh"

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
export PGATE_HOME="$work/home" PGATE_TOKEN_STORE=file PGATE_KEY_STORE=file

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

"$root/dev/minio-bucket.sh" "$recording_bucket" >/dev/null || die "no bucket for the recordings"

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

say "pgated"
start_pgated pgated "$api_port" "$pg_port" 28800
start_pgated pgated-short "$short_api_port" "$short_pg_port" "$short_ttl"

# --------------------------------------------------------------------- login

say "login"
for user in alice bob carol; do login "$user" "$user"; done
"$pgate" --profile bob status

# ------------------------------------------------------------------- helpers

# ------------------------------------------------------------------- clients

say "tunnel"
"$pgate" --profile bob db proxy e2e --port "$tunnel_port" --bind 0.0.0.0 --allow-remote --password-stdout \
  >"$work/home/tunnel.private" 2>"$work/logs/tunnel.log" &
pids+=($!)
for _ in $(seq 1 50); do
  (exec 3<>"/dev/tcp/127.0.0.1/$tunnel_port") 2>/dev/null && break
  sleep 0.1
done

tunnel_password="$(sed -n 's/^Local password: //p' "$work/home/tunnel.private")"
[[ -n "$tunnel_password" ]] || die "No local tunnel credential"
say "clients"
for client in $clients; do
  run_client "$client" direct
  run_client "$client" tunnel
done

# ------------------------------------------------------------------ refusals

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
  recorded
  stepped_up
  console
  refused database_not_granted 'not allowed|denied|permission|access' -- \
    psql_as "$work/creds/alice" e2e e2e_rw -c 'select 1'
  refused role_not_granted 'not allowed|denied|permission|access' -- \
    psql_as "$work/creds/alice" demo demo_rw -c 'select 1'
  refused unknown_database 'not allowed|denied|permission|access|unknown' -- \
    psql_as "$work/creds/alice" nowhere demo_ro -c 'select 1'

  # A session held open in the background, and what ends it.
  hold() { # credentials directory, seconds, [role]
    # shellcheck disable=SC2046
    in_container "$pg_image" "$1" --name="e2e-held-$$" $(direct_env demo "${3:-demo_ro}") -- \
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

  # A role asked for (docs/access/access-requests.md): alice may ask for demo_rw,
  # bob answers, and the access ends $access_ttl seconds later.
  request="$("$pgate" --profile alice request create --database demo --role demo_rw \
    --ttl "${access_ttl}s" --reason "e2e: write for a moment" \
    | sed -n 's/^Request \([^ ]*\) sent.*/\1/p')" || true
  refused access_not_approved_yet 'not allowed' -- \
    psql_as "$work/creds/alice" demo demo_rw -c 'select 1'
  refused access_own_request 'own request' -- \
    "$pgate" --profile alice admin approve "${request:-none}"
  if out="$("$pgate" --profile bob admin approve "${request:-none}" 2>&1)"; then
    record security direct access_approved ok "$out"
  else
    record security direct access_approved fail "$out"
  fi
  started=$(date +%s)
  hold "$work/creds/alice" 60 demo_rw &
  held=$!
  ended access_expiry_during_session "$held" "$started" $((access_ttl + 20)) 'temporary access'
  refused access_expired 'not allowed' -- \
    psql_as "$work/creds/alice" demo demo_rw -c 'select 1'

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

cli

# ---------------------------------------------------------------------- load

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
