#!/usr/bin/env bash
# Functions of run.sh, which sources this file: they read its variables
# ($root, $work, ports, …) when they are called.
# shellcheck shell=bash disable=SC2154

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
      record_sessions: true
      # What the realm gives to every login: asked, and met.
      require_acr: 1
      max_auth_age_secs: 7200
      roles:
        demo_ro: { password: demo_ro }
        demo_rw: { password: demo_rw }
    vault:
      host: localhost
      port: 5441
      dbname: demo
      tls: verify-full
      tls_ca: $root/dev/certs/target-ca.crt
      # A level the realm has no flow for.
      require_acr: 2
      roles:
        demo_ro: { password: demo_ro }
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
      - { group: db-app-read, database: vault, roles: [demo_ro] }
    requestable:
      - { group: db-app-read, database: demo, roles: [demo_rw], approvers: [db-app-write], max_ttl_secs: 3600 }
  keycloak_sync:
    client_id: pgate-sync
    client_secret: pgate-sync-dev-secret
    interval_secs: 30
    timeout_secs: 5
    admin_url: ""
  audit:
    store: true
    retention_days: 1
  recording:
    bucket: $recording_bucket
    prefix: e2e-$$/
    endpoint: $minio
    retention_days: 1
    flush_secs: 2
  store:
    url: postgres://pgate:pgate@localhost:5442/pgate_e2e
YAML
}

start_pgated() { # directory, api port, pg port, certificate lifetime
  config "$2" "$3" "$4" >"$work/$1/application.yaml"
  (
    cd "$work/$1"
    ulimit -n 8192 2>/dev/null || ulimit -n "$(ulimit -Hn)" 2>/dev/null || true
    export AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin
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

login() { # profile, user, [api port]
  "$here/login.sh" "$pgate" "http://localhost:${3:-$api_port}" "$1" "$2"
  local profile="$work/home/profiles/$1" creds="$work/creds/$1"
  local generation
  generation="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("generation") or "")' "$profile/profile.json")"
  if [[ -n "$generation" ]]; then
    [[ "$generation" =~ ^[[:xdigit:]]+$ ]] || die "invalid profile generation"
    profile="$profile/generations/$generation"
  fi
  mkdir -p "$creds"
  cp "$profile/cert.pem" "$profile/key.pem" "$profile/server-ca.pem" "$creds/"
  # pgjdbc reads a PKCS#8 key in DER, not in PEM.
  openssl pkcs8 -topk8 -nocrypt -inform PEM -outform DER \
    -in "$creds/key.pem" -out "$creds/key.pk8"
  chmod 600 "$creds"/key.*
}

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

client_image() {
  case "$1" in
    psql) echo "$pg_image" ;;
    psycopg) echo python:3.13-slim ;;
    node-postgres) echo node:22-alpine ;;
    pgx) echo golang:1.27-alpine ;;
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
    env="PGDATABASE=e2e PGUSER=e2e_rw PGSSLMODE=disable PGPORT=$tunnel_port PGPASSWORD=$tunnel_password"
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

# A recorded session (docs/observability/session-recording.md): what alice runs on demo is
# read back by carol, with how the target answered.
recorded() {
  local marker="e2e_recorded_$$" session out=""
  psql_as "$work/creds/alice" demo demo_ro -v ON_ERROR_STOP=0 \
    -c "select '$marker' from widgets" -c 'select * from no_such_table' >/dev/null 2>&1 || true
  # The last segment is written once the session is over.
  for _ in $(seq 1 50); do
    session="$("$pgate" --profile carol admin audit --event recording_stored --user alice \
      --limit 1 --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["events"][-1]["session"])' \
      2>/dev/null)" || session=""
    out="$("$pgate" --profile carol admin replay --session "${session:-none}" --json 2>&1)" || true
    [[ "$out" == *"$marker"* ]] && break
    sleep 0.2
  done
  if [[ "$out" == *"$marker"* && "$out" == *'"code":"42P01"'* && "$out" == *'"type":"end"'* ]] \
    && "$pgate" --profile carol admin replay --session "$session" | grep -q "$marker"; then
    record security direct session_recorded ok "session $session replayed: $(echo "$out" | wc -l | tr -d ' ') lines"
  else
    record security direct session_recorded fail "$(echo "$out" | tr '\n' ' ' | cut -c1-300)"
  fi
  refused recording_not_for_users 'admin|forbidden|not allowed|role' -- \
    "$pgate" --profile alice admin replay --session "${session:-none}"
}

# A database that asks for a stronger login (docs/access/step-up.md): refused with
# the command to run, traced, and said to who asks before connecting.
stepped_up() {
  local out=""
  refused step_up_required 'pgate login --step-up vault' -- \
    psql_as "$work/creds/alice" vault demo_ro -c 'select 1'
  for _ in $(seq 1 25); do
    out="$("$pgate" --profile carol admin audit --event pg_step_up_required --user alice \
      --limit 1 --json 2>&1)" || true
    [[ "$out" == *vault* ]] && break
    sleep 0.2
  done
  record security direct step_up_audited "$([[ "$out" == *vault* ]] && echo ok || echo fail)" \
    "$(echo "$out" | cut -c1-200)"
  refused step_up_not_given 'did not authenticate you as asked' -- \
    "$here/login.sh" "$pgate" "http://localhost:$api_port" alice alice alice --step-up vault
}
