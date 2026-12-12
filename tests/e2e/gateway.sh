#!/usr/bin/env bash
# Called by engines.sh with GATEWAY_TEST=1. Real Keycloak, S3 and two pgated
# processes. The optional HODL_APP path runs the actual desktop driver pools.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/tests/e2e"
work=$(mktemp -d)
export PGATE_HOME="$work/home" PGATE_TOKEN_STORE=file PGATE_KEY_STORE="${PGATE_TEST_KEY_STORE:-memory}"
pgate=${PGATE_TEST_CLI:?}
pgated="${pgate}d"
export AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin
pids=()
containers=()
paused=""
cleanup() {
  if [[ -n $paused ]]; then docker unpause "$paused" >/dev/null || true; fi
  if [[ -n ${query_pid:-} ]]; then kill "$query_pid" 2>/dev/null || true; fi
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  if [[ ${#containers[@]} -gt 0 ]]; then
    docker stop -t 5 "${containers[@]}" >/dev/null || true
  fi
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
start() {
  container=$(docker run --rm -d "$@")
  containers+=("$container")
}
port() { docker port "$1" "$2" | cut -d: -f2; }
wait_url() {
  for _ in {1..120}; do
    if curl --max-time 4 -sf -o /dev/null "$1"; then return; fi
    sleep 1
  done
  echo "Timed out waiting for $1" >&2
  exit 1
}

start -p 127.0.0.1::8080 -v "$root/dev/keycloak:/opt/keycloak/data/import:ro" \
  quay.io/keycloak/keycloak:26.4 start-dev --import-realm
keycloak="$container"
issuer="http://localhost:$(port "$container" 8080)/realms/pgate"
start -p 127.0.0.1::5432 -e POSTGRES_PASSWORD=test-only postgres:18-alpine
postgres="$container"
pgport=$(port "$postgres" 5432)
state_port=$pgport
if [[ ${PGATE_RESILIENCE_TEST:-0} == 1 ]]; then
  # Only the disposable state database will be paused. The SQL target stays up.
  start -p 127.0.0.1::5432 -e POSTGRES_PASSWORD=test-only postgres:18-alpine
  state_db="$container"
  state_port=$(port "$state_db" 5432)
fi
start -p 127.0.0.1::9000 -e MINIO_ROOT_USER=minioadmin -e MINIO_ROOT_PASSWORD=minioadmin \
  chainguard/minio:latest server /data
s3="http://127.0.0.1:$(port "$container" 9000)"
wait_url "$s3/minio/health/ready"
docker run --rm --network "container:$container" \
  -e MC_HOST_local=http://minioadmin:minioadmin@127.0.0.1:9000 \
  chainguard/minio-client:latest mb --with-lock local/recordings
wait_url "$issuer/.well-known/openid-configuration"
docker exec "$postgres" psql -U postgres -v ON_ERROR_STOP=1 \
  -c "CREATE ROLE demo_ro LOGIN PASSWORD 'test-only'" -c "CREATE DATABASE demo"
# Separate synthetic enrollment records from the Keycloak users tested below.
docker exec "$postgres" psql -U postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE device_test"
PGATE_TEST_STORE_URL="postgres://postgres:test-only@127.0.0.1:$pgport/device_test" \
  cargo test --locked -p pgate-proxy --test devices -- --ignored
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj '/CN=localhost' -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext 'basicConstraints=critical,CA:FALSE' -addext 'extendedKeyUsage=serverAuth' \
  -keyout "$work/server.key" -out "$work/server.crt" 2>/dev/null
"$pgated" ca init --cert "$work/user-ca.crt" --key "$work/user-ca.key" >/dev/null

start_gateway() {
  local name=$1 api pg ch my native
  read -r api pg ch my native < <(python3 -c 'import socket
s=[socket.socket() for _ in range(5)]
for f in s: f.bind(("127.0.0.1",0))
print(*(f.getsockname()[1] for f in s))')
  if [[ $name == primary ]]; then
    driver_ports=("$pg" "$my" "$native")
  fi
  mkdir "$work/$name"
  cat >"$work/$name/application.yaml" <<YAML
server:
  host: 127.0.0.1
  port: $api
pgate:
  api:
    cert_rate_limit: {max: 30, window_secs: 60}
  auth:
    issuer: $issuer
    allow_insecure_jwks_url: true
  listener:
    listen: 127.0.0.1:$pg
    tls_cert: $work/server.crt
    tls_key: $work/server.key
    tls_ca: $work/server.crt
    drain_timeout_secs: 1
  listeners:
    clickhouse_http: {listen: "127.0.0.1:$ch"}
    clickhouse_native: {listen: "127.0.0.1:$native"}
    mysql: {listen: "127.0.0.1:$my"}
  ca:
    cert: $work/user-ca.crt
    key: $work/user-ca.key
  databases:
    events:
      engine: clickhouse
      host: 127.0.0.1
      port: $PGATE_CLICKHOUSE_PORT
      dbname: default
      tls: disable
      record_sessions: true
      roles: {demo_ro: {password: test-only}}
    events_native:
      engine: clickhouse
      host: 127.0.0.1
      port: $PGATE_CLICKHOUSE_PORT
      native_port: $PGATE_NATIVE_PORT
      dbname: default
      tls: disable
      log_queries: false
      record_sessions: false
      roles: {demo_ro: {password: test-only}}
    warehouse:
      engine: doris
      host: 127.0.0.1
      port: $PGATE_DORIS_PORT
      dbname: demo
      tls: disable
      record_sessions: true
      roles: {demo_ro: {password: test-only, read_only: true}}
    demo:
      host: 127.0.0.1
      port: $pgport
      tls: disable
      record_sessions: true
      roles: {demo_ro: {password: test-only}, demo_rw: {password: test-only}}
  policy:
    rules:
      - {group: db-app-read, database: events, roles: [demo_ro]}
      - {group: db-app-read, database: events_native, roles: [demo_ro]}
      - {group: db-app-read, database: warehouse, roles: [demo_ro]}
      - {group: db-app-read, database: demo, roles: [demo_ro]}
    requestable:
      - {group: db-app-read, database: demo, roles: [demo_rw], approvers: [db-app-leads], max_ttl_secs: 3600}
  store:
    url: postgres://postgres:test-only@127.0.0.1:$state_port/postgres
    resync_secs: 1
    max_staleness_secs: 5
  audit:
    store: true
  recording:
    bucket: recordings
    endpoint: $s3
    flush_secs: 1
    retention_days: 1
YAML
  (cd "$work/$name" && exec "$pgated") >"$work/$name.log" 2>&1 &
  local pid=$!
  pids+=("$pid")
  url="http://localhost:$api"
  if [[ $name == primary ]]; then primary_url=$url; else secondary_pid=$pid; fi
  for _ in {1..100}; do
    if curl -sf -o /dev/null "$url/readyz"; then return; fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.2
  done
  tail -12 "$work/$name.log" >&2
  exit 1
}
start_gateway primary
"$here/login.sh" "$pgate" "$url" desktop alice
if [[ -n ${PGATE_DRIVER_PYTHON:-} ]]; then
  PGATE_KEY_STORE=file "$here/login.sh" "$pgate" "$url" direct alice
fi
if [[ $PGATE_KEY_STORE != file ]]; then
  [[ -z $(find "$PGATE_HOME/profiles/desktop" -name key.pem -print -quit) ]]
  if "$pgate" --profile desktop db env demo --role demo_ro >"$work/env" 2>/dev/null; then
    echo "a protected profile allowed direct mTLS export" >&2
    exit 1
  fi
  [[ ! -s "$work/env" ]]
fi
start_gateway secondary
"$here/login.sh" "$pgate" "$url" admin carol
echo "Keycloak login OK on both nodes"
if [[ -n ${HODL_APP:-} ]]; then
  (cd "$HODL_APP/src-tauri" && cargo test --locked -p hodl --lib pgate_live_drivers -- --ignored)
fi
# Neither libpq nor its child process needs the user's private key.
"$pgate" --profile desktop run demo --role demo_ro -- sh -c '
    test -n "$PGPASSWORD" && test -z "$PGSSLKEY" && test -z "$PGSSLCERT" &&
    python3 "$1" "$DATABASE_URL" "SELECT 42"
' pgate-run "$here/pgquery.py" | grep -qx 42
if command -v psql >/dev/null; then
  "$pgate" --profile desktop db connect demo --role demo_ro -- -X -qAt -c "SELECT 42" | grep -qx 42
fi
echo "Authenticated child processes OK"

# The isolated session never reads the desktop profile. Only the exact CLI
# and (optionally) the driver's test executable receive explicit permissions.
export PGATE_AGENT_BIN="$pgate-agent"
grants=(--allow "$pgate=demo:demo_ro")
if [[ ${HODL_AGENT_TEST:-0} == 1 ]]; then
  hodl_driver=$(cd "$HODL_APP/src-tauri" && cargo test --locked -p hodl --lib --no-run --message-format=json |
    python3 -c 'import json,sys; print(next(m["executable"] for m in map(json.loads,sys.stdin) if m.get("executable") and m["profile"]["test"]))')
  for db in demo events warehouse; do grants+=(--allow "$hodl_driver=$db:demo_ro"); done
fi
"$PGATE_AGENT_BIN" --no-browser --server "$url" "${grants[@]}" >"$work/agent.login" 2>&1 &
agent_pid=$!
pids+=("$agent_pid")
(
  log="$work/agent.login" jar="$work/agent.jar" user=alice pass=alice cli=$agent_pid
  source "$here/authorize.sh"
)
for _ in {1..100}; do
  if grep -q '^pgate-agent ready' "$work/agent.login"; then break; fi
  kill -0 "$agent_pid" 2>/dev/null || { echo "Agent login failed" >&2; exit 1; }
  sleep 0.1
done
"$pgate" agent ls | grep -qx 'demo  demo_ro'
"$pgate" agent run demo --role demo_ro -- sh -c 'python3 "$1" "$DATABASE_URL" "SELECT 42"' agent "$here/pgquery.py" | grep -qx 42
if "$pgate" agent run warehouse --role demo_ro -- true 2>/dev/null; then exit 1; fi
if [[ ${HODL_AGENT_TEST:-0} == 1 ]]; then
  "$hodl_driver" --ignored pgate_live_agent >"$work/hodl-agent.out"
  grep -q '1 passed' "$work/hodl-agent.out"
  echo "Hodl drivers via isolated agent OK"
fi
echo "Isolated agent grants and authenticated tunnel OK"

if [[ ${PGATE_RESILIENCE_TEST:-0} == 1 ]]; then
  # All faults are scoped to this invocation's loopback-only fixtures.
  agent_query() {
    "$pgate" agent run demo --role demo_ro -- sh -c 'python3 "$1" "$DATABASE_URL" "SELECT 42"' agent "$here/pgquery.py"
  }
  expect_outage() {
    local service=$1
    for _ in {1..15}; do
      if [[ $(curl -sS --max-time 4 -o "$work/status.json" -w '%{http_code}' "$url/readyz") == 503 ]] &&
          python3 -c 'import json,sys; sys.exit(json.load(open(sys.argv[1]))["checks"][sys.argv[2]]!="failed")' "$work/status.json" "$service"; then
        curl --max-time 3 -fsS "$url/healthz" >/dev/null
        if "$pgate" --profile admin doctor --server "$url" --json >"$work/diagnosis.json"; then
          echo "doctor missed $service outage" >&2
          exit 1
        fi
        python3 - "$work/diagnosis.json" "$service" <<'PY_CHECK'
import json,sys
report=json.load(open(sys.argv[1]))
name="state_store" if sys.argv[2]=="store" else "keycloak"
assert not report["ok"] and any(c["name"]==name and c["status"]=="failed" for c in report["checks"])
PY_CHECK
        return
      fi
      sleep 1
    done
    echo "$service outage not detected" >&2
    exit 1
  }
  resume_fixture() {
    docker unpause "$paused" >/dev/null
    paused=""
    wait_url "$url/readyz"
    "$pgate" --profile admin doctor --server "$url" --agent --json >/dev/null
  }
  "$pgate" --profile desktop doctor --server "$primary_url" --agent --json >/dev/null
  paused=$keycloak
  docker pause "$paused" >/dev/null
  expect_outage keycloak
  agent_query | grep -qx 42
  resume_fixture
  echo "Keycloak outage, existing certificate and recovery OK"

  paused=$state_db
  docker pause "$paused" >/dev/null
  sleep 6
  expect_outage store
  if agent_query >"$work/denial" 2>&1; then
    echo "new connection accepted with stale state" >&2
    exit 1
  fi
  if ! grep -q '57P03' "$work/denial"; then
    echo "unexpected refusal during store outage" >&2
    grep -Eo 'error: [[:alnum:]]{5} |connection closed|[Tt]imed out|agent connection closed|denied|Connection reset by peer' "$work/denial" >&2 || true
    exit 1
  fi
  resume_fixture
  agent_query | grep -qx 42
  echo "Stale revocation data blocked new sessions, recovery OK"

  kill -TERM "$secondary_pid"
  wait "$secondary_pid" || true
  # The agent explicitly targets the secondary. No load balancer in this test.
  if agent_query >"$work/stopped" 2>&1; then
    echo "stopped node still handling requests" >&2
    exit 1
  fi
  "$pgate" --profile desktop run demo --role demo_ro -- sh -c 'python3 "$1" "$DATABASE_URL" "SELECT 42"' primary "$here/pgquery.py" | grep -qx 42
  (cd "$work/secondary" && exec "$pgated") >"$work/secondary-restart.log" 2>&1 &
  pids+=("$!")
  wait_url "$url/readyz"
  "$pgate" --profile admin doctor --server "$url" --json >/dev/null
  agent_query | grep -qx 42
  echo "Primary available during secondary restart, agent reconnected OK"
fi
for target in demo events warehouse; do
  marker="gateway_${target}_$$"
  "$pgate" --profile desktop db query "$target" --role demo_ro "SELECT '$marker'" | grep -q "$marker"
  for _ in {1..25}; do
    sid=$("$pgate" --profile admin admin audit --event recording_stored --user alice --database "$target" --limit 1 --json |
      python3 -c 'import json,sys; print((json.load(sys.stdin)["events"] or [{}])[-1].get("session",""))')
    if [[ -n $sid ]] && "$pgate" --profile admin admin replay --session "$sid" --json >"$work/replay" &&
      grep -q "$marker" "$work/replay" && grep -q '"type":"end"' "$work/replay"; then
      break
    fi
    sleep 0.4
  done
  grep -q "$marker" "$work/replay"
  grep -q '"type":"end"' "$work/replay"
  echo "$target query and S3 replay from secondary OK"
done

# A session opened on primary must be visible and interruptible from secondary.
for target in demo events warehouse; do
  case "$target" in
    demo) sql="SELECT pg_sleep(12)" ;;
    events) sql="SELECT sleep(3)" ;;
    warehouse) sql="SELECT sleep(12)" ;;
  esac
  "$pgate" --profile desktop db query "$target" --role demo_ro "$sql" >"$work/query" 2>&1 &
  query_pid=$!
  sid=""
  for _ in {1..30}; do
    sid=$("$pgate" --profile admin admin sessions --json | python3 -c '
import json,sys
print(next((s["id"] for s in json.load(sys.stdin)["sessions"]
            if s["username"]=="alice" and s["database"]==sys.argv[1]), ""))' "$target")
    if [[ -n $sid ]]; then break; fi
    if ! kill -0 "$query_pid" 2>/dev/null; then break; fi
    sleep 0.1
  done
  if [[ -z $sid ]]; then
    echo "$target session missing on secondary" >&2
    tail -3 "$work/query" >&2
    exit 1
  fi
  "$pgate" --profile admin admin sessions kill "$sid"
  for _ in {1..50}; do
    if ! kill -0 "$query_pid" 2>/dev/null; then break; fi
    sleep 0.1
  done
  if kill -0 "$query_pid" 2>/dev/null || wait "$query_pid"; then
    echo "$target query did not fail promptly after session kill" >&2
    exit 1
  fi
  query_pid=""
  echo "$target session interrupted from secondary OK"
done

if [[ -n ${PGATE_DRIVER_PYTHON:-} ]]; then
  "$PGATE_DRIVER_PYTHON" "$here/clients/direct.py" "$work" "${driver_ports[@]}"
fi
"$pgate" --profile desktop logout
[[ ! -e "$PGATE_HOME/profiles/desktop" && -e "$PGATE_HOME/profiles/admin/profile.json" ]]
