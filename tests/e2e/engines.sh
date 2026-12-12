#!/usr/bin/env bash
# Isolated live adapters. No shared compose project or local profile is used.
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo build --locked -p pgate-cli
if [[ ${GATEWAY_TEST:-0} == 1 ]]; then
  cargo build --locked -p pgate-proxy
fi
cargo test --locked -p pgate-proxy --test engines --no-run
target=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
export PGATE_TEST_CLI="$target/debug/pgate"
ch=""
doris=""
cleanup() {
  if [[ -n $ch ]]; then docker stop -t 5 "$ch" >/dev/null || true; fi
  if [[ -n $doris ]]; then docker stop -t 10 "$doris" >/dev/null || true; fi
}
trap cleanup EXIT
ch=$(docker run --rm -d -e CLICKHOUSE_USER=demo_ro -e CLICKHOUSE_PASSWORD=test-only \
     -p 127.0.0.1::8123 -p 127.0.0.1::9000 clickhouse/clickhouse-server:25.8)
doris=$(docker run --rm -d -p 127.0.0.1::9030 apache/doris:all-in-one-4.1.3)
for i in {1..120}; do
  if [[ $(docker inspect -f '{{.State.Health.Status}}' "$doris") == healthy ]] &&
     docker exec "$ch" clickhouse-client --user demo_ro --password test-only --query 'SELECT 1' >/dev/null; then
    break
  fi
  if [[ $i == 120 ]]; then echo "Timed out waiting for the test databases" >&2; exit 1; fi
  sleep 2
done
docker exec "$doris" mysql -uroot -h127.0.0.1 -P9030 -e "
    CREATE DATABASE demo;
    CREATE USER 'demo_ro' IDENTIFIED BY 'test-only';
    GRANT SELECT_PRIV ON demo.* TO 'demo_ro';"
port() { docker port "$1" "$2" | cut -d: -f2; }
export PGATE_CLICKHOUSE_PORT PGATE_NATIVE_PORT PGATE_DORIS_PORT
PGATE_CLICKHOUSE_PORT=$(port "$ch" 8123)
PGATE_NATIVE_PORT=$(port "$ch" 9000)
PGATE_DORIS_PORT=$(port "$doris" 9030)
cargo test --locked -p pgate-proxy --test engines -- --include-ignored
if [[ ${GATEWAY_TEST:-0} == 1 ]]; then
  bash tests/e2e/gateway.sh
fi
