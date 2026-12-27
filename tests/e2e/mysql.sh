#!/usr/bin/env bash
# MySQL 8 with caching_sha2_password and a CA verified by the gateway.
set -euo pipefail
cd "$(dirname "$0")/../.."
dev/gen-certs.sh
cargo build --locked -p pyle-cli --bin pyle
target=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
export PYLE_TEST_CLI="$target/debug/pyle"
db=$(docker create -p 127.0.0.1::3306 -e MYSQL_RANDOM_ROOT_PASSWORD=yes \
    --entrypoint sh mysql:8.0 -ec '
      chown mysql /tmp/target.key
      chmod 600 /tmp/target.key
      exec docker-entrypoint.sh mysqld --ssl-ca=/tmp/target-ca.crt \
        --ssl-cert=/tmp/target.crt --ssl-key=/tmp/target.key --require-secure-transport=ON')
trap 'docker rm -f -v "$db" >/dev/null' EXIT
for file in target-ca.crt target.crt target.key; do
  docker cp "dev/certs/$file" "$db:/tmp/$file"
done
docker cp tests/e2e/mysql.sql "$db:/docker-entrypoint-initdb.d/mysql.sql"
docker start "$db" >/dev/null
for i in {1..120}; do
  if docker logs "$db" 2>&1 | grep 'ready for connections.*port: 3306' >/dev/null; then break; fi
  if [[ $i == 120 ]]; then echo "MySQL startup failed" >&2; exit 1; fi
  sleep 1
done
export PYLE_MYSQL_PORT
PYLE_MYSQL_PORT=$(docker port "$db" 3306 | cut -d: -f2)
python3 scripts/integration-tests.py mysql
