#!/usr/bin/env bash
# Creates the bucket of session recordings on the MinIO of docker-compose,
# with Object Lock: a bucket only has it when it is created with it.
#
#   dev/minio-bucket.sh [bucket]     # default: pgate-recordings
#
# Then, for a pgated started on the host:
#
#   PGATE_RECORDING_BUCKET=pgate-recordings PGATE_RECORDING_ENDPOINT=http://localhost:9002 \
#   AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin \
#   PGATE_DEMO_RECORD_SESSIONS=true cargo run
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
bucket="${1:-pgate-recordings}"

compose() { docker compose -f "$root/docker-compose.yml" "$@"; }

compose up -d minio
# The image of the server has no client: the one of `mc` joins its network.
network="$(docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}}{{end}}' \
  "$(compose ps -q minio)")"
for _ in $(seq 1 30); do
  docker run --rm --network "$network" \
    -e MC_HOST_local=http://minioadmin:minioadmin@minio:9000 \
    chainguard/minio-client:latest mb --ignore-existing --with-lock "local/$bucket" && exit 0
  sleep 1
done
echo "minio does not answer" >&2
exit 1
