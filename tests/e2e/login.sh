#!/usr/bin/env bash
# Logs a development user in with the real CLI: `pgate login --no-browser`
# prints the Keycloak URL, and curl plays the browser (login form, then the
# redirect to the loopback address the CLI listens on).
#
#   PGATE_HOME=… tests/e2e/login.sh <pgate binary> <server url> <profile> <user> [password [flags…]]
#
# The flags replace `--force`: `--step-up <database>` for a stronger login.
set -euo pipefail

pgate="$1" server="$2" profile="$3" user="$4"
pass="${5:-$user}"
flags=("${@:6}")
[[ ${#flags[@]} -gt 0 ]] || flags=(--force)

log="$(mktemp)" jar="$(mktemp)"
trap 'rm -f "$log" "$jar"' EXIT

"$pgate" --profile "$profile" login --server "$server" --no-browser "${flags[@]}" --timeout 60 \
  >"$log" 2>&1 &
cli=$!

source "$(dirname "$0")/authorize.sh"

wait "$cli" || { cat "$log" >&2; exit 1; }
