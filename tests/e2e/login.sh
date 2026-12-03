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

url=""
for _ in $(seq 1 100); do
  url="$(grep -Eo 'https?://[^ ]+/protocol/openid-connect/auth[^ ]*' "$log" | head -1 || true)"
  [[ -n "$url" ]] && break
  kill -0 "$cli" 2>/dev/null || { cat "$log" >&2; echo "pgate login exited early" >&2; exit 1; }
  sleep 0.1
done
[[ -n "$url" ]] || { cat "$log" >&2; echo "pgate login printed no URL" >&2; exit 1; }

page="$(curl -sS -c "$jar" "$url")"
action="$(printf '%s' "$page" | sed -n 's/.*<form[^>]*action="\([^"]*\)".*/\1/p' | head -1 | sed 's/&amp;/\&/g')"
[[ -n "$action" ]] || { echo "no login form at $url" >&2; exit 1; }

back="$(curl -sS -b "$jar" -c "$jar" -o /dev/null -D - "$action" \
  --data-urlencode "username=$user" --data-urlencode "password=$pass" \
  | tr -d '\r' | sed -n 's/^[Ll]ocation: //p' | head -1)"
[[ "$back" == http://127.0.0.1:* ]] || { echo "login refused for $user" >&2; exit 1; }
curl -sS -o /dev/null "$back"

wait "$cli" || { cat "$log" >&2; exit 1; }
