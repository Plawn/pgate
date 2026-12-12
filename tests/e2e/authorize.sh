#!/usr/bin/env bash
# Complete the test realm's browser login for a long-lived agent or the CLI.
# The parent supplies a private log, a cookie jar and test credentials.
# shellcheck shell=bash disable=SC2154
url=""
for _ in $(seq 1 100); do
  url="$(grep -Eo 'https?://[^ ]+/protocol/openid-connect/auth[^ ]*' "$log" | head -1 || true)"
  [[ -n "$url" ]] && break
  kill -0 "$cli" 2>/dev/null || { echo "pgate login exited early" >&2; exit 1; }
  sleep 0.1
done
[[ -n "$url" ]] || { echo "pgate login printed no URL" >&2; exit 1; }

page="$(curl -sS -c "$jar" "$url")"
action="$(printf '%s' "$page" | sed -n 's/.*<form[^>]*action="\([^"]*\)".*/\1/p' | head -1 | sed 's/&amp;/\&/g')"
[[ -n "$action" ]] || { echo "no login form" >&2; exit 1; }

back="$(curl -sS -b "$jar" -c "$jar" -o /dev/null -D - "$action" \
  --data-urlencode "username=$user" --data-urlencode "password=$pass" \
  | tr -d '\r' | sed -n 's/^[Ll]ocation: //p' | head -1)"
[[ "$back" == http://127.0.0.1:* ]] || { echo "login refused for $user" >&2; exit 1; }
curl -sS -o /dev/null "$back"
