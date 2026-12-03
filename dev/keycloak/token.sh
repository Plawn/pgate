#!/usr/bin/env bash
# Dev helper: obtains tokens for a test user of the `pgate` realm exactly the
# way the CLI will — Authorization Code + PKCE on a loopback redirect — by
# driving the Keycloak login form with curl. Prints the token response (JSON).
#
#   dev/keycloak/token.sh alice            # password defaults to the username
#   dev/keycloak/token.sh carol | jq -r .access_token
#
# PGATE_CLIENT_ID and PGATE_REDIRECT_URI: another public client of the realm,
# as the web console (pgate-console, http://localhost:8080/console/auth/callback).
set -euo pipefail

user="${1:?usage: token.sh <user> [password]}"
pass="${2:-$user}"
base="${KEYCLOAK_URL:-http://localhost:8081}/realms/pgate/protocol/openid-connect"
client="${PGATE_CLIENT_ID:-pgate-cli}"
redirect="${PGATE_REDIRECT_URI:-http://127.0.0.1:${PGATE_LOOPBACK_PORT:-53682}/callback}"

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
verifier="$(openssl rand 48 | b64url)"
challenge="$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | b64url)"
state="$(openssl rand -hex 8)"

jar="$(mktemp)"
trap 'rm -f "$jar"' EXIT

page="$(curl -sS -c "$jar" -G "$base/auth" \
  --data-urlencode "client_id=$client" \
  --data-urlencode "response_type=code" \
  --data-urlencode "scope=openid" \
  --data-urlencode "redirect_uri=$redirect" \
  --data-urlencode "state=$state" \
  --data-urlencode "code_challenge=$challenge" \
  --data-urlencode "code_challenge_method=S256")"
action="$(printf '%s' "$page" | sed -n 's/.*<form[^>]*action="\([^"]*\)".*/\1/p' | head -1 | sed 's/&amp;/\&/g')"
[[ -n "$action" ]] || { echo "no login form (is Keycloak up, is the realm imported?)" >&2; printf '%s\n' "$page" | head -20 >&2; exit 1; }

location="$(curl -sS -b "$jar" -c "$jar" -o /dev/null -D - "$action" \
  --data-urlencode "username=$user" --data-urlencode "password=$pass" \
  | tr -d '\r' | sed -n 's/^[Ll]ocation: //p' | head -1)"
code="$(printf '%s' "$location" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')"
[[ -n "$code" ]] || { echo "login failed for $user (no authorization code)" >&2; exit 1; }

curl -sS "$base/token" \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "client_id=$client" \
  --data-urlencode "code=$code" \
  --data-urlencode "redirect_uri=$redirect" \
  --data-urlencode "code_verifier=$verifier"
echo
