#!/usr/bin/env bash
# The web console (docs/observability/console.md), for run.sh which sources this file: the
# page pgated serves, the login of its Keycloak client, what its token reads
# and what it is refused.
# shellcheck shell=bash disable=SC2154

# A token of the realm for the console, as its page gets one: Authorization
# Code + PKCE on the client pgated names. Nothing listens on the redirect
# address: the code is read from the redirection.
console_token() { # user
  local client="$1"
  PGATE_CLIENT_ID="$console_client" KEYCLOAK_URL="$keycloak" \
    PGATE_REDIRECT_URI="http://localhost:8080/console/auth/callback" \
    "$root/dev/keycloak/token.sh" "$client" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
}

console_status() { # token, method, path, [curl arguments…]
  local token="$1" method="$2" path="$3"
  shift 3
  curl -sS -o "$work/out/console.json" -w '%{http_code}' -X "$method" \
    -H "Authorization: Bearer $token" "$@" "http://localhost:$api_port$path"
}

console() {
  local api="http://localhost:$api_port" headers page status carol alice out=""

  # The page, at the address a browser and Keycloak use, and one of its routes.
  headers="$(curl -sS -D - -o "$work/out/console.html" "$api/console/" | tr -d '\r')"
  page="$(cat "$work/out/console.html")"
  if [[ "$page" == *"<title>pgate console</title>"* ]] \
    && grep -qi "^content-security-policy: .*connect-src 'self' $keycloak;" <<<"$headers" \
    && grep -qi '^x-frame-options: DENY' <<<"$headers" \
    && [[ "$(curl -sS "$api/console/audit")" == "$page" ]]; then
    record security direct console_page_served ok "$(wc -c <"$work/out/console.html" | tr -d ' ') bytes"
  else
    record security direct console_page_served fail "$(head -12 <<<"$headers" | tr '\n' ' ' | cut -c1-300)"
  fi

  console_client="$(curl -sS "$api/api/v1/console" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_id"])')" || console_client=""
  carol="$(console_token carol)" || carol=""
  alice="$(console_token alice)" || alice=""
  if [[ -n "$carol" && -n "$alice" ]]; then
    record security direct console_login ok "client $console_client"
  else
    record security direct console_login fail "no token for the client \"$console_client\""
    return
  fi

  status="$(console_status "$carol" GET /api/v1/admin/console)"
  if [[ "$status" == 200 ]] && grep -q '"username":"carol"' "$work/out/console.json"; then
    record security direct console_opened_for_admin ok
  else
    record security direct console_opened_for_admin fail "$status $(cut -c1-200 "$work/out/console.json")"
  fi
  status="$(console_status "$alice" GET /api/v1/admin/console)"
  record security direct console_closed_to_users "$([[ "$status" == 403 ]] && echo ok || echo fail)" "$status"

  # What the four pages read.
  status=""
  for path in sessions locks 'audit?event=cert_issued&limit=5' requests; do
    status+="$(console_status "$carol" GET "/api/v1/admin/$path") "
  done
  record security direct console_reads "$([[ "$status" == "200 200 200 200 " ]] && echo ok || echo fail)" "$status"

  # And nothing else, administrator or not.
  status="$(console_status "$carol" POST /api/v1/admin/locks -H 'Content-Type: application/json' \
    -d '{"user":"bob","reason":"e2e: from the console"}')"
  if [[ "$status" == 403 ]] && grep -q 'read-only' "$work/out/console.json" \
    && ! "$pgate" --profile carol admin locks | grep -q 'e2e: from the console'; then
    record security direct console_write_refused ok "$(cut -c1-120 "$work/out/console.json")"
  else
    record security direct console_write_refused fail "$status $(cut -c1-200 "$work/out/console.json")"
  fi
  for _ in $(seq 1 25); do
    out="$("$pgate" --profile carol admin audit --event console_write_refused --limit 1 --json 2>&1)" || true
    [[ "$out" == *"/api/v1/admin/locks"* ]] && break
    sleep 0.2
  done
  record security direct console_write_audited "$([[ "$out" == *"/api/v1/admin/locks"* ]] && echo ok || echo fail)" \
    "$(echo "$out" | cut -c1-200)"
}
