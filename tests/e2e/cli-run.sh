#!/usr/bin/env bash
# `pgate run` against the real pgated (docs/usage/cli-run.md), for run.sh which
# sources this file after cli-agent.sh, whose agent_case it uses: what the
# command finds in its environment, a query through each URL, the Rust
# clients of the suite started by `pgate run`, the exit code, the databases
# that start nothing, and the application_name the audit trail keeps.
# shellcheck shell=bash disable=SC2154,SC2016

run_project="$work/run-project"

in_project() { (cd "$run_project" && "$@"); }

# Runs a Rust client of the suite as the command of `pgate run`: it reads
# the PG* variables, and nothing tells it where pgated is.
run_rust_client() { # client
  local client="$1" log="$work/out/run-$1.log" prefix
  prefix="$(echo "run_$1" | tr -c 'a-z0-9\n' '_')"
  E2E_PREFIX="$prefix" E2E_COPY_ROWS=2000 "$pgate" --profile bob run e2e --role e2e_rw -- \
    "$rust_client" "$client" >"$log" 2>&1 || true
  if grep -q '^RESULT' "$log" && ! grep -qE '^RESULT [^ ]+ fail' "$log"; then
    record security direct "run_client_${client//-/_}" ok "$(grep -c '^RESULT' "$log") scenarios"
  else
    record security direct "run_client_${client//-/_}" fail \
      "$(grep -E '^RESULT [^ ]+ fail' "$log" | head -2 | tr '\n' ' ' | cut -c1-300)$(tail -2 "$log" | tr '\n' ' ' | cut -c1-200)"
  fi
}

cli_run() {
  local alice=("$pgate" --profile alice) bob=("$pgate" --profile bob) out="" client
  local query="python3 $here/pgquery.py"

  # One database: its URL, the PG* of the tunnel, no certificate.
  agent_case run_env 0 \
    '^postgresql://e2e_rw@127\.0\.0\.1:[0-9]+/e2e\?sslmode=disable 127\.0\.0\.1 e2e e2e_rw disable none$' -- \
    env PGSSLCERT=/elsewhere/cert.pem "${bob[@]}" run e2e --role e2e_rw -- \
    sh -c 'test -n "$PGPASSWORD" && echo "${DATABASE_URL%:*@*}@${DATABASE_URL#*@} $PGHOST $PGDATABASE $PGUSER $PGSSLMODE ${PGSSLCERT-none}"'
  agent_case run_query 0 '^e2e e2e_rw$' -- \
    "${bob[@]}" run e2e --role e2e_rw -- \
    sh -c "$query \"\$DATABASE_URL\" 'select current_database(), current_user'"

  # The databases of a project file, each behind its variable.
  mkdir -p "$run_project"
  cat >"$run_project/.pgate.toml" <<EOF
server = "http://localhost:$api_port"

[databases.main]
database = "e2e"
role = "e2e_rw"
default = true

[databases.demo]
database = "demo"
role = "demo_rw"
EOF
  agent_case run_project 0 '^e2e e2e_rw / demo demo_rw 3 / e2e$' -- \
    in_project "${bob[@]}" run -- sh -c "
      echo \"\$($query \"\$DATABASE_URL\" 'select current_database(), current_user') /\
 \$($query \"\$DEMO_DATABASE_URL\" 'select current_database(), current_user, count(*) from widgets') /\
 \$PGDATABASE\""
  agent_case run_project_one 0 '^none demo demo_rw$' -- \
    in_project "${bob[@]}" run demo -- \
    sh -c 'echo "${DATABASE_URL-none} $PGDATABASE $PGUSER"'

  for client in tokio-postgres sqlx; do
    [[ -n "$rust_client" && " $clients " == *" $client "* ]] && run_rust_client "$client"
  done

  # pgate ends as the command does; a closed database starts nothing.
  agent_case run_exit_code 9 'pgate: e2e as e2e_rw in DATABASE_URL' -- \
    "${bob[@]}" run e2e --role e2e_rw -- sh -c 'exit 9'
  agent_case run_denied 4 'nothing was started' -- \
    "${alice[@]}" run e2e -- sh -c 'echo started'
  agent_case run_role_denied 4 'nothing was started: role .demo_rw. on .demo.' -- \
    "${alice[@]}" run demo --role demo_rw -- sh -c 'echo started'
  agent_case run_step_up 6 'nothing was started.*pgate login --step-up vault' -- \
    "${alice[@]}" run demo vault -- sh -c 'echo started'
  agent_case run_usage 2 'usage|required' -- "${alice[@]}" run demo

  # What the sessions said they are, as the audit trail keeps it.
  for _ in $(seq 1 25); do
    out="$("$pgate" --profile carol admin audit --event pg_session_start --user bob \
      --database e2e --limit 100 --json 2>&1)" || true
    python3 -c 'import json,sys
d = json.load(sys.stdin)
sys.exit(0 if any(e["detail"].get("application_name", "").startswith("pgate-cli/run") for e in d["events"]) else 1)' \
      <<<"$out" 2>/dev/null && break
    out="not found: $out"
    sleep 0.2
  done
  record security direct run_audited \
    "$([[ "$out" == "not found: "* ]] && echo fail || echo ok)" "$(cut -c1-200 <<<"$out")"
}
