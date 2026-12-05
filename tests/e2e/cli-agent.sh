#!/usr/bin/env bash
# `pgate db query` and `pgate db schema` against the real pgated and the demo
# database (docs/usage/cli.md, docs/usage/cli-json.md), for run.sh which sources this
# file: what a script or an agent reads, its exit codes, the limits of a
# query, and the application_name the audit trail keeps.
# shellcheck shell=bash disable=SC2154

# `agent_case <scenario> <exit code> <words expected> -- command…`: the
# command ends with that code and says those words, on stdout or stderr.
agent_case() {
  local scenario="$1" code="$2" expected="$3" out status=0
  shift 4
  out="$("$@" 2>&1)" || status=$?
  if [[ "$status" == "$code" ]] && grep -qiE -- "$expected" <<<"$out"; then
    record security direct "$scenario" ok "exit $status: $(grep -iE -- "$expected" <<<"$out" | head -1 | cut -c1-140)"
  else
    record security direct "$scenario" fail "exit $status: $(tr '\n' ' ' <<<"$out" | cut -c1-300)"
  fi
}

# `agent_json <scenario> <python condition on d> -- command…`: the command
# succeeds and prints one document for which the condition holds.
agent_json() {
  local scenario="$1" condition="$2" out status=0
  shift 3
  out="$("$@" 2>"$work/out/$scenario.err")" || status=$?
  if [[ "$status" == 0 ]] && python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if ($condition) else 1)" <<<"$out"; then
    record security direct "$scenario" ok "$(cut -c1-160 <<<"$out")"
  else
    record security direct "$scenario" fail "exit $status: $(cat "$work/out/$scenario.err" <(echo "$out") | tr '\n' ' ' | cut -c1-300)"
  fi
}

cli_agent() {
  local alice=("$pgate" --profile alice) out=""

  # A table for a person; alice holds demo_ro only, the role taken for her.
  agent_case agent_query_table 0 'sprocket' -- \
    "${alice[@]}" db query demo 'select id, name from widgets order by id'
  agent_json agent_query_json \
    'd["version"] == 1 and d["role"] == "demo_ro" and d["read_only"] and not d["truncated"]
     and [c["type"] for c in d["columns"]] == ["int4", "text"] and d["row_count"] == 3
     and d["rows"][0][0] == 1 and d["rows"][0][1] == "sprocket" and d["rows_affected"] is None' -- \
    "${alice[@]}" --json db query demo 'select id, name from widgets order by id'
  agent_json agent_query_limit \
    'd["truncated"] and d["row_count"] == 2 and d["limit"] == 2 and len(d["rows"]) == 2' -- \
    "${alice[@]}" --json db query demo 'select * from widgets' --limit 2
  agent_case agent_query_limit_said 0 'limit' -- \
    "${alice[@]}" db query demo 'select * from widgets' --limit 1

  # The limits of a query: read only, the time, one statement.
  agent_case agent_query_read_only 1 'read-only.*|--write' -- \
    "${alice[@]}" db query demo "insert into widgets (name) values ('e2e')"
  agent_case agent_query_timeout 1 'statement timeout' -- \
    "${alice[@]}" db query demo 'select pg_sleep(5)' --timeout 1s
  agent_case agent_query_one_statement 1 'one statement' -- \
    "${alice[@]}" db query demo 'select 1; select 2'
  agent_case agent_query_sql_error 1 '42P01|does not exist' -- \
    "${alice[@]}" --json db query demo 'select * from no_such_table'

  # --write commits, for a role that may write.
  agent_json agent_query_write \
    'not d["read_only"] and d["rows_affected"] == 0 and d["columns"] == [] and d["role"] == "demo_rw"' -- \
    "$pgate" --profile bob --json db query demo 'update widgets set name = name where false' \
    --role demo_rw --write

  # The description of a table.
  agent_json agent_schema_json \
    '[t["name"] for s in d["schemas"] for t in s["tables"]] == ["widgets"]
     and [s["name"] for s in d["schemas"]] == ["public"]
     and d["schemas"][0]["tables"][0]["primary_key"] == ["id"]
     and [c["name"] for c in d["schemas"][0]["tables"][0]["columns"]][:2] == ["id", "name"]' -- \
    "${alice[@]}" --json db schema demo widgets
  agent_case agent_schema_table 0 'widgets' -- "${alice[@]}" db schema demo
  agent_case agent_schema_unknown 1 'no table or view' -- \
    "${alice[@]}" db schema demo no_such_table

  # The exit codes of docs/usage/cli.md.
  agent_case agent_exit_denied 4 'not allowed|denied' -- \
    "${alice[@]}" db query e2e 'select 1'
  agent_case agent_exit_step_up 6 'pgate login --step-up vault' -- \
    "${alice[@]}" db query vault 'select 1'
  agent_case agent_exit_usage 2 'SQL|usage' -- "${alice[@]}" db query
  agent_case agent_exit_not_logged_in 3 'pgate login' -- \
    "$pgate" --profile nobody-here db query demo 'select 1'

  # What the session said it is, as the audit trail keeps it.
  for _ in $(seq 1 25); do
    out="$("$pgate" --profile carol admin audit --event pg_session_start --user alice \
      --database demo --limit 50 --json 2>&1)" || true
    python3 -c 'import json,sys
d = json.load(sys.stdin)
sys.exit(0 if any(e["detail"].get("application_name") == "pgate-cli/query" for e in d["events"]) else 1)' \
      <<<"$out" 2>/dev/null && break
    out="not found: $out"
    sleep 0.2
  done
  record security direct agent_query_audited \
    "$([[ "$out" == "not found: "* ]] && echo fail || echo ok)" "$(cut -c1-200 <<<"$out")"
}
