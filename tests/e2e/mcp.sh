#!/usr/bin/env bash
# `pgate mcp` against the real pgated and the demo database (docs/usage/mcp.md),
# for run.sh which sources this file: an agent, played by mcp.py, greets the
# server, reads the databases and a table, queries, is refused what writes
# and what its user may not open, and its sessions are found in the audit
# trail under the name of the agent.
# shellcheck shell=bash disable=SC2154

mcp_project="$work/mcp-project"
mcp_seen="$work/out/mcp.json"

# `mcp_case <scenario> <python condition on r>`: r is what mcp.py printed.
mcp_case() {
  local scenario="$1" condition="$2" detail
  if detail="$(python3 -c "import json,sys
r = json.load(open(sys.argv[1]))
if not ($condition): sys.exit(1)
print(json.dumps(r.get(sys.argv[2].removeprefix('mcp_'), ''))[:160])" "$mcp_seen" "$scenario" 2>&1)"; then
    record security direct "$scenario" ok "$detail"
  else
    record security direct "$scenario" fail "$(tail -1 <<<"$detail" | cut -c1-200) $(cut -c1-300 "$mcp_seen")"
  fi
}

mcp() {
  local out=""

  # alice holds demo_ro, may ask for demo_rw, and has no access to e2e.
  mkdir -p "$mcp_project"
  cat >"$mcp_project/.pgate.toml" <<TOML
server = "http://localhost:$api_port"
database = "demo"
role = "demo_ro"
TOML
  (cd "$mcp_project" && python3 "$here/mcp.py" e2e-agent "$pgate" --profile alice mcp) \
    >"$mcp_seen" 2>"$work/out/mcp.err" <<'CALLS' || true
databases list_databases {}
schema describe_schema {"table": "widgets"}
rows query {"sql": "select id, name from widgets order by id"}
pid query {"sql": "select pg_backend_pid()"}
pid_again query {"sql": "select pg_backend_pid()"}
limit query {"sql": "select * from widgets", "limit": 2}
write query {"sql": "insert into widgets (name) values ('e2e')"}
sql_error query {"sql": "select * from no_such_table"}
timeout query {"sql": "select pg_sleep(5)", "timeout_secs": 1}
after query {"sql": "select current_user"}
denied query {"sql": "select 1", "database": "e2e"}
role_denied query {"sql": "select 1", "role": "demo_rw"}
step_up query {"sql": "select 1", "database": "vault"}
requests list_requests {}
CALLS
  [[ -s "$mcp_seen" ]] || echo "{\"failed\": $(python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' <"$work/out/mcp.err")}" >"$mcp_seen"

  mcp_case mcp_hello 'r["hello"]["serverInfo"]["name"] == "pgate" and r["hello"]["protocolVersion"] == "2025-06-18"
    and "tools" in r["hello"]["capabilities"] and r["exit"] == 0'
  mcp_case mcp_tools 'r["tools"] == ["list_databases", "describe_schema", "query", "list_requests", "request_access"]'
  mcp_case mcp_databases 'not r["databases"]["error"]
    and {d["name"]: d["roles"] for d in r["databases"]["d"]["databases"]}["demo"] == ["demo_ro"]
    and r["databases"]["d"]["project"]["default"] == "demo"'
  mcp_case mcp_schema 'not r["schema"]["error"]
    and [t["name"] for s in r["schema"]["d"]["schemas"] for t in s["tables"]] == ["widgets"]
    and r["schema"]["d"]["schemas"][0]["tables"][0]["primary_key"] == ["id"]'
  mcp_case mcp_rows 'not r["rows"]["error"] and r["rows"]["d"]["role"] == "demo_ro" and r["rows"]["d"]["read_only"]
    and r["rows"]["d"]["row_count"] == 3 and r["rows"]["d"]["rows"][0] == [1, "sprocket"]'
  # One session for the calls of an agent on a database.
  mcp_case mcp_pid_again 'not r["pid"]["error"] and r["pid"]["d"]["rows"] == r["pid_again"]["d"]["rows"]'
  mcp_case mcp_limit 'r["limit"]["d"]["truncated"] and r["limit"]["d"]["row_count"] == 2'
  mcp_case mcp_write 'r["write"]["error"] and "SQLSTATE 25006" in r["write"]["text"]
    and "What to do: this server only reads" in r["write"]["text"]'
  mcp_case mcp_sql_error 'r["sql_error"]["error"] and "SQLSTATE 42P01" in r["sql_error"]["text"]'
  mcp_case mcp_timeout 'r["timeout"]["error"] and "raise `timeout_secs`" in r["timeout"]["text"]'
  mcp_case mcp_after 'not r["after"]["error"] and r["after"]["d"]["rows"] == [["demo_ro"]]'
  mcp_case mcp_denied 'r["denied"]["error"] and r["denied"]["text"].startswith("denied: ")
    and "Do not retry" in r["denied"]["text"]'
  mcp_case mcp_role_denied 'r["role_denied"]["error"] and r["role_denied"]["text"].startswith("denied: ")
    and "call `request_access`" in r["role_denied"]["text"] and "`demo_rw`" in r["role_denied"]["text"]'
  mcp_case mcp_step_up 'r["step_up"]["error"] and r["step_up"]["text"].startswith("step_up_required: ")
    and "! pgate login --step-up vault" in r["step_up"]["text"]'
  mcp_case mcp_requests 'not r["requests"]["error"] and isinstance(r["requests"]["d"]["requests"], list)'

  # Nobody logged in: the agent is told whom to ask.
  python3 "$here/mcp.py" e2e-agent "$pgate" --profile nobody-here mcp \
    >"$mcp_seen" 2>"$work/out/mcp.err" <<<'not_logged_in query {"sql": "select 1", "database": "demo"}' || true
  [[ -s "$mcp_seen" ]] || echo '{}' >"$mcp_seen"
  mcp_case mcp_not_logged_in 'r["not_logged_in"]["error"] and "! pgate login" in r["not_logged_in"]["text"]'

  # What the sessions said they are, as the audit trail keeps it.
  for _ in $(seq 1 25); do
    out="$("$pgate" --profile carol admin audit --event pg_session_start --user alice \
      --database demo --limit 100 --json 2>&1)" || true
    python3 -c 'import json,sys
d = json.load(sys.stdin)
sys.exit(0 if any(e["detail"].get("application_name") == "pgate-mcp/e2e-agent" for e in d["events"]) else 1)' \
      <<<"$out" 2>/dev/null && break
    out="not found: $out"
    sleep 0.2
  done
  record security direct mcp_audited \
    "$([[ "$out" == "not found: "* ]] && echo fail || echo ok)" "$(cut -c1-200 <<<"$out")"
}
