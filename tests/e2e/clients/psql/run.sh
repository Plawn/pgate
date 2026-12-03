#!/bin/sh
# psql, pg_dump and pg_restore (libpq). Connection: the PG* environment.
set -u
t="${E2E_PREFIX}"
rows="${E2E_COPY_ROWS:-200000}"
# Startup options travel through pgated like the rest of the startup packet.
export PGOPTIONS="-c client_min_messages=warning"

result() { echo "RESULT $1 $2 $(echo "${3:-}" | tr '\n' ' ' | cut -c1-200)"; }
q() { psql -X -q -v ON_ERROR_STOP=1 -At "$@"; }
check() { # scenario, expected, actual
  if [ "$2" = "$3" ]; then result "$1" ok; else result "$1" fail "expected '$2', got '$3'"; fi
}

check simple 2 "$(q -c 'select 1+1' 2>&1)"

out="$(q 2>&1 <<'SQL'
select $1::int + $2::int \bind 40 2 \g
prepare e2e_double (int) as select $1 * 2;
execute e2e_double(21);
execute e2e_double(4);
SQL
)"
check prepared "42 42 8" "$(echo $out)"

out="$(q 2>&1 <<SQL
drop table if exists ${t}_tx;
create table ${t}_tx (id int primary key, v text);
begin; insert into ${t}_tx values (1, 'lost'); rollback;
begin; insert into ${t}_tx values (2, 'kept'); commit;
select string_agg(v, ',') from ${t}_tx;
SQL
)"
check transaction kept "$out"

q -c "drop table if exists ${t}_copy" -c "create table ${t}_copy (id int, payload text)" >/dev/null 2>&1
pad="$(printf '%064d' 0)"
err="$(seq 1 "$rows" | awk -v p="$pad" '{print $1 "\t" p}' | q -c "\\copy ${t}_copy from stdin" 2>&1)"
back="$(q -c "\\copy ${t}_copy to stdout" 2>&1 | wc -l | tr -d ' ')"
if [ "$back" = "$rows" ]; then result copy ok "$rows rows each way"; else result copy fail "$back rows back. $err"; fi

(sleep 2; q -c "notify ${t}_ch, 'hello'" >/dev/null 2>&1) &
out="$(psql -X -v ON_ERROR_STOP=1 -At -c "listen ${t}_ch" -c 'select pg_sleep(4)' -c 'select 1' 2>&1)"
wait
case "$out" in
  *'with payload "hello" received'*) result notify ok ;;
  *) result notify fail "$out" ;;
esac

start="$(date +%s)"
out="$(timeout -s INT 2 psql -X -v ON_ERROR_STOP=1 -c 'select pg_sleep(30)' 2>&1)"
took=$(( $(date +%s) - start ))
case "$out" in
  *'canceling statement due to user request'*)
    if [ "$took" -lt 15 ]; then result cancel ok; else result cancel fail "took ${took}s"; fi ;;
  *) result cancel fail "$out" ;;
esac

dump=/tmp/e2e.dump
if err="$(pg_dump -Fc -t "${t}_copy" -f "$dump" 2>&1)" &&
   q -c "drop table ${t}_copy" >/dev/null 2>&1 &&
   err="$(pg_restore --no-owner -d "$PGDATABASE" "$dump" 2>&1)"; then
  back="$(q -c "select count(*) from ${t}_copy" 2>&1)"
  if [ "$back" = "$rows" ]; then result dump_restore ok "$(du -k "$dump" | cut -f1) kB"; else result dump_restore fail "$back rows restored"; fi
else
  result dump_restore fail "$err"
fi
