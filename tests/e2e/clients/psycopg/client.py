"""psycopg 3 (libpq). Connection: the PG* environment."""
import os
import threading
import time

import psycopg

T = os.environ["E2E_PREFIX"]
ROWS = int(os.environ.get("E2E_COPY_ROWS", "200000"))
PAD = "0" * 64


def result(scenario, status, detail=""):
    print(f"RESULT {scenario} {status} {' '.join(str(detail).split())[:200]}", flush=True)


def scenario(run):
    try:
        result(run.__name__, "ok", run() or "")
    except Exception as error:  # noqa: BLE001 - every failure is a result
        result(run.__name__, "fail", f"{type(error).__name__}: {error}")


def connect(**options):
    return psycopg.connect("", **options)


def simple():
    with connect() as conn:
        assert conn.execute("select 1+1").fetchone()[0] == 2


def prepared():
    with connect() as conn:
        for a in range(3):
            row = conn.execute("select %s::int + %s::int", (a, 40), prepare=True).fetchone()
            assert row[0] == a + 40
        row = conn.execute("select %s::int8 * 2", (21,), prepare=True, binary=True).fetchone()
        assert row[0] == 42


def transaction():
    with connect() as conn:
        conn.execute(f"drop table if exists {T}_tx")
        conn.execute(f"create table {T}_tx (id int primary key, v text)")
        conn.commit()
        conn.execute(f"insert into {T}_tx values (1, 'lost')")
        conn.rollback()
        with conn.transaction():
            conn.execute(f"insert into {T}_tx values (2, 'kept')")
        assert conn.execute(f"select array_agg(v) from {T}_tx").fetchone()[0] == ["kept"]


def copy():
    with connect() as conn, conn.cursor() as cur:
        cur.execute(f"drop table if exists {T}_copy")
        cur.execute(f"create table {T}_copy (id int, payload text)")
        with cur.copy(f"copy {T}_copy from stdin") as stream:
            for i in range(ROWS):
                stream.write_row((i, PAD))
        with cur.copy(f"copy {T}_copy to stdout") as stream:
            back = sum(1 for _ in stream.rows())
        assert back == ROWS, f"{back} rows back"
    return f"{ROWS} rows each way"


def notify():
    with connect(autocommit=True) as listener, connect(autocommit=True) as sender:
        listener.execute(f"listen {T}_ch")
        sender.execute(f"notify {T}_ch, 'hello'")
        got = [n.payload for n in listener.notifies(timeout=10, stop_after=1)]
        assert got == ["hello"], got


def cancel():
    with connect() as conn:
        threading.Timer(1.0, conn.cancel_safe).start()
        start = time.monotonic()
        try:
            conn.execute("select pg_sleep(30)")
        except psycopg.errors.QueryCanceled:
            assert time.monotonic() - start < 15
            return
        raise AssertionError("the query was not cancelled")


for run in (simple, prepared, transaction, copy, notify, cancel):
    scenario(run)
