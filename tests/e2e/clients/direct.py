"""Direct mTLS smoke tests for the disposable gateway.sh stack, without the SDK."""

import json
import ssl
import sys
from pathlib import Path

import psycopg
import pymysql
from clickhouse_driver import Client


def main(work, pg, mysql, native):
    profile = work / "home/profiles/desktop"
    generation = json.loads((profile / "profile.json").read_text())["generation"]
    credentials = profile / "generations" / generation
    key = str(credentials / "key.pem")
    cert = str(credentials / "cert.pem")
    ca = str(work / "server.crt")
    host = "127.0.0.1"
    user = "demo_ro"

    with psycopg.connect(
        host=host, port=pg, user=user, dbname="demo", connect_timeout=5,
        sslmode="verify-full", sslrootcert=ca, sslcert=cert, sslkey=key,
    ) as conn:
        assert conn.execute("SELECT current_database(), current_user").fetchone() == ("demo", user)
    print("Psycopg direct mTLS OK", flush=True)

    context = ssl.create_default_context(cafile=ca)
    context.load_cert_chain(cert, key)
    with pymysql.connect(
        host=host, port=mysql, user=user, database="warehouse", ssl=context,
        connect_timeout=5, read_timeout=10, autocommit=True,
    ) as conn, conn.cursor() as cursor:
        cursor.execute("SELECT DATABASE(), 42")
        assert cursor.fetchone() == ("demo", 42)
    print("PyMySQL direct mTLS OK", flush=True)

    for compression in (False, "lz4"):
        client = Client(
            host=host, port=native, database="events_native", user=user,
            secure=True, verify=True, ca_certs=ca, certfile=cert, keyfile=key,
            compression=compression, connect_timeout=5, send_receive_timeout=10,
        )
        try:
            assert client.execute("SELECT currentDatabase(), currentUser()") == [("default", user)]
            rows = client.execute("SELECT number FROM numbers(100000) ORDER BY number")
            assert len(rows) == 100000 and rows[0] == (0,) and rows[-1] == (99999,)
        finally:
            client.disconnect()
        print(f"ClickHouse Native direct mTLS, compression={compression} OK", flush=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]), *map(int, sys.argv[2:]))
