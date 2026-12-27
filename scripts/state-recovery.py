"""Upgrade a synthetic v13 store with Pyle and restore both snapshots in isolation."""
import hashlib
import os
from pathlib import Path
import secrets
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PG = ["docker", "compose", "exec", "-T", "postgres-state"]


def pg(*args, data=b""):
    return subprocess.check_output([*PG, *args], input=data, cwd=ROOT)


def query(db, sql):
    return pg("psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-U", "pyle", "-d", db,
              data=sql.encode()).decode().strip()


def legacy(db):
    # Reconstruct the historical SQLx ledger from pinned pgate migrations.
    query(db, """CREATE TABLE _sqlx_migrations (
        version bigint PRIMARY KEY, description text NOT NULL,
        installed_on timestamptz NOT NULL DEFAULT now(), success boolean NOT NULL,
        checksum bytea NOT NULL, execution_time bigint NOT NULL);""")
    manifest = ROOT / "tests/contracts/state-0013.sha384"
    for version, line in enumerate(manifest.read_text().splitlines(), 1):
        digest, name = line.split()
        sql = (ROOT / "crates/pyle-proxy/migrations" / name).read_bytes()
        if int(name[:4]) != version or hashlib.sha384(sql).hexdigest() != digest:
            raise RuntimeError(f"migration changed since 52c8ff1: {name}")
        label = name[5:-4].replace("_", " ")
        query(db, sql.decode() + f"""
            INSERT INTO _sqlx_migrations(version,description,success,checksum,execution_time)
            VALUES ({version},'{label}',true,decode('{digest}','hex'),0);""")
    query(db, """
        INSERT INTO pgate_locks(sub,reason,author) VALUES ('legacy','expired','ops');
        INSERT INTO pgate_audit(at,instance,event,sub,detail)
            VALUES (now(),'before','identity_locked','legacy','{}');""")


def validate(db, version):
    result = query(db, """
        SELECT max(version) FROM _sqlx_migrations WHERE success;
        SELECT reason FROM pgate_locks WHERE sub='legacy';
        SELECT event FROM pgate_audit WHERE sub='legacy';
        SELECT count(*) FROM pgate_audit WHERE delivery_id IS NOT NULL;
    """ if version > 13 else """
        SELECT max(version) FROM _sqlx_migrations WHERE success;
        SELECT reason FROM pgate_locks WHERE sub='legacy';
        SELECT event FROM pgate_audit WHERE sub='legacy';
        SELECT count(*) FROM information_schema.columns
          WHERE table_name='pgate_audit' AND column_name='delivery_id';
    """)
    wanted = [str(version), "expired", "identity_locked", "2" if version > 13 else "0"]
    if result.splitlines() != wanted:
        raise RuntimeError(f"unexpected recovery result in {db}: {result}")


def main():
    created = []

    def fresh():
        name = "pyle_recovery_" + secrets.token_hex(8)
        pg("createdb", "-U", "pyle", name)
        created.append(name)
        return name

    def snapshot(db):
        return pg("pg_dump", "-Fc", "-U", "pyle", db)

    def restore(backup, version):
        db = fresh()
        pg("pg_restore", "--exit-on-error", "-U", "pyle", "-d", db, data=backup)
        validate(db, version)

    try:
        db = fresh()
        legacy(db)
        validate(db, 13)
        before = snapshot(db)
        # Exercise Store::connect with the embedded SQLx migrations, including
        # checksum validation and delivery across a simulated lost ACK.
        env = dict(os.environ, PYLE_TEST_STORE_URL=f"postgres://pyle:pyle@localhost:5442/{db}")
        result = subprocess.check_output(
            ["cargo", "test", "--locked", "-p", "pyle-proxy", "--lib",
             "audit_restart_after_lost_ack_delivers_exactly_once", "--", "--ignored"],
            env=env, cwd=ROOT, text=True)
        if "1 passed;" not in result:
            raise RuntimeError(result)
        latest = max(int(p.name[:4]) for p in (ROOT / "crates/pyle-proxy/migrations").glob("*.sql"))
        validate(db, latest)
        restore(snapshot(db), latest)
        restore(before, 13)
        print(f"v13 -> v{latest}, backup, restore and v13 rollback verified")
    finally:
        for db in reversed(created):
            pg("dropdb", "-U", "pyle", db)


if __name__ == "__main__":
    main()
