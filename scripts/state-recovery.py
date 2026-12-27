"""Upgrade a synthetic v13 store with Pyle and restore both snapshots in isolation."""
import hashlib
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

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


def boot_legacy(binary, db):
    """Prove that the previous binary opens the restored store, not just its HTTP port."""
    source = subprocess.check_output(
        ["git", "show", "52c8ff1e17b6c4140d0976b48b2ad4c7e6fdcbd2:crates/pgate-proxy/application.yaml"],
        cwd=ROOT, text=True)
    with tempfile.TemporaryDirectory(prefix="pgate-rollback-") as directory:
        work = Path(directory)
        local = (source.replace("host: 0.0.0.0", "host: 127.0.0.1")
                 .replace("port: 8080", "port: 18081")
                 .replace("0.0.0.0:6432", "127.0.0.1:16433")
                 .replace("pgated.crt", "pyled.crt").replace("pgated.key", "pyled.key")
                 .replace("../../dev/certs/", str(ROOT / "dev/certs") + "/"))
        (work / "application.yaml").write_text(local)
        binary = Path(binary).resolve(strict=True)
        subprocess.run([binary, "ca", "init", "--cert", "ca.crt", "--key", "ca.key"],
                       check=True, cwd=work, env={})
        env = {
            "PGATE_CA_CERT": str(work / "ca.crt"), "PGATE_CA_KEY": str(work / "ca.key"),
            "PGATE_KEYCLOAK_SYNC_SECRET": "",
            "PGATE_AUTH_ISSUER": "http://localhost:8081/realms/pyle",
            "PGATE_STORE_URL": f"postgres://pyle:pyle@localhost:5442/{db}",
        }
        process = subprocess.Popen([binary], cwd=work, env=env)
        try:
            for _ in range(120):
                if process.poll() is not None:
                    raise RuntimeError("legacy pgated exited during rollback")
                try:
                    with urllib.request.urlopen("http://127.0.0.1:18081/readyz", timeout=1) as r:
                        if r.status == 200:
                            break
                except (urllib.error.URLError, TimeoutError):
                    time.sleep(0.25)
            else:
                raise TimeoutError("legacy pgated did not become ready")
            if query("pyle", f"SELECT count(*) FROM pg_stat_activity WHERE datname='{db}'") == "0":
                raise RuntimeError("legacy pgated has no connection to the restored database")
            validate(db, 13)
            print("legacy pgated ready on the restored v13 database")
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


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
        return db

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
        restored = restore(before, 13)
        if binary := os.environ.get("PGATE_LEGACY_BIN"):
            boot_legacy(binary, restored)
        print(f"v13 -> v{latest}, backup, restore and v13 rollback verified")
    finally:
        for db in reversed(created):
            pg("dropdb", "-U", "pyle", db)


if __name__ == "__main__":
    main()
