//! `pgate db env` and `pgate db connect`: what is handed to libpq and psql.

mod common;

use serde_json::json;

use common::tunnel::*;
use common::*;

#[test]
fn env_prints_the_libpq_environment() {
    let stub = Stub::start();
    let home = Home::new("db-env");
    assert_fails_as(&home.run(&["db", "env", "demo"]), 3, "not logged in");

    stub.state().proxy = json!({
        "host": "pg.example.com",
        "port": 6432,
        "ca": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    });
    assert_success(&home.login(&stub, &[]));
    let dir = active_generation(&profile_path(&home, &stub));
    let dir = dir.display();

    let env = home.run(&["db", "env", "my db", "--role", "demo_rw"]);
    assert_success(&env);
    assert_eq!(
        text(&env.stdout),
        format!(
            "export PGHOST=pg.example.com\n\
             export PGPORT=6432\n\
             export PGDATABASE='my db'\n\
             export PGUSER=demo_rw\n\
             export PGSSLMODE=verify-full\n\
             export PGSSLCERT={dir}/cert.pem\n\
             export PGSSLKEY={dir}/key.pem\n\
             export PGSSLROOTCERT={dir}/server-ca.pem\n"
        )
    );

    // A server with a certificate from a public CA hands out none: the next
    // login forgets the old one, and libpq is sent to the system store.
    stub.state().proxy = json!({ "host": null, "port": 5432, "ca": null });
    assert_success(&home.run(&["login"]));
    let env = text(&home.run(&["db", "env", "demo"]).stdout);
    assert!(env.contains("export PGHOST=127.0.0.1\n"), "{env}");
    assert!(env.contains("export PGUSER=alice\n"), "{env}");
    assert!(env.contains("export PGSSLROOTCERT=system\n"), "{env}");

    // Nothing to evaluate once the certificate is dead.
    expire_certificate(&home, &stub);
    let expired = home.run(&["db", "env", "demo"]);
    assert_fails_as(
        &expired,
        3,
        "your certificate has expired: run `pgate login`",
    );
    assert!(expired.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn connect_hands_the_certificate_to_psql() {
    use std::os::unix::fs::PermissionsExt;

    let stub = Stub::start();
    let home = Home::new("db-connect");
    stub.state().proxy = json!({ "host": null, "port": 6432, "ca": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" });
    assert_success(&home.login(&stub, &[]));
    let dir = active_generation(&profile_path(&home, &stub));
    let dir = dir.display();

    // A psql that tells what it was given.
    let bin = home.0.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let psql = bin.join("psql");
    std::fs::write(
        &psql,
        "#!/bin/sh\nprintf 'arg:%s\\n' \"$@\"\n/usr/bin/env | /usr/bin/grep '^PG' | /usr/bin/grep -v '^PGATE' | /usr/bin/sort\nexit 3\n",
    )
    .unwrap();
    std::fs::set_permissions(&psql, std::fs::Permissions::from_mode(0o755)).unwrap();

    let ran = home
        .pgate(&["db", "connect", "demo", "--", "-c", "select 1"])
        .env("PATH", &bin)
        .env("PGPASSWORD", "leftover")
        .env("PGHOSTADDR", "10.0.0.1")
        .output()
        .unwrap();
    assert_eq!(
        text(&ran.stdout),
        format!(
            "arg:-c\n\
             arg:select 1\n\
             PGDATABASE=demo\n\
             PGHOST=127.0.0.1\n\
             PGPORT=6432\n\
             PGSSLCERT={dir}/cert.pem\n\
             PGSSLKEY={dir}/key.pem\n\
             PGSSLMODE=verify-full\n\
             PGSSLROOTCERT={dir}/server-ca.pem\n\
             PGUSER=alice\n"
        ),
        "{}",
        text(&ran.stderr)
    );
    // psql took our place: its exit status is ours.
    assert_eq!(ran.status.code(), Some(3));

    let ran = home
        .pgate(&["db", "connect", "demo", "--role", "demo_ro"])
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert!(text(&ran.stdout).contains("PGUSER=demo_ro\n"));

    // No psql on this machine.
    std::fs::remove_file(&psql).unwrap();
    let missing = home
        .pgate(&["db", "connect", "demo"])
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert_fails_with(&missing, "psql was not found in your PATH");

    expire_certificate(&home, &stub);
    assert_fails_as(
        &home.run(&["db", "connect", "demo"]),
        3,
        "your certificate has expired: run `pgate login`",
    );
}
