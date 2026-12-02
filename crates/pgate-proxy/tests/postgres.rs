//! `psql` through the proxy to the development target database
//! (`docker compose up -d`): the real SCRAM exchange, the real protocol.
//!
//! Ignored by default, since it needs the docker-compose stack and `psql`:
//!
//! ```sh
//! cargo test -p pgate-proxy --test postgres -- --ignored
//! ```
#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::pg::*;
use pgate_common::Identity;
use pgate_proxy::config::{
    DatabaseSettings, ListenerSettings, PolicyRule, RoleSettings, UpstreamTls,
};
use pgate_proxy::pg::upstream::{Target, Targets};
use pgate_proxy::policy::Policy;

/// A proxy in front of the docker-compose target, and what `psql` needs to
/// go through it as one user.
struct Setup {
    server: Server,
    dir: PathBuf,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Setup {
    async fn new(test: &str, passwords: [(&str, &str); 2]) -> Self {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let ca = std::fs::read_to_string(format!("{root}/dev/certs/target-ca.crt"))
            .expect("run ./dev/gen-certs.sh first");
        let mut settings = DatabaseSettings::plaintext("localhost", 5441);
        settings.tls = UpstreamTls::VerifyFull;
        for (role, password) in passwords {
            let password = Some(password.to_owned());
            settings
                .roles
                .insert(role.into(), RoleSettings { password });
        }
        let targets = Targets::new([Target::new("demo", &settings, Some(&ca)).unwrap()]);
        let rule = PolicyRule {
            group: "db-app-write".into(),
            database: "demo".into(),
            roles: vec!["demo_ro".into(), "demo_rw".into()],
        };
        let policy = Policy::new(vec![rule], &targets).unwrap();
        let server = Server::start_full(ListenerSettings::default(), targets, policy).await;

        let bob = Identity::new("sub-bob", "bob", ["db-app-write"]);
        let cert = server.login(&bob);
        let dir = std::env::temp_dir().join(format!("pgate-psql-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cert.pem"), &cert.cert_pem).unwrap();
        std::fs::write(dir.join("key.pem"), &cert.key_pem).unwrap();
        // libpq refuses a key others can read.
        std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        std::fs::write(dir.join("server.pem"), &server.server_cert).unwrap();
        Self { server, dir }
    }

    fn psql(&self, role: &str) -> Command {
        let file = |name: &str| self.dir.join(name).display().to_string();
        let mut command = Command::new("psql");
        command
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("PGCONNECT_TIMEOUT", "10")
            // Messages are matched below: not in the language of the machine.
            .env("LC_ALL", "C")
            .arg(format!(
                "host=localhost port={} dbname=demo user={role} sslmode=verify-full \
                 sslrootcert={} sslcert={} sslkey={}",
                self.server.addr.port(),
                file("server.pem"),
                file("cert.pem"),
                file("key.pem"),
            ))
            .args(["-X", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Runs `script` and returns what `psql` printed, failing on any error.
    async fn run(&self, role: &str, script: &str) -> String {
        let output = self.output(role, script).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "psql failed: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    }

    async fn output(&self, role: &str, script: &str) -> Output {
        let mut command = self.psql(role);
        command.args(["-c", script]);
        tokio::task::spawn_blocking(move || command.output().expect("psql is not installed"))
            .await
            .unwrap()
    }
}

const DEV_PASSWORDS: [(&str, &str); 2] = [("demo_ro", "demo_ro"), ("demo_rw", "demo_rw")];

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack and psql"]
async fn queries_run_as_the_granted_role() {
    let setup = Setup::new("queries", DEV_PASSWORDS).await;

    // Simple protocol.
    assert_eq!(
        setup.run("demo_ro", "select current_user").await.trim(),
        "demo_ro"
    );
    assert_eq!(
        setup.run("demo_rw", "select current_user").await.trim(),
        "demo_rw"
    );
    // The link to the target is encrypted, and logged in with SCRAM.
    let link = setup
        .run(
            "demo_ro",
            "select ssl from pg_stat_ssl where pid = pg_backend_pid()",
        )
        .await;
    assert_eq!(link.trim(), "t");

    // Extended protocol: parse, bind, execute.
    let mut command = setup.psql("demo_ro");
    command.stdin(Stdio::piped());
    let bound = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"select $1::int + $2::int \\bind 40 2 \\g\n")
            .unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(
        bound.status.success(),
        "{}",
        String::from_utf8_lossy(&bound.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&bound.stdout).trim(), "42");

    // An error of the target comes back as it is, and the role's rights are
    // the target's business.
    let denied = setup.output("demo_ro", "create table nope (id int)").await;
    assert!(!denied.status.success());
    let stderr = String::from_utf8_lossy(&denied.stderr);
    assert!(stderr.contains("permission denied"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack and psql"]
async fn copy_notifications_and_large_results_go_through() {
    let setup = Setup::new("copy", DEV_PASSWORDS).await;

    // COPY in then out, in one session (the table is temporary).
    let mut command = setup.psql("demo_rw");
    command.stdin(Stdio::piped());
    let copied = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut child = command.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let writing = std::thread::spawn(move || {
            stdin
                .write_all(b"create temp table bulk (id int, label text);\ncopy bulk from stdin;\n")
                .unwrap();
            for id in 0..200_000 {
                writeln!(stdin, "{id}\tlabel-{id}").unwrap();
            }
            stdin
                .write_all(b"\\.\nselect count(*), sum(id) from bulk;\ncopy bulk to stdout;\n")
                .unwrap();
        });
        let output = child.wait_with_output().unwrap();
        writing.join().unwrap();
        output
    })
    .await
    .unwrap();
    assert!(
        copied.status.success(),
        "{}",
        String::from_utf8_lossy(&copied.stderr)
    );
    let stdout = String::from_utf8(copied.stdout).unwrap();
    let mut lines = stdout.lines();
    assert_eq!(lines.next(), Some("200000|19999900000"));
    assert_eq!(lines.next(), Some("0\tlabel-0"));
    assert_eq!(lines.last(), Some("199999\tlabel-199999"));
    assert_eq!(stdout.lines().count(), 200_001);

    // LISTEN / NOTIFY: an asynchronous message of the target reaches psql.
    let heard = setup
        .run(
            "demo_ro",
            "listen relay; notify relay, 'through the proxy'; select 1",
        )
        .await;
    assert!(
        heard.contains("\"relay\" with payload \"through the proxy\""),
        "{heard}"
    );

    // A result far larger than any buffer on the way.
    let large = setup
        .run(
            "demo_ro",
            "select repeat(md5(i::text), 30) from generate_series(1, 100000) i",
        )
        .await;
    assert_eq!(large.lines().count(), 100_000);
    assert!(large.len() > 90_000_000, "{}", large.len());
    assert!(large.lines().all(|line| line.len() == 960));
    let last = setup.run("demo_ro", "select md5('100000')").await;
    assert!(large.ends_with(&format!("{}\n", last.trim().repeat(30))));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack and psql"]
async fn ctrl_c_cancels_the_running_query() {
    let setup = Setup::new("cancel", DEV_PASSWORDS).await;
    let mut command = setup.psql("demo_ro");
    command.args(["-c", "select pg_sleep(60)"]);
    let started = Instant::now();
    let output = tokio::task::spawn_blocking(move || {
        let child = command.spawn().unwrap();
        // Long enough for the query to be running on the target.
        std::thread::sleep(Duration::from_secs(2));
        let interrupted = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(interrupted.success());
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("canceling statement due to user request"),
        "{stderr}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "the query ran on"
    );

    // Nothing is left behind.
    for _ in 0..200 {
        if setup.server.context.active_sessions() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(setup.server.context.active_sessions(), 0);
    assert_eq!(setup.server.context.relayed_sessions(), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack and psql"]
async fn a_wrong_password_in_our_configuration_stays_ours() {
    let setup = Setup::new(
        "password",
        [("demo_ro", "not-the-password"), ("demo_rw", "demo_rw")],
    )
    .await;
    let output = setup.output("demo_ro", "select 1").await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("pgate could not log in to database \"demo\" as role \"demo_ro\""),
        "{stderr}"
    );
    for leak in ["password", "5441", "not-the-password", "pg_hba"] {
        assert!(!stderr.contains(leak), "{leak} leaked: {stderr}");
    }
    // The other role is unaffected.
    assert_eq!(setup.run("demo_rw", "select 1").await.trim(), "1");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the docker-compose stack and psql"]
async fn a_lock_drops_the_open_session_and_refuses_the_next() {
    let setup = Setup::new("lock", DEV_PASSWORDS).await;
    let mut command = setup.psql("demo_ro");
    command.args(["-c", "select pg_sleep(60)"]);
    let started = Instant::now();
    let running = tokio::task::spawn_blocking(move || command.output().unwrap());

    // The query is running on the target when the lock falls.
    for _ in 0..500 {
        if setup.server.context.relayed_sessions() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(setup.server.sessions.local().len(), 1);
    tokio::time::sleep(Duration::from_secs(1)).await;
    setup.server.locks.insert(common::lock("sub-bob"));
    pgate_proxy::revocation::sync(&setup.server.locks, &setup.server.sessions).await;

    let output = running.await.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("your access was revoked by an administrator"),
        "{stderr}"
    );
    assert!(stderr.contains("left the company"), "{stderr}");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the session outlived the lock"
    );

    let refused = setup.output("demo_ro", "select 1").await;
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(stderr.contains("this identity is locked"), "{stderr}");

    setup.server.locks.remove("sub-bob");
    assert_eq!(setup.run("demo_ro", "select 1").await.trim(), "1");
}
