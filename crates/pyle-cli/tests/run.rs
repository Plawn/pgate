//! `pyle run`: what the command finds in its environment, the tunnel
//! behind the URL, the exit code, the signals, and the refusals that start
//! nothing.
#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader};
use std::process::{Command, Output, Stdio};

use serde_json::json;

use common::project::Repository;
use common::tunnel::*;
use common::*;

/// A logged in home; `demo` and `warehouse` are open, `vault` asks for the
/// level 2 and `app_rw` is given on request.
fn logged_in(name: &str) -> (Stub, FakePyled, Home) {
    let stub = Stub::start();
    let pyled = FakePyled::start(&stub.ca_pem);
    stub.state().proxy = pyled.advertised();
    stub.state().databases = json!([
        { "name": "demo", "roles": ["demo_ro", "demo_rw"] },
        { "name": "warehouse", "roles": ["analyst"] },
        { "name": "vault", "roles": ["vault_ro"], "step_up": { "acr": ["2"] } },
        {
            "name": "app",
            "roles": [],
            "requestable": [{ "role": "app_rw", "max_ttl_secs": 3600 }],
        },
    ]);
    let home = Home::new(name);
    assert_success(&home.login(&stub, &[]));
    (stub, pyled, home)
}

/// `pyle run <args> -- sh -c <script>`.
fn shell(home: &Home, args: &[&str], script: &str) -> Command {
    let mut all = vec!["run"];
    all.extend(args);
    all.extend(["--", "sh", "-c", script]);
    home.pyle(&all)
}

fn lines(output: &Output) -> Vec<String> {
    text(&output.stdout).lines().map(str::to_owned).collect()
}

#[test]
fn the_command_gets_only_a_temporary_local_secret() {
    let (_stub, _pyled, home) = logged_in("run-env");
    let script = "echo \"$DATABASE_URL\"; \
                  echo \"$PGHOST $PGDATABASE $PGUSER $PGSSLMODE\"; echo \"$PGPORT\"; \
                  echo \"${PGPASSWORD-unset} ${PGSSLCERT-unset} ${PGSERVICE-unset}\"";
    let mut command = shell(&home, &["demo", "--role", "demo_ro"], script);
    // What the caller's shell had for another database.
    command
        .env("PGPASSWORD", "hunter2")
        .env("PGSSLCERT", "/elsewhere/cert.pem")
        .env("PGSERVICE", "production");
    let output = command.output().unwrap();
    assert_success(&output);
    let lines = lines(&output);
    let port = &lines[2];
    let secret = lines[3].split_whitespace().next().unwrap();
    assert_eq!(secret.len(), 43);
    assert_eq!(
        lines[0],
        format!("postgresql://demo_ro:{secret}@127.0.0.1:{port}/demo?sslmode=disable")
    );
    assert_eq!(lines[1], "127.0.0.1 demo demo_ro disable");
    assert_eq!(lines[3], format!("{secret} unset unset"));
    assert!(!text(&output.stderr).contains(secret));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("pyle: demo as demo_ro in DATABASE_URL"),
        "{stderr}"
    );

    // Another variable for this run.
    let renamed = ["demo", "--env-name", "PRISMA_URL"];
    let output = shell(
        &home,
        &renamed,
        "echo \"${DATABASE_URL-unset} $PRISMA_URL\"",
    )
    .output()
    .unwrap();
    assert_success(&output);
    // No role asked for: the user name, for which pyled picks the role.
    let expected = "unset postgresql://alice:";
    assert!(lines_start(&output, expected), "{}", text(&output.stdout));
}

fn lines_start(output: &Output, expected: &str) -> bool {
    lines(output)
        .first()
        .is_some_and(|line| line.starts_with(expected))
}

#[test]
fn the_url_leads_to_the_database_while_the_command_runs() {
    let (_stub, pyled, home) = logged_in("run-tunnel");
    let mut child = shell(
        &home,
        &["demo", "--role", "demo_rw"],
        "echo \"$PGPORT $PGPASSWORD\"; read line",
    )
    .stdin(Stdio::piped())
    .stderr(Stdio::inherit())
    .spawn()
    .unwrap();
    let mut port = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    // Stopped, and its command with it, at the end of the test.
    let tunnel = Tunnel {
        child,
        port: port.split_whitespace().next().unwrap().parse().unwrap(),
        banner: format!(
            "Local password: {}",
            port.split_whitespace().nth(1).unwrap()
        ),
    };
    let mut client = tunnel.startup(&[("user", "whoever"), ("database", "demo")]);
    assert_eq!(read(&mut client, WELCOME.len()), WELCOME);
    let seen = pyled.seen(1);
    let [Seen::Startup(parameters)] = seen.as_slice() else {
        panic!("a startup was expected: {seen:?}");
    };
    let value = |name: &str| {
        let found = parameters.iter().find(|(key, _)| key == name);
        found.map(|(_, value)| value.as_str())
    };
    assert_eq!(value("user"), Some("demo_rw"));
    assert_eq!(value("database"), Some("demo"));
    assert_eq!(value("application_name"), Some("pyle-cli/run"));
}

#[test]
fn every_database_of_the_project_has_its_variable() {
    let (stub, _pyled, home) = logged_in("run-project");
    let repository = Repository::new("run-project");
    repository.project(&format!(
        "server = \"{}\"\n\n\
         [databases.main]\ndatabase = \"demo\"\nrole = \"demo_rw\"\ndefault = true\n\n\
         [databases.analytics]\ndatabase = \"warehouse\"\nenv = \"WAREHOUSE_URL\"\n",
        stub.url()
    ));
    let script = "echo \"$DATABASE_URL\"; echo \"$WAREHOUSE_URL\"; echo \"$PGDATABASE $PGUSER\"";
    let run = |args: &[&str]| {
        let mut command = shell(&home, args, script);
        command.current_dir(repository.below());
        let output = command.output().unwrap();
        assert_success(&output);
        lines(&output)
    };
    let both = run(&[]);
    assert!(both[0].starts_with("postgresql://demo_rw:"), "{both:?}");
    assert!(both[0].ends_with("/demo?sslmode=disable"), "{both:?}");
    assert!(both[1].starts_with("postgresql://alice:"), "{both:?}");
    assert!(both[1].ends_with("/warehouse?sslmode=disable"), "{both:?}");
    assert_ne!(both[0].split('/').nth(2), both[1].split('/').nth(2));
    assert_eq!(both[2], "demo demo_rw");

    // One of them, by its alias: its variable, and the PG* speak of it.
    let one = run(&["analytics"]);
    assert_eq!(one[0], "");
    assert!(one[1].ends_with("/warehouse?sslmode=disable"), "{one:?}");
    assert_eq!(one[2], "warehouse alice");
}

#[test]
fn pyle_ends_as_the_command_does() {
    let (_stub, _pyled, home) = logged_in("run-exit");
    let code = |script: &str| {
        let output = shell(&home, &["demo"], script).output().unwrap();
        output.status.code()
    };
    assert_eq!(code("exit 0"), Some(0));
    assert_eq!(code("exit 42"), Some(42));
    assert_eq!(code("kill -KILL $$"), Some(137));

    let missing = home.run(&["run", "demo", "--", "no-such-program-of-pyle"]);
    assert_fails_as(&missing, 1, "`no-such-program-of-pyle` was not found");
}

#[test]
fn a_signal_to_pyle_reaches_the_command() {
    let (_stub, _pyled, home) = logged_in("run-signal");
    let script = "trap 'exit 7' TERM; echo ready; while :; do sleep 0.05; done";
    let mut child = shell(&home, &["demo"], script).spawn().unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready, "ready\n");
    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    // The command decided of the end, and of the code.
    assert_eq!(child.wait().unwrap().code(), Some(7));
}

#[test]
fn a_closed_database_starts_nothing() {
    let (_stub, pyled, home) = logged_in("run-closed");
    let marker = home.0.join("started");
    let script = format!("touch '{}'", marker.display());
    let refused = |args: &[&str]| shell(&home, args, &script).output().unwrap();

    let role = refused(&["demo", "--role", "demo_admin"]);
    assert_fails_as(&role, 4, "nothing was started: role `demo_admin` on `demo`");
    assert_fails_as(&refused(&["elsewhere"]), 4, "see `pyle db ls`");
    assert_fails_as(
        &refused(&["app", "--role", "app_rw"]),
        4,
        "pyle request create --database app --role app_rw",
    );
    assert_fails_as(&refused(&["vault"]), 6, "run `pyle login --step-up vault`");

    // Two of three: both are said, and the first decides of the code.
    let several = refused(&["demo", "vault", "elsewhere"]);
    assert_fails_as(&several, 6, "2 databases of this run are closed to you");
    let stderr = text(&several.stderr);
    assert!(stderr.contains("pyle login --step-up vault"), "{stderr}");
    assert!(
        stderr.contains("`elsewhere` is not a database open to you"),
        "{stderr}"
    );

    assert!(!marker.exists(), "a command was started");
    assert!(pyled.seen.lock().unwrap().is_empty());
}

#[test]
fn the_command_line_and_the_login_are_checked_first() {
    let home = Home::new("run-no-login");
    assert_fails_as(&home.run(&["run", "demo"]), 2, "");
    assert_fails_as(&home.run(&["run", "--", "true"]), 2, "which database?");
    assert_fails_as(&home.run(&["run", "demo", "--", "true"]), 3, "pyle login");

    let (stub, _pyled, home) = logged_in("run-usage");
    let usage = |args: &[&str], needle: &str| {
        assert_fails_as(&shell(&home, args, "true").output().unwrap(), 2, needle);
    };
    usage(
        &["demo", "warehouse", "--role", "demo_ro"],
        "goes with one database",
    );
    usage(&["demo", "--env", "demo=PGHOST"], "PG");
    usage(
        &["demo", "--env", "warehouse=DWH_URL"],
        "not one of the databases of this run",
    );
    usage(&["demo", "demo"], "`demo` is named twice");
    usage(&["demo", "--env-name", "A_URL", "--env", "demo=B_URL"], "");

    expire_certificate(&home, &stub);
    let expired = shell(&home, &["demo"], "true").output().unwrap();
    assert_fails_as(&expired, 3, "expired");
}

#[test]
fn workload_run_has_no_saved_profile_or_child_bearer() {
    use std::io::Write;
    let stub = Stub::start();
    let pyled = FakePyled::start(&stub.ca_pem);
    stub.state().proxy = pyled.advertised();
    stub.state().databases = json!([{"name":"demo","roles":["demo_ro"]}]);
    let home = Home::new("run-workload");
    for role in ["demo_ro", "other"] {
        let issued = stub.state().issue_tokens();
        let token = issued["access_token"].as_str().unwrap();
        let mut child = shell(
            &home,
            &["demo", "--role", role, "--workload-server", &stub.url()],
            "if read line; then exit 90; fi; echo \"$PGDATABASE $PGUSER\"",
        )
        .env("PYLE_KEY_STORE", "memory")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
        writeln!(child.stdin.take().unwrap(), "{token}").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(!text(&output.stderr).contains(token));
        if role == "demo_ro" {
            assert_success(&output);
            assert_eq!(lines(&output), ["demo demo_ro"]);
        } else {
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
        }
        assert!(!home.profile("default").exists());
    }
}

#[test]
fn delegation_rejects_an_older_gateway_that_ignores_the_scope() {
    let (_stub, _pyled, home) = logged_in("delegation-legacy");
    let out = shell(
        &home,
        &["demo", "--delegate", "--role", "demo_ro"],
        "echo should-never-start",
    )
    .output()
    .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(
        text(&out.stderr).contains("delegation"),
        "{}",
        text(&out.stderr)
    );
}
