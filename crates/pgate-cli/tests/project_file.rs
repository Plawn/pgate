//! `.pgate.toml`: commands run in a repository take the server, the database
//! and the role from it, and a server never logged in to is not contacted on
//! the word of the file.

mod common;

use std::net::TcpListener;

use common::project::*;
use common::tunnel::*;
use common::*;

fn two_databases(server: &str) -> String {
    format!(
        "server = \"{server}\"\n\n\
         [databases.main]\ndatabase = \"app_staging\"\nrole = \"app_rw\"\ndefault = true\n\n\
         [databases.analytics]\ndatabase = \"warehouse\"\nenv = \"WAREHOUSE_URL\"\n"
    )
}

fn line<'a>(output: &'a str, start: &str) -> &'a str {
    let found = output.lines().find(|line| line.starts_with(start));
    found.unwrap_or_else(|| panic!("no line `{start}` in: {output}"))
}

#[test]
fn commands_take_the_database_and_the_role_of_the_project() {
    let stub = Stub::start();
    let home = Home::new("project-databases");
    let repository = Repository::new("databases");
    assert_success(&home.login(&stub, &[]));
    repository.project(&two_databases(&stub.url()));
    let env = |args: &[&str], variables: &[(&str, &str)]| {
        let output = repository.run_with(&home, args, variables);
        assert_success(&output);
        let stdout = text(&output.stdout);
        let value = |name: &str| line(&stdout, &format!("export {name}=")).to_owned();
        (value("PGDATABASE"), value("PGUSER"))
    };
    let pair = |database: &str, user: &str| {
        (
            format!("export PGDATABASE={database}"),
            format!("export PGUSER={user}"),
        )
    };

    // Nothing named: the default of the file, with its role.
    assert_eq!(env(&["db", "env"], &[]), pair("app_staging", "app_rw"));
    // An alias; that database has no role in the file, the server picks it.
    assert_eq!(
        env(&["db", "env", "analytics"], &[]),
        pair("warehouse", "alice")
    );
    // The name of a database of the file brings the role of the file.
    assert_eq!(
        env(&["db", "env", "app_staging"], &[]),
        pair("app_staging", "app_rw")
    );
    // A database the file does not know.
    assert_eq!(env(&["db", "env", "demo"], &[]), pair("demo", "alice"));

    // Option, then variable, then file.
    let variables = [("PGATE_DATABASE", "analytics"), ("PGATE_ROLE", "wh_ro")];
    assert_eq!(env(&["db", "env"], &variables), pair("warehouse", "wh_ro"));
    assert_eq!(
        env(&["db", "env", "main", "--role", "app_ro"], &variables),
        pair("app_staging", "app_ro")
    );
    assert_eq!(
        env(&["db", "env"], &[("PGATE_ROLE", "app_ro")]),
        pair("app_staging", "app_ro")
    );
}

#[test]
fn the_server_of_the_project_chooses_the_profile() {
    let (stub, other) = (Stub::start(), Stub::start());
    let home = Home::new("project-profile");
    let repository = Repository::new("profile");
    assert_success(&home.login(&stub, &[]));
    // The last login is elsewhere: outside the project, that is the profile.
    assert_success(&home.login(&other, &[]));
    let file = repository.project(&two_databases(&stub.url()));
    let (here, elsewhere) = (profile_path(&home, &stub), profile_path(&home, &other));
    let name = |path: &std::path::Path| path.file_name().unwrap().to_string_lossy().into_owned();

    let outside = text(&home.run(&["status"]).stdout);
    let profile = format!("Profile:      {} (current profile)", name(&elsewhere));
    assert_eq!(line(&outside, "Profile:"), profile);
    assert!(!outside.contains("Project file:"), "{outside}");

    // In the project: the profile of its server, and status says why.
    let status = repository.run(&home, &["status"]);
    assert_success(&status);
    let status = text(&status.stdout);
    let file = shown(&file);
    let profile = format!("Profile:      {} (file {file})", name(&here));
    assert_eq!(line(&status, "Profile:"), profile);
    assert_eq!(
        line(&status, "Server:"),
        format!("Server:       {}", stub.url())
    );
    let database = format!("Database:     app_staging (file {file})");
    assert_eq!(line(&status, "Database:"), database);
    assert_eq!(
        line(&status, "Role:"),
        format!("Role:         app_rw (file {file})")
    );
    let table = format!(
        "Project file: {file}\n\
         \x20 ALIAS      DATABASE     ROLE    VARIABLE\n\
         \x20 analytics  warehouse    -       WAREHOUSE_URL\n\
         * main       app_staging  app_rw  DATABASE_URL\n"
    );
    assert!(status.ends_with(&table), "{status}");

    // What the environment says is told as such.
    let variables = [("PGATE_DATABASE", "analytics")];
    let status = text(&repository.run_with(&home, &["status"], &variables).stdout);
    assert_eq!(
        line(&status, "Database:"),
        "Database:     warehouse (variable PGATE_DATABASE)"
    );

    // `pgate login` in the project is a login to its server, and does not
    // ask: there is a profile for it.
    let login = repository.run(&home, &["login"]);
    assert_success(&login);
    let logged_in = format!("Logged in to {} as alice", stub.url());
    assert!(
        text(&login.stdout).contains(&logged_in),
        "{}",
        text(&login.stdout)
    );

    // A profile asked for wins; when it is for another server, the
    // databases of the file are not its own.
    let asked = name(&elsewhere);
    let status = text(
        &repository
            .run(&home, &["status", "--profile", &asked])
            .stdout,
    );
    let profile = format!("Profile:      {asked} (option)");
    assert_eq!(line(&status, "Profile:"), profile);
    assert!(
        line(&status, "Project file:").contains("not used"),
        "{status}"
    );
    let variables = [("PGATE_PROFILE", asked.as_str())];
    let status = text(&repository.run_with(&home, &["status"], &variables).stdout);
    let profile = format!("Profile:      {asked} (variable PGATE_PROFILE)");
    assert_eq!(line(&status, "Profile:"), profile);
    assert_fails_as(
        &repository.run(&home, &["db", "env", "--profile", &asked]),
        2,
        "which database?",
    );
}

#[test]
fn a_server_never_logged_in_to_is_not_contacted_on_the_word_of_the_file() {
    // Whatever connects to the server the file names is seen here.
    let unknown = TcpListener::bind("127.0.0.1:0").unwrap();
    unknown.set_nonblocking(true).unwrap();
    let server = format!("http://{}", unknown.local_addr().unwrap());
    let stub = Stub::start();
    let home = Home::new("project-unknown");
    let repository = Repository::new("unknown");
    let file = shown(&repository.project(&two_databases(&server)));

    // Nobody at the terminal to say yes: refused, with what to run.
    let refusal = format!(
        "{file} asks for the pgate server {server}, where you have never logged in: \
         if you trust it, run `pgate login --server {server}`"
    );
    assert_fails_with(&repository.run(&home, &["login"]), &refusal);
    assert_fails_with(&repository.run(&home, &["login", "--device"]), &refusal);
    assert_fails_with(
        &repository.run(&home, &["login", "--step-up", "main"]),
        &refusal,
    );

    // A login elsewhere does not stand in for the server of the project.
    assert_success(&home.login(&stub, &[]));
    assert_fails_with(&repository.run(&home, &["login"]), &refusal);
    let not_logged_in =
        format!("not logged in to {server}, the server of {file}: run `pgate login`");
    for command in [
        &["status"][..],
        &["db", "ls"],
        &["db", "env"],
        &["db", "proxy", "--port", "0"],
        &["request", "ls"],
        &["logout"],
    ] {
        assert_fails_as(&repository.run(&home, command), 3, &not_logged_in);
    }
    assert!(profile_path(&home, &stub).is_dir());

    assert!(
        unknown.accept().is_err(),
        "the unknown server was contacted"
    );
    assert_eq!(home.0.join("profiles").read_dir().unwrap().count(), 1);
}

#[test]
fn a_damaged_file_stops_the_command_and_names_itself() {
    let stub = Stub::start();
    let home = Home::new("project-damaged");
    let repository = Repository::new("damaged");
    assert_success(&home.login(&stub, &[]));

    let file = shown(&repository.project("server = \"http://h\"\ndatabase = \"a\"\nrol = \"x\"\n"));
    let output = repository.run(&home, &["db", "env"]);
    assert_fails_with(&output, &format!("pgate: {file}: "));
    assert_fails_with(&output, "unknown field `rol`");

    repository.project(&format!("server = \"{}\"\n", stub.url()));
    assert_fails_with(&repository.run(&home, &["status"]), "no database");
}

#[test]
fn without_a_file_a_database_must_be_named() {
    let stub = Stub::start();
    let home = Home::new("project-none");
    let repository = Repository::new("none");
    assert_success(&home.login(&stub, &[]));
    assert_fails_as(&repository.run(&home, &["db", "env"]), 2, "which database?");
    assert_success(&repository.run(&home, &["db", "env", "demo"]));
    let status = text(&repository.run(&home, &["status"]).stdout);
    assert!(status.contains("(current profile)"), "{status}");
    assert!(!status.contains("Database:"), "{status}");
}
