use super::*;
use clap::CommandFactory;

#[test]
fn cli_definition_is_consistent() {
    Cli::command().debug_assert();
}

#[test]
fn proxy_port_defaults_to_the_engine_port() {
    let cli = Cli::parse_from(["pgate", "db", "proxy", "analytics"]);
    match cli.command {
        Command::Db(DbCommand::Proxy {
            database,
            port,
            bind,
            allow_remote,
            ..
        }) => {
            assert_eq!(database.as_deref(), Some("analytics"));
            assert_eq!(port, None);
            assert!(bind.is_loopback());
            assert!(!allow_remote);
        }
        _ => panic!("expected `db proxy`"),
    }
}

#[test]
fn psql_arguments_follow_a_double_dash() {
    let cli = Cli::parse_from([
        "pgate", "db", "connect", "demo", "--role", "demo_ro", "--", "-c", "select 1",
    ]);
    match cli.command {
        Command::Db(DbCommand::Connect {
            database,
            role,
            psql_args,
        }) => {
            assert_eq!(database.as_deref(), Some("demo"));
            assert_eq!(role.as_deref(), Some("demo_ro"));
            assert_eq!(psql_args, ["-c", "select 1"]);
        }
        _ => panic!("expected `db connect`"),
    }
}

#[test]
fn a_step_up_names_its_database() {
    let cli = Cli::parse_from(["pgate", "login", "--step-up", "billing", "--device"]);
    match cli.command {
        Command::Login { step_up, .. } => assert_eq!(step_up.unwrap(), "billing"),
        _ => panic!("expected `login`"),
    }
    assert!(Cli::try_parse_from(["pgate", "login", "--step-up"]).is_err());
    assert!(Cli::try_parse_from(["pgate", "login", "--step-up", ""]).is_err());
}

#[test]
fn device_and_no_browser_are_exclusive() {
    assert!(Cli::try_parse_from(["pgate", "login", "--device", "--no-browser"]).is_err());
    assert!(Cli::try_parse_from(["pgate", "--profile", "prod", "login", "--device"]).is_ok());
}
