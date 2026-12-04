use std::path::PathBuf;

use super::*;

const SEVERAL: &str = r#"
server = "https://pgate.example.com"

[databases.main]
database = "app"
role = "app_rw"
default = true

[databases.analytics]
database = "warehouse"
role = "analyst"

[databases.audit]
database = "app"
role = "app_ro"
env = "AUDIT_URL"
"#;

fn project(text: &str) -> Project {
    Project::parse(text, PathBuf::from("/repo/.pgate.toml")).unwrap()
}

fn asked(names: &[&str]) -> Asked {
    Asked {
        names: names.iter().map(|&name| name.to_owned()).collect(),
        variable: None,
        role: None,
        renames: Vec::new(),
        env_name: None,
    }
}

/// `label database role variable`, the default one starred.
fn shown(opened: &[Opened]) -> Vec<String> {
    let line = |opened: &Opened| {
        format!(
            "{}{} {} {} {}",
            if opened.default { "*" } else { "" },
            opened.label,
            opened.database,
            opened.role.as_ref().map_or("-", RoleName::as_str),
            opened.env
        )
    };
    opened.iter().map(line).collect()
}

fn renames(texts: &[&str]) -> Vec<Rename> {
    texts.iter().map(|text| text.parse().unwrap()).collect()
}

#[test]
fn without_a_name_every_database_of_the_project_is_opened() {
    let project = project(SEVERAL);
    let opened = plan(asked(&[]), Some(&project)).unwrap();
    assert_eq!(
        shown(&opened),
        [
            "analytics warehouse analyst ANALYTICS_DATABASE_URL",
            "audit app app_ro AUDIT_URL",
            "*main app app_rw DATABASE_URL",
        ]
    );
}

#[test]
fn the_short_form_gives_its_database_in_database_url() {
    let short = "server = \"https://pgate.example.com\"\ndatabase = \"demo\"\nrole = \"demo_ro\"\n";
    let opened = plan(asked(&[]), Some(&project(short))).unwrap();
    assert_eq!(shown(&opened), ["*demo demo demo_ro DATABASE_URL"]);
}

#[test]
fn names_are_aliases_first_then_databases_and_keep_their_order() {
    let project = project(SEVERAL);
    let opened = plan(asked(&["analytics", "main"]), Some(&project)).unwrap();
    assert_eq!(
        shown(&opened),
        [
            "analytics warehouse analyst ANALYTICS_DATABASE_URL",
            "*main app app_rw DATABASE_URL",
        ]
    );
    // By its database name, and alone: it is the default of the run.
    let opened = plan(asked(&["warehouse"]), Some(&project)).unwrap();
    assert_eq!(
        shown(&opened),
        ["*analytics warehouse analyst ANALYTICS_DATABASE_URL"]
    );
    // Without the default of the project, the first named.
    let opened = plan(asked(&["audit", "analytics"]), Some(&project)).unwrap();
    assert!(opened[0].default && !opened[1].default);
}

#[test]
fn the_variable_names_the_database_when_the_command_line_does_not() {
    let project = project(SEVERAL);
    let mut from_variable = asked(&[]);
    from_variable.variable = Some("analytics".to_owned());
    let opened = plan(from_variable, Some(&project)).unwrap();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].label, "analytics");

    let mut both = asked(&["main"]);
    both.variable = Some("analytics".to_owned());
    assert_eq!(plan(both, Some(&project)).unwrap()[0].label, "main");
}

#[test]
fn a_database_outside_a_project_goes_in_database_url() {
    let opened = plan(asked(&["demo"]), None).unwrap();
    assert_eq!(shown(&opened), ["*demo demo - DATABASE_URL"]);

    let opened = plan(asked(&["demo", "my-logs"]), None).unwrap();
    assert_eq!(
        shown(&opened),
        [
            "*demo demo - DEMO_DATABASE_URL",
            "my-logs my-logs - MY_LOGS_DATABASE_URL",
        ]
    );
    // A project does not forbid a database it does not know.
    let project = project(SEVERAL);
    let opened = plan(asked(&["main", "scratch"]), Some(&project)).unwrap();
    assert_eq!(
        shown(&opened),
        [
            "*main app app_rw DATABASE_URL",
            "scratch scratch - SCRATCH_DATABASE_URL",
        ]
    );
}

#[test]
fn nothing_to_open_is_said() {
    let error = plan(asked(&[]), None).unwrap_err();
    assert!(error.starts_with("which database?"), "{error}");
    assert_eq!(
        plan(asked(&["bad\0name"]), None).unwrap_err(),
        "invalid database name `bad\0name`"
    );
    let project = project(SEVERAL);
    // Once by its alias, once by its database.
    assert_eq!(
        plan(asked(&["analytics", "warehouse"]), Some(&project)).unwrap_err(),
        "`analytics` is named twice"
    );
}

#[test]
fn a_role_goes_with_one_database() {
    let project = project(SEVERAL);
    let mut one = asked(&["main"]);
    one.role = Some(RoleName::of("app_ro"));
    let opened = plan(one, Some(&project)).unwrap();
    assert_eq!(shown(&opened), ["*main app app_ro DATABASE_URL"]);

    let mut several = asked(&[]);
    several.role = Some(RoleName::of("app_ro"));
    let error = plan(several, Some(&project)).unwrap_err();
    assert!(error.starts_with("a role (`--role`, PGATE_ROLE) goes with one database"));
}

#[test]
fn variables_are_renamed_for_the_run() {
    let project = project(SEVERAL);
    let mut one = asked(&["analytics"]);
    one.env_name = Some(EnvName::new("DATABASE_URL").unwrap());
    let opened = plan(one, Some(&project)).unwrap();
    assert_eq!(opened[0].env.to_string(), "DATABASE_URL");

    let mut two = asked(&["main", "analytics"]);
    two.renames = renames(&["main=PRIMARY_URL", "warehouse=DWH_URL"]);
    let opened = plan(two, Some(&project)).unwrap();
    assert_eq!(
        shown(&opened),
        [
            "*main app app_rw PRIMARY_URL",
            "analytics warehouse analyst DWH_URL",
        ]
    );
}

#[test]
fn renames_that_cannot_be_applied_are_refused() {
    let project = project(SEVERAL);
    let with = |names: &[&str], texts: &[&str]| {
        let mut asked = asked(names);
        asked.renames = renames(texts);
        plan(asked, Some(&project)).unwrap_err()
    };
    assert_eq!(
        with(&["main"], &["analytics=X_URL"]),
        "`--env analytics=X_URL`: `analytics` is not one of the databases of this run (main)"
    );
    assert_eq!(
        with(&["main"], &["main=A_URL", "app=B_URL"]),
        "`--env` names `main` twice"
    );
    // `app` is the database of two aliases: which one is not said.
    assert!(with(&[], &["app=A_URL"]).contains("`app` is not one of the databases"));
    assert_eq!(
        with(&["main", "analytics"], &["analytics=DATABASE_URL"]),
        "`main` and `analytics` would both be handed in the variable DATABASE_URL: \
         give one another with `--env analytics=<VARIABLE>`"
    );

    let mut several = asked(&[]);
    several.env_name = Some(EnvName::new("ONE_URL").unwrap());
    let error = plan(several, Some(&project)).unwrap_err();
    assert!(error.starts_with("`--env-name` goes with one database"));

    let mut mixed = asked(&["main"]);
    mixed.env_name = Some(EnvName::new("ONE_URL").unwrap());
    mixed.renames = renames(&["main=TWO_URL"]);
    let error = plan(mixed, Some(&project)).unwrap_err();
    assert_eq!(
        error,
        "`--env-name` and `--env` do not mix: one or the other"
    );
}

#[test]
fn a_database_no_variable_can_be_derived_for_asks_for_one() {
    // Starts with a character an alias cannot start with.
    let error = plan(asked(&["demo", "_odd"]), None).unwrap_err();
    assert_eq!(
        error,
        "`_odd` is not in the project file: say which variable receives its URL \
         with `--env _odd=<VARIABLE>`"
    );
    let mut named = asked(&["demo", "_odd"]);
    named.renames = renames(&["_odd=ODD_URL"]);
    assert_eq!(plan(named, None).unwrap()[1].env.to_string(), "ODD_URL");
}

#[test]
fn a_rename_is_a_database_and_a_variable() {
    let rename: Rename = "main=PRIMARY_URL".parse().unwrap();
    assert_eq!(rename.database, "main");
    assert_eq!(rename.env.to_string(), "PRIMARY_URL");
    assert_eq!(
        "main".parse::<Rename>().unwrap_err(),
        "`main`: expected <database>=<VARIABLE>"
    );
    assert!("=X".parse::<Rename>().is_err());
    assert!("main=PGHOST".parse::<Rename>().is_err());
    assert!("main=".parse::<Rename>().is_err());
}
