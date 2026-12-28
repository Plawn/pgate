use std::path::PathBuf;

use super::*;

const FILE: &str = "/repo/.pyle.toml";

fn project() -> Project {
    let text = r#"
        server = "https://pyle.example.com"
        [databases.main]
        database = "app_staging"
        role = "app_rw"
        default = true
        [databases.analytics]
        database = "warehouse"
    "#;
    Project::parse(text, PathBuf::from(FILE)).unwrap()
}

fn file() -> Source {
    Source::File(PathBuf::from(FILE))
}

fn logins(known: &[(&str, &str)]) -> Vec<Login> {
    let login = |&(profile, server): &(&str, &str)| Login {
        profile: profile.to_owned(),
        server: server.to_owned(),
    };
    known.iter().map(login).collect()
}

fn env(set: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |name| {
        let found = set.iter().find(|(known, _)| *known == name);
        found.map(|(_, value)| (*value).to_owned())
    }
}

#[test]
fn an_option_wins_over_a_variable_and_an_empty_variable_is_not_set() {
    let both = env(&[(PROFILE_VARIABLE, "from-env")]);
    let option = asked(Some("from-option".into()), PROFILE_VARIABLE, &both).unwrap();
    assert_eq!(
        (option.value.as_str(), option.source),
        ("from-option", Source::Option)
    );

    let variable = asked(None, PROFILE_VARIABLE, &both).unwrap();
    assert_eq!(variable.value, "from-env");
    assert_eq!(variable.source, Source::Variable(PROFILE_VARIABLE));

    assert_eq!(
        asked(None, PROFILE_VARIABLE, &env(&[(PROFILE_VARIABLE, "")])),
        None
    );
    assert_eq!(asked(None, PROFILE_VARIABLE, &env(&[])), None);
}

#[test]
fn the_profile_is_the_one_asked_then_the_one_of_the_project_then_the_last_login() {
    let project = project();
    let known = logins(&[
        ("other", "https://elsewhere.example.com"),
        ("pyle.example.com", "https://pyle.example.com"),
    ]);
    let current = || Some("other".to_owned());
    let name = |chosen: Option<Chosen<String>>| chosen.map(|chosen| (chosen.value, chosen.source));

    // Asked for: neither the project nor the last login is looked at.
    let option = Chosen::new("mine".to_owned(), Source::Option);
    let chosen = profile(Some(option), Some(&project), &known, current()).unwrap();
    assert_eq!(name(chosen), Some(("mine".into(), Source::Option)));

    // The project: the profile logged in to its server, not the current one.
    let chosen = profile(None, Some(&project), &known, current()).unwrap();
    assert_eq!(name(chosen), Some(("pyle.example.com".into(), file())));

    // No project: the last login, and nothing for who never logged in.
    let chosen = profile(None, None, &known, current()).unwrap();
    assert_eq!(name(chosen), Some(("other".into(), Source::Profile)));
    assert_eq!(profile(None, None, &[], None).unwrap(), None);
}

#[test]
fn two_profiles_on_the_server_of_the_project_leave_it_to_the_current_one() {
    let project = project();
    let known = logins(&[
        ("a", "https://pyle.example.com"),
        ("b", "https://pyle.example.com"),
    ]);
    let pick = |current: Option<&str>| {
        let chosen = profile(None, Some(&project), &known, current.map(str::to_owned));
        chosen.unwrap().unwrap().value
    };
    assert_eq!(pick(Some("b")), "b");
    assert_eq!(pick(Some("elsewhere")), "a");
    assert_eq!(pick(None), "a");
}

#[test]
fn a_project_whose_server_has_no_login_is_not_served_by_another_profile() {
    let project = project();
    let known = logins(&[("other", "https://elsewhere.example.com")]);
    let missing = profile(None, Some(&project), &known, Some("other".into())).unwrap_err();
    assert_eq!(
        missing,
        NoLogin {
            server: "https://pyle.example.com".into(),
            file: PathBuf::from(FILE),
        }
    );
}

#[test]
fn a_database_is_an_alias_a_name_of_the_project_or_a_name() {
    let project = project();
    let option = |value: &str| Some(Chosen::new(DatabaseName::of(value), Source::Option));
    let names = |target: &Target| {
        let role = target.role.as_ref().map(|role| role.value.to_string());
        (target.database.value.to_string(), role)
    };

    // Nothing asked: the default of the project, and its role.
    let default = target(None, None, Some(&project)).unwrap();
    assert_eq!(
        names(&default),
        ("app_staging".into(), Some("app_rw".into()))
    );
    assert_eq!(default.database.source, file());
    assert_eq!(default.role.as_ref().unwrap().source, file());
    assert_eq!(default.entry.as_ref().unwrap().alias.as_str(), "main");

    // An alias: the database it stands for; no role in the file, none here.
    let alias = target(option("analytics"), None, Some(&project)).unwrap();
    assert_eq!(names(&alias), ("warehouse".into(), None));
    assert_eq!(alias.database.source, Source::Option);

    // The name of a database of the file brings the role of the file.
    let named = target(option("app_staging"), None, Some(&project)).unwrap();
    assert_eq!(names(&named), ("app_staging".into(), Some("app_rw".into())));

    // A role asked for wins over the one of the file.
    let variable = Chosen::new(RoleName::of("app_ro"), Source::Variable(ROLE_VARIABLE));
    let role = target(None, Some(variable), Some(&project)).unwrap();
    assert_eq!(names(&role), ("app_staging".into(), Some("app_ro".into())));
    assert_eq!(role.role.unwrap().source, Source::Variable(ROLE_VARIABLE));

    // A database the file does not know is taken at its word, without role.
    let unknown = target(option("demo"), None, Some(&project)).unwrap();
    assert_eq!(names(&unknown), ("demo".into(), None));
    assert_eq!(unknown.entry, None);
}

#[test]
fn without_project_a_database_must_be_named() {
    let option = |value: &str| Some(Chosen::new(DatabaseName::of(value), Source::Option));
    let named = target(
        option("demo"),
        Some(Chosen::new(RoleName::of("demo_ro"), Source::Option)),
        None,
    )
    .unwrap();
    assert_eq!(named.database.value, "demo");
    assert_eq!(named.role.unwrap().value, "demo_ro");

    assert!(
        target(None, None, None)
            .unwrap_err()
            .message
            .contains("which database?")
    );
}

#[test]
fn only_the_selected_environment_name_must_parse() {
    let bad = env(&[(ROLE_VARIABLE, "bad\0role")]);
    let role = |given| named::<RoleName>(given, ROLE_VARIABLE, &bad, "invalid role name");
    assert_eq!(role(None).unwrap_err().message, "invalid role name");
    assert_eq!(
        role(Some(RoleName::of("reader"))).unwrap().unwrap().source,
        Source::Option
    );
}
