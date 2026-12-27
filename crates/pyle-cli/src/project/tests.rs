use std::path::{Path, PathBuf};

use super::find::find;
use super::*;

fn parse(text: &str) -> Result<Project, String> {
    Project::parse(text, PathBuf::from("/repo/.pyle.toml"))
}

#[track_caller]
fn refused(text: &str, needle: &str) {
    let reason = parse(text).expect_err(text);
    assert!(reason.contains(needle), "expected `{needle}` in: {reason}");
}

/// A directory of its own, removed at the end of the test.
struct Tree(PathBuf);

impl Tree {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pyle-project-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The temporary directory may be a link (macOS): compare real paths.
        Self(dir.canonicalize().unwrap())
    }

    fn dir(&self, path: &str) -> PathBuf {
        let dir = self.0.join(path);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn file(&self, path: &str, content: &str) -> PathBuf {
        let file = self.0.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, content).unwrap();
        file
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_short_form_is_one_database_under_its_own_name() {
    let project = parse(
        "server = \"https://pyle.example.com/\"\ndatabase = \"app_staging\"\nrole = \"app_ro\"\n",
    )
    .unwrap();
    assert_eq!(project.server(), "https://pyle.example.com");
    assert_eq!(project.path(), Path::new("/repo/.pyle.toml"));
    let [entry] = project.databases() else {
        panic!("one database expected");
    };
    assert_eq!(entry, project.default());
    assert_eq!(entry.alias.as_str(), "app_staging");
    assert_eq!(entry.database.as_str(), "app_staging");
    assert_eq!(entry.role.as_deref(), Some("app_ro"));
    assert_eq!(entry.env.to_string(), "DATABASE_URL");

    let without_role = parse("server = \"http://localhost:8080\"\ndatabase = \"demo\"\n").unwrap();
    assert_eq!(without_role.default().role, None);
}

const TWO: &str = r#"
server = "https://pyle.example.com"

[databases.main]
database = "app_staging"
role = "app_rw"
env = "DATABASE_URL"
default = true

[databases.analytics]
database = "warehouse"
role = "wh_ro"
env = "ANALYTICS_DATABASE_URL"
"#;

#[test]
fn the_long_form_names_each_database_and_one_default() {
    let project = parse(TWO).unwrap();
    assert_eq!(project.databases().len(), 2);
    let default = project.default();
    assert_eq!(default.alias.as_str(), "main");
    assert_eq!(default.database.as_str(), "app_staging");

    // An alias first, then the name of a database of the file.
    assert_eq!(
        project.lookup("analytics").unwrap().database.as_str(),
        "warehouse"
    );
    assert_eq!(
        project.lookup("warehouse").unwrap().alias.as_str(),
        "analytics"
    );
    assert_eq!(project.lookup("elsewhere"), None);
}

#[test]
fn what_the_long_form_leaves_out_has_a_default() {
    // One database is the default without saying so.
    let alone = parse("server = \"https://h\"\n[databases.main]\ndatabase = \"app\"\n").unwrap();
    assert_eq!(alone.default().env.to_string(), "DATABASE_URL");

    // The default goes in DATABASE_URL, the others in a variable of their alias.
    let project = parse(
        "server = \"https://h\"\n\
         [databases.main]\ndatabase = \"app\"\ndefault = true\n\
         [databases.wh-2]\ndatabase = \"warehouse\"\n",
    )
    .unwrap();
    assert_eq!(
        project.lookup("main").unwrap().env.to_string(),
        "DATABASE_URL"
    );
    assert_eq!(
        project.lookup("wh-2").unwrap().env.to_string(),
        "WH_2_DATABASE_URL"
    );
}

#[test]
fn a_file_that_cannot_be_right_is_refused() {
    let one = |entry: &str| format!("server = \"https://h\"\n[databases.main]\n{entry}\n");
    let two = |first: &str, second: &str| {
        format!(
            "server = \"https://h\"\n[databases.a]\ndatabase = \"a\"\n{first}\n\
             [databases.b]\ndatabase = \"b\"\n{second}\n"
        )
    };

    // Unknown keys, at the top and in a database.
    refused(
        "server = \"https://h\"\ndatabase = \"a\"\nrol = \"x\"\n",
        "rol",
    );
    refused(&one("database = \"a\"\nenvv = \"X\""), "envv");
    // Empty values.
    refused("server = \"\"\ndatabase = \"a\"\n", "invalid server URL");
    refused("server = \"https://h\"\ndatabase = \"\"\n", "empty");
    refused(
        "server = \"https://h\"\ndatabase = \"a\"\nrole = \"\"\n",
        "empty",
    );
    refused(&one("database = \"\""), "empty");
    refused(&one("database = \"a\"\nenv = \"\""), "environment variable");
    // No server, a server that is not one, no database.
    refused("database = \"a\"\n", "server");
    refused(
        "server = \"pyle.example.com\"\ndatabase = \"a\"\n",
        "invalid server URL",
    );
    refused("server = \"https://h\"\n", "no database");
    refused("server = \"https://h\"\n[databases]\n", "empty");
    // The two forms do not mix.
    refused(
        "server = \"https://h\"\ndatabase = \"a\"\n[databases.b]\ndatabase = \"b\"\n",
        "do not mix",
    );
    refused(
        "server = \"https://h\"\nrole = \"r\"\n[databases.b]\ndatabase = \"b\"\n",
        "goes with `database`",
    );
    // Aliases.
    refused(
        "server = \"https://h\"\n[databases.\"my db\"]\ndatabase = \"a\"\n",
        "invalid alias",
    );
    refused(
        "server = \"https://h\"\n[databases.-x]\ndatabase = \"a\"\n",
        "invalid alias",
    );
    refused(
        "server = \"https://h\"\ndatabase = \"my db\"\n",
        "needs an alias",
    );
    // Defaults: exactly one.
    refused(
        &two("default = true", "default = true"),
        "both `default = true`",
    );
    refused(&two("", ""), "no default");
    // Variables: each its own, a real name, and none of libpq's.
    refused(
        &two("default = true\nenv = \"X_URL\"", "env = \"X_URL\""),
        "variable X_URL",
    );
    refused(
        &two("default = true", "env = \"DATABASE_URL\""),
        "variable DATABASE_URL",
    );
    refused(
        &one("database = \"a\"\nenv = \"1URL\""),
        "environment variable",
    );
    refused(
        &one("database = \"a\"\nenv = \"MY-URL\""),
        "environment variable",
    );
    refused(&one("database = \"a\"\nenv = \"PGHOST\""), "start with PG");
    refused(
        &one("database = \"a\"\nenv = \"PGDATABASE\""),
        "start with PG",
    );
    refused(
        &one("database = \"a\"\nenv = \"PYLE_PROFILE\""),
        "start with PG",
    );
    // Plaintext HTTP on non-loopback hosts and execution/proxy env vars are refused.
    refused(
        "server = \"http://pyle.example.com\"\ndatabase = \"a\"\n",
        "only allowed on loopback",
    );
    refused(
        &one("database = \"a\"\nenv = \"HTTP_PROXY\""),
        "controls process execution or networking",
    );
    refused(
        &one("database = \"a\"\nenv = \"LD_PRELOAD\""),
        "controls process execution or networking",
    );
}

#[test]
fn nearest_project_wins_and_pyle_takes_precedence_in_the_same_directory() {
    let tree = Tree::new("migration");
    tree.file("repo/.pyle.toml", "");
    let legacy = tree.file("repo/sub/.pgate.toml", "");
    let root = tree.dir("repo/sub/src");
    assert_eq!(find(&root), Some(legacy));
    let current = tree.file("repo/sub/.pyle.toml", "");
    assert_eq!(find(&root), Some(current));
}

#[test]
fn the_file_is_looked_for_up_to_the_root_of_the_repository() {
    let tree = Tree::new("find");
    // Nothing anywhere.
    let bare = tree.dir("bare/src");
    assert_eq!(find(&bare).filter(|found| found.starts_with(&tree.0)), None);

    // In the directory itself, and from a directory below.
    let file = tree.file("repo/.pyle.toml", "");
    tree.dir("repo/.git");
    let deep = tree.dir("repo/crates/app/src");
    assert_eq!(find(&tree.0.join("repo")), Some(file.clone()));
    assert_eq!(find(&deep), Some(file));

    // A repository inside another one does not read the file of the outer
    // one: the search stops at its own `.git`, a directory or the file of a
    // work tree.
    let inner = tree.dir("repo/vendor/inner/src");
    tree.dir("repo/vendor/inner/.git");
    assert_eq!(find(&inner), None);
    let worktree = tree.dir("repo/trees/feature/src");
    tree.file("repo/trees/feature/.git", "gitdir: elsewhere\n");
    assert_eq!(find(&worktree), None);
}

#[test]
fn a_file_found_is_read_and_a_bad_one_names_itself() {
    let tree = Tree::new("load");
    tree.dir("none/.git");
    assert!(load(&tree.dir("none/src")).unwrap().is_none());

    let file = tree.file(
        "ok/.pyle.toml",
        "server = \"https://h\"\ndatabase = \"demo\"\n",
    );
    let project = load(&tree.dir("ok/src")).unwrap().unwrap();
    assert_eq!(project.path(), file);

    let bad = tree.file("bad/.pyle.toml", "server = \"https://h\"\n");
    let error = load(&tree.dir("bad")).unwrap_err();
    assert!(
        error.message.starts_with(&bad.display().to_string()),
        "{error}"
    );
    assert!(error.message.contains("no database"), "{error}");
}
