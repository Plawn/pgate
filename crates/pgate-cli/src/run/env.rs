//! What the command of `pgate run` finds in its environment: one URL per
//! database, in the variable of each, and the `PG*` variables of the
//! default one for the tools that read libpq's.

use super::plan::Opened;
use crate::db::percent_encode;
use pgate_common::Engine;

/// Where one database of the run is reached on this machine.
pub struct Local<'a> {
    pub opened: &'a Opened,
    /// What the tunnel connects as: the role, else the user name.
    pub user: &'a str,
    /// The port of its tunnel on 127.0.0.1.
    pub port: u16,
    pub engine: Engine,
}

pub const HOST: &str = "127.0.0.1";

/// Variables of the caller's shell that would send a libpq client elsewhere
/// than the tunnel, or make it ask for TLS or a password the tunnel has no
/// use for.
pub const STALE: [&str; 15] = [
    "PGHOSTADDR",
    "PGSERVICE",
    "PGSERVICEFILE",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGSSLROOTCERT",
    "PGSSLCRL",
    "PGSSLCRLDIR",
    "PGSSLNEGOTIATION",
    "PGREQUIRESSL",
    "PGCHANNELBINDING",
    "PGGSSENCMODE",
    "PGREQUIREAUTH",
];

impl Local<'_> {
    /// No TLS and no password: the tunnel authenticates.
    pub fn url(&self) -> String {
        match self.engine {
            Engine::Clickhouse => return format!("http://{HOST}:{}/", self.port),
            Engine::Doris => {
                return format!(
                    "mysql://{}@{HOST}:{}/{}",
                    percent_encode(self.user),
                    self.port,
                    percent_encode(self.opened.database.as_str())
                );
            }
            _ => {}
        }
        format!(
            "postgresql://{}@{HOST}:{}/{}?sslmode=disable",
            percent_encode(self.user),
            self.port,
            percent_encode(self.opened.database.as_str())
        )
    }
}

/// The variables to set, the URLs first.
pub fn variables(locals: &[Local<'_>]) -> Vec<(String, String)> {
    let urls = locals
        .iter()
        .map(|local| (local.opened.env.to_string(), local.url()));
    let libpq = locals
        .iter()
        .filter(|local| local.opened.default)
        .flat_map(|local| {
            if matches!(local.engine, Engine::Clickhouse | Engine::Doris) {
                let keys = if local.engine == Engine::Doris {
                    [
                        "MYSQL_HOST",
                        "MYSQL_TCP_PORT",
                        "MYSQL_DATABASE",
                        "MYSQL_USER",
                    ]
                } else {
                    [
                        "CLICKHOUSE_HOST",
                        "CLICKHOUSE_PORT",
                        "CLICKHOUSE_DATABASE",
                        "CLICKHOUSE_USER",
                    ]
                };
                return vec![
                    (keys[0], HOST.into()),
                    (keys[1], local.port.to_string()),
                    (keys[2], local.opened.database.to_string()),
                    (keys[3], local.user.into()),
                ];
            }
            vec![
                ("PGHOST", HOST.to_owned()),
                ("PGPORT", local.port.to_string()),
                ("PGDATABASE", local.opened.database.to_string()),
                ("PGUSER", local.user.to_owned()),
                ("PGSSLMODE", "disable".to_owned()),
            ]
        })
        .map(|(name, value)| (name.to_owned(), value));
    urls.chain(libpq).collect()
}

#[cfg(test)]
mod tests {
    use pgate_common::{DatabaseName, RoleName};

    use super::*;
    use crate::project::EnvName;

    fn opened(database: &str, env: &str, default: bool) -> Opened {
        Opened {
            label: database.to_owned(),
            database: DatabaseName::of(database),
            role: Some(RoleName::of("unused")),
            env: EnvName::new(env).unwrap(),
            default,
        }
    }

    #[test]
    fn each_database_has_its_url_and_the_default_one_the_libpq_variables() {
        let (app, warehouse) = (
            opened("app", "DATABASE_URL", true),
            opened("warehouse", "ANALYTICS_DATABASE_URL", false),
        );
        let locals = [
            Local {
                engine: Engine::Postgres,
                opened: &app,
                user: "app_rw",
                port: 50001,
            },
            Local {
                engine: Engine::Postgres,
                opened: &warehouse,
                user: "alice",
                port: 50002,
            },
        ];
        let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        assert_eq!(
            variables(&locals),
            [
                pair(
                    "DATABASE_URL",
                    "postgresql://app_rw@127.0.0.1:50001/app?sslmode=disable"
                ),
                pair(
                    "ANALYTICS_DATABASE_URL",
                    "postgresql://alice@127.0.0.1:50002/warehouse?sslmode=disable"
                ),
                pair("PGHOST", "127.0.0.1"),
                pair("PGPORT", "50001"),
                pair("PGDATABASE", "app"),
                pair("PGUSER", "app_rw"),
                pair("PGSSLMODE", "disable"),
            ]
        );
    }

    #[test]
    fn names_are_escaped_in_the_url() {
        let odd = opened("my db", "DATABASE_URL", true);
        let local = Local {
            engine: Engine::Postgres,
            opened: &odd,
            user: "a@b",
            port: 5433,
        };
        assert_eq!(
            local.url(),
            "postgresql://a%40b@127.0.0.1:5433/my%20db?sslmode=disable"
        );
    }

    #[test]
    fn nothing_set_is_also_removed() {
        let app = opened("app", "DATABASE_URL", true);
        let local = Local {
            engine: Engine::Postgres,
            opened: &app,
            user: "u",
            port: 1,
        };
        for (name, _) in variables(&[local]) {
            assert!(!STALE.contains(&name.as_str()), "{name}");
        }
    }
}
