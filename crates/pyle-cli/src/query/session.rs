//! A PostgreSQL session through the tunnel, for a program that is not a
//! PostgreSQL client: `pyle db query`, `pyle db schema`, and the next ones
//! (an MCP server names itself by its [`ApplicationName`]).
//!
//! The tunnel and the client meet in memory, not on a local port: no other
//! program of the machine can use the session while it is open.

use std::num::NonZeroU32;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinHandle;
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, Config, NoTls};

use super::cell::{Cell, type_name};
use crate::error::{CliError, ErrorKind, Result, fail, fail_as};
use crate::tunnel::Tunnel;

/// How long the tunnel and pyled may take to open the session.
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
/// Beyond the `statement_timeout` given to PostgreSQL, for the answer to come
/// back.
const ANSWER_GRACE: Duration = Duration::from_secs(10);
/// How long pyled may take to see a session end.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether a statement may change anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// A `READ ONLY` transaction, rolled back.
    ReadOnly,
    /// A transaction committed once the statement succeeded.
    Write,
}

/// What one statement may cost.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub mode: Mode,
    /// `statement_timeout` of the transaction.
    pub timeout: Duration,
    /// Rows kept; one more is read to know whether there were more.
    pub rows: NonZeroU32,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Column {
    pub name: String,
    /// As SQL writes it: `int4`, `text[]`.
    #[serde(rename = "type")]
    pub type_name: String,
}

/// The answer to one statement.
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    /// Empty for a statement that returns no rows (`UPDATE` without
    /// `RETURNING`, `SET`).
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Cell>>,
    /// Rows were left out: there were more than [`Limits::rows`].
    pub truncated: bool,
    /// The rows a statement without result changed.
    pub affected: Option<u64>,
}

pub struct Session {
    pub(super) client: Client,
    /// What carries the session: the protocol, and the tunnel under it.
    tasks: Vec<JoinHandle<()>>,
    /// An answer was not one of PostgreSQL, or never came: what state the
    /// session is in is not known, and it runs nothing more.
    broken: bool,
}

impl Session {
    /// Opens the session the tunnel is set for: its database, its role, its
    /// application name, with the certificate of the login.
    pub async fn open(tunnel: Tunnel) -> Result<Self> {
        let (user, database) = (tunnel.user.clone(), tunnel.database.clone());
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        // A refusal is told to the client as a PostgreSQL error, which
        // `connect_raw` returns.
        let relay = tokio::spawn(async move {
            let _ = tunnel.serve(theirs).await;
        });
        let mut session = Self::over(ours, &user, &database).await?;
        session.tasks.push(relay);
        Ok(session)
    }

    /// Whether the session ended under us: pyled closed it, or the network.
    pub fn is_closed(&self) -> bool {
        self.broken || self.client.is_closed()
    }

    /// Ends the session as a client does, and waits for the tunnel to have
    /// passed it on: pyled sees a session closed, not a connection lost.
    pub async fn close(self) {
        let Self {
            client,
            tasks,
            broken,
        } = self;
        drop(client);
        for task in tasks {
            if broken {
                // Nothing orderly is left to wait for.
                task.abort();
                continue;
            }
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, task).await;
        }
    }

    /// A session over a stream that speaks plain PostgreSQL.
    pub(super) async fn over<S>(stream: S, user: &str, database: &str) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut config = Config::new();
        config
            .user(user)
            .dbname(database)
            .ssl_mode(SslMode::Disable);
        let connect = config.connect_raw(stream, NoTls);
        let (client, connection) = match tokio::time::timeout(OPEN_TIMEOUT, connect).await {
            Ok(connected) => connected.map_err(|error| failure(&error, true))?,
            Err(_) => return Err(silent(OPEN_TIMEOUT)),
        };
        let protocol = tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            client,
            tasks: vec![protocol],
            broken: false,
        })
    }

    /// Runs one statement in a transaction of its own.
    pub async fn query(&mut self, sql: &str, limits: &Limits) -> Result<Answer> {
        let deadline = limits.timeout + ANSWER_GRACE;
        match tokio::time::timeout(deadline, self.run(sql, limits)).await {
            Ok(answer) => answer.map_err(|error| self.failed(&error)),
            Err(_) => {
                self.broken = true;
                Err(silent(deadline))
            }
        }
    }

    /// The failure of a statement; one PostgreSQL did not say itself leaves
    /// the session unusable.
    pub(super) fn failed(&mut self, error: &tokio_postgres::Error) -> CliError {
        self.broken |= error.as_db_error().is_none();
        failure(error, false)
    }

    async fn run(
        &mut self,
        sql: &str,
        limits: &Limits,
    ) -> std::result::Result<Answer, tokio_postgres::Error> {
        let transaction = self
            .client
            .build_transaction()
            .read_only(limits.mode == Mode::ReadOnly)
            .start()
            .await?;
        let timeout = limits.timeout.as_millis();
        let set = format!("SET LOCAL statement_timeout = {timeout}");
        transaction.batch_execute(&set).await?;
        // A prepared statement is one statement: PostgreSQL refuses several.
        let statement = transaction.prepare(sql).await?;
        let columns: Vec<Column> = statement
            .columns()
            .iter()
            .map(|column| Column {
                name: column.name().to_owned(),
                type_name: type_name(column.type_()),
            })
            .collect();
        let answer = if columns.is_empty() {
            let affected = transaction.execute(&statement, &[]).await?;
            Answer {
                columns,
                rows: Vec::new(),
                truncated: false,
                affected: Some(affected),
            }
        } else {
            let kept = limits.rows.get() as usize;
            // Only one row more than kept crosses the tunnel.
            let asked = i32::try_from(kept + 1).unwrap_or(i32::MAX);
            let portal = transaction.bind(&statement, &[]).await?;
            let fetched = transaction.query_portal(&portal, asked).await?;
            let truncated = fetched.len() > kept;
            let rows = fetched
                .iter()
                .take(kept)
                .map(|row| {
                    (0..row.len())
                        .map(|at| row.try_get::<_, Cell>(at))
                        .collect()
                })
                .collect::<std::result::Result<_, _>>()?;
            Answer {
                columns,
                rows,
                truncated,
                affected: None,
            }
        };
        match limits.mode {
            Mode::ReadOnly => transaction.rollback().await?,
            Mode::Write => transaction.commit().await?,
        }
        Ok(answer)
    }
}

fn silent(waited: Duration) -> CliError {
    fail_as(
        ErrorKind::Unreachable,
        format!("pyled did not answer within {} s", waited.as_secs()),
    )
}

/// An error of PostgreSQL, of pyled or of the tunnel, with its SQLSTATE,
/// its detail and its hint. While the session opens, a refusal is sorted by
/// [`ErrorKind::of_connection`]; afterwards it is the statement that failed.
pub(super) fn failure(error: &tokio_postgres::Error, opening: bool) -> CliError {
    let Some(db) = error.as_db_error() else {
        return if opening || error.is_closed() {
            fail_as(
                ErrorKind::Unreachable,
                format!("the connection to pyled was lost: {error}"),
            )
        } else {
            fail(error.to_string())
        };
    };
    let code = db.code().code();
    let kind = if opening {
        ErrorKind::of_connection(code, db.message(), db.hint())
    } else {
        ErrorKind::Query
    };
    let hint = db
        .hint()
        .map(str::to_owned)
        .or_else(|| ours(code, db.message()));
    CliError {
        kind,
        message: db.message().to_owned(),
        detail: db.detail().map(str::to_owned),
        hint,
        sqlstate: Some(code.to_owned()),
    }
}

/// What to do about a refusal that comes from the limits of `pyle db query`.
fn ours(sqlstate: &str, message: &str) -> Option<String> {
    let hint = match sqlstate {
        "25006" => "pyle db query is read only by default: add --write to change data",
        "57014" if message.contains("statement timeout") => {
            "the statement ran longer than --timeout (30s by default)"
        }
        "42601" if message.contains("multiple commands") => {
            "pyle db query runs one statement per call"
        }
        _ => return None,
    };
    Some(hint.to_owned())
}

#[cfg(test)]
mod tests {
    use super::ours;

    #[test]
    fn the_limits_of_pyle_say_how_to_lift_them() {
        let read_only = "cannot execute INSERT in a read-only transaction";
        assert!(ours("25006", read_only).unwrap().contains("--write"));
        let timeout = "canceling statement due to statement timeout";
        assert!(ours("57014", timeout).unwrap().contains("--timeout"));
        assert_eq!(
            ours("57014", "canceling statement due to user request"),
            None
        );
        let several = "cannot insert multiple commands into a prepared statement";
        assert!(ours("42601", several).unwrap().contains("one statement"));
        assert_eq!(ours("42601", "syntax error at or near \"selec\""), None);
    }
}
