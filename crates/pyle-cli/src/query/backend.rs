//! Keep SQL and result formats separate from the transport.
use super::{
    Answer, Limits, Mode, Schema, TableFilter,
    cell::Cell,
    schema::{Column as Field, Relation, RelationKind},
    session::{Column, Session as Pg},
};
use crate::{
    error::{CliError, ErrorKind, Result, fail_as},
    tunnel::{Connection, Tunnel},
};
use pyle_common::Engine;
use serde_json::Value;
use std::time::Duration;

pub enum Session {
    Postgres(Pg),
    Remote(Remote),
}
pub struct Remote {
    guard: Connection,
    user: String,
    db: String,
    engine: Engine,
    readonly: bool,
}
fn query_error(e: impl std::fmt::Display) -> CliError {
    fail_as(ErrorKind::Query, e.to_string())
}
impl Session {
    pub async fn open(t: Tunnel) -> Result<Self> {
        if t.engine == Engine::Postgres {
            return Pg::open(t).await.map(Self::Postgres);
        }
        let crate::tunnel::Source::Saved(dir) = &t.source else {
            return Err(query_error("expected a local query profile"));
        };
        let readonly = dir.load()?.is_some_and(|p| {
            p.databases.iter().any(|db| {
                db.name == t.database.as_str()
                    && db.read_only_roles.iter().any(|r| r == t.user.as_str())
            })
        });
        Ok(Self::Remote(Remote {
            user: t.user.clone(),
            db: t.database.clone(),
            engine: t.engine,
            readonly,
            guard: t.open_private().await?,
        }))
    }
    pub fn is_closed(&self) -> bool {
        matches!(self,Self::Postgres(p) if p.is_closed())
    }
    pub async fn close(self) {
        if let Self::Postgres(p) = self {
            p.close().await
        }
    }
    pub async fn query(&mut self, sql: &str, limits: &Limits) -> Result<Answer> {
        match self {
            Self::Postgres(p) => p.query(sql, limits).await,
            Self::Remote(r) => tokio::time::timeout(limits.timeout, r.run(sql, limits, false))
                .await
                .map_err(|_| query_error("query timed out"))?,
        }
    }
    pub async fn schema(&mut self, table: Option<&TableFilter>) -> Result<Vec<Schema>> {
        match self {
            Self::Postgres(p) => p.schema(table).await,
            Self::Remote(r) => tokio::time::timeout(Duration::from_secs(30), r.schema(table))
                .await
                .map_err(|_| query_error("introspection timed out"))?,
        }
    }
}
impl Remote {
    async fn run(&self, sql: &str, limits: &Limits, metadata: bool) -> Result<Answer> {
        match self.engine {
            Engine::Clickhouse => self.clickhouse(sql, limits).await,
            Engine::Doris | Engine::Mysql => self.mysql(sql, limits, metadata).await,
            _ => Err(query_error("unsupported engine")),
        }
    }
    async fn clickhouse(&self, sql: &str, l: &Limits) -> Result<Answer> {
        let addr = self.guard.endpoint();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(query_error)?;
        let mut req = client
            .post(format!("http://{addr}/"))
            .basic_auth(&self.user, Some(self.guard.password()))
            .query(&[
                ("default_format", "JSONCompact".to_string()),
                ("max_execution_time", l.timeout.as_secs().max(1).to_string()),
                ("max_result_rows", (l.rows.get() + 1).to_string()),
                ("result_overflow_mode", "break".into()),
            ]);
        if l.mode == Mode::ReadOnly {
            req = req.query(&[("readonly", "1")])
        }
        let mut response = req.body(sql.to_owned()).send().await.map_err(query_error)?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(query_error)? {
            if bytes.len() + chunk.len() > 64 * 1024 * 1024 {
                return Err(query_error("result exceeds 64 MiB"));
            }
            bytes.extend(chunk);
        }
        if !response.status().is_success() {
            return Err(query_error(
                String::from_utf8_lossy(&bytes)
                    .chars()
                    .take(1024)
                    .collect::<String>(),
            ));
        }
        let mut answer = Answer {
            columns: vec![],
            rows: vec![],
            affected: None,
            truncated: false,
        };
        if bytes.is_empty() && l.mode == Mode::Write {
            return Ok(answer);
        }
        let mut doc: Value = serde_json::from_slice(&bytes)
            .map_err(|_| query_error("expected JSONCompact, omit explicit FORMAT"))?;
        let meta = doc["meta"]
            .as_array()
            .ok_or_else(|| query_error("no column metadata"))?;
        for col in meta {
            answer.columns.push(Column {
                name: col["name"].as_str().unwrap_or_default().into(),
                type_name: col["type"].as_str().unwrap_or_default().into(),
            })
        }
        let rows = doc["data"]
            .as_array_mut()
            .ok_or_else(|| query_error("missing rows"))?;
        answer.truncated = rows.len() > l.rows.get() as usize;
        for row in rows.iter_mut().take(l.rows.get() as usize) {
            let row = row
                .as_array_mut()
                .filter(|v| v.len() == answer.columns.len())
                .ok_or_else(|| query_error("unexpected row format"))?;
            answer.rows.push(
                row.iter_mut()
                    .map(|v| match v.take() {
                        Value::Null => Cell::Null,
                        Value::Bool(b) => Cell::Bool(b),
                        Value::String(s) => Cell::Text(s),
                        v => Cell::Json(v),
                    })
                    .collect(),
            )
        }
        Ok(answer)
    }
    async fn mysql(&self, sql: &str, l: &Limits, metadata: bool) -> Result<Answer> {
        use futures_util::TryStreamExt;
        use sqlx::{
            Column as _, Connection as _, Either, Row, TypeInfo,
            mysql::{MySqlConnectOptions, MySqlConnection, MySqlSslMode},
        };
        let addr = self.guard.endpoint();
        let opts = MySqlConnectOptions::new()
            .host("127.0.0.1")
            .port(addr.port())
            .username(&self.user)
            .password(self.guard.password())
            .database(&self.db)
            .ssl_mode(MySqlSslMode::Disabled);
        let mut conn = MySqlConnection::connect_with(&opts)
            .await
            .map_err(query_error)?;
        if l.mode == Mode::ReadOnly && !metadata {
            let deny = || {
                fail_as(
                    ErrorKind::Denied,
                    "MySQL protocol requires a verified read-only account or explicit --write",
                )
            };
            if !self.readonly {
                return Err(deny());
            }
            let grants = sqlx::raw_sql("SHOW GRANTS")
                .fetch_all(&mut conn)
                .await
                .map_err(|_| deny())?;
            if grants.is_empty()
                || !grants.iter().all(|row| {
                    if self.engine == Engine::Mysql {
                        // Reject inherited roles, grant options and every non-SELECT privilege.
                        let Ok(grant) = row.try_get_unchecked::<String, _>(0) else {
                            return false;
                        };
                        return mysql_read_grant(&grant);
                    }
                    // A role can carry additional inherited privileges.
                    let Ok(Some(roles)) = row.try_get_unchecked::<Option<String>, _>("Roles")
                    else {
                        return false;
                    };
                    if !roles.trim().is_empty() {
                        return false;
                    }
                    let mut select = false;
                    for col in row
                        .columns()
                        .iter()
                        .filter(|c| c.name().to_ascii_lowercase().ends_with("privs"))
                    {
                        let Ok(value) = row.try_get_unchecked::<Option<String>, _>(col.ordinal())
                        else {
                            return false;
                        };
                        let value = value.unwrap_or_default().to_ascii_lowercase();
                        if value.is_empty() || value == "null" || value == "n/a" {
                            continue;
                        }
                        for grant in value.split(';') {
                            let Some((_, privs)) = grant.rsplit_once(':') else {
                                return false;
                            };
                            if col.name().eq_ignore_ascii_case("WorkloadGroupPrivs")
                                && privs.trim() == "usage_priv"
                            {
                                continue;
                            }
                            if privs.trim() != "select_priv" {
                                return false;
                            }
                            select = true
                        }
                    }
                    select
                })
            {
                return Err(deny());
            }
        }
        let timeout = if self.engine == Engine::Mysql {
            format!(
                "SET SESSION max_execution_time = {}",
                l.timeout.as_millis().clamp(1, u32::MAX as u128)
            )
        } else {
            format!("SET query_timeout = {}", l.timeout.as_secs().max(1))
        };
        sqlx::raw_sql(sqlx::AssertSqlSafe(timeout))
            .execute(&mut conn)
            .await
            .map_err(query_error)?;
        let mut stream = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).fetch_many(&mut conn);
        let mut answer = Answer {
            columns: vec![],
            rows: vec![],
            affected: None,
            truncated: false,
        };
        while let Some(item) = stream.try_next().await.map_err(query_error)? {
            match item {
                Either::Left(result) => {
                    if answer.columns.is_empty() {
                        answer.affected = Some(result.rows_affected())
                    }
                }
                Either::Right(row) => {
                    if answer.rows.len() >= l.rows.get() as usize {
                        answer.truncated = true;
                        break;
                    }
                    if answer.columns.is_empty() {
                        answer.columns = row
                            .columns()
                            .iter()
                            .map(|c| Column {
                                name: c.name().into(),
                                type_name: c.type_info().name().into(),
                            })
                            .collect()
                    }
                    let mut cells = Vec::new();
                    for (i, c) in answer.columns.iter().enumerate() {
                        let v = row
                            .try_get_unchecked::<Option<Vec<u8>>, _>(i)
                            .map_err(query_error)?;
                        cells.push(match v {
                            None => Cell::Null,
                            Some(b) => match String::from_utf8(b) {
                                Ok(s)
                                    if matches!(
                                        c.type_name.as_str(),
                                        "INT" | "TINYINT" | "BIGINT" | "SMALLINT"
                                    ) =>
                                {
                                    s.parse().map(Cell::Int).unwrap_or(Cell::Text(s))
                                }
                                Ok(s) => Cell::Text(s),
                                Err(e) => Cell::Bytes(e.into_bytes()),
                            },
                        })
                    }
                    answer.rows.push(cells)
                }
            }
        }
        Ok(answer)
    }
    async fn schema(&self, filter: Option<&TableFilter>) -> Result<Vec<Schema>> {
        let sql = if self.engine == Engine::Clickhouse {
            "SELECT c.database,c.table,c.name,c.type,toString(startsWith(c.type,'Nullable(')),t.engine FROM system.columns c JOIN system.tables t ON c.database=t.database AND c.table=t.name WHERE c.database=currentDatabase() ORDER BY c.table,c.position"
        } else {
            "SELECT c.TABLE_SCHEMA,c.TABLE_NAME,c.COLUMN_NAME,c.COLUMN_TYPE,c.IS_NULLABLE,t.TABLE_TYPE FROM information_schema.columns c JOIN information_schema.tables t ON c.TABLE_SCHEMA=t.TABLE_SCHEMA AND c.TABLE_NAME=t.TABLE_NAME WHERE c.TABLE_SCHEMA=DATABASE() ORDER BY c.TABLE_NAME,c.ORDINAL_POSITION"
        };
        let result = self
            .run(
                sql,
                &Limits {
                    mode: Mode::ReadOnly,
                    timeout: Duration::from_secs(30),
                    rows: std::num::NonZeroU32::new(100000).expect("positive constant"),
                },
                true,
            )
            .await?;
        if result.truncated {
            return Err(query_error("too many columns"));
        }
        let mut schemas = Vec::<Schema>::new();
        for row in result.rows {
            let [db, name, column, ty, nullable, kind] = row.as_slice() else {
                return Err(query_error("invalid schema result"));
            };
            let (db, name) = (db.text(), name.text());
            if filter.is_some_and(|f| f.name != name || f.schema.as_ref().is_some_and(|n| n != &db))
            {
                continue;
            }
            if schemas.is_empty() {
                schemas.push(Schema {
                    name: db,
                    relations: vec![],
                })
            }
            let relations = &mut schemas[0].relations;
            if relations.last().is_none_or(|r| r.name != name) {
                relations.push(Relation {
                    name,
                    kind: if kind.text().eq_ignore_ascii_case("view") {
                        RelationKind::View
                    } else {
                        RelationKind::Table
                    },
                    columns: vec![],
                    primary_key: None,
                    indexes: vec![],
                    foreign_keys: vec![],
                });
            }
            if let Some(r) = relations.last_mut() {
                r.columns.push(Field {
                    name: column.text(),
                    type_name: ty.text(),
                    nullable: matches!(nullable.text().as_str(), "1" | "YES"),
                    default: None,
                })
            }
        }
        Ok(schemas)
    }
}

fn mysql_read_grant(grant: &str) -> bool {
    (grant.starts_with("GRANT SELECT ON ") || grant.starts_with("GRANT USAGE ON *.* TO "))
        && grant.contains(" TO ")
        && !grant.contains(" WITH ")
}

#[test]
fn mysql_read_grants_refuse_writes_roles_and_grant_options() {
    assert!(mysql_read_grant("GRANT USAGE ON *.* TO `demo`@`%`"));
    assert!(mysql_read_grant("GRANT SELECT ON `demo`.* TO `demo`@`%`"));
    for grant in [
        "GRANT SELECT, INSERT ON *.* TO x",
        "GRANT SELECT ON *.* TO x WITH GRANT OPTION",
        "GRANT `ops`@`%` TO x",
    ] {
        assert!(!mysql_read_grant(grant));
    }
}
