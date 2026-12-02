//! The state store: a PostgreSQL database shared by every `pgated` instance
//! (locks, known identities, open sessions), or nothing at all.
//!
//! Without a store the state lives in the memory of the one instance: fine
//! for development and tests, wrong for anything that restarts or scales.
//! All the SQL of `pgated` is in this file.

use std::time::Duration;

use pgate_common::api::{LockInfo, SessionInfo};
use r2e::prelude::*;
use sqlx::postgres::{PgListener, PgPool, PgPoolOptions};

use crate::config::PgateSettings;

/// A lock was written or removed; the payload is its `sub`.
pub const LOCKS_CHANNEL: &str = "pgate_locks";
/// A session must be closed; the payload is its id.
pub const KILL_CHANNEL: &str = "pgate_kill";

/// A session row not refreshed for this long belongs to a dead instance.
const SESSION_STALE_SECS: i64 = 60;

pub type StoreError = sqlx::Error;

#[derive(Clone, Default)]
pub struct Store {
    pool: Option<PgPool>,
}

type LockRow = (String, Option<String>, String, String, i64, Option<i64>);
type SessionRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    i64,
);

fn secs(value: i64) -> u64 {
    u64::try_from(value).unwrap_or_default()
}

fn stamp(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

impl Store {
    /// No database: the caller keeps everything in memory.
    pub fn memory() -> Self {
        Self::default()
    }

    /// Connects and brings the schema up to date.
    pub async fn connect(url: &str, timeout: Duration) -> Result<Self, String> {
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(timeout)
            .connect(url)
            .await
            .map_err(|error| format!("cannot reach the state store: {error}"))?;
        // Takes an advisory lock: instances booting together do not race.
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|error| format!("cannot migrate the state store: {error}"))?;
        Ok(Self { pool: Some(pool) })
    }

    pub fn is_shared(&self) -> bool {
        self.pool.is_some()
    }

    /// The pool, for the callers that only exist with a database.
    fn pool(&self) -> Result<&PgPool, StoreError> {
        self.pool.as_ref().ok_or(sqlx::Error::PoolClosed)
    }

    /// A connection that receives what the other instances announce.
    pub async fn listen(&self) -> Result<PgListener, StoreError> {
        let mut listener = PgListener::connect_with(self.pool()?).await?;
        listener.listen_all([LOCKS_CHANNEL, KILL_CHANNEL]).await?;
        Ok(listener)
    }

    pub async fn notify(&self, channel: &str, payload: &str) -> Result<(), StoreError> {
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(channel)
            .bind(payload)
            .execute(self.pool()?)
            .await?;
        Ok(())
    }

    /// The locks in force.
    pub async fn locks(&self) -> Result<Vec<LockInfo>, StoreError> {
        let rows: Vec<LockRow> = sqlx::query_as(
            "SELECT sub, username, reason, author, \
                    extract(epoch FROM created_at)::bigint, \
                    extract(epoch FROM expires_at)::bigint \
             FROM pgate_locks WHERE expires_at IS NULL OR expires_at > now() \
             ORDER BY created_at, sub",
        )
        .fetch_all(self.pool()?)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(sub, username, reason, author, created_at, expires_at)| LockInfo {
                    sub,
                    username,
                    reason,
                    author,
                    created_at: secs(created_at),
                    expires_at: expires_at.map(secs),
                },
            )
            .collect())
    }

    /// Writes a lock (replacing the one the identity may already have) and
    /// tells the other instances.
    pub async fn put_lock(&self, lock: &LockInfo) -> Result<(), StoreError> {
        let mut tx = self.pool()?.begin().await?;
        sqlx::query(
            "INSERT INTO pgate_locks (sub, username, reason, author, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, to_timestamp($5), to_timestamp($6)) \
             ON CONFLICT (sub) DO UPDATE SET username = excluded.username, \
                 reason = excluded.reason, author = excluded.author, \
                 created_at = excluded.created_at, expires_at = excluded.expires_at",
        )
        .bind(&lock.sub)
        .bind(&lock.username)
        .bind(&lock.reason)
        .bind(&lock.author)
        .bind(stamp(lock.created_at) as f64)
        .bind(lock.expires_at.map(|at| stamp(at) as f64))
        .execute(&mut *tx)
        .await?;
        // Delivered at commit: a listener never sees the news before the row.
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(LOCKS_CHANNEL)
            .bind(&lock.sub)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }

    pub async fn delete_lock(&self, sub: &str) -> Result<bool, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        let deleted = sqlx::query("DELETE FROM pgate_locks WHERE sub = $1")
            .bind(sub)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(LOCKS_CHANNEL)
            .bind(sub)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(deleted > 0)
    }

    /// Housekeeping: locks past their end, sessions of dead instances.
    pub async fn purge(&self) -> Result<(), StoreError> {
        let pool = self.pool()?;
        sqlx::query("DELETE FROM pgate_locks WHERE expires_at <= now()")
            .execute(pool)
            .await?;
        sqlx::query("DELETE FROM pgate_sessions WHERE seen_at < now() - make_interval(secs => $1)")
            .bind(SESSION_STALE_SECS as f64)
            .execute(pool)
            .await?;
        Ok(())
    }

    /// Records that `sub` goes by `username`.
    pub async fn remember(&self, sub: &str, username: &str) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO pgate_identities (sub, username) VALUES ($1, $2) \
             ON CONFLICT (sub) DO UPDATE SET username = excluded.username, seen_at = now()",
        )
        .bind(sub)
        .bind(username)
        .execute(self.pool()?)
        .await?;
        Ok(())
    }

    /// The identity last seen under `username`.
    pub async fn find_sub(&self, username: &str) -> Result<Option<String>, StoreError> {
        let row: Option<(String,)> = sqlx::query_as(
            "SELECT sub FROM pgate_identities WHERE username = $1 ORDER BY seen_at DESC LIMIT 1",
        )
        .bind(username)
        .fetch_optional(self.pool()?)
        .await?;
        Ok(row.map(|(sub,)| sub))
    }

    pub async fn session_opened(&self, session: &SessionInfo) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO pgate_sessions \
                 (id, instance, sub, username, database, role, client_addr, started_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, to_timestamp($8), to_timestamp($9)) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&session.id)
        .bind(&session.instance)
        .bind(&session.sub)
        .bind(&session.username)
        .bind(&session.database)
        .bind(&session.role)
        .bind(&session.client_addr)
        .bind(stamp(session.started_at) as f64)
        .bind(stamp(session.expires_at) as f64)
        .execute(self.pool()?)
        .await?;
        Ok(())
    }

    pub async fn session_closed(&self, id: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM pgate_sessions WHERE id = $1")
            .bind(id)
            .execute(self.pool()?)
            .await?;
        Ok(())
    }

    /// Makes the rows of `instance` exactly the sessions it holds: refreshes
    /// them, writes back the ones a store outage lost, drops the others.
    pub async fn sync_sessions(
        &self,
        instance: &str,
        open: &[SessionInfo],
    ) -> Result<(), StoreError> {
        let ids: Vec<String> = open.iter().map(|session| session.id.clone()).collect();
        let refreshed: Vec<(String,)> = sqlx::query_as(
            "UPDATE pgate_sessions SET seen_at = now() \
             WHERE instance = $1 AND id = ANY($2) RETURNING id",
        )
        .bind(instance)
        .bind(&ids)
        .fetch_all(self.pool()?)
        .await?;
        sqlx::query("DELETE FROM pgate_sessions WHERE instance = $1 AND id <> ALL($2)")
            .bind(instance)
            .bind(&ids)
            .execute(self.pool()?)
            .await?;
        for session in open {
            if !refreshed.iter().any(|(id,)| *id == session.id) {
                self.session_opened(session).await?;
            }
        }
        Ok(())
    }

    /// The sessions open on every live instance.
    pub async fn sessions(&self) -> Result<Vec<SessionInfo>, StoreError> {
        let rows: Vec<SessionRow> = sqlx::query_as(
            "SELECT id, instance, sub, username, database, role, client_addr, \
                    extract(epoch FROM started_at)::bigint, \
                    extract(epoch FROM expires_at)::bigint \
             FROM pgate_sessions WHERE seen_at >= now() - make_interval(secs => $1) \
             ORDER BY started_at, id",
        )
        .bind(SESSION_STALE_SECS as f64)
        .fetch_all(self.pool()?)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    id,
                    instance,
                    sub,
                    username,
                    database,
                    role,
                    client_addr,
                    started_at,
                    expires_at,
                )| {
                    SessionInfo {
                        id,
                        sub,
                        username,
                        database,
                        role,
                        client_addr,
                        started_at: secs(started_at),
                        expires_at: secs(expires_at),
                        instance,
                    }
                },
            )
            .collect())
    }
}

/// Opens the store named by `pgate.store.url`. A store that is configured and
/// cannot be reached stops the boot: without it `pgated` would not know who
/// is locked.
#[producer]
pub async fn load_store(settings: PgateSettings) -> Result<Store, BootError> {
    let store = &settings.store;
    let Some(url) = store.url() else {
        tracing::warn!(
            "pgate.store.url is not set: locks and sessions are kept in memory, \
             lost on restart and not shared between instances"
        );
        return Ok(Store::memory());
    };
    let timeout = Duration::from_secs(store.connect_timeout_secs.max(1));
    Ok(Store::connect(url, timeout).await?)
}
