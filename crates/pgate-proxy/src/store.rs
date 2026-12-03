//! The state store: a PostgreSQL database shared by every `pgated` instance
//! (locks, known identities and what their certificates say, open sessions),
//! or nothing at all.
//!
//! Without a store the state lives in the memory of the one instance: fine
//! for development and tests, wrong for anything that restarts or scales.
//! All the SQL of `pgated` is in this file.

use std::time::Duration;

use pgate_common::api::{AuditEvent, AuditQuery, LockInfo, SessionInfo};
use r2e::prelude::*;
use sqlx::postgres::{PgListener, PgPool, PgPoolOptions};

use crate::config::PgateSettings;

/// A lock or a withdrawal was written or removed; the payload is its `sub`.
pub const LOCKS_CHANNEL: &str = "pgate_locks";
/// A session must be closed; the payload is its id.
pub const KILL_CHANNEL: &str = "pgate_kill";
/// A cancel request reached an instance that does not hold the session; the
/// payload is the client's key (`CancelKey::to_payload`).
pub const CANCEL_CHANNEL: &str = "pgate_cancel";

/// A session row not refreshed for this long belongs to a dead instance.
const SESSION_STALE_SECS: i64 = 60;

mod rate;

pub type StoreError = sqlx::Error;

#[derive(Clone, Default)]
pub struct Store {
    pool: Option<PgPool>,
}

type LockRow = (String, Option<String>, String, String, i64, Option<i64>);

/// An identity holding a certificate that has not expired, with every group
/// those certificates may carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    pub sub: String,
    pub username: String,
    pub groups: Vec<String>,
    pub expires_at: u64,
}

/// Groups an identity was taken out of. The certificates issued up to `at`
/// may still name them, and are not believed on that point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawal {
    pub sub: String,
    pub groups: Vec<String>,
    pub at: u64,
    /// End of the last certificate concerned: nothing to remember after.
    pub expires_at: u64,
}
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
        listener
            .listen_all([LOCKS_CHANNEL, KILL_CHANNEL, CANCEL_CHANNEL])
            .await?;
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

    /// Housekeeping: locks and withdrawals past their end, sessions of dead
    /// instances.
    pub async fn purge(&self) -> Result<(), StoreError> {
        let pool = self.pool()?;
        sqlx::query("DELETE FROM pgate_locks WHERE expires_at <= now()")
            .execute(pool)
            .await?;
        sqlx::query("DELETE FROM pgate_withdrawals WHERE expires_at <= now()")
            .execute(pool)
            .await?;
        self.rate_purge().await?;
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

    /// Records a certificate issued to `holder`. The groups add up with the
    /// ones of its certificates still valid: an older certificate goes on
    /// naming a group the newest one has lost.
    pub async fn certificate_issued(&self, holder: &Holder) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO pgate_identities AS known (sub, username, groups, cert_expires_at) \
             VALUES ($1, $2, $3, to_timestamp($4)) \
             ON CONFLICT (sub) DO UPDATE SET username = excluded.username, seen_at = now(), \
                 groups = CASE WHEN known.cert_expires_at > now() \
                     THEN ARRAY(SELECT DISTINCT unnest(known.groups || excluded.groups)) \
                     ELSE excluded.groups END, \
                 cert_expires_at = greatest(known.cert_expires_at, excluded.cert_expires_at)",
        )
        .bind(&holder.sub)
        .bind(&holder.username)
        .bind(&holder.groups)
        .bind(stamp(holder.expires_at) as f64)
        .execute(self.pool()?)
        .await?;
        Ok(())
    }

    /// The identities whose certificates have not all expired.
    pub async fn holders(&self) -> Result<Vec<Holder>, StoreError> {
        let rows: Vec<(String, String, Vec<String>, i64)> = sqlx::query_as(
            "SELECT sub, username, groups, extract(epoch FROM cert_expires_at)::bigint \
             FROM pgate_identities WHERE cert_expires_at > now() ORDER BY sub",
        )
        .fetch_all(self.pool()?)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(sub, username, groups, expires_at)| Holder {
                sub,
                username,
                groups,
                expires_at: secs(expires_at),
            })
            .collect())
    }

    /// The withdrawals in force.
    pub async fn withdrawals(&self) -> Result<Vec<Withdrawal>, StoreError> {
        let rows: Vec<(String, Vec<String>, i64, i64)> = sqlx::query_as(
            "SELECT sub, groups, extract(epoch FROM withdrawn_at)::bigint, \
                    extract(epoch FROM expires_at)::bigint \
             FROM pgate_withdrawals WHERE expires_at > now()",
        )
        .fetch_all(self.pool()?)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(sub, groups, at, expires_at)| Withdrawal {
                sub,
                groups,
                at: secs(at),
                expires_at: secs(expires_at),
            })
            .collect())
    }

    /// Writes a withdrawal on top of the one the identity may already have,
    /// forgets the groups in what its certificates are known to carry, and
    /// tells the other instances.
    pub async fn put_withdrawal(&self, withdrawal: &Withdrawal) -> Result<(), StoreError> {
        let mut tx = self.pool()?.begin().await?;
        sqlx::query(
            "INSERT INTO pgate_withdrawals AS known (sub, groups, withdrawn_at, expires_at) \
             VALUES ($1, $2, to_timestamp($3), to_timestamp($4)) \
             ON CONFLICT (sub) DO UPDATE SET withdrawn_at = excluded.withdrawn_at, \
                 groups = CASE WHEN known.expires_at > now() \
                     THEN ARRAY(SELECT DISTINCT unnest(known.groups || excluded.groups)) \
                     ELSE excluded.groups END, \
                 expires_at = greatest(known.expires_at, excluded.expires_at)",
        )
        .bind(&withdrawal.sub)
        .bind(&withdrawal.groups)
        .bind(stamp(withdrawal.at) as f64)
        .bind(stamp(withdrawal.expires_at) as f64)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE pgate_identities SET groups = \
                 ARRAY(SELECT unnest(groups) EXCEPT SELECT unnest($2::text[])) WHERE sub = $1",
        )
        .bind(&withdrawal.sub)
        .bind(&withdrawal.groups)
        .execute(&mut *tx)
        .await?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(LOCKS_CHANNEL)
            .bind(&withdrawal.sub)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }

    /// Takes or keeps the lease `name` for `ttl`: of the instances that ask,
    /// one at a time gets `true`. A holder that stops asking loses it once
    /// the lease runs out.
    pub async fn hold_lease(
        &self,
        name: &str,
        holder: &str,
        ttl: Duration,
    ) -> Result<bool, StoreError> {
        let held: Option<(String,)> = sqlx::query_as(
            "INSERT INTO pgate_leases AS lease (name, holder, expires_at) \
             VALUES ($1, $2, now() + make_interval(secs => $3)) \
             ON CONFLICT (name) DO UPDATE \
                 SET holder = excluded.holder, expires_at = excluded.expires_at \
                 WHERE lease.holder = excluded.holder OR lease.expires_at <= now() \
             RETURNING holder",
        )
        .bind(name)
        .bind(holder)
        .bind(ttl.as_secs_f64())
        .fetch_optional(self.pool()?)
        .await?;
        Ok(held.is_some())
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

    /// Whether the store answers, for the readiness probe.
    pub async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1").execute(self.pool()?).await?;
        Ok(())
    }

    /// Adds events to the audit trail, in one statement.
    pub async fn audit_append(&self, events: &[AuditEvent]) -> Result<(), StoreError> {
        let column = |field: fn(&AuditEvent) -> Option<&str>| -> Vec<Option<String>> {
            events
                .iter()
                .map(|event| field(event).map(str::to_owned))
                .collect()
        };
        let at: Vec<i64> = events.iter().map(|event| stamp(event.at_ms)).collect();
        let detail: Vec<String> = events
            .iter()
            .map(|event| serde_json::Value::Object(event.detail.clone()).to_string())
            .collect();
        sqlx::query(
            "INSERT INTO pgate_audit (at, instance, event, sub, username, session, database, detail) \
             SELECT to_timestamp(e.at::double precision / 1000), e.instance, e.event, e.sub, \
                    e.username, e.session, e.database, e.detail::jsonb \
             FROM UNNEST($1::bigint[], $2::text[], $3::text[], $4::text[], $5::text[], \
                         $6::text[], $7::text[], $8::text[]) \
                  WITH ORDINALITY AS e(at, instance, event, sub, username, session, database, detail, n) \
             ORDER BY e.n",
        )
        .bind(at)
        .bind(column(|event| Some(&event.instance)))
        .bind(column(|event| Some(&event.event)))
        .bind(column(|event| event.sub.as_deref()))
        .bind(column(|event| event.username.as_deref()))
        .bind(column(|event| event.session.as_deref()))
        .bind(column(|event| event.database.as_deref()))
        .bind(detail)
        .execute(self.pool()?)
        .await?;
        Ok(())
    }

    /// The audit events `query` asks for, most recent first.
    pub async fn audit_search(
        &self,
        query: &AuditQuery,
        limit: u32,
    ) -> Result<Vec<AuditEvent>, StoreError> {
        let rows: Vec<AuditRow> = sqlx::query_as(
            "SELECT round(extract(epoch FROM at) * 1000)::bigint, instance, event, sub, username, \
                    session, database, detail::text \
             FROM pgate_audit \
             WHERE ($1::text IS NULL OR username = $1) AND ($2::text IS NULL OR sub = $2) \
               AND ($3::text IS NULL OR event = $3) AND ($4::text IS NULL OR database = $4) \
               AND ($5::text IS NULL OR session = $5) \
               AND ($6::bigint IS NULL OR at >= to_timestamp($6::double precision)) \
             ORDER BY at DESC, id DESC LIMIT $7",
        )
        .bind(&query.user)
        .bind(&query.sub)
        .bind(&query.event)
        .bind(&query.database)
        .bind(&query.session)
        .bind(query.since.map(stamp))
        .bind(i64::from(limit))
        .fetch_all(self.pool()?)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(at, instance, event, sub, username, session, database, detail)| AuditEvent {
                    at_ms: secs(at),
                    instance,
                    event,
                    sub,
                    username,
                    session,
                    database,
                    detail: serde_json::from_str(&detail).unwrap_or_default(),
                },
            )
            .collect())
    }

    /// Drops the audit events older than `retention`; says how many.
    pub async fn audit_purge(&self, retention: Duration) -> Result<u64, StoreError> {
        let dropped = sqlx::query("DELETE FROM pgate_audit WHERE at < now() - make_interval(secs => $1)")
            .bind(retention.as_secs_f64())
            .execute(self.pool()?)
            .await?;
        Ok(dropped.rows_affected())
    }
}

type AuditRow = (
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
);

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
