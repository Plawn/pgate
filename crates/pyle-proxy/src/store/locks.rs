//! Locks, and the purge of what has expired.

use super::*;

impl Store {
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
        rows.into_iter()
            .map(|(sub, username, reason, author, created_at, expires_at)| {
                Ok(LockInfo {
                    sub: name(sub)?,
                    username: username.map(name).transpose()?,
                    reason,
                    author: name(author)?,
                    created_at: secs(created_at),
                    expires_at: expires_at.map(secs),
                })
            })
            .collect()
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
        .bind(lock.sub.as_str())
        .bind(lock.username.as_deref())
        .bind(&lock.reason)
        .bind(lock.author.as_str())
        .bind(stamp(lock.created_at) as f64)
        .bind(lock.expires_at.map(|at| stamp(at) as f64))
        .execute(&mut *tx)
        .await?;
        // Delivered at commit: a listener never sees the news before the row.
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(LOCKS_CHANNEL)
            .bind(lock.sub.as_str())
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
        sqlx::query(
            "DELETE FROM pgate_session_kills \
             WHERE requested_at < now() - make_interval(secs => $1) \
               AND NOT EXISTS (SELECT 1 FROM pgate_sessions WHERE id = pgate_session_kills.session_id)",
        )
        .bind(SESSION_STALE_SECS as f64)
        .execute(pool)
        .await?;
        Ok(())
    }
}
