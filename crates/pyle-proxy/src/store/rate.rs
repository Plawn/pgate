//! Rate limit windows, counted in the state store so that every instance
//! sees the same count.

use std::time::Duration;

use super::{Store, StoreError};

impl Store {
    /// Counts one request for `key` in `scope` and returns how many the
    /// current window holds, this one included, with the time the window has
    /// left. A finished window starts again at 1.
    pub async fn rate_hit(
        &self,
        scope: &str,
        key: &str,
        window: Duration,
    ) -> Result<(u64, Duration), StoreError> {
        let (count, left): (i64, f64) = sqlx::query_as(
            "INSERT INTO pgate_rate_limits AS r (scope, key, count, expires_at) \
             VALUES ($1, $2, 1, now() + make_interval(secs => $3)) \
             ON CONFLICT (scope, key) DO UPDATE SET \
               count = CASE WHEN r.expires_at <= now() THEN 1 ELSE r.count + 1 END, \
               expires_at = CASE WHEN r.expires_at <= now() THEN excluded.expires_at \
                                 ELSE r.expires_at END \
             RETURNING count, \
               GREATEST(extract(epoch FROM (expires_at - now())), 0)::float8",
        )
        .bind(scope)
        .bind(key)
        .bind(window.as_secs_f64())
        .fetch_one(self.pool()?)
        .await?;
        Ok((
            u64::try_from(count).unwrap_or(u64::MAX),
            Duration::from_secs_f64(left),
        ))
    }

    /// Housekeeping: windows that are over.
    pub async fn rate_purge(&self) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM pgate_rate_limits WHERE expires_at <= now()")
            .execute(self.pool()?)
            .await?;
        Ok(())
    }
}
