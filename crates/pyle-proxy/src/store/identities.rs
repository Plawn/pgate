//! Known identities, what their certificates say, withdrawals, and the
//! lease of the instance that follows Keycloak.

use super::*;

impl Store {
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

    /// Every identity known under `username`, most recently seen first.
    pub async fn find_subs(&self, username: &str) -> Result<Vec<Sub>, StoreError> {
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT sub FROM pgate_identities WHERE username = $1 ORDER BY seen_at DESC, sub",
        )
        .bind(username)
        .fetch_all(self.pool()?)
        .await?;
        rows.into_iter().map(|(sub,)| name(sub)).collect()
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
        .bind(holder.sub.as_str())
        .bind(holder.username.as_str())
        .bind(texts(&holder.groups))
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
        rows.into_iter()
            .map(|(sub, username, groups, expires_at)| {
                Ok(Holder {
                    sub: name(sub)?,
                    username: name(username)?,
                    groups: names(groups)?,
                    expires_at: secs(expires_at),
                })
            })
            .collect()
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
        rows.into_iter()
            .map(|(sub, groups, at, expires_at)| {
                Ok(Withdrawal {
                    sub: name(sub)?,
                    groups: names(groups)?,
                    at: secs(at),
                    expires_at: secs(expires_at),
                })
            })
            .collect()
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
        .bind(withdrawal.sub.as_str())
        .bind(texts(&withdrawal.groups))
        .bind(stamp(withdrawal.at) as f64)
        .bind(stamp(withdrawal.expires_at) as f64)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE pgate_identities SET groups = \
                 ARRAY(SELECT unnest(groups) EXCEPT SELECT unnest($2::text[])) WHERE sub = $1",
        )
        .bind(withdrawal.sub.as_str())
        .bind(texts(&withdrawal.groups))
        .execute(&mut *tx)
        .await?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(LOCKS_CHANNEL)
            .bind(withdrawal.sub.as_str())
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
}
