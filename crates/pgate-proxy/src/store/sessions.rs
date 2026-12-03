//! The open sessions of every instance.

use super::*;

impl Store {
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
