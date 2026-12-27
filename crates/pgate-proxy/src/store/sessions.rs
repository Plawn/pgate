//! The open sessions of every instance, and pending administrator kill requests.

use pgate_common::SessionId;

use super::*;

impl Store {
    pub async fn session_opened(&self, session: &SessionInfo, seq: u64) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO pgate_sessions \
                 (id, instance, sub, username, database, role, client_addr, started_at, expires_at, \
                  application_name, instance_seq, engine, protocol, device_id, resource_kind) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, to_timestamp($8), to_timestamp($9), $10, $11, $12, $13, $14, $15) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(session.id.as_str())
        .bind(&session.instance)
        .bind(session.sub.as_str())
        .bind(session.username.as_str())
        .bind(session.database.as_str())
        .bind(session.role.as_str())
        .bind(&session.client_addr)
        .bind(stamp(session.started_at) as f64)
        .bind(stamp(session.expires_at) as f64)
        .bind(session.application_name.as_deref())
        .bind(stamp(seq))
        .bind(session.engine.as_str())
        .bind(session.protocol.as_str())
        .bind(&session.device_id)
        .bind(session.resource_kind.as_str())
        .execute(self.pool()?)
        .await?;
        Ok(())
    }

    pub async fn session_closed(&self, id: &str) -> Result<(), StoreError> {
        let pool = self.pool()?;
        sqlx::query("DELETE FROM pgate_sessions WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?;
        sqlx::query("DELETE FROM pgate_session_kills WHERE session_id = $1")
            .bind(id)
            .execute(pool)
            .await?;
        Ok(())
    }

    /// Makes the rows of `instance` up to `watermark` match `open`: refreshes
    /// them, writes back the ones a store outage lost, and drops stale rows
    /// whose sequence is at most `watermark` so concurrent opens are preserved.
    pub async fn sync_sessions(
        &self,
        instance: &str,
        open: &[(SessionInfo, u64)],
        watermark: u64,
    ) -> Result<(), StoreError> {
        let ids: Vec<String> = open
            .iter()
            .map(|(session, _)| session.id.to_string())
            .collect();
        let refreshed: Vec<(String,)> = sqlx::query_as(
            "UPDATE pgate_sessions SET seen_at = now() \
             WHERE instance = $1 AND id = ANY($2) RETURNING id",
        )
        .bind(instance)
        .bind(&ids)
        .fetch_all(self.pool()?)
        .await?;
        sqlx::query(
            "DELETE FROM pgate_sessions \
             WHERE instance = $1 AND id <> ALL($2) AND instance_seq <= $3",
        )
        .bind(instance)
        .bind(&ids)
        .bind(stamp(watermark))
        .execute(self.pool()?)
        .await?;
        for (session, seq) in open {
            if !refreshed.iter().any(|(id,)| session.id == id.as_str()) {
                self.session_opened(session, *seq).await?;
            }
        }
        Ok(())
    }

    /// Persists a kill request for an open session and notifies the owning
    /// instance in the same transaction. Returns `false` if no live session
    /// matches `id`.
    pub async fn request_session_kill(&self, id: &str, author: &str) -> Result<bool, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        let exists: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM pgate_sessions \
             WHERE id = $1 AND seen_at >= now() - make_interval(secs => $2)",
        )
        .bind(id)
        .bind(SESSION_STALE_SECS as f64)
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO pgate_session_kills (session_id, author) VALUES ($1, $2) \
             ON CONFLICT (session_id) DO UPDATE SET author = excluded.author, requested_at = now()",
        )
        .bind(id)
        .bind(author)
        .execute(&mut *tx)
        .await?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(KILL_CHANNEL)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Persisted kill requests that concern any of `ids`.
    pub async fn pending_kills(
        &self,
        ids: &[SessionId],
    ) -> Result<Vec<(SessionId, Username)>, StoreError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT session_id, author FROM pgate_session_kills WHERE session_id = ANY($1)",
        )
        .bind(texts(ids))
        .fetch_all(self.pool()?)
        .await?;
        rows.into_iter()
            .map(|(id, author)| Ok((name(id)?, name(author)?)))
            .collect()
    }

    /// The sessions open on every live instance.
    pub async fn sessions(&self) -> Result<Vec<SessionInfo>, StoreError> {
        let rows: Vec<SessionRow> = sqlx::query_as(
            "SELECT id, instance, sub, username, database, role, client_addr, \
                    extract(epoch FROM started_at)::bigint, \
                    extract(epoch FROM expires_at)::bigint, application_name, engine, protocol, device_id, resource_kind \
             FROM pgate_sessions WHERE seen_at >= now() - make_interval(secs => $1) \
             ORDER BY started_at, id",
        )
        .bind(SESSION_STALE_SECS as f64)
        .fetch_all(self.pool()?)
        .await?;
        rows.into_iter()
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
                    application_name,
                    engine,
                    protocol,
                    device_id,
                    resource_kind,
                )| {
                    Ok(SessionInfo {
                        resource_kind: serde_json::from_value(serde_json::Value::String(
                            resource_kind,
                        ))
                        .map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
                        device_id,
                        engine: serde_json::from_value(serde_json::Value::String(engine))
                            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
                        protocol: serde_json::from_value(serde_json::Value::String(protocol))
                            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
                        id: name(id)?,
                        sub: name(sub)?,
                        username: name(username)?,
                        database: name(database)?,
                        role: name(role)?,
                        client_addr,
                        started_at: secs(started_at),
                        expires_at: secs(expires_at),
                        instance,
                        application_name,
                    })
                },
            )
            .collect()
    }
}
