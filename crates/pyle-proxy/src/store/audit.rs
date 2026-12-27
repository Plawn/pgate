//! The audit trail.

use super::*;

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

impl Store {
    /// Adds events to the audit trail, in one statement.
    pub async fn audit_append(&self, events: &[AuditEvent]) -> Result<(), StoreError> {
        self.audit_deliver(events, None).await
    }

    /// The batch id and ordinal are stable across an ambiguous commit and restart.
    pub(crate) async fn audit_deliver(
        &self,
        events: &[AuditEvent],
        batch: Option<&str>,
    ) -> Result<(), StoreError> {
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
            "INSERT INTO pgate_audit (at, instance, event, sub, username, session, database, detail, delivery_id) \
             SELECT to_timestamp(e.at::double precision / 1000), e.instance, e.event, e.sub, \
                    e.username, e.session, e.database, e.detail::jsonb, $9::text || '/' || e.n::text \
             FROM UNNEST($1::bigint[], $2::text[], $3::text[], $4::text[], $5::text[], \
                         $6::text[], $7::text[], $8::text[]) \
                  WITH ORDINALITY AS e(at, instance, event, sub, username, session, database, detail, n) \
             ORDER BY e.n ON CONFLICT (delivery_id) WHERE delivery_id IS NOT NULL DO NOTHING",
        )
        .bind(at)
        .bind(column(|event| Some(&event.instance)))
        .bind(column(|event| Some(&event.event)))
        .bind(column(|event| event.sub.as_deref()))
        .bind(column(|event| event.username.as_deref()))
        .bind(column(|event| event.session.as_deref()))
        .bind(column(|event| event.database.as_deref()))
        .bind(detail)
        .bind(batch)
        .execute(self.pool()?)
        .await?;
        Ok(())
    }

    /// The audit events `query` asks for, most recent first; with an
    /// `application`, those whose `application_name` holds it, case aside.
    pub async fn audit_search(
        &self,
        query: &AuditQuery,
        application: Option<&str>,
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
               AND ($7::text IS NULL \
                    OR strpos(lower(detail->>'application_name'), lower($7)) > 0) \
             ORDER BY at DESC, id DESC LIMIT $8",
        )
        .bind(&query.user)
        .bind(&query.sub)
        .bind(&query.event)
        .bind(&query.database)
        .bind(&query.session)
        .bind(query.since.map(stamp))
        .bind(application)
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
        let dropped =
            sqlx::query("DELETE FROM pgate_audit WHERE at < now() - make_interval(secs => $1)")
                .bind(retention.as_secs_f64())
                .execute(self.pool()?)
                .await?;
        Ok(dropped.rows_affected())
    }
}
