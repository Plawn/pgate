use crate::mdm::{DevicePosture, sync::PostureObservation};
use crate::store::{LOCKS_CHANNEL, Store, StoreError};

impl Store {
    /// Persists posture into `pgate_mdm_posture` (keyed by hardware `serial`)
    /// with replay deduplication and monotonic ordering, and propagates to all
    /// matching `pgate_devices`. Returns `Ok(None)` if stale or duplicate.
    pub(crate) async fn update_device_posture_by_serial(
        &self,
        serial: &str,
        posture: &DevicePosture,
        source: &str,
        observation: PostureObservation<'_>,
    ) -> Result<Option<Vec<String>>, StoreError> {
        let PostureObservation {
            event_id,
            observed_at,
            version,
        } = observation;
        let observed_at = observed_at.unwrap_or_else(|| crate::locks::unix_now() as i64);
        let posture_status = posture.status();
        let reason = posture.quarantine_reason();
        let mut tx = self.pool()?.begin().await?;
        if let Some(eid) = event_id {
            let inserted = sqlx::query(
                "INSERT INTO pgate_mdm_events (event_id, mdm_serial) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(eid)
            .bind(serial)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if inserted == 0 {
                return Ok(None);
            }
        }

        let current: Option<(i64, i64)> = sqlx::query_as(
            "SELECT extract(epoch from observed_at)::bigint, event_version
             FROM pgate_mdm_posture WHERE mdm_serial=$1 FOR UPDATE",
        )
        .bind(serial)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some((prev_ts, prev_ver)) = current {
            if let Some(v) = version
                && v < prev_ver
            {
                return Ok(None);
            }
            if observed_at < prev_ts {
                return Ok(None);
            }
        }
        let next_ver = version.unwrap_or_else(|| current.map_or(0, |(_, v)| v));

        sqlx::query(
            "INSERT INTO pgate_mdm_posture (mdm_serial, posture_status, posture_reason, observed_at, event_version, source, updated_at)
             VALUES ($1, $2, $3, to_timestamp($4), $5, $6, now())
             ON CONFLICT (mdm_serial) DO UPDATE SET
                 posture_status = EXCLUDED.posture_status,
                 posture_reason = EXCLUDED.posture_reason,
                 observed_at = EXCLUDED.observed_at,
                 event_version = EXCLUDED.event_version,
                 source = EXCLUDED.source,
                 updated_at = now()",
        )
        .bind(serial)
        .bind(posture_status)
        .bind(reason)
        .bind(observed_at as f64)
        .bind(next_ver)
        .bind(source)
        .execute(&mut *tx)
        .await?;

        let rows: Vec<(String, String)> = sqlx::query_as(
            "UPDATE pgate_devices
             SET posture_status=$2, posture_reason=$3, posture_checked_at=to_timestamp($4)
             WHERE mdm_serial=$1 AND status!='revoked'
             RETURNING id, sub",
        )
        .bind(serial)
        .bind(posture_status)
        .bind(reason)
        .bind(observed_at as f64)
        .fetch_all(&mut *tx)
        .await?;
        if reason.is_some() {
            for (_, sub) in &rows {
                sqlx::query("SELECT pg_notify($1,$2)")
                    .bind(LOCKS_CHANNEL)
                    .bind(sub)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        Ok(Some(rows.into_iter().map(|(id, _)| id).collect()))
    }

    /// Distinct MDM serials of approved, MDM-verified devices active in the last
    /// 24 hours or holding an open session.
    pub(crate) async fn active_mdm_serials(&self) -> Result<Vec<String>, StoreError> {
        sqlx::query_scalar(
            "SELECT DISTINCT d.mdm_serial FROM pgate_devices d
             WHERE d.mdm_serial IS NOT NULL
               AND d.mdm_verified = true
               AND d.status = 'approved'
               AND (
                   d.last_seen > now() - interval '24 hours'
                   OR EXISTS (SELECT 1 FROM pgate_sessions s WHERE s.device_id = d.id)
               )",
        )
        .fetch_all(self.pool()?)
        .await
    }
}
