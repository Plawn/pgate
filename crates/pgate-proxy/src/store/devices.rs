use super::*;
use crate::devices::Mode;
use crate::mdm::VerifiedMdmProof;
use pgate_common::{
    Identity,
    devices::{Device, DeviceBinding, DeviceProof},
};

#[derive(sqlx::FromRow)]
struct DeviceRow {
    id: String,
    sub: String,
    username: String,
    label: String,
    os: String,
    version: String,
    key_store: String,
    status: String,
    enrolled_at: i64,
    last_seen: i64,
    tpm_attested: bool,
    mdm_verified: bool,
    mdm_serial: Option<String>,
    posture_status: String,
    posture_reason: Option<String>,
    posture_checked_at: Option<i64>,
    decided_by: Option<String>,
    decided_at: Option<i64>,
    reason: Option<String>,
}

impl From<DeviceRow> for Device {
    fn from(r: DeviceRow) -> Self {
        Self {
            id: r.id,
            sub: r.sub,
            username: r.username,
            label: r.label,
            os: r.os,
            version: r.version,
            key_store: r.key_store,
            status: r.status,
            enrolled_at: r.enrolled_at,
            last_seen: r.last_seen,
            tpm_attested: r.tpm_attested,
            mdm_verified: r.mdm_verified,
            mdm_serial: r.mdm_serial,
            posture_status: r.posture_status,
            posture_reason: r.posture_reason,
            posture_checked_at: r.posture_checked_at,
            decided_by: r.decided_by,
            decided_at: r.decided_at,
            reason: r.reason,
        }
    }
}

impl Store {
    pub(crate) async fn device_challenge(&self, sub: &str, nonce: &[u8]) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM pgate_device_challenges WHERE expires_at<=now()")
            .execute(self.pool()?)
            .await?;
        sqlx::query("INSERT INTO pgate_device_challenges (nonce,sub) VALUES ($1,$2)")
            .bind(nonce)
            .bind(sub)
            .execute(self.pool()?)
            .await?;
        Ok(())
    }

    pub(crate) async fn consume_device_challenge(
        &self,
        sub: &str,
        nonce: &[u8],
    ) -> Result<bool, StoreError> {
        Ok(sqlx::query(
            "DELETE FROM pgate_device_challenges WHERE nonce=$1 AND sub=$2 AND expires_at>now()",
        )
        .bind(nonce)
        .bind(sub)
        .execute(self.pool()?)
        .await?
        .rows_affected()
            == 1)
    }

    pub(crate) async fn enroll(
        &self,
        user: &Identity,
        binding: &DeviceBinding,
        proof: &DeviceProof,
        mdm: Option<&VerifiedMdmProof>,
    ) -> Result<(String, bool), StoreError> {
        let sub = user.sub.as_str();
        let id = &binding.id;
        let mdm_serial = mdm.map(|m| m.serial.as_str());
        let mdm_fp = mdm.map(|m| m.cert_fingerprint.as_str());
        let mut tx = self.pool()?.begin().await?;
        // Serialize quota checks across instances, including concurrent first logins.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 5301))")
            .bind(sub)
            .execute(&mut *tx)
            .await?;
        let existing: Option<(String, String, Option<String>, String)> = sqlx::query_as(
            "SELECT sub,status,mdm_serial,posture_status FROM pgate_devices WHERE id=$1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        // Check independent hardware posture table so quarantine survives key rotations
        // and events received before first enrollment.
        let hardware_posture: Option<(String, Option<String>)> = if let Some(serial) = mdm_serial {
            sqlx::query_as(
                "SELECT posture_status, posture_reason FROM pgate_mdm_posture WHERE mdm_serial=$1",
            )
            .bind(serial)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            None
        };
        if hardware_posture
            .as_ref()
            .is_some_and(|(st, _)| st == "quarantined")
        {
            return Ok(("quarantined".into(), false));
        }

        let preapproved = self
            .devices
            .preapproved
            .get(sub)
            .is_some_and(|ids| ids.contains(id));
        if let Some((owner, mut status, existing_serial, posture_status)) = existing {
            if owner != sub || status == "revoked" {
                return Ok(("revoked".into(), false));
            }
            if posture_status == "quarantined" {
                return Ok(("quarantined".into(), false));
            }
            if let (Some(prev), Some(curr)) = (existing_serial.as_deref(), mdm_serial)
                && prev != curr
            {
                return Ok(("serial_mismatch".into(), false));
            }
            if self.devices.mode == Mode::Preapproved && !preapproved {
                return Ok(("unlisted".into(), false));
            }
            if status == "pending"
                && (preapproved || (self.devices.mode == Mode::Managed && binding.mdm_verified))
            {
                status = "approved".into();
                let author = if preapproved {
                    "pgate.devices.preapproved"
                } else {
                    "pgate.devices.mdm"
                };
                sqlx::query("UPDATE pgate_devices SET status='approved',decided_by=$2,decided_at=now(),reason='automatic' WHERE id=$1")
                    .bind(id).bind(author).execute(&mut *tx).await?;
            }
            sqlx::query(
                "UPDATE pgate_devices SET last_seen=now(),username=$2,label=$3,os=$4,version=$5,key_store=$6,tpm_attested=$7,mdm_verified=$8,mdm_serial=COALESCE(mdm_serial,$9),mdm_cert_fingerprint=COALESCE($10,mdm_cert_fingerprint) WHERE id=$1",
            )
            .bind(id)
            .bind(user.username.as_str())
            .bind(&proof.label)
            .bind(&proof.os)
            .bind(&proof.version)
            .bind(&proof.key_store)
            .bind(binding.tpm_attested)
            .bind(binding.mdm_verified)
            .bind(mdm_serial)
            .bind(mdm_fp)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Ok((status, false));
        }
        if self.devices.mode == Mode::Preapproved && !preapproved {
            return Ok(("unlisted".into(), false));
        }
        if let Some(limit) = self.devices.max_per_user {
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pgate_devices WHERE sub=$1 AND status!='revoked'",
            )
            .bind(sub)
            .fetch_one(&mut *tx)
            .await?;
            if count >= i64::from(limit.get()) {
                return Ok(("limit".into(), false));
            }
        }
        let status = if self.devices.mode == Mode::Manual && !preapproved {
            "pending"
        } else {
            "approved"
        };
        sqlx::query(
            "INSERT INTO pgate_devices (id,sub,username,label,os,version,key_store,tpm_attested,mdm_verified,mdm_serial,mdm_cert_fingerprint,status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        )
        .bind(id)
        .bind(sub)
        .bind(user.username.as_str())
        .bind(&proof.label)
        .bind(&proof.os)
        .bind(&proof.version)
        .bind(&proof.key_store)
        .bind(binding.tpm_attested)
        .bind(binding.mdm_verified)
        .bind(mdm_serial)
        .bind(mdm_fp)
        .bind(status)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((status.into(), true))
    }

    pub(crate) async fn list_devices(&self, sub: Option<&str>) -> Result<Vec<Device>, StoreError> {
        let rows: Vec<DeviceRow> = sqlx::query_as(
            "SELECT d.id,d.sub,d.username,d.label,d.os,d.version,d.key_store,d.status,
            extract(epoch from d.enrolled_at)::bigint AS enrolled_at,
            extract(epoch from d.last_seen)::bigint AS last_seen,
            d.tpm_attested,d.mdm_verified,d.mdm_serial,
            COALESCE(p.posture_status, d.posture_status) AS posture_status,
            COALESCE(p.posture_reason, d.posture_reason) AS posture_reason,
            extract(epoch from COALESCE(p.observed_at, d.posture_checked_at))::bigint AS posture_checked_at,
            d.decided_by,extract(epoch from d.decided_at)::bigint AS decided_at,d.reason
            FROM pgate_devices d
            LEFT JOIN pgate_mdm_posture p ON p.mdm_serial = d.mdm_serial
            WHERE $1::text IS NULL OR d.sub=$1 ORDER BY d.last_seen DESC,d.id",
        )
        .bind(sub)
        .fetch_all(self.pool()?)
        .await?;
        Ok(rows.into_iter().map(Device::from).collect())
    }

    pub(crate) async fn decide_device(
        &self,
        id: &str,
        author: &str,
        reason: &str,
        revoke: bool,
    ) -> Result<Option<String>, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        let sub: Option<String> = sqlx::query_scalar(
            "UPDATE pgate_devices SET status=$2, decided_by=$3, reason=$4, decided_at=now()
             WHERE id=$1 AND (status='pending' OR ($2='revoked' AND status='approved')) RETURNING sub",
        )
        .bind(id)
        .bind(if revoke { "revoked" } else { "approved" })
        .bind(author)
        .bind(reason)
        .fetch_optional(&mut *tx)
        .await?;
        if revoke && let Some(subject) = &sub {
            // Wake the existing revocation loop only after the row is committed.
            sqlx::query("SELECT pg_notify($1,$2)")
                .bind(LOCKS_CHANNEL)
                .bind(subject)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(sub)
    }

    /// Persists posture into `pgate_mdm_posture` (keyed by hardware `serial`)
    /// with replay deduplication and monotonic ordering, and propagates to all
    /// matching `pgate_devices`. Returns `Ok(None)` if stale or duplicate.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn update_device_posture_by_serial(
        &self,
        serial: &str,
        posture_status: &str,
        reason: Option<&str>,
        source: &str,
        observed_at: i64,
        version: Option<i64>,
        event_id: Option<&str>,
    ) -> Result<Option<Vec<String>>, StoreError> {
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
        if posture_status == "quarantined" {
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

    pub(crate) async fn device_allowed(&self, user: &Identity, db: &str, role: &str) -> bool {
        let req = self.devices.effective_requirements(db, role);
        let Some(device) = &user.device else {
            return !req.approved;
        };
        if !self.devices.enabled()
            || (req.mdm && !device.mdm_verified)
            || (req.tpm && !device.tpm_attested)
        {
            return false;
        }
        if self.devices.mode == Mode::Preapproved
            && !self
                .devices
                .preapproved
                .get(user.sub.as_str())
                .is_some_and(|ids| ids.contains(&device.id))
        {
            return false;
        }
        let Ok(pool) = self.pool() else { return false };
        let check = sqlx::query_as::<_, (Option<String>, String, Option<i64>)>(
            "SELECT d.mdm_serial,
                    COALESCE(p.posture_status, d.posture_status) AS posture_status,
                    extract(epoch from (now() - COALESCE(p.observed_at, d.posture_checked_at)))::bigint
             FROM pgate_devices d
             LEFT JOIN pgate_mdm_posture p ON p.mdm_serial = d.mdm_serial
             WHERE d.id=$1 AND d.sub=$2 AND d.status='approved'",
        )
        .bind(&device.id)
        .bind(user.sub.as_str())
        .fetch_optional(pool);
        match tokio::time::timeout(Duration::from_secs(3), check).await {
            Ok(Ok(Some((row_serial, posture, age_secs)))) => {
                if posture == "quarantined" {
                    return false;
                }
                if req.mdm && device.mdm_serial != row_serial {
                    return false;
                }
                if (req.mdm || device.mdm_verified)
                    && let Some(max_age) = self.devices.mdm.max_posture_age_secs
                {
                    let fresh = posture == "compliant"
                        && age_secs.is_some_and(|a| a >= 0 && (a as u64) <= max_age);
                    if !fresh {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }

    pub(crate) async fn approved_devices(&self, ids: &[&str]) -> Result<Vec<String>, StoreError> {
        sqlx::query_scalar(
            "SELECT d.id FROM pgate_devices d
             LEFT JOIN pgate_mdm_posture p ON p.mdm_serial = d.mdm_serial
             WHERE d.id=ANY($1)
               AND d.status='approved'
               AND COALESCE(p.posture_status, d.posture_status)!='quarantined'",
        )
        .bind(ids)
        .fetch_all(self.pool()?)
        .await
    }
}
