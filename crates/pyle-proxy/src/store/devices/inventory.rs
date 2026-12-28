use crate::store::{LOCKS_CHANNEL, Store, StoreError};
use crate::store::{decode_text, name};
use pyle_common::{
    DeviceId, Sub, Username,
    devices::{Decision, Device},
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

impl TryFrom<DeviceRow> for Device {
    type Error = StoreError;

    fn try_from(r: DeviceRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: name(r.id)?,
            sub: name(r.sub)?,
            username: name(r.username)?,
            label: r.label,
            os: r.os,
            version: r.version,
            key_store: r.key_store,
            status: decode_text(r.status)?,
            enrolled_at: r.enrolled_at,
            last_seen: r.last_seen,
            tpm_attested: r.tpm_attested,
            mdm_verified: r.mdm_verified,
            mdm_serial: r.mdm_serial,
            posture_status: decode_text(r.posture_status)?,
            posture_reason: r.posture_reason,
            posture_checked_at: r.posture_checked_at,
            decided_by: r.decided_by.map(name).transpose()?,
            decided_at: r.decided_at,
            reason: r.reason,
        })
    }
}

impl Store {
    pub(crate) async fn list_devices(&self, sub: Option<&Sub>) -> Result<Vec<Device>, StoreError> {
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
        .bind(sub.map(Sub::as_str))
        .fetch_all(self.pool()?)
        .await?;
        rows.into_iter().map(Device::try_from).collect()
    }

    pub(crate) async fn decide_device(
        &self,
        id: &DeviceId,
        author: &Username,
        reason: &pyle_common::decision::DecisionReason,
        decision: Decision,
    ) -> Result<Option<Sub>, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        let sub: Option<String> = sqlx::query_scalar(
            "UPDATE pgate_devices SET status=$2, decided_by=$3, reason=$4, decided_at=now()
             WHERE id=$1 AND (status='pending' OR ($2='revoked' AND status='approved')) RETURNING sub",
        )
        .bind(id.as_str())
        .bind(decision.as_str())
        .bind(author.as_str())
        .bind(reason.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        let sub: Option<Sub> = sub.map(name).transpose()?;
        if decision == Decision::Revoked
            && let Some(subject) = &sub
        {
            // Wake the existing revocation loop only after the row is committed.
            sqlx::query("SELECT pg_notify($1,$2)")
                .bind(LOCKS_CHANNEL)
                .bind(subject.as_str())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(sub)
    }
}
