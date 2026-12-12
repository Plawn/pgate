use super::*;
use crate::devices::{Mode, Requirement};
use pgate_common::{
    Identity,
    devices::{Device, DeviceBinding, DeviceProof},
};

type Row = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    i64,
    bool,
    Option<String>,
    Option<i64>,
    Option<String>,
);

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
    ) -> Result<(String, bool), StoreError> {
        let sub = user.sub.as_str();
        let id = &binding.id;
        let mut tx = self.pool()?.begin().await?;
        // Serialize quota checks across instances, including concurrent first logins.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 5301))")
            .bind(sub)
            .execute(&mut *tx)
            .await?;
        let existing: Option<(String, String)> =
            sqlx::query_as("SELECT sub,status FROM pgate_devices WHERE id=$1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let preapproved = self
            .devices
            .preapproved
            .get(sub)
            .is_some_and(|ids| ids.contains(id));
        if let Some((owner, mut status)) = existing {
            if owner != sub || status == "revoked" {
                return Ok(("revoked".into(), false));
            }
            if self.devices.mode == Mode::Preapproved && !preapproved {
                return Ok(("unlisted".into(), false));
            }
            if status == "pending" && preapproved {
                status = "approved".into();
                sqlx::query("UPDATE pgate_devices SET status='approved',decided_by='pgate.devices.preapproved',decided_at=now(),reason='configuration' WHERE id=$1")
                    .bind(id).execute(&mut *tx).await?;
            }
            sqlx::query("UPDATE pgate_devices SET last_seen=now(),username=$2,label=$3,os=$4,version=$5,key_store=$6,tpm_attested=$7 WHERE id=$1")
                .bind(id).bind(user.username.as_str()).bind(&proof.label).bind(&proof.os).bind(&proof.version)
                .bind(&proof.key_store).bind(binding.tpm_attested).execute(&mut *tx).await?;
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
        sqlx::query("INSERT INTO pgate_devices (id,sub,username,label,os,version,key_store,tpm_attested,status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(id).bind(sub).bind(user.username.as_str()).bind(&proof.label).bind(&proof.os)
            .bind(&proof.version).bind(&proof.key_store).bind(binding.tpm_attested).bind(status)
            .execute(&mut *tx).await?;
        tx.commit().await?;
        Ok((status.into(), true))
    }

    pub(crate) async fn list_devices(&self, sub: Option<&str>) -> Result<Vec<Device>, StoreError> {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id,sub,username,label,os,version,key_store,status,
            extract(epoch from enrolled_at)::bigint,extract(epoch from last_seen)::bigint,tpm_attested,
            decided_by,extract(epoch from decided_at)::bigint,reason FROM pgate_devices
            WHERE $1::text IS NULL OR sub=$1 ORDER BY last_seen DESC,id",
        )
        .bind(sub)
        .fetch_all(self.pool()?)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    id,
                    sub,
                    username,
                    label,
                    os,
                    version,
                    key_store,
                    status,
                    enrolled_at,
                    last_seen,
                    tpm_attested,
                    decided_by,
                    decided_at,
                    reason,
                )| Device {
                    id,
                    sub,
                    username,
                    label,
                    os,
                    version,
                    key_store,
                    status,
                    enrolled_at,
                    last_seen,
                    tpm_attested,
                    decided_by,
                    decided_at,
                    reason,
                },
            )
            .collect())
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

    pub(crate) async fn device_allowed(&self, user: &Identity, db: &str, role: &str) -> bool {
        let requirement = self.devices.requirement(db, role);
        let Some(device) = &user.device else {
            return requirement == Requirement::Optional;
        };
        if !self.devices.enabled() || (requirement == Requirement::Attested && !device.tpm_attested)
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
        let check = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM pgate_devices WHERE id=$1 AND sub=$2 AND status='approved')",
        )
        .bind(&device.id)
        .bind(user.sub.as_str())
        .fetch_one(pool);
        matches!(
            tokio::time::timeout(Duration::from_secs(3), check).await,
            Ok(Ok(true))
        )
    }

    pub(crate) async fn approved_devices(&self, ids: &[&str]) -> Result<Vec<String>, StoreError> {
        sqlx::query_scalar("SELECT id FROM pgate_devices WHERE id=ANY($1) AND status='approved'")
            .bind(ids)
            .fetch_all(self.pool()?)
            .await
    }
}
