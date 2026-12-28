use crate::store::{Store, StoreError};

use crate::devices::Mode;
use crate::mdm::VerifiedMdmProof;
use pyle_common::{
    Identity,
    devices::{DeviceBinding, DeviceProof},
};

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
                    "pyle.devices.preapproved"
                } else {
                    "pyle.devices.mdm"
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
}
