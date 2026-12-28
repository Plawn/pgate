use crate::store::{Store, StoreError};

use crate::devices::{Enrollment, Mode};
use crate::mdm::VerifiedMdmProof;
use pyle_common::{
    Identity,
    devices::{DeviceBinding, DeviceProof},
};

#[derive(Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
enum Status {
    Approved,
    Pending,
    Revoked,
}

impl Status {
    fn enrollment(self, created: bool) -> Enrollment {
        match self {
            Self::Approved => Enrollment::Approved { created },
            Self::Pending => Enrollment::Pending { created },
            Self::Revoked => Enrollment::Revoked,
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
    ) -> Result<Enrollment, StoreError> {
        let sub = user.sub.as_str();
        let id = binding.id.as_str();
        let mdm_serial = mdm.map(|m| m.serial.as_str());
        let mdm_fp = mdm.map(|m| m.cert_fingerprint.as_str());
        let mut tx = self.pool()?.begin().await?;
        // Serialize quota checks across instances, including concurrent first logins.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 5301))")
            .bind(sub)
            .execute(&mut *tx)
            .await?;
        let existing: Option<(String, Status, Option<String>, bool)> = sqlx::query_as(
            "SELECT sub, status, mdm_serial, posture_status='quarantined'
             FROM pgate_devices WHERE id=$1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        // Check independent hardware posture table so quarantine survives key rotations
        // and events received before first enrollment.
        if let Some(serial) = mdm_serial
            && sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM pgate_mdm_posture
                               WHERE mdm_serial=$1 AND posture_status='quarantined')",
            )
            .bind(serial)
            .fetch_one(&mut *tx)
            .await?
        {
            return Ok(Enrollment::Quarantined);
        }

        let preapproved = self.devices.is_preapproved(&user.sub, &binding.id);
        let unlisted = self.devices.mode == Mode::Preapproved && !preapproved;
        if let Some((owner, mut status, existing_serial, quarantined)) = existing {
            if owner != sub || status == Status::Revoked {
                return Ok(Enrollment::Revoked);
            }
            if quarantined {
                return Ok(Enrollment::Quarantined);
            }
            if let (Some(prev), Some(curr)) = (existing_serial.as_deref(), mdm_serial)
                && prev != curr
            {
                return Ok(Enrollment::SerialMismatch);
            }
            if unlisted {
                return Ok(Enrollment::Unlisted);
            }
            if status == Status::Pending
                && (preapproved || (self.devices.mode == Mode::Managed && binding.mdm_verified))
            {
                status = Status::Approved;
                let author = if preapproved {
                    "pyle.devices.preapproved"
                } else {
                    "pyle.devices.mdm"
                };
                sqlx::query(
                    "UPDATE pgate_devices SET status='approved', decided_by=$2,
                     decided_at=now(), reason='automatic' WHERE id=$1",
                )
                .bind(id)
                .bind(author)
                .execute(&mut *tx)
                .await?;
            }
            sqlx::query(
                "UPDATE pgate_devices SET last_seen=now(), username=$2, label=$3, os=$4,
                     version=$5, key_store=$6, tpm_attested=$7, mdm_verified=$8,
                     mdm_serial=COALESCE(mdm_serial,$9),
                     mdm_cert_fingerprint=COALESCE($10,mdm_cert_fingerprint)
                 WHERE id=$1",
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
            return Ok(status.enrollment(false));
        }
        if unlisted {
            return Ok(Enrollment::Unlisted);
        }
        if let Some(limit) = self.devices.max_per_user {
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pgate_devices WHERE sub=$1 AND status!='revoked'",
            )
            .bind(sub)
            .fetch_one(&mut *tx)
            .await?;
            if count >= i64::from(limit.get()) {
                return Ok(Enrollment::LimitReached);
            }
        }
        let status = if self.devices.mode == Mode::Manual && !preapproved {
            Status::Pending
        } else {
            Status::Approved
        };
        sqlx::query(
            "INSERT INTO pgate_devices (id,sub,username,label,os,version,key_store,
                 tpm_attested,mdm_verified,mdm_serial,mdm_cert_fingerprint,status)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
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
        Ok(status.enrollment(true))
    }
}
