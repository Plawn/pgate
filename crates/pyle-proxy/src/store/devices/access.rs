use crate::devices::Mode;
use crate::store::{Store, StoreError};
use pyle_common::{Identity, devices::PostureStatus};
use std::time::Duration;

impl Store {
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
            && !self.devices.is_preapproved(&user.sub, &device.id)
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
        .bind(device.id.as_str())
        .bind(user.sub.as_str())
        .fetch_optional(pool);
        match tokio::time::timeout(Duration::from_secs(3), check).await {
            Ok(Ok(Some((row_serial, posture, age_secs)))) => {
                let Ok(posture) = crate::store::decode_text::<PostureStatus>(posture) else {
                    return false;
                };
                if posture == PostureStatus::Quarantined {
                    return false;
                }
                if req.mdm && device.mdm_serial != row_serial {
                    return false;
                }
                if (req.mdm || device.mdm_verified)
                    && let Some(max_age) = self.devices.mdm.max_posture_age_secs
                {
                    let fresh = posture == PostureStatus::Compliant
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
