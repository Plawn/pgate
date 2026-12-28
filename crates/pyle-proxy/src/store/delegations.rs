//! An issued certificate alone does not grant delegated access. Its lease
//! must also exist in the current registry and match the signed claims.
use super::{Store, StoreError, name, stamp};
use crate::locks::unix_now;
use pyle_common::Identity;
pub use pyle_common::api::Lease;
use sqlx::Row;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

fn decode(row: sqlx::postgres::PgRow) -> Result<Lease, StoreError> {
    Ok(Lease {
        serial: row.try_get("serial")?,
        subject: name(row.try_get("subject")?)?,
        database_name: name(row.try_get("database_name")?)?,
        role_name: name(row.try_get("role_name")?)?,
        device_id: row
            .try_get::<Option<String>, _>("device_id")?
            .map(name)
            .transpose()?,
        expires_at: row.try_get("expires_at")?,
    })
}

pub(super) type Registry = Arc<Mutex<BTreeMap<String, Lease>>>;

fn from_certificate(serial: &str, identity: &Identity, expires: u64) -> Option<Lease> {
    let scope = identity.delegation.as_ref()?;
    Some(Lease {
        serial: serial.into(),
        subject: identity.sub.clone(),
        database_name: scope.database.clone(),
        role_name: scope.role.clone(),
        device_id: identity.device.as_ref().map(|d| d.id.clone()),
        expires_at: stamp(expires),
    })
}

impl Store {
    fn local_leases(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, Lease>>, StoreError> {
        let mut entries = self
            .leases
            .lock()
            .map_err(|_| StoreError::Protocol("unavailable delegation registry".into()))?;
        let now = stamp(unix_now());
        entries.retain(|_, entry| entry.expires_at > now);
        Ok(entries)
    }

    pub async fn issue_delegation(
        &self,
        serial: &str,
        identity: &Identity,
        expires: u64,
    ) -> Result<(), StoreError> {
        let entry = from_certificate(serial, identity, expires)
            .ok_or_else(|| StoreError::Protocol("missing delegation".into()))?;
        let now = stamp(unix_now());
        if entry.expires_at <= now || entry.expires_at - now > 300 {
            return Err(StoreError::Protocol("invalid lease lifetime".into()));
        }
        if let Some(pool) = &self.pool {
            let mut tx = pool.begin().await?;
            sqlx::query("DELETE FROM pyle_delegations WHERE expires_at <= $1")
                .bind(now)
                .execute(&mut *tx)
                .await?;
            sqlx::query("INSERT INTO pyle_delegations(serial,subject,database_name,role_name,device_id,expires_at) VALUES ($1,$2,$3,$4,$5,$6)")
                .bind(serial).bind(entry.subject.as_str()).bind(entry.database_name.as_str()).bind(entry.role_name.as_str()).bind(entry.device_id.as_deref()).bind(entry.expires_at).execute(&mut *tx).await?;
            tx.commit().await?;
        } else {
            let mut entries = self.local_leases()?;
            if entries.len() >= 10000 || entries.contains_key(serial) {
                return Err(StoreError::Protocol("cannot register delegation".into()));
            }
            entries.insert(serial.into(), entry);
        }
        Ok(())
    }

    pub(crate) async fn delegations(&self) -> Result<Vec<Lease>, StoreError> {
        if let Some(pool) = &self.pool {
            sqlx::query("SELECT * FROM pyle_delegations WHERE expires_at > $1 ORDER BY serial")
                .bind(stamp(unix_now()))
                .try_map(decode)
                .fetch_all(pool)
                .await
        } else {
            Ok(self.local_leases()?.values().cloned().collect())
        }
    }

    pub async fn revoke_delegation(&self, serial: &str) -> Result<bool, StoreError> {
        if let Some(pool) = &self.pool {
            Ok(
                sqlx::query("DELETE FROM pyle_delegations WHERE serial=$1 AND expires_at > $2")
                    .bind(serial)
                    .bind(stamp(unix_now()))
                    .execute(pool)
                    .await?
                    .rows_affected()
                    == 1,
            )
        } else {
            Ok(self.local_leases()?.remove(serial).is_some())
        }
    }

    pub async fn delegation_allowed(
        &self,
        serial: &str,
        identity: &Identity,
        expires: u64,
    ) -> bool {
        let Some(expected) = from_certificate(serial, identity, expires) else {
            return true;
        };
        if expires <= unix_now() {
            return false;
        }
        let found = if let Some(pool) = &self.pool {
            let lookup = sqlx::query("SELECT * FROM pyle_delegations WHERE serial=$1")
                .bind(serial)
                .try_map(decode)
                .fetch_optional(pool);
            match tokio::time::timeout(Duration::from_secs(2), lookup).await {
                Ok(Ok(found)) => found,
                _ => {
                    tracing::error!(target:"pyle::audit", event="delegation_store_unavailable", %serial,"cannot check delegation");
                    return false;
                }
            }
        } else {
            self.local_leases()
                .ok()
                .and_then(|entries| entries.get(serial).cloned())
        };
        found.as_ref() == Some(&expected)
    }

    pub(crate) async fn delegation_ended(&self, serial: &str, identity: &Identity, expires: u64) {
        if identity.delegation.is_none() {
            return std::future::pending().await;
        }
        while self.delegation_allowed(serial, identity, expires).await {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}
