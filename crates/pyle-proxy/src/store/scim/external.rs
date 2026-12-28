use super::ScimUserRecord;
use crate::store::{Store, StoreError};
impl Store {
    /// Resolves an immutable external identity binding (`(provider, tenant_id, external_user_id)`)
    /// to an active SCIM user's canonical [`pyle_common::Identity`] and groups.
    /// Never matches by mutable username or email.
    pub(crate) async fn scim_resolve_external_identity(
        &self,
        provider: &str,
        tenant_id: &str,
        external_user_id: &str,
    ) -> Result<Option<pyle_common::Identity>, StoreError> {
        let user: Option<ScimUserRecord> = sqlx::query_as(
            "SELECT u.id, u.external_id, u.sub, u.username, u.email, u.active
             FROM pgate_external_identities e
             JOIN pgate_scim_users u ON u.sub = e.sub
             WHERE e.provider = $1
               AND e.tenant_id = $2
               AND e.external_user_id = $3
               AND u.active = true
               AND u.deleted_at IS NULL",
        )
        .bind(provider)
        .bind(tenant_id)
        .bind(external_user_id)
        .fetch_optional(self.pool()?)
        .await?;
        let Some(user) = user else {
            return Ok(None);
        };
        let groups = self.scim_user_groups(&user.id).await?;
        let identity = pyle_common::Identity::parse(user.sub, user.username, groups)
            .map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
        Ok(Some(identity))
    }

    pub(crate) async fn list_external_identities(
        &self,
    ) -> Result<Vec<ExternalIdentityRecord>, StoreError> {
        sqlx::query_as(
            "SELECT provider, tenant_id, external_user_id, sub
             FROM pgate_external_identities
             ORDER BY provider, tenant_id, external_user_id",
        )
        .fetch_all(self.pool()?)
        .await
    }

    pub(crate) async fn bind_external_identity(
        &self,
        record: &ExternalIdentityRecord,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO pgate_external_identities (provider, tenant_id, external_user_id, sub)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (provider, tenant_id, external_user_id)
             DO UPDATE SET sub = EXCLUDED.sub",
        )
        .bind(&record.provider)
        .bind(&record.tenant_id)
        .bind(&record.external_user_id)
        .bind(&record.sub)
        .execute(self.pool()?)
        .await?;
        Ok(())
    }

    pub(crate) async fn delete_external_identity(
        &self,
        provider: &str,
        tenant_id: &str,
        external_user_id: &str,
    ) -> Result<bool, StoreError> {
        let rows = sqlx::query(
            "DELETE FROM pgate_external_identities
             WHERE provider = $1 AND tenant_id = $2 AND external_user_id = $3",
        )
        .bind(provider)
        .bind(tenant_id)
        .bind(external_user_id)
        .execute(self.pool()?)
        .await?
        .rows_affected();
        Ok(rows > 0)
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct ExternalIdentityRecord {
    pub provider: String,
    pub tenant_id: String,
    pub external_user_id: String,
    pub sub: String,
}
