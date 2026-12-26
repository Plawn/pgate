//! Persistent storage for SCIM 2.0 users, groups, and immutable external
//! identity bindings (Slack team+user, Teams tenant+OID).

use super::*;

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct ScimUserRecord {
    pub id: String,
    pub external_id: Option<String>,
    pub sub: String,
    pub username: String,
    pub email: Option<String>,
    pub active: bool,
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct ScimGroupRecord {
    pub id: String,
    pub external_id: Option<String>,
    pub display_name: String,
}

/// Validated SCIM group PATCH action executed atomically inside one transaction.
#[derive(Clone, Debug)]
pub enum ScimGroupPatchOp {
    Add(Vec<String>),
    Remove(Vec<String>),
    Clear,
    Replace(Vec<String>),
}

impl Store {
    pub(crate) async fn scim_list_users(
        &self,
        username_eq: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<ScimUserRecord>, i64), StoreError> {
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pgate_scim_users
             WHERE deleted_at IS NULL
               AND ($1::text IS NULL OR lower(username) = lower($1))",
        )
        .bind(username_eq)
        .fetch_one(self.pool()?)
        .await?;

        let rows: Vec<ScimUserRecord> = sqlx::query_as(
            "SELECT id, external_id, sub, username, email, active
             FROM pgate_scim_users
             WHERE deleted_at IS NULL
               AND ($1::text IS NULL OR lower(username) = lower($1))
             ORDER BY username, id
             OFFSET $2 LIMIT $3",
        )
        .bind(username_eq)
        .bind(offset)
        .bind(limit)
        .fetch_all(self.pool()?)
        .await?;
        Ok((rows, total))
    }

    pub(crate) async fn scim_get_user(
        &self,
        id: &str,
    ) -> Result<Option<ScimUserRecord>, StoreError> {
        sqlx::query_as(
            "SELECT id, external_id, sub, username, email, active
             FROM pgate_scim_users WHERE id=$1 AND deleted_at IS NULL",
        )
        .bind(id)
        .fetch_optional(self.pool()?)
        .await
    }

    pub(crate) async fn scim_upsert_user(
        &self,
        user: &ScimUserRecord,
    ) -> Result<ScimUserRecord, StoreError> {
        sqlx::query_as(
            "INSERT INTO pgate_scim_users (id, external_id, sub, username, email, active, deleted_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, NULL, now())
             ON CONFLICT (id) DO UPDATE SET
                 external_id = EXCLUDED.external_id,
                 sub = EXCLUDED.sub,
                 username = EXCLUDED.username,
                 email = EXCLUDED.email,
                 active = EXCLUDED.active,
                 deleted_at = NULL,
                 updated_at = now()
             RETURNING id, external_id, sub, username, email, active",
        )
        .bind(&user.id)
        .bind(&user.external_id)
        .bind(&user.sub)
        .bind(&user.username)
        .bind(&user.email)
        .bind(user.active)
        .fetch_one(self.pool()?)
        .await
    }

    pub(crate) async fn scim_set_user_active(
        &self,
        id: &str,
        active: bool,
    ) -> Result<Option<ScimUserRecord>, StoreError> {
        sqlx::query_as(
            "UPDATE pgate_scim_users SET active=$2, updated_at=now()
             WHERE id=$1 AND deleted_at IS NULL
             RETURNING id, external_id, sub, username, email, active",
        )
        .bind(id)
        .bind(active)
        .fetch_optional(self.pool()?)
        .await
    }

    /// Soft-deletes a SCIM user (tombstone) so deprovisioning remains durable
    /// and prevents silent re-entry if the IdP still mints tokens.
    pub(crate) async fn scim_delete_user(
        &self,
        id: &str,
    ) -> Result<Option<ScimUserRecord>, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        let user: Option<ScimUserRecord> = sqlx::query_as(
            "UPDATE pgate_scim_users
             SET active = false, deleted_at = now(), updated_at = now()
             WHERE id = $1 AND deleted_at IS NULL
             RETURNING id, external_id, sub, username, email, active",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        if user.is_some() {
            sqlx::query("DELETE FROM pgate_scim_group_members WHERE user_id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(user)
    }

    pub(crate) async fn scim_user_groups(&self, user_id: &str) -> Result<Vec<String>, StoreError> {
        sqlx::query_scalar(
            "SELECT g.display_name
             FROM pgate_scim_groups g
             JOIN pgate_scim_group_members m ON m.group_id = g.id
             WHERE m.user_id = $1
             ORDER BY g.display_name",
        )
        .bind(user_id)
        .fetch_all(self.pool()?)
        .await
    }

    pub(crate) async fn scim_list_groups(
        &self,
        display_name_eq: Option<&str>,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<ScimGroupRecord>, i64), StoreError> {
        let total: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pgate_scim_groups
             WHERE $1::text IS NULL OR lower(display_name) = lower($1)",
        )
        .bind(display_name_eq)
        .fetch_one(self.pool()?)
        .await?;

        let rows: Vec<ScimGroupRecord> = sqlx::query_as(
            "SELECT id, external_id, display_name FROM pgate_scim_groups
             WHERE $1::text IS NULL OR lower(display_name) = lower($1)
             ORDER BY display_name, id
             OFFSET $2 LIMIT $3",
        )
        .bind(display_name_eq)
        .bind(offset)
        .bind(limit)
        .fetch_all(self.pool()?)
        .await?;
        Ok((rows, total))
    }

    pub(crate) async fn scim_get_group(
        &self,
        id: &str,
    ) -> Result<Option<ScimGroupRecord>, StoreError> {
        sqlx::query_as(
            "SELECT id, external_id, display_name FROM pgate_scim_groups WHERE id=$1",
        )
        .bind(id)
        .fetch_optional(self.pool()?)
        .await
    }

    pub(crate) async fn scim_group_member_ids(
        &self,
        group_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        sqlx::query_scalar(
            "SELECT user_id FROM pgate_scim_group_members WHERE group_id=$1 ORDER BY user_id",
        )
        .bind(group_id)
        .fetch_all(self.pool()?)
        .await
    }

    pub(crate) async fn scim_upsert_group(
        &self,
        group: &ScimGroupRecord,
        member_ids: &[String],
    ) -> Result<Vec<String>, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        let previous: Vec<String> = sqlx::query_scalar(
            "SELECT user_id FROM pgate_scim_group_members WHERE group_id=$1 FOR UPDATE",
        )
        .bind(&group.id)
        .fetch_all(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO pgate_scim_groups (id, external_id, display_name, updated_at)
             VALUES ($1, $2, $3, now())
             ON CONFLICT (id) DO UPDATE SET
                 external_id = EXCLUDED.external_id,
                 display_name = EXCLUDED.display_name,
                 updated_at = now()",
        )
        .bind(&group.id)
        .bind(&group.external_id)
        .bind(&group.display_name)
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM pgate_scim_group_members WHERE group_id=$1")
            .bind(&group.id)
            .execute(&mut *tx)
            .await?;

        for uid in member_ids {
            sqlx::query(
                "INSERT INTO pgate_scim_group_members (group_id, user_id)
                 VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(&group.id)
            .bind(uid)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;

        let removed = previous
            .into_iter()
            .filter(|id| !member_ids.contains(id))
            .collect();
        Ok(removed)
    }

    /// Applies all operations of one SCIM `PATCH /Groups/{id}` atomically inside
    /// a single transaction (RFC 7644 §3.5.2), returning `(group, final_members, removed_members)`.
    pub(crate) async fn scim_patch_group(
        &self,
        group_id: &str,
        ops: &[ScimGroupPatchOp],
    ) -> Result<Option<(ScimGroupRecord, Vec<String>, Vec<String>)>, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        let Some(group) = sqlx::query_as::<_, ScimGroupRecord>(
            "SELECT id, external_id, display_name FROM pgate_scim_groups WHERE id=$1 FOR UPDATE",
        )
        .bind(group_id)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };

        let before: Vec<String> = sqlx::query_scalar(
            "SELECT user_id FROM pgate_scim_group_members WHERE group_id=$1",
        )
        .bind(group_id)
        .fetch_all(&mut *tx)
        .await?;

        for op in ops {
            match op {
                ScimGroupPatchOp::Add(ids) => {
                    for uid in ids {
                        sqlx::query(
                            "INSERT INTO pgate_scim_group_members (group_id, user_id)
                             VALUES ($1, $2) ON CONFLICT DO NOTHING",
                        )
                        .bind(group_id)
                        .bind(uid)
                        .execute(&mut *tx)
                        .await?;
                    }
                }
                ScimGroupPatchOp::Remove(ids) => {
                    for uid in ids {
                        sqlx::query(
                            "DELETE FROM pgate_scim_group_members WHERE group_id=$1 AND user_id=$2",
                        )
                        .bind(group_id)
                        .bind(uid)
                        .execute(&mut *tx)
                        .await?;
                    }
                }
                ScimGroupPatchOp::Clear => {
                    sqlx::query("DELETE FROM pgate_scim_group_members WHERE group_id=$1")
                        .bind(group_id)
                        .execute(&mut *tx)
                        .await?;
                }
                ScimGroupPatchOp::Replace(ids) => {
                    sqlx::query("DELETE FROM pgate_scim_group_members WHERE group_id=$1")
                        .bind(group_id)
                        .execute(&mut *tx)
                        .await?;
                    for uid in ids {
                        sqlx::query(
                            "INSERT INTO pgate_scim_group_members (group_id, user_id)
                             VALUES ($1, $2) ON CONFLICT DO NOTHING",
                        )
                        .bind(group_id)
                        .bind(uid)
                        .execute(&mut *tx)
                        .await?;
                    }
                }
            }
        }

        let after: Vec<String> = sqlx::query_scalar(
            "SELECT user_id FROM pgate_scim_group_members WHERE group_id=$1 ORDER BY user_id",
        )
        .bind(group_id)
        .fetch_all(&mut *tx)
        .await?;

        tx.commit().await?;

        let removed: Vec<String> = before
            .into_iter()
            .filter(|uid| !after.contains(uid))
            .collect();
        Ok(Some((group, after, removed)))
    }

    pub(crate) async fn scim_delete_group(
        &self,
        group_id: &str,
    ) -> Result<Option<(ScimGroupRecord, Vec<String>)>, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        let members: Vec<String> = sqlx::query_scalar(
            "SELECT user_id FROM pgate_scim_group_members WHERE group_id=$1 FOR UPDATE",
        )
        .bind(group_id)
        .fetch_all(&mut *tx)
        .await?;
        let group: Option<ScimGroupRecord> = sqlx::query_as(
            "DELETE FROM pgate_scim_groups WHERE id=$1
             RETURNING id, external_id, display_name",
        )
        .bind(group_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(group.map(|g| (g, members)))
    }

    /// Resolves an immutable external identity binding (`(provider, tenant_id, external_user_id)`)
    /// to an active SCIM user's canonical [`pgate_common::Identity`] and groups.
    /// Never matches by mutable username or email.
    pub(crate) async fn scim_resolve_external_identity(
        &self,
        provider: &str,
        tenant_id: &str,
        external_user_id: &str,
    ) -> Result<Option<pgate_common::Identity>, StoreError> {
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
        let identity = pgate_common::Identity::parse(user.sub, user.username, groups)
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
