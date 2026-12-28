use crate::store::{Store, StoreError};

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct ScimUserRecord {
    pub id: String,
    pub external_id: Option<String>,
    pub sub: String,
    pub username: String,
    pub email: Option<String>,
    pub active: bool,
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
}
