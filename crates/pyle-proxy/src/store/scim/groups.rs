use crate::store::{Store, StoreError};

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
        sqlx::query_as("SELECT id, external_id, display_name FROM pgate_scim_groups WHERE id=$1")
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

        let before: Vec<String> =
            sqlx::query_scalar("SELECT user_id FROM pgate_scim_group_members WHERE group_id=$1")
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
}
