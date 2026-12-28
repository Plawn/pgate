use crate::store::{Store, StoreError};
use sqlx::PgConnection;
use std::collections::HashSet;

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct ScimGroupRecord {
    pub id: String,
    pub external_id: Option<String>,
    pub display_name: String,
    pub members: Vec<String>,
}

/// Validated SCIM group PATCH action executed atomically inside one transaction.
#[derive(Clone, Debug)]
pub enum ScimGroupPatchOp {
    Add(Vec<String>),
    Remove(Vec<String>),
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
            "SELECT id, external_id, display_name,
                    ARRAY(SELECT user_id FROM pgate_scim_group_members
                          WHERE group_id=g.id ORDER BY user_id) AS members
             FROM pgate_scim_groups g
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
            "SELECT id, external_id, display_name,
                    ARRAY(SELECT user_id FROM pgate_scim_group_members
                          WHERE group_id=g.id ORDER BY user_id) AS members
             FROM pgate_scim_groups g WHERE id=$1",
        )
        .bind(id)
        .fetch_optional(self.pool()?)
        .await
    }

    pub(crate) async fn scim_upsert_group(
        &self,
        group: &ScimGroupRecord,
    ) -> Result<Vec<String>, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        // Serialize replacements and PATCH on the group row, even for empty groups.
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

        let before = replace_members(&mut tx, &group.id, &group.members).await?;
        tx.commit().await?;
        Ok(removed_members(before, &group.members))
    }

    /// Apply each operation in request order, enforcing only net removals after commit.
    pub(crate) async fn scim_patch_group(
        &self,
        group_id: &str,
        ops: &[ScimGroupPatchOp],
    ) -> Result<Option<(ScimGroupRecord, Vec<String>)>, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        let Some((external_id, display_name)) = lock_group(&mut tx, group_id).await? else {
            return Ok(None);
        };

        let before = members(&mut tx, group_id).await?;
        for op in ops {
            match op {
                ScimGroupPatchOp::Add(ids) => add_members(&mut tx, group_id, ids).await?,
                ScimGroupPatchOp::Remove(ids) => {
                    sqlx::query("DELETE FROM pgate_scim_group_members WHERE group_id=$1 AND user_id=ANY($2)")
                        .bind(group_id).bind(ids).execute(&mut *tx).await?;
                }
                ScimGroupPatchOp::Replace(ids) => {
                    replace_members(&mut tx, group_id, ids).await?;
                }
            }
        }
        let after = members(&mut tx, group_id).await?;
        tx.commit().await?;
        let removed = removed_members(before, &after);
        let group = ScimGroupRecord {
            id: group_id.to_owned(),
            external_id,
            display_name,
            members: after,
        };
        Ok(Some((group, removed)))
    }

    pub(crate) async fn scim_delete_group(
        &self,
        group_id: &str,
    ) -> Result<Option<Vec<String>>, StoreError> {
        let mut tx = self.pool()?.begin().await?;
        // Lock the parent before reading the members removed by ON DELETE CASCADE.
        if lock_group(&mut tx, group_id).await?.is_none() {
            return Ok(None);
        }
        let removed = members(&mut tx, group_id).await?;
        sqlx::query("DELETE FROM pgate_scim_groups WHERE id=$1")
            .bind(group_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(removed))
    }
}

async fn lock_group(
    conn: &mut PgConnection,
    group_id: &str,
) -> Result<Option<(Option<String>, String)>, StoreError> {
    sqlx::query_as("SELECT external_id, display_name FROM pgate_scim_groups WHERE id=$1 FOR UPDATE")
        .bind(group_id)
        .fetch_optional(conn)
        .await
}

async fn members(conn: &mut PgConnection, group: &str) -> Result<Vec<String>, StoreError> {
    sqlx::query_scalar(
        "SELECT user_id FROM pgate_scim_group_members WHERE group_id=$1 ORDER BY user_id",
    )
    .bind(group)
    .fetch_all(conn)
    .await
}

async fn add_members(
    conn: &mut PgConnection,
    group: &str,
    ids: &[String],
) -> Result<(), StoreError> {
    if !ids.is_empty() {
        sqlx::query(
            "INSERT INTO pgate_scim_group_members (group_id, user_id)
             SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING",
        )
        .bind(group)
        .bind(ids)
        .execute(conn)
        .await?;
    }
    Ok(())
}

async fn replace_members(
    conn: &mut PgConnection,
    group: &str,
    ids: &[String],
) -> Result<Vec<String>, StoreError> {
    let previous = sqlx::query_scalar(
        "DELETE FROM pgate_scim_group_members WHERE group_id=$1 RETURNING user_id",
    )
    .bind(group)
    .fetch_all(&mut *conn)
    .await?;
    add_members(conn, group, ids).await?;
    Ok(previous)
}

fn removed_members(before: Vec<String>, after: &[String]) -> Vec<String> {
    let retained: HashSet<_> = after.iter().collect();
    before
        .into_iter()
        .filter(|id| !retained.contains(id))
        .collect()
}
