use super::*;

impl ScimController {
    pub(super) async fn require_user(&self, id: &str) -> Result<ScimUserRecord, HttpError> {
        self.store
            .scim_get_user(id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| HttpError::not_found("user not found"))
    }

    pub(super) async fn save_user(
        &self,
        input: ScimUserInput,
        existing: Option<ScimUserRecord>,
    ) -> Result<ScimUserRecord, HttpError> {
        let record = input.into_record(existing, self.settings.scim.allow_username_as_sub)?;
        self.store
            .scim_upsert_user(&record)
            .await
            .map_err(store_error)
    }

    pub(super) async fn save_group(
        &self,
        input: ScimGroupInput,
        id: String,
    ) -> Result<ScimGroupRecord, HttpError> {
        let group = input.into_record(id);
        let removed = self
            .store
            .scim_upsert_group(&group)
            .await
            .map_err(store_error)?;
        self.enforce_removed_members(removed).await?;
        Ok(group)
    }
}
