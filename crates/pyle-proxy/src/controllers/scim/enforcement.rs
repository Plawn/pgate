use super::*;
use std::time::Duration;

use pyle_common::{GroupName, Sub};

use crate::directory_sync::{Enforcer, Report};

const SOURCE: &str = "scim";

impl ScimController {
    pub(super) fn authorize(&self, headers: &HeaderMap) -> Result<(), HttpError> {
        let Some(secret) = self
            .settings
            .scim
            .bearer_token
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
        else {
            return Err(HttpError::not_found("not found"));
        };
        crate::controllers::access::require_bearer(headers, secret, "invalid SCIM bearer token")
    }

    fn enforcer(&self) -> Enforcer {
        Enforcer::with_author(
            self.locks.clone(),
            self.sessions.clone(),
            Duration::from_secs(self.settings.ca.cert_ttl_secs.get()),
            SOURCE,
            true,
        )
    }

    pub(super) async fn enforce_removed_members(
        &self,
        removed_users: Vec<String>,
    ) -> Result<(), HttpError> {
        for uid in removed_users {
            if let Some(user) = self.store.scim_get_user(&uid).await.map_err(store_error)? {
                self.enforce_user_groups(&user).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn enforce_user(
        &self,
        sub_raw: &str,
        state: UserState,
    ) -> Result<(), HttpError> {
        let sub = Sub::try_from(sub_raw.to_owned()).map_err(|e| {
            HttpError::bad_request(format!("invalid canonical sub `{sub_raw}`: {e}"))
        })?;
        let enforcer = self.enforcer();
        let mut report = Report::default();
        let existing = enforcer.subjects().await.map_err(store_error)?.remove(&sub);
        match existing {
            Some(subject) => {
                enforcer
                    .apply(SOURCE, &sub, &subject, &state, &mut report)
                    .await
                    .map_err(store_error)?;
                enforcer.close_sessions(&mut report);
            }
            None if matches!(state, UserState::Disabled | UserState::Deleted) => {
                enforcer
                    .apply(SOURCE, &sub, &Default::default(), &state, &mut report)
                    .await
                    .map_err(store_error)?;
            }
            None => {}
        }
        Ok(())
    }

    pub(super) async fn enforce_user_groups(&self, user: &ScimUserRecord) -> Result<(), HttpError> {
        if !user.active {
            return self.enforce_user(&user.sub, UserState::Disabled).await;
        }
        let raw_groups = self
            .store
            .scim_user_groups(&user.id)
            .await
            .map_err(store_error)?;
        let groups: Vec<GroupName> = raw_groups
            .into_iter()
            .filter_map(|g| GroupName::try_from(g).ok())
            .collect();
        self.enforce_user(
            &user.sub,
            UserState::Enabled {
                groups: Some(groups),
            },
        )
        .await
    }
}
