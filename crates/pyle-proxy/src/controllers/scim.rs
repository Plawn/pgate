//! SCIM 2.0 provisioning server (`/scim/v2`, RFC 7643 / 7644).
//!
//! Allows Okta, Microsoft Entra ID, Google Workspace, OneLogin, or any SCIM 2.0
//! client to push user lifecycle (`active: false`, `DELETE`) and group
//! membership changes directly into `pyled`.
//!
//! Security & correctness guarantees:
//! - Locks written by SCIM use author `"scim"` and are **durable** (no TTL
//!   expiry) so Keycloak sync cannot undo them and deprovisioning persists
//!   indefinitely until explicit reactivation.
//! - Users must carry an explicit canonical OIDC `sub` (`externalId`), unless
//!   `pyle.scim.allow_username_as_sub` is explicitly enabled.
//! - Every `PATCH` executes atomically in one PostgreSQL transaction and rejects
//!   unsupported paths or malformed values with SCIM `400`.

mod enforcement;
mod patch;
mod resource;

use patch::{PatchRequest, parse_group_patch_ops, parse_user_patch_active};
use r2e::prelude::*;
use resource::*;
use serde_json::{Value, json};

use crate::config::PyleSettings;
use crate::directory_sync::UserState;
use crate::locks::Locks;
use crate::sessions::Sessions;
use crate::store::Store;
use crate::store::scim::{ScimGroupRecord, ScimUserRecord};

#[controller(path = "/scim/v2")]
pub struct ScimController {
    #[inject]
    settings: PyleSettings,
    #[inject]
    store: Store,
    #[inject]
    locks: Locks,
    #[inject]
    sessions: Sessions,
}

#[routes]
impl ScimController {
    #[get("/ServiceProviderConfig")]
    async fn service_provider_config(&self, headers: HeaderMap) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        Ok(Json(json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": 200 },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [{
                "type": "oauthbearertoken",
                "name": "OAuth Bearer Token",
                "description": "Bearer token configured under pyle.scim.bearer_token"
            }]
        })))
    }

    #[get("/Schemas")]
    async fn schemas(&self, headers: HeaderMap) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        let items = vec![
            json!({"id": SCHEMA_USER, "name": "User"}),
            json!({"id": SCHEMA_GROUP, "name": "Group"}),
            json!({"id": SCHEMA_PATCH, "name": "PatchOp"}),
        ];
        Ok(Json(list_response(items, 3, 1)))
    }

    #[get("/ResourceTypes")]
    async fn resource_types(&self, headers: HeaderMap) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        let items = vec![
            json!({"id": "User", "name": "User", "endpoint": "/Users", "schema": SCHEMA_USER}),
            json!({"id": "Group", "name": "Group", "endpoint": "/Groups", "schema": SCHEMA_GROUP}),
        ];
        Ok(Json(list_response(items, 2, 1)))
    }

    #[get("/Users")]
    async fn list_users(
        &self,
        headers: HeaderMap,
        Query(params): Query<ListParams>,
    ) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        let username_eq = parse_eq_filter(params.filter.as_deref(), "userName")?;
        let (start_index, offset, limit) = pagination(&params);
        let (users, total) = self
            .store
            .scim_list_users(username_eq.as_deref(), offset, limit)
            .await
            .map_err(store_error)?;
        Ok(Json(list_response(
            users.iter().map(user_json).collect(),
            total,
            start_index,
        )))
    }

    #[get("/Users/{id}")]
    async fn get_user(
        &self,
        headers: HeaderMap,
        Path(id): Path<String>,
    ) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        let user = self
            .store
            .scim_get_user(&id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| HttpError::not_found("user not found"))?;
        Ok(Json(user_json(&user)))
    }

    #[post("/Users")]
    async fn create_user(
        &self,
        headers: HeaderMap,
        Json(input): Json<ScimUserInput>,
    ) -> Result<(StatusCode, Json<Value>), HttpError> {
        self.authorize(&headers)?;
        let sub = self.resolve_sub(&input)?;
        let id = new_id("usr")?;
        let email = pick_email(&input.emails);
        let record = ScimUserRecord {
            id,
            external_id: input.external_id,
            sub,
            username: input.user_name,
            email,
            active: input.active,
        };
        let saved = self
            .store
            .scim_upsert_user(&record)
            .await
            .map_err(store_error)?;
        if !saved.active {
            self.enforce_user(&saved.sub, UserState::Disabled).await?;
        }
        Ok((StatusCode::CREATED, Json(user_json(&saved))))
    }

    #[put("/Users/{id}")]
    async fn replace_user(
        &self,
        headers: HeaderMap,
        Path(id): Path<String>,
        Json(input): Json<ScimUserInput>,
    ) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        let existing = self
            .store
            .scim_get_user(&id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| HttpError::not_found("user not found"))?;
        let sub = if input
            .external_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            self.resolve_sub(&input)?
        } else {
            existing.sub
        };
        let record = ScimUserRecord {
            id,
            external_id: input.external_id,
            sub,
            username: input.user_name,
            email: pick_email(&input.emails),
            active: input.active,
        };
        let saved = self
            .store
            .scim_upsert_user(&record)
            .await
            .map_err(store_error)?;
        self.enforce_user_groups(&saved).await?;
        Ok(Json(user_json(&saved)))
    }

    #[patch("/Users/{id}")]
    async fn patch_user(
        &self,
        headers: HeaderMap,
        Path(id): Path<String>,
        Json(patch): Json<PatchRequest>,
    ) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        let active = parse_user_patch_active(&patch.operations)?;
        let mut user = self
            .store
            .scim_get_user(&id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| HttpError::not_found("user not found"))?;
        if let Some(active) = active {
            user = self
                .store
                .scim_set_user_active(&id, active)
                .await
                .map_err(store_error)?
                .ok_or_else(|| HttpError::not_found("user not found"))?;
            self.enforce_user_groups(&user).await?;
        }
        Ok(Json(user_json(&user)))
    }

    #[delete("/Users/{id}")]
    async fn delete_user(
        &self,
        headers: HeaderMap,
        Path(id): Path<String>,
    ) -> Result<StatusCode, HttpError> {
        self.authorize(&headers)?;
        let existing = self
            .store
            .scim_get_user(&id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| HttpError::not_found("user not found"))?;
        // Enforce revocation before committing the soft-delete tombstone so a
        // transient lock/session failure leaves the user retryable instead of 404.
        self.enforce_user(&existing.sub, UserState::Deleted).await?;
        let _ = self
            .store
            .scim_delete_user(&id)
            .await
            .map_err(store_error)?;
        Ok(StatusCode::NO_CONTENT)
    }

    #[get("/Groups")]
    async fn list_groups(
        &self,
        headers: HeaderMap,
        Query(params): Query<ListParams>,
    ) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        let name_eq = parse_eq_filter(params.filter.as_deref(), "displayName")?;
        let (start_index, offset, limit) = pagination(&params);
        let (groups, total) = self
            .store
            .scim_list_groups(name_eq.as_deref(), offset, limit)
            .await
            .map_err(store_error)?;
        let mut out = Vec::with_capacity(groups.len());
        for g in &groups {
            let members = self
                .store
                .scim_group_member_ids(&g.id)
                .await
                .map_err(store_error)?;
            out.push(group_json(g, &members));
        }
        Ok(Json(list_response(out, total, start_index)))
    }

    #[get("/Groups/{id}")]
    async fn get_group(
        &self,
        headers: HeaderMap,
        Path(id): Path<String>,
    ) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        let group = self
            .store
            .scim_get_group(&id)
            .await
            .map_err(store_error)?
            .ok_or_else(|| HttpError::not_found("group not found"))?;
        let members = self
            .store
            .scim_group_member_ids(&group.id)
            .await
            .map_err(store_error)?;
        Ok(Json(group_json(&group, &members)))
    }

    #[post("/Groups")]
    async fn create_group(
        &self,
        headers: HeaderMap,
        Json(input): Json<ScimGroupInput>,
    ) -> Result<(StatusCode, Json<Value>), HttpError> {
        self.authorize(&headers)?;
        let group = ScimGroupRecord {
            id: new_id("grp")?,
            external_id: input.external_id,
            display_name: input.display_name,
        };
        let member_ids: Vec<String> = input.members.into_iter().map(|m| m.value).collect();
        self.store
            .scim_upsert_group(&group, &member_ids)
            .await
            .map_err(store_error)?;
        Ok((StatusCode::CREATED, Json(group_json(&group, &member_ids))))
    }

    #[put("/Groups/{id}")]
    async fn replace_group(
        &self,
        headers: HeaderMap,
        Path(id): Path<String>,
        Json(input): Json<ScimGroupInput>,
    ) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        let group = ScimGroupRecord {
            id: id.clone(),
            external_id: input.external_id,
            display_name: input.display_name,
        };
        let member_ids: Vec<String> = input.members.into_iter().map(|m| m.value).collect();
        let removed_users = self
            .store
            .scim_upsert_group(&group, &member_ids)
            .await
            .map_err(store_error)?;
        for uid in removed_users {
            if let Some(user) = self.store.scim_get_user(&uid).await.map_err(store_error)? {
                self.enforce_user_groups(&user).await?;
            }
        }
        Ok(Json(group_json(&group, &member_ids)))
    }

    #[patch("/Groups/{id}")]
    async fn patch_group(
        &self,
        headers: HeaderMap,
        Path(id): Path<String>,
        Json(patch): Json<PatchRequest>,
    ) -> Result<Json<Value>, HttpError> {
        self.authorize(&headers)?;
        let ops = parse_group_patch_ops(&patch.operations)?;
        let Some((group, members, removed_users)) = self
            .store
            .scim_patch_group(&id, &ops)
            .await
            .map_err(store_error)?
        else {
            return Err(HttpError::not_found("group not found"));
        };
        for uid in removed_users {
            if let Some(user) = self.store.scim_get_user(&uid).await.map_err(store_error)? {
                self.enforce_user_groups(&user).await?;
            }
        }
        Ok(Json(group_json(&group, &members)))
    }

    #[delete("/Groups/{id}")]
    async fn delete_group(
        &self,
        headers: HeaderMap,
        Path(id): Path<String>,
    ) -> Result<StatusCode, HttpError> {
        self.authorize(&headers)?;
        let Some((_, members)) = self
            .store
            .scim_delete_group(&id)
            .await
            .map_err(store_error)?
        else {
            return Err(HttpError::not_found("group not found"));
        };
        for uid in members {
            if let Some(user) = self.store.scim_get_user(&uid).await.map_err(store_error)? {
                self.enforce_user_groups(&user).await?;
            }
        }
        Ok(StatusCode::NO_CONTENT)
    }
}

fn store_error(error: crate::store::StoreError) -> HttpError {
    if let sqlx::Error::Database(db) = &error
        && db.code().as_deref() == Some("23505")
    {
        return HttpError::from_status(StatusCode::CONFLICT, "SCIM resource uniqueness conflict");
    }
    tracing::error!(%error, "SCIM store request failed");
    HttpError::from_status(
        StatusCode::SERVICE_UNAVAILABLE,
        "state store unavailable for SCIM",
    )
}
