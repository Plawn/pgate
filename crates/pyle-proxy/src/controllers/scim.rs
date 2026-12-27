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

use std::time::Duration;

use pyle_common::{GroupName, Sub};
use r2e::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::PyleSettings;
use crate::directory_sync::{Enforcer, Report, UserState};
use crate::locks::Locks;
use crate::sessions::Sessions;
use crate::store::Store;
use crate::store::scim::{ScimGroupPatchOp, ScimGroupRecord, ScimUserRecord};

const SOURCE: &str = "scim";
const SCIM_LOCK_AUTHOR: &str = "scim";
const SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCHEMA_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const SCHEMA_PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListParams {
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    start_index: Option<i64>,
    #[serde(default)]
    count: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimUserInput {
    #[serde(default)]
    external_id: Option<String>,
    user_name: String,
    #[serde(default = "default_true")]
    active: bool,
    #[serde(default)]
    emails: Vec<ScimEmail>,
}

#[derive(Debug, Deserialize)]
struct ScimEmail {
    value: String,
    #[serde(default)]
    primary: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScimGroupInput {
    #[serde(default)]
    external_id: Option<String>,
    display_name: String,
    #[serde(default)]
    members: Vec<ScimMemberRef>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ScimMemberRef {
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PatchRequest {
    #[serde(alias = "operations", default)]
    operations: Vec<PatchOperation>,
}

#[derive(Debug, Deserialize)]
struct PatchOperation {
    op: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    value: Option<Value>,
}

fn default_true() -> bool {
    true
}

fn new_id(prefix: &str) -> Result<String, HttpError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| HttpError::internal("random source failed"))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{prefix}_{hex}"))
}

fn user_json(u: &ScimUserRecord) -> Value {
    let mut emails = Vec::new();
    if let Some(email) = &u.email {
        emails.push(json!({"value": email, "primary": true}));
    }
    json!({
        "schemas": [SCHEMA_USER],
        "id": u.id,
        "externalId": u.external_id,
        "userName": u.username,
        "active": u.active,
        "emails": emails,
        "meta": {
            "resourceType": "User",
            "location": format!("/scim/v2/Users/{}", u.id),
        }
    })
}

fn group_json(g: &ScimGroupRecord, member_ids: &[String]) -> Value {
    let members: Vec<Value> = member_ids.iter().map(|id| json!({"value": id})).collect();
    json!({
        "schemas": [SCHEMA_GROUP],
        "id": g.id,
        "externalId": g.external_id,
        "displayName": g.display_name,
        "members": members,
        "meta": {
            "resourceType": "Group",
            "location": format!("/scim/v2/Groups/{}", g.id),
        }
    })
}

fn list_response(resources: Vec<Value>, total: i64, start_index: i64) -> Value {
    let items_per_page = resources.len();
    json!({
        "schemas": [SCHEMA_LIST],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": items_per_page,
        "Resources": resources,
    })
}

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

impl ScimController {
    fn authorize(&self, headers: &HeaderMap) -> Result<(), HttpError> {
        let Some(secret) = self
            .settings
            .scim
            .bearer_token
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
        else {
            return Err(HttpError::not_found("not found"));
        };
        let presented = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        match presented {
            Some(token) if constant_time_eq(token.as_bytes(), secret.as_bytes()) => Ok(()),
            _ => Err(HttpError::unauthorized("invalid SCIM bearer token")),
        }
    }

    fn enforcer(&self) -> Enforcer {
        Enforcer::with_author(
            self.locks.clone(),
            self.sessions.clone(),
            Duration::from_secs(self.settings.ca.cert_ttl_secs.get()),
            SCIM_LOCK_AUTHOR,
            true,
        )
    }

    fn resolve_sub(&self, input: &ScimUserInput) -> Result<String, HttpError> {
        if let Some(ext) = input.external_id.as_deref().map(str::trim)
            && !ext.is_empty()
        {
            return Ok(ext.to_owned());
        }
        if self.settings.scim.allow_username_as_sub && !input.user_name.trim().is_empty() {
            return Ok(input.user_name.trim().to_owned());
        }
        Err(HttpError::bad_request(
            "SCIM user requires externalId matching the OIDC `sub` (or set pyle.scim.allow_username_as_sub: true)",
        ))
    }

    async fn enforce_user(&self, sub_raw: &str, state: UserState) -> Result<(), HttpError> {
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

    async fn enforce_user_groups(&self, user: &ScimUserRecord) -> Result<(), HttpError> {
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

fn pagination(params: &ListParams) -> (i64, i64, i64) {
    let start_index = params.start_index.unwrap_or(1).max(1);
    let limit = params.count.unwrap_or(100).clamp(1, 200);
    (start_index, start_index - 1, limit)
}

fn parse_eq_filter(filter: Option<&str>, expected_attr: &str) -> Result<Option<String>, HttpError> {
    let Some(raw) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Some((lhs, rhs)) = raw.split_once(" eq ").or_else(|| raw.split_once(" EQ ")) else {
        return Err(HttpError::bad_request(format!(
            "unsupported SCIM filter `{raw}` (expected `{expected_attr} eq \"...\"`)"
        )));
    };
    if !lhs.trim().eq_ignore_ascii_case(expected_attr) {
        return Err(HttpError::bad_request(format!(
            "unsupported SCIM filter attribute `{}`",
            lhs.trim()
        )));
    }
    let rhs = rhs.trim();
    let unquoted = rhs
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| HttpError::bad_request("SCIM filter value must be double-quoted"))?;
    Ok(Some(unquoted.to_owned()))
}

fn pick_email(emails: &[ScimEmail]) -> Option<String> {
    emails
        .iter()
        .find(|e| e.primary)
        .or_else(|| emails.first())
        .map(|e| e.value.clone())
}

fn parse_user_patch_active(ops: &[PatchOperation]) -> Result<Option<bool>, HttpError> {
    if ops.is_empty() {
        return Err(HttpError::bad_request("empty SCIM PATCH Operations"));
    }
    let mut result = None;
    for op in ops {
        let verb = op.op.to_ascii_lowercase();
        if !matches!(verb.as_str(), "replace" | "add") {
            return Err(HttpError::bad_request(format!(
                "unsupported SCIM User PATCH op `{}`",
                op.op
            )));
        }
        match op.path.as_deref() {
            Some(p) if p.eq_ignore_ascii_case("active") => {
                let b = op.value.as_ref().and_then(Value::as_bool).ok_or_else(|| {
                    HttpError::bad_request("SCIM `active` value must be a boolean")
                })?;
                result = Some(b);
            }
            None | Some("") => {
                let obj = op
                    .value
                    .as_ref()
                    .and_then(Value::as_object)
                    .ok_or_else(|| HttpError::bad_request("SCIM PATCH value must be an object"))?;
                if let Some(val) = obj.get("active") {
                    let b = val.as_bool().ok_or_else(|| {
                        HttpError::bad_request("SCIM `active` value must be a boolean")
                    })?;
                    result = Some(b);
                }
            }
            Some(other) => {
                return Err(HttpError::bad_request(format!(
                    "unsupported SCIM User PATCH path `{other}`"
                )));
            }
        }
    }
    Ok(result)
}

fn parse_group_patch_ops(ops: &[PatchOperation]) -> Result<Vec<ScimGroupPatchOp>, HttpError> {
    if ops.is_empty() {
        return Err(HttpError::bad_request("empty SCIM PATCH Operations"));
    }
    let mut parsed = Vec::with_capacity(ops.len());
    for op in ops {
        let verb = op.op.to_ascii_lowercase();
        let path = op.path.as_deref().unwrap_or("");
        match verb.as_str() {
            "add" if path.is_empty() || path.eq_ignore_ascii_case("members") => {
                let ids = extract_member_ids(op.value.as_ref());
                if ids.is_empty() {
                    return Err(HttpError::bad_request(
                        "SCIM add members requires member values",
                    ));
                }
                parsed.push(ScimGroupPatchOp::Add(ids));
            }
            "remove" if path.eq_ignore_ascii_case("members") && op.value.is_none() => {
                // RFC 7644 §3.5.2.2: remove with path "members" and no value clears all members.
                parsed.push(ScimGroupPatchOp::Clear);
            }
            "remove" => {
                let mut ids = extract_member_ids(op.value.as_ref());
                if ids.is_empty()
                    && let Some(uid) = parse_member_filter(path)
                {
                    ids.push(uid);
                }
                if ids.is_empty() {
                    return Err(HttpError::bad_request(format!(
                        "unsupported SCIM Group remove path `{path}`"
                    )));
                }
                parsed.push(ScimGroupPatchOp::Remove(ids));
            }
            "replace" if path.eq_ignore_ascii_case("members") => {
                let ids = parse_replace_member_ids(op.value.as_ref())?;
                parsed.push(ScimGroupPatchOp::Replace(ids));
            }
            _ => {
                return Err(HttpError::bad_request(format!(
                    "unsupported SCIM Group PATCH op `{}` path `{path}`",
                    op.op
                )));
            }
        }
    }
    Ok(parsed)
}

/// Strictly validates `replace` on `members`: requires a JSON array where every
/// entry is an object carrying a non-empty string `"value"`, so a malformed
/// payload can never silently wipe all group memberships.
fn parse_replace_member_ids(value: Option<&Value>) -> Result<Vec<String>, HttpError> {
    let arr = value
        .and_then(Value::as_array)
        .ok_or_else(|| HttpError::bad_request("SCIM replace members value must be an array"))?;
    let mut ids = Vec::with_capacity(arr.len());
    for entry in arr {
        let id = entry
            .get("value")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                HttpError::bad_request(
                    "each SCIM member entry must have a non-empty string `value`",
                )
            })?;
        ids.push(id.to_owned());
    }
    Ok(ids)
}

fn extract_member_ids(value: Option<&Value>) -> Vec<String> {
    let Some(val) = value else {
        return Vec::new();
    };
    if let Some(arr) = val.as_array() {
        return arr
            .iter()
            .filter_map(|v| v.get("value").and_then(Value::as_str).map(str::to_owned))
            .collect();
    }
    if let Some(s) = val.get("value").and_then(Value::as_str) {
        return vec![s.to_owned()];
    }
    Vec::new()
}

/// Parses `members[value eq "usr_123"]` as sent by Okta / Entra ID SCIM PATCH.
fn parse_member_filter(path: &str) -> Option<String> {
    let inner = path.split('[').nth(1)?.strip_suffix(']')?;
    let rhs = inner
        .split_once("eq")
        .or_else(|| inner.split_once("EQ"))?
        .1
        .trim();
    let unquoted = rhs
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| rhs.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(rhs);
    (!unquoted.is_empty()).then(|| unquoted.to_owned())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = 0u8;
    for (x, y) in da.iter().zip(db.iter()) {
        diff |= std::hint::black_box(*x ^ *y);
    }
    std::hint::black_box(diff) == 0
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_okta_and_entra_scim_patch_operations() {
        let entra: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "Replace", "path": "active", "value": false}]
        }))
        .unwrap();
        assert_eq!(
            parse_user_patch_active(&entra.operations).unwrap(),
            Some(false)
        );

        let okta: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "replace", "value": {"active": false}}]
        }))
        .unwrap();
        assert_eq!(
            parse_user_patch_active(&okta.operations).unwrap(),
            Some(false)
        );

        // Non-boolean active must fail with 400.
        let bad: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "replace", "path": "active", "value": "false"}]
        }))
        .unwrap();
        assert!(parse_user_patch_active(&bad.operations).is_err());

        // Full remove of members without value clears all members (RFC 7644 §3.5.2.2).
        let clear: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "remove", "path": "members"}]
        }))
        .unwrap();
        assert!(matches!(
            parse_group_patch_ops(&clear.operations).unwrap().as_slice(),
            [ScimGroupPatchOp::Clear]
        ));

        // Unknown path fails atomically.
        let unknown: PatchRequest = serde_json::from_value(json!({
            "Operations": [{"op": "replace", "path": "unknownField", "value": "x"}]
        }))
        .unwrap();
        assert!(parse_group_patch_ops(&unknown.operations).is_err());

        assert_eq!(
            parse_member_filter(r#"members[value eq "usr_abc123"]"#),
            Some("usr_abc123".into())
        );
        assert_eq!(
            parse_eq_filter(Some(r#"userName eq "alice@corp.example""#), "userName").unwrap(),
            Some("alice@corp.example".into())
        );
    }
}
