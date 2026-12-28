use super::*;
use serde::{Deserialize, Serialize};

pub(super) const SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub(super) const SCHEMA_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub(super) const SCHEMA_PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

const SCHEMA_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListParams {
    #[serde(default)]
    pub(super) filter: Option<String>,
    #[serde(default)]
    pub(super) start_index: Option<i64>,
    #[serde(default)]
    pub(super) count: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ScimUserInput {
    #[serde(default)]
    pub(super) external_id: Option<String>,
    pub(super) user_name: String,
    #[serde(default = "default_true")]
    pub(super) active: bool,
    #[serde(default)]
    pub(super) emails: Vec<ScimEmail>,
}

#[derive(Debug, Deserialize)]
pub(super) struct ScimEmail {
    pub(super) value: String,
    #[serde(default)]
    pub(super) primary: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ScimGroupInput {
    #[serde(default)]
    pub(super) external_id: Option<String>,
    pub(super) display_name: String,
    #[serde(default)]
    pub(super) members: Vec<ScimMemberRef>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct ScimMemberRef {
    pub(super) value: String,
}

fn default_true() -> bool {
    true
}

pub(super) fn new_id(prefix: &str) -> Result<String, HttpError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| HttpError::internal("random source failed"))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{prefix}_{hex}"))
}

pub(super) fn user_json(u: &ScimUserRecord) -> Value {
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

pub(super) fn group_json(g: &ScimGroupRecord, member_ids: &[String]) -> Value {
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

pub(super) fn list_response(resources: Vec<Value>, total: i64, start_index: i64) -> Value {
    let items_per_page = resources.len();
    json!({
        "schemas": [SCHEMA_LIST],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": items_per_page,
        "Resources": resources,
    })
}

pub(super) fn pagination(params: &ListParams) -> (i64, i64, i64) {
    let start_index = params.start_index.unwrap_or(1).max(1);
    let limit = params.count.unwrap_or(100).clamp(1, 200);
    (start_index, start_index - 1, limit)
}

pub(super) fn parse_eq_filter(
    filter: Option<&str>,
    expected_attr: &str,
) -> Result<Option<String>, HttpError> {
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

pub(super) fn pick_email(emails: &[ScimEmail]) -> Option<String> {
    emails
        .iter()
        .find(|e| e.primary)
        .or_else(|| emails.first())
        .map(|e| e.value.clone())
}
