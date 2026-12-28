//! SCIM responses deliberately expose only public resource attributes.
use super::*;
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct List<T> {
    schemas: [&'static str; 1],
    total_results: i64,
    start_index: i64,
    items_per_page: usize,
    #[serde(rename = "Resources")]
    resources: Vec<T>,
}

pub(super) fn list_response<T>(resources: Vec<T>, total_results: i64, start_index: i64) -> List<T> {
    List {
        schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        total_results,
        start_index,
        items_per_page: resources.len(),
        resources,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Meta {
    resource_type: &'static str,
    location: String,
}

#[derive(Serialize)]
struct Email {
    value: String,
    primary: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct User {
    schemas: [&'static str; 1],
    id: String,
    external_id: Option<String>,
    user_name: String,
    active: bool,
    emails: Vec<Email>,
    meta: Meta,
}

impl From<ScimUserRecord> for User {
    fn from(u: ScimUserRecord) -> Self {
        Self {
            schemas: [SCHEMA_USER],
            meta: Meta {
                resource_type: "User",
                location: format!("/scim/v2/Users/{}", u.id),
            },
            id: u.id,
            external_id: u.external_id,
            user_name: u.username,
            active: u.active,
            emails: u
                .email
                .into_iter()
                .map(|value| Email {
                    value,
                    primary: true,
                })
                .collect(),
        }
    }
}

#[derive(Serialize)]
struct Member {
    value: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Group {
    schemas: [&'static str; 1],
    id: String,
    external_id: Option<String>,
    display_name: String,
    members: Vec<Member>,
    meta: Meta,
}

impl From<ScimGroupRecord> for Group {
    fn from(g: ScimGroupRecord) -> Self {
        Self {
            schemas: [SCHEMA_GROUP],
            meta: Meta {
                resource_type: "Group",
                location: format!("/scim/v2/Groups/{}", g.id),
            },
            id: g.id,
            external_id: g.external_id,
            display_name: g.display_name,
            members: g
                .members
                .into_iter()
                .map(|value| Member { value })
                .collect(),
        }
    }
}

#[derive(Serialize)]
pub(super) struct Schema {
    id: &'static str,
    name: &'static str,
}

pub(super) fn schemas() -> List<Schema> {
    let resources = vec![
        Schema {
            id: SCHEMA_USER,
            name: "User",
        },
        Schema {
            id: SCHEMA_GROUP,
            name: "Group",
        },
        Schema {
            id: SCHEMA_PATCH,
            name: "PatchOp",
        },
    ];
    list_response(resources, 3, 1)
}

#[derive(Serialize)]
pub(super) struct ResourceType {
    id: &'static str,
    name: &'static str,
    endpoint: &'static str,
    schema: &'static str,
}

pub(super) fn resource_types() -> List<ResourceType> {
    let resources = vec![
        ResourceType {
            id: "User",
            name: "User",
            endpoint: "/Users",
            schema: SCHEMA_USER,
        },
        ResourceType {
            id: "Group",
            name: "Group",
            endpoint: "/Groups",
            schema: SCHEMA_GROUP,
        },
    ];
    list_response(resources, 2, 1)
}

#[derive(Serialize)]
struct Feature {
    supported: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Bulk {
    supported: bool,
    max_operations: u32,
    max_payload_size: u32,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Filter {
    supported: bool,
    max_results: u32,
}
#[derive(Serialize)]
struct AuthenticationScheme {
    r#type: &'static str,
    name: &'static str,
    description: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ServiceProvider {
    schemas: [&'static str; 1],
    patch: Feature,
    bulk: Bulk,
    filter: Filter,
    change_password: Feature,
    sort: Feature,
    etag: Feature,
    authentication_schemes: [AuthenticationScheme; 1],
}

pub(super) const MAX_RESULTS: u32 = 200;

pub(super) const SERVICE_PROVIDER: ServiceProvider = ServiceProvider {
    schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
    patch: Feature { supported: true },
    bulk: Bulk {
        supported: false,
        max_operations: 0,
        max_payload_size: 0,
    },
    filter: Filter {
        supported: true,
        max_results: MAX_RESULTS,
    },
    change_password: Feature { supported: false },
    sort: Feature { supported: false },
    etag: Feature { supported: false },
    authentication_schemes: [AuthenticationScheme {
        r#type: "oauthbearertoken",
        name: "OAuth Bearer Token",
        description: "Bearer token configured under pyle.scim.bearer_token",
    }],
};

#[cfg(test)]
#[test]
fn user_list_exposes_scim_fields_only() {
    let user = User::from(ScimUserRecord {
        id: "42".into(),
        external_id: Some("ext".into()),
        sub: "private".into(),
        username: "alice".into(),
        active: true,
        email: Some("alice@example.org".into()),
    });
    let list = serde_json::to_value(list_response(vec![user], 8, 2)).unwrap();
    assert_eq!(list["itemsPerPage"], 1);
    assert_eq!(list["totalResults"], 8);
    assert_eq!(list["startIndex"], 2);
    let resource = &list["Resources"][0];
    assert_eq!(resource["userName"], "alice");
    assert_eq!(resource["externalId"], "ext");
    assert_eq!(resource["meta"]["resourceType"], "User");
    assert_eq!(resource["meta"]["location"], "/scim/v2/Users/42");
    assert_eq!(resource["emails"][0]["primary"], true);
    assert!(resource.get("sub").is_none());
}
