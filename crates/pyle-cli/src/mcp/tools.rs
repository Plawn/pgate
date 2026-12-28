//! The tools of the server as an agent reads them: their names, what each
//! is for, and the arguments it takes.

use std::num::{NonZeroU32, NonZeroU64};

use pyle_common::{DatabaseName, RoleName};
use serde::{Deserialize, Serialize};

/// Rows of `query` when `limit` is not given, and at most.
pub const DEFAULT_ROWS: u32 = 100;
pub const MAX_ROWS: u32 = 1000;
/// Seconds a statement may run when `timeout_secs` is not given, and at most.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const MAX_TIMEOUT_SECS: u64 = 300;

/// What the server says of itself when a client arrives.
pub const INSTRUCTIONS: &str = "pyle gives read-only access to the PostgreSQL databases the \
    user is allowed to reach, under their own identity: every session is theirs in the audit \
    trail. Start with `list_databases`, read tables with `describe_schema` before writing SQL, \
    then `query`. Nothing can be written here. When a tool fails, its text ends with `What to \
    do:`; follow it. Logging in is something only the user can do: ask them to run \
    `! pyle login` rather than trying anything else.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nothing {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescribeSchema {
    pub database: Option<DatabaseName>,
    pub table: Option<String>,
    pub role: Option<RoleName>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub sql: String,
    pub database: Option<DatabaseName>,
    pub role: Option<RoleName>,
    pub limit: Option<NonZeroU32>,
    pub timeout_secs: Option<NonZeroU64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestAccess {
    pub database: DatabaseName,
    pub role: RoleName,
    pub reason: pyle_common::Reason,
    pub ttl: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tool {
    ListDatabases,
    DescribeSchema,
    Query,
    ListRequests,
    RequestAccess,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Property {
    String {
        description: &'static str,
    },
    Integer {
        description: String,
        minimum: u64,
        maximum: u64,
    },
}

#[derive(Serialize)]
#[serde(untagged)]
enum Properties {
    Empty {},
    Describe {
        database: Property,
        table: Property,
        role: Property,
    },
    Query {
        sql: Property,
        database: Property,
        role: Property,
        limit: Property,
        timeout_secs: Property,
    },
    Request {
        database: Property,
        role: Property,
        reason: Property,
        ttl: Property,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Schema {
    r#type: &'static str,
    properties: Properties,
    required: &'static [&'static str],
    additional_properties: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Annotations {
    read_only_hint: bool,
    open_world_hint: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    destructive_hint: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idempotent_hint: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Definition {
    name: &'static str,
    description: &'static str,
    input_schema: Schema,
    annotations: Annotations,
}

impl Tool {
    pub fn name(self) -> &'static str {
        match self {
            Self::ListDatabases => "list_databases",
            Self::DescribeSchema => "describe_schema",
            Self::Query => "query",
            Self::ListRequests => "list_requests",
            Self::RequestAccess => "request_access",
        }
    }

    fn definition(self) -> Definition {
        let text = |description| Property::String { description };
        let database = text(
            "A database name or an alias of the project file, as `list_databases` gives them. Without it, the default database of the project.",
        );
        let role = text(
            "The PostgreSQL role to connect as, one of the roles `list_databases` gives for the database. Without it, the role of the project file, else the role of the user that reads.",
        );
        let (description, properties, required): (_, _, &'static [&'static str]) = match self {
            Self::ListDatabases => (
                "The databases open to the user through pyle: for each, the roles they hold, the \
             roles they could ask for with `request_access`, and whether it asks for a stronger \
             login. Also the databases of the project file of this repository, with their \
             aliases and the default one.",
                Properties::Empty {},
                &[],
            ),
            Self::DescribeSchema => (
                "The tables and views of a database: columns and their types, primary key, \
             indexes, foreign keys. With `table`, one table or view only. Call it before \
             writing a query.",
                Properties::Describe {
                    database,
                    role,
                    table: text("One table or view: `name`, or `schema.name`."),
                },
                &[],
            ),
            Self::Query => (
                "Runs one SQL statement in a READ ONLY transaction and returns its rows as JSON. \
             A statement that writes is refused by PostgreSQL. One statement per call.",
                Properties::Query {
                    database,
                    limit: Property::Integer {
                        description: format!(
                            "Rows returned at most ({DEFAULT_ROWS} by default); `truncated` says when there were more."
                        ),
                        minimum: 1,
                        maximum: MAX_ROWS.into(),
                    },
                    role,
                    sql: text("One SQL statement."),
                    timeout_secs: Property::Integer {
                        description: format!(
                            "Seconds the statement may run ({DEFAULT_TIMEOUT_SECS} by default)."
                        ),
                        minimum: 1,
                        maximum: MAX_TIMEOUT_SECS,
                    },
                },
                &["sql"],
            ),
            Self::ListRequests => (
                "The access requests of the user and where each stands: pending, approved, \
             denied, expired.",
                Properties::Empty {},
                &[],
            ),
            Self::RequestAccess => (
                "Asks, in the name of the user, for a role `list_databases` gives as requestable on a \
         database, for a limited time. An approver has to accept it: nothing is open until \
         then. Call it only with the agreement of the user, and with their reason.",
                Properties::Request {
                    database: text("A database name or an alias of the project file."),
                    reason: text("Why; shown to the approvers and kept in the audit trail."),
                    role: text("The role asked for."),
                    ttl: text(
                        "For how long, from the approval: `30m`, `8h`, `2d`. At most what `list_databases` gives for the role.",
                    ),
                },
                &["database", "role", "reason", "ttl"],
            ),
        };
        let writes = matches!(self, Self::RequestAccess);
        Definition {
            name: self.name(),
            description,
            input_schema: Schema {
                r#type: "object",
                properties,
                required,
                additional_properties: false,
            },
            annotations: Annotations {
                read_only_hint: !writes,
                open_world_hint: false,
                destructive_hint: writes.then_some(false),
                idempotent_hint: writes.then_some(false),
            },
        }
    }
}

#[derive(Serialize)]
pub struct Listed {
    tools: Vec<Definition>,
}

pub fn list() -> Listed {
    use Tool::*;
    Listed {
        tools: [
            ListDatabases,
            DescribeSchema,
            Query,
            ListRequests,
            RequestAccess,
        ]
        .into_iter()
        .map(Tool::definition)
        .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_five_tools_are_declared_with_their_arguments() {
        let listed = serde_json::to_value(list()).unwrap();
        let tools = listed["tools"].as_array().unwrap();
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert_eq!(
            names,
            [
                "list_databases",
                "describe_schema",
                "query",
                "list_requests",
                "request_access"
            ]
        );
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
            let writes = tool["name"] == "request_access";
            assert_eq!(tool["annotations"]["readOnlyHint"], !writes, "{tool}");
        }
        assert_eq!(tools[2]["inputSchema"]["required"], json!(["sql"]));
    }

    #[test]
    fn arguments_nobody_declared_are_refused() {
        let query = json!({ "sql": "select 1", "write": true });
        assert!(serde_json::from_value::<Query>(query).is_err());
        let zero = json!({ "sql": "select 1", "limit": 0 });
        assert!(serde_json::from_value::<Query>(zero).is_err());
        assert!(serde_json::from_value::<Nothing>(json!({})).is_ok());
    }
}
