//! The tools of the server as an agent reads them: their names, what each
//! is for, and the arguments it takes.

use std::num::{NonZeroU32, NonZeroU64};

use serde::Deserialize;
use serde_json::{Value, json};

/// Rows of `query` when `limit` is not given, and at most.
pub const DEFAULT_ROWS: u32 = 100;
pub const MAX_ROWS: u32 = 1000;
/// Seconds a statement may run when `timeout_secs` is not given, and at most.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const MAX_TIMEOUT_SECS: u64 = 300;

/// What the server says of itself when a client arrives.
pub const INSTRUCTIONS: &str = "pgate gives read-only access to the PostgreSQL databases the \
    user is allowed to reach, under their own identity: every session is theirs in the audit \
    trail. Start with `list_databases`, read tables with `describe_schema` before writing SQL, \
    then `query`. Nothing can be written here. When a tool fails, its text ends with `What to \
    do:`; follow it. Logging in is something only the user can do: ask them to run \
    `! pgate login` rather than trying anything else.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nothing {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescribeSchema {
    pub database: Option<String>,
    pub table: Option<String>,
    pub role: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub sql: String,
    pub database: Option<String>,
    pub role: Option<String>,
    pub limit: Option<NonZeroU32>,
    pub timeout_secs: Option<NonZeroU64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestAccess {
    pub database: String,
    pub role: String,
    pub reason: String,
    pub ttl: String,
}

/// The answer to `tools/list`.
pub fn list() -> Value {
    let database = json!({
        "type": "string",
        "description": "A database name or an alias of the project file, as `list_databases` \
                        gives them. Without it, the default database of the project.",
    });
    let role = json!({
        "type": "string",
        "description": "The PostgreSQL role to connect as, one of the roles `list_databases` \
                        gives for the database. Without it, the role of the project file, \
                        else the role of the user that reads.",
    });
    let reading = json!({ "readOnlyHint": true, "openWorldHint": false });
    let tool = |name: &str, description: &str, properties: Value, required: &[&str]| {
        json!({
            "name": name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": false,
            },
        })
    };
    let mut tools = vec![
        tool(
            "list_databases",
            "The databases open to the user through pgate: for each, the roles they hold, the \
             roles they could ask for with `request_access`, and whether it asks for a stronger \
             login. Also the databases of the project file of this repository, with their \
             aliases and the default one.",
            json!({}),
            &[],
        ),
        tool(
            "describe_schema",
            "The tables and views of a database: columns and their types, primary key, \
             indexes, foreign keys. With `table`, one table or view only. Call it before \
             writing a query.",
            json!({
                "database": database,
                "table": {
                    "type": "string",
                    "description": "One table or view: `name`, or `schema.name`.",
                },
                "role": role,
            }),
            &[],
        ),
        tool(
            "query",
            "Runs one SQL statement in a READ ONLY transaction and returns its rows as JSON. \
             A statement that writes is refused by PostgreSQL. One statement per call.",
            json!({
                "sql": { "type": "string", "description": "One SQL statement." },
                "database": database,
                "role": role,
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_ROWS,
                    "description": format!(
                        "Rows returned at most ({DEFAULT_ROWS} by default); `truncated` says \
                         when there were more."
                    ),
                },
                "timeout_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_TIMEOUT_SECS,
                    "description": format!(
                        "Seconds the statement may run ({DEFAULT_TIMEOUT_SECS} by default)."
                    ),
                },
            }),
            &["sql"],
        ),
        tool(
            "list_requests",
            "The access requests of the user and where each stands: pending, approved, \
             denied, expired.",
            json!({}),
            &[],
        ),
    ];
    for tool in &mut tools {
        tool["annotations"] = reading.clone();
    }
    let mut request = tool(
        "request_access",
        "Asks, in the name of the user, for a role `list_databases` gives as requestable on a \
         database, for a limited time. An approver has to accept it: nothing is open until \
         then. Call it only with the agreement of the user, and with their reason.",
        json!({
            "database": {
                "type": "string",
                "description": "A database name or an alias of the project file.",
            },
            "role": { "type": "string", "description": "The role asked for." },
            "reason": {
                "type": "string",
                "description": "Why; shown to the approvers and kept in the audit trail.",
            },
            "ttl": {
                "type": "string",
                "description": "For how long, from the approval: `30m`, `8h`, `2d`. At most \
                                what `list_databases` gives for the role.",
            },
        }),
        &["database", "role", "reason", "ttl"],
    );
    request["annotations"] = json!({
        "readOnlyHint": false,
        "destructiveHint": false,
        "idempotentHint": false,
        "openWorldHint": false,
    });
    tools.push(request);
    json!({ "tools": tools })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_five_tools_are_declared_with_their_arguments() {
        let listed = list();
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
