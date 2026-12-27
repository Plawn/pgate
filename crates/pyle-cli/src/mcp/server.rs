//! The protocol: JSON-RPC 2.0, one message per line, requests on the
//! standard input and answers on the standard output, where nothing else is
//! ever written.

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

use super::calls::Calls;
use super::tools;
use crate::error::{Result, fail};
use crate::tunnel::ApplicationName;

/// The revisions of the protocol this server speaks, the latest first.
const VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// `pyle mcp`: serves until the client closes the standard input.
pub fn serve(profile: Option<String>) -> Result<()> {
    let mut server = Server::new(profile)?;
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let Some(answer) = server.handle(&line) else {
            continue;
        };
        let written = writeln!(output, "{answer}").and_then(|()| output.flush());
        if written.is_err() {
            // Nobody reads any more.
            break;
        }
    }
    server.calls.close();
    Ok(())
}

struct Server {
    calls: Calls,
    /// What the sessions announce: `pyle-mcp/<client>`.
    application: ApplicationName,
}

impl Server {
    fn new(profile: Option<String>) -> Result<Self> {
        Ok(Self {
            calls: Calls::new(profile)?,
            application: application(None).map_err(fail)?,
        })
    }

    /// The answer to one line, if it calls for one.
    fn handle(&mut self, line: &str) -> Option<Value> {
        if line.trim().is_empty() {
            return None;
        }
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            return Some(error(Value::Null, PARSE_ERROR, "this line is not JSON"));
        };
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            // An answer to something we never asked, or not a request.
            return match message.is_object() && message.get("result").is_some() {
                true => None,
                false => Some(error(
                    message.get("id").cloned().unwrap_or(Value::Null),
                    INVALID_REQUEST,
                    "one request per line, with its `method`",
                )),
            };
        };
        // Without an id it is a notification: nothing is answered.
        let id = message.get("id").filter(|id| !id.is_null())?.clone();
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        let answered = match method {
            "initialize" => Ok(self.initialize(&params)),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(tools::list()),
            "tools/call" => self.call(params),
            _ => Err((METHOD_NOT_FOUND, format!("no method `{method}`"))),
        };
        Some(match answered {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, message)) => error(id, code, &message),
        })
    }

    fn initialize(&mut self, params: &Value) -> Value {
        let client = params["clientInfo"]["name"].as_str();
        if let Ok(application) = application(client) {
            self.application = application;
        }
        let asked = params["protocolVersion"].as_str();
        let version = asked
            .and_then(|asked| VERSIONS.into_iter().find(|ours| *ours == asked))
            .unwrap_or(VERSIONS[0]);
        json!({
            "protocolVersion": version,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "pyle", "version": env!("CARGO_PKG_VERSION") },
            "instructions": tools::INSTRUCTIONS,
        })
    }

    fn call(&mut self, params: Value) -> std::result::Result<Value, (i64, String)> {
        let Some(name) = params["name"].as_str() else {
            return Err((INVALID_PARAMS, "`name`: which tool?".to_owned()));
        };
        let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
        let Some(done) = self.calls.call(name, arguments, &self.application) else {
            return Err((INVALID_PARAMS, format!("no tool `{name}`")));
        };
        // A tool that fails is an answer the agent reads, not an error of
        // the protocol.
        let (text, failed) = match done {
            Ok(document) => (document.to_string(), false),
            Err(told) => (told, true),
        };
        Ok(json!({
            "content": [{ "type": "text", "text": text }],
            "isError": failed,
        }))
    }
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

/// `pyle-mcp/<client>`, the name of the client made of what an application
/// name takes and short enough to be kept whole.
fn application(client: Option<&str>) -> std::result::Result<ApplicationName, String> {
    const PREFIX: &str = "pyle-mcp/";
    const KEPT: usize = 63 - PREFIX.len();
    let client: String = (client.unwrap_or_default().trim().chars())
        .map(|c| if c.is_ascii_graphic() { c } else { '-' })
        .take(KEPT)
        .collect();
    let client = match client.is_empty() {
        true => "unknown",
        false => client.as_str(),
    };
    ApplicationName::new(format!("{PREFIX}{client}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_client_names_the_sessions() {
        let named = |client| application(client).unwrap().to_string();
        assert_eq!(named(Some("claude-code")), "pyle-mcp/claude-code");
        assert_eq!(named(Some("Claude Code é")), "pyle-mcp/Claude-Code--");
        assert_eq!(named(None), "pyle-mcp/unknown");
        assert_eq!(named(Some("  ")), "pyle-mcp/unknown");
        assert_eq!(named(Some(&"x".repeat(200))).len(), 63);
    }

    #[test]
    fn the_protocol_is_answered_line_by_line() {
        let mut server = Server::new(None).unwrap();
        let hello = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":
            {"protocolVersion":"2025-03-26","clientInfo":{"name":"tester"}}}"#;
        let answer = server.handle(&hello.replace('\n', " ")).unwrap();
        assert_eq!(answer["id"], 1);
        assert_eq!(answer["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(answer["result"]["serverInfo"]["name"], "pyle");
        assert_eq!(server.application.to_string(), "pyle-mcp/tester");

        let unknown = r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#;
        let answer = server.handle(unknown).unwrap();
        assert_eq!(answer["result"]["protocolVersion"], VERSIONS[0]);

        let notified = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        assert_eq!(server.handle(notified), None);
        assert_eq!(server.handle("  "), None);
        assert_eq!(
            server.handle(r#"{"jsonrpc":"2.0","id":7,"result":{}}"#),
            None
        );

        let mut code = |line: &str| server.handle(line).unwrap()["error"]["code"].clone();
        assert_eq!(code("{not json"), PARSE_ERROR);
        assert_eq!(code("[]"), INVALID_REQUEST);
        assert_eq!(
            code(r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#),
            METHOD_NOT_FOUND
        );
        let no_tool =
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"drop_everything"}}"#;
        assert_eq!(code(no_tool), INVALID_PARAMS);

        let ping = server
            .handle(r#"{"jsonrpc":"2.0","id":"a","method":"ping"}"#)
            .unwrap();
        assert_eq!(ping, json!({ "jsonrpc": "2.0", "id": "a", "result": {} }));
        let listed = server
            .handle(r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#)
            .unwrap();
        assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 5);
    }
}
