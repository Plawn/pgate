//! The protocol: JSON-RPC 2.0, one message per line, requests on the
//! standard input and answers on the standard output, where nothing else is
//! ever written.

use std::io::{self, BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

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
        let Some(answer) = server.reply(&line) else {
            continue;
        };
        let written = serde_json::to_writer(&mut output, &answer)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(output))
            .and_then(|()| output.flush());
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

    #[cfg(test)]
    fn handle(&mut self, line: &str) -> Option<serde_json::Value> {
        self.reply(line)
            .map(|answer| serde_json::to_value(answer).unwrap())
    }

    fn reply(&mut self, line: &str) -> Option<Reply> {
        if line.trim().is_empty() {
            return None;
        }
        let message = match serde_json::from_str::<Message>(line) {
            Ok(msg) if line.trim_start().starts_with('{') => msg,
            Err(e) if !e.is_data() => {
                return Some(error(None, PARSE_ERROR, "this line is not JSON"));
            }
            _ => return Some(error(None, INVALID_REQUEST, "expected a JSON-RPC request")),
        };
        let Some(method) = message.method else {
            if message.result.is_some() || message.error.is_some() {
                return None;
            }
            return Some(error(
                message.id,
                INVALID_REQUEST,
                "one request per line, with its `method`",
            ));
        };
        if message.jsonrpc.as_deref() != Some("2.0") {
            return Some(error(message.id, INVALID_REQUEST, "expected JSON-RPC 2.0"));
        }
        let id = message.id?;
        let params = message.params.map_or("{}", RawValue::get);
        let answered = match method.as_str() {
            "initialize" => self.initialize(params),
            "ping" => Ok(Answer::Pong {}),
            "tools/list" => Ok(Answer::Tools(tools::list())),
            "tools/call" => self.call(params),
            _ => Err((METHOD_NOT_FOUND, format!("no method `{method}`"))),
        };
        Some(match answered {
            Ok(result) => Reply {
                jsonrpc: "2.0",
                body: Body::Success { id, result },
            },
            Err((code, message)) => error(Some(id), code, &message),
        })
    }

    fn initialize(&mut self, params: &str) -> RpcResult {
        let init: Initialize = parse_params(params)?;
        let client = init
            .client_info
            .as_ref()
            .and_then(|info| info.name.as_deref());
        if let Ok(application) = application(client) {
            self.application = application;
        }
        let version = VERSIONS
            .into_iter()
            .find(|v| Some(*v) == init.protocol_version.as_deref())
            .unwrap_or(VERSIONS[0]);
        Ok(Answer::Initialized {
            protocol_version: version,
            capabilities: Capabilities { tools: Empty {} },
            server_info: ServerInfo {
                name: "pyle",
                version: env!("CARGO_PKG_VERSION"),
            },
            instructions: tools::INSTRUCTIONS,
        })
    }

    fn call(&mut self, params: &str) -> RpcResult {
        let call: Call = parse_params(params)?;
        let args = call.arguments.map_or("{}", RawValue::get);
        if !args.starts_with('{') {
            return Err((INVALID_PARAMS, "expected an arguments object".into()));
        }
        let done = self.calls.call(call.name, args, &self.application);
        let (text, is_error) = match done {
            Ok(document) => (document, false),
            Err(told) => (told, true),
        };
        Ok(Answer::Called {
            content: [Content::Text { text }],
            is_error,
        })
    }
}

type RpcResult = std::result::Result<Answer, (i64, String)>;

fn parse_params<'a, T: Deserialize<'a>>(params: &'a str) -> std::result::Result<T, (i64, String)> {
    if !params.starts_with('{') {
        return Err((INVALID_PARAMS, "expected a params object".into()));
    }
    serde_json::from_str(params).map_err(|e| (INVALID_PARAMS, e.to_string()))
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Id {
    Number(serde_json::Number),
    Text(String),
}

// Borrow the method-specific JSON until dispatch. This keeps duplicate keys
// visible to the deserializer for the selected method and tool.
#[derive(Deserialize)]
struct Message<'a> {
    jsonrpc: Option<String>,
    id: Option<Id>,
    method: Option<String>,
    #[serde(borrow)]
    params: Option<&'a RawValue>,
    result: Option<serde::de::IgnoredAny>,
    error: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Call<'a> {
    name: tools::Tool,
    #[serde(borrow)]
    arguments: Option<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Initialize {
    client_info: Option<ClientInfo>,
    protocol_version: Option<String>,
}

#[derive(Deserialize)]
struct ClientInfo {
    name: Option<String>,
}

#[derive(Serialize)]
struct Reply {
    jsonrpc: &'static str,
    #[serde(flatten)]
    body: Body,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Body {
    Success { id: Id, result: Answer },
    Failure { id: Option<Id>, error: RpcError },
}

#[derive(Serialize)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
enum Answer {
    Pong {},
    Tools(tools::Listed),
    Initialized {
        protocol_version: &'static str,
        capabilities: Capabilities,
        server_info: ServerInfo,
        instructions: &'static str,
    },
    Called {
        content: [Content; 1],
        is_error: bool,
    },
}

#[derive(Serialize)]
struct Capabilities {
    tools: Empty,
}
#[derive(Serialize)]
struct Empty {}
#[derive(Serialize)]
struct ServerInfo {
    name: &'static str,
    version: &'static str,
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Content {
    Text { text: String },
}

fn error(id: Option<Id>, code: i64, message: &str) -> Reply {
    Reply {
        jsonrpc: "2.0",
        body: Body::Failure {
            id,
            error: RpcError {
                code,
                message: message.to_owned(),
            },
        },
    }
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
mod tests;
