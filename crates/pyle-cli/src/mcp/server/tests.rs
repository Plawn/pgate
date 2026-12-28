use super::*;
use serde_json::json;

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

#[test]
fn rejects_malformed_ids_duplicate_fields_and_non_object_arguments() {
    let mut server = Server::new(None).unwrap();
    for line in [
        r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":false,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}"#,
    ] {
        let reply = server.handle(line).unwrap();
        assert_eq!(reply["error"]["code"], INVALID_REQUEST);
        assert!(reply.get("result").is_none());
    }
    let invalid = server.handle(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":[]}}"#).unwrap();
    assert_eq!(invalid["error"]["code"], INVALID_PARAMS);
    let duplicate = server.handle(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"first","sql":"second"}}}"#).unwrap();
    assert_eq!(duplicate["result"]["isError"], true);
    assert!(
        duplicate["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("duplicate field")
    );
}
