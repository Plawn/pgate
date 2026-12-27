//! `pyle mcp`: the protocol, the tools and what a refusal is told as to an
//! agent, on the stub and on a stand-in for pyled. The stand-in greets and
//! refuses but does not speak SQL: rows are read in tests/e2e/mcp.sh.

mod common;

use serde_json::json;

use common::mcp::Agent;
use common::project::Repository;
use common::tunnel::*;
use common::*;

/// A logged in home, against a pyled stand-in the profile knows of.
fn logged_in(name: &str) -> (Stub, FakePyled, Home) {
    let stub = Stub::start();
    let pyled = FakePyled::start(&stub.ca_pem);
    stub.state().proxy = pyled.advertised();
    stub.state().databases = json!([{
        "name": "demo",
        "roles": ["demo_ro"],
        "requestable": [{ "role": "demo_rw", "max_ttl_secs": 28_800 }],
    }]);
    let home = Home::new(name);
    assert_success(&home.login(&stub, &[]));
    (stub, pyled, home)
}

#[test]
fn a_client_is_greeted_and_given_the_tools() {
    // Nobody is logged in: the server starts all the same.
    let home = Home::new("mcp-hello");
    let mut agent = Agent::spawn(&home, None);
    let hello = agent.request(
        "initialize",
        json!({ "protocolVersion": "2025-03-26", "clientInfo": { "name": "tester" } }),
    );
    let result = &hello["result"];
    assert_eq!(result["protocolVersion"], "2025-03-26");
    assert_eq!(result["serverInfo"]["name"], "pyle");
    assert_eq!(result["capabilities"], json!({ "tools": {} }));
    assert!(
        result["instructions"]
            .as_str()
            .unwrap()
            .contains("pyle login")
    );

    // A notification is not answered: the next line is the answer to ping.
    agent.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    assert_eq!(agent.request("ping", json!({}))["result"], json!({}));

    let listed = agent.request("tools/list", json!({}));
    let tools = listed["result"]["tools"].as_array().unwrap();
    let schemas: serde_json::Map<String, serde_json::Value> = tools
        .iter()
        .map(|tool| {
            (
                tool["name"].as_str().unwrap().to_owned(),
                tool["inputSchema"].clone(),
            )
        })
        .collect();
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/contracts/mcp-tools-v1.json")).unwrap();
    assert_eq!(serde_json::Value::Object(schemas), expected);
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

    assert_eq!(
        agent.request("resources/list", json!({}))["error"]["code"],
        -32601
    );
    let unknown = agent.request("tools/call", json!({ "name": "drop_everything" }));
    assert_eq!(unknown["error"]["code"], -32602);
    agent.send(&json!("not a request"));
    assert_eq!(agent.read()["error"]["code"], -32600);

    // Without a login a tool says what the user has to do.
    let told = agent.refusal("list_databases", json!({}));
    assert!(told.starts_with("not_logged_in: "), "{told}");
    assert!(
        told.contains("Ask the user to run `! pyle login`"),
        "{told}"
    );

    let output = agent.leave();
    assert_success(&output);
    assert_eq!(text(&output.stderr), "");
}

#[test]
fn the_databases_come_with_those_of_the_project() {
    let (stub, _pyled, home) = logged_in("mcp-databases");
    let repository = Repository::new("mcp-databases");
    repository.project(&format!(
        "server = \"{}\"\n\n[databases.main]\ndatabase = \"demo\"\nrole = \"demo_ro\"\n",
        stub.url()
    ));
    let mut agent = Agent::start_in(&home, "tester", Some(&repository.below()));
    let document = agent.document("list_databases", json!({}));
    assert_eq!(document["databases"][0]["name"], "demo");
    assert_eq!(document["databases"][0]["roles"], json!(["demo_ro"]));
    assert_eq!(
        document["databases"][0]["requestable"],
        json!([{ "role": "demo_rw", "max_ttl_secs": 28_800 }])
    );
    assert_eq!(document["project"]["default"], "main");
    assert_eq!(
        document["project"]["databases"],
        json!([{ "alias": "main", "database": "demo", "role": "demo_ro" }])
    );
    assert_success(&agent.leave());

    // Started elsewhere, as a Claude Code plugin starts it, and told where
    // the project is.
    let root = repository.below();
    let args = ["mcp", "--project-dir", root.to_str().unwrap()];
    let mut agent = Agent::start_with(&home, "tester", &args, None);
    let document = agent.document("list_databases", json!({}));
    assert_eq!(document["project"]["default"], "main");
    assert_success(&agent.leave());

    // A directory that is not there is a mistake of the command line.
    let output = home
        .pyle(&["mcp", "--project-dir", "/nonexistent/pyle"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));

    // Outside a project there is none to speak of.
    let mut agent = Agent::start(&home, "tester");
    assert_eq!(
        agent.document("list_databases", json!({}))["project"],
        json!(null)
    );
    let told = agent.refusal("query", json!({ "sql": "select 1" }));
    assert!(told.starts_with("usage: which database?"), "{told}");
    assert!(told.contains("`list_databases`"), "{told}");
    assert_success(&agent.leave());
}

#[test]
fn access_is_asked_for_and_followed() {
    let (stub, _pyled, home) = logged_in("mcp-requests");
    stub.state().store = true;
    let mut agent = Agent::start(&home, "tester");
    assert_eq!(
        agent.document("list_requests", json!({}))["requests"],
        json!([])
    );

    let asked =
        json!({ "database": "demo", "role": "demo_rw", "reason": "incident 42", "ttl": "30m" });
    let document = agent.document("request_access", asked.clone());
    assert_eq!(document["request"]["id"], "req1");
    assert_eq!(document["request"]["status"], "pending");
    assert!(document["next"].as_str().unwrap().contains("approver"));
    let sent = stub.state().requests[0].clone();
    assert_eq!(sent["reason"], "incident 42");
    assert_eq!(sent["ttl_secs"], 1800);
    assert_eq!(
        agent.document("list_requests", json!({}))["requests"][0]["id"],
        "req1"
    );

    // What pyled refuses, and arguments that are not what the tool takes.
    let told = agent.refusal("request_access", asked);
    assert!(told.contains("already have a request waiting"), "{told}");
    let mut forever =
        json!({ "database": "demo", "role": "demo_rw", "reason": "x", "ttl": "soon" });
    let told = agent.refusal("request_access", forever.clone());
    assert!(told.starts_with("usage: `ttl`"), "{told}");
    forever["write"] = json!(true);
    let told = agent.refusal("request_access", forever);
    assert!(
        told.starts_with("usage: the arguments of `request_access`"),
        "{told}"
    );
    assert_success(&agent.leave());
}

#[test]
fn a_query_opens_a_session_named_after_the_client() {
    let (_stub, pyled, home) = logged_in("mcp-session");
    let mut agent = Agent::start(&home, "Claude Code");
    // The stand-in opens the session and then answers nothing SQL: the call
    // fails, after pyled saw who asks.
    let (_, failed) = agent.tool("query", json!({ "sql": "select 1", "database": "demo" }));
    assert!(failed);
    let seen = pyled.seen(1);
    let [Seen::Startup(parameters)] = seen.as_slice() else {
        panic!("one startup is expected");
    };
    let given = |name: &str| {
        let found = parameters.iter().find(|(key, _)| key == name);
        found.map(|(_, value)| value.as_str())
    };
    assert_eq!(given("application_name"), Some("pyle-mcp/Claude-Code"));
    assert_eq!(given("database"), Some("demo"));
    // No role was given: the one that reads.
    assert_eq!(given("user"), Some("demo_ro"));
    assert_success(&agent.leave());
}

#[test]
fn a_refusal_says_what_the_agent_can_do() {
    let (stub, pyled, home) = logged_in("mcp-refusals");
    let mut agent = Agent::start(&home, "tester");
    let rw = json!({ "sql": "select 1", "database": "demo", "role": "demo_rw" });

    pyled.refuse(
        "28000",
        "no rule of the policy lets alice in as demo_rw on demo",
        None,
    );
    let told = agent.refusal("query", rw.clone());
    assert!(told.starts_with("denied: no rule of the policy"), "{told}");
    assert!(told.contains("`demo_rw` (for 8h 00m at most)"), "{told}");
    assert!(told.contains("call `request_access`"), "{told}");
    // The same for the schema, and nothing to ask for when nothing is given.
    let told = agent.refusal(
        "describe_schema",
        json!({ "database": "demo", "role": "demo_rw" }),
    );
    assert!(told.contains("call `request_access`"), "{told}");
    stub.state().databases = json!([{ "name": "demo", "roles": ["demo_ro"] }]);
    let told = agent.refusal("query", rw.clone());
    assert!(told.contains("Do not retry"), "{told}");
    assert!(!told.contains("request_access"), "{told}");

    let hint = "run `pyle login --step-up` and try again";
    pyled.refuse("28000", "demo asks for a stronger login", Some(hint));
    let told = agent.refusal("query", rw.clone());
    assert!(told.starts_with("step_up_required: "), "{told}");
    assert!(told.contains("`! pyle login --step-up demo`"), "{told}");

    pyled.refuse(
        "28000",
        "this identity is locked: ask an administrator",
        None,
    );
    let told = agent.refusal("query", rw.clone());
    assert!(told.starts_with("locked: "), "{told}");
    assert!(told.contains("nothing to try"), "{told}");

    expire_certificate(&home, &stub);
    let told = agent.refusal("query", rw);
    assert!(told.starts_with("certificate_expired: "), "{told}");
    assert!(
        told.contains("Ask the user to run `! pyle login`"),
        "{told}"
    );
    assert_success(&agent.leave());
}
