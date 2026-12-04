//! A client of `pgate mcp`: writes requests on its standard input and reads
//! the answers on its standard output, one JSON document per line.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Output, Stdio};

use super::*;

pub struct Agent {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    next: u64,
}

impl Agent {
    /// Starts the server and says hello as the client `name`.
    pub fn start(home: &Home, name: &str) -> Self {
        Self::start_in(home, name, None)
    }

    pub fn start_in(home: &Home, name: &str, directory: Option<&Path>) -> Self {
        Self::start_with(home, name, &["mcp"], directory)
    }

    /// Started as `pgate <args>`, in `directory` when there is one.
    pub fn start_with(home: &Home, name: &str, args: &[&str], directory: Option<&Path>) -> Self {
        let mut agent = Self::spawn_with(home, args, directory);
        let hello = agent.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": name, "version": "1" },
            }),
        );
        assert_eq!(hello["result"]["protocolVersion"], "2025-06-18", "{hello}");
        agent.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        agent
    }

    /// The server alone: nothing said yet.
    pub fn spawn(home: &Home, directory: Option<&Path>) -> Self {
        Self::spawn_with(home, &["mcp"], directory)
    }

    fn spawn_with(home: &Home, args: &[&str], directory: Option<&Path>) -> Self {
        let mut command = home.pgate(args);
        command.stdin(Stdio::piped());
        if let Some(directory) = directory {
            command.current_dir(directory);
        }
        let mut child = command.spawn().unwrap();
        Self {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            next: 1,
        }
    }

    pub fn send(&mut self, message: &Value) {
        let input = self.input.as_mut().unwrap();
        writeln!(input, "{message}").unwrap();
        input.flush().unwrap();
    }

    /// The next line of the standard output: always a JSON-RPC message.
    pub fn read(&mut self) -> Value {
        let mut line = String::new();
        let read = self.output.read_line(&mut line).unwrap();
        assert!(read > 0, "pgate mcp ended without an answer");
        let message: Value = serde_json::from_str(&line)
            .unwrap_or_else(|_| panic!("not a protocol line on stdout: {line}"));
        assert_eq!(message["jsonrpc"], "2.0", "{line}");
        message
    }

    /// One request, and its answer.
    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        let answer = self.read();
        assert_eq!(answer["id"], id, "{answer}");
        answer
    }

    /// Calls a tool: its text, and whether it failed.
    pub fn tool(&mut self, name: &str, arguments: Value) -> (String, bool) {
        let params = json!({ "name": name, "arguments": arguments });
        let answer = self.request("tools/call", params);
        let result = &answer["result"];
        let [content] = result["content"].as_array().unwrap().as_slice() else {
            panic!("one text is expected: {answer}");
        };
        assert_eq!(content["type"], "text", "{answer}");
        let failed = result["isError"].as_bool().unwrap();
        (content["text"].as_str().unwrap().to_owned(), failed)
    }

    /// A tool that succeeds: its document.
    pub fn document(&mut self, name: &str, arguments: Value) -> Value {
        let (text, failed) = self.tool(name, arguments);
        assert!(!failed, "{name} failed: {text}");
        serde_json::from_str(&text).unwrap()
    }

    /// A tool that fails: what the agent is told.
    pub fn refusal(&mut self, name: &str, arguments: Value) -> String {
        let (text, failed) = self.tool(name, arguments);
        assert!(failed, "{name} did not fail: {text}");
        text
    }

    /// Closes the standard input, as a client that leaves, and waits.
    pub fn leave(mut self) -> Output {
        drop(self.input.take());
        let mut rest = String::new();
        std::io::Read::read_to_string(&mut self.output, &mut rest).unwrap();
        assert_eq!(rest, "", "nothing is written once the client left");
        self.child.wait_with_output().unwrap()
    }
}
