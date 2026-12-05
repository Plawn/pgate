#!/usr/bin/env python3
"""`mcp.py <client name> <command…>`: a coding agent in front of `pgate mcp`
(docs/usage/mcp.md), for mcp.sh. It says hello under the client name, lists the
tools, then makes the calls read on its standard input, one per line as
`<label> <tool> <arguments in JSON>`, and prints one document: `hello`,
`tools`, and for each label `error`, `text` and, when the text of the tool
is a JSON document, `d`."""
import json
import subprocess
import sys


def main():
    name, command = sys.argv[1], sys.argv[2:]
    server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    sent = 0

    def send(message):
        server.stdin.write(json.dumps(message) + "\n")
        server.stdin.flush()

    def request(method, params):
        nonlocal sent
        sent += 1
        send({"jsonrpc": "2.0", "id": sent, "method": method, "params": params})
        line = server.stdout.readline()
        if not line:
            sys.exit(f"pgate mcp left before answering {method}")
        answer = json.loads(line)
        if answer.get("id") != sent or "result" not in answer:
            sys.exit(f"{method}: {line.strip()}")
        return answer["result"]

    hello = request(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": name, "version": "1"},
        },
    )
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    seen = {"hello": hello, "tools": [tool["name"] for tool in request("tools/list", {})["tools"]]}
    for line in sys.stdin:
        if not line.strip():
            continue
        label, tool, arguments = line.strip().split(" ", 2)
        result = request("tools/call", {"name": tool, "arguments": json.loads(arguments)})
        text = "\n".join(part["text"] for part in result["content"])
        try:
            document = json.loads(text)
        except ValueError:
            document = None
        seen[label] = {"error": result["isError"], "text": text, "d": document}
    # The agent leaves: the server closes its sessions and ends.
    server.stdin.close()
    seen["exit"] = server.wait(timeout=30)
    json.dump(seen, sys.stdout)


main()
