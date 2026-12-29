# Agent Security Gateway

A proxy that sits between an AI agent and its tools.

Agents reach tools through MCP servers. The agent decides which tool to call,
and often nothing independent of the agent sees that call. This project puts a
separate process in that path, so tool calls can be seen, and later controlled,
in a place the agent does not own.

**Today it only observes.** It forwards every message unchanged and logs each
tool call. It does not block anything yet.

```mermaid
flowchart LR
    client["Agent (MCP client)"] <-->|stdin / stdout| gateway["Gateway"]
    gateway <-->|stdin / stdout| server["MCP server"]
    gateway -->|stderr| log[("Tool call log")]
```

## Run

You need Go 1.27 or newer, on macOS or Linux.

```sh
go build -o bin/gateway ./cmd/gateway
bin/gateway <server command> [args...]
```

Wherever your MCP client starts a server, put the gateway in front of the
command. The client and the server need no other change.

```json
{
  "command": "/path/to/bin/gateway",
  "args": ["python", "-m", "my_server"]
}
```

## Try it

This uses the notes server from
[agent-lab](https://github.com/Owais24code/agent-lab), cloned next to this
repo. `sleep` keeps the connection open while the server answers.

```sh
(cat <<'EOF'; sleep 3) | bin/gateway uv run --directory ../agent-lab python -m agent_lab.notes_server 2>gateway.log
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"shell","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_notes","arguments":{"query":"agent"}}}
EOF
cat gateway.log
```

The replies appear as usual, and the log has one line for the call:

```json
{"time":"2026-01-01T10:00:00.000000Z","event":"tools/call","tool":"search_notes"}
```

## Behavior

- **Messages are never rewritten.** The gateway reads each line only to find
  the method and tool name, then forwards the original bytes. It does not
  depend on an MCP protocol version.
- **Arguments are not logged**, because they can contain secrets.
- **Unreadable lines are forwarded and marked** as `unparsed_message`, since the
  server might still understand them.
- **A call that cannot be logged is not forwarded.** The gateway stops instead.
- **Shutdown follows either side.** If the server exits, so does the gateway,
  with the same status. If the client disconnects, the server gets five seconds
  to finish before it is stopped.

## Limits

- It does not block, approve or limit any tool call.
- It only sees traffic sent through it. An agent that can start the server
  itself can go around it.
- The server's own stderr goes to the same place as the log, so a dishonest
  server could write fake entries. The log is not tamper-proof.
- It supports MCP over stdio only, with one server per gateway.

## Roadmap

1. Policy: decide which tools may be called.
2. Approval: ask a person before risky calls.
3. Audit: a log that shows if it was changed.

## Test

```sh
go test ./...
```
