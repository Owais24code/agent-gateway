# Agent Security Gateway

[![Test](https://github.com/Owais24code/agent-gateway/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/Owais24code/agent-gateway/actions/workflows/test.yml)

A proxy that sits between an AI agent and its tools.

Agents reach tools through MCP servers. The agent decides which tool to call,
and often nothing independent of the agent sees that call. This project puts a
separate process in that path, so tool calls can be seen, and later controlled,
in a place the agent does not own.

**Today it logs tool calls, blocks them, or asks you first.** A policy file says
which tools may be called and which need your approval. Every other call is
refused before it reaches the server. Without a policy, the gateway only
observes.

```mermaid
flowchart LR
    client["Agent (MCP client)"] <-->|stdin / stdout| gateway["Gateway"]
    gateway <-->|stdin / stdout| server["MCP server"]
    gateway -->|file or stderr| log[("Tool call log")]
```

## Run

You need Go 1.27 or newer, on macOS or Linux.

```sh
go build -o bin/gateway ./cmd/gateway
bin/gateway -log gateway.log <server command> [args...]
```

`-log` adds the tool call log to the end of a file, and lets you check later that
the file was not changed. Without it, the log goes to stderr, which is handy for
a quick look but is shared with the server.

Wherever your MCP client starts a server, put the gateway in front of the
command. The client and the server need no other change.

```json
{
  "command": "/path/to/bin/gateway",
  "args": ["-log", "/path/to/gateway.log", "python", "-m", "my_server"]
}
```

## Policy

```json
{"allow": ["search_notes"], "ask": ["write_note"]}
```

```sh
bin/gateway -policy policy.json -log gateway.log <server command> [args...]
```

- `allow` tools run right away.
- `ask` tools run only if you approve the call. This list is optional.
- Everything else is blocked. Names must match exactly.

The file is read once, at startup, and a missing or unclear file stops the
gateway from starting.

A refused call never reaches the server. The agent gets an error saying that the
tool is not allowed, so it can try something else or tell the user. The log
shows each decision:

```json
{"time":"2026-01-01T10:00:00.000000Z","event":"tools/call","tool":"search_notes","decision":"allow"}
{"time":"2026-01-01T10:00:01.000000Z","event":"tools/call","tool":"delete_note","decision":"deny"}
```

### Argument rules

A refund of 5 and a refund of 5,000 are not the same risk. A rule looks at one
argument and makes the tool's default stricter:

```json
{
  "allow": ["search_notes", "refund", "delete_file"],
  "ask": ["write_note"],
  "rules": [
    {"tool": "refund", "argument": "amount", "op": ">", "value": 50, "action": "ask"},
    {"tool": "delete_file", "argument": "path", "op": "outside", "value": "/home/user/notes", "action": "deny"}
  ]
}
```

Here a refund of up to 50 runs right away and a larger one needs your approval.
Files can only be deleted inside the notes directory.

| Operator | Matches when the argument |
|---|---|
| `>` `>=` `<` `<=` | is a number that compares this way |
| `contains` `equals` | is text that contains or equals the value, in the same case |
| `outside` | is a path that is not below this directory |

- **Rules only make things stricter.** `action` is `ask` or `deny`, and the
  strictest matching rule wins. A rule with `allow` has no effect, and causes a
  warning at startup. The tool itself must be in `allow` or `ask`.
- **When in doubt, a rule matches.** That covers a missing argument and one of
  the wrong type, so sending `"5000"` as text does not get around a limit.
- **Paths are followed to where they lead**, through `..` and symlinks. They must
  be absolute, because only the server knows what a relative path starts from.
  The directory itself counts as outside.
- **A rule sees only top-level arguments**, not values nested inside them.
- **The log names the rule, not the values:** its tool, argument and operator.

```json
{"time":"2026-01-01T10:00:00.000000Z","event":"tools/call","tool":"refund","decision":"ask","rules":[{"tool":"refund","argument":"amount","op":">"}]}
```

### Approval

For an `ask` tool, or a call stopped by an `ask` rule, the gateway opens a macOS
dialog with the tool and all its arguments. If a rule stopped the call, its
argument and value come first. **Deny** is the default button. Elsewhere than macOS there is no
dialog yet, so these calls are refused.

- **No answer means no.** A call is refused after 25 seconds. Set
  `-ask-timeout` to change that, but keep it shorter than your MCP client's own
  timeout. Otherwise you could approve a call that the agent has given up on.
- **You see everything or nothing runs.** Hidden characters are spelled out, and
  a call that is too long for the dialog is refused, not shortened.
- **Other messages keep flowing** while a dialog is open. Dialogs appear one at a
  time, and close if the client cancels the call or disconnects.

The log gets one line when you are asked and one with the outcome:

```json
{"time":"2026-01-01T10:00:00.000000Z","event":"tools/call","tool":"write_note","decision":"ask"}
{"time":"2026-01-01T10:00:04.000000Z","event":"tools/call","tool":"write_note","decision":"allow","reason":"approved"}
```

## Checking the log

Each entry in a log file includes a hash of itself and of the entry before it.
Changing, removing, adding or reordering entries breaks that chain.

```sh
bin/gateway -verify gateway.log
```

```text
gateway.log: 42 entries, chain unbroken
head: 5f0c...
```

If something was changed, the command names the first line that does not fit and
exits with status 1.

**Save the head somewhere the agent and its servers cannot reach**, such as a
password manager or another computer. The chain alone cannot show that entries
were cut from the end, or that someone rewrote the whole file with new hashes.
Checking against a saved head shows both, for everything up to that head:

```sh
bin/gateway -verify gateway.log -head <saved head>
```

The gateway also checks the file when it starts and before each new entry. If the
chain is broken, or the file was cut, moved or deleted, it stops instead of
adding to it. To start a new log, move the old one away while no gateway is
using it. Several gateways can share one file.

## Try it

This uses the notes server from
[agent-lab](https://github.com/Owais24code/agent-lab), cloned next to this
repo. `sleep` keeps the connection open while the server answers.

```sh
(cat <<'EOF'; sleep 3) | bin/gateway -log gateway.log uv run --directory ../agent-lab python -m agent_lab.notes_server
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"shell","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_notes","arguments":{"query":"agent"}}}
EOF
cat gateway.log
bin/gateway -verify gateway.log
```

The replies appear as usual, and the log has one line for the call. Other
examples here leave out the two hashes:

```json
{"time":"2026-01-01T10:00:00.000000Z","event":"tools/call","tool":"search_notes","prev":"0000...","hash":"5f0c..."}
```

## Behavior

- **Forwarded messages are never rewritten, with one exception.** With a policy
  set, a `tools/list` result is filtered, so the agent only sees tools it may
  call or ask about. The entries that stay, and everything around them, keep
  their original bytes. All other lines are only read, then forwarded as they
  are. The gateway does not depend on an MCP protocol version.
- **A tool list that cannot be read clearly is withheld.** The client gets an
  error instead, and the log shows a refused `tools/list`.
- **Arguments are not logged**, because they can contain secrets.
- **Lines that could hide a call are not trusted.** If another JSON parser could
  read a line differently, it is logged as `unparsed_message`. With a policy it
  is also refused, as are batches.
- **A call that cannot be logged is not forwarded.** The gateway stops instead,
  and it does not start the server if the log file cannot be opened.
- **The server's stderr never reaches the log file.** A new log file is readable
  only by your user.
- **Shutdown follows either side.** If the server exits, so does the gateway,
  with the same status. If the client disconnects, the server gets five seconds
  to finish before it is stopped.

## Limits

- Rules see argument values, not intent. A determined agent can split one big
  action into many small ones that each stay under a limit. Rate limits are not
  built yet.
- A path is checked before the call runs. Something that swaps a file for a
  symlink in between can still lead the server elsewhere, and hard links are not
  noticed.
- A policy covers tool calls only, not other MCP features such as resources and
  prompts.
- Approval is only as good as the reading. The dialog shows what the agent asked
  for, not what the server will really do with it.
- An agent that can control your screen or keyboard could click Allow itself.
- Hiding blocked tools only keeps them out of the agent's way. A dishonest
  server can still reveal their names, for example in another tool's
  description, or by answering request `1` with the id `"1"`, which some clients
  accept and the gateway does not match. Calling such a tool is still refused.
- It only sees traffic sent through it. An agent that can start the server
  itself can go around it.
- The log shows changes but does not prevent them. The server runs as your user,
  so a dishonest one could edit or delete the file, or rewrite it with a valid
  chain. Only a head saved elsewhere reveals a full rewrite.
- Without `-log` there is no chain, and the server can write fake entries to the
  stderr it shares with the log.
- It supports MCP over stdio only, with one server per gateway.

## Roadmap

Policy, argument rules, approval and the audit chain are in place. Possible next
steps are rate limits, and approval on systems other than macOS.

## Test

```sh
go test ./...
```

GitHub runs the tests on macOS and Linux for every push.

## License

[MIT](LICENSE)
