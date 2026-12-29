// Package gate checks each client line against the policy and logs the result.
package gate

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"

	"github.com/Owais24code/agent-gateway/internal/audit"
	"github.com/Owais24code/agent-gateway/internal/mcp"
	"github.com/Owais24code/agent-gateway/internal/policy"
)

// Verdict says what to do with one client line.
type Verdict struct {
	Forward bool
	Reply   []byte // if set, a whole line to send back to the client
}

type Gate struct {
	log    *audit.Log
	policy *policy.Policy
}

// New returns a gate that enforces rules. With nil rules it only logs.
func New(log *audit.Log, rules *policy.Policy) *Gate {
	return &Gate{log: log, policy: rules}
}

// Check decides on one line and logs the decision before it takes effect. If
// it returns an error, the line must not be forwarded.
func (g *Gate) Check(line []byte) (Verdict, error) {
	message, err := mcp.Read(line)
	if err != nil {
		// The server's parser may be more forgiving than ours, so a line we
		// cannot read might still be a call.
		return g.refuseUnlessObserving("unparsed_message", "The gateway could not read this message.")
	}
	if g.policy == nil {
		for _, call := range message.Calls {
			if err := g.log.Write(audit.Entry{Event: "tools/call", Tool: &call.Tool}); err != nil {
				return Verdict{}, err
			}
		}
		return Verdict{Forward: true}, nil
	}
	if message.Batch {
		// Letting only part of a batch through would mean rewriting it, and
		// current MCP revisions no longer use batches.
		return g.refuseUnlessObserving("batch_message", "The gateway does not accept batches.")
	}
	if len(message.Calls) == 0 {
		return Verdict{Forward: true}, nil
	}

	call := message.Calls[0]
	entry := audit.Entry{Event: "tools/call", Tool: &call.Tool, Decision: "deny"}
	verdict := Verdict{}
	if g.policy.Allows(call.Tool) {
		entry.Decision = "allow"
		verdict.Forward = true
	} else if kind := call.ID.Kind(); kind == '"' || kind == '0' {
		// Without a reply the client would wait forever. Notifications have no
		// id and expect none.
		verdict.Reply, err = denial(call)
		if err != nil {
			return Verdict{}, err
		}
	}
	return verdict, g.log.Write(entry)
}

func (g *Gate) refuseUnlessObserving(event, reason string) (Verdict, error) {
	if g.policy == nil {
		return Verdict{Forward: true}, g.log.Write(audit.Entry{Event: event})
	}
	// JSON-RPC uses a null id when the real one cannot be known.
	reply, err := encode(reply{ID: jsontext.Value("null"), Error: &rpcError{Code: -32600, Message: reason}})
	if err != nil {
		return Verdict{}, err
	}
	return Verdict{Reply: reply}, g.log.Write(audit.Entry{Event: event, Decision: "deny"})
}

type reply struct {
	Version string         `json:"jsonrpc"`
	ID      jsontext.Value `json:"id"`
	Result  *toolResult    `json:"result,omitempty"`
	Error   *rpcError      `json:"error,omitempty"`
}

type toolResult struct {
	ResultType string    `json:"resultType"`
	Content    []content `json:"content"`
	IsError    bool      `json:"isError"`
}

type content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// denial is a tool result marked as an error, not a protocol error, because
// clients pass the former on to the model. Newer MCP revisions require
// resultType, and older ones ignore it.
func denial(call mcp.Call) ([]byte, error) {
	text := fmt.Sprintf("The tool %q is not allowed by the gateway's policy.", call.Tool)
	return encode(reply{ID: call.ID, Result: &toolResult{
		ResultType: "complete",
		Content:    []content{{Type: "text", Text: text}},
		IsError:    true,
	}})
}

func encode(r reply) ([]byte, error) {
	r.Version = "2.0"
	line, err := json.Marshal(r)
	return append(line, '\n'), err
}
