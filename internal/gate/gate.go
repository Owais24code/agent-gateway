// Package gate checks each client line against the policy and logs the result.
package gate

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"sync"
	"time"

	"github.com/Owais24code/agent-gateway/internal/audit"
	"github.com/Owais24code/agent-gateway/internal/mcp"
	"github.com/Owais24code/agent-gateway/internal/policy"
)

// Verdict says what to do with one client line.
type Verdict struct {
	Forward bool
	Reply   []byte // if set, a whole line to send back to the client
	// Decide is set when a person has to be asked first. It waits for the
	// answer and returns the real verdict. It must be called once.
	Decide func(context.Context) (Verdict, error)
}

// Gate decides on client lines and filters server lines. Check is for one
// goroutine, but FilterReply and the Decide functions can run in others.
type Gate struct {
	log     *audit.Log
	policy  *policy.Policy
	ask     Approver
	timeout time.Duration
	turn    chan struct{}

	mu      sync.Mutex
	next    int
	waiting map[int]waitingCall
	lists   map[string]listRequest
}

// New returns a gate that enforces rules. With nil rules it only logs. Calls
// that need approval are refused if ask gives no answer within timeout.
func New(log *audit.Log, rules *policy.Policy, ask Approver, timeout time.Duration) *Gate {
	return &Gate{
		log: log, policy: rules, ask: ask, timeout: timeout,
		turn: make(chan struct{}, 1), waiting: map[int]waitingCall{},
		lists: map[string]listRequest{},
	}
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
	if message.Cancels != "" {
		g.cancelWaiting(message.Cancels)
	}
	for _, id := range message.Lists {
		// Noted before the request is forwarded, so that the reply cannot come
		// first.
		if !g.expectList(id) {
			return g.refuseUnlessObserving("unparsed_message", "The gateway cannot use this request's id.")
		}
	}
	if len(message.Calls) == 0 {
		return Verdict{Forward: true}, nil
	}

	call := message.Calls[0]
	decision, rules := g.policy.DecideCall(call.Tool, call.Args)
	entry := audit.Entry{Event: "tools/call", Tool: &call.Tool, Rules: ruleNames(rules)}
	switch decision {
	case policy.Allow:
		entry.Decision = "allow"
		return Verdict{Forward: true}, g.log.Write(entry)
	case policy.Ask:
		return g.hold(call, rules)
	default:
		reason := fmt.Sprintf("The tool %q is not allowed by the gateway's policy.", call.Tool)
		if len(rules) > 0 {
			// The limit itself is left out, or the agent could stay just under it.
			reason = fmt.Sprintf("This call to %q is not allowed by the gateway's policy because of the argument %q.", call.Tool, rules[0].Argument)
		}
		verdict, err := refuse(call, reason)
		if err != nil {
			return Verdict{}, err
		}
		entry.Decision = "deny"
		return verdict, g.log.Write(entry)
	}
}

func ruleNames(rules []policy.Rule) []audit.Rule {
	var names []audit.Rule
	for _, r := range rules {
		names = append(names, audit.Rule{Tool: r.Tool, Argument: r.Argument, Op: r.Op})
	}
	return names
}

// WarnAboutPolicy logs the rules that have no effect, so that nobody relies on
// them.
func (g *Gate) WarnAboutPolicy() error {
	if g.policy == nil {
		return nil
	}
	for _, rule := range g.policy.Ignored() {
		entry := audit.Entry{Event: "policy_warning", Reason: "rule_ignored", Rules: ruleNames([]policy.Rule{rule})}
		if err := g.log.Write(entry); err != nil {
			return err
		}
	}
	return nil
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

// refuse answers with a tool result marked as an error, not a protocol error,
// because clients pass the former on to the model. Newer MCP revisions require
// resultType, and older ones ignore it.
func refuse(call mcp.Call, reason string) (Verdict, error) {
	// Without a reply the client would wait forever. Notifications have no id
	// and expect none.
	if kind := call.ID.Kind(); kind != '"' && kind != '0' {
		return Verdict{}, nil
	}
	line, err := encode(reply{ID: call.ID, Result: &toolResult{
		ResultType: "complete",
		Content:    []content{{Type: "text", Text: reason}},
		IsError:    true,
	}})
	return Verdict{Reply: line}, err
}

func encode(r reply) ([]byte, error) {
	r.Version = "2.0"
	line, err := json.Marshal(r)
	return append(line, '\n'), err
}
