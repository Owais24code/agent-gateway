package gate

import (
	"encoding/json/jsontext"

	"github.com/Owais24code/agent-gateway/internal/audit"
	"github.com/Owais24code/agent-gateway/internal/mcp"
	"github.com/Owais24code/agent-gateway/internal/policy"
)

// listRequest is a tools/list request that the server has not answered yet.
type listRequest struct {
	id    jsontext.Value // as the client wrote it
	count int            // a careless client may use an id twice
}

// expectList remembers a tools/list request, so that its reply can be told
// apart from all others. It reports false if no reply could be matched to it.
func (g *Gate) expectList(id jsontext.Value) bool {
	key, ok := mcp.IDKey(id)
	if !ok {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lists[key] = listRequest{id: id, count: g.lists[key].count + 1}
	return true
}

// answered returns the waiting list requests among ids and forgets them.
func (g *Gate) answered(ids []jsontext.Value) []jsontext.Value {
	g.mu.Lock()
	defer g.mu.Unlock()
	var matched []jsontext.Value
	seen := map[string]bool{}
	for _, id := range ids {
		key, ok := mcp.IDKey(id)
		request, waiting := g.lists[key]
		if !ok || !waiting || seen[key] {
			continue
		}
		seen[key] = true
		matched = append(matched, request.id)
		if request.count--; request.count > 0 {
			g.lists[key] = request
		} else {
			delete(g.lists, key)
		}
	}
	return matched
}

func (g *Gate) expectsList() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.lists) > 0
}

// FilterReply returns what the client should get for one server line. With a
// policy, tools the agent may not call are left out of tools/list replies.
// Every other line comes back unchanged.
//
// This only spares the agent from tools it cannot use. Check still refuses the
// call if the agent guesses a name.
func (g *Gate) FilterReply(line []byte) ([]byte, error) {
	if g.policy == nil || !g.expectsList() {
		return line, nil
	}
	matched := g.answered(mcp.ReplyIDs(line))
	if len(matched) == 0 {
		return line, nil
	}
	if len(matched) == 1 {
		filtered, err := mcp.FilterTools(line, func(tool string) bool {
			return g.policy.Decide(tool) != policy.Deny
		})
		if err == nil {
			return filtered, nil
		}
	}

	// The client still needs an answer, or it would wait forever.
	var replies []byte
	for _, id := range matched {
		answer, err := encode(reply{ID: id, Error: &rpcError{
			Code:    -32603,
			Message: "The gateway could not read the server's tool list, so it was withheld.",
		}})
		if err != nil {
			return nil, err
		}
		replies = append(replies, answer...)
	}
	entry := audit.Entry{Event: "tools/list", Decision: "deny", Reason: "unparsed_response"}
	if err := g.log.Write(entry); err != nil {
		return nil, err
	}
	return replies, nil
}
