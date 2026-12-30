package gate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Owais24code/agent-gateway/internal/approve"
	"github.com/Owais24code/agent-gateway/internal/audit"
	"github.com/Owais24code/agent-gateway/internal/mcp"
	"github.com/Owais24code/agent-gateway/internal/policy"
)

// Approver asks a person about one call. It must return soon after ctx ends.
type Approver func(context.Context, approve.Question) (bool, error)

// hold returns a verdict that waits for a person. The clock starts now, not
// when the dialog opens, because the client's own timeout is already running.
func (g *Gate) hold(call mcp.Call, rules []policy.Rule) (Verdict, error) {
	if err := g.log.Write(audit.Entry{Event: "tools/call", Tool: &call.Tool, Decision: "ask", Rules: ruleNames(rules)}); err != nil {
		return Verdict{}, err
	}
	waiting, cancel := context.WithDeadline(context.Background(), time.Now().Add(g.timeout))
	id := string(call.ID)
	done := g.track(id, cancel)

	return Verdict{Decide: func(session context.Context) (Verdict, error) {
		defer done()
		defer context.AfterFunc(session, cancel)()

		approved, err := g.askInTurn(waiting, approve.Question{Call: call, Rules: rules})
		// Checked again because the answer may arrive just as time runs out.
		if waiting.Err() != nil {
			approved, err = false, waiting.Err()
		}

		entry := audit.Entry{Event: "tools/call", Tool: &call.Tool, Decision: "deny", Rules: ruleNames(rules)}
		var reason string
		switch {
		case err == nil && approved:
			entry.Decision, entry.Reason = "allow", "approved"
			return Verdict{Forward: true}, g.log.Write(entry)
		case err == nil:
			entry.Reason = "declined"
			reason = fmt.Sprintf("A person declined this call to %q. Do not retry it unless they ask for it.", call.Tool)
		case errors.Is(err, context.DeadlineExceeded):
			entry.Reason = "timed_out"
			reason = fmt.Sprintf("Nobody approved this call to %q in time, so it did not run.", call.Tool)
		case errors.Is(err, context.Canceled):
			// Nobody is waiting for a reply anymore.
			entry.Reason = "cancelled"
			return Verdict{}, g.log.Write(entry)
		case errors.Is(err, approve.ErrTooLong):
			entry.Reason = "too_long"
			reason = fmt.Sprintf("The call to %q did not run. Its arguments are too long to show to a person for approval.", call.Tool)
		default:
			entry.Reason = "unavailable"
			reason = fmt.Sprintf("The call to %q needs approval, but the gateway could not ask anyone.", call.Tool)
		}
		verdict, err := refuse(call, reason)
		if err != nil {
			return Verdict{}, err
		}
		return verdict, g.log.Write(entry)
	}}, nil
}

// askInTurn shows one question at a time, so that a click cannot land on a
// dialog that has just appeared on top of another.
func (g *Gate) askInTurn(ctx context.Context, q approve.Question) (bool, error) {
	select {
	case g.turn <- struct{}{}:
		defer func() { <-g.turn }()
	case <-ctx.Done():
		return false, ctx.Err()
	}
	return g.ask(ctx, q)
}

// track lets the client cancel a waiting call by its id.
func (g *Gate) track(id string, cancel context.CancelFunc) (done func()) {
	if id == "" {
		return cancel
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.next++
	key := g.next
	g.waiting[key] = waitingCall{id, cancel}
	return func() {
		cancel()
		g.mu.Lock()
		defer g.mu.Unlock()
		delete(g.waiting, key)
	}
}

func (g *Gate) cancelWaiting(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, call := range g.waiting {
		if call.id == id {
			call.cancel()
		}
	}
}

type waitingCall struct {
	id     string
	cancel context.CancelFunc
}
