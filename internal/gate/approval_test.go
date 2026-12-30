package gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Owais24code/agent-gateway/internal/approve"
	"github.com/Owais24code/agent-gateway/internal/audit"
	"github.com/Owais24code/agent-gateway/internal/policy"
)

const askCall = `{"id":5,"method":"tools/call","params":{"name":"write_note","arguments":{"name":"idea"}}}`

func askGate(t *testing.T, log *bytes.Buffer, ask Approver, timeout time.Duration) *Gate {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"allow":["search_notes"],"ask":["write_note"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := policy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return New(audit.New(log), rules, ask, timeout)
}

func pending(t *testing.T, g *Gate, line string) func(context.Context) (Verdict, error) {
	t.Helper()
	v, err := g.Check([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	if v.Forward || v.Reply != nil || v.Decide == nil {
		t.Fatalf("the call did not wait for a person: %+v", v)
	}
	return v.Decide
}

func untilCancelled(ctx context.Context, _ approve.Question) (bool, error) {
	<-ctx.Done()
	return false, ctx.Err()
}

func TestAPersonDecides(t *testing.T) {
	tests := []struct {
		name    string
		ask     Approver
		forward bool
		reply   string
		log     string
	}{
		{"approved", func(_ context.Context, q approve.Question) (bool, error) {
			return q.Call.Tool == "write_note" && string(q.Call.Args) == `{"name":"idea"}`, nil
		}, true, "", `"decision":"allow","reason":"approved"`},
		{"declined", func(context.Context, approve.Question) (bool, error) { return false, nil }, false, "declined", `"decision":"deny","reason":"declined"`},
		{"no answer", untilCancelled, false, "in time", `"decision":"deny","reason":"timed_out"`},
		{"too long to show", func(context.Context, approve.Question) (bool, error) { return false, approve.ErrTooLong }, false, "too long", `"decision":"deny","reason":"too_long"`},
		{"nobody can be asked", func(context.Context, approve.Question) (bool, error) { return true, errors.New("no screen") }, false, "could not ask", `"decision":"deny","reason":"unavailable"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var log bytes.Buffer
			got, err := pending(t, askGate(t, &log, tt.ask, 50*time.Millisecond), askCall)(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if got.Forward != tt.forward || !strings.Contains(string(got.Reply), tt.reply) || (tt.reply == "") != (got.Reply == nil) {
				t.Errorf("got forward %v, reply %q", got.Forward, got.Reply)
			}
			lines := strings.Split(strings.TrimSpace(log.String()), "\n")
			if len(lines) != 2 || !strings.Contains(lines[0], `"decision":"ask"`) || !strings.Contains(lines[1], tt.log) {
				t.Errorf("log: %q", lines)
			}
		})
	}
}

// Once the client has given up, running the tool would surprise everyone.
func TestCancelledCallDoesNotRun(t *testing.T) {
	var log bytes.Buffer
	g := askGate(t, &log, func(ctx context.Context, _ approve.Question) (bool, error) {
		<-ctx.Done()
		return true, nil // the click arrives just too late
	}, time.Minute)
	decide := pending(t, g, askCall)
	v, err := g.Check([]byte(`{"method":"notifications/cancelled","params":{"requestId":5}}`))
	if err != nil || !v.Forward {
		t.Fatalf("cancellation was held back: %+v, %v", v, err)
	}
	got, err := decide(t.Context())
	if err != nil || got.Forward || got.Reply != nil {
		t.Errorf("want nothing to happen, got %+v, %v", got, err)
	}
	if !strings.Contains(log.String(), `"reason":"cancelled"`) {
		t.Errorf("log: %q", log.String())
	}
}

func TestPeopleAreAskedOneAtATime(t *testing.T) {
	var log bytes.Buffer
	asking := make(chan struct{}, 2)
	answer := make(chan bool)
	g := askGate(t, &log, func(context.Context, approve.Question) (bool, error) {
		asking <- struct{}{}
		return <-answer, nil
	}, time.Minute)
	done := make(chan Verdict, 2)
	for range 2 {
		decide := pending(t, g, askCall)
		go func() { v, _ := decide(t.Context()); done <- v }()
	}
	<-asking
	select {
	case <-asking:
		t.Error("two questions at once")
	case <-time.After(50 * time.Millisecond):
	}
	answer <- true
	<-asking
	answer <- false
	if a, b := <-done, <-done; a.Forward == b.Forward {
		t.Error("the answers were not kept apart")
	}
}
