package gate

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Owais24code/agent-gateway/internal/approve"
	"github.com/Owais24code/agent-gateway/internal/audit"
	"github.com/Owais24code/agent-gateway/internal/policy"
)

func refundGate(t *testing.T, log *bytes.Buffer, ask Approver) *Gate {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	content := `{"allow":["refund"],"rules":[
		{"tool":"refund","argument":"amount","op":">","value":50,"action":"ask"},
		{"tool":"refund","argument":"account","op":"equals","value":"frozen-77","action":"deny"}]}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := policy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return New(audit.New(log), rules, ask, time.Minute)
}

func refund(args string) string {
	return `{"id":1,"method":"tools/call","params":{"name":"refund","arguments":` + args + `}}`
}

func TestArgumentValuesDecideAndStayOutOfTheLog(t *testing.T) {
	var log bytes.Buffer
	var asked approve.Question
	g := refundGate(t, &log, func(_ context.Context, q approve.Question) (bool, error) { asked = q; return true, nil })

	v, err := g.Check([]byte(refund(`{"amount":5,"account":"savings-1"}`)))
	if err != nil || !v.Forward {
		t.Fatalf("small refund: %+v, %v", v, err)
	}
	if strings.Contains(log.String(), "rules") {
		t.Errorf("a rule was logged for a call that none matched: %s", log.String())
	}
	log.Reset()

	v, err = pending(t, g, refund(`{"amount":5000,"account":"savings-1"}`))(t.Context())
	if err != nil || !v.Forward {
		t.Fatalf("approved refund: %+v, %v", v, err)
	}
	if len(asked.Rules) != 1 || asked.Rules[0].Argument != "amount" || !strings.Contains(string(asked.Call.Args), "5000") {
		t.Errorf("the person was not told why: %+v", asked)
	}
	if n := strings.Count(log.String(), `"rules":[{"tool":"refund","argument":"amount","op":">"}]`); n != 2 {
		t.Errorf("want the rule in the question and the outcome, got %s", log.String())
	}

	v, err = g.Check([]byte(refund(`{"amount":5000,"account":"frozen-77"}`)))
	if err != nil || v.Forward || v.Decide != nil || !strings.Contains(string(v.Reply), `\"account\"`) {
		t.Fatalf("denied refund: %+v, %q, %v", v, v.Reply, err)
	}
	// Naming the limit would tell the agent how to stay just under it.
	if strings.Contains(string(v.Reply), "frozen-77") {
		t.Errorf("the reply gives the rule's value away: %s", v.Reply)
	}
	if !strings.Contains(log.String(), `"decision":"deny","rules":[{"tool":"refund","argument":"account","op":"equals"}]`) {
		t.Errorf("denial without its rule: %s", log.String())
	}
	for _, secret := range []string{"5000", "50", "savings-1", "frozen-77"} {
		// The timestamp is full of digits, so look at the rest only.
		for line := range strings.Lines(log.String()) {
			if _, rest, _ := strings.Cut(line, `"event"`); strings.Contains(rest, secret) {
				t.Errorf("%s is in the log: %s", secret, line)
			}
		}
	}
}

func TestArgumentsThatDodgeARuleStillAsk(t *testing.T) {
	for _, args := range []string{`{"amount":"5000","account":"a"}`, `{"account":"a"}`, `{"amount":null,"account":"a"}`} {
		pending(t, refundGate(t, &bytes.Buffer{}, untilCancelled), refund(args))
	}
}
