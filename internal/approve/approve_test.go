package approve

import (
	"errors"
	"strings"
	"testing"

	"github.com/Owais24code/agent-gateway/internal/mcp"
	"github.com/Owais24code/agent-gateway/internal/policy"
)

func TestDescriptionShowsTheWholeCall(t *testing.T) {
	got, err := describe(Question{Call: mcp.Call{Tool: "write_note", Args: []byte(`{"name":"idea","content":"one\ntwo","tags":["a",1],"draft":true}`)}})
	if err != nil {
		t.Fatal(err)
	}
	want := `An agent wants to run:

write_note
  content:
    | one
    | two
  draft:
    | true
  name:
    | idea
  tags:
    | ["a",1]`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestDescriptionExposesHiddenCharacters(t *testing.T) {
	// A right-to-left override can make text read differently than it is, and a
	// carriage return or NUL can hide what follows.
	got, err := describe(Question{Call: mcp.Call{Tool: "to\u202eol", Args: []byte(`{"a\u200bb":"x\u202ey\r\u0000z","list":["\u202e"]}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(got, "\u202e\u200b\r\x00") {
		t.Errorf("hidden characters left in: %q", got)
	}
	for _, want := range []string{`to\u202eol`, `a\u200bb`, `x\u202ey\r\x00z`, `["\u202e"]`} {
		if !strings.Contains(got, want) {
			t.Errorf("%q not shown in %q", want, got)
		}
	}
}

func TestCallsThatDoNotFitAreNotShortened(t *testing.T) {
	for name, content := range map[string]string{
		"long":        strings.Repeat("x", 5000),
		"wide text":   strings.Repeat("W", 760),
		"wide script": strings.Repeat("語", 760),
		"many lines":  strings.Repeat(`\n`, 200),
	} {
		if _, err := describe(Question{Call: mcp.Call{Tool: "t", Args: []byte(`{"c":"` + content + `"}`)}}); !errors.Is(err, ErrTooLong) {
			t.Errorf("%s: want ErrTooLong, got %v", name, err)
		}
	}
}

func TestNeedlessEscapesAreUndone(t *testing.T) {
	got, err := describe(Question{Call: mcp.Call{Tool: "t", Args: []byte(`{"cmd":["\u0072\u006d","x"],"n":12345678901234567890}`)}})
	if err != nil || !strings.Contains(got, `["rm","x"]`) || !strings.Contains(got, "12345678901234567890") {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestCallWithoutArguments(t *testing.T) {
	for _, args := range []string{"", "{}", "null"} {
		got, err := describe(Question{Call: mcp.Call{Tool: "t", Args: []byte(args)}})
		if err != nil || !strings.Contains(got, "no arguments") {
			t.Errorf("%q: got %q, %v", args, got, err)
		}
	}
	if got, err := describe(Question{Call: mcp.Call{Tool: "t", Args: []byte(`[1]`)}}); err != nil || !strings.Contains(got, "| [1]") {
		t.Errorf("odd arguments not shown: %q, %v", got, err)
	}
}

func rule(argument, op, value string) policy.Rule {
	return policy.Rule{Tool: "refund", Argument: argument, Op: op, Value: []byte(value)}
}

func TestTheValueBehindARuleComesFirst(t *testing.T) {
	got, err := describe(Question{
		Call:  mcp.Call{Tool: "refund", Args: []byte(`{"customer":"Dana","amount":5000}`)},
		Rules: []policy.Rule{rule("amount", ">", "50")},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `An agent wants to run:

refund

Stopped by your rules:
  amount (rule: > 50):
    | 5000

Other arguments:
  customer:
    | Dana`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestValuesARuleCannotJudgeAreShownAsTheyAre(t *testing.T) {
	for args, want := range map[string]string{
		// Without the quotes this would look like an ordinary number.
		`{"amount":"5000"}`: "    | \"5000\" (text, not a number)",
		`{"customer":"x"}`:  "    (missing)",
		`{"Amount":5000}`:   "  Amount:\n    | 5000",
		`[5000]`:            "    | [5000]",
		``:                  "    (missing)",
	} {
		got, err := describe(Question{Call: mcp.Call{Tool: "refund", Args: []byte(args)}, Rules: []policy.Rule{rule("amount", ">", "50")}})
		if err != nil || !strings.Contains(got, "  amount (rule: > 50):") || !strings.Contains(got, want) {
			t.Errorf("%s: got %v\n%s", args, err, got)
		}
	}
}

func TestSeveralRulesOnOneArgumentShowItOnce(t *testing.T) {
	got, err := describe(Question{
		Call:  mcp.Call{Tool: "refund", Args: []byte(`{"amount":5000,"note":"to \u202eprod"}`)},
		Rules: []policy.Rule{rule("amount", ">", "50"), rule("note", "contains", `"prod"`), rule("amount", ">=", "100")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(got, "5000") != 1 || !strings.Contains(got, "  amount (rules: > 50, >= 100):") ||
		!strings.Contains(got, `  note (rule: contains "prod"):`) || strings.Contains(got, "Other arguments") || strings.Contains(got, "\u202e") {
		t.Errorf("got:\n%s", got)
	}
}
