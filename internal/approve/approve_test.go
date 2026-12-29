package approve

import (
	"errors"
	"strings"
	"testing"

	"github.com/Owais24code/agent-gateway/internal/mcp"
)

func TestDescriptionShowsTheWholeCall(t *testing.T) {
	got, err := describe(mcp.Call{Tool: "write_note", Args: []byte(`{"name":"idea","content":"one\ntwo","tags":["a",1],"draft":true}`)})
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
	got, err := describe(mcp.Call{Tool: "to\u202eol", Args: []byte(`{"a\u200bb":"x\u202ey\r\u0000z","list":["\u202e"]}`)})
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
		if _, err := describe(mcp.Call{Tool: "t", Args: []byte(`{"c":"` + content + `"}`)}); !errors.Is(err, ErrTooLong) {
			t.Errorf("%s: want ErrTooLong, got %v", name, err)
		}
	}
}

func TestNeedlessEscapesAreUndone(t *testing.T) {
	got, err := describe(mcp.Call{Tool: "t", Args: []byte(`{"cmd":["\u0072\u006d","x"],"n":12345678901234567890}`)})
	if err != nil || !strings.Contains(got, `["rm","x"]`) || !strings.Contains(got, "12345678901234567890") {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestCallWithoutArguments(t *testing.T) {
	for _, args := range []string{"", "{}", "null"} {
		got, err := describe(mcp.Call{Tool: "t", Args: []byte(args)})
		if err != nil || !strings.Contains(got, "no arguments") {
			t.Errorf("%q: got %q, %v", args, got, err)
		}
	}
	if got, err := describe(mcp.Call{Tool: "t", Args: []byte(`[1]`)}); err != nil || !strings.Contains(got, "| [1]") {
		t.Errorf("odd arguments not shown: %q, %v", got, err)
	}
}
