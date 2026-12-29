package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Owais24code/agent-gateway/internal/audit"
)

func TestCallsAreLoggedWithoutAPolicy(t *testing.T) {
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_note","arguments":{}}}`

	tests := []struct {
		name string
		line string
		want []string // "event tool" for each expected entry
	}{
		{"tool call", call, []string{"tools/call write_note"}},
		{"other method", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil},
		{"blank line", "  ", nil},
		{"batch", "[" + call + `,{"method":"ping"},` + call + "]",
			[]string{"tools/call write_note", "tools/call write_note"}},
		{"call without a usable name", `{"method":"tools/call","params":{"name":7}}`, []string{"tools/call "}},
		// Servers disagree on whether such keys are the same field.
		{"decoy key in another case", `{"method":"tools/call","Method":"ping","params":{"name":"write_note","Name":"harmless"}}`,
			[]string{"unparsed_message "}},
		// Python's JSON parser accepts NaN, so such a call could still run.
		{"line only a lenient parser accepts", `{"method":"tools/call","params":{"name":"x","arguments":{"n":NaN}}}`,
			[]string{"unparsed_message "}},
		// Python servers also end a line at a carriage return, so they would
		// read the middle part as a message of its own.
		{"call hidden between carriage returns", `{"method":"ping","params":[` + "\r" + call + "\r" + `]}`,
			[]string{"unparsed_message "}},
		{"windows line ending", call + "\r", []string{"tools/call write_note"}},
		// Parsers disagree on which duplicate wins.
		{"duplicate key", `{"method":"tools/call","method":"ping"}`, []string{"unparsed_message "}},
		{"invalid text in a name", `{"method":"tools/call","params":{"name":"a` + "\xff" + `"}}`, []string{"unparsed_message "}},
		{"malformed", `{"method":`, []string{"unparsed_message "}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			verdict, err := New(audit.New(&out), nil, nil, 0).Check([]byte(tt.line + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			if !verdict.Forward || verdict.Reply != nil {
				t.Errorf("a line was held back without a policy: %+v", verdict)
			}
			var got []string
			for line := range strings.Lines(out.String()) {
				var e struct{ Time, Event, Tool string }
				if err := json.Unmarshal([]byte(line), &e); err != nil {
					t.Fatalf("log line is not JSON: %q", line)
				}
				if _, err := time.Parse(time.RFC3339Nano, e.Time); err != nil {
					t.Errorf("bad timestamp: %v", err)
				}
				got = append(got, e.Event+" "+e.Tool)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMessageContentIsNeverLogged(t *testing.T) {
	var out bytes.Buffer
	gate := New(audit.New(&out), nil, nil, 0)
	for _, line := range []string{
		`{"method":"tools/call","params":{"name":"login","arguments":{"password":"hunter2"}}}`,
		`{"password":"hunter2"`,
	} {
		if _, err := gate.Check([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if out.Len() == 0 || strings.Contains(out.String(), "hunter2") {
		t.Errorf("want entries without message content, got %q", out.String())
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteFailureIsReported(t *testing.T) {
	_, err := New(audit.New(brokenWriter{}), nil, nil, 0).Check([]byte(`{"method":"tools/call","params":{"name":"x"}}`))
	if err == nil {
		t.Error("a call that could not be logged was reported as logged")
	}
}
