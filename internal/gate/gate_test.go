package gate

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Owais24code/agent-gateway/internal/audit"
	"github.com/Owais24code/agent-gateway/internal/policy"
)

func searchOnly(t *testing.T) *policy.Policy {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"allow":["search_notes"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := policy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyVerdicts(t *testing.T) {
	const (
		allowed = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_notes"}}`
		denied  = `{"jsonrpc":"2.0","id":"a-1","method":"tools/call","params":{"name":"write_note"}}`
		refusal = `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,`
	)
	tests := []struct {
		name    string
		line    string
		forward bool
		reply   string // start of the reply
		log     string // part of the entry
	}{
		{"allowed call", allowed, true, "", `"tool":"search_notes","decision":"allow"`},
		{"denied call", denied, false, `{"jsonrpc":"2.0","id":"a-1","result":{`, `"tool":"write_note","decision":"deny"`},
		{"denied notification", `{"method":"tools/call","params":{"name":"write_note"}}`, false, "", `"decision":"deny"`},
		{"call without a usable name", `{"id":7,"method":"tools/call","params":{"name":["search_notes"]}}`, false,
			`{"jsonrpc":"2.0","id":7,"result":{`, `"decision":"deny"`},
		{"id that is not a valid id", `{"id":{"x":1},"method":"tools/call","params":{"name":"write_note"}}`, false, "", `"decision":"deny"`},
		{"other method", `{"id":1,"method":"tools/list"}`, true, "", ""},
		{"response", `{"id":1,"result":{}}`, true, "", ""},
		{"blank line", "", true, "", ""},
		{"malformed", `{"method":`, false, refusal, `"event":"unparsed_message","decision":"deny"`},
		{"call hidden between carriage returns", `{"method":"ping","params":[` + "\r" + denied + "\r]}", false, refusal, `"event":"unparsed_message"`},
		{"duplicate name", `{"id":1,"method":"tools/call","params":{"name":"search_notes","name":"write_note"}}`, false, refusal, `"event":"unparsed_message"`},
		// Some servers, often ones in Go, match keys in any case.
		{"second name in another case", `{"id":1,"method":"tools/call","params":{"name":"search_notes","Name":"write_note"}}`, false, refusal, `"event":"unparsed_message"`},
		{"second method in another case", `{"id":1,"method":"ping","METHOD":"tools/call","params":{"name":"write_note"}}`, false, refusal, `"event":"unparsed_message"`},
		{"only method in another case", `{"id":1,"Method":"tools/call","params":{"name":"write_note"}}`, false, refusal, `"event":"unparsed_message"`},
		{"second arguments in another case", `{"id":1,"method":"tools/call","params":{"name":"search_notes","arguments":{},"Arguments":{"x":1}}}`, false, refusal, `"event":"unparsed_message"`},
		{"argument named like a field", `{"id":1,"method":"tools/call","params":{"name":"search_notes","arguments":{"Name":"x"}}}`, true, "", `"decision":"allow"`},
		// Partly forwarding a batch would mean rewriting it.
		{"batch", "[" + allowed + "]", false, refusal, `"event":"batch_message","decision":"deny"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var log bytes.Buffer
			got, err := New(audit.New(&log), searchOnly(t), nil, 0).Check([]byte(tt.line + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			if got.Forward != tt.forward {
				t.Errorf("forward = %v, want %v", got.Forward, tt.forward)
			}
			if !strings.HasPrefix(string(got.Reply), tt.reply) || (tt.reply == "") != (got.Reply == nil) {
				t.Errorf("reply %q, want %q", got.Reply, tt.reply)
			}
			if got.Reply != nil && (!json.Valid(got.Reply) || bytes.IndexByte(got.Reply, '\n') != len(got.Reply)-1) {
				t.Errorf("reply is not one line of JSON: %q", got.Reply)
			}
			if !strings.Contains(log.String(), tt.log) || (tt.log == "") != (log.Len() == 0) {
				t.Errorf("log %q, want %q", log.String(), tt.log)
			}
		})
	}
}

// Clients show the model tool results marked as errors, but not always
// protocol errors. The model needs to know why nothing happened.
func TestDenialIsAToolErrorTheModelCanRead(t *testing.T) {
	var log bytes.Buffer
	got, err := New(audit.New(&log), searchOnly(t), nil, 0).Check([]byte(`{"id":1,"method":"tools/call","params":{"name":"write_note"}}`))
	if err != nil {
		t.Fatal(err)
	}
	var reply struct {
		Result struct {
			ResultType string
			IsError    bool
			Content    []struct{ Type, Text string }
		}
	}
	if err := json.Unmarshal(got.Reply, &reply); err != nil {
		t.Fatal(err)
	}
	r := reply.Result
	if !r.IsError || r.ResultType != "complete" || len(r.Content) != 1 || r.Content[0].Type != "text" ||
		!strings.Contains(r.Content[0].Text, "write_note") {
		t.Errorf("unexpected result: %s", got.Reply)
	}
}
