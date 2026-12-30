package gate

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Owais24code/agent-gateway/internal/audit"
)

func listGate(t *testing.T, log *bytes.Buffer) *Gate {
	t.Helper()
	// Allows search_notes and asks about write_note.
	return askGate(t, log, nil, 0)
}

func request(t *testing.T, g *Gate, ids ...string) {
	t.Helper()
	for _, id := range ids {
		v, err := g.Check([]byte(`{"jsonrpc":"2.0","id":` + id + `,"method":"tools/list"}` + "\n"))
		if err != nil || !v.Forward {
			t.Fatalf("tools/list was held back: %+v, %v", v, err)
		}
	}
}

func filtered(t *testing.T, g *Gate, line string) string {
	t.Helper()
	got, err := g.FilterReply([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return string(got)
}

func listReply(id, tools string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"result":{"tools":[` + tools + `]}}` + "\n"
}

const (
	search = `{"name":"search_notes"}`
	save   = `{"name":"write_note"}`
	remove = `{"name":"delete_note"}`
)

func TestOnlyUsableToolsAreListedInOrder(t *testing.T) {
	for _, tt := range []struct{ name, tools, want string }{
		{"denied first", remove + "," + save + "," + search, save + "," + search},
		{"denied in the middle", save + "," + remove + "," + search, save + "," + search},
		{"denied last", search + "," + save + "," + remove, search + "," + save},
		{"several denied", remove + "," + remove + "," + search + "," + remove + "," + remove, search},
		{"all denied", remove + "," + remove, ""},
		{"none denied", search + "," + save, search + "," + save},
		{"empty", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := listGate(t, &bytes.Buffer{})
			request(t, g, "1")
			if got, want := filtered(t, g, listReply("1", tt.tools)), listReply("1", tt.want); got != want {
				t.Errorf("got  %swant %s", got, want)
			}
		})
	}
}

func TestEverythingElseInTheListSurvivesUnchanged(t *testing.T) {
	// Odd spacing, escapes and a number no float can hold would all change if
	// the message were decoded and written again.
	const kept = `{ "x-new":{"b":1,"a":12345678901234567890}, "name":"search\u005fnotes","description":"\u00e9 <&>" , "inputSchema":{"type":"object"}}`
	before := `{"x-top": 1.0, "result" : {"nextCursor":"p\u00322", "tools" : [ `
	after := ` ],"_meta":{"k":[1, 2]},"ttlMs":1e3} ,"id":1,"jsonrpc":"2.0"}` + "\r\n"

	g := listGate(t, &bytes.Buffer{})
	request(t, g, "1")
	if got, want := filtered(t, g, before+kept+" , "+remove+after), before+kept+after; got != want {
		t.Errorf("\ngot  %q\nwant %q", got, want)
	}
}

func TestWithoutAPolicyTheListIsUntouched(t *testing.T) {
	g := New(audit.New(&bytes.Buffer{}), nil, nil, 0)
	request(t, g, "1", "2")
	for _, line := range []string{listReply("1", remove+","+search), `{"id":2,"id":2,"result":[}` + "\n"} {
		if got := filtered(t, g, line); got != line {
			t.Errorf("got %q, want %q", got, line)
		}
	}
}

func TestOtherServerMessagesAreUntouched(t *testing.T) {
	list := `"result":{"tools":[` + remove + `]}}` + "\n"
	for name, line := range map[string]string{
		"another id":                 `{"id":2,` + list,
		"string id with same digits": `{"id":"1",` + list,
		"null id":                    `{"id":null,` + list,
		"list changed":               `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}` + "\n",
		// Servers number their own requests, so these ids mean something else.
		"server request with the same id":       `{"id":1,"method":"roots/list"}` + "\n",
		"unclear server request with same id":   `{"id":1,"method":"x","params":{"a":1,"a":2}}` + "\n",
		"unclear reply to another request":      `{"id":2,"result":{"a":{"id":1},"a":{"id":1}}}` + "\n",
		"text that is not JSON":                 "starting up...\n",
		"another reply mentioning an id inside": `{"id":2,"result":{"content":[{"text":"\"id\":1"}],"id":1}}` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			g := listGate(t, &bytes.Buffer{})
			request(t, g, "1")
			if got := filtered(t, g, line); got != line {
				t.Errorf("got %q, want %q", got, line)
			}
			// The real answer is still expected and filtered.
			if got := filtered(t, g, listReply("1", remove)); got != listReply("1", "") {
				t.Errorf("the real list was not filtered: %q", got)
			}
		})
	}
}

func TestStringAndNumberIDsAreKeptApart(t *testing.T) {
	g := listGate(t, &bytes.Buffer{})
	request(t, g, `"1"`)
	if got := filtered(t, g, listReply("1", remove)); got != listReply("1", remove) {
		t.Errorf("a number matched a string id: %q", got)
	}
	if got := filtered(t, g, listReply(`"1"`, remove)); got != listReply(`"1"`, "") {
		t.Errorf("the string id did not match: %q", got)
	}
}

// Servers may write the same id in another way.
func TestEqualIDsMatchHoweverTheyAreWritten(t *testing.T) {
	for sent, back := range map[string]string{
		`"a-1"`: `"\u0061-1"`, "1.0": "1", "10": "1e1",
		"9007199254740993": "9007199254740993",
	} {
		g := listGate(t, &bytes.Buffer{})
		request(t, g, sent)
		if got := filtered(t, g, listReply(back, remove)); got != listReply(back, "") {
			t.Errorf("%s did not match %s: %q", back, sent, got)
		}
	}
	g := listGate(t, &bytes.Buffer{})
	request(t, g, "9007199254740993")
	if line := listReply("9007199254740992", remove); filtered(t, g, line) != line {
		t.Error("two large ids were taken for the same one")
	}
}

func TestAnIDIsForgottenOnceAnswered(t *testing.T) {
	g := listGate(t, &bytes.Buffer{})
	request(t, g, "1", "2")
	filtered(t, g, listReply("1", remove))
	if line := listReply("1", remove); filtered(t, g, line) != line {
		t.Error("an answered id was still tracked")
	}
	if got := filtered(t, g, listReply("2", remove)); got != listReply("2", "") {
		t.Errorf("the other request was forgotten too: %q", got)
	}
	// An error is an answer as well, and has nothing to hide.
	request(t, g, "3")
	failed := `{"jsonrpc":"2.0","id":3,"error":{"code":-32603,"message":"busy"}}` + "\n"
	if got := filtered(t, g, failed); got != failed {
		t.Errorf("the server's error was changed: %q", got)
	}
	if line := listReply("3", remove); filtered(t, g, line) != line {
		t.Error("an id answered with an error was still tracked")
	}
}

func TestMalformedToolEntriesAreDropped(t *testing.T) {
	for _, bad := range []string{
		`{}`, `{"title":"x"}`, `{"name":7}`, `{"name":null}`, `{"name":["search_notes"]}`, `{"name":""}`,
		`"search_notes"`, `null`, `[` + search + `]`,
		// Some clients would read this as the other tool.
		`{"name":"search_notes","Name":"delete_note"}`, `{"Name":"search_notes"}`,
	} {
		g := listGate(t, &bytes.Buffer{})
		request(t, g, "1")
		if got := filtered(t, g, listReply("1", bad+","+search)); got != listReply("1", search) {
			t.Errorf("%s: got %q", bad, got)
		}
	}
}

func TestUnclearListsAreRefused(t *testing.T) {
	for name, line := range map[string]string{
		"duplicate result":        `{"id":"L","result":{"tools":[]},"result":{"tools":[` + remove + `]}}`,
		"duplicate tools":         `{"id":"L","result":{"tools":[],"tools":[` + remove + `]}}`,
		"duplicate name":          listReply(`"L"`, `{"name":"search_notes","name":"delete_note"}`),
		"duplicate id":            `{"id":"other","id":"L","result":{"tools":[` + remove + `]}}`,
		"id in another case":      `{"ID":"L","result":{"tools":[` + remove + `]}}`,
		"result in another case":  `{"id":"L","result":{"tools":[]},"Result":{"tools":[` + remove + `]}}`,
		"tools in another case":   `{"id":"L","result":{"tools":[],"Tools":[` + remove + `]}}`,
		"result not an object":    `{"id":"L","result":[` + remove + `]}`,
		"result null":             `{"id":"L","result":null}`,
		"no result":               `{"id":"L","secret":"delete_note"}`,
		"result and error":        `{"id":"L","error":{},"result":{"tools":[` + remove + `]}}`,
		"result and method":       `{"id":"L","method":"x","result":{"tools":[` + remove + `]}}`,
		"no tools":                `{"id":"L","result":{"items":[` + remove + `]}}`,
		"tools not an array":      `{"id":"L","result":{"tools":{"a":` + remove + `}}}`,
		"tools null":              `{"id":"L","result":{"tools":null}}`,
		"invalid text":            listReply(`"L"`, `{"name":"delete_note","d":"`+"\xff"+`"}`),
		"half a character":        listReply(`"L"`, `{"name":"delete_note","d":"\ud800"}`),
		"NaN":                     listReply(`"L"`, `{"name":"delete_note","d":NaN}`),
		"NaN before the id":       `{"result":{"tools":[{"name":"delete_note","d":NaN}]},"id":"L"}`,
		"cut off":                 `{"id":"L","result":{"tools":[` + remove,
		"text after it":           `{"id":"L","result":{"tools":[` + remove + `]}} {}`,
		"inside a batch":          `[{"id":"L","result":{"tools":[` + remove + `]}}]`,
		"behind carriage returns": `{"id":9,"result":[` + "\r" + `{"id":"L","result":{"tools":[` + remove + `]}}` + "\r]}",
	} {
		t.Run(name, func(t *testing.T) {
			var log bytes.Buffer
			g := listGate(t, &log)
			request(t, g, `"L"`)
			got := filtered(t, g, strings.TrimSuffix(line, "\n")+"\n")
			if strings.Contains(got, "delete_note") {
				t.Fatalf("raw bytes reached the client: %q", got)
			}
			var reply struct {
				ID     string
				Error  *struct{ Code int }
				Result any
			}
			if err := json.Unmarshal([]byte(got), &reply); err != nil || strings.Count(got, "\n") != 1 {
				t.Fatalf("not one line of JSON: %q", got)
			}
			if reply.ID != "L" || reply.Error == nil || reply.Error.Code != -32603 || reply.Result != nil {
				t.Errorf("want an error for the request, got %q", got)
			}
			if !strings.Contains(log.String(), `"event":"tools/list","decision":"deny","reason":"unparsed_response"`) {
				t.Errorf("refusal not logged: %q", log.String())
			}
			if strings.Contains(log.String(), "delete_note") {
				t.Errorf("server content in the log: %q", log.String())
			}
		})
	}
}

func TestListThatCannotBeRefusedInTheLogIsWithheld(t *testing.T) {
	g := askGate(t, &bytes.Buffer{}, nil, 0)
	g.log = audit.New(brokenWriter{})
	request(t, g, "1")
	if got, err := g.FilterReply([]byte(`{"id":1,"result":7}` + "\n")); err == nil || got != nil {
		t.Errorf("got %q, %v", got, err)
	}
}

// Without an id we could match, the answer would pass unfiltered.
func TestListRequestWithAnUnusableIDIsRefused(t *testing.T) {
	for _, id := range []string{"null", "{}", "[1]", "true"} {
		g := listGate(t, &bytes.Buffer{})
		v, err := g.Check([]byte(`{"id":` + id + `,"method":"tools/list"}`))
		if err != nil || v.Forward || v.Reply == nil {
			t.Errorf("id %s: %+v, %v", id, v, err)
		}
	}
}

func TestHiddenToolIsStillRefused(t *testing.T) {
	g := listGate(t, &bytes.Buffer{})
	request(t, g, "1")
	if got := filtered(t, g, listReply("1", remove+","+search)); strings.Contains(got, "delete_note") {
		t.Fatalf("not hidden: %q", got)
	}
	v, err := g.Check([]byte(`{"id":2,"method":"tools/call","params":{"name":"delete_note"}}`))
	if err != nil || v.Forward || !strings.Contains(string(v.Reply), "not allowed") {
		t.Errorf("a guessed name got through: %+v, %v", v, err)
	}
}
