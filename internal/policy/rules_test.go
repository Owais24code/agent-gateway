package policy

import (
	"encoding/json/jsontext"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustLoad(t *testing.T, content string) *Policy {
	t.Helper()
	p, err := load(t, content)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func ruleFor(t *testing.T, op, value, action string) *Policy {
	t.Helper()
	return mustLoad(t, fmt.Sprintf(`{"allow":["t"],"rules":[{"tool":"t","argument":"a","op":%q,"value":%s,"action":%q}]}`, op, value, action))
}

func TestRefundsAboveTheLimitNeedApproval(t *testing.T) {
	p := mustLoad(t, `{
		"allow": ["search_notes", "refund", "delete_file"],
		"ask": ["write_note"],
		"rules": [
			{"tool": "refund", "argument": "amount", "op": ">", "value": 50, "action": "ask"},
			{"tool": "delete_file", "argument": "path", "op": "outside", "value": "/home/user/notes", "action": "deny"}
		]
	}`)
	for args, want := range map[string]Decision{
		`{"amount":5}`: Allow, `{"amount":50}`: Allow, `{"amount":5000}`: Ask, `{"amount":50.01}`: Ask,
		// None of these can be compared, and an agent must not dodge the rule
		// by sending one.
		`{"amount":"5000"}`: Ask, `{"amount":"5"}`: Ask, `{"amount":null}`: Ask, `{"amount":true}`: Ask,
		`{"amount":[5]}`: Ask, `{"amount":{"value":5}}`: Ask,
		`{}`: Ask, ``: Ask, `null`: Ask, `[5]`: Ask, `{"customer":"x"}`: Ask,
		// Some servers would read the other key.
		`{"Amount":5}`: Ask, `{"amount":5,"AMOUNT":5000}`: Ask,
	} {
		got, rules := p.DecideCall("refund", jsontext.Value(args))
		if got != want {
			t.Errorf("%s: got %s, want %s", args, got, want)
		}
		if (want == Ask) != (len(rules) == 1) {
			t.Errorf("%s: matched rules %+v", args, rules)
		}
	}
	// Rules for one tool say nothing about another.
	if got, rules := p.DecideCall("search_notes", nil); got != Allow || rules != nil {
		t.Errorf("search_notes: %s, %v", got, rules)
	}
	if got, _ := p.DecideCall("other", nil); got != Deny {
		t.Errorf("unlisted tool: %s", got)
	}
}

func TestNumberOperators(t *testing.T) {
	for _, tt := range []struct {
		op, limit, value string
		match            bool
	}{
		{">", "10", "10", false}, {">", "10", "10.5", true}, {">", "10", "9", false},
		{">=", "10", "10", true}, {">=", "10", "9.99", false},
		{"<", "10", "10", false}, {"<", "10", "-3", true}, {"<", "10", "11", false},
		{"<=", "10", "10.0", true}, {"<=", "10", "10.01", false},
		{">", "0.1", "0.1", false}, {">", "50", "5e1", false}, {">", "50", "5.1E+1", true},
		// A float would round these to the limit.
		{">", "50", "50.00000000000000000001", true},
		{">", "9007199254740992", "9007199254740993", true},
		// Too large to work out safely, so the rule counts as matched.
		{">", "50", "1e999999999", true}, {"<", "50", "1e999999999", true}, {">", "50", "1e-999999999", true},
	} {
		got, _ := ruleFor(t, tt.op, tt.limit, "deny").DecideCall("t", jsontext.Value(`{"a":`+tt.value+`}`))
		if (got == Deny) != tt.match {
			t.Errorf("%s %s %s: got %s", tt.value, tt.op, tt.limit, got)
		}
	}
}

func TestStringOperators(t *testing.T) {
	for _, tt := range []struct {
		op, value, arg string
		match          bool
	}{
		{"contains", `"rm "`, `"sudo rm -rf"`, true}, {"contains", `"rm "`, `"ls"`, false},
		{"contains", `"rm "`, `"\u0072m x"`, true},
		{"equals", `"prod"`, `"prod"`, true}, {"equals", `"prod"`, `"production"`, false}, {"equals", `""`, `""`, true},
		{"contains", `"5"`, `5`, true}, {"equals", `"prod"`, `["dev"]`, true}, {"equals", `"prod"`, `null`, true},
	} {
		got, _ := ruleFor(t, tt.op, tt.value, "deny").DecideCall("t", jsontext.Value(`{"a":`+tt.arg+`}`))
		if (got == Deny) != tt.match {
			t.Errorf("%s %s %s: got %s", tt.arg, tt.op, tt.value, got)
		}
	}
}

func TestPathsMustStayInsideTheDirectory(t *testing.T) {
	// The temporary folder is itself behind a symlink on macOS.
	base := t.TempDir()
	notes := filepath.Join(base, "notes")
	for _, dir := range []string{notes + "/sub", base + "/notes-old", base + "/private/deep"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		notes + "/out": base + "/private", notes + "/deep": base + "/private/deep", notes + "/rel": "../private",
		notes + "/dangling": base + "/nowhere", notes + "/loop": notes + "/loop",
		notes + "/in": notes + "/sub", base + "/alias": notes,
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(notes+"/a.md", nil, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, dir := range []string{notes, notes + "/", base + "/alias"} {
		value, _ := jsontext.AppendQuote(nil, dir)
		p := ruleFor(t, "outside", string(value), "deny")
		for path, inside := range map[string]bool{
			notes + "/a.md": true, notes + "/new/b.md": true, notes + "/sub/../a.md": true, notes + "/in/x": true,
			notes + "/out/../notes/a.md": true,
			notes + "//sub/./x":          true, base + "/alias/a.md": true, notes + "/..a": true,
			notes + "/../private/x": false, notes + "/sub/../../private": false, notes + "/new/../../private": false,
			notes + "/out/x": false, notes + "/out": false, notes + "/rel/x": false, notes + "/dangling": false, notes + "/loop/x": false,
			// The system follows the link before "..", but some programs shorten
			// the path first. Both readings have to stay inside.
			notes + "/deep/../x": false,
			// Deleting or moving the directory itself is not a change inside it.
			notes: false, notes + "/": false, notes + "/sub/..": false,
			base + "/notes-old/x": false, base: false, "/": false, "/etc/passwd": false,
			notes + "/a.md/x": false, notes + "/a\x00b": false,
			// Only the server knows what these are relative to.
			"a.md": false, "../a.md": false, "~/a.md": false, "file://" + notes + "/a.md": false, "": false,
		} {
			arg, _ := jsontext.AppendQuote(nil, path)
			got, _ := p.DecideCall("t", jsontext.Value(`{"a":`+string(arg)+`}`))
			if (got == Allow) != inside {
				t.Errorf("dir %q, path %q: got %s", dir, strings.ReplaceAll(path, base, "BASE"), got)
			}
		}
		if got, _ := p.DecideCall("t", jsontext.Value(`{"a":7}`)); got != Deny {
			t.Error("a number passed as a path")
		}
	}
}

func TestTheStrictestMatchingRuleWins(t *testing.T) {
	p := mustLoad(t, `{"allow":["t"],"ask":["u"],"rules":[
		{"tool":"t","argument":"a","op":">","value":10,"action":"ask"},
		{"tool":"t","argument":"a","op":">","value":100,"action":"deny"},
		{"tool":"t","argument":"b","op":"equals","value":"x","action":"ask"},
		{"tool":"u","argument":"a","op":">","value":10,"action":"deny"},
		{"tool":"u","argument":"b","op":"equals","value":"x","action":"ask"}
	]}`)
	for _, tt := range []struct {
		tool, args string
		want       Decision
		rules      int
	}{
		{"t", `{"a":1,"b":"y"}`, Allow, 0}, {"t", `{"a":11,"b":"y"}`, Ask, 1}, {"t", `{"a":11,"b":"x"}`, Ask, 2},
		{"t", `{"a":101,"b":"x"}`, Deny, 1},
		{"u", `{"a":1,"b":"y"}`, Ask, 0}, {"u", `{"a":1,"b":"x"}`, Ask, 1}, {"u", `{"a":11,"b":"x"}`, Deny, 1},
	} {
		got, rules := p.DecideCall(tt.tool, jsontext.Value(tt.args))
		if got != tt.want || len(rules) != tt.rules {
			t.Errorf("%s %s: got %s with %d rules, want %s with %d", tt.tool, tt.args, got, len(rules), tt.want, tt.rules)
		}
	}
}

func TestRulesCannotRelaxTheDefault(t *testing.T) {
	p := mustLoad(t, `{"allow":["t"],"ask":["u"],"rules":[
		{"tool":"u","argument":"a","op":"<","value":10,"action":"allow"},
		{"tool":"t","argument":"a","op":">","value":10,"action":"ask"}
	]}`)
	if got, rules := p.DecideCall("u", jsontext.Value(`{"a":1}`)); got != Ask || rules != nil {
		t.Errorf("got %s, %v", got, rules)
	}
	if ignored := p.Ignored(); len(ignored) != 1 || ignored[0].Tool != "u" {
		t.Errorf("want a warning about one rule, got %+v", ignored)
	}
}

func TestUnclearRulesAreRejected(t *testing.T) {
	good := map[string]string{"tool": `"t"`, "argument": `"a"`, "op": `">"`, "value": `5`, "action": `"ask"`}
	build := func(change map[string]string) string {
		var fields []string
		for key, value := range good {
			if v, ok := change[key]; ok {
				value = v
			}
			if value != "" {
				fields = append(fields, fmt.Sprintf("%q:%s", key, value))
			}
		}
		if extra, ok := change["extra"]; ok {
			fields = append(fields, extra)
		}
		return `{"allow":["t"],"ask":["u"],"rules":[{` + strings.Join(fields, ",") + `}]}`
	}
	mustLoad(t, build(nil))
	for name, change := range map[string]map[string]string{
		"no tool": {"tool": ""}, "no argument": {"argument": ""}, "no op": {"op": ""}, "no value": {"value": ""}, "no action": {"action": ""},
		"tool without a default": {"tool": `"other"`}, "unknown op": {"op": `"=="`}, "op in another case": {"op": `"Outside"`, "value": `"/x"`},
		"unknown action": {"action": `"block"`}, "empty argument": {"argument": `""`}, "null value": {"value": `null`},
		"text for a number": {"value": `"50"`}, "number for text": {"op": `"contains"`},
		"empty text matches everything": {"op": `"contains"`, "value": `""`},
		"relative directory":            {"op": `"outside"`, "value": `"notes"`}, "home shortcut": {"op": `"outside"`, "value": `"~/notes"`},
		"number out of range": {"value": `1e999999999`}, "extra key": {"extra": `"unit":"USD"`},
		// A rule that would be ignored still has to make sense.
		"broken rule that relaxes": {"action": `"allow"`, "op": `"nope"`},
	} {
		_, err := load(t, build(change))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "policy") {
			t.Errorf("%s: unclear error %v", name, err)
		}
	}
	for _, content := range []string{`{"allow":["t"],"rules":null}`, `{"allow":["t"],"rules":{}}`, `{"allow":["t"],"rules":[null]}`} {
		if _, err := load(t, content); err == nil {
			t.Errorf("accepted %s", content)
		}
	}
	if _, err := load(t, build(map[string]string{"tool": `"other"`})); err == nil || !strings.Contains(err.Error(), `rule 1`) || !strings.Contains(err.Error(), `"other"`) {
		t.Errorf("the error does not say which rule and tool: %v", err)
	}
}

func TestPoliciesWithoutRulesDecideByNameOnly(t *testing.T) {
	p := mustLoad(t, `{"allow":["a"],"ask":["b"]}`)
	for tool, want := range map[string]Decision{"a": Allow, "b": Ask, "c": Deny} {
		for _, args := range []string{``, `null`, `{"amount":5000}`, `[1]`} {
			if got, rules := p.DecideCall(tool, jsontext.Value(args)); got != want || rules != nil {
				t.Errorf("%s %s: got %s, %v", tool, args, got, rules)
			}
		}
	}
	if p.Ignored() != nil {
		t.Error("a warning without rules")
	}
}
