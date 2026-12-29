package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, content string) (*Policy, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestOnlyListedToolsAreAllowed(t *testing.T) {
	p, err := load(t, `{"allow": ["search_notes"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if p.Decide("search_notes") != Allow {
		t.Error("a listed tool was denied")
	}
	for _, tool := range []string{"", "write_note", "Search_Notes", "search_notes ", "search_note"} {
		if p.Decide(tool) != Deny {
			t.Errorf("%q was allowed", tool)
		}
	}
}

func TestEmptyListDeniesEverything(t *testing.T) {
	p, err := load(t, `{"allow": []}`)
	if err != nil {
		t.Fatal(err)
	}
	if p.Decide("search_notes") != Deny {
		t.Error("a tool was allowed")
	}
}

// A mistake in the file must stop the gateway, not quietly change the rules.
func TestUnclearPoliciesAreRejected(t *testing.T) {
	for _, content := range []string{
		``, `{}`, `null`, `{"allow": null}`, `{"allow": "search_notes"}`, `{"allow": [""]}`, `{"allow": [null]}`,
		`{"allow": ["a"], "deny": ["b"]}`, `{"Allow": ["a"]}`, `{"allow": ["a"], "allow": ["b"]}`, `{"allow": ["a"]} {}`,
		`{"ask": ["a"]}`, `{"allow": [], "ask": null}`, `{"allow": [], "ask": [""]}`,
		// Listing a tool twice leaves open which rule was meant.
		`{"allow": ["a"], "ask": ["a"]}`,
	} {
		if _, err := load(t, content); err == nil {
			t.Errorf("accepted %q", content)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("accepted a missing file")
	}
}

func TestToolsCanNeedApproval(t *testing.T) {
	p, err := load(t, `{"allow": ["search_notes"], "ask": ["write_note"]}`)
	if err != nil {
		t.Fatal(err)
	}
	for tool, want := range map[string]Decision{"search_notes": Allow, "write_note": Ask, "other": Deny} {
		if got := p.Decide(tool); got != want {
			t.Errorf("%s: got %q, want %q", tool, got, want)
		}
	}
}
