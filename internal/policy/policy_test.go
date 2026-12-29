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
	if !p.Allows("search_notes") {
		t.Error("a listed tool was denied")
	}
	for _, tool := range []string{"", "write_note", "Search_Notes", "search_notes ", "search_note"} {
		if p.Allows(tool) {
			t.Errorf("%q was allowed", tool)
		}
	}
}

func TestEmptyListDeniesEverything(t *testing.T) {
	p, err := load(t, `{"allow": []}`)
	if err != nil {
		t.Fatal(err)
	}
	if p.Allows("search_notes") {
		t.Error("a tool was allowed")
	}
}

// A mistake in the file must stop the gateway, not quietly change the rules.
func TestUnclearPoliciesAreRejected(t *testing.T) {
	for _, content := range []string{
		``, `{}`, `null`, `{"allow": null}`, `{"allow": "search_notes"}`, `{"allow": [""]}`, `{"allow": [null]}`,
		`{"allow": ["a"], "deny": ["b"]}`, `{"Allow": ["a"]}`, `{"allow": ["a"], "allow": ["b"]}`, `{"allow": ["a"]} {}`,
	} {
		if _, err := load(t, content); err == nil {
			t.Errorf("accepted %q", content)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("accepted a missing file")
	}
}
