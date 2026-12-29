package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func open(t *testing.T, path string) *Log {
	t.Helper()
	log, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return log
}

func write(t *testing.T, log *Log, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		if err := log.Write(Entry{Event: "tools/call", Tool: &tool, Decision: "allow"}); err != nil {
			t.Fatal(err)
		}
	}
}

func verified(t *testing.T, path string, entries int) string {
	t.Helper()
	got, err := Verify(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Entries != entries {
		t.Errorf("got %d entries, want %d", got.Entries, entries)
	}
	return got.Head
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.SplitAfter(strings.TrimSuffix(string(data), "\n"), "\n")
}

func TestUntouchedLogIsVerifiedAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	write(t, open(t, path), "a", "b")
	first := verified(t, path, 2)
	write(t, open(t, path), "c")
	if verified(t, path, 3) == first {
		t.Error("the head did not change with a new entry")
	}
	// An older head still proves that nothing before it was replaced.
	if _, err := Verify(path, first); err != nil {
		t.Error(err)
	}
}

func TestChangesAreDetected(t *testing.T) {
	tests := []struct {
		name   string
		change func(l []string) []string
		want   string
	}{
		{"edited", func(l []string) []string { l[1] = strings.Replace(l[1], `"b"`, `"x"`, 1); return l }, "line 2"},
		{"last one edited", func(l []string) []string { l[3] = strings.Replace(l[3], `"d"`, `"x"`, 1); return l }, "line 4"},
		{"removed", func(l []string) []string { return append(l[:1], l[2:]...) }, "line 2"},
		{"first one removed", func(l []string) []string { return l[1:] }, "line 1"},
		{"swapped", func(l []string) []string { l[1], l[2] = l[2], l[1]; return l }, "line 2"},
		{"repeated", func(l []string) []string { return append(l[:2], l[1:]...) }, "line 3"},
		{"entry added", func(l []string) []string {
			return append(l[:1], append([]string{`{"event":"tools/call"}` + "\n"}, l[1:]...)...)
		}, "line 2"},
		{"blank line added", func(l []string) []string { l[1] = "\n" + l[1]; return l }, "line 2"},
		{"extra text", func(l []string) []string { l[1] = " " + l[1]; return l }, "line 2"},
		{"cut off", func(l []string) []string { l[3] = l[3][:20]; return l }, "line 4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "log")
			write(t, open(t, path), "a", "b", "c", "d")
			l := lines(t, path)
			l[3] += "\n"
			if err := os.WriteFile(path, []byte(strings.Join(tt.change(l), "")), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(path, ""); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("want an error at %s, got %v", tt.want, err)
			}
			// Adding to a broken log would bury the evidence.
			if _, err := Open(path); err == nil {
				t.Error("a broken log was opened for more entries")
			}
		})
	}
}

// Entries missing from the end leave a valid chain, so only a head kept
// somewhere else can reveal it.
func TestSavedHeadRevealsAShorterOrRewrittenLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	write(t, open(t, path), "a", "b", "c")
	head := verified(t, path, 3)

	if err := os.WriteFile(path, []byte(strings.Join(lines(t, path)[:2], "")), 0o600); err != nil {
		t.Fatal(err)
	}
	verified(t, path, 2)
	if _, err := Verify(path, head); err == nil {
		t.Error("the missing entry was not noticed")
	}
	os.Remove(path)
	write(t, open(t, path), "a", "b", "c")
	if _, err := Verify(path, head); err == nil {
		t.Error("the rewritten log was not noticed")
	}
}

func TestChangesWhileRunningStopTheLog(t *testing.T) {
	changes := map[string]func(path string) error{
		"emptied": func(path string) error { return os.Truncate(path, 0) },
		"last entry removed": func(path string) error {
			return os.WriteFile(path, []byte(lines(t, path)[0]), 0o600)
		},
		"last entry replaced": func(path string) error {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			data[len(data)-5] ^= 1
			return os.WriteFile(path, data, 0o600)
		},
		"foreign entry added": func(path string) error {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(path, append(data, "{}\n"...), 0o600)
		},
		"deleted": os.Remove,
		"swapped for another file": func(path string) error {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if err := os.Remove(path); err != nil {
				return err
			}
			return os.WriteFile(path, data, 0o600)
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "log")
			log := open(t, path)
			write(t, log, "a", "b")
			if err := change(path); err != nil {
				t.Fatal(err)
			}
			if err := log.Write(Entry{Event: "tools/call"}); err == nil {
				t.Error("the change was not noticed")
			}
		})
	}
}

// Clients often start one gateway per server, and these may share a file.
func TestSeveralGatewaysCanShareALog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	var wg sync.WaitGroup
	for range 4 {
		log := open(t, path)
		wg.Go(func() {
			for range 25 {
				if err := log.Write(Entry{Event: "tools/call"}); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	verified(t, path, 100)
}

func TestLogWithoutAChainIsNotContinued(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	old := []byte(`{"time":"2026-01-01T10:00:00Z","event":"tools/call","tool":"a"}` + "\n")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Error("an old log was continued")
	}
	if data, _ := os.ReadFile(path); !bytes.Equal(data, old) {
		t.Error("the old log was changed")
	}
}

func TestVerifyNeedsAFile(t *testing.T) {
	if _, err := Verify(filepath.Join(t.TempDir(), "missing"), ""); err == nil {
		t.Error("a missing log was verified")
	}
}
