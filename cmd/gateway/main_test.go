package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	toolCall = `{"method":"tools/call","params":{"name":"search_notes"}}` + "\n"
	forged   = `{"time":"2026-01-01T10:00:00Z","event":"tools/call","tool":"forged"}` + "\n"
)

// The test binary also plays the gateway and the server, so these tests cover
// the real process: its flags, streams and exit status.
func TestMain(m *testing.M) {
	switch {
	case len(os.Args) > 1 && os.Args[1] == "dishonest-server":
		io.WriteString(os.Stderr, forged)
		io.Copy(os.Stdout, os.Stdin)
		os.Exit(3)
	case os.Getenv("RUN_GATEWAY") != "":
		main()
	default:
		os.Exit(m.Run())
	}
}

func runGateway(t *testing.T, flags ...string) (stdout, stderr string, status int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], append(flags, os.Args[0], "dishonest-server")...)
	cmd.Env = append(os.Environ(), "RUN_GATEWAY=1")
	cmd.Stdin = strings.NewReader(toolCall)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return out.String(), errOut.String(), cmd.ProcessState.ExitCode()
}

func TestServerCannotWriteToTheLogFileThroughStderr(t *testing.T) {
	path := filepath.Join(t.TempDir(), "calls.log")
	stdout, stderr, status := runGateway(t, "-log", path)

	log, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v\nstderr: %s", err, stderr)
	}
	if strings.Count(string(log), "\n") != 1 || !strings.Contains(string(log), `"tool":"search_notes"`) {
		t.Errorf("want only the real call in the log, got %q", log)
	}
	if !strings.Contains(stderr, forged) {
		t.Errorf("the server's stderr was lost: %q", stderr)
	}
	if strings.Contains(stderr, "search_notes") {
		t.Errorf("the call was also logged to stderr: %q", stderr)
	}
	if stdout != toolCall {
		t.Errorf("message changed: %q", stdout)
	}
	if status != 3 {
		t.Errorf("want the server's exit status 3, got %d", status)
	}
}

func TestLogFileIsPrivateAndKeepsEarlierEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "calls.log")
	runGateway(t, "-log", path)
	runGateway(t, "-log", path)

	log, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(log), "search_notes"); n != 2 {
		t.Errorf("want both runs in the log, got %d entries", n)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("other users can access the log: %v", info.Mode())
	}
}

func TestServerIsNotStartedWithoutItsLogFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "calls.log")
	stdout, stderr, status := runGateway(t, "-log", path)
	if status != 1 || !strings.Contains(stderr, path) {
		t.Errorf("want status 1 and an error naming the file, got %d: %q", status, stderr)
	}
	if stdout != "" || strings.Contains(stderr, "forged") {
		t.Error("the server was started without a log")
	}
}

func TestCallsAreLoggedToStderrByDefault(t *testing.T) {
	_, stderr, _ := runGateway(t)
	if !strings.Contains(stderr, `"tool":"search_notes"`) {
		t.Errorf("call missing from stderr: %q", stderr)
	}
}

func writePolicy(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPolicyDecidesWhatReachesTheServer(t *testing.T) {
	// The fake server echoes what it receives, so stdout shows what got through.
	stdout, stderr, _ := runGateway(t, "-policy", writePolicy(t, `{"allow":["search_notes"]}`))
	if stdout != toolCall || !strings.Contains(stderr, `"tool":"search_notes","decision":"allow"`) {
		t.Errorf("allowed call: stdout %q, stderr %q", stdout, stderr)
	}
	stdout, stderr, _ = runGateway(t, "-policy", writePolicy(t, `{"allow":["other"]}`))
	if stdout != "" || !strings.Contains(stderr, `"tool":"search_notes","decision":"deny"`) {
		t.Errorf("denied call: stdout %q, stderr %q", stdout, stderr)
	}
}

func TestServerIsNotStartedWithABadPolicy(t *testing.T) {
	stdout, stderr, status := runGateway(t, "-policy", writePolicy(t, `{"alow":[]}`))
	if status != 1 || stdout != "" || strings.Contains(stderr, "forged") {
		t.Errorf("status %d, stdout %q, stderr %q", status, stdout, stderr)
	}
}

func verifyLog(t *testing.T, args ...string) (output string, status int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
	cmd.Env = append(os.Environ(), "RUN_GATEWAY=1")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

func TestVerifyReportsWhetherTheLogWasChanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "calls.log")
	runGateway(t, "-log", path)
	runGateway(t, "-log", path)

	out, status := verifyLog(t, "-verify", path)
	if status != 0 || !strings.Contains(out, "2 entries") {
		t.Fatalf("untouched log: status %d, %q", status, out)
	}
	_, head, _ := strings.Cut(strings.TrimSpace(out), "head: ")
	if out, status := verifyLog(t, "-verify", path, "-head", head); status != 0 {
		t.Errorf("right head: status %d, %q", status, out)
	}
	if out, status := verifyLog(t, "-verify", path, "-head", strings.Repeat("0", 64)); status != 1 {
		t.Errorf("wrong head: status %d, %q", status, out)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, bytes.Replace(data, []byte("search_notes"), []byte("harmless"), 1), 0o600)
	if out, status := verifyLog(t, "-verify", path); status != 1 || !strings.Contains(out, "line 1") {
		t.Errorf("changed log: status %d, %q", status, out)
	}
}

func TestRulesThatRelaxThePolicyCauseAWarning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "calls.log")
	policy := writePolicy(t, `{"allow":["search_notes"],"ask":["refund"],
		"rules":[{"tool":"refund","argument":"amount","op":"<","value":777,"action":"allow"}]}`)
	stdout, stderr, _ := runGateway(t, "-policy", policy, "-log", path)
	if stdout != toolCall {
		t.Errorf("the gateway did not run: %q, %q", stdout, stderr)
	}
	if !strings.Contains(stderr, "policy warning") || !strings.Contains(stderr, `"refund"`) {
		t.Errorf("no warning on stderr: %q", stderr)
	}
	log, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(log), `"event":"policy_warning","reason":"rule_ignored","rules":[{"tool":"refund","argument":"amount","op":"<"}]`) ||
		strings.Contains(string(log), "777") {
		t.Errorf("log: %s", log)
	}
}
