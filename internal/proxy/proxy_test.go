package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Owais24code/agent-gateway/internal/audit"
)

// The test binary doubles as the upstream server, so the tests exercise real
// processes and pipes without depending on anything being installed.
func TestMain(m *testing.M) {
	switch os.Getenv("FAKE_UPSTREAM") {
	case "":
		os.Exit(m.Run())
	case "echo":
		io.Copy(os.Stdout, os.Stdin)
	case "exit":
		io.WriteString(os.Stdout, "last words\n")
		os.Exit(3)
	case "ignore-eof":
		io.WriteString(os.Stdout, "ready\n")
		time.Sleep(time.Minute)
	}
}

const toolCall = `{ "method":"tools/call",  "id":1, "params":{"name":"search_notes","arguments":{"q":"\u00e9 é <&>"}},"jsonrpc":"2.0" }` + "\n"

func upstream(t *testing.T, mode string) []string {
	t.Helper()
	t.Setenv("FAKE_UPSTREAM", mode)
	return []string{os.Args[0]}
}

// run fails the test instead of hanging when the proxy does not shut down.
func run(t *testing.T, ctx context.Context, command []string, client Client, observe func([]byte) error) error {
	t.Helper()
	client.Err = io.Discard
	done := make(chan error, 1)
	go func() { done <- Run(ctx, command, client, observe) }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the proxy did not shut down")
		return nil
	}
}

func ignore([]byte) error { return nil }

func TestToolCallIsForwardedByteForByteAndLogged(t *testing.T) {
	var out, log bytes.Buffer
	err := run(t, t.Context(), upstream(t, "echo"),
		Client{In: strings.NewReader(toolCall), Out: &out}, audit.New(&log).Observe)
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != toolCall {
		t.Errorf("message changed\n got %q\nwant %q", out.String(), toolCall)
	}
	if !strings.Contains(log.String(), `"tool":"search_notes"`) {
		t.Errorf("call missing from log: %q", log.String())
	}
}

func TestMalformedLineDoesNotStopTheProxy(t *testing.T) {
	var out, log bytes.Buffer
	in := "{not json\n\n\xff\x00\r\n" + toolCall
	err := run(t, t.Context(), upstream(t, "echo"),
		Client{In: strings.NewReader(in), Out: &out}, audit.New(&log).Observe)
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != in {
		t.Errorf("messages changed\n got %q\nwant %q", out.String(), in)
	}
	if !strings.Contains(log.String(), `"tool":"search_notes"`) {
		t.Errorf("the call after the malformed line was not logged: %q", log.String())
	}
}

func TestUpstreamExitClosesTheProxy(t *testing.T) {
	// The client keeps its side open, as a real one would.
	in, keepOpen := io.Pipe()
	defer keepOpen.Close()

	var out bytes.Buffer
	err := run(t, t.Context(), upstream(t, "exit"), Client{In: in, Out: &out}, ignore)

	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Errorf("want the upstream's exit status 3, got %v", err)
	}
	if out.String() != "last words\n" {
		t.Errorf("output before the exit was lost: %q", out.String())
	}
}

func TestLongAndUnterminatedLinesAreForwarded(t *testing.T) {
	in := strings.Repeat("x", 5<<20) + "\nno newline at the end"
	var out bytes.Buffer
	err := run(t, t.Context(), upstream(t, "echo"),
		Client{In: strings.NewReader(in), Out: &out}, ignore)
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != in {
		t.Errorf("got %d bytes, want the same %d", out.Len(), len(in))
	}
}

func TestDisconnectStopsAnUpstreamThatIgnoresIt(t *testing.T) {
	old := disconnectGrace
	disconnectGrace = 100 * time.Millisecond
	defer func() { disconnectGrace = old }()

	var out bytes.Buffer
	start := time.Now()
	err := run(t, t.Context(), upstream(t, "ignore-eof"),
		Client{In: strings.NewReader(""), Out: &out}, ignore)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < disconnectGrace {
		t.Error("the upstream was not given time to finish")
	}
}

type notifyWriter chan struct{}

func (w notifyWriter) Write(p []byte) (int, error) {
	w <- struct{}{}
	return len(p), nil
}

func TestCancelStopsTheUpstream(t *testing.T) {
	in, keepOpen := io.Pipe()
	defer keepOpen.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	ready := make(notifyWriter, 1)
	started := make(chan struct{})
	go func() { <-ready; close(started); cancel() }()
	if err := run(t, ctx, upstream(t, "ignore-eof"), Client{In: in, Out: ready}, ignore); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	default:
		t.Error("the proxy returned before the upstream started")
	}
}

func TestCallThatCannotBeLoggedIsNotForwarded(t *testing.T) {
	full := errors.New("disk full")
	var out bytes.Buffer
	err := run(t, t.Context(), upstream(t, "echo"),
		Client{In: strings.NewReader(toolCall), Out: &out}, func([]byte) error { return full })
	if !errors.Is(err, full) {
		t.Errorf("want the logging error, got %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("unlogged call reached the upstream: %q", out.String())
	}
}
