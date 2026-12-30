package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Owais24code/agent-gateway/internal/audit"
	"github.com/Owais24code/agent-gateway/internal/gate"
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
func run(t *testing.T, ctx context.Context, command []string, client Client, check func([]byte) (gate.Verdict, error)) error {
	t.Helper()
	client.Err = io.Discard
	done := make(chan error, 1)
	go func() { done <- Run(ctx, command, client, Rules{Check: check}) }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the proxy did not shut down")
		return nil
	}
}

func forward([]byte) (gate.Verdict, error) { return gate.Verdict{Forward: true}, nil }

func TestToolCallIsForwardedByteForByteAndLogged(t *testing.T) {
	var out, log bytes.Buffer
	err := run(t, t.Context(), upstream(t, "echo"),
		Client{In: strings.NewReader(toolCall), Out: &out}, gate.New(audit.New(&log), nil, nil, 0).Check)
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
		Client{In: strings.NewReader(in), Out: &out}, gate.New(audit.New(&log), nil, nil, 0).Check)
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
	err := run(t, t.Context(), upstream(t, "exit"), Client{In: in, Out: &out}, forward)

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
		Client{In: strings.NewReader(in), Out: &out}, forward)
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
		Client{In: strings.NewReader(""), Out: &out}, forward)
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
	if err := run(t, ctx, upstream(t, "ignore-eof"), Client{In: in, Out: ready}, forward); err != nil {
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
		Client{In: strings.NewReader(toolCall), Out: &out}, func([]byte) (gate.Verdict, error) { return gate.Verdict{Forward: true}, full })
	if !errors.Is(err, full) {
		t.Errorf("want the logging error, got %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("unlogged call reached the upstream: %q", out.String())
	}
}

func TestRefusedCallIsAnsweredAndNotForwarded(t *testing.T) {
	const refused, answer = "refuse me\n", "no\n"
	var out bytes.Buffer
	err := run(t, t.Context(), upstream(t, "echo"), Client{In: strings.NewReader(refused + toolCall), Out: &out},
		func(line []byte) (gate.Verdict, error) {
			if string(line) == refused {
				return gate.Verdict{Reply: []byte(answer)}, nil
			}
			return gate.Verdict{Forward: true}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != answer+toolCall {
		t.Errorf("got %q, want the answer and then the next message", out.String())
	}
}

// Answers and server output share one stream, and a mix of the two inside one
// line would break the protocol.
func TestAnswersDoNotSplitServerMessages(t *testing.T) {
	server := strings.Repeat("s", 200_000) + "\n"
	answer := strings.Repeat("a", 200_000) + "\n"
	var out bytes.Buffer
	err := run(t, t.Context(), upstream(t, "echo"),
		Client{In: strings.NewReader(strings.Repeat("refuse\n"+server, 20)), Out: &out},
		func(line []byte) (gate.Verdict, error) {
			if string(line) == "refuse\n" {
				return gate.Verdict{Reply: []byte(answer)}, nil
			}
			return gate.Verdict{Forward: true}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out.String(), server) != 20 || strings.Count(out.String(), answer) != 20 {
		t.Error("messages were mixed together or lost")
	}
}

func TestOtherMessagesPassWhileACallWaits(t *testing.T) {
	in, client := io.Pipe()
	answer := make(chan struct{})
	seen := make(chan string, 4)
	done := make(chan error, 1)
	go func() {
		done <- Run(t.Context(), upstream(t, "echo"), Client{In: in, Out: lineChan(seen), Err: io.Discard},
			Rules{Check: func(line []byte) (gate.Verdict, error) {
				if string(line) == "wait\n" {
					return gate.Verdict{Decide: func(context.Context) (gate.Verdict, error) {
						<-answer
						return gate.Verdict{Forward: true}, nil
					}}, nil
				}
				return gate.Verdict{Forward: true}, nil
			}})
	}()
	io.WriteString(client, "wait\nother\n")
	for i, want := range []string{"other\n", "wait\n"} {
		select {
		case got := <-seen:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%q never arrived", want)
		}
		if i == 0 {
			close(answer)
		}
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type lineChan chan string

func (c lineChan) Write(p []byte) (int, error) { c <- string(p); return len(p), nil }

// An open question must not outlive the session, whichever side ends it.
func TestWaitingCallIsDroppedWhenTheSessionEnds(t *testing.T) {
	for _, mode := range []string{"echo", "exit"} {
		t.Run(mode, func(t *testing.T) {
			var in io.Reader = strings.NewReader("wait\n") // the client leaves at once
			if mode == "exit" {
				pipe, client := io.Pipe()
				defer client.Close()
				go io.WriteString(client, "wait\n")
				in = pipe
			}
			var out bytes.Buffer
			var asked, dropped atomic.Bool
			run(t, t.Context(), upstream(t, mode), Client{In: in, Out: &out}, func([]byte) (gate.Verdict, error) {
				asked.Store(true)
				return gate.Verdict{Decide: func(ctx context.Context) (gate.Verdict, error) {
					<-ctx.Done()
					time.Sleep(20 * time.Millisecond) // closing a dialog takes a moment
					dropped.Store(true)
					return gate.Verdict{}, nil
				}}, nil
			})
			if asked.Load() && !dropped.Load() {
				t.Error("the proxy ended with a question still open")
			}
			if strings.Contains(out.String(), "wait") {
				t.Error("an unanswered call reached the server")
			}
		})
	}
}

func TestServerMessagesGoThroughTheFilter(t *testing.T) {
	broken := errors.New("disk full")
	for _, fail := range []bool{false, true} {
		var out bytes.Buffer
		err := Run(t.Context(), upstream(t, "echo"), Client{In: strings.NewReader("secret\nother\n"), Out: &out, Err: io.Discard},
			Rules{Check: forward, FilterReply: func(line []byte) ([]byte, error) {
				if string(line) != "secret\n" {
					return line, nil
				}
				if fail {
					return nil, broken
				}
				return []byte("filtered\n"), nil
			}})
		if fail && (!errors.Is(err, broken) || out.Len() != 0) {
			t.Errorf("want nothing sent after a failure, got %q, %v", out.String(), err)
		}
		if !fail && (err != nil || out.String() != "filtered\nother\n") {
			t.Errorf("got %q, %v", out.String(), err)
		}
	}
}
