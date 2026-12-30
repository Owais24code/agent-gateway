// Package proxy runs an MCP server and relays messages between it and a client.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/Owais24code/agent-gateway/internal/gate"
)

// A server should exit by itself once its input closes. This is how long it
// gets to finish its work before it is told to stop.
var disconnectGrace = 5 * time.Second

// killDelay is short because MCP clients also lose patience: if they kill the
// gateway first, nobody is left to stop the server.
const killDelay = time.Second

// Client is the side that started the gateway.
type Client struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer // receives the server's own stderr
}

// Rules decide what passes. An error from either function stops the proxy
// without passing on that line.
type Rules struct {
	// Check decides on each client line before it is forwarded.
	Check func([]byte) (gate.Verdict, error)
	// FilterReply returns what the client gets for a server line. If it is nil,
	// server lines pass unchanged.
	FilterReply func([]byte) ([]byte, error)
}

// Run starts command and relays lines both ways until either side is done.
//
// If the server exits first, Run returns its exit error, if any. A read from
// client.In may still be blocked then, so the caller is expected to exit.
func Run(ctx context.Context, command []string, client Client, rules Rules) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = killDelay
	cmd.Stderr = client.Err

	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	// Going through our own pipe lets cmd.Wait finish even when a grandchild
	// inherited the server's stdout and keeps it open.
	serverOut, serverOutWriter := io.Pipe()
	cmd.Stdout = serverOutWriter

	if err := cmd.Start(); err != nil {
		return err
	}

	// Read here because the goroutine below can outlive Run.
	grace := disconnectGrace
	clientOut := &lineWriter{out: client.Out}
	toServer := &lineWriter{out: serverIn}
	questions := newTasks(ctx)
	// A dialog left on screen after the session would ask about nothing.
	defer questions.stop()

	act := func(line []byte, verdict gate.Verdict) error {
		if verdict.Reply != nil {
			if _, err := clientOut.Write(verdict.Reply); err != nil {
				cancel(err)
				return err
			}
		}
		if !verdict.Forward {
			return nil
		}
		_, err := toServer.Write(line)
		return err
	}

	go func() {
		// An error here means one side is gone, which is a normal ending. The
		// exceptions call cancel themselves.
		_ = pump(client.In, func(line []byte) error {
			verdict, err := rules.Check(line)
			if err != nil {
				cancel(err)
				return err
			}
			if verdict.Decide == nil {
				return act(line, verdict)
			}
			// People are slow. Waiting here would hold up every other message.
			questions.start(func(ctx context.Context) {
				verdict, err := verdict.Decide(ctx)
				if err != nil {
					cancel(err)
					return
				}
				_ = act(line, verdict)
			})
			return nil
		})
		questions.stop()
		serverIn.Close()
		select {
		case <-time.After(grace):
			cancel(nil)
		case <-ctx.Done():
		}
	}()

	relayed := make(chan struct{})
	go func() {
		defer close(relayed)
		err := pump(serverOut, func(line []byte) error {
			if rules.FilterReply != nil {
				var err error
				if line, err = rules.FilterReply(line); err != nil {
					return err
				}
			}
			_, err := clientOut.Write(line)
			return err
		})
		if err != nil {
			serverOut.CloseWithError(err)
			cancel(err)
		}
	}()

	err = cmd.Wait()
	serverOutWriter.Close()
	<-relayed

	if ctx.Err() != nil {
		// We stopped the server, so its exit status says nothing useful.
		if cause := context.Cause(ctx); !errors.Is(cause, context.Canceled) {
			return cause
		}
		return nil
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		return nil
	}
	return err
}

// tasks runs functions in the background until it is stopped.
type tasks struct {
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	stopped bool
	running sync.WaitGroup
}

func newTasks(parent context.Context) *tasks {
	ctx, cancel := context.WithCancel(parent)
	return &tasks{ctx: ctx, cancel: cancel}
}

func (t *tasks) start(f func(context.Context)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.stopped {
		t.running.Go(func() { f(t.ctx) })
	}
}

// stop cancels what is running and waits for it to finish.
func (t *tasks) stop() {
	t.mu.Lock()
	t.stopped = true
	t.mu.Unlock()
	t.cancel()
	t.running.Wait()
}

// lineWriter keeps lines from different goroutines from mixing. Each call
// writes one whole line.
type lineWriter struct {
	mu  sync.Mutex
	out io.Writer
}

func (w *lineWriter) Write(line []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.Write(line)
}

// pump hands over whole lines, including their endings, without changing them.
// bufio.Scanner is avoided because it limits line length and drops endings.
func pump(src io.Reader, handle func([]byte) error) error {
	lines := bufio.NewReader(src)
	for {
		line, readErr := lines.ReadBytes('\n')
		if len(line) > 0 {
			if err := handle(line); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}
