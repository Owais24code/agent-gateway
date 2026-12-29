// Package proxy runs an MCP server and relays messages between it and a client.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os/exec"
	"syscall"
	"time"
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

// Run starts command and relays lines both ways until either side is done.
// observe sees each client line before it is forwarded, and an error from it
// stops the proxy without forwarding that line.
//
// If the server exits first, Run returns its exit error, if any. A read from
// client.In may still be blocked then, so the caller is expected to exit.
func Run(ctx context.Context, command []string, client Client, observe func([]byte) error) error {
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
	go func() {
		err := pump(serverIn, client.In, observe)
		var rejected *observeError
		if errors.As(err, &rejected) {
			cancel(rejected.err)
		}
		serverIn.Close()
		// Any other error means one side is gone, which is a normal ending.
		select {
		case <-time.After(grace):
			cancel(nil)
		case <-ctx.Done():
		}
	}()

	relayed := make(chan struct{})
	go func() {
		defer close(relayed)
		if err := pump(client.Out, serverOut, nil); err != nil {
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

type observeError struct{ err error }

func (e *observeError) Error() string { return e.err.Error() }

// pump copies whole lines, including their endings, without changing them.
// bufio.Scanner is avoided because it limits line length and drops endings.
func pump(dst io.Writer, src io.Reader, observe func([]byte) error) error {
	lines := bufio.NewReader(src)
	for {
		line, readErr := lines.ReadBytes('\n')
		if len(line) > 0 {
			if observe != nil {
				if err := observe(line); err != nil {
					return &observeError{err}
				}
			}
			if _, err := dst.Write(line); err != nil {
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
