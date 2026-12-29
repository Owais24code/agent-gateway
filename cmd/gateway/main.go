// Command gateway runs an MCP server and sits between it and the client.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/Owais24code/agent-gateway/internal/audit"
	"github.com/Owais24code/agent-gateway/internal/proxy"
)

// Nothing in this program may print to stdout: it carries the MCP messages.
func main() {
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: gateway <server command> [args...]")
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}

	// Clients stop a slow server with SIGTERM. Without this the gateway would
	// die alone and leave the server running.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := proxy.Client{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
	err := proxy.Run(ctx, flag.Args(), client, audit.New(os.Stderr).Observe)
	if err == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "gateway:", err)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() > 0 {
		os.Exit(exit.ExitCode())
	}
	os.Exit(1)
}
