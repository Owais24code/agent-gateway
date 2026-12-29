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
	"time"

	"github.com/Owais24code/agent-gateway/internal/approve"
	"github.com/Owais24code/agent-gateway/internal/audit"
	"github.com/Owais24code/agent-gateway/internal/gate"
	"github.com/Owais24code/agent-gateway/internal/policy"
	"github.com/Owais24code/agent-gateway/internal/proxy"
)

// Nothing in this program may print to stdout: it carries the MCP messages.
func main() {
	logPath := flag.String("log", "", "append the tool call log to this `file` instead of stderr")
	policyPath := flag.String("policy", "", "allow only the tools listed in this `file`")
	askTimeout := flag.Duration("ask-timeout", 25*time.Second, "refuse a call if nobody answers within this `time`")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: gateway [-log file] [-policy file] [-ask-timeout time] <server command> [args...]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 || *askTimeout <= 0 {
		flag.Usage()
		os.Exit(2)
	}

	log := os.Stderr
	if *logPath != "" {
		// The server shares our stderr and could write fake entries there. It
		// does not inherit this file, because Go closes it in child processes.
		file, err := os.OpenFile(*logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, "gateway:", err)
			os.Exit(1)
		}
		log = file
	}

	var rules *policy.Policy
	if *policyPath != "" {
		var err error
		if rules, err = policy.Load(*policyPath); err != nil {
			fmt.Fprintln(os.Stderr, "gateway:", err)
			os.Exit(1)
		}
	}

	// Clients stop a slow server with SIGTERM. Without this the gateway would
	// die alone and leave the server running.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := proxy.Client{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
	err := proxy.Run(ctx, flag.Args(), client, gate.New(audit.New(log), rules, approve.Dialog, *askTimeout).Check)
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
