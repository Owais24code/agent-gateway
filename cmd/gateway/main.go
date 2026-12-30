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
	verifyPath := flag.String("verify", "", "check that this log `file` was not changed, and exit")
	head := flag.String("head", "", "with -verify, also require the entry with this `hash`")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: gateway [-log file] [-policy file] [-ask-timeout time] <server command> [args...]")
		fmt.Fprintln(os.Stderr, "       gateway -verify file [-head hash]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *verifyPath != "" {
		verify(*verifyPath, *head)
		return
	}
	if flag.NArg() == 0 || *askTimeout <= 0 {
		flag.Usage()
		os.Exit(2)
	}

	log := audit.New(os.Stderr)
	if *logPath != "" {
		// The server shares our stderr and could write fake entries there. It
		// does not inherit this file, because Go closes it in child processes.
		var err error
		if log, err = audit.Open(*logPath); err != nil {
			fmt.Fprintln(os.Stderr, "gateway:", err)
			os.Exit(1)
		}
	}

	var rules *policy.Policy
	if *policyPath != "" {
		var err error
		if rules, err = policy.Load(*policyPath); err != nil {
			fmt.Fprintln(os.Stderr, "gateway:", err)
			os.Exit(1)
		}
		for _, r := range rules.Ignored() {
			fmt.Fprintf(os.Stderr, "gateway: policy warning: the rule for %q on %q is ignored, because rules can only make a tool stricter\n", r.Tool, r.Argument)
		}
	}

	// Clients stop a slow server with SIGTERM. Without this the gateway would
	// die alone and leave the server running.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := proxy.Client{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}
	g := gate.New(log, rules, approve.Dialog, *askTimeout)
	if err := g.WarnAboutPolicy(); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
	err := proxy.Run(ctx, flag.Args(), client, proxy.Rules{Check: g.Check, FilterReply: g.FilterReply})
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

// verify reports to stderr like everything else here, so that the rule about
// stdout has no exceptions.
func verify(path, head string) {
	log, err := audit.Verify(path, head)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gateway: %s: %v\n", path, err)
		os.Exit(1)
	}
	noun := "entries"
	if log.Entries == 1 {
		noun = "entry"
	}
	fmt.Fprintf(os.Stderr, "%s: %d %s, chain unbroken\nhead: %s\n", path, log.Entries, noun, log.Head)
}
