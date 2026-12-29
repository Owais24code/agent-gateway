// Package approve asks a person whether a tool call may run.
package approve

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Owais24code/agent-gateway/internal/mcp"
)

// ErrTooLong means the call does not fit in the dialog. Showing only part of it
// would let the rest through unseen.
var ErrTooLong = errors.New("the call is too long to show in full")

// A macOS dialog cannot scroll, so these keep it within a small laptop screen.
// They come from measuring real dialogs: a row is 16 points high and holds
// about 34 characters of normal text, or 19 of the widest letters.
const (
	maxRows  = 36
	rowWidth = 32
)

// The text is passed as an argument and never becomes part of the script. Deny
// is the default, so a stray Return key does not approve anything.
const script = `on run argv
	activate
	display dialog (item 1 of argv) with title "Agent gateway" buttons {"Allow", "Deny"} default button "Deny" cancel button "Deny" with icon caution
end run`

// Dialog shows the call in a macOS dialog and reports whether the person
// allowed it. The dialog closes when ctx ends.
func Dialog(ctx context.Context, call mcp.Call) (bool, error) {
	text, err := describe(call)
	if err != nil {
		return false, err
	}
	if runtime.GOOS != "darwin" {
		return false, errors.New("approval dialogs need macOS")
	}
	// The full path keeps a fake osascript elsewhere in PATH from answering.
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", script, text)
	cmd.WaitDelay = time.Second
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		// AppleScript reports the cancel button as error -128.
		if strings.Contains(errOut.String(), "(-128)") {
			return false, nil
		}
		return false, fmt.Errorf("show dialog: %w", err)
	}
	return strings.TrimSpace(out.String()) == "button returned:Allow", nil
}

func describe(call mcp.Call) (string, error) {
	rows := []string{"An agent wants to run:", "", visible(call.Tool)}
	var args map[string]jsontext.Value
	switch err := json.Unmarshal(call.Args, &args); {
	case len(call.Args) == 0 || err == nil && len(args) == 0:
		rows = append(rows, "  (no arguments)")
	case err != nil:
		rows = append(rows, value(call.Args)...)
	default:
		for _, name := range slices.Sorted(maps.Keys(args)) {
			rows = append(rows, "  "+visible(name)+":")
			rows = append(rows, value(args[name])...)
		}
	}

	height := 0
	for _, row := range rows {
		height += 1 + width(row)/rowWidth
	}
	if height > maxRows {
		return "", ErrTooLong
	}
	return strings.Join(rows, "\n"), nil
}

// width overestimates a little, because refusing a call that would have fit is
// better than hiding part of one that does not.
func width(row string) int {
	n := 0
	for _, r := range row {
		n++
		if r > unicode.MaxASCII || unicode.IsUpper(r) || strings.ContainsRune("mw@%", r) {
			n++
		}
	}
	return n
}

// value puts a margin before each line, so text in an argument cannot pose as
// another argument or as part of the question.
func value(v jsontext.Value) []string {
	var s string
	if v.Kind() != '"' || json.Unmarshal(v, &s) != nil {
		// Formatting undoes needless escapes, which could make text unreadable.
		v = v.Clone()
		v.Format()
		s = string(v)
	}
	var rows []string
	for line := range strings.SplitSeq(s, "\n") {
		rows = append(rows, "    | "+visible(line))
	}
	return rows
}

// visible spells out characters that could hide or reorder text.
func visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			quoted := strconv.QuoteRune(r)
			b.WriteString(quoted[1 : len(quoted)-1])
		}
	}
	return b.String()
}
