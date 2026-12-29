// Package audit records the tool calls that pass through the gateway.
package audit

import (
	"encoding/json"
	"io"
	"time"

	"github.com/Owais24code/agent-gateway/internal/mcp"
)

type entry struct {
	Time  time.Time `json:"time"`
	Event string    `json:"event"`
	Tool  *string   `json:"tool,omitempty"`
}

// Log writes one JSON object per line. It is not safe for concurrent use.
type Log struct{ out *json.Encoder }

func New(out io.Writer) *Log { return &Log{out: json.NewEncoder(out)} }

// Observe logs the tool calls in one line sent by the client. Arguments are
// left out on purpose, because they can hold secrets.
func (l *Log) Observe(line []byte) error {
	message, err := mcp.Read(line)
	if err != nil {
		// The server's parser may be more forgiving than ours, so a line we
		// cannot read might still be a call. Leave a mark instead of a gap.
		return l.write("unparsed_message", nil)
	}
	for _, call := range message.Calls {
		if err := l.write("tools/call", &call.Tool); err != nil {
			return err
		}
	}
	return nil
}

func (l *Log) write(event string, tool *string) error {
	return l.out.Encode(entry{Time: time.Now().UTC(), Event: event, Tool: tool})
}
