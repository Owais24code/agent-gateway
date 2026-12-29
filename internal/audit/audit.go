// Package audit records the tool calls that pass through the gateway.
package audit

import (
	"bytes"
	"encoding/json"
	"io"
	"time"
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
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil
	}
	if line[0] != '[' {
		return l.observeMessage(line)
	}
	// Older MCP revisions allow several messages in one array. Ignoring
	// arrays would let calls through without a trace.
	var batch []json.RawMessage
	if json.Unmarshal(line, &batch) != nil {
		return l.write("unparsed_message", nil)
	}
	for _, message := range batch {
		if err := l.observeMessage(message); err != nil {
			return err
		}
	}
	return nil
}

func (l *Log) observeMessage(message []byte) error {
	fields, ok := object(message)
	if !ok {
		// The upstream's parser may be more forgiving than ours, so a line we
		// cannot read might still be a call. Leave a mark instead of a gap.
		return l.write("unparsed_message", nil)
	}
	if text(fields["method"]) != "tools/call" {
		return nil
	}
	params, _ := object(fields["params"])
	tool := text(params["name"])
	return l.write("tools/call", &tool)
}

func (l *Log) write(event string, tool *string) error {
	return l.out.Encode(entry{Time: time.Now().UTC(), Event: event, Tool: tool})
}

// object decodes into a map because struct fields match keys in any case. A
// decoy "Method" key could then hide the real one from the log.
func object(data []byte) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	err := json.Unmarshal(data, &fields)
	return fields, err == nil
}

func text(data []byte) string {
	var s string
	if json.Unmarshal(data, &s) != nil {
		return ""
	}
	return s
}
