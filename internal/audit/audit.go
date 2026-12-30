// Package audit records what passes through the gateway.
package audit

import (
	"bytes"
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Rule names a policy rule. The value it compares with is left out, because it
// says something about the arguments that matched.
type Rule struct {
	Tool     string `json:"tool"`
	Argument string `json:"argument"`
	Op       string `json:"op"`
}

// Entry is one log line. It has no place for argument values on purpose,
// because they can hold secrets.
type Entry struct {
	Time     time.Time `json:"time"`
	Event    string    `json:"event"`
	Tool     *string   `json:"tool,omitempty"`
	Decision string    `json:"decision,omitempty"` // empty without a policy
	Reason   string    `json:"reason,omitempty"`   // why, if the decision alone does not say
	Rules    []Rule    `json:"rules,omitempty"`    // argument rules behind the decision
}

// Log writes one JSON object per line. Several goroutines may use it.
type Log struct {
	mu     sync.Mutex
	append func(Entry) error
}

// New returns a log that writes plain entries to a stream. They are not
// chained, because others may write to the same stream. Use Open for a file.
func New(out io.Writer) *Log {
	return &Log{append: func(e Entry) error {
		line, err := encode(e)
		if err != nil {
			return err
		}
		_, err = out.Write(line)
		return err
	}}
}

// encode returns v as one line of JSON. Go's default would write the operators
// in rules as \u003e, which is hard to read and only matters inside HTML.
func encode(v any) ([]byte, error) {
	var line bytes.Buffer
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	return line.Bytes(), err
}

// Write adds an entry and sets its time.
func (l *Log) Write(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Time = time.Now().UTC()
	return l.append(e)
}
