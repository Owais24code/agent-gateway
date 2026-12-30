// Package audit records what passes through the gateway.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Entry is one log line. It has no place for tool arguments on purpose,
// because they can hold secrets.
type Entry struct {
	Time     time.Time `json:"time"`
	Event    string    `json:"event"`
	Tool     *string   `json:"tool,omitempty"`
	Decision string    `json:"decision,omitempty"` // empty without a policy
	Reason   string    `json:"reason,omitempty"`   // why, if the decision alone does not say
}

// Log writes one JSON object per line. Several goroutines may use it.
type Log struct {
	mu     sync.Mutex
	append func(Entry) error
}

// New returns a log that writes plain entries to a stream. They are not
// chained, because others may write to the same stream. Use Open for a file.
func New(out io.Writer) *Log {
	lines := json.NewEncoder(out)
	return &Log{append: func(e Entry) error { return lines.Encode(e) }}
}

// Write adds an entry and sets its time.
func (l *Log) Write(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Time = time.Now().UTC()
	return l.append(e)
}
