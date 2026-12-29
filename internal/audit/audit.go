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
	Reason   string    `json:"reason,omitempty"`   // how an approval ended
}

// Log writes one JSON object per line. Several goroutines may use it.
type Log struct {
	mu  sync.Mutex
	out *json.Encoder
}

func New(out io.Writer) *Log { return &Log{out: json.NewEncoder(out)} }

// Write adds an entry and sets its time.
func (l *Log) Write(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Time = time.Now().UTC()
	return l.out.Encode(e)
}
