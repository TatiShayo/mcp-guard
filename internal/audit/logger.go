// Package audit writes JSONL security events.
package audit

import (
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/TatiShayo/mcp-guard/internal/policy"
)

// Bounds on attacker-influenced fields, so one request cannot write a line that
// a log consumer chokes on.
const (
	maxTarget = 512
	maxReason = 1024
)

// Event is an OTEL/SIEM-compatible JSONL security audit record consumed by ai-siem.
type Event struct {
	Timestamp string          `json:"timestamp"`
	Source    string          `json:"source"`
	EventType string          `json:"event_type"`
	Client    string          `json:"client,omitempty"`
	Target    string          `json:"target"`
	Decision  policy.Decision `json:"decision"`
}

// Logger serialises events to one writer.
type Logger struct {
	mu  sync.Mutex
	out io.Writer
}

// NewLogger writes events to w.
func NewLogger(w io.Writer) *Logger {
	return &Logger{out: w}
}

// Emit records a decision.
func (l *Logger) Emit(eventType, target string, d policy.Decision) error {
	return l.EmitFrom("", eventType, target, d)
}

// EmitFrom records a decision along with the caller's network address.
func (l *Logger) EmitFrom(client, eventType, target string, d policy.Decision) error {
	d.Reason = truncate(d.Reason, maxReason)
	ev := Event{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Source:    "mcp-guard",
		EventType: eventType,
		Client:    client,
		Target:    truncate(target, maxTarget),
		Decision:  d,
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err = l.out.Write(append(b, '\n'))
	return err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}
