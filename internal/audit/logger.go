package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/TatiShayo/mcp-guard/internal/policy"
)

// Event is an OTEL/SIEM-compatible JSONL security audit record consumed by ai-siem.
type Event struct {
	Timestamp string          `json:"timestamp"`
	Source    string          `json:"source"`
	EventType string          `json:"event_type"`
	Target    string          `json:"target"`
	Decision  policy.Decision `json:"decision"`
}

type Logger struct {
	mu  sync.Mutex
	out io.Writer
}

func NewLogger(w io.Writer) *Logger {
	return &Logger{out: w}
}

func (l *Logger) Emit(eventType, target string, d policy.Decision) error {
	ev := Event{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Source:    "mcp-guard",
		EventType: eventType,
		Target:    target,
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
