package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// ToolDefinition represents an MCP tool descriptor advertised by an upstream server.
type ToolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	// Extra holds every other field (annotations, outputSchema, title, ...) so
	// that changing any of them is detected and all of them are scanned.
	Extra map[string]json.RawMessage `json:"-"`
}

// UnmarshalJSON keeps unknown fields in Extra.
func (t *ToolDefinition) UnmarshalJSON(data []byte) error {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	*t = ToolDefinition{InputSchema: all["inputSchema"]}
	for field, dst := range map[string]*string{"name": &t.Name, "description": &t.Description} {
		if raw, ok := all[field]; ok {
			if err := json.Unmarshal(raw, dst); err != nil {
				return err
			}
		}
	}
	delete(all, "name")
	delete(all, "description")
	delete(all, "inputSchema")
	if len(all) > 0 {
		t.Extra = all
	}
	return nil
}

// fields returns the whole definition as generic values.
func (t ToolDefinition) fields() (map[string]any, error) {
	m := map[string]any{"name": t.Name, "description": t.Description}
	raws := map[string]json.RawMessage{"inputSchema": t.InputSchema}
	for k, v := range t.Extra {
		raws[k] = v
	}
	for k, raw := range raws {
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		v, err := decodeJSON(raw)
		if err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, nil
}

// HashTool computes a SHA-256 fingerprint over canonical JSON of the whole
// definition, so key order and whitespace do not matter but any value does.
func HashTool(t ToolDefinition) string {
	m, err := t.fields()
	var canonical []byte
	if err == nil {
		canonical, err = json.Marshal(m) // map keys are sorted
	}
	if err != nil {
		canonical = append([]byte("invalid:"), t.InputSchema...)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// ScanTool looks for poisoning in every string of a definition.
func ScanTool(t ToolDefinition) *Decision {
	m, err := t.fields()
	if err != nil {
		return block("MCP-001", "high", fwPoisoning, "tool %q has a schema that is not valid JSON", t.Name)
	}
	if poisoned(m, 0) {
		return block("MCP-001", "critical", fwPoisoning, "tool poisoning or hidden Unicode in the definition of tool %q", t.Name)
	}
	return nil
}

func poisoned(v any, depth int) bool {
	if depth > maxArgDepth {
		return true
	}
	switch val := v.(type) {
	case string:
		return hasHiddenUnicode(val) || toolPoisoningRe.MatchString(val)
	case []any:
		for _, item := range val {
			if poisoned(item, depth+1) {
				return true
			}
		}
	case map[string]any:
		for k, item := range val {
			if poisoned(k, depth+1) || poisoned(item, depth+1) {
				return true
			}
		}
	}
	return false
}

type pinKey struct{ server, tool string }

type pinRecord struct {
	ServerID string `json:"server_id"`
	ToolName string `json:"tool_name"`
	SHA256   string `json:"sha256"`
	Tainted  bool   `json:"tainted,omitempty"`
	Pending  bool   `json:"pending,omitempty"`
}

type pin struct {
	hash    string
	tainted bool
	pending bool // seen but never approved: calls are refused
}

// maxPending bounds the memory an unauthenticated caller can make us hold.
const maxPending = 10000

// PinStore tracks SHA-256 hashes of approved MCP tool definitions to detect Rug Pulls.
type PinStore struct {
	mu   sync.RWMutex
	pins map[pinKey]pin
	path string

	pending int
	// overflow is set once a quarantined tool could not be remembered. From
	// then on unknown tools are refused, so that losing track fails closed.
	overflow bool
}

// NewPinStore returns an in-memory store.
func NewPinStore() *PinStore {
	return &PinStore{pins: make(map[pinKey]pin)}
}

// OpenPinStore loads pins from path (if it exists) and saves changes back to it.
func OpenPinStore(path string) (*PinStore, error) {
	p := NewPinStore()
	p.path = path
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	var records []pinRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, err
	}
	for _, r := range records {
		p.pins[pinKey{r.ServerID, r.ToolName}] = pin{r.SHA256, r.Tainted, r.Pending}
		if r.Pending {
			p.pending++
		}
	}
	return p, nil
}

// saveLocked writes the store atomically. The caller holds p.mu.
func (p *PinStore) saveLocked() error {
	if p.path == "" {
		return nil
	}
	records := make([]pinRecord, 0, len(p.pins))
	for k, v := range p.pins {
		records = append(records, pinRecord{k.server, k.tool, v.hash, v.tainted, v.pending})
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].ServerID != records[j].ServerID {
			return records[i].ServerID < records[j].ServerID
		}
		return records[i].ToolName < records[j].ToolName
	})
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p.path), ".pins-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p.path)
}

// VerifyOrPin checks a tool definition against pinned hashes and returns a
// Decision. Whatever it refuses, CheckCall goes on refusing until approval.
func (p *PinStore) VerifyOrPin(serverID string, tool ToolDefinition, quarantineNew bool) Decision {
	scan := ScanTool(tool)
	key := pinKey{serverID, tool.Name}
	hash := HashTool(tool)

	p.mu.Lock()
	defer p.mu.Unlock()

	existing, ok := p.pins[key]
	approved := ok && !existing.pending

	if approved && existing.hash != hash {
		// Calls to this tool stay blocked until someone approves it again.
		existing.tainted = true
		p.pins[key] = existing
		_ = p.saveLocked() // the in-memory taint applies even if the disk write fails
	}
	if scan != nil {
		if !approved {
			p.quarantineLocked(key, hash)
		}
		return *scan
	}

	switch {
	case approved && existing.hash != hash:
		return *block("MCP-003", "critical", fwRugPull, "RUG PULL DETECTED: tool %q definition changed (pinned %.12s, got %.12s)", tool.Name, existing.hash, hash)
	case approved && existing.tainted:
		return *block("MCP-003", "critical", fwRugPull, "tool %q is tainted after a previous change; re-approve it", tool.Name)
	case approved:
		return Decision{Allowed: true, RuleID: "MCP-OK", Reason: "hash verified", Severity: "info"}
	case quarantineNew:
		p.quarantineLocked(key, hash)
		return *block("MCP-002", "medium", fwRugPull, "unapproved tool %q from server %q placed in quarantine pending approval (sha256=%s)", tool.Name, serverID, hash[:12])
	}

	p.pins[key] = pin{hash: hash}
	if err := p.saveLocked(); err != nil {
		delete(p.pins, key)
		return *block("MCP-002", "medium", fwRugPull, "could not persist pin for tool %q", tool.Name)
	}
	return Decision{Allowed: true, RuleID: "MCP-OK", Reason: "pinned new tool", Severity: "info"}
}

// quarantineLocked remembers an unapproved definition so CheckCall refuses it.
func (p *PinStore) quarantineLocked(key pinKey, hash string) {
	existing, ok := p.pins[key]
	if ok && existing.hash == hash {
		return
	}
	if !ok {
		if p.pending >= maxPending {
			p.overflow = true
			return
		}
		p.pending++
	}
	p.pins[key] = pin{hash: hash, pending: true}
	_ = p.saveLocked() // the in-memory quarantine applies even if the disk write fails
}

// Approve explicitly pins a tool hash (lifting quarantine or a rug-pull block).
// Call Save afterwards to learn whether it reached disk.
func (p *PinStore) Approve(serverID string, tool ToolDefinition) string {
	hash := HashTool(tool)
	p.mu.Lock()
	key := pinKey{serverID, tool.Name}
	if p.pins[key].pending {
		p.pending--
	}
	p.pins[key] = pin{hash: hash}
	p.mu.Unlock()
	return hash
}

// Save persists the store if it is file-backed.
func (p *PinStore) Save() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.saveLocked()
}

// CheckCall blocks calls to tools that changed after approval or are still in
// quarantine and, when requirePinned is set, to tools that were never seen.
func (p *PinStore) CheckCall(serverID, toolName string, requirePinned bool) *Decision {
	p.mu.RLock()
	defer p.mu.RUnlock()
	existing, ok := p.pins[pinKey{serverID, toolName}]
	switch {
	case ok && existing.tainted:
		return block("MCP-003", "critical", fwRugPull, "tool %q changed after approval; re-approve it before calling", toolName)
	case ok && existing.pending, !ok && (requirePinned || p.overflow):
		return block("MCP-002", "medium", fwRugPull, "tool %q from server %q has not been approved", toolName, serverID)
	}
	return nil
}
