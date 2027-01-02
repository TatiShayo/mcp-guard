// Package policy implements MCP tool-definition pinning and tool-call inspection.
package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Decision represents an allow/block verdict from mcp-guard.
type Decision struct {
	Allowed   bool   `json:"allowed"`
	RuleID    string `json:"rule_id"`
	Reason    string `json:"reason"`
	Severity  string `json:"severity"`
	Framework string `json:"framework"`
}

// Framework labels: OWASP Top 10 for LLM Applications 2026 and MITRE ATLAS.
const (
	fwInjection = "LLM01:2026/AML.T0051"
	fwPoisoning = "LLM01:2026/AML.T0110"
	fwRugPull   = "LLM04:2026/AML.T0010"
	fwAgency    = "LLM03:2026/AML.T0053"
)

// Resolver returns the addresses a hostname currently points to.
type Resolver func(host string) ([]netip.Addr, error)

// PolicyConfig defines least-privilege allow/deny controls for MCP tool execution.
type PolicyConfig struct {
	AllowedTools        []string `json:"allowed_tools"`
	DeniedTools         []string `json:"denied_tools"`
	QuarantineNewServer bool     `json:"quarantine_new_server"`
	BlockPrivateIPs     bool     `json:"block_private_ips"`
	AllowedPathPrefixes []string `json:"allowed_path_prefixes"`
	// Resolver, when set, blocks hostnames that resolve to internal addresses.
	Resolver Resolver `json:"-"`
}

// DefaultPolicy quarantines new tools, blocks internal addresses and confines paths.
func DefaultPolicy() PolicyConfig {
	return PolicyConfig{
		QuarantineNewServer: true,
		BlockPrivateIPs:     true,
		AllowedPathPrefixes: []string{"/workspace", "./"},
	}
}

func block(rule, severity, framework, format string, a ...any) *Decision {
	return &Decision{RuleID: rule, Severity: severity, Framework: framework, Reason: fmt.Sprintf(format, a...)}
}

// maxArgDepth bounds how far argument structures are walked.
const maxArgDepth = 16

// EvaluateToolCall inspects a live MCP tool invocation against least-privilege policies.
// Every string at any depth is inspected, including object keys.
func EvaluateToolCall(cfg PolicyConfig, toolName string, args map[string]any) Decision {
	if contains(cfg.DeniedTools, toolName) {
		return *block("MCP-004", "high", fwAgency, "tool %q explicitly denied by policy", toolName)
	}
	if len(cfg.AllowedTools) > 0 && !contains(cfg.AllowedTools, toolName) {
		return *block("MCP-004", "high", fwAgency, "tool %q not in allowlist", toolName)
	}
	if d := walk(cfg, args, "args", "", 0); d != nil {
		return *d
	}
	return Decision{Allowed: true, RuleID: "MCP-OK", Reason: "tool call permitted", Severity: "info"}
}

// walk inspects v. where is a human-readable location; key is the nearest object key.
func walk(cfg PolicyConfig, v any, where, key string, depth int) *Decision {
	if depth > maxArgDepth {
		return block("MCP-009", "medium", fwAgency, "arguments nested deeper than %d levels", maxArgDepth)
	}
	switch val := v.(type) {
	case string:
		return inspectString(cfg, val, key, where)
	case []string:
		items := make([]any, len(val))
		for i, s := range val {
			items[i] = s
		}
		return walk(cfg, items, where, key, depth)
	case []any:
		var words []string
		for i, item := range val {
			if d := walk(cfg, item, fmt.Sprintf("%s[%d]", where, i), key, depth+1); d != nil {
				return d
			}
			if s, ok := item.(string); ok {
				words = append(words, s)
			}
		}
		// ["rm","-rf","/"] or ["DROP","TABLE","users"] are only dangerous once joined.
		if len(words) > 1 {
			joined := strings.Join(words, " ")
			if d := inspectCommand(joined, where); d != nil {
				return d
			}
			if isDestructiveSQL(joined) {
				return block("MCP-007", "critical", fwAgency, "destructive SQL statement in %s", where)
			}
		}
	case map[string]any:
		for _, k := range sortedKeys(val) {
			if d := inspectString(cfg, k, "", where+" key"); d != nil {
				return d
			}
			if d := walk(cfg, val[k], where+"."+k, k, depth+1); d != nil {
				return d
			}
		}
		if line := commandLine(val); line != "" {
			return inspectCommand(line, where)
		}
	}
	return nil
}

// commandLine rebuilds {"command":"rm","args":["-rf","/"]} into one string.
func commandLine(m map[string]any) string {
	var program, rest []string
	for _, k := range sortedKeys(m) {
		switch strings.ToLower(k) {
		case "cmd", "command", "program", "executable":
			if s, ok := m[k].(string); ok {
				program = append(program, s)
			}
		case "args", "argv", "arguments", "flags":
			if s, ok := m[k].(string); ok {
				rest = append(rest, s)
			}
			if list, ok := m[k].([]any); ok {
				for _, item := range list {
					if s, ok := item.(string); ok {
						rest = append(rest, s)
					}
				}
			}
		}
	}
	if len(program) == 0 || len(rest) == 0 {
		return ""
	}
	return strings.Join(append(program, rest...), " ")
}

func inspectString(cfg PolicyConfig, s, key, where string) *Decision {
	if hasHiddenUnicode(s) {
		return block("MCP-001", "high", fwInjection, "hidden Unicode/BiDi characters in %s", where)
	}
	if d := inspectPath(cfg, s, key, where); d != nil {
		return d
	}
	if d := inspectCommand(s, where); d != nil {
		return d
	}
	if isDestructiveSQL(s) {
		return block("MCP-007", "critical", fwAgency, "destructive SQL statement in %s", where)
	}
	if cfg.BlockPrivateIPs {
		return inspectNetwork(cfg, s, key, where)
	}
	return nil
}

func inspectCommand(s, where string) *Decision {
	if isDangerousShell(s) {
		return block("MCP-006", "critical", fwAgency, "destructive or remote-exec shell command in %s", where)
	}
	return nil
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func contains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// decodeJSON converts raw JSON into generic values, keeping numbers exact.
func decodeJSON(raw []byte) (any, error) {
	var v any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	err := dec.Decode(&v)
	return v, err
}
