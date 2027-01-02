package policy_test

import (
	"testing"

	"github.com/TatiShayo/mcp-guard/internal/policy"
)

func FuzzEvaluateToolCall(f *testing.F) {
	seeds := []struct {
		tool, key, val string
	}{
		{"http_fetch", "url", "http://169.254.169.254/latest/meta-data/"},
		{"http_fetch", "url", "http://0x7f000001/admin"},
		{"http_fetch", "url", "https://api.github.com/repos/golang/go"},
		{"read_file", "path", "/workspace/../../etc/passwd"},
		{"read_file", "path", "/workspace/%252e%252e/etc/shadow"},
		{"read_file", "path", "/workspace/README.md"},
		{"run_cmd", "cmd", "rm -rf /"},
		{"query_db", "sql", "DROP TABLE users;"},
		{"write_note", "body", "Hello \u202Eworld"},
	}
	for _, s := range seeds {
		f.Add(s.tool, s.key, s.val)
	}
	cfg := benchPolicyConfig()
	f.Fuzz(func(t *testing.T, tool, key, val string) {
		d := policy.EvaluateToolCall(cfg, tool, map[string]any{key: val})
		if d.RuleID == "" {
			t.Fatalf("empty RuleID for tool=%q key=%q val=%q", tool, key, val)
		}
		if d.Allowed && d.RuleID != "MCP-OK" {
			t.Fatalf("allowed decision must use MCP-OK, got %+v", d)
		}
		if !d.Allowed && d.RuleID == "MCP-OK" {
			t.Fatalf("blocked decision must not use MCP-OK, got %+v", d)
		}
	})
}
