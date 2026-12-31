package policy_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/TatiShayo/mcp-guard/internal/a2ui"
	"github.com/TatiShayo/mcp-guard/internal/policy"
)

type m = map[string]any

// Each of these was allowed before hardening.
func TestFormerBypassesAreBlocked(t *testing.T) {
	cfg := policy.DefaultPolicy()
	cases := []struct {
		name, rule string
		args       m
	}{
		{"command in array", "MCP-006", m{"cmd": []any{"rm -rf /"}}},
		{"split argv", "MCP-006", m{"cmd": []any{"rm", "-rf", "/"}}},
		{"program plus args", "MCP-006", m{"command": "rm", "args": []any{"-r", "-f", "x"}}},
		{"rm -fr", "MCP-006", m{"cmd": "rm -fr build"}},
		{"quoted rm", "MCP-006", m{"cmd": `r''m -rf x`}},
		{"base64 to shell", "MCP-006", m{"cmd": "echo aGk= | base64 -d | sh"}},
		{"nested object", "MCP-008", m{"o": m{"url": "http://169.254.169.254/"}}},
		{"upper-case scheme", "MCP-008", m{"url": "HTTP://169.254.169.254/"}},
		{"decimal loopback", "MCP-008", m{"url": "http://2130706433/"}},
		{"hex loopback", "MCP-008", m{"url": "http://0x7f000001/"}},
		{"octal loopback", "MCP-008", m{"url": "http://0177.0.0.1/"}},
		{"short loopback", "MCP-008", m{"url": "http://127.1/"}},
		{"trailing dot", "MCP-008", m{"url": "http://localhost./"}},
		{"mapped IPv6", "MCP-008", m{"url": "http://[::ffff:127.0.0.1]/"}},
		{"CGNAT metadata", "MCP-008", m{"url": "http://100.100.100.200/"}},
		{"full-width digits", "MCP-008", m{"url": "http://１２７.0.0.1/"}},
		{"backslash confusion", "MCP-008", m{"url": `http://example.com\@127.0.0.1/`}},
		{"gopher", "MCP-008", m{"url": "gopher://example.com/"}},
		{"bare host field", "MCP-008", m{"host": "127.0.0.1:6379"}},
		{"URL inside command", "MCP-008", m{"cmd": "curl http://10.0.0.5/admin"}},
		{"schemeless metadata", "MCP-008", m{"cmd": "curl 169.254.169.254/latest"}},
		{"metadata link in text", "MCP-008", m{"body": "see http://169.254.169.254/x now"}},
		{"file URL", "MCP-005", m{"url": "file:///workspace/x"}},
		{"outside prefix", "MCP-005", m{"path": "/home/u/notes"}},
		{"home directory", "MCP-005", m{"path": "~/notes"}},
		{"cloud credentials", "MCP-005", m{"path": "./.aws/credentials"}},
		{"encoded traversal", "MCP-005", m{"path": "%2e%2e%2fsecret"}},
		{"bare dot-dot", "MCP-005", m{"path": "a/.."}},
		{"prefix lookalike", "MCP-005", m{"path": "/workspace-evil/x"}},
		{"double slash etc", "MCP-005", m{"target": "//etc/passwd"}},
		{"schema-qualified delete", "MCP-007", m{"query": "DELETE FROM public.users;"}},
		{"comment-split drop", "MCP-007", m{"query": "DROP/**/TABLE users"}},
		{"always-true delete", "MCP-007", m{"query": "delete from users where 1=1"}},
		{"poisoned key", "MCP-006", m{"rm -rf /": true}},
	}
	for _, tc := range cases {
		if d := policy.EvaluateToolCall(cfg, "t", tc.args); d.Allowed || d.RuleID != tc.rule {
			t.Errorf("%s: want %s, got %+v", tc.name, tc.rule, d)
		}
	}
}

func TestOrdinaryCallsStillPass(t *testing.T) {
	cfg := policy.DefaultPolicy()
	for name, args := range map[string]m{
		"workspace path":      {"path": "/workspace/src/main.go"},
		"relative path":       {"path": "docs/guide.md"},
		"public URL":          {"url": "https://example.com/api?q=1"},
		"localhost in prose":  {"content": "Run it, then open http://localhost:3000 in a browser."},
		"source with comment": {"content": "// Package main does things\npackage main"},
		"prose":               {"query": "how do I remove a file or truncate a long string?"},
		"select":              {"query": "SELECT * FROM users WHERE id = 1"},
		"scoped delete":       {"query": "DELETE FROM users WHERE id = 7"},
		"numbers and bools":   {"limit": 10, "dry_run": true, "separator": "/"},
	} {
		if d := policy.EvaluateToolCall(cfg, "t", args); !d.Allowed {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

func TestResolverBlocksNamesPointingInside(t *testing.T) {
	cfg := policy.DefaultPolicy()
	cfg.Resolver = func(host string) ([]netip.Addr, error) {
		switch host {
		case "rebind.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
		case "good.example":
			return []netip.Addr{netip.MustParseAddr("93.184.215.14")}, nil
		}
		return nil, errors.New("no such host")
	}
	for url, want := range map[string]bool{"http://rebind.example/": false, "http://missing.example/": false, "https://good.example/": true} {
		if d := policy.EvaluateToolCall(cfg, "t", m{"url": url}); d.Allowed != want {
			t.Errorf("%s: allowed=%v", url, d.Allowed)
		}
	}
}

func TestA2UISpecMessages(t *testing.T) {
	cat := a2ui.DefaultCatalog()
	check := func(name, rule, payload string) {
		t.Helper()
		if d := a2ui.ValidatePayload([]byte(payload), cat); d.RuleID != rule {
			t.Errorf("%s: want %s, got %+v", name, rule, d)
		}
	}
	// Real v1.0 and v0.9 messages were all rejected before (unknown type "").
	check("v1.0 updateComponents", "A2UI-OK", `{"version":"1.0","updateComponents":{"surfaceId":"s","components":[{"id":"root","component":"Column","children":["n"]},{"id":"n","component":"Text","text":{"@path":"/name"}}]}}`)
	check("v0.9 createSurface", "A2UI-OK", `{"version":"v0.9","createSurface":{"surfaceId":"s","catalogId":"https://a2ui.org/specification/v0_9/basic_catalog.json"}}`)
	check("data model", "A2UI-OK", `{"version":"1.0","updateDataModel":{"surfaceId":"s","path":"/u","value":{"name":"Jane","note":"Learn JavaScript: the basics"}}}`)

	check("unapproved component", "A2UI-005", `{"version":"1.0","createSurface":{"surfaceId":"s","components":[{"id":"root","component":"Image","url":"https://evil.example/p"}]}}`)
	check("openUrl action", "A2UI-007", `{"version":"1.0","updateComponents":{"surfaceId":"s","components":[{"id":"root","component":"Button","action":{"functionCall":{"@call":"openUrl","args":{"url":"https://evil.example"}}}}]}}`)
	check("v0.9 openUrl action", "A2UI-007", `{"version":"v0.9","updateComponents":{"surfaceId":"s","components":[{"id":"root","component":"Button","action":{"functionCall":{"call":"openUrl"}}}]}}`)
	check("renderer function", "A2UI-007", `{"version":"1.0","callRendererFunction":{"functionCallId":"c","callFunction":{"@call":"wipeStorage"}}}`)
	check("script in array", "A2UI-006", `{"version":"1.0","updateDataModel":{"surfaceId":"s","value":["<script>x()</script>"]}}`)
	check("onclick", "A2UI-006", `{"version":"1.0","updateDataModel":{"surfaceId":"s","value":"<a onclick=x()>"}}`)
	check("markdown script URL", "A2UI-006", `{"version":"1.0","updateDataModel":{"surfaceId":"s","value":"[go](javascript:alert(1))"}}`)
	check("entity-encoded URL", "A2UI-006", `{"version":"1.0","updateDataModel":{"surfaceId":"s","value":"jav&#x61;script:alert(1)"}}`)
	check("tab inside scheme", "A2UI-006", "{\"version\":\"1.0\",\"updateDataModel\":{\"surfaceId\":\"s\",\"value\":\"java\\tscript:alert(1)\"}}")
	check("legacy args payload", "A2UI-006", `{"version":"1.0","type":"callAgentFunction","surfaceId":"m","callAgentFunction":{"name":"submitForm","args":{"h":"<script>"}}}`)
	check("legacy plus spec keys", "A2UI-003", `{"version":"1.0","type":"updateComponents","surfaceId":"m","updateComponents":{}}`)
	check("two messages", "A2UI-003", `{"version":"1.0","createSurface":{"surfaceId":"s"},"deleteSurface":{"surfaceId":"s"}}`)
	check("duplicate key", "A2UI-001", `{"version":"1.0","type":"updateComponents","components":[{"id":"a","type":"RawHTML"}],"Components":[]}`)
}
