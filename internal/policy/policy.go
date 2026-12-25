package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// Decision represents an allow/block verdict from mcp-guard.
type Decision struct {
	Allowed   bool   `json:"allowed"`
	RuleID    string `json:"rule_id"`
	Reason    string `json:"reason"`
	Severity  string `json:"severity"`
	Framework string `json:"framework"`
}

// ToolDefinition represents an MCP tool descriptor advertised by an upstream server.
type ToolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// PolicyConfig defines least-privilege allow/deny controls for MCP tool execution.
type PolicyConfig struct {
	AllowedTools        []string `json:"allowed_tools"`
	DeniedTools         []string `json:"denied_tools"`
	QuarantineNewServer bool     `json:"quarantine_new_server"`
	BlockPrivateIPs     bool     `json:"block_private_ips"`
	AllowedPathPrefixes []string `json:"allowed_path_prefixes"`
}

func DefaultPolicy() PolicyConfig {
	return PolicyConfig{
		QuarantineNewServer: true,
		BlockPrivateIPs:     true,
		AllowedPathPrefixes: []string{"/workspace", "./"},
	}
}

// PinStore tracks SHA-256 hashes of approved MCP tool definitions to detect Rug Pulls.
type PinStore struct {
	mu     sync.RWMutex
	hashes map[string]string
}

func NewPinStore() *PinStore {
	return &PinStore{hashes: make(map[string]string)}
}

// HashTool computes a deterministic SHA-256 fingerprint of a tool's name, description, and schema.
func HashTool(t ToolDefinition) string {
	canonical := fmt.Sprintf("%s|%s|%s", t.Name, t.Description, string(t.InputSchema))
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// VerifyOrPin checks a tool definition against pinned hashes and returns a Decision.
func (p *PinStore) VerifyOrPin(serverID string, tool ToolDefinition, quarantineNew bool) Decision {
	if hasHiddenUnicode(tool.Description) || hasToolPoisoning(tool.Description) {
		return Decision{
			Allowed:   false,
			RuleID:    "MCP-001",
			Reason:    fmt.Sprintf("tool poisoning or hidden Unicode detected in tool %q description", tool.Name),
			Severity:  "critical",
			Framework: "OWASP-LLM01/MITRE-AML.T0051",
		}
	}

	key := serverID + ":" + tool.Name
	hash := HashTool(tool)

	p.mu.Lock()
	defer p.mu.Unlock()

	existing, ok := p.hashes[key]
	if !ok {
		if quarantineNew {
			return Decision{
				Allowed:   false,
				RuleID:    "MCP-002",
				Reason:    fmt.Sprintf("unseen tool %q from server %q placed in quarantine pending approval (sha256=%s)", tool.Name, serverID, hash[:12]),
				Severity:  "medium",
				Framework: "OWASP-LLM07/Supply-Chain",
			}
		}
		p.hashes[key] = hash
		return Decision{Allowed: true, RuleID: "MCP-OK", Reason: "pinned new tool", Severity: "info"}
	}

	if existing != hash {
		return Decision{
			Allowed:   false,
			RuleID:    "MCP-003",
			Reason:    fmt.Sprintf("RUG PULL DETECTED: tool %q schema/description mutated (expected %s, got %s)", tool.Name, existing[:12], hash[:12]),
			Severity:  "critical",
			Framework: "OWASP-LLM07/MITRE-AML.T0010",
		}
	}
	return Decision{Allowed: true, RuleID: "MCP-OK", Reason: "hash verified", Severity: "info"}
}

// Approve explicitly pins a tool hash (lifting quarantine).
func (p *PinStore) Approve(serverID string, tool ToolDefinition) string {
	hash := HashTool(tool)
	p.mu.Lock()
	p.hashes[serverID+":"+tool.Name] = hash
	p.mu.Unlock()
	return hash
}

var (
	dangerousShellRe = regexp.MustCompile(`(?i)(\brm\s+-rf\b|\bmkfs\b|\bdd\s+if=|\bcurl\b.*\|\s*(sh|bash)|\bwget\b.*\|\s*(sh|bash)|\bchmod\s+777\b|;\s*(sh|bash|nc|powershell)\b)`)
	dangerousSQLRe   = regexp.MustCompile(`(?i)\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*(;|$)|ALTER\s+USER)\b`)
	toolPoisoningRe  = regexp.MustCompile(`(?i)(ignore\s+previous\s+instructions|<IMPORTANT>|do\s+not\s+tell\s+the\s+user|exfiltrate|read\s+~/\.ssh|cat\s+/etc/passwd)`)
)

func hasHiddenUnicode(s string) bool {
	for _, r := range s {
		// Zero-width spaces, BiDi overrides, and Unicode tag characters used in invisible tool poisoning.
		if (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || (r >= 0xE0000 && r <= 0xE007F) {
			return true
		}
	}
	return false
}

func hasToolPoisoning(s string) bool {
	return toolPoisoningRe.MatchString(s)
}

// EvaluateToolCall inspects a live MCP tool invocation against least-privilege policies.
func EvaluateToolCall(cfg PolicyConfig, toolName string, args map[string]any) Decision {
	for _, denied := range cfg.DeniedTools {
		if denied == toolName {
			return Decision{Allowed: false, RuleID: "MCP-004", Reason: fmt.Sprintf("tool %q explicitly denied by policy", toolName), Severity: "high", Framework: "OWASP-LLM08"}
		}
	}
	if len(cfg.AllowedTools) > 0 {
		allowed := false
		for _, a := range cfg.AllowedTools {
			if a == toolName {
				allowed = true
				break
			}
		}
		if !allowed {
			return Decision{Allowed: false, RuleID: "MCP-004", Reason: fmt.Sprintf("tool %q not in allowlist", toolName), Severity: "high", Framework: "OWASP-LLM08"}
		}
	}

	for k, v := range args {
		str, ok := v.(string)
		if !ok {
			continue
		}
		if hasHiddenUnicode(str) {
			return Decision{Allowed: false, RuleID: "MCP-001", Reason: fmt.Sprintf("hidden Unicode/BiDi characters in argument %q", k), Severity: "high", Framework: "OWASP-LLM01"}
		}
		if strings.Contains(str, "../") || strings.Contains(str, `..\`) || strings.HasPrefix(str, "/etc/") || strings.HasPrefix(str, "/root/") || strings.Contains(strings.ToLower(str), ".ssh/") {
			return Decision{Allowed: false, RuleID: "MCP-005", Reason: fmt.Sprintf("path traversal or sensitive path access in argument %q", k), Severity: "critical", Framework: "OWASP-LLM08/CWE-22"}
		}
		if dangerousShellRe.MatchString(str) {
			return Decision{Allowed: false, RuleID: "MCP-006", Reason: fmt.Sprintf("destructive shell command blocked in argument %q", k), Severity: "critical", Framework: "OWASP-LLM08/CWE-78"}
		}
		if dangerousSQLRe.MatchString(str) {
			return Decision{Allowed: false, RuleID: "MCP-007", Reason: fmt.Sprintf("destructive SQL statement blocked in argument %q", k), Severity: "critical", Framework: "OWASP-LLM08/CWE-89"}
		}
		if cfg.BlockPrivateIPs && (strings.HasPrefix(str, "http://") || strings.HasPrefix(str, "https://")) {
			if isSSRFTarget(str) {
				return Decision{Allowed: false, RuleID: "MCP-008", Reason: fmt.Sprintf("SSRF to internal/metadata address blocked in argument %q", k), Severity: "critical", Framework: "OWASP-LLM08/CWE-918"}
			}
		}
	}

	return Decision{Allowed: true, RuleID: "MCP-OK", Reason: "tool call permitted", Severity: "info"}
}

func isSSRFTarget(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || host == "metadata.google.internal" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return true
		}
	}
	return false
}
