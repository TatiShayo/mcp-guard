// Package a2ui validates agent-to-renderer A2UI messages against a strict catalog.
package a2ui

import (
	"fmt"
	"html"
	"regexp"
	"strings"
	"unicode"

	"github.com/TatiShayo/mcp-guard/internal/policy"
	"github.com/TatiShayo/mcp-guard/internal/strictjson"
)

// CatalogConfig defines the pre-approved native UI components and functions.
type CatalogConfig struct {
	AllowedComponents map[string]bool
	AllowedFunctions  map[string]bool
	MaxComponents     int
}

// DefaultCatalog allows layout, text and input components from the A2UI basic
// catalog. Image, Video and AudioPlayer (which fetch remote URLs) and the
// openUrl function are left out on purpose.
func DefaultCatalog() CatalogConfig {
	set := func(names ...string) map[string]bool {
		m := make(map[string]bool, len(names))
		for _, n := range names {
			m[n] = true
		}
		return m
	}
	return CatalogConfig{
		AllowedComponents: set("Card", "Text", "Button", "TextField", "List", "Table", "Badge",
			"Row", "Column", "Divider", "Tabs", "Modal", "Icon", "CheckBox", "DateTimeInput", "ChoicePicker", "Slider"),
		AllowedFunctions: set("submitForm", "refreshData", "openDetails", "filterResults",
			"required", "regex", "length", "numeric", "email", "and", "or", "not", "@index",
			"formatString", "formatNumber", "formatCurrency", "formatDate", "pluralize"),
		MaxComponents: 64,
	}
}

var versions = map[string]bool{"1.0": true, "0.9": true, "v0.9": true, "v0.9.1": true}

// Keys that may follow "version" in a spec envelope (agent-to-renderer only).
var messageKeys = map[string]bool{
	"createSurface": true, "updateComponents": true, "updateDataModel": true,
	"deleteSurface": true, "callRendererFunction": true, "agentFunctionResponse": true,
}

// The flat envelope this project used before following the spec. Still accepted,
// with no extra keys, so existing callers keep working.
var (
	legacyKeys  = map[string]bool{"version": true, "type": true, "surfaceId": true, "components": true, "callAgentFunction": true, "callRendererFunction": true, "dataModel": true}
	legacyTypes = map[string]bool{"createSurface": true, "updateComponents": true, "updateDataModel": true, "deleteSurface": true, "callAgentFunction": true, "callRendererFunction": true}
)

var (
	activeHTMLRe = regexp.MustCompile(`(?i)<\s*/?\s*(script|iframe|object|embed|svg|math|meta|base|link|style|form)\b|<[^>]*[\s/"']on[a-z]+\s*=|\bon(error|load|click|mouseover|focus|toggle|animationstart)\s*=`)
	scriptURLRe  = regexp.MustCompile(`(?i)(^(javascript|vbscript)\s*:)|([("'=\[<](javascript|vbscript)\s*:)|(\b(javascript|vbscript)\s*:[^\s])|(data\s*:\s*(text/html|image/svg\+xml|application/xhtml\+xml))`)
)

type violation struct{ rule, severity, framework, reason string }

func deny(v violation) policy.Decision {
	return policy.Decision{RuleID: v.rule, Severity: v.severity, Framework: v.framework, Reason: v.reason}
}

func schema(rule, severity, format string, a ...any) policy.Decision {
	return deny(violation{rule, severity, "A2UI/Schema", fmt.Sprintf(format, a...)})
}

// ValidatePayload parses and validates one A2UI message.
func ValidatePayload(raw []byte, catalog CatalogConfig) policy.Decision {
	var msg map[string]any
	if err := strictjson.Unmarshal(raw, &msg); err != nil {
		return schema("A2UI-001", "high", "invalid A2UI JSON payload: %v", err)
	}
	version, _ := msg["version"].(string)
	if !versions[version] {
		return schema("A2UI-002", "medium", "unsupported A2UI protocol version %q", version)
	}

	var components []any
	var call map[string]any // a top-level function invocation
	if kind, legacy := msg["type"]; legacy {
		name, _ := kind.(string)
		for k := range msg {
			if !legacyKeys[k] {
				return schema("A2UI-003", "high", "unexpected key %q in message", k)
			}
		}
		if !legacyTypes[name] {
			return schema("A2UI-003", "high", "unknown A2UI message type %q", name)
		}
		list, ok := msg["components"].([]any)
		if !ok && msg["components"] != nil {
			return schema("A2UI-003", "high", "components must be an array")
		}
		components = list
		for _, field := range []string{"callAgentFunction", "callRendererFunction"} {
			if v, present := msg[field]; present {
				fn, _ := v.(map[string]any)
				fnName, _ := fn["name"].(string)
				if !catalog.AllowedFunctions[fnName] {
					return functionDenied(field, fnName)
				}
			}
		}
	} else {
		var keys []string
		for k := range msg {
			if k != "version" {
				keys = append(keys, k)
			}
		}
		if len(keys) != 1 || !messageKeys[keys[0]] {
			return schema("A2UI-003", "high", "expected exactly one known message key, got %d", len(keys))
		}
		body, ok := msg[keys[0]].(map[string]any)
		if !ok {
			return schema("A2UI-003", "high", "%s must be an object", keys[0])
		}
		list, ok := body["components"].([]any)
		if !ok && body["components"] != nil {
			return schema("A2UI-003", "high", "components must be an array")
		}
		components = list
		if keys[0] == "callRendererFunction" {
			call, _ = body["callFunction"].(map[string]any)
			name, _ := call["@call"].(string)
			if name == "" {
				name, _ = call["call"].(string)
			}
			if !catalog.AllowedFunctions[name] {
				return functionDenied(keys[0], name)
			}
		}
	}

	if len(components) > catalog.MaxComponents {
		return deny(violation{"A2UI-004", "medium", "A2UI/DoS", fmt.Sprintf("component count %d exceeds limit %d (UI DoS)", len(components), catalog.MaxComponents)})
	}
	for _, item := range components {
		c, ok := item.(map[string]any)
		if !ok {
			return schema("A2UI-003", "high", "every component must be an object")
		}
		// The spec names the type "component"; the legacy envelope used "type".
		// If both are present, both must be approved.
		named := false
		for _, field := range []string{"component", "type"} {
			v, present := c[field]
			if !present {
				continue
			}
			name, _ := v.(string)
			if !catalog.AllowedComponents[name] {
				return deny(violation{"A2UI-005", "critical", "LLM10:2026/Catalog-Escape", fmt.Sprintf("unapproved A2UI component type %q blocked (not in catalog)", name)})
			}
			named = true
		}
		if !named {
			return deny(violation{"A2UI-005", "critical", "LLM10:2026/Catalog-Escape", "component without a type"})
		}
		// Function calls nested in actions, checks and dynamic values.
		if name, ok := unapprovedCall(c, catalog, true); ok {
			return functionDenied("component", name)
		}
	}
	if name, ok := unapprovedCall(msg, catalog, false); ok {
		return functionDenied("message", name)
	}
	// Scan the whole message: keys, values, arrays, function arguments, data model.
	if hasExecutableContent(msg) {
		return deny(violation{"A2UI-006", "critical", "LLM10:2026/XSS", "executable HTML/JS payload detected in A2UI message"})
	}
	return policy.Decision{Allowed: true, RuleID: "A2UI-OK", Reason: "A2UI payload validated against catalog", Severity: "info"}
}

func functionDenied(where, name string) policy.Decision {
	return deny(violation{"A2UI-007", "critical", "LLM03:2026/Function-Hijack", fmt.Sprintf("unauthorized function %q in %s blocked", name, where)})
}

// unapprovedCall finds "@call" anywhere, and "call" (v0.9) inside components.
func unapprovedCall(v any, catalog CatalogConfig, includeBareCall bool) (string, bool) {
	switch val := v.(type) {
	case []any:
		for _, item := range val {
			if name, found := unapprovedCall(item, catalog, includeBareCall); found {
				return name, true
			}
		}
	case map[string]any:
		for k, item := range val {
			if k == "@call" || (includeBareCall && k == "call") {
				name, _ := item.(string)
				if !catalog.AllowedFunctions[name] {
					return name, true
				}
			}
			if name, found := unapprovedCall(item, catalog, includeBareCall); found {
				return name, true
			}
		}
	}
	return "", false
}

func hasExecutableContent(v any) bool {
	switch val := v.(type) {
	case string:
		return isExecutable(val)
	case []any:
		for _, item := range val {
			if hasExecutableContent(item) {
				return true
			}
		}
	case map[string]any:
		for k, item := range val {
			if isExecutable(k) || hasExecutableContent(item) {
				return true
			}
		}
	}
	return false
}

func isExecutable(s string) bool {
	if hasHiddenUnicode(s) {
		return true
	}
	// Renderers decode entities and ignore control characters inside URLs.
	decoded := html.UnescapeString(s)
	if activeHTMLRe.MatchString(decoded) {
		return true
	}
	compact := strings.Map(func(r rune) rune {
		if r < 0x20 {
			return -1
		}
		return r
	}, decoded)
	return scriptURLRe.MatchString(strings.TrimSpace(compact))
}

func hasHiddenUnicode(s string) bool {
	for _, r := range s {
		switch {
		case r >= 0x0600 && r <= 0x0605, r == 0x06DD, r == 0x070F, r == 0x0890, r == 0x0891, r == 0x08E2, r == 0x110BD, r == 0x110CD:
		case unicode.Is(unicode.Cf, r), r >= 0xE0000 && r <= 0xE0FFF, r >= 0x180B && r <= 0x180F, r >= 0xFFF0 && r <= 0xFFF8:
			return true
		case r == 0x034F, r == 0x115F, r == 0x1160, r == 0x17B4, r == 0x17B5, r == 0x2065, r == 0x3164, r == 0xFFA0:
			return true
		}
	}
	return false
}
