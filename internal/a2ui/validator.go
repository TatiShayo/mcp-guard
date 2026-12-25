package a2ui

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/TatiShayo/mcp-guard/internal/policy"
)

// CatalogConfig defines the pre-approved native UI components and agent functions for Google A2UI v1.0.
type CatalogConfig struct {
	AllowedComponents map[string]bool
	AllowedFunctions  map[string]bool
	MaxComponents     int
}

func DefaultCatalog() CatalogConfig {
	return CatalogConfig{
		AllowedComponents: map[string]bool{
			"Card":      true,
			"Text":      true,
			"Button":    true,
			"TextField": true,
			"List":      true,
			"Table":     true,
			"Badge":     true,
		},
		AllowedFunctions: map[string]bool{
			"submitForm":   true,
			"refreshData":  true,
			"openDetails":  true,
			"filterResults": true,
		},
		MaxComponents: 64,
	}
}

// Message represents a declarative A2UI v1.0 protocol envelope.
type Message struct {
	Version              string           `json:"version"`
	Type                 string           `json:"type"`
	SurfaceID            string           `json:"surfaceId"`
	Components           []Component      `json:"components,omitempty"`
	CallAgentFunction    *FunctionCall    `json:"callAgentFunction,omitempty"`
	CallRendererFunction *FunctionCall    `json:"callRendererFunction,omitempty"`
	DataModel            map[string]any   `json:"dataModel,omitempty"`
}

type Component struct {
	ID    string         `json:"id"`
	Type  string         `json:"type"`
	Props map[string]any `json:"props,omitempty"`
}

type FunctionCall struct {
	Name string         `json:"name"`
	Args map[string]any `json:"args,omitempty"`
}

var (
	validMessageTypes = map[string]bool{
		"createSurface":        true,
		"updateComponents":     true,
		"updateDataModel":      true,
		"deleteSurface":        true,
		"callAgentFunction":    true,
		"callRendererFunction": true,
	}
	xssPayloadRe = regexp.MustCompile(`(?i)(<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*iframe)`)
)

// ValidatePayload parses and validates an A2UI v1.0 JSON message against the strict component/function catalog.
func ValidatePayload(raw []byte, catalog CatalogConfig) policy.Decision {
	var msg Message
	if err := json.Unmarshal(raw, &msg); err != nil {
		return policy.Decision{
			Allowed:   false,
			RuleID:    "A2UI-001",
			Reason:    fmt.Sprintf("invalid A2UI JSON payload: %v", err),
			Severity:  "high",
			Framework: "A2UI-v1.0/Schema",
		}
	}

	if msg.Version != "1.0" && msg.Version != "0.9" {
		return policy.Decision{
			Allowed:   false,
			RuleID:    "A2UI-002",
			Reason:    fmt.Sprintf("unsupported A2UI protocol version %q", msg.Version),
			Severity:  "medium",
			Framework: "A2UI-v1.0/Schema",
		}
	}

	if !validMessageTypes[msg.Type] {
		return policy.Decision{
			Allowed:   false,
			RuleID:    "A2UI-003",
			Reason:    fmt.Sprintf("unknown A2UI message type %q", msg.Type),
			Severity:  "high",
			Framework: "A2UI-v1.0/Schema",
		}
	}

	if len(msg.Components) > catalog.MaxComponents {
		return policy.Decision{
			Allowed:   false,
			RuleID:    "A2UI-004",
			Reason:    fmt.Sprintf("component count %d exceeds limit %d (UI DoS)", len(msg.Components), catalog.MaxComponents),
			Severity:  "medium",
			Framework: "A2UI-v1.0/DoS",
		}
	}

	for _, c := range msg.Components {
		if !catalog.AllowedComponents[c.Type] {
			return policy.Decision{
				Allowed:   false,
				RuleID:    "A2UI-005",
				Reason:    fmt.Sprintf("unapproved A2UI component type %q blocked (not in catalog)", c.Type),
				Severity:  "critical",
				Framework: "A2UI-v1.0/Catalog-Escape",
			}
		}
		if hasExecutableContent(c.Props) {
			return policy.Decision{
				Allowed:   false,
				RuleID:    "A2UI-006",
				Reason:    fmt.Sprintf("executable HTML/JS payload detected in component %q props", c.ID),
				Severity:  "critical",
				Framework: "A2UI-v1.0/XSS",
			}
		}
	}

	if msg.CallAgentFunction != nil && !catalog.AllowedFunctions[msg.CallAgentFunction.Name] {
		return policy.Decision{
			Allowed:   false,
			RuleID:    "A2UI-007",
			Reason:    fmt.Sprintf("unauthorized callAgentFunction %q blocked", msg.CallAgentFunction.Name),
			Severity:  "critical",
			Framework: "A2UI-v1.0/Function-Hijack",
		}
	}

	if msg.CallRendererFunction != nil && !catalog.AllowedFunctions[msg.CallRendererFunction.Name] {
		return policy.Decision{
			Allowed:   false,
			RuleID:    "A2UI-007",
			Reason:    fmt.Sprintf("unauthorized callRendererFunction %q blocked", msg.CallRendererFunction.Name),
			Severity:  "critical",
			Framework: "A2UI-v1.0/Function-Hijack",
		}
	}

	if hasExecutableContent(msg.DataModel) {
		return policy.Decision{
			Allowed:   false,
			RuleID:    "A2UI-006",
			Reason:    "executable HTML/JS payload detected in A2UI dataModel",
			Severity:  "critical",
			Framework: "A2UI-v1.0/XSS",
		}
	}

	return policy.Decision{Allowed: true, RuleID: "A2UI-OK", Reason: "A2UI payload validated against catalog", Severity: "info"}
}

func hasExecutableContent(m map[string]any) bool {
	for _, v := range m {
		switch val := v.(type) {
		case string:
			if xssPayloadRe.MatchString(val) || strings.Contains(strings.ToLower(val), "data:text/html") {
				return true
			}
		case map[string]any:
			if hasExecutableContent(val) {
				return true
			}
		}
	}
	return false
}
