// Package server exposes the mcp-guard HTTP API.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"unicode"

	"github.com/TatiShayo/mcp-guard/internal/a2ui"
	"github.com/TatiShayo/mcp-guard/internal/audit"
	"github.com/TatiShayo/mcp-guard/internal/policy"
	"github.com/TatiShayo/mcp-guard/internal/strictjson"
)

const (
	maxBody = 1 << 20
	maxID   = 256
)

// Options wires the guard together.
type Options struct {
	Policy  policy.PolicyConfig
	Pins    *policy.PinStore
	Catalog a2ui.CatalogConfig
	Logger  *audit.Logger
	// AdminToken enables POST /mcp/approve. Empty disables it.
	AdminToken string
	// RequirePinned blocks /mcp/call for tools that were never approved.
	RequirePinned bool
}

type toolCallReq struct {
	ServerID string         `json:"server_id"`
	ToolName string         `json:"tool_name"`
	Args     map[string]any `json:"args"`
}

type toolReq struct {
	ServerID string                `json:"server_id"`
	Tool     policy.ToolDefinition `json:"tool"`
}

type handler struct{ Options }

// Handler returns the API routes.
func Handler(o Options) http.Handler {
	h := handler{o}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"mcp-guard"}`))
	})
	mux.HandleFunc("POST /mcp/verify-tool", h.verify)
	mux.HandleFunc("POST /mcp/approve", h.approve)
	mux.HandleFunc("POST /mcp/call", h.call)
	mux.HandleFunc("POST /a2ui/validate", h.a2ui)
	return mux
}

func (h handler) verify(w http.ResponseWriter, r *http.Request) {
	var req toolReq
	if !h.decode(w, r, "mcp_tool_verify", &req) || !h.identifiers(w, r, "mcp_tool_verify", req.ServerID, req.Tool.Name) {
		return
	}
	d := h.Pins.VerifyOrPin(req.ServerID, req.Tool, h.Policy.QuarantineNewServer)
	h.finish(w, r, http.StatusForbidden, "mcp_tool_verify", req.ServerID+":"+req.Tool.Name, d)
}

func (h handler) approve(w http.ResponseWriter, r *http.Request) {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || h.AdminToken == "" || subtle.ConstantTimeCompare([]byte(got), []byte(h.AdminToken)) != 1 {
		h.finish(w, r, http.StatusForbidden, "mcp_tool_approve", "unauthorized", policy.Decision{
			RuleID: "MCP-010", Severity: "high", Framework: "LLM03:2026",
			Reason: "approval requires the admin token",
		})
		return
	}
	var req toolReq
	if !h.decode(w, r, "mcp_tool_approve", &req) || !h.identifiers(w, r, "mcp_tool_approve", req.ServerID, req.Tool.Name) {
		return
	}
	target := req.ServerID + ":" + req.Tool.Name
	// Poisoned definitions cannot be approved.
	if d := policy.ScanTool(req.Tool); d != nil {
		h.finish(w, r, http.StatusForbidden, "mcp_tool_approve", target, *d)
		return
	}
	hash := h.Pins.Approve(req.ServerID, req.Tool)
	if err := h.Pins.Save(); err != nil {
		log.Printf("persist pins: %v", err)
		http.Error(w, "could not persist pin", http.StatusInternalServerError)
		return
	}
	h.finish(w, r, http.StatusForbidden, "mcp_tool_approve", target, policy.Decision{
		Allowed: true, RuleID: "MCP-OK", Severity: "info", Reason: "approved sha256=" + hash[:12],
	})
}

func (h handler) call(w http.ResponseWriter, r *http.Request) {
	var req toolCallReq
	if !h.decode(w, r, "mcp_tool_call", &req) || !h.identifiers(w, r, "mcp_tool_call", req.ServerID, req.ToolName) {
		return
	}
	d := policy.EvaluateToolCall(h.Policy, req.ToolName, req.Args)
	if d.Allowed {
		if blocked := h.Pins.CheckCall(req.ServerID, req.ToolName, h.RequirePinned); blocked != nil {
			d = *blocked
		}
	}
	h.finish(w, r, http.StatusForbidden, "mcp_tool_call", req.ServerID+":"+req.ToolName, d)
}

func (h handler) a2ui(w http.ResponseWriter, r *http.Request) {
	body, ok := h.body(w, r, "a2ui_validate")
	if !ok {
		return
	}
	h.finish(w, r, http.StatusForbidden, "a2ui_validate", "a2ui_surface", a2ui.ValidatePayload(body, h.Catalog))
}

func (h handler) body(w http.ResponseWriter, r *http.Request, event string) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		h.finish(w, r, http.StatusRequestEntityTooLarge, event, "request", malformed("request body unreadable or larger than 1 MiB"))
		return nil, false
	}
	return body, true
}

// decode rejects anything ambiguous, including unknown fields: a caller that
// sends "arguments" instead of "args" must not be told the call is safe.
func (h handler) decode(w http.ResponseWriter, r *http.Request, event string, v any) bool {
	body, ok := h.body(w, r, event)
	if !ok {
		return false
	}
	if err := strictjson.Unmarshal(body, v); err != nil {
		h.finish(w, r, http.StatusBadRequest, event, "request", malformed("invalid request: "+err.Error()))
		return false
	}
	return true
}

func (h handler) identifiers(w http.ResponseWriter, r *http.Request, event string, ids ...string) bool {
	for _, id := range ids {
		if id == "" || len(id) > maxID || strings.IndexFunc(id, unicode.IsControl) >= 0 {
			h.finish(w, r, http.StatusBadRequest, event, "request", malformed("server_id and tool name must be 1-256 printable bytes"))
			return false
		}
	}
	return true
}

func malformed(reason string) policy.Decision {
	return policy.Decision{RuleID: "MCP-009", Severity: "medium", Framework: "LLM01:2026", Reason: reason}
}

// finish audits and writes a decision; status is used when it is a block.
func (h handler) finish(w http.ResponseWriter, r *http.Request, status int, event, target string, d policy.Decision) {
	client, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		client = r.RemoteAddr
	}
	if err := h.Logger.EmitFrom(client, event, target, d); err != nil {
		log.Printf("audit log write failed: %v", err)
	}
	w.Header().Set("Content-Type", "application/json")
	if !d.Allowed {
		w.WriteHeader(status)
	}
	_ = json.NewEncoder(w).Encode(d)
}
