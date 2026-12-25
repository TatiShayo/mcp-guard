package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	"github.com/TatiShayo/mcp-guard/internal/a2ui"
	"github.com/TatiShayo/mcp-guard/internal/audit"
	"github.com/TatiShayo/mcp-guard/internal/policy"
)

type toolCallReq struct {
	ServerID string         `json:"server_id"`
	ToolName string         `json:"tool_name"`
	Args     map[string]any `json:"args"`
}

type toolVerifyReq struct {
	ServerID string                `json:"server_id"`
	Tool     policy.ToolDefinition `json:"tool"`
}

func main() {
	addr := flag.String("addr", ":8090", "listen address")
	logPath := flag.String("audit-log", "", "optional JSONL audit log file path (defaults to stdout)")
	flag.Parse()

	var logWriter io.Writer = os.Stdout
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatalf("open audit log: %v", err)
		}
		defer f.Close()
		logWriter = f
	}

	cfg := policy.DefaultPolicy()
	pins := policy.NewPinStore()
	catalog := a2ui.DefaultCatalog()
	logger := audit.NewLogger(logWriter)

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"mcp-guard"}`))
	})

	mux.HandleFunc("/mcp/verify-tool", func(w http.ResponseWriter, r *http.Request) {
		var req toolVerifyReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		d := pins.VerifyOrPin(req.ServerID, req.Tool, cfg.QuarantineNewServer)
		_ = logger.Emit("mcp_tool_verify", req.ServerID+":"+req.Tool.Name, d)
		writeDecision(w, d)
	})

	mux.HandleFunc("/mcp/call", func(w http.ResponseWriter, r *http.Request) {
		var req toolCallReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		d := policy.EvaluateToolCall(cfg, req.ToolName, req.Args)
		_ = logger.Emit("mcp_tool_call", req.ServerID+":"+req.ToolName, d)
		writeDecision(w, d)
	})

	mux.HandleFunc("/a2ui/validate", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		d := a2ui.ValidatePayload(body, catalog)
		_ = logger.Emit("a2ui_validate", "a2ui_surface", d)
		writeDecision(w, d)
	})

	fmt.Printf("mcp-guard listening on %s\n", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func writeDecision(w http.ResponseWriter, d policy.Decision) {
	w.Header().Set("Content-Type", "application/json")
	if !d.Allowed {
		w.WriteHeader(http.StatusForbidden)
	}
	_ = json.NewEncoder(w).Encode(d)
}
