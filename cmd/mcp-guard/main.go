// Command mcp-guard runs the MCP and A2UI firewall.
package main

import (
	"context"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/TatiShayo/mcp-guard/internal/a2ui"
	"github.com/TatiShayo/mcp-guard/internal/audit"
	"github.com/TatiShayo/mcp-guard/internal/policy"
	"github.com/TatiShayo/mcp-guard/internal/server"
)

// list is a repeatable string flag.
type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	var allowTools, denyTools, allowPaths list
	addr := flag.String("addr", "127.0.0.1:8090", "listen address")
	logPath := flag.String("audit-log", "", "JSONL audit log file path (defaults to stdout)")
	pinPath := flag.String("pins", "", "file that persists approved tool hashes (default: memory only)")
	requirePinned := flag.Bool("require-pinned", false, "block calls to tools that were never approved")
	resolveDNS := flag.Bool("resolve-dns", true, "block URLs whose hostname resolves to an internal address")
	flag.Var(&allowTools, "allow-tool", "permit only this tool (repeatable)")
	flag.Var(&denyTools, "deny-tool", "always block this tool (repeatable)")
	flag.Var(&allowPaths, "allow-path", "allowed path prefix (repeatable; default /workspace and ./)")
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
	cfg.AllowedTools, cfg.DeniedTools = allowTools, denyTools
	if len(allowPaths) > 0 {
		cfg.AllowedPathPrefixes = allowPaths
	}
	if *resolveDNS {
		cfg.Resolver = func(host string) ([]netip.Addr, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}

	pins := policy.NewPinStore()
	if *pinPath != "" {
		var err error
		if pins, err = policy.OpenPinStore(*pinPath); err != nil {
			log.Fatalf("load pins: %v", err)
		}
	}

	token := os.Getenv("MCP_GUARD_ADMIN_TOKEN")
	switch {
	case token == "":
		log.Print("MCP_GUARD_ADMIN_TOKEN not set: /mcp/approve is disabled")
	case len(token) < 16:
		log.Fatal("MCP_GUARD_ADMIN_TOKEN must be at least 16 characters")
	}

	srv := &http.Server{
		Addr: *addr,
		Handler: server.Handler(server.Options{
			Policy:        cfg,
			Pins:          pins,
			Catalog:       a2ui.DefaultCatalog(),
			Logger:        audit.NewLogger(logWriter),
			AdminToken:    token,
			RequirePinned: *requirePinned,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("mcp-guard listening on %s", *addr)
	log.Fatal(srv.ListenAndServe())
}
