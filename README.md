# mcp-guard — Unified MCP & Google A2UI v1.0 Security Firewall

Zero-dependency Go runtime firewall sitting between AI agents, **Model Context Protocol (MCP)** tool servers, and **Google A2UI v1.0** generative UI streams.

## Capabilities
- **SHA-256 Tool Pinning & Rug-Pull Detection (`MCP-002` / `MCP-003`):** Quarantines unseen MCP servers and blocks runtime schema/description mutations.
- **Tool Poisoning & Hidden Unicode Detection (`MCP-001`):** Catches prompt-injection directives, BiDi overrides, and zero-width Unicode characters in tool metadata and arguments.
- **Least-Privilege Execution Policies (`MCP-004`–`MCP-008`):** Blocks path traversal, destructive shell commands (`rm -rf`, piped `curl | sh`), destructive SQL, and SSRF to private/loopback/cloud-metadata IPs.
- **Google A2UI v1.0 Catalog Validation (`A2UI-001`–`A2UI-007`):** Enforces a strict allowlist of native UI components and agent/renderer functions, blocking raw HTML/JS/XSS payloads.
- **AI-SIEM Telemetry:** Emits structured JSONL audit events directly consumable by `ai-siem`.

## Quick Start
```bash
go test -v ./...
go run ./cmd/mcp-guard --addr :8090
```
