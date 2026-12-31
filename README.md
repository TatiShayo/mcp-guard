# mcp-guard: MCP tool and A2UI policy service

A small Go service, with no dependencies, that an agent host asks before it trusts an MCP tool, calls it, or renders an A2UI message.

**It advises; it does not intercept.** A client that does not ask is not restrained. See [WALKTHROUGH.md](WALKTHROUGH.md#known-limits).

## Endpoints

| Endpoint | Body | Purpose |
|---|---|---|
| `POST /mcp/verify-tool` | `{"server_id","tool":{"name","description","inputSchema"}}` | Scan a definition, then check it against its approved hash |
| `POST /mcp/approve` | same, plus `Authorization: Bearer $MCP_GUARD_ADMIN_TOKEN` | Approve (or re-approve) a definition |
| `POST /mcp/call` | `{"server_id","tool_name","args"}` | Check arguments and approval state before a call |
| `POST /a2ui/validate` | an A2UI message | Check message shape, components, functions and payloads |
| `GET /health` | | Liveness |

Allowed requests return `200`; refused ones `403` (`400` or `413` for requests it will not parse) with `rule_id` and `reason`.

## Rules

| Rule | Refuses |
|---|---|
| `MCP-001` | Poisoned tool definitions, hidden or BiDi Unicode |
| `MCP-002` | Tools not yet approved (quarantine) |
| `MCP-003` | Definitions that changed after approval (rug pull) |
| `MCP-004` | Tools denied, or missing from the allowlist |
| `MCP-005` | Path traversal, sensitive files, paths outside the allowed prefixes, `file:` URLs |
| `MCP-006` | Destructive or remote-execution shell commands |
| `MCP-007` | Destructive SQL |
| `MCP-008` | SSRF to internal addresses, unapproved URL schemes |
| `MCP-009` | Malformed, ambiguous, over-deep or oversized requests |
| `MCP-010` | Approval without the admin token |
| `A2UI-001`–`007` | Invalid JSON, version, shape, size, component, payload or function |

## Run

```bash
go test ./...
export MCP_GUARD_ADMIN_TOKEN=$(openssl rand -hex 24)   # 16+ characters; without it nothing can be approved
go run ./cmd/mcp-guard --pins pins.json --audit-log audit.jsonl
```

It listens on `127.0.0.1:8090`.

| Flag | Default | |
|---|---|---|
| `--pins` | memory only | File that keeps approvals and quarantine across restarts |
| `--require-pinned` | off | Also refuse calls to tools that were never submitted for verification |
| `--allow-tool`, `--deny-tool` | none | Tool allowlist and denylist (repeatable) |
| `--allow-path` | `/workspace`, `./` | Allowed path prefixes (repeatable) |
| `--resolve-dns` | on | Refuse hostnames that resolve to internal addresses |
| `--audit-log` | stdout | JSONL events, read by [`ai-siem`](https://github.com/TatiShayo/ai-siem) |
