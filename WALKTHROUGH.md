# Walkthrough and audit notes

## How a tool call is judged

```
verify-tool ─▶ scan every string ─▶ hash whole definition ─▶ unknown: quarantine
                                                          └▶ changed: rug pull, taint
approve (admin token) ─▶ pin the hash
call ─▶ strict JSON ─▶ tool allow/deny ─▶ walk all arguments ─▶ quarantine / taint check
```

| Area | File |
|---|---|
| HTTP handlers | `internal/server/server.go` |
| Strict JSON decoding | `internal/strictjson/strictjson.go` |
| Argument walk, shell and SQL checks | `internal/policy/policy.go`, `content.go` |
| URL and SSRF checks | `internal/policy/network.go` |
| Hashing, quarantine, rug pulls | `internal/policy/pins.go` |
| A2UI | `internal/a2ui/validator.go` |

## What the audit found

Each of these was reproduced against the previous code, which allowed the request.

| Severity | Finding | Fix |
|---|---|---|
| Critical | Only top-level string arguments were inspected: a command in an array or a URL in a nested object passed | Walk the whole argument tree; join argv-style arrays |
| Critical | SSRF check missed `HTTP://`, `http://2130706433/`, `http://127.1/`, `localhost.` | Parse the URL, normalise legacy IPv4 spellings, refuse reserved ranges, resolve names |
| Critical | `file:///etc/passwd` and `~/.aws/credentials` passed; `AllowedPathPrefixes` was never enforced | Enforce prefixes; refuse sensitive paths and `file:` |
| High | `{"args":…,"ARGS":…}`: Go matches keys case-insensitively, so the checker and the tool could read different values | Refuse duplicate keys (ignoring case) and unknown fields |
| High | `rm -fr` and `DELETE FROM public.users` passed | Broader command and SQL rules |
| High | A2UI: `<script>` inside an array, `onclick` handlers and payloads in function arguments passed | Walk every value |
| High | No way to approve a tool, so quarantine could never be lifted | `/mcp/approve`, behind an admin token |
| High | Quarantine did not stop calls | Quarantined and poisoned definitions are refused at `/mcp/call` |
| Medium | The A2UI validator expected a different message shape from the v1.0 specification | Accept the [specified envelope](https://a2ui.org/specification/v1.0-a2ui/), plus a strict legacy form |
| Medium | Listened on all interfaces, no timeouts or body limit | Localhost default, timeouts, 1 MiB cap |

## Changes you might notice

- The default address is `127.0.0.1:8090`, not all interfaces.
- A tool submitted to `verify-tool` cannot be called until it is approved.
- Path-like arguments outside the allowed prefixes are refused. An argument holding a URL *path* such as `/api/users` can be caught by this; adjust `--allow-path`.
- `openUrl`, `Image` and `Video` are not in the default A2UI catalog, because each can send data to a remote host.
- Unknown request fields are refused.
- URL arguments with embedded credentials (`http://user:pass@host`) are refused.
- Any invisible character in a definition or argument is refused, including the zero-width joiners used in some emoji and in Persian and Indic text.

## Verify it

```bash
gofmt -l . && go vet ./... && go test -race ./...
```

`internal/policy/bypass_test.go` holds the bypasses above, `review_test.go` those an independent review found in the first version of the fixes (with ordinary arguments that must still pass); `quarantine_test.go` and `internal/server/server_test.go` cover approval and rug pulls.

## Known limits

- **Advisory only.** Nothing forces a client to ask, or to honour the answer.
- **No caller authentication** except on approval. Anyone who can reach the port can quarantine or taint a tool, which denies service. Too many quarantined entries (10,000) makes unknown tools be refused.
- **DNS rebinding.** A hostname is resolved when checked, and may resolve differently when the tool fetches it. The fetcher has to pin the address.
- **Redirects.** Only the URL given is checked. A public URL can redirect to an internal one.
- **Key names matter.** A host without a scheme (`127.0.0.1`) is recognised only under URL-like keys, and an absolute path containing spaces only under path-like keys.
- **Pattern matching.** Shell, SQL and poisoning rules catch known shapes. A shell has endless spellings; do not rely on this in place of a sandbox.
- `server_id` is whatever the client says it is.

## Next

1. A real MCP proxy (stdio and Streamable HTTP), so checks cannot be skipped.
2. Per-tool argument schemas as an allowlist.
3. Caller authentication.
4. Go fuzz tests for the decoder and URL checks.
