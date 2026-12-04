# Roadmap

Milestones are capability gates, not dates. The full plan is in section 15
of the [specification](docs/specification-v0.1.md).

## Now: first vertical slice

- [x] Workspace, domain types, CI
- [x] Scope engine with tests for encodings, redirects and IP forms
- [x] HTTP/1.x message model and framing
- [x] Capture proxy (plain HTTP, CONNECT tunnels)
- [x] Project storage and audit log
- [x] CLI
- [x] MCP stdio server with read-only tools
- [x] Verify the MCP flow end to end in Claude Code

## Next: proxy and traffic

- [x] HTTPS interception following the
      [TLS trust model](docs/architecture/tls-trust-model.md)
- [x] HTTP/2 spike and decision record
- [ ] HTTP/2 relaying as decided in
      [ADR 0004](docs/decisions/0004-http2-support.md)
- [x] Fuzz the head parser, framing and chunked relay
- [ ] History retention limits and blob cleanup
- [ ] Project export with redaction

## Then: Repeater and controlled MCP actions

- [x] Request execution service shared by Repeater and MCP
- [x] Scope and policy checks on every outgoing request
- [x] Per-project switch and per-session quota for MCP actions that send
      traffic
- [ ] Job model with cancellation for long-running work (crawls, scans)

## Desktop

- [x] Tauri shell with proxy controls, live traffic, scope, Repeater and
      audit log
- [ ] Installers for Windows, macOS and Linux
- [ ] Inspector views (headers, cookies, JSON, JWT) next to raw text

## Later

Crawler, Intruder, passive and active scanner, findings and reports, WASM
plugins. See the specification.
