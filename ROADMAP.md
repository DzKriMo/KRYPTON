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
- [ ] Verify the MCP flow end to end in Claude Code and document results

## Next: proxy and traffic

- [ ] HTTPS interception following the
      [TLS trust model](docs/architecture/tls-trust-model.md)
- [ ] HTTP/2 spike and decision record
- [ ] Fuzz the head parser, framing and chunked relay
- [ ] History retention limits and blob cleanup
- [ ] Project export with redaction

## Then: Repeater and controlled MCP actions

- [ ] Request execution service shared by Repeater and MCP
- [ ] Scope and policy checks on every outgoing request
- [ ] Approval flow for MCP actions that send traffic
- [ ] Job model with cancellation

## Later

Desktop app (Tauri), crawler, Intruder, passive and active scanner,
findings and reports, WASM plugins. See the specification.
