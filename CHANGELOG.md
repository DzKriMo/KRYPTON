# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- Apache License 2.0.
- Cargo workspace with domain, scope, HTTP model, storage, proxy,
  application and MCP server crates.
- Scope rules (host, domain, IP network, scheme, port, path) with
  explained decisions and redirect checks.
- HTTP/1.x capture proxy with CONNECT tunnelling.
- Project storage in SQLite with a file blob store and append-only audit
  log.
- `krypton` CLI: `init`, `status`, `scope`, `proxy`, `traffic`, `audit`,
  `mcp serve`.
- MCP stdio server with read-only tools for project, scope and traffic.
