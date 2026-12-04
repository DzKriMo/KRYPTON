# 0003: Minimal MCP server without an SDK, stdio first

Status: Accepted

## Context

The specification asks for MCP from the first release and suggests
evaluating the official Rust SDK (`rmcp`). The first milestone only needs
a handful of read-only tools over stdio. The SDK's macro-based API has
changed between releases, and pulling it in now would tie the server's
shape to whichever version we picked.

## Decision

- Implement the subset of MCP that KRYPTON uses directly: JSON-RPC 2.0
  over newline-delimited stdio, `initialize` with protocol version
  negotiation, `ping`, `tools/list` and `tools/call`.
- Supported protocol revisions are listed in
  `krypton_mcp_server::SUPPORTED_PROTOCOL_VERSIONS`. If a client asks for
  an unknown revision, the server offers the newest one it supports.
- Tools call application services only. Results carry both a text block
  and `structuredContent`.
- Every tool call is written to the audit log with the client name given
  at initialization. If the audit write fails, the call returns an error
  and no data.
- Message content is redacted, capped at 64 KiB and labelled as untrusted.

## Consequences

- Small surface that is easy to read and test without a client.
- Streamable HTTP, resources, prompts, progress and cancellation are not
  implemented. When they are needed, re-evaluate `rmcp`; the tool handlers
  are independent of the transport code and can move over.
- We must track MCP specification changes ourselves.
