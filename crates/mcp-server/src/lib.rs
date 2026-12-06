//! Model Context Protocol server for KRYPTON.
//!
//! Speaks JSON-RPC 2.0 over stdio, one message per line. Only the parts
//! of MCP that KRYPTON uses are implemented: initialization, ping and
//! tools. See `docs/decisions/0003-mcp-server.md` for why this is not
//! built on an SDK yet.
//!
//! Most tools are read-only. Agent tools (ADR 0021) let a client record
//! hypotheses and propose test plans; a plan's steps run only after a
//! person approves it, within its budget.
//!
//! Of the rest, most are read-only. The two that send traffic only work when a
//! person has allowed MCP sends for the project, are limited per session,
//! and are scope-checked by the application layer. Every tool call is
//! written to the project audit log before its result is returned; a call
//! that cannot be audited fails.

mod agent;
mod protocol;
mod sender;
mod tools;

use std::io::{self, BufRead, Write};

use krypton_application::Krypton;

pub use protocol::{McpServer, SUPPORTED_PROTOCOL_VERSIONS};
pub use sender::{MAX_SENDS_PER_SESSION, MIN_SEND_INTERVAL};

/// Serves MCP on stdin/stdout until stdin closes.
pub fn serve_stdio(app: Krypton) -> io::Result<()> {
    let stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut server = McpServer::new(app);
    for line in stdin.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = server.handle_line(&line) {
            writeln!(stdout, "{reply}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}
