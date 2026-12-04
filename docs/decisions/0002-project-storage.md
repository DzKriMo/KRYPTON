# 0002: SQLite for metadata, files for message bytes

Status: Accepted

## Context

Projects need to survive restarts, be searchable and be easy to move
between machines. Captured messages range from a few hundred bytes to
many megabytes. Several processes (the proxy, the CLI and the MCP server)
may have one project open at the same time.

## Decision

- A project is a directory containing `krypton.db` and `blobs/`.
- SQLite holds metadata and indexes. It runs in WAL mode with a busy
  timeout so separate processes can take turns.
- Raw message bytes are stored as files under `blobs/`, named by UUID and
  written to a temporary file first, then renamed.
- The database is accessed with `rusqlite` (bundled SQLite) rather than
  SQLx. Every query is synchronous and short, the bundled build removes a
  system dependency, and there is no async database driver to manage.
- Schema changes are numbered migrations tracked with
  `PRAGMA user_version`. A project with a newer schema than the running
  build is refused.
- The audit table has triggers that reject `UPDATE` and `DELETE`.

## Consequences

- Copying the directory copies the project. A proper export format is
  still needed for sharing with redaction applied.
- Blob files are not deleted when exchanges are. Retention and cleanup
  come with history limits.
- Timestamps are stored as Unix milliseconds so they sort correctly.
