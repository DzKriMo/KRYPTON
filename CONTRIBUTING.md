# Contributing

Thanks for taking an interest. KRYPTON is early, so the most useful
contributions right now are bug reports with reproductions, tests for edge
cases, and small focused pull requests.

## Before you start

- Read [ARCHITECTURE.md](ARCHITECTURE.md) and skim the
  [decision records](docs/decisions).
- For anything bigger than a bug fix, open an issue first so we can agree
  on the approach.
- Changes to scope evaluation, proxy framing, TLS or MCP are security
  sensitive. Explain the security impact in the pull request.

## Working on the code

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

CI runs the same three commands on Linux, macOS and Windows, and runs
the fuzz targets in `fuzz/` for a short time. See [fuzz/README.md](fuzz/README.md).

## Guidelines

- Keep pull requests small and about one thing.
- New behaviour needs tests, including malformed and hostile input, not
  just the happy path.
- Clients (CLI, MCP, desktop) call `krypton_application::Krypton`. Do not
  reach into storage or engines from a client.
- No `unsafe` code. The workspace forbids it.
- Do not break the MCP tool contract or the storage schema silently. Schema
  changes need a new migration; tool changes need a note in the changelog.
- Write commit messages that say what changed and why.

## Reporting bugs

Include the KRYPTON version or commit, your OS, the command you ran and
what happened. For proxy bugs, a raw request and response that reproduce
the problem help a lot. Remove anything sensitive first.

Security problems go through [SECURITY.md](SECURITY.md), not public
issues.
