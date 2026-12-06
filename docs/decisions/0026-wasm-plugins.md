# 0026: WebAssembly plugins with declared permissions

Status: Accepted

## Context

Every team has checks no scanner ships: an internal header that must
never leak, a framework's debug switch, a token format of their own.
They need to add them without forking KRYPTON. But a plugin runs on
every captured exchange, which holds cookies, tokens and private data,
and code from the internet should not get those by default, nor the
file system or the network.

## Decision

1. **Plugins are WebAssembly modules** with a manifest, `plugin.toml`:
   id, name, version, description, author, license, interface version,
   kind, the permissions it asks for, and limits on fuel (roughly,
   instructions) and memory per call. Version 1 has one kind: passive
   checks.
2. **A module may import nothing.** No WASI, no host functions: no file
   system, network, clock or randomness. A module that imports anything
   is refused. It exports `memory`, `alloc` and `check`; the host writes
   one exchange as JSON into memory it allocates, and `check` returns
   where its JSON answer is.
3. **Plugins see only what they were granted.** Permissions are
   `request-head`, `request-body`, `response-head`, `response-body` and
   `credentials`. Anything not granted is left out of the input, and
   credential header values arrive as `[redacted]` unless `credentials`
   is granted. Bodies are cut at 256 KiB.
4. **A person grants permissions at install**, by listing exactly what
   the manifest asks for (`krypton plugins install --grant ...`, or the
   Dashboard, which shows them first). Agents cannot install, enable,
   disable or remove plugins. Each of these is audited, the install with
   the plugin's hash and permissions.
5. **The installed file is pinned.** Install copies the module into the
   project and records its SHA-256. A module that no longer matches is
   not run until it is installed again.
6. **Every call runs in a fresh instance** of an interpreter (wasmi),
   with the manifest's fuel (at most 500 million) and memory (at most
   64 MiB). A plugin that traps, runs out of fuel or returns bad output
   is logged and skipped for that exchange; the rest of the pipeline
   carries on. Nothing carries over from one exchange to the next.
7. **What a plugin reports is a finding like any other**, with the check
   `plugin:<plugin id>:<issue id>`, the plugin's name and version in the
   description, and the exchange as evidence. At most 20 per call.

## Consequences

- Plugins can be written in any language that compiles to WebAssembly
  without imports; `examples/plugins/debug-headers` is one in Rust.
- An interpreter is slower than compiled WebAssembly. Passive checks
  read one exchange each, which an interpreter handles easily; heavy
  plugins should ask for more fuel, and a person sees that at install.
- Plugins cannot send requests yet. Active checks would need a host
  function that sends through the scope and job checks, and a new
  permission; that is left for a later interface version.
