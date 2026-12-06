# KRYPTON

KRYPTON is an open-source workbench for testing the security of web
applications. It is written in Rust and built around one engine that a
desktop app, a command line tool and AI clients (through the Model Context
Protocol) all share.

The project is at an early stage. What works today is the first vertical
slice from the [specification](docs/specification-v0.1.md): a capture proxy,
project storage, scope rules, HTTPS interception, a Repeater, a CLI, an MCP
server and a first desktop app. There is no crawler or scanner yet. See
[ROADMAP.md](ROADMAP.md).

## What works

- **Projects.** A project is a directory with a SQLite database and a blob
  store for raw messages.
- **Scope.** Include and exclude rules by host, domain, IP network, scheme,
  port and path. Every decision comes with an explanation.
- **Proxy.** An HTTP/1.x proxy that forwards plain HTTP and records both
  sides byte for byte.
- **HTTPS interception.** With a locally generated CA that you trust
  yourself, HTTPS to in-scope hosts is decrypted and recorded, over
  HTTP/1.1 or HTTP/2, whichever the server speaks. Other hosts
  get a blind tunnel. See the
  [TLS trust model](docs/architecture/tls-trust-model.md).
- **Traffic history.** Search by host, method, status, URL text and scope.
  Credential headers are redacted on display unless you ask to see them.
- **Site map.** Endpoints found in history, grouped by host and path, one
  per method and path template (`/users/{n}`). Each shows status codes,
  content types, parameter names by location and the raw URLs behind it,
  with scope evaluated against the current rules.
- **WebSockets.** Every message of a WebSocket connection is recorded
  against the handshake that opened it, in both directions. The desktop
  app can send your own messages into a live connection. `ws://` through
  `CONNECT`, as browsers do it, is recorded when HTTPS interception is on.
- **Match and replace.** Project rules that set or remove headers and
  replace text in heads or bodies of requests and responses as they pass.
  History keeps both versions and names the rules that applied.
- **Upstream proxy and login.** Send all traffic through an HTTP or SOCKS5
  proxy, and require a username and password on the listener.
- **Intercept.** Hold in-scope requests, and optionally their responses, in
  the desktop app, edit them, then forward or drop them. History keeps
  both the original and what was sent.
- **Repeater.** Send a raw request to an in-scope target, or replay a
  captured one, from the desktop app, the CLI or through MCP. Replays link
  back to the exchange they came from. In the desktop app, Repeater tabs
  are saved in the project, can be grouped into collections and keep
  their own send history.
- **Intruder.** Mark positions in a request with pairs of `§` and fill
  them from payload lists or number ranges, with sniper, battering ram,
  pitchfork and cluster bomb attacks. Payloads can get a prefix, suffix,
  replacement or any Decoder step. Results record status, length, time,
  grep matches and extracted values, and can be sorted and filtered.
- **Crawler.** Follows links, `GET` forms, paths in scripts, robots.txt,
  sitemaps and OpenAPI documents from in-scope URLs and fills the site
  map. It never submits forms that post and skips logout links.
- **Roles.** Named users to send as: headers, a cookie jar, values such
  as tokens and CSRF fields kept from responses, and a login request that
  runs again when a response shows the session ended. Repeater, Intruder
  and the crawler can all send as a role.
- **Access control.** Send captured requests again as each role and with
  no credentials, with the original session removed, and see in one
  matrix which roles got what the original user got.
- **Findings and passive checks.** In-scope traffic is checked as it is
  recorded for missing security headers, weak cookie flags, risky CORS,
  error messages, leaked secrets, weak JWTs and more, without sending
  anything. Findings merge by place, carry evidence and reproduction
  steps, and can be marked confirmed, false positive or fixed.
- **Active scanning.** Reflected XSS, SQL injection (error and boolean),
  path traversal, open redirect, template injection and command
  injection, each reported only when it meets a written confirmation
  standard, usually a second probe that must behave as predicted.
- **Reports and exports that leave credentials behind.** Markdown, HTML
  or JSON reports and whole-project exports, with cookies, tokens, keys
  and passwords redacted on the way out.
- **A browser for single-page apps.** `krypton browse` runs pages in
  a headless Chrome or Edge through KRYPTON, recording the API calls
  their scripts make and blocking anything out of scope.
- **Plugins that see only what you grant.** Passive checks as
  WebAssembly modules with no access to files or the network, and only
  the parts of each exchange you allowed; see
  [docs/plugins.md](docs/plugins.md).
- **Teams without a server.** Testers share work as redacted exports
  and merge each other's traffic, findings and decisions; see
  [docs/teams.md](docs/teams.md).
- **Assessments as code.** A TOML file runs a whole test headless in CI
  and fails the build only on new findings; see
  [docs/assessments.md](docs/assessments.md).
- **A published benchmark.** Against Juice Shop, DVWA and crAPI the
  scanner found 13 of 16 known flaws with no false positives; the
  method, scripts and misses are in [bench/](bench/README.md).
- **An AI client that asks first.** Over MCP, an agent reads a summary
  of the attack surface, records hypotheses that stay unverified until
  you promote them, and proposes test plans with a budget that run only
  after you approve them.
- **Out-of-band callbacks.** A callback server you run yourself
  (`krypton oast serve`) hears DNS lookups and HTTP requests from the
  target, so scans also confirm blind SSRF and blind command injection.
- **Jobs.** Intruder, the crawler, access tests and scans run as jobs with a rate, a concurrency and a
  request limit the engine enforces. Jobs can be paused, resumed and
  cancelled from the desktop app or the CLI, whichever started them.
- **Inspector.** Headers, cookies, query and form parameters, JSON bodies
  and decoded JWTs next to the raw message. Edits rewrite only the part
  changed, so the raw text stays exact.
- **Decoder and Comparer.** Chains of URL, Base64, Base64URL, hex, HTML,
  Unicode escape, gzip, deflate and JWT steps that say when a step failed
  or had to guess. Compare text, bytes or JSON structure, ignoring case,
  whitespace, patterns or JSON paths.
- **Variables and diff.** Project variables written `{{name}}` fill in
  tokens and other values at send time. Any two requests or responses can
  be compared side by side.
- **Audit log.** Scope changes, proxy runs, sends (allowed and refused),
  the start and end of every job,
  revealed secrets and every MCP tool call are written to an append-only
  log.
- **MCP.** A stdio server with tools for the project overview, scope,
  target validation, captured traffic, the site map and WebSocket messages. Two more tools send requests,
  but only after a person allows it for the project.

## Installing

Releases on GitHub have desktop installers (AppImage and deb, DMG, MSI
and setup program) and CLI archives for Linux, macOS and Windows, with
`SHA256SUMS` and build provenance attestations. See
[docs/releasing.md](docs/releasing.md#verifying-a-download) for how to
check a download.

## Building

You need a stable Rust toolchain (1.85 or newer).

```sh
cargo build --release
```

The binary ends up at `target/release/krypton`.

## Quick start

```sh
# Create a project and allow one test application.
krypton init my-test
cd my-test
krypton scope add include --host app.local --port 8080
krypton scope add exclude --host app.local --path /logout

# Check what is in scope and why.
krypton scope check http://app.local:8080/api/users

# Run the proxy, then point your browser or curl at 127.0.0.1:8080.
krypton proxy --listen 127.0.0.1:8081
curl -x http://127.0.0.1:8081 http://app.local:8080/

# Optional: decrypt HTTPS for in-scope hosts. Trust the printed
# certificate in a browser profile used only for testing.
krypton ca init
krypton proxy --listen 127.0.0.1:8081 --intercept-https

# Optional: rewrite traffic, go through another proxy, require a login.
krypton rules add --name agent --target request --set-header User-Agent KRYPTON
krypton settings upstream socks5://127.0.0.1:1080
krypton proxy --listen 127.0.0.1:8081 --auth alice:s3cret

# Look at what was captured.
krypton traffic list --in-scope
krypton traffic show <id>
krypton inspect <id>        # headers, cookies, parameters, JWT claims
krypton traffic ws <id>     # messages of a WebSocket connection
krypton sitemap list --in-scope
krypton sitemap show <endpoint-id>

# Send a captured request again, or a hand-written one.
krypton replay <id>
krypton send --target http://app.local:8080 --file request.txt

# Fill in {{token}} from project variables, and compare two responses.
krypton vars set token eyJhbGciOi...
krypton send --target http://app.local:8080 --file request.txt --vars
krypton diff <id> <other-id>

# Try ids 1 to 500 in one position, flagging responses that say "admin".
# template.txt holds the request with the position marked: id=§1§
krypton intruder --target http://app.local:8080 --template template.txt   --set numbers:1:500 --match admin --rate 20
krypton jobs list

# Send as a logged-in user: record a login, keep the password in a variable.
krypton vars set password 'correct horse'
krypton roles login-from alice <login-exchange-id>
krypton send --target http://app.local:8080 --file request.txt --role alice

# Send everything captured for a host again as bob and with no
# credentials, and show the requests where someone got the same answer.
krypton access run --host app.local --role bob
krypton access show <job-id> --same-only

# See what the passive checks found, most severe first.
krypton findings list --min-severity low
krypton findings show <finding-id>

# Actively test the parameters of everything captured for a host.
krypton scan --host app.local

# Run a callback server on a host the target can reach, then point the
# project at it so scans also look for blind SSRF and command injection.
krypton oast serve --http 0.0.0.0:8080 --token "$OAST_TOKEN"
krypton oast set --server http://oast.example.com:8080 --token "$OAST_TOKEN"

# Crawl the application, two links deep, and see what it found.
krypton crawl --seed http://app.local:8080/ --depth 2
krypton sitemap list --in-scope
krypton jobs results <job-id> --sort length --desc

# Peel layers off a value, and compare two JSON files by structure.
krypton decode url-decode base64-decode gzip-decode -i 'H4sIAAAA...'
krypton compare before.json after.json --mode json --ignore-path '$.meta'

krypton audit
```

Commands look for the project in the current directory. Use `--project` or
the `KRYPTON_PROJECT` environment variable to point somewhere else.

## Desktop app

A Tauri window over the same engine: proxy controls, live traffic, scope,
Repeater and the audit log. See
[docs/user-guide/desktop.md](docs/user-guide/desktop.md) for how to run it.

## Using it from Claude Code

See [docs/mcp/claude-code.md](docs/mcp/claude-code.md). In short:

```sh
claude mcp add krypton -e KRYPTON_PROJECT=/path/to/my-test -- krypton mcp serve
```

## Only test what you are allowed to test

KRYPTON is for testing applications you own or have written permission to
test. Scope rules help you stay inside an engagement, but they are not
permission. You are responsible for how you use the tool.

## Repository layout

```
apps/cli              krypton command line tool
apps/desktop          desktop app (Tauri), built on its own
frontend              desktop app UI (React, TypeScript)
crates/domain         shared types (no I/O)
crates/scope          scope rules and evaluation
crates/http-model     HTTP/1.x heads, framing, redaction
crates/storage        SQLite metadata and blob store
crates/proxy          capture proxy
crates/tls            local CA and TLS settings for interception
crates/application    services every client goes through
crates/mcp-server     Model Context Protocol server
docs/                 specification, architecture notes, decisions, guides
fuzz/                 cargo-fuzz targets (nightly)
spikes/               kept experiments, such as the HTTP/2 relay
```

[ARCHITECTURE.md](ARCHITECTURE.md) explains how these fit together.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues go through
[SECURITY.md](SECURITY.md), not public issues.

## License

Copyright 2026 DzKriMo.

Licensed under the [Apache License, Version 2.0](LICENSE). Unless you say
otherwise, any contribution you submit is licensed under the same terms.
