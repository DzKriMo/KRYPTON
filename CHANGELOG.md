# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- `bench/perf` measures the proxy's throughput and latency (ADR 0034).
  Against Burp Suite Community on the same machine: 989 to 1,087
  requests a second recording every one, against 151, in 20 MB against
  0.8 to 1.3 GB.
- HTTP/2 single-packet races: `krypton race --http2` and the HTTP/2 box
  in Repeater send every copy as a stream on one connection and release
  the final frames together.
- Active checks for web cache poisoning through unkeyed forwarding
  headers (on a cache-busted URL, so no one else is served the probe),
  OAuth `redirect_uri` that is not checked, and HTTP request smuggling
  by timing (CL.TE first, TE.CL only when CL.TE is ruled out). Passive
  checks for OAuth requests without `state`, the implicit flow, and
  code flows without PKCE.
- GraphQL (ADR 0033): `krypton graphql` reads the schema through
  introspection and sends one operation per query, arguments as
  variables, so the scanner tests each. Read-only GraphQL POSTs are
  scanned like GETs. Passive checks report introspection and field
  suggestions.
- The sequencer (ADR 0032): `krypton sequencer` collects many samples
  of a token from a cookie, header or pattern, and reports repeats,
  counters, per-position entropy and bit tests, with a verdict.
- Race conditions (ADR 0031): `krypton race` and the Race button in
  Repeater send 2 to 50 copies of a request so they reach the server at
  the same moment, each written but for its last byte until all are
  ready. Every copy is recorded and responses are grouped.
- Content discovery (ADR 0030): `krypton discover` requests names from a
  word list in a folder and the folders found in it, learns each
  folder's answer for a missing name first, and marks only answers that
  differ. Passive checks report exposed `.git` folders, `.env` files,
  phpinfo pages, server-status, Spring Boot actuators, database dumps,
  password files, configuration backups and `.DS_Store`.
- Active checks for XML external entities (in band, and blind with a
  callback server), JWT signatures that are not verified or accept
  `alg: none`, and Host header injection through `X-Forwarded-Host`.
  XML element text is tested as a parameter.
- A passive check for JWTs signed with a common HMAC secret, tried
  offline.
- A role's login can have a first request, such as a GET of the login
  page, whose cookies go with the login and whose CSRF token can be sent
  in it as `{{name}}` (desktop Roles page, `prepare` in a role file).
- DOM-based cross-site scripting (ADR 0029): `krypton scan --dom` opens
  captured pages in a headless browser with probes in their query and
  fragment, and reports a place only when its probe's script runs.
- Stored cross-site scripting and stored template injection: after the
  probes, each parameter of a request that changes data gets a value
  meant to be kept, and captured pages are fetched again to find it.
  The finding is placed at the parameter that stored it.
- Time-based SQL injection for MySQL, PostgreSQL, SQL Server and Oracle,
  reported only when 5, 0 and 10 second delays all show in the response
  time.
- Cookies, the `User-Agent`, `Referer` and `X-Forwarded-For` headers,
  and nested JSON values are tested as parameters. Cookies and headers
  are tested once per host, with server-side checks only.
- Open redirect probes try ways around allow lists that only look at
  how an address starts or what it contains.
- The active scan tests path segments as parameters: up to three per
  request, named `segment N`, placeholders such as `{n}` first. A
  fourth benchmark target, Invicti's public REST API, has all its flaws
  in the path (`bench/vulnweb-rest`).

- Sharing projects (ADR 0028): `krypton project merge` and Merge on the
  Dashboard bring a teammate's export into your project. Traffic and
  hypotheses join, findings meet by key and take their decision where
  yours is open, conflicting decisions are listed, and scope is widened
  only when asked. See `docs/teams.md`.

- Crawling with a headless browser (ADR 0027): `krypton browse` and
  "Crawl with a browser" on the desktop Crawler page open pages in a
  local Chrome or Edge through a KRYPTON proxy, so links and API calls
  made by scripts are recorded. Every request the pages make is checked
  against scope and a budget before it leaves the browser.

- WebAssembly plugins (ADR 0026): passive checks as modules that import
  nothing, run in a fresh sandboxed instance per exchange with fuel and
  memory limits, and see only what a person granted at install
  (`krypton plugins`, desktop Dashboard). Installed modules are pinned
  by hash. `docs/plugins.md` explains how to write one, and
  `examples/plugins/debug-headers` is one in Rust. Project schema
  version 13.

- Holding WebSocket messages in flight (ADR 0025): with "WebSocket
  messages" ticked in the intercept rules, text and binary messages in
  both directions are held whole on connections the rules pick, to be
  forwarded, edited or dropped. Control frames keep flowing; unchanged
  messages go on byte for byte.

- History retention (ADR 0024): a policy removes exchanges older than a
  number of days, out-of-scope ones sooner, or all but the newest N,
  never touching evidence of findings and hypotheses or Repeater sends.
  Blob files nothing refers to are removed too. Applied hourly while
  the proxy runs, or now with `krypton history prune` (with
  `--dry-run`) and on the desktop Dashboard.

- Assessments as code (ADR 0023): a TOML file with scope, roles, a
  crawl, requests, a scan and fail rules runs headless with
  `krypton assess run`, compares its findings with an earlier run, and
  exits 1 when new findings reach the fail level. Results are JSON
  (`krypton-assessment/1`) with a Markdown summary for CI pages. See
  `docs/assessments.md`.

- Reports and project export (ADR 0022): `krypton report` writes
  findings as Markdown, a self-contained HTML page or JSON
  (`krypton-report/1`), optionally with the evidence requests and
  responses. `krypton project export` writes scope, traffic, findings
  and hypotheses to a folder of JSON files (`krypton-export/1`), and
  `krypton project import` makes a new project from one. Credentials and
  secrets are redacted unless a person asks otherwise. Also on the
  desktop Findings page and Dashboard, and as the MCP tool
  `generate_report`. Formats are described in `docs/formats.md`.

- Agent workflow over MCP (ADR 0021): a surface summary of what is in
  scope and worth a look; hypotheses an AI client records, kept apart
  from findings until a person promotes them; and test plans (crawls,
  scans, access tests with a budget) that run only after a person
  approves them (`krypton plans`, `krypton hypotheses`,
  `krypton surface`, desktop Agent page). Project schema version 12.

- A scanner benchmark against Juice Shop, DVWA and crAPI, with its
  method, scripts and results (`bench/`). KRYPTON found 13 of the 16
  known flaws in its check classes, with no false positives.

- Out-of-band callbacks (ADR 0020): `krypton oast serve` runs a
  self-hosted callback server that records HTTP requests and DNS lookups
  carrying a probe's id, read back with a token. With a server set
  (`krypton oast set`, desktop Findings page), scans also look for blind
  server-side request forgery and blind command injection, confirmed
  when the server hears the probe. Project schema version 11.

- Active scanning (ADR 0019): reflected XSS, error and boolean SQL
  injection, path traversal, open redirect, server-side template
  injection and OS command injection, tested in query, form and JSON
  parameters of captured requests. Each check reports only what meets
  its written confirmation standard. Scans run as jobs, GET, HEAD and
  OPTIONS only unless asked, optionally as a role (`krypton scan`,
  desktop Findings page).

- Findings and passive checks (ADR 0018): every in-scope exchange is
  checked as it is recorded for missing security headers, cookie flags,
  CORS that trusts other origins with credentials, error messages and
  stack traces, secrets and internal addresses, version headers,
  directory listings, unsigned or non-expiring JWTs, sensitive URL
  parameters and mixed content. Findings merge by check and place, keep
  evidence and reproduction steps, and can be marked by a person
  (`krypton findings`, desktop Findings page). Project schema version 10.

- Access-control testing (ADR 0017): captured requests are sent again
  as each chosen role and with no credentials, after removing the
  original session, and each response is compared with the original as
  same, similar, denied, different or failed. Only GET, HEAD and OPTIONS
  unless asked. Results show as a matrix (`krypton access`, desktop
  Access control page).

- Roles (ADR 0016): named users with headers, a cookie jar, values
  extracted from responses and a login request that runs again when a
  response shows the session ended, logging in once for many parallel
  sends. Repeater tabs, Intruder and the crawler can send as a role
  (`krypton roles`, `--role`, desktop Roles page and role pickers).
  MCP clients cannot use roles. Project schema version 9.

- Crawler (ADR 0015): follows HTML links, `GET` forms, paths in scripts,
  redirects, robots.txt, sitemaps and OpenAPI documents from in-scope
  seeds, with a depth limit, exclude patterns (logout links by default),
  extra headers and optional GraphQL introspection. It runs as a job and
  fills the site map (`krypton crawl`, desktop Crawler page).

- Job engine for bulk sends (ADR 0014): every job has a rate, a
  concurrency and a request limit, clamped to 50 per second, 20 at once
  and 100,000 requests (2, 1 and 500 for MCP clients). Jobs are paused,
  resumed and cancelled through the project, so any process with it open
  can control them, and a job whose process stopped shows as interrupted.
  Jobs are audited when they start and end; their exchanges are tagged
  with the job. Project schema version 8.
- Intruder: positions marked with `§`, sniper, battering ram, pitchfork
  and cluster bomb attacks, list and number range payloads, prefix,
  suffix, replace and Decoder step processors, grep match and extract,
  and per-request results that sort and filter (`krypton intruder`,
  `krypton jobs`, desktop Intruder page, "Send to Intruder" in Traffic).

### Changed

- The proxy is about five times faster while recording (198 to 1,087
  requests a second in `bench/perf`) and no longer runs out of local
  ports under load: it keeps upstream connections, stores messages up
  to 256 KiB in the database (project schema version 14), commits
  captures in groups, and caches scope, rules and SQL statements
  (ADR 0034).
- A DOM check probe that runs is reported as reflected cross-site
  scripting, confirmed in a browser, when the server's own response
  carries it; `dom-xss` is kept for pages that build it from the
  address.
- The benchmark runs the DOM check, and DVWA's role logs in by itself
  with a first request for the CSRF token.
- Input reflected in a JSON body that is served as HTML is reported as
  the low `json-as-html` finding, not as cross-site scripting, since
  another site cannot send that body without a preflight.
- A probe that fails or comes back empty is no longer read as evidence,
  so a network failure cannot make an SQL injection report.
- Jobs try a request that could not connect once more after two
  seconds.
- `bench/run.sh` runs against remote targets (`SCOPE_ARGS`,
  `SCAN_HOST`, `NO_CALLBACKS`, `RATE`, `CONCURRENCY`).
- SQL injection checks know more database errors (SQLite, SQL Server,
  Oracle, driver stack traces), try numbers both bare and quoted, and
  report a quote that breaks the server with no message as tentative.
- A failed login request sent as a role no longer logs the role in
  again.
- `krypton findings list --json` prints findings for scripts.

## 0.1.0 - 2026-12-06

First release.

### Added

- Release workflow: tagging a version builds CLI archives and desktop
  installers for Linux, macOS and Windows into a draft GitHub release,
  with SHA256SUMS and build provenance attestations. macOS notarization,
  Windows Authenticode and update signing switch on when their secrets
  are set (docs/releasing.md).
- Desktop updates: builds made with an updater key can check for and
  install a newer signed release from the Dashboard, only when asked.
- Intercepting responses: with "Responses too" in the hold rules, the
  response to each held-worthy request is held as well and can be edited,
  forwarded or dropped. History keeps the server's original response.
- Match-and-replace rules for proxied requests and responses: set or
  remove headers, replace text or regular expressions in heads and
  bodies, in scope by default. Exchanges keep the original request and
  response and list the rules that applied (`krypton rules`, desktop
  Match and replace page). Project schema version 7.
- Upstream proxies: HTTP (CONNECT) and SOCKS5 with optional credentials,
  used by the proxy, the Repeater and MCP sends (`krypton settings
  upstream`, `krypton proxy --upstream`, desktop Proxy page).
- Basic authentication on the proxy listener (`krypton proxy --auth`,
  desktop Proxy page). A listener reachable from other machines now
  requires credentials unless `--no-auth` is given.
- Decoder: chained URL, Base64, Base64URL, hex, HTML entity, Unicode
  escape, gzip, deflate and JWT steps that stop on errors and warn about
  lossy or guessed results (`krypton decode`, desktop Decoder page).
- Comparer: text, bytes (hex dump) and JSON structure comparison with
  ignore rules for case, whitespace, regular expressions and JSON paths
  (`krypton compare`, desktop Comparer page). `krypton diff` and the
  Repeater compare gain the same modes and rules.
- Inspector: headers, cookies, query and form parameters, Set-Cookie,
  JSON bodies and decoded JWTs (claims, times, unsigned and expired
  notes) next to the raw message in Repeater, Intercept and Traffic.
  Edits rewrite only the edited part of the raw text and can update
  Content-Length. `krypton inspect <id>` prints the same view. New
  `krypton-codec` crate.
- Repeater workspace: several tabs that are saved in the project, named
  collections that keep tabs after they are closed, and a send history
  per tab. Project variables written `{{name}}` are filled in at send
  time (`krypton vars`, `krypton send --vars`); undefined names and
  template payloads such as `{{7*7}}` are sent as typed. Variable changes
  are audited by name only, and MCP clients cannot use them. Side by side
  line diff of any two requests or responses in the desktop app,
  `krypton diff` and the MCP tool `compare_exchanges`. Project schema
  version 6.
- Site map: endpoints derived from history (origin, method and path
  template), with hit counts, status codes, response content types,
  parameter names by location and up to ten raw URLs each. Scope is
  shown per endpoint and summarised per directory and host. Kept up to
  date as traffic is stored, and built from history when an older project
  is opened. Desktop Site map page, `krypton sitemap list|show|rebuild`,
  and MCP tools `list_endpoints` and `get_endpoint`. Project schema
  version 5.
- WebSockets: messages in both directions are recorded against their
  handshake exchange, with fragments joined and client payloads unmasked.
  The desktop app shows them under the handshake and can send text or
  binary messages into a live, in-scope connection (scope checked and
  audited). `krypton traffic ws <id>` and the MCP tool
  `get_websocket_messages` read them. The proxy removes the compression
  offer from upgrade requests so messages stay readable, and keeps the
  original request. Project schema version 4.
- Plain HTTP sent into an intercepted `CONNECT` tunnel, which is how
  browsers reach `ws://` servers through a proxy, is now relayed and
  recorded instead of failing the TLS handshake.
- HTTP/2 in intercepted HTTPS: the proxy checks what the real server
  speaks before answering the client, relays HTTP/2 streams one to one and
  records them as normalized `HTTP/2` exchanges. Replays of HTTP/2
  exchanges are sent as HTTP/1.1.
- Intercept: hold requests that match rules (in scope by default), edit,
  forward or drop them from the desktop app. Unanswered holds are dropped
  after 5 minutes. Edited exchanges keep the original request, and every
  decision is audited. Project schema version 3.
- Desktop app (Tauri 2, React): proxy controls, live traffic with replay,
  scope editing and checks, Repeater and the audit log, all through the
  same application services as the CLI.
- Repeater: `krypton send` sends a raw request to an in-scope target and
  `krypton replay` resends a captured one. Exchanges record the exchange
  they were derived from.
- MCP tools `send_request` and `replay_exchange`, off by default and
  enabled per project with `krypton settings mcp-send in-scope`, limited
  to 100 sends per session.
- Project schema version 2, upgraded automatically from version 1.
- HTTPS interception: `krypton ca` commands to create, show, export and
  regenerate a local CA, and `krypton proxy --intercept-https`, which
  decrypts in-scope hosts and leaves the rest as blind tunnels.
- Property tests for HTTP parsing, framing, redaction, chunked relaying
  and scope evaluation, and cargo-fuzz targets for the same code.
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

### Fixed

- `CONNECT host:80` was refused as having no port, because the URL parser
  drops a port equal to the scheme's default.
- MCP `next_offset` was set on the last page; out-of-range `limit` and
  `status` values were silently accepted; `get_recent_traffic` could not
  page. Audit entries for MCP searches and scope checks now record their
  arguments and verdicts.
