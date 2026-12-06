# Roadmap

Milestones are capability gates, not dates. The longer design is in the
[specification](docs/specification-v0.1.md).

## Where KRYPTON aims to be better than existing tools

Matching every Burp Suite feature would take years and still leave KRYPTON
second. The plan is parity on what testers use every day, then a lead
where established tools are weak:

- **AI agents under real control.** MCP is part of the core. Scope,
  quotas, approvals and the audit log are enforced by the engine, not by
  the client.
- **Findings you can trust.** Every finding carries the exact requests
  that reproduce it. Nothing is marked confirmed without a confirmation
  step.
- **Built for automation.** Everything the desktop app does also works
  from the CLI and MCP, and an assessment can be described in a file and
  run in CI.
- **Open.** Checks and plugins are readable and reviewable, and plugins
  run sandboxed with declared permissions.

## Done: first vertical slice

- [x] Workspace, domain types, CI
- [x] Scope engine with tests for encodings, redirects and IP forms
- [x] HTTP/1.x message model and framing
- [x] Capture proxy with HTTPS interception
- [x] Project storage, schema migrations and audit log
- [x] CLI, MCP server (read and, when allowed, send) and desktop app
- [x] Repeater with scope checks on every send
- [x] Property tests and fuzz targets for the parsers and scope
- [x] HTTP/2 spike and [ADR 0004](docs/decisions/0004-http2-support.md)

## Phase A: daily-driver parity

Goal: a manual engagement without needing another proxy.

- [x] Intercept and edit requests in flight, with hold rules
- [x] Intercept and edit responses
      ([ADR 0012](docs/decisions/0012-intercepting-responses.md))
- [x] HTTP/2 relaying as decided in ADR 0004
- [x] WebSocket message capture and sending into live connections
      ([ADR 0006](docs/decisions/0006-websockets.md))
- [x] Holding and editing WebSocket messages in flight
      ([ADR 0025](docs/decisions/0025-holding-websocket-messages.md))
- [x] Site map and endpoint and parameter inventory
      ([ADR 0007](docs/decisions/0007-site-map.md))
- [x] Repeater tabs, collections, variables and response diff
      ([ADR 0008](docs/decisions/0008-repeater-workspace.md))
- [x] Inspector: headers, cookies, JWT, parameters
      ([ADR 0009](docs/decisions/0009-inspector.md))
- [x] Decoder and Comparer
      ([ADR 0010](docs/decisions/0010-decoder-and-comparer.md))
- [x] Match-and-replace rules, upstream proxy, proxy authentication
      ([ADR 0011](docs/decisions/0011-rewrite-upstream-and-auth.md))
- [x] Installers, signed releases and updates
      ([ADR 0013](docs/decisions/0013-releases-and-updates.md)); platform
      code signing waits for certificates

## Phase B: attack tooling

- [x] Job engine with pause, resume, cancel and engine-enforced rate limits
      ([ADR 0014](docs/decisions/0014-job-engine-and-intruder.md))
- [x] Intruder: sniper, battering ram, pitchfork, cluster bomb; payload
      processors; grep and extract rules
- [x] Crawler with API discovery (OpenAPI, GraphQL, JavaScript)
      ([ADR 0015](docs/decisions/0015-crawler.md))
- [x] Headless browser for pages that build their links at run time
      ([ADR 0027](docs/decisions/0027-browser-crawling.md))
- [x] Session handling: login macros, token refresh, multiple roles
      ([ADR 0016](docs/decisions/0016-roles-and-sessions.md))
- [x] Access-control testing: replay traffic as each role and diff the
      results ([ADR 0017](docs/decisions/0017-access-control-testing.md))

## Phase C: scanner

- [x] Passive checks (headers, cookies, CORS, leaks, JWT)
      ([ADR 0018](docs/decisions/0018-findings-and-passive-checks.md))
- [x] Active checks with a written confirmation standard for each
      ([ADR 0019](docs/decisions/0019-active-checks.md))
- [x] Self-hostable out-of-band callback service
      ([ADR 0020](docs/decisions/0020-out-of-band-callbacks.md))
- [x] Findings with reproduction steps, evidence and confidence
- [x] Public benchmark against deliberately vulnerable apps, with method
      ([bench/](bench/README.md))

## Phase D: what sets KRYPTON apart

- [x] Agent workflow over MCP: surface summary, approved test plans with
      budgets, safe actions, labelled hypotheses
      ([ADR 0021](docs/decisions/0021-agent-workflow.md))
- [x] Assessments as code, run headless in CI with finding diffs
      ([ADR 0023](docs/decisions/0023-assessments-as-code.md))
- [x] Shared projects for teams, by merging redacted exports
      ([ADR 0028](docs/decisions/0028-sharing-projects.md))
- [x] WASM plugins with declared permissions
      ([ADR 0026](docs/decisions/0026-wasm-plugins.md))
- [x] Reports in Markdown, HTML and JSON with redaction
      ([ADR 0022](docs/decisions/0022-reports-and-export.md))

## Housekeeping

- [x] History retention limits and blob cleanup
      ([ADR 0024](docs/decisions/0024-history-retention.md))
- [x] Project export with redaction, and import
      ([ADR 0022](docs/decisions/0022-reports-and-export.md))
