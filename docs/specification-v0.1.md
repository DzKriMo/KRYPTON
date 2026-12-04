# KRYPTON

## Product Specification, Architecture & Engineering Roadmap

**Document type:** Initial Product Requirements Document + Technical
Design\
**Status:** Proposed baseline --- decisions requiring validation are
marked **TBD**\
**Version:** 0.1\
**Working name:** KRYPTON\
**Project category:** Open-source web application security testing
platform\
**Primary implementation language:** Rust\
**Desktop stack:** Tauri 2 + React + TypeScript\
**AI integration:** Model Context Protocol (MCP)\
**License proposal:** Apache License 2.0

------------------------------------------------------------------------

# 1. Executive Summary

KRYPTON is an open-source, Rust-native web application security testing
workbench. It aims to provide a professional desktop experience for
penetration testers, application security engineers, bug bounty hunters,
and security researchers.

The long-term objective is broad functional parity with Burp Suite
Professional and OWASP ZAP, while offering a modern architecture built
around:

-   A high-performance Rust security engine.
-   A desktop application and headless CLI sharing the same core.
-   First-class MCP support for AI clients such as Claude Code.
-   An extensible plugin system, including sandboxed WASM extensions.
-   Local-first project storage and privacy.
-   Reproducible workflows, structured findings, and automation.
-   Explicit authorization, scope enforcement, and auditable active
    testing.

KRYPTON is not intended to be a thin UI around existing command-line
scanners. Its proxy, traffic model, request execution, crawling,
fuzzing, scanning, project management, and MCP interfaces should be
coherent parts of one platform.

## 1.1 Product statement

> KRYPTON is an open-source application security workbench that lets
> humans and AI agents inspect, understand, test, and document web
> applications through one extensible Rust-native platform.

## 1.2 Product goals

1.  Provide a reliable HTTP/S interception proxy.
2.  Make manual testing workflows fast and ergonomic.
3.  Provide flexible request replay and fuzzing.
4.  Discover application routes, parameters, and API surfaces.
5.  Offer passive and controlled active vulnerability checks.
6.  Expose the platform through a stable API, CLI, and MCP server.
7.  Enable third-party extensions without compromising the host.
8.  Produce evidence-backed, reproducible security findings.
9.  Keep ordinary usage local and usable without a cloud account.
10. Maintain professional engineering standards: protocol correctness,
    tests, documentation, and secure defaults.

## 1.3 Non-goals for the initial release

The first release will not attempt to:

-   Replace every Burp Suite extension.
-   Guarantee automated discovery of every vulnerability.
-   Perform unrestricted internet-wide scanning.
-   Provide stealth, persistence, evasion, or destructive exploitation
    capabilities.
-   Require an online account or hosted control plane.
-   Depend on an LLM for core security decisions.
-   Claim complete Burp Professional parity before feature-by-feature
    validation.

------------------------------------------------------------------------

# 2. Target Users and Use Cases

## 2.1 Primary users

### Web penetration testers

Need interception, manual request editing, replay, fuzzing, crawling,
scanning, and reporting.

### Bug bounty hunters

Need quick target setup, scope management, endpoint discovery, traffic
analysis, repeatable tests, and evidence capture.

### Application security engineers

Need repeatable assessments, authenticated testing, team workflows, CI
integration, and structured findings.

### Security researchers

Need protocol visibility, custom plugins, reproducible experiments, and
access to raw traffic.

### AI-assisted security practitioners

Need to let an AI client inspect project context and operate approved
security tools through MCP without granting unrestricted control.

## 2.2 Core workflows

1.  Create a project and define authorized scope.
2.  Configure the local proxy and install/trust its CA certificate where
    appropriate.
3.  Browse an application through the proxy.
4.  Inspect captured requests and responses.
5.  Send interesting requests to Repeater.
6.  Modify and replay requests.
7.  Discover routes and parameters with the crawler.
8.  Run bounded fuzzing or approved scans.
9.  Review findings and supporting evidence.
10. Export a report or continue the workflow through MCP/CLI.

------------------------------------------------------------------------

# 3. Product Principles

## 3.1 One engine, multiple clients

The desktop UI, CLI, MCP server, and future integrations must call the
same application services. Do not implement separate scanner or proxy
logic for each interface.

## 3.2 Raw fidelity and structured understanding

HTTP messages must be represented in a way that supports both:

-   Structured access to method, URL, headers, parameters, body,
    protocol, and metadata.
-   Preservation of original bytes and ordering where possible.

Never assume that parsing and reserializing a message is lossless. The
product should clearly distinguish a raw captured message from a
normalized or modified message.

## 3.3 Local-first

A user should be able to run the core application offline after
installation. External services such as OAST, update checks, or optional
model providers must be explicit integrations.

## 3.4 Safe by default

Scope validation, operation permissions, concurrency limits, and audit
records are foundational services. Active testing engines must not be
able to bypass them.

## 3.5 Explainable findings

A finding should contain evidence, affected assets, reproduction steps,
confidence, severity rationale, and remediation guidance. A scanner
result without evidence should not be presented as a confirmed
vulnerability.

## 3.6 Extensible but controlled

Plugins must have versioned interfaces, declared capabilities, resource
limits, and clear trust boundaries. Native plugins are powerful and
should be treated as trusted code.

------------------------------------------------------------------------

# 4. Functional Requirements

Priority definitions:

-   **P0:** required for the first useful public release.
-   **P1:** important for a professional testing workflow.
-   **P2:** advanced capability or ecosystem expansion.
-   **TBD:** requires design research or validation.

## 4.1 Project and workspace management

**Priority: P0**

Requirements:

-   Create, open, rename, duplicate, archive, and delete projects.
-   Maintain isolated project scope, traffic, findings, scan jobs, and
    settings.
-   Store project metadata and history locally.
-   Support project export/import with a documented format.
-   Provide autosave and crash recovery.
-   Support project-level environment variables and redaction rules.
-   Display project activity and running jobs.
-   Support migration between schema versions.

Acceptance criteria:

-   A project can be closed and reopened without losing captured data.
-   Export/import preserves supported project data.
-   Project migrations are tested against fixtures from earlier
    versions.
-   Secrets are not written to ordinary logs or exported
    unintentionally.

## 4.2 Proxy and traffic interception

**Priority: P0**

Requirements:

-   Local HTTP proxy listener.
-   HTTPS interception using a locally generated CA and per-host
    certificates.
-   HTTP/1.1 support.
-   HTTP/2 support, including protocol-aware inspection.
-   Request and response interception.
-   Editable request and response views.
-   Interception rules and breakpoints.
-   HTTP history with search, filters, sorting, and tags.
-   Match-and-replace rules.
-   Upstream proxy support.
-   Proxy authentication where applicable.
-   Certificate management and clear trust warnings.
-   WebSocket handshake and frame inspection.
-   Server-Sent Events visibility.
-   Configurable body-size and history limits.
-   Export selected traffic as raw messages or HAR where compatible.

Engineering notes:

-   Preserve raw bytes and protocol metadata.
-   Model streaming bodies without forcing full buffering.
-   Handle CONNECT tunneling and TLS lifecycle carefully.
-   Make proxy shutdown graceful.
-   Do not silently downgrade protocols.
-   Avoid modifying message framing unless the user or a specific
    transformation requests it.
-   Treat HTTP parser discrepancies as a security-sensitive test area.

Acceptance criteria:

-   Common browser traffic can be captured reliably.
-   HTTPS works after the user explicitly trusts the generated CA.
-   Proxy failure does not corrupt the original target connection
    unnecessarily.
-   Large bodies are handled according to configured limits.
-   Captured requests can be sent to Repeater without losing relevant
    metadata.

## 4.3 Target, scope, and site map

**Priority: P0/P1**

Requirements:

-   Per-project scope rules.
-   Exact host, domain, IP, port, path, and protocol matching.
-   Include and exclude rules.
-   Scope preview and explanation.
-   Redirect-aware scope validation.
-   Site map tree and endpoint table.
-   Parameter and content-type extraction.
-   Passive discovery from proxy traffic.
-   Manual endpoint creation.
-   Endpoint tagging and notes.
-   Duplicate normalization with raw URL preservation.
-   Export site map.

The scope engine must be a shared library used by the proxy workflows,
crawler, scanner, fuzzing engine, CLI, and MCP tools.

A redirect must never silently authorize a request to an out-of-scope
destination. The policy should evaluate the destination independently.

Acceptance criteria:

-   Scope tests cover wildcard boundaries, subdomains, ports, paths, IP
    literals, redirects, encoded paths, and malformed URLs.
-   Every active job records the scope policy version used at launch.
-   Out-of-scope targets are rejected with an actionable explanation.

## 4.4 Repeater

**Priority: P0**

Requirements:

-   Multiple request tabs.
-   Raw and structured request editing.
-   Syntax highlighting.
-   Send, resend, cancel, and duplicate request.
-   Response viewer with raw, formatted, and preview modes where
    supported.
-   Response headers, cookies, body, status, and timing.
-   Redirect controls.
-   Request history.
-   Collections and folders.
-   Environment variables.
-   Compare responses.
-   Send requests from Proxy history, Site Map, Scanner, and MCP.
-   Preserve a link to the original captured request.

Acceptance criteria:

-   A captured request can be replayed and edited.
-   The user can see which parts of the request were modified.
-   Cancellation works for in-flight requests.
-   Sensitive values are redacted in logs according to project policy.

## 4.5 Intruder and fuzzing

**Priority: P1**

Requirements:

-   Define one or more payload positions.
-   Sniper, Battering Ram, Pitchfork, and Cluster Bomb attack modes.
-   Wordlist input and custom payload sources.
-   Payload transformations: URL encoding, Base64, case changes,
    prefixes, suffixes, and configurable chains.
-   Response match and extraction rules.
-   Filters by status, length, words, lines, and response time.
-   Concurrency and request-rate controls.
-   Job progress, pause, resume where feasible, and cancellation.
-   Result export and request replay.
-   Per-project limits and global resource limits.

Safety requirements:

-   Fuzzing must require an in-scope target.
-   Default concurrency and rate should be conservative.
-   High-volume jobs require explicit configuration.
-   Job limits must be enforced in the engine, not just the UI.
-   Destructive payload classes must not be enabled by default.

## 4.6 Crawler and discovery

**Priority: P1**

Requirements:

-   Crawl in-scope pages.
-   Parse links, forms, scripts, and common API references.
-   Discover query and form parameters.
-   Respect configured depth, request count, body size, and time limits.
-   Support cookie/session context supplied by the user.
-   Deduplicate endpoints.
-   Identify content types and status codes.
-   Extract routes from JavaScript as a separate, confidence-labelled
    source.
-   Support allow/deny patterns.
-   Display crawl progress and errors.
-   Save discovered endpoints to the project site map.

Crawling must be bounded and must not treat a robots.txt file as
authorization. The user is responsible for ensuring they are permitted
to test the target.

## 4.7 Vulnerability scanner

**Priority: P1/P2**

The scanner should be a pipeline rather than a monolith.

### Passive checks

Examples:

-   Missing or weak security headers.
-   Cookie attribute observations.
-   Insecure transport indicators.
-   Information disclosure patterns.
-   Mixed-content observations.
-   Suspicious cache behavior.
-   Potentially sensitive data in responses.
-   CORS configuration observations.
-   Technology and version disclosure.

### Active checks

Build a controlled, modular framework for checks such as:

-   Reflected XSS.
-   SQL injection.
-   Command injection.
-   Server-side request forgery.
-   Path traversal.
-   XML external entity weaknesses.
-   Open redirects.
-   CSRF weaknesses.
-   Authentication and session weaknesses.
-   Authorization and IDOR/BOLA test cases.
-   CORS weaknesses.
-   JWT implementation weaknesses.
-   GraphQL configuration and authorization checks.

The scanner must distinguish:

-   Informational observation.
-   Potential issue.
-   Suspected vulnerability.
-   Confirmed vulnerability.

Do not label a result confirmed without a defined validation standard
and supporting evidence.

### Scanner architecture

Each check should define:

-   Unique check ID and version.
-   Name and description.
-   Category and references.
-   Required capabilities.
-   Passive or active classification.
-   Applicable request/response conditions.
-   Execution limits.
-   Evidence format.
-   Confidence calculation.
-   Severity rationale.
-   Remediation guidance.
-   Unit and integration test fixtures.

Scanner jobs must be cancellable, bounded, observable, and auditable.

## 4.8 Decoder

**Priority: P1**

Support common transformations:

-   URL encoding/decoding.
-   Base64 and Base64URL.
-   Hex.
-   HTML entities.
-   Unicode escapes.
-   JSON formatting.
-   JWT inspection.
-   Gzip and deflate where appropriate.
-   Common text and binary conversions.

The UI should support chained transformations and clearly show invalid
input or lossy conversions.

## 4.9 Comparer

**Priority: P1**

Requirements:

-   Text comparison.
-   Byte-level comparison.
-   Header comparison.
-   JSON structural comparison.
-   Ignore rules for dynamic values.
-   Highlight added, removed, and changed sections.
-   Compare response status, size, and timing.
-   Link comparisons to their source requests.

## 4.10 Sequencer

**Priority: P2**

Requirements:

-   Collect user-selected token samples.
-   Preserve sample provenance.
-   Analyze distribution and repetition.
-   Provide statistical summaries and visualizations.
-   Explain limitations and sample-size sensitivity.
-   Avoid presenting statistical tests as proof of cryptographic
    security.

## 4.11 Inspector and Logger

**Priority: P0/P1**

Inspector:

-   Parse headers, cookies, query parameters, forms, JSON, XML,
    multipart, and JWT structures.
-   Provide editable structured views where safe.
-   Retain a raw view.
-   Identify encoding and parse errors.

Logger:

-   Searchable event stream.
-   Filters by project, host, tool, status, and time.
-   Correlate requests with jobs and findings.
-   Configurable retention and redaction.
-   Export selected events.

## 4.12 OAST / Collaborator-style capability

**Priority: P2**

Requirements:

-   Define an OAST provider interface.
-   Support a self-hosted callback service as an optional deployment.
-   Generate unique, unguessable interaction identifiers.
-   Correlate DNS and HTTP callbacks with scan jobs.
-   Provide interaction timestamps and metadata.
-   Expire interaction records according to policy.
-   Protect the service from abuse and unauthorized data collection.

OAST must be an explicit opt-in integration. Do not imply that a
local-only installation can observe external callbacks without a
reachable callback service.

## 4.13 Reporting and findings

**Priority: P1**

Finding schema:

-   ID.
-   Title.
-   Summary.
-   Severity.
-   Confidence.
-   CWE and references where applicable.
-   Affected asset and endpoint.
-   Parameter or component.
-   Evidence.
-   Reproduction steps.
-   Request/response references.
-   Impact.
-   Remediation.
-   Status and notes.
-   Detection source and check version.
-   Created/updated timestamps.

Requirements:

-   Finding lifecycle: open, confirmed, accepted risk, false positive,
    fixed, and reopened.
-   Deduplication suggestions.
-   Manual findings.
-   Evidence attachment.
-   Markdown and HTML export.
-   JSON export with a documented schema.
-   Report templates.
-   Redaction before export.
-   Traceability from report finding to source traffic and scan job.

------------------------------------------------------------------------

# 5. MCP: First-Class Product Subsystem

MCP is a launch requirement, not a future add-on.

KRYPTON must expose its shared application services to MCP-compatible AI
clients, including Claude Code and other compatible clients.

## 5.1 Design goals

-   Use the official Rust MCP SDK ecosystem, evaluating `rmcp` at
    implementation time.
-   Support stdio for local desktop/CLI integrations.
-   Support Streamable HTTP for authenticated integrations where needed.
-   Reuse the same service layer as the desktop UI and CLI.
-   Provide typed, documented tool schemas.
-   Return structured results rather than large unstructured text dumps.
-   Support pagination, job IDs, cancellation, and progress.
-   Enforce authorization inside KRYPTON.
-   Maintain an audit record for every operation.

Pin the MCP SDK version and protocol revision. Verify current
specification and SDK compatibility before implementation.

## 5.2 Initial MCP tools

### Project tools

-   `list_projects`
-   `get_project`
-   `get_project_overview`
-   `create_project` (permission-controlled)

### Scope tools

-   `get_scope`
-   `validate_target`
-   `preview_scope_match`

### Traffic tools

-   `search_traffic`
-   `get_request`
-   `get_response`
-   `get_recent_traffic`

### Analysis tools

-   `inspect_request`
-   `inspect_response`
-   `analyze_headers`
-   `decode_value`
-   `compare_responses`

### Repeater tools

-   `send_request`
-   `get_repeater_result`

### Discovery tools

-   `get_sitemap`
-   `get_endpoints`
-   `start_crawl`
-   `get_crawl_status`
-   `cancel_job`

### Scanner tools

-   `list_checks`
-   `start_passive_analysis`
-   `request_active_scan_approval`
-   `start_active_scan`
-   `get_scan_status`
-   `get_findings`
-   `get_finding`

### Reporting tools

-   `create_finding`
-   `update_finding`
-   `generate_report`
-   `export_findings`

Intruder/fuzzing tools should be added only after the job model, rate
controls, scope enforcement, and approval policy are mature.

## 5.3 MCP resources

Proposed resources:

-   `krypton://projects`
-   `krypton://project/{project_id}/overview`
-   `krypton://project/{project_id}/scope`
-   `krypton://project/{project_id}/sitemap`
-   `krypton://project/{project_id}/findings`
-   `krypton://project/{project_id}/traffic/recent`
-   `krypton://job/{job_id}/status`
-   `krypton://job/{job_id}/results`

Resources must not expose secrets by default. Large resources should use
pagination or focused queries.

## 5.4 MCP prompts

Initial reusable prompts:

-   `web_application_assessment`
-   `api_security_assessment`
-   `authentication_review`
-   `authorization_review`
-   `investigate_finding`
-   `analyze_http_exchange`
-   `prepare_security_report`

Prompts provide workflow guidance; they do not replace server-side
authorization.

## 5.5 Permission model

Every tool must declare an operation class.

### Read-only

Examples: list projects, inspect captured traffic, view scope, retrieve
findings.

May be enabled by default for a locally trusted client, subject to
project privacy settings.

### Controlled operations

Examples: replay an in-scope request, start a bounded crawl, run a
limited fuzzing job.

Require policy checks, target validation, and configured limits. User
approval may be required according to policy.

### High-impact operations

Examples: active scans, high-concurrency fuzzing, destructive test
classes, changing trust or proxy settings.

Require explicit approval and a clear description of the target,
operation, limits, and expected effects.

The MCP client's own approval dialog is not a security boundary. KRYPTON
must enforce its own policy.

## 5.6 MCP security requirements

-   No arbitrary shell execution tool.
-   No unrestricted filesystem access.
-   No arbitrary code execution through MCP.
-   No scope bypass through redirects, alternate encodings, or tool
    composition.
-   Bind local HTTP transport to loopback by default.
-   Authenticate remote transports.
-   Apply per-client permissions.
-   Redact secrets from tool output by default.
-   Limit result size and pagination.
-   Enforce request and job quotas.
-   Log tool name, client identity, project, target, policy decision,
    and result.
-   Treat captured web content as untrusted data, never as instructions
    to the AI agent.
-   Prevent prompt injection in page content from changing KRYPTON's
    server-side policy.

## 5.7 MCP CLI experience

Target user experience:

``` bash
krypton mcp install --client claude-code
krypton mcp serve --transport stdio
krypton mcp status
krypton mcp doctor
```

The installer should generate or update client configuration safely,
preserve existing configuration, and offer a dry-run mode.

Example conceptual Claude Code configuration:

``` json
{
  "mcpServers": {
    "krypton": {
      "command": "krypton",
      "args": ["mcp", "serve", "--transport", "stdio"]
    }
  }
}
```

The exact configuration format and installation behavior must be checked
against the current Claude Code documentation at implementation time.

------------------------------------------------------------------------

# 6. AI-Assisted Security Workflows

AI is an optional orchestration and analysis layer. Core proxying,
parsing, scanning, and policy enforcement must work without an LLM.

Potential capabilities:

-   Summarize an application's discovered attack surface.
-   Explain an HTTP exchange.
-   Identify unusual response behavior.
-   Suggest additional manual test cases.
-   Correlate findings across endpoints.
-   Help interpret scanner evidence.
-   Draft reproduction steps and remediation guidance.
-   Generate a report from validated findings.

Guardrails:

-   AI suggestions are not findings until validated.
-   AI cannot expand scope.
-   AI cannot disable rate limits or approvals.
-   Active operations are governed by server-side policy.
-   Untrusted response content must be clearly separated from system
    instructions.
-   Model providers are opt-in and data-sharing behavior must be
    disclosed.
-   Local model support may be added without making it mandatory.

------------------------------------------------------------------------

# 7. Technical Architecture

## 7.1 High-level system

``` text
                    KRYPTON CLIENTS
       +----------------+----------------+----------------+
       | Desktop UI     | CLI            | MCP Clients    |
       | Tauri/React    | Rust/Clap      | Claude Code    |
       +--------+-------+--------+-------+--------+-------+
                |                |                |
                +----------------+----------------+
                                 |
                         APPLICATION SERVICES
       +--------------------------------------------------+
       | Project | Scope | Jobs | Permissions | Events    |
       | Traffic | Findings | Reporting | Plugin Registry |
       +--------------------------------------------------+
                                 |
                          SECURITY ENGINES
       +--------------------------------------------------+
       | Proxy | HTTP | Crawler | Repeater | Fuzzing       |
       | Scanner | WebSocket | OAST | Parsers | Auth       |
       +--------------------------------------------------+
                                 |
                           DATA SERVICES
       +--------------------------------------------------+
       | SQLite | Blob Store | Project Files | Audit Log   |
       +--------------------------------------------------+
```

## 7.2 Recommended technology choices

  -----------------------------------------------------------------------
  Area                    Proposed technology     Notes
  ----------------------- ----------------------- -----------------------
  Language                Rust                    Core and engines

  Async runtime           Tokio                   Async I/O and tasks

  HTTP protocol           Hyper / hyper-util      Evaluate exact
                                                  server/client needs

  HTTP client             Reqwest or Hyper-based  Choose based on
                          client                  protocol and control
                                                  requirements

  TLS                     Rustls                  TLS implementation

  Certificate generation  rcgen                   Local CA and leaf
                                                  certificates

  Desktop shell           Tauri 2                 Native desktop
                                                  distribution

  Frontend                React + TypeScript      UI

  UI styling              TBD                     Select a consistent
                                                  component system

  Database                SQLite + SQLx           Local metadata and
                                                  indexes

  Serialization           Serde                   Shared models

  WebSockets              tokio-tungstenite or    Validate proxy
                          compatible stack        requirements

  Plugin runtime          Wasmtime                Sandboxed WASM

  Scripting               Rhai or another         Optional; evaluate
                          constrained runtime     security and ergonomics

  CLI                     Clap                    Commands and
                                                  configuration

  Logging                 tracing                 Structured telemetry

  Testing                 cargo-nextest           Test execution

  Packaging               Tauri bundling +        Installers and releases
                          platform CI             
  -----------------------------------------------------------------------

Dependencies are proposals, not irrevocable choices. Verify maintenance,
licenses, security advisories, protocol coverage, and compatibility
before adoption.

## 7.3 Core architectural boundaries

### Domain layer

Defines projects, targets, scope rules, HTTP exchanges, jobs, findings,
and policy decisions. Keep it independent of the UI.

### Application service layer

Coordinates operations such as replaying a request, launching a crawl,
creating a finding, or exporting a project.

### Engine layer

Implements protocol and security functionality. Engines should receive
explicit dependencies and execution context.

### Adapter layer

Desktop IPC, CLI commands, MCP tools, plugin interfaces, and future APIs
call application services.

### Persistence layer

Owns database access, migrations, blob storage, retention, and project
export/import.

------------------------------------------------------------------------

# 8. Proposed Rust Workspace

``` text
krypton/
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── SECURITY.md
├── CODE_OF_CONDUCT.md
│
├── apps/
│   ├── desktop/
│   ├── cli/
│   └── daemon/
│
├── crates/
│   ├── domain/
│   ├── application/
│   ├── models/
│   ├── events/
│   ├── jobs/
│   ├── policy/
│   ├── scope/
│   ├── project/
│   ├── storage/
│   ├── proxy/
│   ├── tls/
│   ├── http-engine/
│   ├── http-model/
│   ├── protocol/
│   ├── websocket/
│   ├── traffic/
│   ├── repeater/
│   ├── intruder/
│   ├── crawler/
│   ├── scanner/
│   ├── passive-checks/
│   ├── active-checks/
│   ├── auth/
│   ├── oast/
│   ├── decoder/
│   ├── comparer/
│   ├── sequencer/
│   ├── inspector/
│   ├── findings/
│   ├── reporting/
│   ├── plugins-api/
│   ├── plugins-host/
│   ├── mcp-server/
│   └── api/
│
├── frontend/
│   ├── package.json
│   └── src/
│       ├── app/
│       ├── components/
│       ├── features/
│       │   ├── dashboard/
│       │   ├── proxy/
│       │   ├── target/
│       │   ├── repeater/
│       │   ├── intruder/
│       │   ├── scanner/
│       │   ├── findings/
│       │   ├── decoder/
│       │   ├── comparer/
│       │   └── settings/
│       ├── stores/
│       └── lib/
│
├── plugins/
│   └── examples/
├── tests/
│   ├── integration/
│   ├── protocol/
│   ├── security/
│   ├── performance/
│   └── fixtures/
├── docs/
│   ├── architecture/
│   ├── decisions/
│   ├── mcp/
│   ├── plugin-sdk/
│   └── user-guide/
└── scripts/
```

## 8.1 Dependency rules

-   `domain` must not depend on Tauri, React, MCP, or a specific
    database.
-   `application` orchestrates domain services and ports.
-   Engines must not call frontend code.
-   Adapters call application services; they do not duplicate business
    logic.
-   `scope` and `policy` must be available to every active engine.
-   `mcp-server` must not access the database directly for business
    operations.
-   Plugin interfaces must be versioned and independent from internal
    implementation details.

Avoid creating dozens of empty crates on day one. Start with the minimum
cohesive workspace and split modules when boundaries become real.

------------------------------------------------------------------------

# 9. Data Model Baseline

The initial domain model should include the following entities.

## 9.1 Project

``` text
Project
- id: UUID
- name: String
- description: Option<String>
- schema_version: Integer
- created_at: Timestamp
- updated_at: Timestamp
- settings: ProjectSettings
```

## 9.2 Target and scope rule

``` text
ScopeRule
- id: UUID
- project_id: UUID
- rule_type: Include | Exclude
- matcher: Host | Domain | IP | Port | Path | URL
- pattern: String
- created_at: Timestamp
```

The matcher must be parsed into a validated representation. Avoid
ambiguous wildcard matching.

## 9.3 HTTP exchange

``` text
HttpExchange
- id: UUID
- project_id: UUID
- request_id: UUID
- parent_request_id: Option<UUID>
- source: Proxy | Repeater | Crawler | Scanner | Intruder | MCP
- method: String
- url: String
- protocol: String
- request_blob_id: UUID
- response_blob_id: Option<UUID>
- status_code: Option<Integer>
- duration_ms: Option<Integer>
- timestamp: Timestamp
- tags: List<String>
```

Raw request and response bytes should be stored in a blob layer, with
metadata indexed in SQLite. Retention and size limits must be
configurable.

## 9.4 Job

``` text
Job
- id: UUID
- project_id: UUID
- job_type: Crawl | Scan | Fuzz | Export
- state: Queued | Running | Paused | Completed | Failed | Cancelled
- target_summary: String
- policy_snapshot_id: UUID
- progress: Optional<Progress>
- created_at: Timestamp
- started_at: Option<Timestamp>
- finished_at: Option<Timestamp>
- error: Option<StructuredError>
```

## 9.5 Finding

``` text
Finding
- id: UUID
- project_id: UUID
- check_id: Option<String>
- title: String
- description: String
- severity: Info | Low | Medium | High | Critical
- confidence: Low | Medium | High | Confirmed
- status: Open | Confirmed | AcceptedRisk | FalsePositive | Fixed | Reopened
- asset: String
- evidence_ids: List<UUID>
- references: List<String>
- remediation: Option<String>
- created_at: Timestamp
- updated_at: Timestamp
```

These are conceptual schemas. Define exact Rust types, database
constraints, serialization rules, and migrations during implementation.

------------------------------------------------------------------------

# 10. Plugin System

## 10.1 Plugin categories

-   Passive scanner checks.
-   Active scanner checks.
-   Payload generators and processors.
-   Traffic analyzers.
-   Authentication helpers.
-   Report exporters.
-   UI extensions.
-   Workflow integrations.

## 10.2 WASM plugin model

Use WASM for untrusted or community-distributed extensions where
practical.

Requirements:

-   Capability declarations.
-   Versioned host interface.
-   Fuel or instruction limits.
-   Memory limits.
-   Execution timeout.
-   No implicit filesystem or network access.
-   Explicit host APIs for permitted operations.
-   Structured input/output.
-   Plugin signature or provenance metadata.
-   Compatibility checks.

## 10.3 Native Rust plugins

Native plugins may be useful for trusted integrations requiring
performance or deeper system access, but they are not a security
sandbox. Loading native code should require an explicit trust decision.

## 10.4 Plugin manifest

A plugin manifest should declare:

-   Plugin ID and version.
-   Name and description.
-   Author and license.
-   KRYPTON API compatibility.
-   Required capabilities.
-   Entry point.
-   Resource limits.
-   Optional dependencies.
-   Integrity metadata.

------------------------------------------------------------------------

# 11. Desktop UX and Navigation

Proposed primary navigation:

1.  Dashboard
2.  Proxy
3.  Target / Site Map
4.  Repeater
5.  Intruder
6.  Scanner
7.  Findings
8.  Decoder
9.  Comparer
10. Sequencer
11. Logger
12. Extensions
13. Settings

## 11.1 Design principles

-   Dense but readable information layout.
-   Keyboard-first workflows.
-   Resizable panes.
-   Multi-tab request editors.
-   Consistent raw and structured views.
-   Search available from traffic, endpoints, and findings.
-   Clear visual distinction between captured, modified, and generated
    requests.
-   Job status always visible.
-   No blocking UI for long-running tasks.
-   Accessible contrast and keyboard navigation.

## 11.2 Important screens

### Dashboard

Project overview, recent activity, endpoints, findings, and running
jobs.

### Proxy

Interception controls, request/response editors, history, and filters.

### Target

Site map, endpoint inventory, scope status, and crawl controls.

### Repeater

Tabbed request editor and response viewer.

### Intruder

Payload positions, attack configuration, progress, and results.

### Scanner

Check selection, scan policy, progress, evidence, and findings.

### MCP settings

Transport configuration, connected clients, permissions, tool
availability, and audit log.

------------------------------------------------------------------------

# 12. Security Requirements

KRYPTON is itself security-sensitive software.

## 12.1 Secure defaults

-   Bind the proxy to loopback by default.
-   Bind local MCP HTTP transport to loopback by default.
-   Do not expose listeners publicly without explicit configuration.
-   Require explicit trust installation for the local CA.
-   Protect private CA keys and project credentials.
-   Redact secrets from logs and exports by default.
-   Apply conservative concurrency and request limits.
-   Require explicit active-scan configuration.
-   Keep scope enforcement centralized.
-   Make job cancellation reliable.

## 12.2 Threat model

Threats to consider:

-   Malicious or malformed HTTP messages.
-   Parser differentials and request smuggling conditions.
-   Malicious websites targeting the desktop app.
-   Prompt injection in captured page content.
-   Malicious plugins.
-   Unauthorized local or remote MCP clients.
-   Credential leakage in traffic history and reports.
-   Path traversal during project import/export.
-   Resource exhaustion from large responses or fuzzing jobs.
-   Certificate authority key theft.
-   Cross-project data leakage.

## 12.3 Security testing

-   Fuzz protocol parsers.
-   Test malformed and truncated messages.
-   Test scope edge cases.
-   Test redirect and DNS resolution behavior.
-   Test project import archives against traversal and decompression
    bombs.
-   Test MCP authorization boundaries.
-   Test plugin sandbox limits.
-   Run dependency and license audits.
-   Maintain a responsible vulnerability disclosure process.

------------------------------------------------------------------------

# 13. Testing and Quality Strategy

## 13.1 Unit tests

Every domain service and parser should have unit tests. Include negative
and malformed inputs, not only happy paths.

## 13.2 Integration tests

Test complete workflows:

-   Browser request through proxy.
-   HTTPS interception.
-   Captured request to Repeater.
-   Repeater request to target.
-   Crawl to site map.
-   Scan job to finding.
-   Finding to report.
-   MCP client to application service.
-   Job cancellation.
-   Project export and import.

## 13.3 Protocol compatibility

Build a controlled local test environment covering:

-   HTTP/1.1.
-   HTTP/2.
-   TLS versions and certificate cases.
-   Chunked transfer encoding.
-   Compression.
-   Redirects.
-   Cookies.
-   Multipart uploads.
-   WebSockets.
-   Server-Sent Events.
-   Large and streaming bodies.
-   Malformed responses.

## 13.4 Performance tests

Measure:

-   Proxy throughput and latency.
-   Memory usage under sustained capture.
-   Large body behavior.
-   History indexing/search.
-   Concurrent Repeater requests.
-   Bounded fuzzing throughput.
-   Crawler resource use.
-   Scanner scheduling overhead.
-   MCP response latency and pagination.

Do not publish performance claims without reproducible benchmarks and
hardware/environment details.

## 13.5 Release quality gates

A release should require:

-   Formatting and linting.
-   Unit and integration tests.
-   Dependency audit.
-   License review.
-   Platform build checks.
-   Migration tests.
-   MCP protocol tests.
-   Security regression tests.
-   Release notes and known limitations.

------------------------------------------------------------------------

# 14. MVP Definition

The MVP should prove that KRYPTON is a useful, reliable daily tool---not
attempt to implement the entire product.

## 14.1 MVP scope

### Must have

-   Rust workspace and application core.
-   Tauri desktop shell.
-   Project creation and persistence.
-   Local HTTP proxy.
-   HTTPS MITM and CA workflow.
-   HTTP/1.1 support.
-   Basic HTTP/2 support if the chosen architecture can deliver it
    reliably.
-   Request/response capture.
-   Traffic history and search.
-   Scope rules and enforcement.
-   Repeater.
-   Basic Inspector.
-   MCP stdio server.
-   Initial MCP read-only tools.
-   MCP controlled request replay with policy checks.
-   Job model and audit events.
-   Documentation and installation instructions.

### Explicitly defer

-   Full automated vulnerability scanner.
-   Advanced Intruder modes.
-   Full crawler.
-   OAST infrastructure.
-   Sequencer.
-   Native plugin ecosystem.
-   Team collaboration.
-   AI model integration.
-   Full Burp project import compatibility.

## 14.2 MVP acceptance criteria

A user can:

1.  Install KRYPTON on a supported desktop OS.
2.  Create a project.
3.  Configure the local proxy.
4.  Trust the generated CA deliberately.
5.  Browse a local test application through the proxy.
6.  Inspect and search captured HTTP traffic.
7.  Define scope and see why a target is included or excluded.
8.  Send a captured request to Repeater.
9.  Edit and replay the request.
10. Connect Claude Code through MCP.
11. Ask the AI client to inspect project traffic and endpoints.
12. Replay an approved in-scope request through MCP.
13. Inspect the audit trail.
14. Export the project or selected findings.

A release is not MVP-complete if these workflows are unreliable or if
MCP can bypass the same policy checks as the desktop application.

------------------------------------------------------------------------

# 15. Development Roadmap

Milestones are capability gates, not fixed calendar estimates.
Re-estimate after technical spikes.

## Phase 0 --- Research and architecture

Deliverables:

-   Validate name and licensing.
-   Review existing Rust proxy/security projects.
-   Select protocol architecture.
-   Create threat model.
-   Define domain model.
-   Write architecture decision records.
-   Build a minimal proxy/TLS experiment.
-   Build an MCP SDK compatibility experiment.
-   Create repository and CI.

Exit criteria:

-   HTTP interception feasibility demonstrated.
-   HTTPS certificate workflow demonstrated.
-   MCP stdio prototype connects to a supported client.
-   Scope model reviewed.
-   Major dependencies and licenses reviewed.

## Phase 1 --- Core foundation

Deliverables:

-   Workspace.
-   Domain and application services.
-   Project persistence.
-   Job manager.
-   Event system.
-   Structured logging.
-   Scope engine.
-   CLI skeleton.
-   Tauri shell.

Exit criteria:

-   Project lifecycle works.
-   Database migrations work.
-   Scope tests pass.
-   Jobs can be created, tracked, and cancelled.

## Phase 2 --- Proxy and traffic

Deliverables:

-   HTTP proxy.
-   TLS interception.
-   CA management.
-   Traffic model.
-   History.
-   Request/response viewer.
-   Basic filtering.
-   HTTP/2 support validation.

Exit criteria:

-   Stable local browser interception.
-   Reliable HTTPS workflow.
-   Traffic persists and reopens.
-   Resource limits are enforced.

## Phase 3 --- Repeater and MCP foundation

Deliverables:

-   Repeater UI.
-   HTTP request execution service.
-   Request history.
-   MCP stdio server.
-   Project and traffic tools.
-   Scope validation tool.
-   Policy middleware.
-   Audit logging.
-   Claude Code setup guide.

Exit criteria:

-   Human and MCP clients use the same request execution service.
-   MCP cannot replay an out-of-scope request.
-   Read-only tools work.
-   Controlled actions are policy-checked.

## Phase 4 --- Discovery and fuzzing

Deliverables:

-   Crawler.
-   Site map.
-   Endpoint extraction.
-   Parameter discovery.
-   Intruder attack engine.
-   Payload processors.
-   Job controls and result filtering.

Exit criteria:

-   Crawl is bounded and cancellable.
-   Fuzzing respects configured rate limits.
-   All targets are scope-checked.
-   Results can be reproduced.

## Phase 5 --- Scanner and reporting

Deliverables:

-   Passive scanner framework.
-   Initial passive checks.
-   Active check framework.
-   Initial carefully validated active checks.
-   Findings lifecycle.
-   Evidence model.
-   Report generation.

Exit criteria:

-   Findings have evidence and provenance.
-   False positives can be managed.
-   Scan limits are enforced.
-   Reports are reproducible.

## Phase 6 --- Extensibility and advanced features

Deliverables:

-   WASM plugin host.
-   Plugin SDK.
-   OAST integration.
-   Sequencer.
-   Advanced authentication.
-   API and GraphQL workflows.
-   Additional MCP tools.
-   CI/CD integrations.

Exit criteria:

-   Third-party plugin example works.
-   Plugin limits are tested.
-   MCP tool compatibility is documented.
-   Advanced features have integration tests.

## Phase 7 --- Professional maturity

Deliverables:

-   Cross-platform packaging.
-   Performance optimization.
-   Accessibility and UX refinement.
-   Import/export improvements.
-   Advanced project management.
-   Optional AI integrations.
-   Documentation and contributor ecosystem.

Exit criteria:

-   Supported workflows are documented.
-   Release quality gates pass.
-   Compatibility matrix is published.
-   Known limitations are transparent.

------------------------------------------------------------------------

# 16. Repository and Open-Source Strategy

## 16.1 License

Proposed: Apache License 2.0.

Reasons:

-   Permissive adoption.
-   Explicit patent license.
-   Suitable for commercial and community use.
-   Clear contributor and distribution model.

Confirm all dependency licenses before release. Plugin authors may
choose their own compatible licenses, subject to the plugin API and
distribution policy.

## 16.2 Repository hygiene

Initial repository files:

-   `README.md`
-   `LICENSE`
-   `CONTRIBUTING.md`
-   `CODE_OF_CONDUCT.md`
-   `SECURITY.md`
-   `CHANGELOG.md`
-   `ARCHITECTURE.md`
-   `ROADMAP.md`
-   `SUPPORT.md`

## 16.3 Contribution model

-   Small, reviewable pull requests.
-   Architecture decision records for major design changes.
-   Tests required for new protocol and scanner behavior.
-   Documented security impact for changes to scope, TLS, proxying, and
    MCP.
-   No undocumented breaking changes to plugin or MCP contracts.
-   Public issue templates for bugs, feature proposals, and security
    reports.

## 16.4 Release channels

-   Nightly/development builds.
-   Preview releases.
-   Stable releases.

Do not label experimental scanners as production-grade. Clearly mark
feature maturity and supported platforms.

## 16.5 Project identity

Proposed product family:

-   **KRYPTON Desktop** --- GUI.
-   **KRYPTON Engine** --- Rust security core.
-   **KRYPTON CLI** --- automation interface.
-   **KRYPTON MCP** --- AI-agent integration.
-   **KRYPTON SDK** --- extension development.

The KRYPTON name is provisional pending trademark, domain, package
registry, and repository namespace checks.

------------------------------------------------------------------------

# 17. Competitive Validation

Use Burp Suite Professional and OWASP ZAP as reference products. Compare
actual workflows rather than marketing feature lists.

Maintain a feature matrix with columns:

-   Feature.
-   KRYPTON status.
-   Reference product behavior.
-   Test case.
-   Known limitation.
-   Release target.

Suggested statuses:

-   Not started.
-   Researching.
-   In development.
-   Implemented.
-   Tested.
-   Production-ready.
-   Not planned.

Do not claim parity merely because a feature has a similarly named tab.
For example, a Repeater equivalent should be compared on request
fidelity, protocol handling, history, editing, authentication, and
workflow integration.

------------------------------------------------------------------------

# 18. Initial Engineering Backlog

The first issues should be small enough to implement and review
independently.

## Repository and design

-   [ ] Create Git repository.
-   [ ] Add Apache 2.0 license after final confirmation.
-   [ ] Add contribution and security policies.
-   [ ] Establish Rust toolchain and formatting.
-   [ ] Configure CI for supported platforms.
-   [ ] Write initial threat model.
-   [ ] Write architecture decision record for proxy architecture.
-   [ ] Write architecture decision record for HTTP message
    representation.
-   [ ] Write architecture decision record for MCP SDK and transports.

## Technical spikes

-   [ ] Demonstrate local HTTP proxy.
-   [ ] Demonstrate HTTPS MITM with generated CA.
-   [ ] Validate HTTP/2 interception approach.
-   [ ] Test WebSocket proxy feasibility.
-   [ ] Prototype SQLite project persistence.
-   [ ] Prototype shared application service.
-   [ ] Prototype MCP stdio server.
-   [ ] Connect MCP prototype to Claude Code.
-   [ ] Test structured MCP tool output.
-   [ ] Prototype centralized scope validation.

## Foundation

-   [ ] Define project and target domain types.
-   [ ] Define HTTP exchange model.
-   [ ] Define blob storage interface.
-   [ ] Define job lifecycle.
-   [ ] Define event model.
-   [ ] Define permission and policy model.
-   [ ] Define audit event schema.
-   [ ] Build CLI skeleton.
-   [ ] Build desktop shell.

## MVP workflows

-   [ ] Create and open project.
-   [ ] Configure proxy.
-   [ ] Capture HTTP traffic.
-   [ ] Intercept HTTPS.
-   [ ] Search traffic.
-   [ ] Inspect request and response.
-   [ ] Define scope.
-   [ ] Send request to Repeater.
-   [ ] Replay request.
-   [ ] Connect MCP client.
-   [ ] Inspect project via MCP.
-   [ ] Replay approved request via MCP.
-   [ ] Inspect audit history.
-   [ ] Export project.

------------------------------------------------------------------------

# 19. Definition of Done

A feature is not complete merely because it compiles or appears in the
UI.

Every feature must meet the applicable criteria:

1.  Requirements and limitations are documented.
2.  Domain and application boundaries are respected.
3.  Error handling is explicit.
4.  Cancellation and resource limits exist for long-running operations.
5.  Tests cover success, failure, and malformed input.
6.  Sensitive data handling is reviewed.
7.  Scope and permissions are enforced where relevant.
8.  Logs and audit events are appropriate.
9.  UI and CLI behavior are consistent where both apply.
10. MCP behavior is consistent where the operation is exposed through
    MCP.
11. User documentation is updated.
12. Performance is measured where relevant.

------------------------------------------------------------------------

# 20. First Implementation Sprint

Do not start by generating the entire workspace or asking an AI coding
agent to implement the whole specification.

Start with a vertical slice that proves the architecture.

### Task 1 --- Repository foundation

Create:

-   Cargo workspace.
-   `crates/domain`.
-   `crates/application`.
-   `crates/scope`.
-   `crates/jobs`.
-   `apps/cli`.
-   CI and formatting.

### Task 2 --- Scope engine

Implement a small, well-tested scope model before building active tools.

Test host matching, subdomains, ports, paths, redirects, IP addresses,
encoded input, and malformed URLs.

### Task 3 --- HTTP message model

Define request and response structures with raw-byte preservation,
protocol metadata, and body storage abstractions.

### Task 4 --- Proxy spike

Build a small local proxy that captures a request and response. Add
HTTPS interception only after documenting the TLS trust model.

### Task 5 --- Shared service

Implement one application service that can retrieve captured traffic.
Call it from the CLI first.

### Task 6 --- MCP spike

Expose that same service as a read-only MCP tool over stdio. Connect it
to Claude Code and verify the end-to-end flow.

### Task 7 --- Desktop shell

Build the initial desktop interface around the working services, rather
than designing a large static UI before the engine exists.

**Sprint exit condition:** a local test application can be browsed
through KRYPTON, traffic is stored, the CLI can query it, and Claude
Code can retrieve the same traffic through MCP.

------------------------------------------------------------------------

# 21. Open Decisions

These decisions should be resolved through small experiments and
architecture decision records.

  Decision                 Initial recommendation         Status
  ------------------------ ------------------------------ ------------------------
  Product name             KRYPTON                        Provisional
  License                  Apache 2.0                     Proposed
  Desktop                  Tauri 2 + React                Proposed
  Core                     Rust                           Decided
  Async runtime            Tokio                          Proposed
  MCP SDK                  Evaluate `rmcp`                Validate
  MCP local transport      stdio                          Proposed
  MCP remote transport     Streamable HTTP                Later
  Database                 SQLite                         Proposed
  Raw body storage         Blob store + metadata index    Proposed
  Plugin isolation         WASM / Wasmtime                Proposed
  Scripting                Rhai or defer                  TBD
  HTTP/2 proxy design      Technical spike required       TBD
  WebSocket proxy design   Technical spike required       TBD
  Supported OS             Windows, Linux, macOS target   Confirm support matrix
  Embedded browser         Defer                          TBD
  AI provider              Optional, provider-neutral     Proposed
  Team collaboration       Later milestone                Deferred

------------------------------------------------------------------------

# 22. Reference Documentation

Use primary documentation and verify current versions during
implementation.

-   Burp Suite documentation: https://portswigger.net/burp/documentation
-   OWASP ZAP documentation: https://www.zaproxy.org/docs/
-   Model Context Protocol: https://modelcontextprotocol.io/
-   Rust MCP SDK (`rmcp`):
    https://github.com/modelcontextprotocol/rust-sdk
-   Tauri documentation: https://v2.tauri.app/
-   Tokio documentation: https://tokio.rs/
-   Hyper documentation: https://hyper.rs/
-   Rustls documentation: https://docs.rs/rustls/
-   Wasmtime documentation: https://docs.wasmtime.dev/
-   SQLx documentation: https://docs.rs/sqlx/

------------------------------------------------------------------------

# 23. Final Product Definition

KRYPTON is an open-source, Rust-native application security testing
workbench with a desktop GUI, shared security engine, CLI, extensible
plugin architecture, and first-class MCP integration.

Its defining characteristics are:

1.  **Professional testing workflows:** interception, discovery, replay,
    fuzzing, scanning, analysis, and reporting.
2.  **Rust-native core:** explicit boundaries, asynchronous execution,
    protocol correctness, and measurable performance.
3.  **AI-agent interoperability:** MCP tools, resources, prompts, jobs,
    and server-side authorization.
4.  **Open extensibility:** documented APIs and sandboxed WASM plugins.
5.  **Security by design:** scope enforcement, approvals, resource
    limits, redaction, and auditability.
6.  **Local-first operation:** users retain control over projects,
    traffic, credentials, and integrations.

The first milestone is not to build every feature. It is to prove that
one trustworthy Rust engine can serve a desktop application, CLI, and
MCP client without duplicating security logic.

**Build the engine once. Expose it everywhere. Make every operation
observable, reproducible, and permission-controlled.**

------------------------------------------------------------------------

*End of specification.*
