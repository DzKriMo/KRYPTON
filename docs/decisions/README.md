# Architecture decision records

Each file records one decision: the context, what was chosen and what it
costs. Records are not edited after they are accepted. If a decision
changes, add a new record that supersedes the old one.

| No. | Title | Status |
| --- | ----- | ------ |
| [0001](0001-http-proxy-architecture.md) | HTTP proxy built on a hand-written HTTP/1.x relay | Accepted |
| [0002](0002-project-storage.md) | SQLite for metadata, files for message bytes | Accepted |
| [0003](0003-mcp-server.md) | Minimal MCP server without an SDK, stdio first | Accepted |
| [0004](0004-http2-support.md) | HTTP/2 through the h2 crate, recorded as normalized messages | Accepted |
| [0005](0005-intercept-and-edit.md) | Intercepting and editing requests in flight | Accepted |
| [0006](0006-websockets.md) | WebSocket capture and sending | Accepted |
| [0007](0007-site-map.md) | Site map and endpoint inventory | Accepted |
| [0008](0008-repeater-workspace.md) | Repeater tabs, collections, variables and response diff | Accepted |
| [0009](0009-inspector.md) | Inspector over raw messages | Accepted |
| [0010](0010-decoder-and-comparer.md) | Decoder and Comparer | Accepted |
| [0011](0011-rewrite-upstream-and-auth.md) | Match-and-replace, upstream proxies and listener authentication | Accepted |
| [0012](0012-intercepting-responses.md) | Intercepting responses | Accepted |
| [0013](0013-releases-and-updates.md) | Releases, signatures and updates | Accepted |
| [0014](0014-job-engine-and-intruder.md) | Job engine and Intruder | Accepted |
| [0015](0015-crawler.md) | Crawler | Accepted |
| [0016](0016-roles-and-sessions.md) | Roles and sessions | Accepted |
| [0017](0017-access-control-testing.md) | Access-control testing | Accepted |
| [0018](0018-findings-and-passive-checks.md) | Findings and passive checks | Accepted |
| [0019](0019-active-checks.md) | Active checks and their confirmation standard | Accepted |
| [0020](0020-out-of-band-callbacks.md) | Out-of-band callbacks | Accepted |
| [0021](0021-agent-workflow.md) | Agent workflow over MCP | Accepted |
| [0022](0022-reports-and-export.md) | Reports and project export, redacted | Accepted |
| [0023](0023-assessments-as-code.md) | Assessments as code | Accepted |
| [0024](0024-history-retention.md) | History retention | Accepted |
| [0025](0025-holding-websocket-messages.md) | Holding WebSocket messages | Accepted |
| [0026](0026-wasm-plugins.md) | WebAssembly plugins with declared permissions | Accepted |
| [0027](0027-browser-crawling.md) | Crawling with a headless browser | Accepted |
| [0028](0028-sharing-projects.md) | Sharing projects between testers | Accepted |
| [0029](0029-dom-xss.md) | DOM-based cross-site scripting | Accepted |
| [0030](0030-content-discovery.md) | Content discovery | Accepted |
| [0031](0031-race-conditions.md) | Race conditions | Accepted |
| [0032](0032-sequencer.md) | The sequencer | Accepted |
| [0033](0033-graphql.md) | GraphQL | Accepted |
| [0034](0034-proxy-speed.md) | Proxy speed | Accepted |
