# Threat model (initial)

KRYPTON handles hostile input by design: it talks to applications that
may be malicious and stores whatever they send. This page lists what we
defend against and where. It will grow with the code.

## Assets

- Captured traffic, which often contains session cookies, tokens and
  personal data.
- Scope rules, which define what a user is allowed to test.
- The audit log, which shows what was done and by whom.
- The TLS interception CA private key.

## Threats and current mitigations

| Threat | Mitigation today |
| ------ | ---------------- |
| Malformed or hostile HTTP messages crash or confuse the proxy | Head size limit, header count limit, strict framing rules, idle timeouts, no `unsafe` code; property tests and cargo-fuzz targets for the parsers, framing and chunked relay |
| Request smuggling through the proxy | Ambiguous framing is refused before forwarding; bodies are relayed by the same framing the proxy parsed |
| Proxy exposed to the network | Binds to loopback by default; other addresses need `--allow-remote` and, unless `--no-auth` is given, a username and password checked in constant time; the desktop app only listens on loopback |
| Listener or upstream credentials leaking | The listener's `Proxy-Authorization` header is removed before forwarding and recording; the upstream password is never logged or shown again |
| Match-and-replace rules changing traffic unexpectedly | Rules apply in scope by default, every change to rules is audited, MCP clients cannot change them, and exchanges keep both versions with the rules that applied |
| Memory exhaustion from large bodies | Bodies are streamed; only the first `max_capture_bytes` of each message is kept |
| Scope bypass with encodings, dot segments, alternate IP forms or redirects | WHATWG URL parsing, conservative handling of ambiguous paths, redirects judged by destination; covered by tests |
| Secrets in project variables leaking | Variable values are never written to the audit log or exposed through MCP; MCP sends never expand variables; values are stored in the project database, like captured traffic |
| Secrets copied into the site map | Only parameter names are indexed, never values; raw URLs kept for each endpoint are the ones already in history |
| Credentials leaking from history | Credential headers redacted on display and in MCP output by default; revealing them is audited |
| Prompt injection in captured content steering an AI client | MCP tools are read-only, content is labelled untrusted, and nothing an AI client sends can change scope or settings |
| Unaudited access through MCP | Every tool call is logged; a call that cannot be logged returns no data |
| An AI client sending traffic the user did not intend | MCP sends are off until a person enables them per project; an MCP client cannot enable them itself; every send is scope-checked on its real destination and audited; 100 sends per session, at least 250 ms apart |
| Held requests being sent without anyone deciding | A held request with no decision is dropped after 5 minutes; if scope cannot be read, requests are held rather than let through |
| Sending into a WebSocket connection the user did not mean to touch | Only connections whose handshake is in scope accept messages; each send is audited; MCP clients cannot send into connections at all |
| Memory exhaustion from huge WebSocket messages | Frames are relayed as they arrive; only the first 1 MiB of each message is recorded |
| A bulk tool flooding a server or running away | One job engine runs every bulk send, with a rate, concurrency and request limit it clamps itself (50 per second, 20 at once, 100,000 requests); jobs stop when cancelled from any process; every request is scope-checked on its real destination |
| A crawl changing data or leaving scope | The crawler only sends `GET` (and GraphQL introspection when asked), never submits forms that post, skips logout links by default, queues only in-scope URLs and caps URLs per path |
| Session credentials in roles leaking | MCP clients cannot read or use roles; the audit log names roles, never cookie or token values; the desktop shows values only after an audited reveal; login passwords can stay in project variables |
| Access tests changing data or reusing the original session | Requests are sent again only for GET, HEAD and OPTIONS unless a person includes other methods; the original credential headers are removed before each send; MCP clients cannot start access tests |
| An active scan damaging the application | Scans run as jobs with the engine's limits, in scope only; only GET, HEAD and OPTIONS requests are tested unless a person includes others; probes are harmless markers and arithmetic, never destructive commands; MCP clients cannot start scans |
| The callback server leaking what targets sent it | Reading records needs the token, compared in constant time; records live in memory only; the server runs on a host the tester controls, not a third-party service; MCP clients cannot read the project's token or poll |
| Callback probes doing harm | Blind probes only look up a name or fetch a URL on the tester's own server; they run in scans, under the same limits and scope checks |
| An AI client running scans or crawls nobody asked for | MCP clients can only propose test plans; a plan runs after a person approves it, as the exact steps shown, within its budget and time, one step at a time; agents cannot approve plans, promote hypotheses or mark findings |
| An approved plan being used for more than it says | Plan jobs run as the plan's own actor, which can send but cannot change settings, roles, variables, rules or scope; the budget counts every request sent by the plan's jobs |
| An AI client's guess being reported as a finding | Hypotheses are stored apart from findings, labelled unverified, and become findings only when a person promotes them |
| A report or export leaking the tester's sessions and keys | Everything leaving the project passes one redactor: credential headers, tokens, keys, private keys and password-like parameters; turning it off takes a person, is audited and is marked in the output; roles, variables, rules and the callback token are never exported; AI clients cannot export or turn redaction off |
| A malicious page attacking whoever opens an HTML report | Everything from the project is escaped; the page runs no scripts, loads nothing and sets its own Content-Security-Policy |
| Old or unrelated traffic piling up in a project | A retention policy removes traffic by age and count, out-of-scope traffic sooner, with its blob files; evidence is kept; only a person sets it or prunes, and each prune is audited |
| A plugin stealing traffic or attacking the machine | Modules may import nothing, so they reach no files, network or clock; each call runs in a fresh interpreter instance with fuel and memory limits; plugins see only the parts of an exchange a person granted, with credentials redacted unless granted; the installed module is pinned by hash; only people install or enable plugins, and it is audited |
| A browser crawl reaching hosts out of scope | Every request a page makes is paused and let through only if in scope and within the budget; navigation follows in-scope links only; the browser uses a throwaway profile, goes through KRYPTON's own proxy, and only people start it |
| An AI client starting a large attack | MCP jobs need the project's MCP send policy and are held to 2 per second, 1 at a time and 500 requests |
| Repeater reaching out-of-scope hosts | The exact destination URL is checked before connecting; refusals are audited and nothing is sent |
| Tampering with the audit log through the database | Triggers reject updates and deletes (this stops mistakes, not someone with file access) |
| Path traversal through stored blobs | Blob paths are built from typed UUIDs only |
| Theft of the interception CA key | Key lives outside projects, owner-only on Unix, never logged or exposed through MCP; CA can only sign end-entity certificates; `krypton ca regenerate` rotates it |
| Decrypting traffic the user did not mean to inspect | Only in-scope hosts are intercepted unless `--intercept-out-of-scope` is given; the choice is audited |
| A forged upstream certificate going unnoticed | Upstream servers are always verified against the Mozilla roots; failures return 502 and are recorded |

## Not yet addressed

- Response bodies can contain secrets; only headers are redacted.
- Project export and import (archive traversal, decompression bombs).
- Plugin sandboxing, OAST and remote MCP transports, which do not exist
  yet.
