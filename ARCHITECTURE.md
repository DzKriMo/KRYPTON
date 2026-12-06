# Architecture

This is a short map of the code as it exists. The longer target design is
in the [specification](docs/specification-v0.1.md), and individual choices
are recorded in [docs/decisions](docs/decisions).

## One engine, several clients

```
   krypton CLI        MCP client (stdio)       desktop app (Tauri)
        |                    |                         |
        +--------------------+-------------------------+
                             |
                   crates/application   (Krypton)
                             |
        +----------+---------+---------+-------------+
        |          |                   |             |
     scope     storage              proxy       http-model
                   |                   |
             SQLite + blobs/          tls
```

Clients never talk to storage or engines directly. They call methods on
`krypton_application::Krypton`. That is where scope rules are applied,
where redaction happens and where audit events are written, so a rule
added there holds for every client at once.

## Crates

**domain** holds plain data: typed ids, exchange records, traffic queries,
audit events. No I/O and no dependencies on other KRYPTON crates.

**scope** parses rules and evaluates targets. URLs go through the WHATWG
parser, so alternate IP notations, IDNA hosts, userinfo tricks and dot
segments are normalized before matching. Where a path could still be read
more than one way, includes must match every reading and excludes win on
any reading. Redirects are judged on their destination alone.

**http-model** parses HTTP/1.x heads with `httparse`, works out where a
body ends (RFC 9112 section 6.3) and redacts header values. It never
rebuilds a message from parsed parts.

**storage** owns the project directory. Metadata and indexes live in
`krypton.db` (SQLite, WAL mode). Raw message bytes live in `blobs/`, one
file per blob, written atomically. Migrations are numbered and tracked with
`PRAGMA user_version`. The audit table rejects updates and deletes.

**proxy** holds KRYPTON's HTTP/1.x wire code. The intercepting proxy
accepts connections on tokio, relays requests by their framing and hands
each finished exchange to a `CaptureSink`; it knows nothing about projects
or scope. `proxy::client` sends requests KRYPTON composes itself (the
Repeater), reusing the same framing and connection code. See [ADR 0001](docs/decisions/0001-http-proxy-architecture.md).

**tls** creates and loads the local CA, issues short-lived host
certificates and builds the rustls settings for both sides of an
intercepted connection. See the
[TLS trust model](docs/architecture/tls-trust-model.md).

**application** implements `CaptureSink` and `InterceptPolicy` for the
proxy and exposes every operation clients need.

**codec** holds plain functions over message text and bytes: the
Inspector's lenient parser and span-preserving edits, JWT decoding and
encodings. It never decides how traffic is relayed (ADR 0009).

**plugins** loads and runs WebAssembly plugins: it checks a module
imports nothing, and runs each call in a fresh wasmi instance with fuel
and memory limits. The application decides what each plugin sees
(ADR 0026).

**oast** is the callback server for blind checks: an HTTP and DNS
listener that records anything carrying a probe id, read back with a
token. It depends on no other KRYPTON crate, so it can run alone on a
public host (ADR 0020).

**mcp-server** maps MCP tool calls onto application methods. See
[ADR 0003](docs/decisions/0003-mcp-server.md).

## HTTPS

For a `CONNECT`, the proxy asks the `InterceptPolicy` whether to decrypt.
The application answers from the scope policy: yes only if some include
rule could match the host. If yes, the proxy replies 200, terminates the
client's TLS with a certificate for the requested host, and then runs the
same request loop as for plain HTTP inside the tunnel. Each request goes
to the real server over a new, verified TLS connection and is recorded
with an `https://` URL. If no, the tunnel is spliced blind.

Before answering the client's TLS handshake, the proxy reads its first
message. If the client offers HTTP/2, the proxy connects to the real
server first and offers the client HTTP/2 only if the server agreed, so
both sides speak the same version. HTTP/2 streams are then relayed one to
one by `proxy::h2relay` and recorded as normalized messages with protocol
`HTTP/2` (ADR 0004). While intercept is holding requests, connections stay
on HTTP/1.1 so held requests can be edited as text.

## Intercepting

The proxy asks a `HoldController` about every request. While holding is
on and the rules match, the request is read in full and parked until a
person forwards it, edits it or drops it (ADR 0005). The application layer
supplies the rules, backed by scope, and audits each decision. Held
requests that get no answer are dropped, so the default is never to send.

## Site map

When the application stores an exchange, from the proxy or the Repeater,
`application::sitemap` derives an observation from the bytes still in
memory: origin, method, a path template with identifier segments
replaced, parameter names from the query, cookies and body, the status
and the response content type. Storage adds it to the endpoint tables in
one transaction. Reading the site map is then a single query, with scope
evaluated on the way out against the current policy. The index has its
own version in the project settings; when the extraction rules change,
the version goes up and the index is rebuilt from history on the next
open (ADR 0007).

## Repeater workspace

Repeater tabs, collections and project variables are rows in the project
database. A send from a tab goes through the same `send_request` as every
other send: variables are expanded first when asked for, then the target
is scope-checked, and the exchange is linked to the tab's history. The
diff between two stored messages is computed in the application layer, so
the desktop app, the CLI and MCP all see the same result (ADR 0008).

## WebSockets

When a request asks for a WebSocket upgrade and the server answers 101,
`proxy::ws` takes over the two connections. Frames are written on byte
for byte; a copy of each message, with fragments joined and client
payloads unmasked, goes to `CaptureSink::record_ws` against the handshake
exchange's id. The proxy removes `Sec-WebSocket-Extensions` from the
upgrade request so the server does not compress, and the exchange keeps
the client's original request.

Each open connection is registered in a `WebSocketRegistry` held by the
proxy. Sending a message into a connection goes through the application
layer, which checks scope and audits, and then through the registry to the
connection's task, which writes it between two client frames. Only the
process running the proxy holds the registry, so the desktop app can send
and the CLI and MCP server can only read (ADR 0006).

Inside an intercepted `CONNECT` tunnel, the proxy looks at the client's
first byte. TLS goes down the HTTPS path; anything else is read as plain
HTTP, which is how browsers send `ws://` through a proxy.

## Match and replace, upstream and login

The proxy asks a `Rewriter` what the rules for each URL need: nothing, the
head, or the head and the whole body. It buffers only as much as needed,
joins chunked bodies, applies the rules and records both versions; the
application implements the `Rewriter` from the project's stored rules and
scope. Every outgoing connection, from the proxy, the Repeater or MCP,
goes through `proxy::upstream` when an upstream proxy is set. The
listener checks Basic credentials before anything else and removes them
from the request (ADR 0011).

## Data flow for one proxied request

1. The proxy reads the request head and checks framing. Ambiguous framing
   (for example both `Transfer-Encoding` and `Content-Length`) is refused
   with a 400 before anything is sent upstream.
2. The request target is rewritten from absolute form to origin form by
   slicing the client's bytes. Nothing else in the head changes.
3. Body bytes are relayed as they arrive and copied into a capture buffer
   up to the configured limit.
4. The response is relayed the same way.
5. The finished exchange goes to the sink on a blocking thread. The
   application evaluates scope with the current policy, writes both
   messages to the blob store and indexes the metadata.

## Things that are deliberately missing

- A scanner. Like Intruder and the crawler, it will run as a job in the
  application layer's job engine (ADR 0014), so every request goes
  through the same scope check, pacing and limits as the Repeater.
- HTTP/2 outside intercepted tunnels (plain-text `h2c`).
