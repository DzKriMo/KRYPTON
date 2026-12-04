# 0001: HTTP proxy built on a hand-written HTTP/1.x relay

Status: Accepted

## Context

A testing proxy has a different job from an application proxy. It must
show the user exactly what crossed the wire, and it must not "fix"
requests on the way through, because malformed and unusual requests are
often the point of a test.

Hyper is the obvious choice in Rust. It parses messages into structured
types and serializes them again on the way out. That loses header name
case, header order details, the exact request target and the original
chunk boundaries, and it normalizes framing. All of that is fine for a
server and wrong for this tool.

## Decision

The proxy is a small relay written directly on tokio:

- `httparse` parses heads so the proxy can make framing decisions. The
  parsed form is never written back out.
- The only change made to a forwarded request is replacing the absolute
  URL in the request line with its origin form, done by slicing the
  client's own bytes.
- Bodies are relayed according to their framing (length, chunked or until
  close). Chunked bodies are passed through without decoding.
- Requests whose framing is ambiguous are refused with a 400 before the
  origin is contacted. That includes `Transfer-Encoding` together with
  `Content-Length`, conflicting lengths, and transfer codings that do not
  end in `chunked`.
- Each request opens a fresh upstream connection. The client side stays
  keep-alive when both ends allow it.

## Consequences

- Captured bytes match what the client and server sent.
- We own the framing logic, which is security sensitive. It is covered by
  unit tests and end-to-end tests over real sockets, and should be fuzzed
  (tracked in the roadmap).
- No upstream connection reuse yet. Fine for a local tool; revisit if
  throughput matters.
- HTTP/2 will need its own design. It may well use the `h2` crate, since
  HTTP/2 framing has no textual form to preserve in the same way.
