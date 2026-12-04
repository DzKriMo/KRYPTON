# 0004: HTTP/2 through the h2 crate, recorded as normalized messages

Status: Accepted, implemented

## Context

The proxy speaks HTTP/1.1 only and offers only `http/1.1` through ALPN
when it intercepts TLS. Many sites and APIs, gRPC in particular, need
HTTP/2. ADR 0001 left HTTP/2 open because HTTP/2 has no text form to
preserve the way HTTP/1.1 does.

The [HTTP/2 spike](../../spikes/http2/README.md) relayed concurrent
streams, a large upload under flow control and trailers through the `h2`
crate, and recorded each stream.

## Decision

1. **Relay with `h2`.** Each client stream becomes one upstream stream.
   Bodies are relayed as they arrive and flow-control capacity is released
   only as data moves on, so slow peers apply back-pressure instead of
   filling memory.
2. **Record a normalized message, and say so.** An HTTP/2 exchange is
   stored as the request and response in a canonical text form
   (pseudo-headers, then headers in the order `h2` reports them, then the
   body), with protocol `HTTP/2`, the stream id, DATA frame counts and
   trailers. History marks these as normalized, never as raw bytes,
   because they are not.
3. **Match protocols on both sides.** When intercepting, connect to the
   real server first, see whether it agreed to `h2`, and only then offer
   the client the same list. A client is never given HTTP/2 when the
   server cannot do it, so no translation between versions is needed.
4. **Keep frame crafting separate.** Malformed-frame testing needs a
   frame-level codec, not `h2`. If KRYPTON grows that, it is its own
   module and its own decision.
5. **Plain-text HTTP/2 (`h2c`) is out of scope** until there is a need.

## Consequences

- HTTP/2 traffic becomes visible and searchable like HTTP/1.1, which
  covers most testing.
- What is recorded for HTTP/2 is less exact than for HTTP/1.1: no HPACK
  bytes, no frame boundaries and no interleaving of different header
  names. This is stated wherever HTTP/2 records are shown.
- Connecting upstream before finishing the client handshake adds one
  round trip to intercepted tunnels whose client offers HTTP/2. If that
  early connection fails or the server picks HTTP/1.1, the tunnel falls
  back to HTTP/1.1 and each request reports its own outcome.
- While intercept is holding requests, connections stay on HTTP/1.1, so
  held requests can be edited as text. HTTP/2 holding is a possible later
  step.
- Replaying an HTTP/2 exchange sends it as HTTP/1.1, because the Repeater
  speaks HTTP/1.1.
