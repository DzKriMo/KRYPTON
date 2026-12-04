# 0006: WebSocket capture and sending

Status: Accepted

## Context

After a `101 Switching Protocols` response, the proxy used to splice the
two connections together without looking at them. WebSockets carry much
of the interesting traffic in modern applications (real-time APIs, chat,
trading, games), so testers need to see each message, and to send their
own or edited messages into a live connection.

## Decision

1. **Frames are parsed and relayed unchanged.** For a WebSocket upgrade,
   the proxy reads frames in both directions and writes each frame's bytes
   on exactly as received, including masking and fragmentation. Parsing
   only feeds the record.
2. **Messages are recorded, not frames.** Fragments are joined into one
   message; client payloads are unmasked for the record. Control frames
   (close, ping, pong) are recorded as their own messages. Each message
   keeps its direction, kind, size, time and whether KRYPTON sent it.
   Message payloads are capped (1 MiB) in the record; larger ones are
   stored cut and marked.
3. **Messages belong to the handshake exchange.** The proxy gives every
   exchange an id up front, so messages can be stored against the
   handshake that opened the connection.
4. **Compression is turned off.** KRYPTON removes the
   `Sec-WebSocket-Extensions` header from the upgrade request, so the
   server does not enable `permessage-deflate` and recorded messages are
   readable. This is a change made by the proxy, so the exchange keeps the
   client's original request next to what was sent. Frames that arrive
   compressed anyway are recorded as received and marked.
5. **New messages are injected at frame boundaries.** While a connection
   is open, a person can send a text or binary message to the server. The
   proxy masks it like a client would and writes it between two of the
   client's frames, never inside one. Injected messages are recorded and
   audited, and only go to connections whose handshake is in scope.
6. **Only the process running the proxy can inject.** The desktop app
   runs the proxy and can send into its connections. The CLI proxy and the
   MCP server run in other processes and can read messages but not send.
7. **Plain HTTP inside intercepted tunnels is inspected.** Browsers and
   most libraries reach `ws://` servers through a proxy with `CONNECT`,
   not with an absolute-form request. When the interception policy picks
   the host, the proxy looks at the first byte the client sends into the
   tunnel: a TLS handshake goes down the HTTPS path, anything else is read
   as HTTP and recorded with an `http://` URL. Tunnels the policy does not
   pick stay blind, so this needs HTTPS interception turned on.

## Not decided yet

- Holding messages in flight for editing, like held requests. Sending an
  edited copy of a message covers most uses for now.
- WebSockets over HTTP/2 (RFC 8441). Intercepted connections that use
  WebSockets are upgraded over HTTP/1.1 today, which is what browsers do
  by default.

## Consequences

- Recorded messages are readable without decompression code, at the cost
  of slightly larger traffic between the proxy and the server.
- A client that insists on compression still works; its messages are just
  recorded compressed.
- Injecting into a connection can confuse the application's own protocol
  state. That is the point of the feature, and it is audited.
