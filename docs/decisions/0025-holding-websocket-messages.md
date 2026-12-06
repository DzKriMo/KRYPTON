# 0025: Holding WebSocket messages

Status: Accepted

## Context

ADR 0006 records WebSocket messages and lets a person send new ones,
but left holding messages in flight for later. Sending an edited copy
is not the same test: the original still reaches the other side, and
messages from the server cannot be changed at all. Testing a real-time
API often means changing what the client is told, or stopping a message
from arriving.

## Decision

1. **WebSocket messages are held by the same rules as requests.** A new
   rule, "WebSocket messages too", holds messages on connections whose
   handshake URL the hold rules pick (scope and URL text; the method
   filter does not apply). It is checked for every message, so turning
   it on affects connections already open.
2. **Whole messages are held, in both directions.** Fragments are read
   until the last one and the joined, unmasked payload is shown. Control
   frames (ping, pong, close) are never held and keep flowing, also
   between the fragments of a held message, as the protocol allows.
3. **Forwarding unchanged sends the original frames byte for byte**,
   fragmentation and masking included. An edited message is sent as one
   new frame, masked if it goes to the server and unmasked if it goes to
   the client, as the protocol requires.
4. **Dropping a message, or leaving it for five minutes, means it is
   never sent.** The connection stays open.
5. **Some messages are never held**: compressed ones (the proxy turns
   compression off, so these are rare), and ones over 1 MiB, which are
   relayed as they arrive. Binary messages can be held, forwarded
   unchanged or dropped, but not edited as text.
6. **The record shows what was sent**: an edited message is recorded as
   edited, a dropped one not at all, and each decision is audited like
   any other.

## Consequences

- While a message is held, later messages in the same direction wait
  behind it, so their order is kept. The other direction keeps moving.
- Holding many messages makes a real-time application feel stuck; that
  is the cost of looking at every message, and why it is off by
  default.
