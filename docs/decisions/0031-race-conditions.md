# 0031: Race conditions

Status: Accepted

## Context

Many flaws bug bounty programs pay for are races: a gift card redeemed
twice, a limit passed by sending the same request many times before the
first one is counted, a single-use code used again. Finding them means
getting several copies of a request to the server at the same moment.
Sending them one after another, or even in parallel tasks, spreads
their arrival over the time it takes to connect and write each one,
which is usually longer than the window being raced.

## Decision

1. **A race sends copies of one request together.** Each copy has a
   connection of its own and is written except for its last byte. When
   every copy is ready, the last bytes are written at once, so the
   requests complete at the server within a millisecond or so of each
   other, whatever the time to connect. This works over HTTP/1.1 and
   HTTPS alike.
2. **2 to 50 copies**, sent as written, or with a role's headers and
   session as they are at that moment. The destination is checked
   against scope once, before anything is sent.
3. **Every copy is recorded** in history like any other send, linked to
   the exchange it came from, and given to the passive checks.
   Responses come back grouped by status and length, most common first,
   with how far apart the copies were released.
4. **Only people may race**, from `krypton race` or the Race button in
   Repeater. A race repeats a request that may change data, which is
   what it is for. The send is audited with the number of copies and
   kinds of response.

## Consequences

- Limit overruns and double spends can be tested from KRYPTON, and
  their evidence is in history.
- With `--http2` (the HTTP/2 box in Repeater), every copy is a stream on
  one HTTP/2 connection to an HTTPS target: each is opened and sent but
  for its final frame, and then the final frames of all streams are
  queued before the connection is written again, so they leave in one
  write and usually one packet. That removes the jitter between
  connections the last-byte method still has. A server that does not
  speak HTTP/2 is refused before anything is sent. Recorded requests are
  shown in KRYPTON's HTTP/2 form (ADR 0004).
- Whether a race succeeded is for a person to judge from the groups and
  the application's state; KRYPTON reports no finding on its own.
