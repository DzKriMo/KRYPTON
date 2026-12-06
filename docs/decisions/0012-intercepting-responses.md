# 0012: Intercepting responses

Status: Accepted

## Context

ADR 0005 holds requests for a person to edit. Many tests are about what
the client does with an answer instead: a flag in a JSON response that the
front end trusts, a redirect, a header that turns a protection on. Those
need the response held the same way.

## Decision

1. **Responses are held through the same rules as requests.** A "responses
   too" option in the hold rules also holds the response to every request
   the rules pick. There is no separate rule set, so what is held stays
   easy to predict.
2. **The proxy reads a held response in full before the client sees any of
   it.** This needs a body framed by length or by chunks and at most
   8 MiB, the same limit as match-and-replace (ADR 0011); other responses
   pass through and the reason is logged. A chunked body is shown and sent
   joined, with a `Content-Length`.
3. **Rules run first, then the person.** When match-and-replace rules also
   apply, the held response already has them applied, as for requests.
4. **Decisions work as for requests.** Forward unchanged, forward edited
   (optionally with a corrected `Content-Length`), or drop. A dropped or
   timed-out response is replaced by a `502` from KRYPTON saying so. Each
   decision is audited and names whether it was a request or a response.
5. **History keeps both.** An edited response is recorded as the client
   got it, with the server's original next to it.

## Consequences

- A held response keeps the client waiting, and the connection to the
  server open, until someone decides or the hold times out.
- Compressed responses can be held and forwarded or dropped, but are
  shown as binary, since editing compressed bytes as text would corrupt
  them.
