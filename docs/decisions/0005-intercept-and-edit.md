# 0005: Intercepting and editing requests in flight

Status: Accepted

## Context

Holding a request, changing it and then letting it go is the core of
manual web testing. The proxy so far only records. Holding traffic
raises questions that are easy to get wrong: where in the exchange to
pause, what exactly the user edits, what happens when nobody answers, and
how an edit shows up in history.

## Decision

1. **Hold after the whole request is read, before connecting upstream.**
   A held request's body is buffered so it can be edited. Requests larger
   than the hold limit (8 MiB) are not held; they are forwarded and the
   reason is recorded.
2. **The user edits the bytes that will be sent upstream**, in origin
   form, exactly as the server will see them. The destination is fixed
   when the request is held. Editing the `Host` header changes the header,
   not where the request goes; Repeater is the tool for sending elsewhere.
3. **Decisions are forward (possibly edited) or drop.** A dropped request
   gets a short 403 from the proxy so the client does not hang or retry.
4. **No answer means no send.** A held request that gets no decision
   within the hold timeout (5 minutes by default) is dropped, not
   forwarded, so nothing leaves the machine without a person deciding.
   If the controlling window goes away, held requests are dropped too.
   Turning interception off releases everything that is held, unchanged,
   because that is an explicit decision.
5. **Content-Length can be fixed on request.** After editing a body, the
   user can have `Content-Length` updated to match. It is never changed
   silently, because sending a mismatched length is sometimes the point
   of the test.
6. **Both versions are kept.** History stores what was actually sent as
   the request and keeps the original next to it. The exchange is marked
   edited, and the audit log records every forward, edit and drop.
7. **What to hold is decided by rules**: by default, only in-scope
   requests, optionally narrowed by method and URL text. Out-of-scope
   traffic is never held unless the rule says so.
8. **The proxy stays scope-agnostic.** It exposes a hold controller and
   asks a policy whether to hold; the application layer answers from
   scope and the rules, and writes the audit entries.

## Consequences

- Held requests are fully buffered, which costs memory proportional to
  the hold limit times the number of held requests.
- A client may time out while a request is held. That is expected and
  matches other intercepting proxies.
- Response interception uses the same controller and is a later step.
- The desktop app polls the controller for held requests. A push channel
  can replace polling later without changing the proxy.
