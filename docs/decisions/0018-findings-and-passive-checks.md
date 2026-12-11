# 0018: Findings and passive checks

Status: Accepted

## Context

Phase C adds a scanner. A scanner is only as useful as its findings are
trustworthy: a list of a thousand "possible" issues gets ignored. Findings
also need a home that people can work through, deciding what is real and
what has been fixed.

## Decision

1. **A finding is one issue in one place.** Each check reports a sighting
   with a check id, a host, a location and a detail that makes it
   distinct, such as a cookie name. The location is a method and path
   template (`GET /users/{n}`), or `*` for issues that belong to the whole
   host, such as a missing header. Sightings with the same check, host,
   location and detail merge into one finding that counts how often it
   was seen and keeps the first five pieces of evidence.
2. **Severity and confidence are separate.** Severity says how bad it
   would be; confidence says how sure the check is: *tentative* (a sign
   worth a look), *firm* (the evidence shows it) or *certain* (the
   application demonstrated it). Each check states what it may claim, and
   passive checks never claim *certain*.
3. **People decide.** A finding is open, confirmed, a false positive or
   fixed. A fixed finding seen again opens again; a false positive stays
   one. MCP clients can read findings but not mark them.
4. **Passive checks only read.** They run on every in-scope exchange as it
   is captured by the proxy or sent by Repeater and jobs, and on all of
   history on request. They never send a request. The first set covers
   security headers (HSTS, CSP, framing, `nosniff`), cookie flags, CORS
   that trusts other origins with credentials, error messages and stack
   traces, secrets and internal addresses in responses, software versions
   in headers, directory listings, unsigned or non-expiring JWTs, JWTs whose HMAC secret is on a short
   list of common ones (checked offline, no request sent), GraphQL
   introspection and field suggestions, OAuth authorization requests
   without `state`, using the implicit flow, or without PKCE,
   sensitive parameters in URLs, and mixed content. Compressed and chunked
   bodies are decoded first.
5. **Every finding says how to reproduce it** and names the exchanges that
   show it.

## Consequences

- Header checks report once per host rather than once per page, which
  keeps the list short at the cost of not listing every affected page.
- Session-cookie checks guess from the cookie's name and are tentative
  for that reason.
- Passive checks add a little work to each recorded exchange; they run on
  the recording thread, after the exchange is stored.
