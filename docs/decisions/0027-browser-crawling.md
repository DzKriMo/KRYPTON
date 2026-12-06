# 0027: Crawling with a headless browser

Status: Accepted

## Context

The crawler (ADR 0015) reads HTML, scripts and API documents, but a
single-page application builds its links and calls its API from
JavaScript at run time. The benchmark showed it: the crawler found Juice
Shop's API paths in its scripts but not the parameters the pages send.
Seeing those needs a real browser running the pages.

A browser also loads whatever the page asks for: analytics, fonts,
third-party APIs. KRYPTON must not send anything out of scope, and the
browser must not become a way around that.

## Decision

1. **KRYPTON drives a Chrome or Edge already on the machine** over the
   DevTools protocol, headless, with a throwaway profile deleted
   afterwards. It is found in the usual places or given by
   `KRYPTON_BROWSER`. No browser is bundled.
2. **The browser goes through a KRYPTON proxy in the same process**, so
   every request it makes is recorded like captured traffic, marked as
   coming from the crawler, and passes through match-and-replace rules,
   the upstream proxy, the site map and the passive checks. HTTPS is
   decrypted with the local CA if there is one; otherwise HTTPS requests
   still run but are not recorded, and the result says so. The throwaway
   profile ignores certificate errors, since it only ever talks to that
   proxy.
3. **Every request the page makes is paused and decided** through the
   DevTools Fetch domain: let through if it is in scope and within the
   request budget, failed otherwise, before it leaves the browser. The
   result lists blocked hosts and counts. Navigation follows only
   in-scope links, skipping logout links as the crawler does.
4. **Limits**: depth, pages and total requests, and a wait after each
   page loads for its scripts to fetch more (1.5 seconds by default).
5. **A role can be used**: its headers and session cookies are sent with
   every request.
6. **Only people start a browser crawl.** It runs a program on the
   machine; the start and finish are audited.

## Consequences

- Single-page applications are mapped by what they actually request,
  so their API calls and parameters reach history, the site map and the
  scanner.
- WebSocket connections opened by a page are not paused by the Fetch
  domain; they still go through the proxy and are recorded, but are not
  blocked if out of scope. Pages that open sockets to other hosts are
  rare in testing; this is noted here rather than hidden.
- A browser crawl is slower than the HTML crawler and runs one page at
  a time.
