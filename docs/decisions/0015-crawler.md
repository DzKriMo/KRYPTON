# 0015: Crawler

Status: Accepted

## Context

The site map only knows what a person has browsed. A crawler fills it in
by following what the application links to. A crawler is also the tool
most likely to do damage by accident: following a "delete" link or a
logout link, submitting forms, or wandering off to hosts nobody agreed to
test.

## Decision

1. **A crawl is a job** (ADR 0014). It gets the same rate, concurrency and
   request limits, can be paused and cancelled from any process, and is
   audited when it starts and ends. Its requests are recorded with the
   source `crawler`, so they appear in history and the site map like any
   other traffic. The job engine now asks its work for one request at a
   time and reports each response back, which lets a crawl grow as it
   finds things; Intruder uses the same interface with a fixed list.
2. **Only in-scope URLs are queued.** Each URL is checked against scope
   before it is queued, so out-of-scope links are skipped without a
   request or an audit entry. The send path checks again on the real
   destination. Seeds must be in scope or the crawl does not start.
3. **The crawler only reads.** It sends `GET` requests, and follows a form
   only when the form uses `GET`, filling fields with their default value
   or `1`. Forms that post are never submitted. The one exception is
   GraphQL introspection, a read-only query sent as a `POST` only when the
   person asks for it.
4. **What it reads.** Link attributes in HTML, `GET` forms, paths and URLs
   in quoted strings of scripts (inline and linked), `Location` headers,
   robots.txt (`Allow`, `Disallow`, `Sitemap`), sitemap XML, and the `GET`
   operations of OpenAPI and Swagger documents, with path parameters
   filled with `1`. With well-known files on, it also asks each new origin
   for robots.txt, sitemap.xml and three common OpenAPI paths.
5. **Limits on its own behaviour.** A depth limit counts links from a
   seed. URLs matching an exclude list are skipped; the default skips
   logout links so a crawl does not end its own session. At most 20 URLs
   that differ only in their query are requested per path, so calendars
   and endless paging stop. Images, fonts, stylesheets, media and archives
   are not requested.
6. **Headers.** Extra headers, such as a session cookie, are sent with
   every request. They are kept in the job's stored spec, like captured
   traffic, and are not written to the audit log.

## Consequences

- Pages that build their links with JavaScript at run time are only
  partly covered. A headless browser would find more; it is left for
  later and would plug in as another kind of work for the same engine.
- Single-page applications that route on the fragment are not followed.
- Session handling (refreshing a login during a crawl) comes with the
  session roles work; until then, a crawl uses the headers it was given.
