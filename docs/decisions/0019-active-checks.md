# 0019: Active checks and their confirmation standard

Status: Accepted

## Context

Active checks send attack payloads. Their worth depends on two things:
that they find real flaws, and that what they report is true. A scanner
that reports every reflected quote as SQL injection trains people to
ignore it. So each check here has a written standard, and reports only
what meets it.

## Decision

1. **A scan is a job** (ADR 0014) of kind `scan` with the source
   `scanner`. It takes captured exchanges and tests each query and
   form-body parameter, each string and number in a JSON body (nested ones
   too, the first item of an array, at most 20 a body), up to three path
   segments, the text of each XML element (at most 20), up to five
   cookies, and the `User-Agent`, `Referer` and
   `X-Forwarded-For` headers when present, one at a time, leaving the
   rest of the request as captured. A cookie or header is tested once per
   host, since it is usually read the same way on every page, and only
   with checks of what the server does with it: another site cannot set
   it in a victim's browser, so reflecting it is not cross-site
   scripting. Every probe goes through the same scope check,
   limits and history as any other send. MCP clients cannot start scans.
2. **Only GET, HEAD and OPTIONS requests are tested by default.** Testing
   a POST sends it dozens of times with attack payloads, which can create,
   change or delete data; a person has to ask for that.
3. **Requests can be sent as a role** (ADR 0016), so a scan of
   authenticated pages stays logged in.
4. **The baseline is the captured response.** Checks compare against it,
   so a sign that was already there before the probe never counts.
5. **The standards.** Confidence is as defined in ADR 0018.

   | Check | Reported when | Confidence |
   | ----- | ------------- | ---------- |
   | `reflected-xss` | A unique marker followed by `<x` comes back unencoded in an HTML response. | firm (no browser runs the page) |
   | `sql-injection-error` | Appending `'` produces a database error message that the baseline does not have, and appending `''` makes it go away. | firm |
   | `sql-injection-error` (no message) | Appending `'` gives a server error (5xx) the baseline does not have, `''` does not, and `'''` does again. | tentative |
   | `sql-injection-boolean` | An always-true condition leaves the response as the baseline (same status, length within 2%) and an always-false one changes it, and the pair behaves the same way a second time. A value that looks like a number is tried both bare and quoted. | firm |
   | `sql-injection-time` | A database delay of 5 seconds makes the response take at least 4.5, no delay brings it back at least 3.5 seconds faster, and 10 seconds makes it take at least 9 and 8 more than with none. MySQL, PostgreSQL, SQL Server and Oracle forms are tried. | firm |
   | `path-traversal` | A traversal path returns text only a system file contains (`root:x:0:0:` from `/etc/passwd`, or the header of `win.ini`), absent from the baseline. | certain |
   | `open-redirect` | The response is a redirect whose `Location` host is `krypton-redirect.invalid`, a name that can never resolve, or a name under it. Besides the plain address, the probes try `//host`, `/\host`, and, when the captured value is an address, putting it in the query, in front of an `@`, and in front of the name, which get past checks that only look at how an address starts or what it contains. | certain |
   | `template-injection` | An expression such as `{{7*191}}` comes back as `1337`, and a second, different one (`7*293`) comes back as `2051`. | certain |
   | `xxe` | An external entity declared in an XML body and placed in its first element returns text only a system file contains, absent from the baseline. With a callback server, an entity pointed at it is also tried, reported when the server is contacted. | certain |
   | `jwt-signature` | The request's token (Authorization header, or else a cookie) is accepted with its signature changed, or with `alg: none` and no signature, giving the baseline's response, while a request with no valid token is refused. Tried on up to three requests per host, without the role, whose own token would replace the probe. | firm |
   | `host-header-injection` | With `X-Forwarded-Host: krypton-host.invalid` added, that name shows up in an address in the response (`//krypton-host.invalid` or the `Location` header), and the baseline does not have it. Reported once per host. | firm |
   | `web-cache-poisoning` | On a GET whose captured response shows a cache (`Age`, `X-Cache`, `CF-Cache-Status` and the like, or `Cache-Control: public`), `X-Forwarded-Host`, `X-Host` or `X-Forwarded-Server` set to `krypton-host.invalid` is reflected, and the same URL asked again without the header still has it. Every probe adds a query parameter of its own (`krypton-cb`), so only a copy no one else asks for is poisoned. Reported once per host. | certain |
   | `oauth-redirect-uri` | The open redirect probes, on the `redirect_uri` of an OAuth authorization request (one with `response_type` and `client_id`), are followed by the server. | certain |
   | `request-smuggling` | Once per origin, a POST with both `Transfer-Encoding: chunked` and a `Content-Length` that disagree is answered after 5 seconds or not at all, a well-formed POST right after is answered within 2, and the probe hangs again. CL.TE forms (plain, and with a tab) are tried first; the TE.CL form, which can upset other users' requests on a CL.TE system, only when every CL.TE form was answered quickly. These probes are POSTs with a three byte body even in a scan of GETs only. | firm |
   | `command-injection` | A shell arithmetic probe such as `;echo kr$((7*191))kr` comes back evaluated, and a second, different one does too. | certain |

6. **Stored values are looked for after the probes.** Once every probe
   has come back, each parameter of a request that changes data (not GET,
   HEAD or OPTIONS, so only when unsafe methods are included) is sent
   once more with a value meant to be kept: a cross-site scripting marker
   first, then, a round each, a bare template expression in each syntax
   with an answer of its own. After each round, every page captured with
   GET (at most 150, never one that logs out or a script or image) is
   fetched again unchanged.

   | Check | Reported when | Confidence |
   | ----- | ------------- | ---------- |
   | `stored-xss` | A marker left by a stored value or by a cross-site scripting probe comes back unencoded in an HTML page fetched again. | firm |
   | `stored-template-injection` | The answer of a stored expression, a seven digit number, is on a page fetched again that did not have it when captured. | firm |

   The finding is placed at the parameter that stored the value, and its
   evidence names the page that shows it.
7. **One finding per check, request and parameter.** Once a check has
   reported a parameter, its remaining probes for that parameter are not
   sent.
8. **Evidence is the probe and the response that proved it**, with the
   exchanges recorded in history, so a person can replay them.

   The database error messages known are MySQL and MariaDB, PostgreSQL,
   SQLite, Oracle and SQL Server messages, and the stack traces of
   common database drivers (Sequelize, JDBC, Hibernate, psycopg2, PDO).
   The list grows when the benchmark (`bench/`) shows one missing.

## Consequences

- Blind injections that change nothing visible (time-based SQL
  injection, blind command injection, server-side request forgery) are
  not found yet. They need either timing, which is noisy, or an
  out-of-band callback service, which is the next item on the roadmap.
- Stored values are only looked for on pages in history. One that shows
  up only on a page nobody captured, or only to another user, such as
  an admin's view of a log, is not found.
- A stored value is overwritten by the next one sent to the same field,
  so a page is fetched again after each round, which costs a fetch of
  every page per round.
- Time-based probes take seconds each when they hit, and a busy or
  uneven server can delay a response on its own; the three delays must
  all agree, which keeps that from being reported, at the cost of
  missing injections on servers that are slow and noisy.
- Headers other than the three named, and cookies after the fifth, are
  not tested. Up to three path segments of each request are, placeholders
  such as `{n}` first; the first segment and any with a dot in it, which
  are usually files, are not.
- Pages that change on every load can hide boolean SQL injection; the
  second round keeps them from producing false reports, at the cost of
  missing some real ones.
