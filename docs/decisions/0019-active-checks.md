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
   `scanner`. It takes captured exchanges and tests each query, form-body
   and top-level JSON parameter, one at a time, leaving the rest of the
   request as captured. Every probe goes through the same scope check,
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
   | `path-traversal` | A traversal path returns text only a system file contains (`root:x:0:0:` from `/etc/passwd`, or the header of `win.ini`), absent from the baseline. | certain |
   | `open-redirect` | The response is a redirect whose `Location` host is `krypton-redirect.invalid`, a name that can never resolve. | certain |
   | `template-injection` | An expression such as `{{7*191}}` comes back as `1337`, and a second, different one (`7*293`) comes back as `2051`. | certain |
   | `command-injection` | A shell arithmetic probe such as `;echo kr$((7*191))kr` comes back evaluated, and a second, different one does too. | certain |

6. **One finding per check, request and parameter.** Once a check has
   reported a parameter, its remaining probes for that parameter are not
   sent.
7. **Evidence is the probe and the response that proved it**, with the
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
- Stored cross-site scripting, which shows up on a different page, is
  not found.
- Cookies and headers are not yet tested as parameters. Up to three path
  segments of each request are, placeholders such as `{n}` first; the
  first segment and any with a dot in it, which are usually files, are
  not.
- Pages that change on every load can hide boolean SQL injection; the
  second round keeps them from producing false reports, at the cost of
  missing some real ones.
