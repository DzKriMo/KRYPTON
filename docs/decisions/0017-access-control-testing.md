# 0017: Access-control testing

Status: Accepted

## Context

Broken access control is the most common serious flaw in web
applications, and finding it by hand means sending every interesting
request again as every other user and reading the answers side by side.
With roles (ADR 0016) and the job engine (ADR 0014) in place, KRYPTON can
do the sending and the first comparison.

## Decision

1. **A test takes captured exchanges and a set of identities**: roles,
   plus no credentials at all unless that is turned off. Each request is
   sent once per identity, as a job with the usual limits, with the source
   `access`.
2. **The original user's credentials are removed first.** `Authorization`,
   `Proxy-Authorization`, `Cookie`, `X-Api-Key`, `X-Auth-Token` and CSRF
   token headers are taken out, then the role's own are added. Without
   this, every role would quietly send the original session.
3. **Only methods that should not change data are sent by default**: GET,
   HEAD and OPTIONS. POST, PUT, DELETE and the rest need an explicit
   choice, because sending them again as other users can change data.
4. **Each response gets a verdict** against the original response:
   - *same*: same status and the same body, allowing a 2% difference in
     length for timestamps and tokens;
   - *similar*: same status, different body;
   - *denied*: 401, 403, or a redirect to a login page;
   - *different*: another status;
   - *failed*: no response.
   "Same" is what to look at: another user, or nobody, got what the
   original user got. Whether that is a flaw depends on the application,
   so the tool says what to check rather than calling it a finding.
5. **Results are a matrix**, one row per request and a column per
   identity, built from the job's results.

## Consequences

- Pages that show the same content to everyone come out as "same" for
  every role; the matrix makes those easy to skip.
- Body comparison is by content and length, not structure; a later
  version can compare JSON by structure with the Comparer's engine.
- Requests that need a fresh CSRF token per send work when the role
  extracts that token; otherwise they show as denied or different.
