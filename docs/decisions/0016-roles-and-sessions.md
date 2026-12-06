# 0016: Roles and sessions

Status: Accepted

## Context

Testing an application properly means sending requests as its different
users and staying logged in while doing it. Copying a cookie into every
Repeater tab breaks the moment the session expires, and a long Intruder
attack or crawl outlives most sessions. Access-control testing, next on
the roadmap, needs the same request sent as several users.

## Decision

1. **A role is a named user of the application under test.** It has
   headers to set on every request, a cookie jar, values taken from
   responses, an optional login request, and rules for noticing that the
   session has ended. Roles belong to the project.
2. **Sending as a role** sets the role's headers (replacing any of the same
   name), merges its cookies into the `Cookie` header (its own win), and
   replaces `{{name}}` with the role's values anywhere in the request. If
   that changes the body, `Content-Length` is updated. Repeater tabs,
   Intruder attacks and crawls can each name a role.
3. **Responses teach the role.** `Set-Cookie` updates the jar, and
   expiring cookies leave it. Extraction rules take a value from a
   response header, a cookie or the first group of a regular expression,
   from every response sent as the role, so rotating CSRF tokens keep
   up.
4. **Logging in.** The login request is a raw request, often recorded from
   history. `{{name}}` in it takes project variables and the role's
   values, so a password can stay in a variable. A role with a login logs
   in before its first send. When a response has one of the relogin
   statuses (401 by default) or matches the relogin pattern, the role logs
   in again and the request is sent once more. Logins are serialised and
   counted, so many parallel sends that find the session gone log in once.
5. **Credentials stay with people.** MCP clients can neither see roles nor
   send as them. The audit log records role changes, logins and reveals by
   role name, never cookie or token values. The desktop app shows session
   values only after an audited reveal.

## Consequences

- Multi-step logins (a form fetch for a CSRF token, then the post) are
  covered when the token can be extracted from an earlier response sent
  as the role; a full macro of several requests is left for later.
- Role state is shared by every process with the project open, last
  writer winning; that is enough for sessions that change rarely.
