# 0007: Site map and endpoint inventory

Status: Accepted

## Context

History is a flat list of exchanges. To plan testing, people need the
shape of the application instead: which hosts and paths exist, which
methods they accept, what they answer with and which parameters they
take. Scanning every stored message each time someone opens the site map
would be slow on real projects, and the result should look the same in
the desktop app, the CLI and MCP.

## Decision

1. **An index kept up to date as traffic arrives.** When an exchange is
   stored (proxy or Repeater), the application derives an observation from
   the bytes it already has in memory and adds it to endpoint tables in
   the project database. Nothing reads blobs back on the hot path.
2. **An endpoint is origin, method and path template.** The path template
   replaces segments that look like identifiers: all digits become `{n}`,
   UUIDs `{uuid}`, hex strings of 16 or more characters `{hex}`, and long
   mixed letter and digit tokens `{token}`. Everything else is kept as
   captured, percent-encoding included. The query string is not part of
   the endpoint; its parameter names are.
3. **Raw URLs stay next to the template.** Each endpoint keeps the most
   recent URL and up to ten distinct raw URLs, so a template never hides
   what was actually requested.
4. **Names, not values.** Parameters are recorded by location (query,
   form body, JSON body, multipart, cookie) and name, with a count.
   Values are not copied into the index, because they often hold tokens
   and personal data that the redaction rules for history would not
   cover. JSON names are dotted paths (`user.address.city`, `items[].id`)
   up to five levels deep. Per endpoint, at most 200 parameter names are
   kept.
5. **Status codes and response content types are counted per endpoint.**
6. **Scope is evaluated when the map is read,** with the current policy,
   using the endpoint's most recent URL. A changed scope shows up at once
   without reindexing. Directory and host nodes in the tree show whether
   everything below them is in scope, nothing is, or it is mixed.
7. **The index can be rebuilt.** It has its own version, stored as a
   project setting. When the rules in this record change, the version goes
   up and the index is rebuilt from history the next time the project is
   opened. `krypton sitemap rebuild` does the same on request. Projects
   from before the site map existed are indexed on first open.

## Consequences

- Opening the site map is one indexed query, whatever the size of
  history.
- Identifier detection is a heuristic. Short or word-like identifiers
  (`/users/alice`) stay as separate endpoints; the raw URLs make that
  visible.
- Request bodies that are cut short or sent in an encoding KRYPTON does
  not parse simply contribute fewer parameter names.
