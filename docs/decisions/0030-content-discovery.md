# 0030: Content discovery

Status: Accepted

## Context

The crawlers (ADR 0015, 0027) find what pages link to. A tester also
looks for what nothing links to: an admin area, a backup of the
configuration, a `.git` folder, an API document. That means asking for
names from a list and telling a real answer from the many ways a site
says a name is missing, which is often a 200 page that repeats the name.

## Decision

1. **Discovery is a job** (ADR 0014) of kind `discover`, recorded as the
   crawler, so every answer lands in history, the site map and the
   passive checks. `krypton discover --base <folder>` runs one. MCP
   clients cannot start one: it sends many requests for names that
   mostly do not exist.
2. **Names** come from a file, or from a short built-in list of admin
   areas, configuration and backup files, version control, API documents
   and framework and server pages, written for KRYPTON. Each name is also
   tried with every extension given, unless it has one.
3. **Each folder's answer for a missing name is learned first**, from
   three names that cannot exist. A name counts as found when its answer
   has a status that means something is there (2xx, 3xx, 401, 403, 405)
   and it does not look like any of those three: a different status, or
   a different count of words or lines and a length more than 5% apart
   once the name is taken out of it. A 404 never counts. Found names are
   marked in the job's results, so `krypton jobs results <id> --matched`
   lists them.
4. **Found folders are searched too**, to a depth given (2 by default),
   when a name answers with a redirect to itself with a slash added.
5. **The passive checks know exposed files** by their path and by text
   only that file holds: `.git`, `.env`, phpinfo pages, Apache
   server-status, Spring Boot actuator endpoints, database dumps,
   password files, configuration backups and `.DS_Store`. Each is
   reported once found, however it was requested.

## Consequences

- Unlinked files and folders are found without a separate tool, and
  the dangerous ones are reported as findings.
- A site that answers missing names with pages whose length and shape
  change from one name to the next can still produce noise; such names
  are listed for a person to judge, not reported as findings.
- The built-in list is short by design. Longer lists work, at the rate
  limit the job is given.
