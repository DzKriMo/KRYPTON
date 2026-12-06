# 0024: History retention

Status: Accepted

## Context

A proxy left running for a week records everything the browser does,
in scope or not, and a scan adds thousands of probes. Projects grow to
gigabytes, most of it never looked at again, and some of it (other
sites the tester visited) should not be kept at all.

## Decision

1. **A project may have a retention policy** with up to three limits:
   remove exchanges older than N days, remove out-of-scope exchanges
   older than a (usually shorter) number of days, and keep at most N
   exchanges. An exchange goes when any limit says so. Without a policy
   nothing is removed.
2. **Evidence is never removed.** Exchanges named as evidence by a
   finding, a hypothesis or a probe waiting for a callback, and sends in
   a Repeater tab, are kept whatever their age. A report or a replay of
   a finding keeps working.
3. **Removing an exchange removes everything that belongs to it**: its
   WebSocket messages and its blob files. Job results keep their
   numbers but lose the link, and exchanges derived from it lose their
   parent. The site map is rebuilt from what is left and the database
   is compacted.
4. **Stray blob files go too**: files nothing refers to, such as a
   message half written when the process died.
5. **It runs when a person asks** (`krypton history prune`, or Remove
   now on the Dashboard), and every hour while the proxy runs, from the
   command line or the desktop. A dry run counts without removing.
6. **Only people** set the policy or prune. Each prune is audited with
   what the policy said and what went.

## Consequences

- Long captures stay a manageable size without a person remembering to
  clean up.
- Removed traffic is gone; an export first is the way to keep a copy.
- The site map rebuild after a large prune takes a moment on big
  projects.
