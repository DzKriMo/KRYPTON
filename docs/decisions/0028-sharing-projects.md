# 0028: Sharing projects between testers

Status: Accepted

## Context

Testers work in teams: one maps the application, another tests
authorization, a third writes the report. Each needs the others'
traffic and findings, and decisions made on a finding (confirmed, false
positive) should reach everyone. The specification asks KRYPTON to be
local-first and to need no account or hosted service, so a shared server
is not the first answer.

## Decision

1. **Work moves as exports** (ADR 0022): a folder of redacted JSON that
   can travel through whatever the team already uses, a shared drive, a
   repository, a ticket. Nothing leaves a machine without a person
   exporting it, and credentials are redacted on the way out.
2. **A person merges a teammate's export into their own project**
   (`krypton project merge`, or Merge on the Dashboard). Merging can be
   repeated: exchanges already here are skipped by id, so merging the
   same teammate's newer export adds only what is new.
3. **Findings meet by key** (check, host, place, parameter). A new one
   is added. For one both have, evidence is joined, counts and times
   widened, and their decision is taken if ours is still open. If both
   decided differently, ours stays and the conflict is listed, for the
   two people to settle.
4. **Hypotheses meet by id**; the more recently updated one wins.
5. **Scope is only widened when asked.** Their scope rules that this
   project lacks are listed, and added only with `--with-scope`, since a
   rule decides where this project may send requests.
6. **Merging is for people** and is audited with who exported the work
   and what came in.

## Consequences

- Teams can share without a server, an account or a network path
  between machines.
- Merged traffic is redacted, so replaying it needs the replaying
  tester's own session, which is how it should be.
- There is no live sharing: work reaches others when someone exports.
  A shared server with live updates is still possible later, on top of
  the same merge rules.
