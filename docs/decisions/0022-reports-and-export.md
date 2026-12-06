# 0022: Reports and project export, redacted

Status: Accepted

## Context

Findings have to leave KRYPTON: a report for a client, a ticket for a
developer, a bug bounty submission, a project handed to a colleague.
Each of these carries traffic, and traffic carries session cookies,
tokens, API keys and passwords, often the tester's own. A report that
leaks a live session is a finding against the tester.

## Decision

1. **One redactor for everything that leaves.** It replaces the values
   of credential headers (`Authorization`, `Cookie`, `Set-Cookie`,
   `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`); private key
   blocks, JWTs, bearer tokens, and AWS, GitHub, Slack, Stripe and
   Google keys anywhere in text; the values of parameters and JSON
   fields named like passwords, secrets, tokens, API keys and session
   ids; and anything matching patterns the person adds (`--redact`).
   Names are kept, so a reader still sees that a token was there.
   Binary bodies are left alone, since patterns would only corrupt them.
2. **Redaction is on unless a person turns it off**, with `--reveal` on
   the command line. That is audited, and the output says it is not
   redacted. AI clients can never turn it off.
3. **Reports come in three formats from one model.** Markdown for
   tickets and submissions, one self-contained HTML file for clients,
   and JSON (`krypton-report/1`) for other tools. The HTML page escapes
   everything from the project, runs no scripts and loads nothing, under
   its own Content-Security-Policy. By default a report holds open and
   confirmed findings; filters choose severity, status and host. With
   `--messages`, the requests and responses behind the evidence are
   embedded, redacted and cut at 8 KiB each.
4. **An export is a folder of plain files**, not an archive, so a person
   can read and check it before handing it over:
   `manifest.json`, `scope.json`, `exchanges.jsonl` (one exchange per
   line, messages in Base64 after redaction), `findings.json` and
   `hypotheses.json`. The format is `krypton-export/1`.
5. **Some things are never exported**: roles and their sessions, project
   variables, match-and-replace rules, the callback server token, test
   plans, jobs, WebSocket messages and the audit log. They hold
   credentials or only make sense in the original project. The manifest
   says so.
6. **Import makes a new project.** Exchanges keep their ids, so findings
   still point at their evidence; findings and hypotheses keep their
   ids, status and counts; the site map is rebuilt from the imported
   traffic. Importing into an existing project is not supported.
7. **Exports and unredacted reports are for people.** AI clients may
   generate redacted reports (`generate_report`) but cannot export a
   project.

## Consequences

- A report or export can be handed over without a manual pass for
  credentials, though a person should still read what they send:
  patterns cannot know every secret format, and a redacted value that
  was the evidence (a leaked key) is hidden too. `--reveal` exists for
  that case.
- An imported project of redacted traffic cannot replay requests that
  needed the redacted session. That is the point.
- Report templates beyond the three built-in formats are left for later.
