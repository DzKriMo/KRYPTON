# 0023: Assessments as code

Status: Accepted

## Context

A test done once tells you about one day. Teams want the same checks run
on every build and to hear only about what changed: a new SQL injection
should stop a release, the same three missing headers should not page
anyone every night. That needs a test written down, run without a
person, and compared with the run before.

## Decision

1. **An assessment is a TOML file**: name, scope, variables, roles, a
   crawl, raw requests to send, an active scan, an optional callback
   server, limits, and when to fail. Unknown keys are errors, so a typo
   fails loudly instead of silently testing less.
2. **Secrets stay out of the file.** Variables and the callback token are
   given as `env:NAME` and read from the environment, as CI systems
   provide secrets. Role files may use `{{variable}}` for passwords.
3. **Each run makes a new project**, in a temporary folder unless one is
   given, so runs do not leak into each other and the project is there
   afterwards for a person to open.
4. **The steps are the ones a person would run**: log the roles in,
   crawl, send the requests (bare LF and wrong Content-Length are
   fixed), scan everything captured in scope. They go through the same
   job engine, limits, scope checks and audit log as anything else.
5. **Findings are compared by key**: check, host, `METHOD /path`
   template and parameter. These do not change between runs of the same
   application, so a finding seen before is unchanged, one not seen
   before is new, and one gone is fixed. The comparison is against a
   result file from an earlier run (`--baseline`).
6. **A run fails on new findings only**, at or above a severity and a
   confidence (by default high and firm, so tentative findings never
   break a build), unless a person listed them under `ignore` with a
   reason. Without a baseline, every finding is new.
7. **Exit codes are for CI**: 0 passed, 1 failed on findings, 2 could not
   run. The result is JSON (`krypton-assessment/1`), redacted like any
   report, and a Markdown summary can be appended to a CI job page.

## Consequences

- An assessment needs the target running and reachable, like any test
  in CI. KRYPTON does not start the application.
- Keys tie a finding to a place, not to its evidence, so a finding that
  moves to a new path reads as one fixed and one new.
- Access-control tests are not part of an assessment yet: they produce a
  matrix for a person to read, not findings.
