# 0014: Job engine and Intruder

Status: Accepted

## Context

Phase B adds tools that send many requests: Intruder now, the crawler
and access-control testing next. Each could manage its own concurrency,
pacing and stopping, but then each would have its own bugs in exactly
the place where a mistake hurts someone else's server. Limits also have
to hold whoever starts the work, including an AI client over MCP.

## Decision

1. **One engine runs every bulk send.** A job is a lazily produced list of
   requests. The engine sends them through the same `send_request` as the
   Repeater, so every request is scope-checked at its real destination
   and out-of-scope ones are refused and audited.
2. **Limits are enforced by the engine, not the caller.** Each job has a
   rate (requests per second), a concurrency and a maximum number of
   requests. Callers may ask for less; the engine clamps anything above
   its ceilings (50 per second, 20 at once, 100,000 requests). Jobs
   started by MCP clients are held to 2 per second, 1 at a time and 500
   requests, and need the project's MCP send policy.
3. **The project database is the control plane.** A job's status lives in
   its row. Pausing, resuming and cancelling set that status, and the
   running engine reads it before each request. So the CLI can pause a
   job the desktop app is running, and the other way round. A running
   job writes a heartbeat; a job whose heartbeat is older than 30 seconds
   is shown as interrupted, for example after a crash.
4. **Jobs are audited at the edges.** Starting a job records its kind,
   target, size and limits; finishing records the outcome and counts.
   Individual sends are not audited one by one, which would bury the log,
   but every exchange is kept in history, tagged with its job and source.
5. **Intruder marks positions with `§`.** Text between a pair of `§` in
   the request template is a position, and is its default value. The four
   attack types are sniper (one set, each position in turn), battering ram
   (one set, every position at once), pitchfork (one set per position, in
   step) and cluster bomb (one set per position, every combination).
   Payloads come from lists or number ranges and pass through processors:
   prefix, suffix, find and replace, and any Decoder step.
6. **Results are recorded per request** with the payloads used, status,
   length, time, error, grep matches (case-insensitive text) and grep
   extracts (the first group of a regular expression), so they can be
   sorted and filtered without reading every response again.

## Consequences

- Bulk tools share one tested path for pacing, stopping and scope.
- Control through the database adds a short delay (one request) before a
  pause takes effect, which is fine at these rates.
- An interrupted job is not resumed automatically; it can be run again.
