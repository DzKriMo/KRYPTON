# 0034: Proxy speed

Status: Accepted

## Context

KRYPTON is meant to be faster than the Java tools it replaces, and that
had never been measured. `bench/perf` measures it: a local origin that
answers a 1 KiB page, and 20 workers sending 20,000 requests through the
proxy on kept-alive connections, on Windows 11.

The first measurement, with recording on and the target in scope:

| | Requests per second | Median | Failed |
| - | - | - | - |
| Straight to the origin | 35,339 | 0.52 ms | 0 |
| KRYPTON's proxy, recording nothing | 19,592 | 0.95 ms | 0 |
| KRYPTON, recording | 198 | 80 ms | 7,076 |

The proxy itself was fast. Recording was not, and the failures were the
machine running out of local ports: every request opened a new
connection to the server.

## Decision

1. **Upstream connections are kept.** After a response that leaves the
   connection open, it is kept for the next request on the same client
   connection to the same origin. A kept connection the server has
   closed is replaced, and the request sent again, only when no part of
   its body was streamed from the client, so nothing is sent twice.
2. **Small messages live in the database.** Messages up to 256 KiB are
   stored in an `inline_blobs` table (schema version 14) instead of a
   file each; larger ones stay files. Creating a file per message cost
   3.7 ms each on Windows. Blob files are no longer forced to disk, and
   the database runs with `synchronous = NORMAL` under WAL: a crash
   keeps the project consistent, and only a power cut can lose the last
   captures.
3. **Captures are committed in groups.** A recorder thread with its own
   database connection writes every capture waiting at that moment in
   one transaction. Each proxy connection still waits until its capture
   is committed, so a slow disk slows clients down rather than growing a
   queue, as before.
4. **What is read for every request is cached**: the scope policy while
   its version is unchanged, match-and-replace rules for half a second
   or until this process changes them, and prepared SQL statements.

## Consequences

After these changes, the same measurement:

| | Requests per second | Median | Failed |
| - | - | - | - |
| KRYPTON, recording | 1,087 | 10 ms | 0 |

with a peak of 20 MB of memory. Burp Suite Community 2026.4.3 measured
the same way passed 151 requests a second, with a median of 31 ms, a
99th percentile of about 3 seconds and 0.8 to 1.3 GB of memory, while
keeping its history in memory and running no checks (`bench/README.md`). Every request is recorded with its site
map entry and passive checks. Recording is still the limit: one
writer thread spends about 0.85 ms on each exchange.

- Older projects are upgraded to schema 14 on open; their blob files
  are still read.
- Retention and `history clean` remove messages from the table and from
  files alike.
