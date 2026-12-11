# 0032: The sequencer

Status: Accepted

## Context

A session id, a password reset code or a CSRF token is only as strong as
it is hard to guess. Testers check this by collecting many of them and
looking at how they vary. One token proves nothing; a few hundred show a
counter, a timestamp, a fixed prefix or a biased generator.

## Decision

1. **A sequencer run is a job** (ADR 0014) of kind `sequencer` that
   sends one captured request again and again, as written or as a role,
   and takes the token out of each response with the same rules roles
   use: a cookie the response sets, a header, or the first group of a
   pattern. `krypton sequencer` runs one and prints the analysis; `--job`
   judges an earlier run again. MCP clients cannot start one.
2. **The analysis**, of the tokens in the order they were handed out:
   - repeats, and numbers that sit close together, which mark a counter;
   - per character position, how many characters are seen and their
     Shannon entropy; positions that never change are listed;
   - the sum of those entropies, an upper bound on the bits an attacker
     must guess, since characters that depend on each other make the
     real figure lower;
   - for hex and base64 tokens, decoded to bits: a monobit test, a runs
     test, and a test of each bit position across samples, each failing
     beyond 3.89 standard deviations so that a good generator does not
     fail by chance.
3. **The verdict** is `poor` for repeats, counters or under 32 bits,
   `weak` under 64 bits or when a bit test fails, and `good` otherwise.

## Consequences

- Weak session ids and reset codes can be shown with numbers.
- The entropy figure cannot exceed what the samples can show, so with
  few samples a strong token may look weaker than it is; never the
  other way round. A few hundred samples are enough for most tokens.
- Tokens that are text other than hex or base64 get no bit tests, and
  a generator that passes these tests can still be predictable to
  someone who knows its seed.
