# 0009: Inspector over raw messages

Status: Accepted

## Context

Reading and changing a request as raw text is exact but slow: finding a
cookie, decoding a query value or reading the claims of a token takes
effort, and hand edits break encodings. Structured editors usually work by
parsing a message into a model and printing the model back, which quietly
changes everything the person did not touch: header order and case, line
endings, encodings, duplicate parameters. For security testing that is not
acceptable, because those details are often what is being tested.

## Decision

1. **The raw text is the source of truth.** The Inspector is a view over
   it. Reading records where each header, cookie and parameter sits.
2. **Each edit rewrites only its own span.** Changing a cookie replaces
   that `name=value` pair and nothing else; adding a header inserts one
   line before the blank line, with the message's own line ending. The
   view is then read again from the new text. Nothing is ever printed from
   a model.
3. **Values are shown decoded and written encoded.** Query and form values
   are percent-decoded for display. An edited value is encoded so it reads
   back as typed, escaping `&`, `=`, `+`, `#` and anything outside a small
   safe set. Values that are not valid UTF-8 after decoding are marked.
   Cookie values are shown and written as they are.
4. **Body edits can fix `Content-Length`.** On by default in the
   Inspector, and only when there is exactly one `Content-Length` and no
   `Transfer-Encoding`.
5. **JSON bodies are edited as text.** The body is shown pretty-printed
   and replaced only when the person applies valid JSON.
6. **Tokens are decoded, never verified.** Any `eyJ...` token with three
   parts and a JSON header carrying `alg` is decoded wherever it appears,
   with `iat`, `nbf` and `exp` as times and plain notes such as `alg is
   none` or `expired`. There are no keys, so signatures are not checked.
7. **The code lives in a new `krypton-codec` crate** of plain functions,
   shared with the Decoder (issue #7). Clients reach it through the
   application layer, which adds redaction and auditing for stored
   messages: tokens in redacted headers are only decoded when revealed.

## Consequences

- A message edited in the Inspector differs from the original only where
  the person changed it.
- Malformed messages still open: whatever cannot be read is left out of
  the view, and the raw editor is always there.
- The parser is deliberately lenient and separate from the strict proxy
  parser; it never decides how traffic is relayed.
