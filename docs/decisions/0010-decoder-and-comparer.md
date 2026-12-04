# 0010: Decoder and Comparer

Status: Accepted

## Context

Testers constantly peel layers off values (URL encoding around base64
around gzip around JSON) and put them back, and compare responses that
differ only in noise such as dates and anti-forgery tokens. Many decoders
"succeed" on bad input by skipping characters or guessing padding, which
hides exactly the details that matter, for example a server and a filter
reading the same value differently.

## Decision

1. **Steps are explicit and run in order.** A chain is a list of
   `transform` and `direction` pairs: URL, Base64, Base64URL, hex, HTML
   entities, Unicode escapes, gzip, deflate and JWT, each encoded or
   decoded. The same names are used everywhere (`base64url-decode` on the
   command line, `base64url` in the desktop app). There is no automatic
   "smart decode": guessing is left to the person.
2. **Every step reports how it went.** A failure stops the chain with a
   reason, such as an odd number of hex digits or a hint that the input
   looks like Base64URL. A step that worked only by ignoring whitespace,
   adding padding, keeping a malformed escape or replacing invalid UTF-8
   says so in a warning next to its output.
3. **Bytes flow between steps.** Binary output is shown as hex but passed
   on unchanged, so `base64-decode` then `gzip-decode` works.
   Decompression is capped at 16 MiB of output.
4. **JWT steps keep the signature as it was.** Decoding gives JSON with
   `header`, `claims` and the raw `signature`; encoding puts them back and
   warns that a copied signature will not match changed claims, or that
   the token is unsigned. Signing needs keys and is out of scope.
5. **The Comparer has three modes.** Text compares lines; bytes compares
   a hex dump, sixteen bytes a line, by content rather than offset, so
   lines that only moved still match (an inserted byte still shifts the
   lines after it); JSON compares the structure by path
   (`$.items[0].id`), reading the body of an HTTP message when the whole
   is not JSON.
6. **Ignore rules change what is compared, never what is shown.** Text
   mode can ignore case, whitespace, and anything matching regular
   expressions. JSON mode can compare shape only (keys, lengths, types)
   and skip paths, with `*` for any key or index. Lines are always shown
   as written.
7. **Transforms and JSON comparison live in `krypton-codec`;** line and
   byte comparison stays in the application layer with the Repeater diff
   (ADR 0008), which gains the same modes and ignore rules.

## Consequences

- Results are honest about lossy steps, at the cost of more warnings on
  sloppy input.
- `krypton decode` reads standard input and writes raw bytes, so it can sit
  in a shell pipeline.
