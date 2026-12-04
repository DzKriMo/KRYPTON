# 0008: Repeater tabs, collections, variables and response diff

Status: Accepted

## Context

The Repeater had one editor that forgot its contents when the window
closed. Real testing keeps several requests going at once, comes back to
them days later, reuses values such as tokens across them, and compares
what changed between two responses.

## Decision

1. **Tabs live in the project.** Each tab stores its name, target,
   request text, the Raw and Variables options and the exchange it was
   derived from. The desktop app saves a tab shortly after each edit, so
   closing the window loses nothing. Tab edits are not audited; sends are,
   as before.
2. **Collections are named groups of saved tabs.** Putting a tab in a
   collection saves it. Closing a tab that is in a collection only hides
   it; closing one that is not deletes it. Deleting a collection deletes
   its closed tabs and leaves its open ones open, outside any collection.
3. **Each tab keeps its send history** as links to the exchanges it
   produced. History itself is unchanged: sends are ordinary exchanges
   with source `repeater`.
4. **Project variables are written `{{name}}`.** Names are letters,
   digits, `_`, `-` and `.`. Before a send with Variables on, every
   `{{name}}` whose name is defined is replaced in the target and the
   request; anything else, including `{{7*7}}` or an undefined
   `{{config}}`, is sent as typed, so template injection payloads keep
   working. The stored exchange holds what was actually sent. Changes to
   variables are audited by name only, since values are often secrets.
   MCP clients cannot read or change variables, and their sends never
   expand them.
5. **Diff is line based and side by side.** Any two stored messages can
   be compared (request or response of any exchange), with credential
   headers redacted unless the person reveals them, which is audited.
   Each side is capped at 1 MiB, and after two seconds the diff stops
   looking for the smallest result, so very large messages may show more
   lines as changed than strictly needed. The `similar` crate computes
   it; the result is rows of left and right lines with their numbers and
   whether they are equal, removed, added or changed.

## Consequences

- Tabs survive restarts and travel with the project directory.
- Variables make it easy to swap a token in every saved request at once,
  and the audit log shows when a variable changed without leaking it.
- The diff is reusable by the Comparer (issue #7).
