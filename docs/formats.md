# File formats

## Reports: `krypton-report/1`

`krypton report --format json` writes one JSON object:

| Field | Meaning |
| ----- | ------- |
| `format` | Always `krypton-report/1` |
| `project` | Project name |
| `generated_at`, `generated_by` | When, and who (`cli`, `desktop`, `mcp:<client>`) |
| `scope` | The scope rules, as text |
| `statuses`, `min_severity`, `host` | The filters used |
| `redacted` | Whether credentials and secrets were redacted |
| `summary` | `[severity, count]` pairs, most severe first |
| `findings` | The findings, most severe first |

Each finding has `id`, `check`, `title`, `severity` (`info`, `low`,
`medium`, `high`, `critical`), `confidence` (`tentative`, `firm`,
`certain`), `status` (`open`, `confirmed`, `false_positive`, `fixed`),
`host`, `location` (`METHOD /path`, or `*` for the whole host), `detail`,
`description`, `remediation`, `reproduction` (steps), `count`,
`first_seen`, `last_seen` and `evidence`. Each piece of evidence has
`exchange` (an id or null), `part`, `snippet`, `url`, and, when messages
were asked for, `request` and `response`.

New fields may be added within version 1. A field that changes meaning
or goes away raises the version.

## Project exports: `krypton-export/1`

`krypton project export DIR` writes a folder:

| File | Contents |
| ---- | -------- |
| `manifest.json` | Format, project name, when and by whom, whether redacted, counts, and what was not exported |
| `scope.json` | The scope rules, in evaluation order |
| `exchanges.jsonl` | One exchange per line: `id`, `source`, `method`, `url`, `host`, `port`, `protocol`, `status_code`, `started_at`, `duration_ms`, `in_scope`, `error`, `parent`, `request` and `response` (Base64 of the raw message after redaction), their sizes on the wire and whether only part was stored |
| `findings.json` | Findings, as in the report format without `url`, `request` and `response` on evidence |
| `hypotheses.json` | Hypotheses recorded by AI clients |

Roles, variables, match-and-replace rules, the callback server token,
test plans, jobs, WebSocket messages and the audit log are never
exported. `krypton project import EXPORT DEST` creates a new project
from a folder of this format.

## Assessment results: `krypton-assessment/1`

`krypton assess run -o FILE` writes one JSON object:

| Field | Meaning |
| ----- | ------- |
| `format` | Always `krypton-assessment/1` |
| `name`, `krypton_version` | The assessment and the KRYPTON that ran it |
| `started_at`, `finished_at` | When |
| `steps` | Each step (`role`, `crawl`, `requests`, `scan`) with detail, requests sent and errors |
| `findings` | As in the report format, plus `key` (check, host, place and parameter, joined by `\|`) and `ignored` (the reason, if the file ignores it) |
| `diff` | `baseline` (name and time of the earlier run, if any), `new` and `unchanged` keys, and `fixed` findings with key, title and severity |
| `fail_on`, `fail_confidence` | The fail rules used |
| `failing` | Keys of the new findings that fail the run |
| `passed` | Whether `failing` is empty |
