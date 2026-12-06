# Connecting Claude Code

KRYPTON's MCP server runs over stdio. The client starts `krypton mcp serve`
as a subprocess and talks to it on stdin and stdout.

## Setup

1. Build KRYPTON and make sure `krypton` is on your `PATH`, or use the full
   path to the binary below.
2. Create a project and capture some traffic (see the README).
3. Register the server, pointing it at the project:

   ```sh
   claude mcp add krypton -e KRYPTON_PROJECT=/path/to/project -- krypton mcp serve
   ```

   Or add it to a project's `.mcp.json`:

   ```json
   {
     "mcpServers": {
       "krypton": {
         "command": "krypton",
         "args": ["mcp", "serve"],
         "env": { "KRYPTON_PROJECT": "/path/to/project" }
       }
     }
   }
   ```

   Check `claude mcp add --help` for the options your version supports.

4. In Claude Code, run `/mcp` to confirm that `krypton` is connected.

## Tools

| Tool | What it returns |
| ---- | --------------- |
| `get_project_overview` | Project name, location, scope and traffic counts |
| `get_scope` | Scope rules with plain-language descriptions |
| `validate_target` | Whether a URL (or a redirect) is in scope, and why |
| `search_traffic` | Exchange summaries filtered by host, method, status, URL text or scope |
| `get_recent_traffic` | The latest exchange summaries |
| `get_request` | Raw request of one exchange, credential headers redacted |
| `get_response` | Raw response of one exchange, credential headers redacted |
| `list_endpoints` | The site map: one entry per origin, method and path template, with counts and scope |
| `get_endpoint` | Parameter names, status codes, content types and raw URLs of one endpoint |
| `compare_exchanges` | Line diff between the requests or responses of two exchanges, credential headers redacted |
| `get_websocket_messages` | Messages of a WebSocket connection, in order, given its handshake exchange |
| `send_request` | Sends a raw request to an in-scope target and returns the response |
| `replay_exchange` | Sends a captured request again, unchanged, and returns the response |
| `get_agent_policy` | What the client may do on its own, what needs a person, and the approved plans with their budgets left |
| `get_surface_summary` | Endpoints per host, the ones worth a look and why, and counts of findings, hypotheses and plans |
| `list_findings` | Findings, most severe first, without evidence |
| `get_finding` | One finding with its evidence and reproduction steps |
| `run_passive_checks` | Runs the passive checks over in-scope history; sends nothing |
| `record_hypothesis` | Records something the client suspects, with reasoning and exchanges |
| `update_hypothesis` | Changes a hypothesis's status, adds evidence or a note |
| `list_hypotheses` | Every hypothesis |
| `propose_test_plan` | Proposes jobs (crawl, scan, access test) with a budget, for a person to approve |
| `list_test_plans` | Every plan with its status, budget used and steps left |
| `run_plan_step` | Starts one step of an approved plan as a background job |
| `get_job` | A job's status and progress |
| `generate_report` | A redacted report of findings in Markdown or JSON |

The first eleven tools are read-only. MCP clients cannot read or use
project variables. MCP clients cannot send WebSocket
messages; only the desktop app, which runs the proxy, can. None of the tools can change scope or
settings, or reveal redacted values.

## Letting the client send requests

`send_request` and `replay_exchange` send real traffic, so they are off
until a person turns them on for the project:

```sh
krypton settings mcp-send in-scope
```

Even then:

- The destination must be in scope. The check uses the exact URL the
  request goes to, and refusals are audited.
- Each MCP session may send at most 100 requests, at least 250 ms apart.
- An MCP client cannot turn the setting on for itself.

Turn it off again with `krypton settings mcp-send off`. The approval
dialog in your MCP client is a convenience, not a security boundary;
these limits are enforced by KRYPTON.

## Test plans and hypotheses

An MCP client cannot crawl, scan or run access tests by itself. It
proposes a test plan instead: the exact jobs, why, and a budget (how
many requests, how fast, how long the approval lasts). Nothing is sent
until a person approves it:

```sh
krypton plans list
krypton plans show <plan-id>
krypton plans approve <plan-id>
```

or on the desktop Agent page. The client then starts each step with
`run_plan_step`. Steps run one at a time, each once, and stop when the
budget is spent; the approval also ends after the plan's hours. The jobs
run as the plan, so the audit log ties every request to it. Steps run in
the MCP session and stop if the client disconnects.

Hypotheses are what the client suspects. They are listed apart from
findings and marked unverified; only a person can make one a finding,
after checking it:

```sh
krypton hypotheses list
krypton hypotheses promote <hypothesis-id> --severity high
```

See ADR 0021 for the reasoning.

## Checking what the client did

Every tool call is in the audit log, tagged with the client name:

```sh
krypton audit
```

## Troubleshooting

- **Server fails to start:** run `krypton --project /path/to/project status`
  yourself. If that fails, the path is wrong or the project was not
  created.
- **Nothing in the logs:** stdout is reserved for protocol messages. Logs
  go to stderr; set `KRYPTON_LOG=debug` for more detail.
