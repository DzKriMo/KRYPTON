# 0021: Agent workflow over MCP

Status: Accepted

## Context

An AI client connected over MCP can read traffic and, if a person allows
it, send single requests (ADR 0003). That is enough to look around, not
enough to test. Testing means crawls, scans and access tests, which send
hundreds of requests and can change data. Letting an agent start those
at will would make the agent's judgment the only control; refusing them
outright leaves the agent describing tests for a person to type in.

Agents also guess. A guess written down as a finding is worse than no
finding, because people stop trusting the list.

## Decision

1. **The agent proposes, a person approves.** An MCP client may propose a
   test plan: a title, its reasoning, up to ten steps, and a budget. Each
   step is a full crawl, scan or access-test spec, so the person approves
   exactly what will be sent. The budget sets the total requests, the
   rate, the concurrency, and how long the approval lasts (1 to 72
   hours), all inside the engine's limits (ADR 0014). Steps must name
   in-scope seeds or exchanges and existing roles, or the plan is refused
   before anyone is asked.
2. **Only people decide.** Approving or rejecting a plan, promoting a
   hypothesis, marking a finding, and seeing or changing roles,
   variables, rules and settings are refused for any agent. People
   decide with `krypton plans` and `krypton hypotheses`, or on the
   desktop Agent page.
3. **An approved plan runs as itself.** `run_plan_step` starts one step
   as a job whose actor is `plan:<id>:mcp:<client>`. That actor may send,
   even with MCP sends off, and may send as the roles the plan names,
   because a person approved exactly that. It cannot do anything else
   kept for people. Only the application creates this actor, after
   checking the plan is approved, not expired, the step has not run, no
   other step of the plan is running, and budget is left. The job's
   request limit is what is left of the budget. Every request is in the
   audit log under the plan.
4. **Safe actions need no approval.** An agent may read anything a
   read-only tool shows, run the passive checks (which send nothing),
   record and update hypotheses, propose plans, and, when a person has
   allowed MCP sends, send single requests within the session quota.
   `get_agent_policy` tells the client which is which and what budgets
   are left, so it does not have to learn by being refused.
5. **Hypotheses are labelled and kept apart.** A hypothesis has a class,
   a place, the agent's reasoning, evidence exchanges, notes and a
   status: open, testing, supported or refuted. It never appears among
   findings. A person who has checked it promotes it, which records a
   confirmed finding with check `manual:<class>` and the evidence, and
   links the two.
6. **The surface summary is small on purpose.** `get_surface_summary`
   gives endpoints per host by method, how many need authentication or
   gave server errors, up to 40 endpoints per host worth a look with
   the reason (object identifiers, URL, redirect and file parameters,
   sensitive paths, 401 and 403 answers), and counts of findings,
   hypotheses, plans and roles. It is a starting point for a model with
   a limited context, not a report.

## Consequences

- An agent can do a whole assessment loop: summarize, suspect, propose,
  test, record. A person's attention goes where it matters: approving
  what gets sent and deciding what is true.
- Plan steps run in the MCP session's process and stop when the client
  disconnects; the job is then marked interrupted. Running them in the
  desktop app's process is left for later.
- A budget limits requests, not effects. A plan that includes methods
  which change data can still change data within its budget; that is why
  each step is shown in full before approval.
- Plans cannot be edited. A different plan is a new proposal.
