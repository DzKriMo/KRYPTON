import { useCallback, useEffect, useState } from "react";
import { api, errorText, type Hypothesis, type PlanView, type Severity } from "../lib/api";

const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];

function when(at: string | null): string {
  return at ? at.slice(0, 19).replace("T", " ") : "";
}

function planState(p: PlanView): string {
  return p.expired ? "expired" : p.status;
}

/** What AI clients proposed and suspect, for a person to decide on. */
export function AgentPage({ onOpenExchange }: { onOpenExchange: (id: string) => void }) {
  const [plans, setPlans] = useState<PlanView[]>([]);
  const [hypotheses, setHypotheses] = useState<Hypothesis[]>([]);
  const [plan, setPlan] = useState<PlanView | null>(null);
  const [hypothesis, setHypothesis] = useState<Hypothesis | null>(null);
  const [severity, setSeverity] = useState<Severity>("medium");
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    Promise.all([api.testPlans(), api.hypotheses()]).then(
      ([p, h]) => {
        setPlans(p);
        setHypotheses(h);
        setPlan((s) => p.find((x) => x.id === s?.id) ?? null);
        setHypothesis((s) => h.find((x) => x.id === s?.id) ?? null);
      },
      (e) => setError(errorText(e)),
    );
  }, []);
  useEffect(load, [load]);

  // Plans that are running steps change as they spend their budget.
  const live = plans.some((p) => p.status === "approved" && !p.expired);
  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(load, 3000);
    return () => window.clearInterval(timer);
  }, [live, load]);

  const decide = async (id: string, approve: boolean) => {
    try {
      await api.decidePlan(id, approve);
      setError(null);
      load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const promote = async (id: string) => {
    try {
      const finding = await api.promoteHypothesis(id, severity);
      setNote(`Recorded as confirmed finding ${finding.id}; it is on the Findings page.`);
      setError(null);
      load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <section className="split">
      <div className="pane">
        <div className="toolbar">
          <strong>Test plans</strong>
          <span className="muted small">
            Proposed by AI clients over MCP. Nothing in a plan is sent until you approve it, and then only within
            its budget.
          </span>
          <span className="grow" />
          <button className="subtle" onClick={load}>
            Refresh
          </button>
        </div>
        {error && <div className="banner error">{error}</div>}
        {note && <div className="banner">{note}</div>}
        <div className="table-wrap">
          <table className="traffic">
            <tbody>
              {plans.map((p) => (
                <tr
                  key={p.id}
                  className={plan?.id === p.id ? "selected" : undefined}
                  onClick={() => {
                    setPlan(p);
                    setHypothesis(null);
                  }}
                >
                  <td className="small">{planState(p)}</td>
                  <td>{p.title}</td>
                  <td className="mono small">
                    {p.used_requests}/{p.budget.max_requests}
                  </td>
                  <td className="muted small">{p.proposed_by}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {plans.length === 0 && <p className="muted pad">No test plans yet.</p>}
        </div>

        <div className="toolbar">
          <strong>Hypotheses</strong>
          <span className="muted small">Unverified. They become findings only when you promote them.</span>
        </div>
        <div className="table-wrap">
          <table className="traffic">
            <tbody>
              {hypotheses.map((h) => (
                <tr
                  key={h.id}
                  className={hypothesis?.id === h.id ? "selected" : undefined}
                  onClick={() => {
                    setHypothesis(h);
                    setPlan(null);
                  }}
                >
                  <td className="small">{h.status}</td>
                  <td className="mono small">{h.class}</td>
                  <td>{h.title}</td>
                  <td className="mono url small" title={`${h.host} ${h.location}`}>
                    {h.host} {h.location}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {hypotheses.length === 0 && <p className="muted pad">No hypotheses yet.</p>}
        </div>
      </div>

      <div className="pane detail">
        {plan && (
          <div className="pad finding">
            <h2>{plan.title}</h2>
            <p className="small">
              {planState(plan)}, proposed by {plan.proposed_by} at {when(plan.proposed_at)}.
              {plan.decided_by && ` Decided by ${plan.decided_by} at ${when(plan.decided_at)}.`}
              {plan.expires_at && ` Approval ends ${when(plan.expires_at)}.`}
            </p>
            <p className="small">
              Budget: {plan.budget.max_requests} requests ({plan.used_requests} used), {plan.budget.requests_per_second}{" "}
              per second, {plan.budget.concurrency} at once, for {plan.budget.hours} hours.
            </p>
            {plan.status === "proposed" && (
              <div className="row wrap">
                <button onClick={() => void decide(plan.id, true)}>Approve</button>
                <button className="subtle" onClick={() => void decide(plan.id, false)}>
                  Reject
                </button>
              </div>
            )}
            <h3>Why (the client's words)</h3>
            <pre className="small">{plan.rationale}</pre>
            <h3>Steps</h3>
            {plan.steps.map((step, i) => {
              const run = plan.runs.find((r) => r.step === i);
              return (
                <div key={i} className="evidence">
                  <strong className="small">
                    Step {i}: {step.kind} {run ? `(ran as job ${run.job})` : "(not run)"}
                  </strong>
                  <pre className="mono small">{JSON.stringify(step.spec, null, 2)}</pre>
                </div>
              );
            })}
          </div>
        )}
        {hypothesis && (
          <div className="pad finding">
            <h2>{hypothesis.title}</h2>
            <p className="small">
              <strong>Unverified.</strong> {hypothesis.status}, {hypothesis.class}, {hypothesis.host} {hypothesis.location}
              . Recorded by {hypothesis.author} at {when(hypothesis.created_at)}.
            </p>
            <h3>Reasoning (the client's words)</h3>
            <pre className="small">{hypothesis.reasoning}</pre>
            {hypothesis.notes.length > 0 && (
              <>
                <h3>Notes</h3>
                {hypothesis.notes.map((n, i) => (
                  <pre key={i} className="small">
                    {n}
                  </pre>
                ))}
              </>
            )}
            <h3>Evidence</h3>
            {hypothesis.evidence.length === 0 && <p className="muted small">None attached.</p>}
            {hypothesis.evidence.map((e) => (
              <div key={e}>
                <button className="link small" onClick={() => onOpenExchange(e)}>
                  Exchange {e}
                </button>
              </div>
            ))}
            {hypothesis.finding ? (
              <p className="small">Became finding {hypothesis.finding}.</p>
            ) : (
              <div className="row wrap">
                <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity)} aria-label="Severity">
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
                <button onClick={() => void promote(hypothesis.id)} title="Only after checking it yourself">
                  I checked it: make it a finding
                </button>
              </div>
            )}
          </div>
        )}
        {!plan && !hypothesis && <p className="muted pad">Select a plan or a hypothesis.</p>}
      </div>
    </section>
  );
}
