import { useCallback, useEffect, useState } from "react";
import {
  api,
  errorText,
  type AccessRow,
  type AccessVerdict,
  type ExchangeSummary,
  type JobLimits,
  type JobRecord,
} from "../lib/api";

const VERDICTS: Record<AccessVerdict, string> = {
  same: "same as original",
  similar: "same status, other body",
  denied: "denied",
  different: "different status",
  failed: "no response",
};

/** Sends captured requests again as other roles and compares the results. */
export function AccessPage() {
  const [host, setHost] = useState("");
  const [url, setUrl] = useState("");
  const [limit, setLimit] = useState(50);
  const [includeUnsafe, setIncludeUnsafe] = useState(false);
  const [candidates, setCandidates] = useState<ExchangeSummary[]>([]);
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [roles, setRoles] = useState<string[]>([]);
  const [chosenRoles, setChosenRoles] = useState<Set<string>>(new Set());
  const [anonymous, setAnonymous] = useState(true);
  const [limits, setLimits] = useState<JobLimits>({ requests_per_second: 5, concurrency: 2, max_requests: 10000 });
  const [jobs, setJobs] = useState<JobRecord[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [matrix, setMatrix] = useState<AccessRow[]>([]);
  const [sameOnly, setSameOnly] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.roles().then(
      (all) => setRoles(all.map((r) => r.definition.name)),
      (e) => setError(errorText(e)),
    );
  }, []);

  const loadJobs = useCallback(() => {
    api.jobs().then(
      (all) => setJobs(all.filter((j) => j.kind === "access")),
      (e) => setError(errorText(e)),
    );
  }, []);

  const loadMatrix = useCallback(() => {
    if (!selected) return;
    api.accessMatrix(selected).then(setMatrix, (e) => setError(errorText(e)));
  }, [selected]);

  useEffect(loadJobs, [loadJobs]);
  useEffect(loadMatrix, [loadMatrix]);

  const active = jobs.some((j) => j.status === "running" || j.status === "paused");
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => {
      loadJobs();
      loadMatrix();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [active, loadJobs, loadMatrix]);

  const find = async () => {
    try {
      const found = await api.candidateRequests(host.trim(), url.trim(), limit, includeUnsafe);
      setCandidates(found);
      setChosen(new Set(found.map((c) => c.id)));
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  };

  const toggle = (set: Set<string>, value: string, on: boolean) => {
    const next = new Set(set);
    if (on) next.add(value);
    else next.delete(value);
    return next;
  };

  const start = async () => {
    try {
      const job = await api.startAccessTest(
        "",
        {
          exchanges: candidates.filter((c) => chosen.has(c.id)).map((c) => c.id),
          roles: roles.filter((r) => chosenRoles.has(r)),
          anonymous,
          include_unsafe: includeUnsafe,
        },
        limits,
      );
      setSelected(job.id);
      setError(null);
      loadJobs();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const columns = Array.from(new Set(matrix.flatMap((r) => r.cells.map((c) => c.role))));
  const rows = sameOnly ? matrix.filter((r) => r.cells.some((c) => c.verdict === "same")) : matrix;

  return (
    <section className="tool-page">
      <div className="pane">
        <div className="toolbar">
          <strong>Access control</strong>
          <span className="muted small">
            Captured requests are sent again without their credentials, as each role you pick and with none, and each
            response is compared with the original.
          </span>
        </div>
        {error && <div className="banner error">{error}</div>}
        <div className="row wrap pad">
          <input placeholder="Host" value={host} onChange={(e) => setHost(e.target.value)} />
          <input className="grow" placeholder="URL contains" value={url} onChange={(e) => setUrl(e.target.value)} />
          <label className="small">
            Up to
            <input className="narrower" type="number" min={1} max={500} value={limit} onChange={(e) => setLimit(Number(e.target.value))} />
          </label>
          <label className="check" title="POST, PUT, DELETE and other methods that may change data">
            <input type="checkbox" checked={includeUnsafe} onChange={(e) => setIncludeUnsafe(e.target.checked)} />
            Methods that change data
          </label>
          <button onClick={() => void find()}>Find requests</button>
        </div>
        {candidates.length > 0 && (
          <div className="table-wrap results">
            <table className="traffic">
              <tbody>
                {candidates.map((c) => (
                  <tr key={c.id}>
                    <td>
                      <input
                        type="checkbox"
                        checked={chosen.has(c.id)}
                        onChange={(e) => setChosen(toggle(chosen, c.id, e.target.checked))}
                        aria-label={`Test ${c.method} ${c.url}`}
                      />
                    </td>
                    <td className="mono">{c.method}</td>
                    <td className="mono">{c.status ?? ""}</td>
                    <td className="mono url" title={c.url}>
                      {c.url}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="row wrap pad">
          <span className="small">Send as</span>
          {roles.length === 0 && <span className="muted small">no roles yet (add them on the Roles page)</span>}
          {roles.map((r) => (
            <label className="check" key={r}>
              <input
                type="checkbox"
                checked={chosenRoles.has(r)}
                onChange={(e) => setChosenRoles(toggle(chosenRoles, r, e.target.checked))}
              />
              {r}
            </label>
          ))}
          <label className="check">
            <input type="checkbox" checked={anonymous} onChange={(e) => setAnonymous(e.target.checked)} />
            no credentials
          </label>
          <label className="small" title="At most 50">
            Per second
            <input
              className="narrower"
              type="number"
              min={0.1}
              value={limits.requests_per_second}
              onChange={(e) => setLimits({ ...limits, requests_per_second: Number(e.target.value) })}
            />
          </label>
          <label className="small" title="At most 20">
            At once
            <input
              className="narrower"
              type="number"
              min={1}
              value={limits.concurrency}
              onChange={(e) => setLimits({ ...limits, concurrency: Number(e.target.value) })}
            />
          </label>
          <span className="grow" />
          <button onClick={() => void start()} disabled={chosen.size === 0 || (chosenRoles.size === 0 && !anonymous)}>
            Start test
          </button>
        </div>
      </div>

      <div className="pane">
        <div className="toolbar">
          <strong>Tests</strong>
          <span className="grow" />
          <button className="subtle" onClick={loadJobs}>
            Refresh
          </button>
        </div>
        {jobs.length === 0 ? (
          <p className="muted pad">No tests yet.</p>
        ) : (
          <table>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id} className={j.id === selected ? "selected" : undefined} onClick={() => setSelected(j.id)}>
                  <td className="mono small">{j.created_at.slice(0, 19).replace("T", " ")}</td>
                  <td>{j.name}</td>
                  <td>
                    {j.status}, {j.done}/{j.total} sent
                  </td>
                  <td>
                    {(j.status === "running" || j.status === "paused") && (
                      <button className="subtle" onClick={() => void api.controlJob(j.id, "cancel").then(loadJobs)}>
                        Cancel
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="pane">
          <div className="toolbar">
            <strong>Results</strong>
            <span className="muted small">
              "Same as original" means the role got what the original user got: check whether it should have.
            </span>
            <span className="grow" />
            <label className="check">
              <input type="checkbox" checked={sameOnly} onChange={(e) => setSameOnly(e.target.checked)} />
              Only requests to check
            </label>
          </div>
          <div className="table-wrap results">
            <table className="traffic access-matrix">
              <thead>
                <tr>
                  <th>Request</th>
                  <th>Original</th>
                  {columns.map((c) => (
                    <th key={c}>{c}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.exchange}>
                    <td className="mono url" title={r.url}>
                      {r.method} {r.url}
                    </td>
                    <td className="mono">{r.original_status ?? ""}</td>
                    {columns.map((c) => {
                      const cell = r.cells.find((x) => x.role === c);
                      return (
                        <td key={c} className={cell ? `verdict-${cell.verdict}` : undefined} title={cell ? VERDICTS[cell.verdict] : ""}>
                          {cell ? `${cell.status ?? "---"} ${VERDICTS[cell.verdict]}` : ""}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
            {rows.length === 0 && <p className="muted pad">Nothing yet.</p>}
          </div>
        </div>
      )}
    </section>
  );
}
