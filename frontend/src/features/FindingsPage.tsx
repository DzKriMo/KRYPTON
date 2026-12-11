import { useCallback, useEffect, useState } from "react";
import { api, errorText, type CallbackSettings, type Finding, type FindingStatus, type JobRecord } from "../lib/api";
import { RoleSelect } from "./RoleSelect";

const STATUSES: { id: FindingStatus; label: string }[] = [
  { id: "open", label: "Open" },
  { id: "confirmed", label: "Confirmed" },
  { id: "false_positive", label: "False positive" },
  { id: "fixed", label: "Fixed" },
];

/** What the scanner found, most severe first. */
export function FindingsPage({ onOpenExchange }: { onOpenExchange: (id: string) => void }) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [minSeverity, setMinSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [host, setHost] = useState("");
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanHost, setScanHost] = useState("");
  const [scanUrl, setScanUrl] = useState("");
  const [unsafe, setUnsafe] = useState(false);
  const [role, setRole] = useState<string | null>(null);
  const [job, setJob] = useState<JobRecord | null>(null);
  const [callbacks, setCallbacks] = useState<CallbackSettings | null>(null);
  const [editing, setEditing] = useState(false);
  const [server, setServer] = useState("");
  const [token, setToken] = useState("");
  const [domain, setDomain] = useState("");
  const [probeUrl, setProbeUrl] = useState("");
  const [wait, setWait] = useState(10);

  const loadCallbacks = useCallback(() => {
    api.callbackSettings().then(
      (c) => {
        setCallbacks(c);
        setServer(c?.server ?? "");
        setDomain(c?.domain ?? "");
        setProbeUrl(c?.probe_url ?? "");
        setWait(c?.wait_seconds ?? 10);
      },
      (e) => setError(errorText(e)),
    );
  }, []);
  useEffect(loadCallbacks, [loadCallbacks]);

  const saveCallbacks = async () => {
    try {
      await api.setCallbackSettings(server.trim(), token, domain.trim() || null, probeUrl.trim() || null, wait);
      setToken("");
      setEditing(false);
      setError(null);
      loadCallbacks();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const clearCallbacks = async () => {
    try {
      await api.clearCallbackSettings();
      setEditing(false);
      loadCallbacks();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const poll = async () => {
    try {
      const result = await api.pollCallbacks();
      setNote(
        `Callback server: ${result.interactions} interactions, ${result.matched} from this project's probes, ${result.new_findings} new findings.`,
      );
      load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const load = useCallback(() => {
    api.findings(minSeverity, status, host.trim()).then(
      (all) => {
        setFindings(all);
        setSelected((s) => all.find((f) => f.id === s?.id) ?? null);
      },
      (e) => setError(errorText(e)),
    );
  }, [minSeverity, status, host]);
  useEffect(load, [load]);

  const mark = async (id: string, next: FindingStatus) => {
    try {
      await api.markFinding(id, next);
      load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  // While a scan runs, follow its progress and pick up new findings.
  useEffect(() => {
    if (!job || (job.status !== "running" && job.status !== "paused")) return;
    const timer = window.setInterval(() => {
      api.job(job.id).then(setJob, () => undefined);
      load();
    }, 1500);
    return () => window.clearInterval(timer);
  }, [job, load]);

  const startScan = async () => {
    try {
      const requests = await api.candidateRequests(scanHost.trim(), scanUrl.trim(), 100, unsafe);
      if (requests.length === 0) {
        setError("No in-scope requests in history match.");
        return;
      }
      const started = await api.startScan(
        { exchanges: requests.map((r) => r.id), checks: [], include_unsafe: unsafe, role },
        { requests_per_second: 10, concurrency: 4, max_requests: 20000 },
      );
      setJob(started);
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  };

  const [checkingDom, setCheckingDom] = useState(false);

  const domScan = async () => {
    setCheckingDom(true);
    setNote("A headless browser is opening the pages with probes; this takes a while per page.");
    try {
      const requests = await api.candidateRequests(scanHost.trim(), scanUrl.trim(), 200, false);
      const r = await api.domScan(
        requests.map((q) => q.id),
        role,
      );
      setNote(`Opened ${r.pages} pages ${r.loads} times; ${r.findings} DOM cross-site scripting findings.`);
      setError(null);
      load();
    } catch (e) {
      setNote(null);
      setError(errorText(e));
    } finally {
      setCheckingDom(false);
    }
  };

  const [reportFormat, setReportFormat] = useState<"md" | "html" | "json">("html");
  const [withMessages, setWithMessages] = useState(false);

  const downloadReport = async () => {
    try {
      const text = await api.reportText(reportFormat, minSeverity, status ? [status] : [], withMessages, [], false);
      const types = { md: "text/markdown", html: "text/html", json: "application/json" };
      const url = URL.createObjectURL(new Blob([text], { type: types[reportFormat] }));
      const link = document.createElement("a");
      link.href = url;
      link.download = `findings.${reportFormat}`;
      link.click();
      URL.revokeObjectURL(url);
      setNote("Report saved, with credentials and secrets redacted.");
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  };

  const scan = async () => {
    try {
      const result = await api.scanHistory();
      setNote(`Checked ${result.exchanges} exchanges; ${result.new_findings} new findings.`);
      load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <section className="split">
      <div className="pane">
        <div className="toolbar">
          <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)} aria-label="Minimum severity">
            <option value="">All severities</option>
            <option value="low">Low and up</option>
            <option value="medium">Medium and up</option>
            <option value="high">High and up</option>
          </select>
          <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
            <option value="">Any status</option>
            {STATUSES.map((s) => (
              <option key={s.id} value={s.id}>
                {s.label}
              </option>
            ))}
          </select>
          <input className="narrow" placeholder="Host" value={host} onChange={(e) => setHost(e.target.value)} />
          <span className="grow" />
          <button className="subtle" onClick={() => void scan()} title="Run the passive checks over all in-scope history; sends nothing">
            Scan history
          </button>
          <select value={reportFormat} onChange={(e) => setReportFormat(e.target.value as "md" | "html" | "json")} aria-label="Report format">
            <option value="html">HTML</option>
            <option value="md">Markdown</option>
            <option value="json">JSON</option>
          </select>
          <label className="check" title="Embed the redacted requests and responses behind the evidence">
            <input type="checkbox" checked={withMessages} onChange={(e) => setWithMessages(e.target.checked)} />
            Messages
          </label>
          <button
            className="subtle"
            onClick={() => void downloadReport()}
            title="The findings shown by the severity and status filters; open and confirmed when no status is picked"
          >
            Report
          </button>
        </div>
        <div className="toolbar">
          <strong className="small">Active scan</strong>
          <input className="narrow" placeholder="Host" value={scanHost} onChange={(e) => setScanHost(e.target.value)} />
          <input placeholder="URL contains" value={scanUrl} onChange={(e) => setScanUrl(e.target.value)} />
          <label className="check" title="POST, PUT, DELETE and other methods that may change data">
            <input type="checkbox" checked={unsafe} onChange={(e) => setUnsafe(e.target.checked)} />
            Methods that change data
          </label>
          <RoleSelect value={role} onChange={setRole} />
          <button
            onClick={() => void startScan()}
            disabled={job?.status === "running"}
            title="Sends attack probes to in-scope requests from history"
          >
            Start
          </button>
          <button
            className="subtle"
            onClick={() => void domScan()}
            disabled={checkingDom}
            title="Opens the GET pages in a headless Chrome or Edge with probes in the query and fragment, for DOM-based cross-site scripting"
          >
            {checkingDom ? "Checking..." : "Check DOM"}
          </button>
          {job && (
            <>
              <span className="muted small">
                {job.status}, {job.done}/{job.total}
              </span>
              {job.status === "running" && (
                <button className="subtle" onClick={() => void api.controlJob(job.id, "cancel").then(setJob)}>
                  Cancel
                </button>
              )}
            </>
          )}
        </div>
        <div className="toolbar">
          <strong className="small">Callbacks</strong>
          {editing ? (
            <>
              <input placeholder="https://oast.example.com" value={server} onChange={(e) => setServer(e.target.value)} />
              <input
                type="password"
                placeholder={callbacks ? "Token (blank keeps it)" : "Token"}
                value={token}
                onChange={(e) => setToken(e.target.value)}
              />
              <input className="narrow" placeholder="DNS domain (optional)" value={domain} onChange={(e) => setDomain(e.target.value)} />
              <input
                className="narrow"
                placeholder="Address the target uses (optional)"
                title="If the target reaches the callback server by another name than this machine does"
                value={probeUrl}
                onChange={(e) => setProbeUrl(e.target.value)}
              />
              <label className="small" title="Seconds a scan waits for callbacks after its last probe">
                Wait
                <input className="narrower" type="number" min={0} max={300} value={wait} onChange={(e) => setWait(Number(e.target.value))} />
              </label>
              <button onClick={() => void saveCallbacks()}>Save</button>
              {callbacks && (
                <button className="subtle" onClick={() => void clearCallbacks()}>
                  Remove
                </button>
              )}
              <button className="subtle" onClick={() => setEditing(false)}>
                Cancel
              </button>
            </>
          ) : (
            <>
              <span className="muted small">
                {callbacks
                  ? `${callbacks.server}${callbacks.domain ? `, DNS ${callbacks.domain}` : ""}; scans run blind checks`
                  : "No callback server; blind SSRF and command injection checks are skipped."}
              </span>
              <span className="grow" />
              <button className="subtle" onClick={() => setEditing(true)}>
                {callbacks ? "Change" : "Set up"}
              </button>
              {callbacks && (
                <button className="subtle" onClick={() => void poll()} title="Ask the callback server what it heard">
                  Check callbacks
                </button>
              )}
            </>
          )}
        </div>
        {error && <div className="banner error">{error}</div>}
        {note && <div className="banner">{note}</div>}
        <div className="table-wrap">
          <table className="traffic">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Finding</th>
                <th>Where</th>
                <th>Seen</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id} className={selected?.id === f.id ? "selected" : undefined} onClick={() => setSelected(f)}>
                  <td className={`severity-${f.severity}`}>{f.severity}</td>
                  <td>{f.title}</td>
                  <td className="mono url" title={`${f.host} ${f.location}`}>
                    {f.host} {f.location === "*" ? "" : f.location}
                  </td>
                  <td className="mono">{f.count}</td>
                  <td className="small">{STATUSES.find((s) => s.id === f.status)?.label}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {findings.length === 0 && (
            <p className="muted pad">
              No findings. Passive checks run on in-scope traffic as it is captured or sent; use Scan history for
              traffic recorded earlier.
            </p>
          )}
        </div>
      </div>

      <div className="pane detail">
        {selected ? (
          <div className="pad finding">
            <h2>{selected.title}</h2>
            <p className="small">
              <span className={`severity-${selected.severity}`}>{selected.severity}</span> severity,{" "}
              {selected.confidence} confidence. {selected.host} {selected.location === "*" ? "(whole host)" : selected.location}.
              Seen {selected.count === 1 ? "once" : `${selected.count} times`}. Check <span className="mono">{selected.check}</span>.
            </p>
            <div className="row wrap">
              {STATUSES.map((s) => (
                <button
                  key={s.id}
                  className={selected.status === s.id ? "" : "subtle"}
                  onClick={() => void mark(selected.id, s.id)}
                >
                  {s.label}
                </button>
              ))}
            </div>
            <p>{selected.description}</p>
            <p>
              <strong>Fix:</strong> {selected.remediation}
            </p>
            <h3>Evidence</h3>
            {selected.evidence.map((e, i) => (
              <div key={i} className="evidence">
                {e.exchange && (
                  <button className="link small" onClick={() => onOpenExchange(e.exchange!)}>
                    Exchange {e.exchange} ({e.part})
                  </button>
                )}
                <pre className="mono small">{e.snippet}</pre>
              </div>
            ))}
            <h3>To reproduce</h3>
            <ol className="small">
              {selected.reproduction.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          </div>
        ) : (
          <p className="muted pad">Select a finding.</p>
        )}
      </div>
    </section>
  );
}
