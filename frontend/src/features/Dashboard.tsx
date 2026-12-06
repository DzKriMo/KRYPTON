import { useEffect, useState } from "react";
import {
  api,
  errorText,
  type McpSendPolicy,
  type Overview,
  type PluginInfo,
  type PluginManifest,
  type UpdateInfo,
} from "../lib/api";

export function Dashboard({
  overview,
  onRefresh,
}: {
  overview: Overview;
  onRefresh: (o: Overview) => void;
}) {
  const [policy, setPolicy] = useState<McpSendPolicy | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.overview().then(onRefresh, (e) => setError(errorText(e)));
    api.mcpSendPolicy().then(setPolicy, (e) => setError(errorText(e)));
  }, [onRefresh]);

  const toggleMcpSend = async () => {
    const next: McpSendPolicy = policy === "in_scope" ? "off" : "in_scope";
    try {
      setPolicy(await api.setMcpSendPolicy(next));
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <section>
      <h2>{overview.project.name}</h2>
      <p className="muted mono">{overview.path}</p>
      <div className="tiles">
        <Tile label="Exchanges" value={overview.exchanges} />
        <Tile label="In scope" value={overview.in_scope_exchanges} />
        <Tile label="Scope rules" value={overview.scope_rules} />
        <Tile label="Policy version" value={overview.scope_version} />
      </div>

      <h3>MCP clients</h3>
      <div className="card">
        <p>
          AI clients connected over MCP can always read this project. Sending requests is a
          separate permission:{" "}
          <strong>{policy === "in_scope" ? "allowed for in-scope targets" : "off"}</strong>.
        </p>
        <p className="muted small">
          When allowed, every send is scope-checked, limited to 100 per MCP session and
          written to the audit log.
        </p>
        <button onClick={toggleMcpSend} disabled={policy === null}>
          {policy === "in_scope" ? "Turn MCP sending off" : "Allow MCP sending"}
        </button>
      </div>
      <Plugins />
      <History />
      <ExportProject />
      <Updates />
      {error && <div className="banner error">{error}</div>}
    </section>
  );
}

const PERMISSIONS: Record<string, string> = {
  "request-head": "request line and headers",
  "request-body": "request bodies",
  "response-head": "status line and response headers",
  "response-body": "response bodies",
  credentials: "cookies, tokens and other credentials, unredacted",
};

/** WebAssembly plugins that add passive checks. */
function Plugins() {
  const [list, setList] = useState<PluginInfo[]>([]);
  const [dir, setDir] = useState("");
  const [candidate, setCandidate] = useState<PluginManifest | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const load = () => api.plugins().then(setList, (e) => setMessage(errorText(e)));
  useEffect(() => {
    void load();
  }, []);

  const run = async (action: () => Promise<unknown>, done?: string) => {
    try {
      await action();
      setMessage(done ?? null);
      void load();
    } catch (e) {
      setMessage(errorText(e));
    }
  };

  const check = () =>
    api.inspectPlugin(dir).then(
      (m) => {
        setCandidate(m);
        setMessage(null);
      },
      (e) => setMessage(errorText(e)),
    );

  return (
    <>
      <h3>Plugins</h3>
      <div className="card">
        {list.length === 0 && <p className="muted small">No plugins installed.</p>}
        {list.map((p) => (
          <div key={p.manifest.id} className="row wrap">
            <strong>{p.manifest.name}</strong>
            <span className="muted small">
              {p.manifest.version}, sees {p.manifest.permissions.join(", ") || "nothing"}
            </span>
            <span className="grow" />
            <button className="subtle" onClick={() => void run(() => api.setPluginEnabled(p.manifest.id, !p.enabled))}>
              {p.enabled ? "Turn off" : "Turn on"}
            </button>
            <button className="subtle danger" onClick={() => void run(() => api.removePlugin(p.manifest.id))}>
              Remove
            </button>
          </div>
        ))}
        <div className="row wrap">
          <input className="grow" placeholder="Plugin folder, with plugin.toml and plugin.wasm" value={dir} onChange={(e) => setDir(e.target.value)} />
          <button className="subtle" disabled={dir.trim() === ""} onClick={() => void check()}>
            Check
          </button>
        </div>
        {candidate && (
          <div className="pad">
            <p>
              <strong>{candidate.name}</strong> {candidate.version} by {candidate.author}: {candidate.description}
            </p>
            <p className="small">It asks to see:</p>
            <ul className="small">
              {candidate.permissions.length === 0 && <li>nothing but the URL, method and status</li>}
              {candidate.permissions.map((p) => (
                <li key={p}>{PERMISSIONS[p] ?? p}</li>
              ))}
            </ul>
            <button
              onClick={() =>
                void run(async () => {
                  await api.installPlugin(dir, candidate.permissions);
                  setCandidate(null);
                }, "Installed. It runs on in-scope traffic as it is captured.")
              }
            >
              Grant and install
            </button>
          </div>
        )}
        {message && <p className="small">{message}</p>}
      </div>
    </>
  );
}

function numberOrNull(text: string): number | null {
  const n = Number(text);
  return text.trim() === "" || !Number.isFinite(n) ? null : Math.floor(n);
}

/** How long traffic is kept. A running proxy applies the policy hourly. */
function History() {
  const [age, setAge] = useState("");
  const [outside, setOutside] = useState("");
  const [count, setCount] = useState("");
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    api.retentionPolicy().then(
      (p) => {
        setAge(p?.max_age_days?.toString() ?? "");
        setOutside(p?.out_of_scope_days?.toString() ?? "");
        setCount(p?.max_exchanges?.toString() ?? "");
      },
      (e) => setMessage(errorText(e)),
    );
  }, []);

  const save = async () => {
    const policy = {
      max_age_days: numberOrNull(age),
      out_of_scope_days: numberOrNull(outside),
      max_exchanges: numberOrNull(count),
    };
    const empty = policy.max_age_days === null && policy.out_of_scope_days === null && policy.max_exchanges === null;
    try {
      await api.setRetentionPolicy(empty ? null : policy);
      if (empty) {
        setMessage("History is kept until you remove it.");
      } else {
        const s = await api.pruneHistory(true);
        setMessage(
          `Saved. Applying it now would remove ${s.exchanges} exchanges and ${s.stray_files} stray files; ${s.kept} are kept as evidence or in Repeater.`,
        );
      }
    } catch (e) {
      setMessage(errorText(e));
    }
  };

  const prune = async () => {
    try {
      const s = await api.pruneHistory(false);
      setMessage(`Removed ${s.exchanges} exchanges and ${s.stray_files} stray files; ${s.kept} kept as evidence or in Repeater.`);
    } catch (e) {
      setMessage(errorText(e));
    }
  };

  return (
    <>
      <h3>History</h3>
      <div className="card">
        <p className="muted small">
          Leave a field empty for no limit. While the proxy runs, the policy is applied every hour. Evidence of
          findings and hypotheses, and Repeater sends, are always kept.
        </p>
        <div className="row wrap">
          <label className="small">
            Older than (days)
            <input className="narrower" type="number" min={1} value={age} onChange={(e) => setAge(e.target.value)} />
          </label>
          <label className="small">
            Out of scope, older than (days)
            <input className="narrower" type="number" min={1} value={outside} onChange={(e) => setOutside(e.target.value)} />
          </label>
          <label className="small">
            Keep at most
            <input className="narrow" type="number" min={100} value={count} onChange={(e) => setCount(e.target.value)} />
          </label>
          <button onClick={() => void save()}>Save</button>
          <button className="subtle" onClick={() => void prune()}>
            Remove now
          </button>
        </div>
        {message && <p className="small">{message}</p>}
      </div>
    </>
  );
}

/** Writes the project to a new folder, redacted, or merges a teammate's. */
function ExportProject() {
  const [dir, setDir] = useState("");
  const [mergeDir, setMergeDir] = useState("");
  const [withScope, setWithScope] = useState(false);

  const merge = async () => {
    try {
      const s = await api.mergeProject(mergeDir, withScope);
      const parts = [
        `Merged ${s.from} (exported by ${s.exported_by}): ${s.exchanges_added} exchanges, ${s.findings_added} new findings, ${s.findings_updated} took their decision, ${s.hypotheses_added} hypotheses.`,
      ];
      if (s.conflicts.length > 0) parts.push(`Conflicts, yours kept: ${s.conflicts.join("; ")}.`);
      if (s.scope_added.length > 0) parts.push(`Scope rules added: ${s.scope_added.join("; ")}.`);
      if (s.scope_not_added.length > 0) parts.push(`Their scope rules not added: ${s.scope_not_added.join("; ")}.`);
      setMessage(parts.join(" "));
    } catch (e) {
      setMessage(errorText(e));
    }
  };
  const [inScopeOnly, setInScopeOnly] = useState(true);
  const [message, setMessage] = useState<string | null>(null);

  const run = async () => {
    try {
      const m = await api.exportProject(dir, inScopeOnly, [], false);
      setMessage(
        `Exported ${m.exchanges} exchanges, ${m.findings} findings and ${m.hypotheses} hypotheses, redacted. ${m.not_exported}`,
      );
    } catch (e) {
      setMessage(errorText(e));
    }
  };

  return (
    <>
      <h3>Export</h3>
      <div className="card">
        <p className="muted small">
          Scope, traffic, findings and hypotheses as JSON files in a new folder, with credentials and secrets
          redacted. Import with <span className="mono">krypton project import</span>.
        </p>
        <div className="row wrap">
          <input className="grow" placeholder="New folder, such as D:\exports\shop" value={dir} onChange={(e) => setDir(e.target.value)} />
          <label className="check">
            <input type="checkbox" checked={inScopeOnly} onChange={(e) => setInScopeOnly(e.target.checked)} />
            In-scope traffic only
          </label>
          <button onClick={() => void run()} disabled={dir.trim() === ""}>
            Export
          </button>
        </div>
        <p className="muted small">
          To bring in a teammate's work, give the folder of their export. Their traffic, findings and hypotheses join
          yours; where you both decided a finding differently, yours stays.
        </p>
        <div className="row wrap">
          <input className="grow" placeholder="Their export folder" value={mergeDir} onChange={(e) => setMergeDir(e.target.value)} />
          <label className="check" title="Their scope rules that this project lacks widen what it may send to">
            <input type="checkbox" checked={withScope} onChange={(e) => setWithScope(e.target.checked)} />
            Add their scope
          </label>
          <button className="subtle" onClick={() => void merge()} disabled={mergeDir.trim() === ""}>
            Merge
          </button>
        </div>
        {message && <p className="small">{message}</p>}
      </div>
    </>
  );
}

/** Checks GitHub releases for a newer, signed version when asked. */
function Updates() {
  const [update, setUpdate] = useState<UpdateInfo | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setMessage(null);
    try {
      await action();
    } catch (e) {
      setMessage(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <h3>Updates</h3>
      <div className="card">
        {update === null && <p>This is the latest version.</p>}
        {update && (
          <p>
            Version {update.version} is available (this is {update.currentVersion}). It is
            checked against KRYPTON's release key before it is installed.
          </p>
        )}
        {message && <p className="muted small">{message}</p>}
        <div className="row">
          <button
            className="subtle"
            disabled={busy}
            onClick={() => void run(async () => setUpdate(await api.checkForUpdate()))}
          >
            Check for updates
          </button>
          {update && (
            <button disabled={busy} onClick={() => void run(api.installUpdate)}>
              Install and restart
            </button>
          )}
        </div>
      </div>
    </>
  );
}

function Tile({ label, value }: { label: string; value: number }) {
  return (
    <div className="tile">
      <div className="tile-value">{value}</div>
      <div className="tile-label">{label}</div>
    </div>
  );
}
