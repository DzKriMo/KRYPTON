import { useEffect, useState } from "react";
import { api, errorText, type McpSendPolicy, type Overview, type UpdateInfo } from "../lib/api";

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
      <ExportProject />
      <Updates />
      {error && <div className="banner error">{error}</div>}
    </section>
  );
}

/** Writes the project to a new folder, redacted. */
function ExportProject() {
  const [dir, setDir] = useState("");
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
