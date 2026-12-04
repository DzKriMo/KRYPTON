import { useEffect, useState } from "react";
import { api, errorText, type McpSendPolicy, type Overview } from "../lib/api";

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
      {error && <div className="banner error">{error}</div>}
    </section>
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
