import { useEffect, useState } from "react";
import { api, errorText, type AuditEntry } from "../lib/api";

export function AuditPage() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [error, setError] = useState<string | null>(null);

  const refresh = () => api.auditLog(500).then(setEntries, (e) => setError(errorText(e)));
  useEffect(() => {
    void refresh();
  }, []);

  return (
    <section>
      <div className="toolbar">
        <h2 className="grow">Audit log</h2>
        <button onClick={() => void refresh()}>Refresh</button>
      </div>
      <p className="muted">
        Everything that changed the project or touched the network, by who asked for it.
        Entries cannot be edited or deleted.
      </p>
      {error && <div className="banner error">{error}</div>}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Outcome</th>
              <th>Target and detail</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e, i) => (
              <tr key={`${e.at}-${i}`}>
                <td className="mono">{e.at.replace("T", " ").slice(0, 19)}</td>
                <td>{e.actor}</td>
                <td className="mono">{e.action}</td>
                <td className={`outcome ${e.outcome}`}>{e.outcome}</td>
                <td className="mono small">
                  {e.target}
                  {e.detail && <div className="muted">{e.detail}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
