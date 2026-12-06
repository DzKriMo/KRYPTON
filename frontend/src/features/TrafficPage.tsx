import { useCallback, useEffect, useState } from "react";
import {
  api,
  errorText,
  targetOf,
  type ExchangeDetail,
  type ExchangeSummary,
  type TrafficFilter,
} from "../lib/api";
import { MessageView } from "./MessageView";
import { WebSocketMessages } from "./WebSocketMessages";
import { InspectorPanel } from "./InspectorPanel";
import { ViewToggle } from "./TabEditor";
import type { RepeaterSeed } from "./RepeaterPage";
import type { IntruderSeed } from "./IntruderPage";

const PAGE_SIZE = 200;

export function TrafficPage({
  onSendToRepeater,
  onSendToIntruder,
  focus = null,
}: {
  onSendToRepeater: (s: RepeaterSeed) => void;
  onSendToIntruder: (s: IntruderSeed) => void;
  /** An exchange to open, such as one a finding points at. */
  focus?: string | null;
}) {
  const [filter, setFilter] = useState<TrafficFilter>({});
  const [rows, setRows] = useState<ExchangeSummary[]>([]);
  const [live, setLive] = useState(true);
  const [selected, setSelected] = useState<ExchangeDetail | null>(null);
  const [revealed, setRevealed] = useState(false);
  const [inspect, setInspect] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api.listTraffic({ ...filter, limit: PAGE_SIZE }).then(
      (r) => {
        setRows(r);
        setError(null);
      },
      (e) => setError(errorText(e)),
    );
  }, [filter]);

  useEffect(() => {
    load();
    if (!live) return;
    const timer = window.setInterval(load, 2000);
    return () => window.clearInterval(timer);
  }, [load, live]);

  const select = async (id: string, reveal = false) => {
    try {
      setSelected(await api.getExchange(id, reveal));
      setRevealed(reveal);
    } catch (e) {
      setError(errorText(e));
    }
  };

  useEffect(() => {
    if (focus) void select(focus);
    // Only when asked to open another exchange.
  }, [focus]);

  const replay = async () => {
    if (!selected) return;
    try {
      const result = await api.replay(selected.summary.id);
      setSelected(result);
      setRevealed(false);
      load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const editInRepeater = async () => {
    if (!selected) return;
    try {
      // The editor needs the real request, credentials included. Loading it
      // unredacted is recorded in the audit log.
      const full = await api.getExchange(selected.summary.id, true);
      onSendToRepeater({
        target: targetOf(full.summary),
        request: full.request?.text ?? "",
        parent: full.summary.id,
      });
    } catch (e) {
      setError(errorText(e));
    }
  };

  const sendToIntruder = async () => {
    if (!selected) return;
    try {
      // Like Repeater, Intruder needs the real request. Audited.
      const full = await api.getExchange(selected.summary.id, true);
      onSendToIntruder({ target: targetOf(full.summary), request: full.request?.text ?? "" });
    } catch (e) {
      setError(errorText(e));
    }
  };

  const set = (patch: Partial<TrafficFilter>) => setFilter((f) => ({ ...f, ...patch }));

  return (
    <section className="split">
      <div className="pane">
        <div className="toolbar">
          <input
            placeholder="URL contains"
            value={filter.search ?? ""}
            onChange={(e) => set({ search: e.target.value })}
          />
          <input
            placeholder="Host"
            value={filter.host ?? ""}
            onChange={(e) => set({ host: e.target.value })}
            className="narrow"
          />
          <input
            placeholder="Method"
            value={filter.method ?? ""}
            onChange={(e) => set({ method: e.target.value })}
            className="narrower"
          />
          <input
            placeholder="Status"
            value={filter.status ?? ""}
            onChange={(e) => {
              const n = Number(e.target.value);
              set({ status: e.target.value && Number.isInteger(n) ? n : undefined });
            }}
            className="narrower"
          />
          <label className="check">
            <input
              type="checkbox"
              checked={filter.inScopeOnly ?? false}
              onChange={(e) => set({ inScopeOnly: e.target.checked })}
            />
            In scope
          </label>
          <label className="check">
            <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
            Live
          </label>
        </div>
        {error && <div className="banner error">{error}</div>}
        <div className="table-wrap">
          <table className="traffic">
            <thead>
              <tr>
                <th>Time</th>
                <th>Source</th>
                <th>Method</th>
                <th>Status</th>
                <th>Scope</th>
                <th>URL</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr
                  key={r.id}
                  className={selected?.summary.id === r.id ? "selected" : undefined}
                  onClick={() => void select(r.id)}
                >
                  <td className="mono">{r.startedAt.slice(11, 19)}</td>
                  <td>{r.source}</td>
                  <td className="mono">{r.method}</td>
                  <td className="mono">{r.status ?? (r.error ? "err" : "")}</td>
                  <td>{r.inScope ? "in" : <span className="muted">out</span>}</td>
                  <td className="mono url" title={r.error ?? r.url}>
                    {r.url}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && <p className="muted pad">No matching traffic.</p>}
        </div>
      </div>

      <div className="pane detail">
        {selected ? (
          <>
            <div className="toolbar">
              <span className="mono ellipsis" title={selected.summary.url}>
                {selected.summary.method} {selected.summary.url}
              </span>
              <span className="grow" />
              <ViewToggle inspector={inspect} onChange={setInspect} />
              <button onClick={replay} title="Send the stored request again, unchanged">
                Replay
              </button>
              <button onClick={editInRepeater} title="Loads the request with credentials; audited">
                Edit in Repeater
              </button>
              <button onClick={sendToIntruder} title="Loads the request with credentials; audited">
                Send to Intruder
              </button>
              {!revealed && (
                <button
                  className="subtle"
                  onClick={() => void select(selected.summary.id, true)}
                  title="Show redacted headers; audited"
                >
                  Reveal
                </button>
              )}
            </div>
            {selected.summary.error && (
              <div className="banner error">{selected.summary.error}</div>
            )}
            {selected.summary.protocol === "HTTP/2" && (
              <p className="muted small pad">
                HTTP/2: messages are shown in a normalized text form, not as the bytes on
                the wire. Replay sends the request as HTTP/1.1.
              </p>
            )}
            {selected.summary.parent && (
              <p className="muted small pad">Derived from {selected.summary.parent}</p>
            )}
            {inspect ? (
              <>
                <div className="message-head">Request</div>
                {selected.request && <InspectorPanel text={selected.request.text} />}
                <div className="message-head">Response</div>
                {selected.response ? (
                  <InspectorPanel text={selected.response.text} />
                ) : (
                  <p className="muted pad">Nothing recorded.</p>
                )}
              </>
            ) : (
              <MessageView
                title={selected.originalRequest ? "Request (as sent, changed)" : "Request"}
                message={selected.request}
              />
            )}
            {!inspect && selected.originalRequest && (
              <MessageView
                title="Original request (as the client sent it)"
                message={selected.originalRequest}
              />
            )}
            {selected.rewrites.length > 0 && (
              <div className="pad small">
                {selected.rewrites.map((r) => (
                  <p key={r} className="warn-text">
                    Match and replace: {r}
                  </p>
                ))}
              </div>
            )}
            {!inspect && (
              <MessageView
                title={selected.originalResponse ? "Response (as the client got it)" : "Response"}
                message={selected.response}
              />
            )}
            {!inspect && selected.originalResponse && (
              <MessageView title="Original response (as the server sent it)" message={selected.originalResponse} />
            )}
            {selected.summary.status === 101 && (
              <WebSocketMessages exchangeId={selected.summary.id} />
            )}
          </>
        ) : (
          <p className="muted pad">Select an exchange to see it.</p>
        )}
      </div>
    </section>
  );
}
