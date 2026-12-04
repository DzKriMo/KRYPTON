import { useCallback, useEffect, useState } from "react";
import { api, errorText, type WebSocketView, type WsMessage } from "../lib/api";

const PAGE_SIZE = 500;

function describe(m: WsMessage): string {
  const notes = [m.kind, `${m.size} bytes`];
  if (m.injected) notes.push("sent from KRYPTON");
  if (m.compressed) notes.push("compressed");
  if (m.storedTruncated) notes.push("only the first part was stored");
  if (m.displayTruncated) notes.push("cut for display");
  if (m.binary && m.kind !== "binary") notes.push("contains binary data");
  return notes.join(", ");
}

/**
 * Messages of one WebSocket connection, oldest first, and a box for
 * sending a message to the server while the connection is open. Payloads
 * are shown as plain text, never rendered.
 */
export function WebSocketMessages({ exchangeId }: { exchangeId: string }) {
  const [view, setView] = useState<WebSocketView | null>(null);
  const [draft, setDraft] = useState("");
  const [binary, setBinary] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api.websocketMessages(exchangeId, PAGE_SIZE, 0).then(
      (v) => {
        setView(v);
        setError(null);
      },
      (e) => setError(errorText(e)),
    );
  }, [exchangeId]);

  useEffect(() => {
    setView(null);
    load();
  }, [load]);

  const live = view?.live ?? false;
  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(load, 1000);
    return () => window.clearInterval(timer);
  }, [load, live]);

  const send = async () => {
    try {
      await api.sendWebsocketMessage(exchangeId, draft, binary);
      setDraft("");
      load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <div className="message">
      <div className="message-head">
        WebSocket messages{" "}
        <span className="muted">
          ({view ? `${view.total} recorded, ${live ? "connection open" : "connection closed"}` : "loading"})
        </span>
      </div>
      {error && <div className="banner error">{error}</div>}
      {view && view.total > view.messages.length && (
        <p className="muted small pad">
          Showing the first {view.messages.length}. The CLI and MCP server can page through the rest.
        </p>
      )}
      <ol className="ws-messages">
        {view?.messages.map((m) => (
          <li key={m.seq} className={m.direction === "client_to_server" ? "outgoing" : "incoming"}>
            <div className="ws-meta muted small">
              <span className="mono">{m.at.slice(11, 23)}</span>
              <span>{m.direction === "client_to_server" ? "client to server" : "server to client"}</span>
              <span>{describe(m)}</span>
            </div>
            {m.text && <pre className="raw">{m.text}</pre>}
          </li>
        ))}
      </ol>
      {view && view.messages.length === 0 && <p className="muted pad">No messages yet.</p>}
      {live && (
        <div className="ws-send">
          <textarea
            className="mono"
            rows={3}
            placeholder="Message to send to the server"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
          />
          <div className="toolbar">
            <label className="check">
              <input type="checkbox" checked={binary} onChange={(e) => setBinary(e.target.checked)} />
              Binary frame
            </label>
            <span className="grow" />
            <button onClick={send} title="Sent as if from the client; scope checked and audited">
              Send
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
