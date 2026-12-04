import { useEffect, useState } from "react";
import { api, errorText, type ExchangeDetail } from "../lib/api";
import { restoreLineEndings } from "../lib/text";
import { MessageView } from "./MessageView";

export interface RepeaterSeed {
  target: string;
  request: string;
  parent: string | null;
}

const EXAMPLE = "GET / HTTP/1.1\nHost: example.com\nUser-Agent: KRYPTON\n\n";

export function RepeaterPage({ seed }: { seed: RepeaterSeed | null }) {
  const [target, setTarget] = useState(seed?.target ?? "https://example.com");
  const [request, setRequest] = useState(seed?.request ?? EXAMPLE);
  const [parent, setParent] = useState<string | null>(seed?.parent ?? null);
  const [raw, setRaw] = useState(false);
  const [result, setResult] = useState<ExchangeDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // A new seed from the traffic view replaces the editor contents.
  useEffect(() => {
    if (!seed) return;
    setTarget(seed.target);
    setRequest(seed.request);
    setParent(seed.parent);
    setResult(null);
  }, [seed]);

  const send = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      // Keep the line endings of a request loaded from history; text areas
      // would otherwise turn its CRLFs into LFs.
      const text = raw ? request : restoreLineEndings(seed?.request ?? request, request);
      setResult(await api.sendRequest(target, text, parent, raw));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="split">
      <div className="pane">
        <div className="toolbar">
          <input
            className="grow mono"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="https://host:port"
            spellCheck={false}
            aria-label="Target"
          />
          <label className="check" title="Send line endings exactly as typed">
            <input type="checkbox" checked={raw} onChange={(e) => setRaw(e.target.checked)} />
            Raw
          </label>
          <button onClick={send} disabled={busy} title="Ctrl+Enter">
            {busy ? "Sending" : "Send"}
          </button>
        </div>
        {parent && <p className="muted small pad">Edited from exchange {parent}</p>}
        <textarea
          className="editor mono"
          value={request}
          onChange={(e) => setRequest(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && e.ctrlKey) {
              e.preventDefault();
              void send();
            }
          }}
          spellCheck={false}
          aria-label="Raw request"
        />
        <p className="muted small pad">
          The target must be in scope. Unless Raw is ticked, bare line feeds in the head are
          sent as CRLF.
        </p>
      </div>
      <div className="pane detail">
        {error && <div className="banner error">{error}</div>}
        {result ? (
          <>
            <div className="toolbar">
              <span className="mono">
                {result.summary.status ?? "no response"} in {result.summary.durationMs ?? "?"} ms
              </span>
            </div>
            {result.summary.error && <div className="banner error">{result.summary.error}</div>}
            <MessageView title="Response" message={result.response} />
          </>
        ) : (
          !error && <p className="muted pad">Send a request to see the response.</p>
        )}
      </div>
    </section>
  );
}
