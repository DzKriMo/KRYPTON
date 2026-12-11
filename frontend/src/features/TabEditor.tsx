import { useCallback, useEffect, useState } from "react";
import {
  api,
  errorText,
  type Collection,
  type Comparison,
  type ExchangeDetail,
  type ExchangeSummary,
  type RepeaterTab,
} from "../lib/api";
import { restoreLineEndings } from "../lib/text";
import { DiffView } from "./DiffView";
import { InspectorPanel } from "./InspectorPanel";
import { MessageView } from "./MessageView";
import { RoleSelect } from "./RoleSelect";

function sendLabel(s: ExchangeSummary, index: number, total: number): string {
  const time = s.startedAt.slice(11, 19);
  const status = s.status ?? (s.error ? "error" : "no response");
  return `#${total - index}  ${time}  ${status}`;
}

/** Switches a message between its raw text and the Inspector. */
export function ViewToggle({ inspector, onChange }: { inspector: boolean; onChange: (v: boolean) => void }) {
  return (
    <span className="toggle" role="group" aria-label="View">
      <button className={inspector ? "subtle" : ""} onClick={() => onChange(false)}>
        Raw
      </button>
      <button className={inspector ? "" : "subtle"} onClick={() => onChange(true)}>
        Inspector
      </button>
    </span>
  );
}

/** One Repeater tab: the request editor, the response and the send history. */
export function TabEditor({
  tab,
  collections,
  onChange,
}: {
  tab: RepeaterTab;
  collections: Collection[];
  onChange: (tab: RepeaterTab) => void;
}) {
  const [result, setResult] = useState<ExchangeDetail | null>(null);
  const [history, setHistory] = useState<ExchangeSummary[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [comparing, setComparing] = useState(false);
  const [left, setLeft] = useState("");
  const [right, setRight] = useState("");
  const [part, setPart] = useState<"request" | "response">("response");
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [inspectRequest, setInspectRequest] = useState(false);
  const [inspectResponse, setInspectResponse] = useState(false);

  const loadHistory = useCallback(async (show: boolean) => {
    const sends = await api.repeaterHistory(tab.id);
    setHistory(sends);
    if (show && sends.length > 0) setResult(await api.getExchange(sends[0].id, false));
    return sends;
  }, [tab.id]);

  // Switching tabs shows that tab's latest response.
  useEffect(() => {
    setResult(null);
    setComparison(null);
    setComparing(false);
    setError(null);
    loadHistory(true).catch((e) => setError(errorText(e)));
  }, [loadHistory]);

  const set = (patch: Partial<RepeaterTab>) => onChange({ ...tab, ...patch });

  const send = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      setResult(
        await api.sendRequest(tab.target, tab.request, tab.parent, tab.raw, tab.id, tab.useVariables, tab.role),
      );
      setComparing(false);
      await loadHistory(false);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const [raceCount, setRaceCount] = useState(10);
  const [raceSummary, setRaceSummary] = useState<string | null>(null);
  const [raceH2, setRaceH2] = useState(false);

  const race = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.race(tab.target, tab.request, tab.raw, raceCount, tab.role, tab.parent, raceH2);
      const kinds = r.groups
        .map((g) => `${g.count} x ${g.status ?? "no response"} (${g.length ?? 0} bytes)`)
        .join(", ");
      setRaceSummary(`${raceCount} copies released within ${r.spread_ms} ms: ${kinds}.`);
      if (r.groups.length > 0) setResult(await api.getExchange(r.groups[0].example, false));
      setComparing(false);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const startCompare = () => {
    setComparing(true);
    setComparison(null);
    setRight(history[0]?.id ?? "");
    setLeft(history[1]?.id ?? history[0]?.id ?? "");
  };

  const compare = async (reveal = false) => {
    try {
      setComparison(await api.compareExchanges(left, right, part, reveal));
    } catch (e) {
      setError(errorText(e));
    }
  };

  const options = history.map((s, i) => (
    <option key={s.id} value={s.id}>
      {sendLabel(s, i, history.length)}
    </option>
  ));

  return (
    <section className="split">
      <div className="pane">
        <div className="toolbar">
          <input
            className="grow mono"
            value={tab.target}
            onChange={(e) => set({ target: e.target.value })}
            placeholder="https://host:port"
            spellCheck={false}
            aria-label="Target"
          />
          <button onClick={send} disabled={busy} title="Ctrl+Enter">
            {busy ? "Sending" : "Send"}
          </button>
        </div>
        <div className="toolbar">
          <label className="check" title="Send line endings exactly as typed">
            <input type="checkbox" checked={tab.raw} onChange={(e) => set({ raw: e.target.checked })} />
            Raw
          </label>
          <label className="check" title="Replace {{name}} with project variables before sending">
            <input
              type="checkbox"
              checked={tab.useVariables}
              onChange={(e) => set({ useVariables: e.target.checked })}
            />
            Variables
          </label>
          <RoleSelect value={tab.role} onChange={(role) => set({ role })} />
          <input
            className="narrower"
            type="number"
            min={2}
            max={50}
            value={raceCount}
            onChange={(e) => setRaceCount(Number(e.target.value))}
            aria-label="Copies"
          />
          <label className="check" title="One HTTP/2 connection, the final frames of every copy in one packet">
            <input type="checkbox" checked={raceH2} onChange={(e) => setRaceH2(e.target.checked)} />
            HTTP/2
          </label>
          <button
            className="subtle"
            onClick={() => void race()}
            disabled={busy}
            title="Send this many copies so they reach the server at the same moment, for race conditions"
          >
            Race
          </button>
          <span className="grow" />
          <ViewToggle inspector={inspectRequest} onChange={setInspectRequest} />
          <select
            value={tab.collection ?? ""}
            onChange={(e) => set({ collection: e.target.value || null })}
            aria-label="Collection"
            title="Tabs in a collection are kept when closed"
          >
            <option value="">Not in a collection</option>
            {collections.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </select>
        </div>
        {raceSummary && <div className="banner">{raceSummary}</div>}
        {tab.parent && <p className="muted small pad">Edited from exchange {tab.parent}</p>}
        {inspectRequest ? (
          <div className="editor scroll">
            <InspectorPanel text={tab.request} onChange={(request) => set({ request })} />
          </div>
        ) : (
          <textarea
            className="editor mono"
            value={tab.request}
            onChange={(e) =>
              set({
                // Keep the line ending style the request came with, unless
                // the person asked for exactly what they typed.
                request: tab.raw ? e.target.value : restoreLineEndings(tab.request, e.target.value),
              })
            }
            onKeyDown={(e) => {
              if (e.key === "Enter" && e.ctrlKey) {
                e.preventDefault();
                void send();
              }
            }}
            spellCheck={false}
            aria-label="Raw request"
          />
        )}
        <p className="muted small pad">
          The target must be in scope. Unless Raw is ticked, bare line feeds in the head are sent
          as CRLF. With Variables on, defined {"{{name}}"} placeholders are filled in; anything
          else in braces is sent as typed.
        </p>
      </div>
      <div className="pane detail">
        <div className="toolbar">
          {comparing ? (
            <>
              <select value={left} onChange={(e) => setLeft(e.target.value)} aria-label="Left">
                {options}
              </select>
              <select value={right} onChange={(e) => setRight(e.target.value)} aria-label="Right">
                {options}
              </select>
              <select
                value={part}
                onChange={(e) => setPart(e.target.value as "request" | "response")}
                aria-label="Part"
              >
                <option value="response">Responses</option>
                <option value="request">Requests</option>
              </select>
              <button onClick={() => void compare()}>Compare</button>
              {comparison && comparison.redacted_headers > 0 && (
                <button className="subtle" onClick={() => void compare(true)} title="Audited">
                  Reveal
                </button>
              )}
              <span className="grow" />
              <button className="subtle" onClick={() => setComparing(false)}>
                Back
              </button>
            </>
          ) : (
            <>
              <select
                value={result?.summary.id ?? ""}
                onChange={(e) =>
                  api.getExchange(e.target.value, false).then(setResult, (err) => setError(errorText(err)))
                }
                aria-label="Send history"
                disabled={history.length === 0}
              >
                {history.length === 0 && <option value="">No sends yet</option>}
                {options}
              </select>
              {result && (
                <span className="mono small">
                  {result.summary.status ?? "no response"} in {result.summary.durationMs ?? "?"} ms
                </span>
              )}
              <span className="grow" />
              {result?.response && <ViewToggle inspector={inspectResponse} onChange={setInspectResponse} />}
              <button
                className="subtle"
                onClick={startCompare}
                disabled={history.length < 2}
                title="Compare two sends of this tab"
              >
                Compare
              </button>
            </>
          )}
        </div>
        {error && <div className="banner error">{error}</div>}
        {comparing ? (
          comparison ? (
            <DiffView comparison={comparison} />
          ) : (
            <p className="muted pad">Pick two sends and compare them.</p>
          )
        ) : result ? (
          <>
            {result.summary.error && <div className="banner error">{result.summary.error}</div>}
            {inspectResponse && result.response ? (
              <InspectorPanel text={result.response.text} />
            ) : (
              <MessageView title="Response" message={result.response} />
            )}
          </>
        ) : (
          !error && <p className="muted pad">Send the request to see the response.</p>
        )}
      </div>
    </section>
  );
}
