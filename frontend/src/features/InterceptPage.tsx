import { useCallback, useEffect, useState } from "react";
import { api, errorText, type HeldRequest, type HoldRules, type InterceptState } from "../lib/api";
import { InspectorPanel } from "./InspectorPanel";
import { ViewToggle } from "./TabEditor";
import { restoreLineEndings, toLf } from "../lib/text";

const POLL_MS = 500;

export function InterceptPage() {
  const [state, setState] = useState<InterceptState | null>(null);
  const [rules, setRules] = useState<HoldRules | null>(null);
  const [methodsText, setMethodsText] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [draft, setDraft] = useState("");
  const [fixLength, setFixLength] = useState(true);
  const [inspect, setInspect] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const apply = useCallback((next: InterceptState) => {
    setState(next);
    setRules((current) => current ?? next.rules);
    setMethodsText((current) => current || next.rules.methods.join(", "));
  }, []);

  useEffect(() => {
    let active = true;
    const poll = () =>
      api.interceptState().then(
        (next) => active && apply(next),
        (e) => active && setError(errorText(e)),
      );
    void poll();
    const timer = window.setInterval(poll, POLL_MS);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [apply]);

  const held = state?.held ?? [];
  const selected: HeldRequest | undefined =
    held.find((h) => h.id === selectedId) ?? held[0];

  // Load a request into the editor when it becomes the selected one, and
  // never overwrite what the person is typing.
  useEffect(() => {
    if (selected && selected.id !== selectedId) {
      setSelectedId(selected.id);
      setDraft(selected.text);
    }
    if (!selected && selectedId !== null) {
      setSelectedId(null);
      setDraft("");
    }
  }, [selected, selectedId]);

  const act = async (action: () => Promise<InterceptState>) => {
    setError(null);
    try {
      apply(await action());
    } catch (e) {
      setError(errorText(e));
    }
  };

  const forward = (unchanged: boolean) => {
    if (!selected) return;
    const untouched = toLf(draft) === toLf(selected.text);
    const edited = unchanged || untouched ? null : restoreLineEndings(selected.text, draft);
    void act(() => api.forwardHeld(selected.id, edited, fixLength));
  };

  const saveRules = () => {
    if (!rules) return;
    const methods = methodsText
      .split(",")
      .map((m) => m.trim().toUpperCase())
      .filter(Boolean);
    void act(() => api.setHoldRules({ ...rules, methods }));
  };

  const enabled = state?.enabled ?? false;

  return (
    <section className="split">
      <div className="pane queue">
        <div className="toolbar">
          <button
            className={enabled ? "toggle on" : "toggle"}
            onClick={() => void act(() => api.setInterceptEnabled(!enabled))}
            aria-pressed={enabled}
          >
            {enabled ? "Intercept is on" : "Intercept is off"}
          </button>
          <span className="muted small">{held.length} held</span>
        </div>
        {rules && (
          <div className="rules-form">
            <label className="check">
              <input
                type="checkbox"
                checked={rules.inScopeOnly}
                onChange={(e) => setRules({ ...rules, inScopeOnly: e.target.checked })}
              />
              Only in-scope requests
            </label>
            <label className="check" title="Hold each response to a held-worthy request too">
              <input
                type="checkbox"
                checked={rules.responses}
                onChange={(e) => setRules({ ...rules, responses: e.target.checked })}
              />
              Responses too
            </label>
            <label className="check" title="Hold text and binary messages on WebSocket connections whose handshake URL matches">
              <input
                type="checkbox"
                checked={rules.websockets}
                onChange={(e) => setRules({ ...rules, websockets: e.target.checked })}
              />
              WebSocket messages
            </label>
            <input
              placeholder="URL contains"
              value={rules.urlContains ?? ""}
              onChange={(e) => setRules({ ...rules, urlContains: e.target.value || null })}
            />
            <input
              placeholder="Methods, for example POST, PUT"
              value={methodsText}
              onChange={(e) => setMethodsText(e.target.value)}
            />
            <button className="subtle" onClick={saveRules}>
              Apply rules
            </button>
          </div>
        )}
        <ul className="held-list">
          {held.map((h) => (
            <li
              key={h.id}
              className={h.id === selected?.id ? "selected" : undefined}
              onClick={() => {
                setSelectedId(h.id);
                setDraft(h.text);
              }}
            >
              {h.kind === "response" && <span className="tag include">response</span>}
              {h.kind === "ws_to_server" && <span className="tag include">WS to server</span>}
              {h.kind === "ws_to_client" && <span className="tag include">WS to client</span>}{" "}
              <span className="mono">{h.method}</span>{" "}
              <span className="mono url-text">{h.url}</span>
            </li>
          ))}
        </ul>
        {held.length === 0 && (
          <p className="muted pad">
            {enabled
              ? "Waiting for requests that match the rules."
              : "Turn intercept on to hold matching requests before they are sent."}
          </p>
        )}
        <p className="muted small pad">
          A held request with no decision is dropped after 5 minutes, so nothing is sent
          without you choosing. Turning intercept off forwards held requests unchanged.
        </p>
      </div>

      <div className="pane detail">
        {error && <div className="banner error">{error}</div>}
        {selected ? (
          <>
            <div className="toolbar">
              <span className="mono ellipsis grow" title={selected.url}>
                {selected.kind === "response" ? "Response to " : ""}
                {selected.kind === "ws_to_server" ? "WebSocket message to " : ""}
                {selected.kind === "ws_to_client" ? "WebSocket message from " : ""}
                {selected.method} {selected.url}
              </span>
              {!selected.binary && !selected.kind.startsWith("ws_") && (
                <ViewToggle inspector={inspect} onChange={setInspect} />
              )}
              <label
                className="check"
                title="Set Content-Length to the edited body's length"
                hidden={selected.kind.startsWith("ws_")}
              >
                <input
                  type="checkbox"
                  checked={fixLength}
                  onChange={(e) => setFixLength(e.target.checked)}
                />
                Update Content-Length
              </label>
              <button onClick={() => forward(false)} title="Ctrl+Enter" disabled={selected.binary}>
                Forward
              </button>
              <button className="subtle" onClick={() => forward(true)}>
                Forward unchanged
              </button>
              <button
                className="subtle danger"
                onClick={() => void act(() => api.dropHeld(selected.id))}
              >
                Drop
              </button>
            </div>
            {selected.binary && (
              <p className="muted small pad">
                This request contains binary data, so it can be forwarded unchanged or dropped
                but not edited here.
              </p>
            )}
            {inspect && !selected.binary && !selected.kind.startsWith("ws_") ? (
              <div className="editor scroll">
                <InspectorPanel text={draft} onChange={setDraft} />
              </div>
            ) : (
              <textarea
                className="editor mono"
                value={draft}
                readOnly={selected.binary}
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && e.ctrlKey) {
                    e.preventDefault();
                    forward(false);
                  }
                }}
                spellCheck={false}
                aria-label="Held request"
              />
            )}
          </>
        ) : (
          <p className="muted pad">Nothing is held.</p>
        )}
      </div>
    </section>
  );
}
