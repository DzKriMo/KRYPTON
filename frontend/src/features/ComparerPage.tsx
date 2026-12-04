import { useState } from "react";
import { api, errorText, type CompareMode, type CompareOptions, type Comparison } from "../lib/api";
import { DiffView } from "./DiffView";

const CHANGE_LABELS = {
  added: "added",
  removed: "removed",
  type_changed: "type changed",
  value_changed: "value changed",
} as const;

function lines(text: string): string[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
}

/** One side: a text area, and a way to fill it from a stored exchange. */
function Side({
  label,
  text,
  onChange,
  onError,
}: {
  label: string;
  text: string;
  onChange: (text: string) => void;
  onError: (message: string) => void;
}) {
  const [id, setId] = useState("");
  const [part, setPart] = useState<"request" | "response">("response");
  const load = async () => {
    try {
      const detail = await api.getExchange(id.trim(), false);
      const message = part === "request" ? detail.request : detail.response;
      if (!message) throw new Error(`That exchange has no ${part}.`);
      onChange(message.text);
    } catch (e) {
      onError(errorText(e));
    }
  };
  return (
    <div className="pane">
      <div className="toolbar">
        <strong>{label}</strong>
        <input
          className="mono grow"
          placeholder="Exchange id (credential headers redacted)"
          value={id}
          onChange={(e) => setId(e.target.value)}
        />
        <select value={part} onChange={(e) => setPart(e.target.value as "request" | "response")}>
          <option value="response">Response</option>
          <option value="request">Request</option>
        </select>
        <button className="subtle" onClick={() => void load()} disabled={!id.trim()}>
          Load
        </button>
      </div>
      <textarea
        className="mono tool-input"
        value={text}
        onChange={(e) => onChange(e.target.value)}
        spellCheck={false}
        aria-label={`${label} text`}
      />
    </div>
  );
}

/** Compares two pieces of text as lines, as a hex dump or as JSON. */
export function ComparerPage() {
  const [left, setLeft] = useState("");
  const [right, setRight] = useState("");
  const [mode, setMode] = useState<CompareMode>("text");
  const [ignoreCase, setIgnoreCase] = useState(false);
  const [ignoreWhitespace, setIgnoreWhitespace] = useState(false);
  const [patterns, setPatterns] = useState("");
  const [ignoreValues, setIgnoreValues] = useState(false);
  const [paths, setPaths] = useState("");
  const [result, setResult] = useState<Comparison | null>(null);
  const [error, setError] = useState<string | null>(null);

  const compare = async () => {
    const options: CompareOptions = {
      mode,
      ignore_case: ignoreCase,
      ignore_whitespace: ignoreWhitespace,
      ignore_patterns: lines(patterns),
      json: { ignore_values: ignoreValues, ignore_paths: lines(paths) },
    };
    try {
      setResult(await api.compareTexts(left, right, options));
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <section className="tool-page">
      <div className="comparer-sides">
        <Side label="Left" text={left} onChange={setLeft} onError={setError} />
        <Side label="Right" text={right} onChange={setRight} onError={setError} />
      </div>
      <div className="pane comparer-options">
        <div className="toolbar">
          <select value={mode} onChange={(e) => setMode(e.target.value as CompareMode)} aria-label="Mode">
            <option value="text">Text lines</option>
            <option value="bytes">Bytes (hex)</option>
            <option value="json">JSON structure</option>
          </select>
          {mode === "text" && (
            <>
              <label className="check">
                <input type="checkbox" checked={ignoreCase} onChange={(e) => setIgnoreCase(e.target.checked)} />
                Ignore case
              </label>
              <label className="check">
                <input
                  type="checkbox"
                  checked={ignoreWhitespace}
                  onChange={(e) => setIgnoreWhitespace(e.target.checked)}
                />
                Ignore whitespace
              </label>
            </>
          )}
          {mode === "json" && (
            <label className="check">
              <input type="checkbox" checked={ignoreValues} onChange={(e) => setIgnoreValues(e.target.checked)} />
              Compare shape only
            </label>
          )}
          <span className="grow" />
          <button onClick={() => void compare()}>Compare</button>
        </div>
        {mode === "text" && (
          <textarea
            className="mono rules"
            rows={2}
            value={patterns}
            onChange={(e) => setPatterns(e.target.value)}
            placeholder="Regular expressions to ignore, one per line, such as ^Date: .* or csrf=[0-9a-f]+"
            spellCheck={false}
          />
        )}
        {mode === "json" && (
          <textarea
            className="mono rules"
            rows={2}
            value={paths}
            onChange={(e) => setPaths(e.target.value)}
            placeholder="Paths to ignore, one per line, such as $.meta or $.items[*].updated_at"
            spellCheck={false}
          />
        )}
        {error && <div className="banner error">{error}</div>}
        {result &&
          (result.mode === "json" ? (
            result.json.length === 0 ? (
              <p className="muted pad">No differences.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Path</th>
                      <th>Change</th>
                      <th>Left</th>
                      <th>Right</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.json.map((d, i) => (
                      <tr key={i}>
                        <td className="mono">{d.path}</td>
                        <td>{CHANGE_LABELS[d.change]}</td>
                        <td className="mono">{d.change === "added" ? "" : JSON.stringify(d.left)}</td>
                        <td className="mono">{d.change === "removed" ? "" : JSON.stringify(d.right)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          ) : (
            <DiffView comparison={result} />
          ))}
      </div>
    </section>
  );
}
