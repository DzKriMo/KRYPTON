import { useEffect, useState } from "react";
import { api, errorText, type DecodedStep, type DecoderStep, type Transform } from "../lib/api";

const TRANSFORMS: { id: Transform; label: string }[] = [
  { id: "url", label: "URL" },
  { id: "base64", label: "Base64" },
  { id: "base64url", label: "Base64URL" },
  { id: "hex", label: "Hex" },
  { id: "html", label: "HTML entities" },
  { id: "unicode", label: "Unicode escapes" },
  { id: "gzip", label: "Gzip" },
  { id: "deflate", label: "Deflate" },
  { id: "jwt", label: "JWT" },
];

/**
 * Runs text through encode and decode steps in order. Each step shows its
 * output, and says when it failed or only worked by guessing or dropping
 * something.
 */
export function DecoderPage() {
  const [input, setInput] = useState("");
  const [steps, setSteps] = useState<DecoderStep[]>([{ transform: "url", direction: "decode" }]);
  const [results, setResults] = useState<DecodedStep[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    const timer = window.setTimeout(() => {
      api.runDecoder(input, steps).then(
        (r) => {
          if (current) {
            setResults(r);
            setError(null);
          }
        },
        (e) => current && setError(errorText(e)),
      );
    }, 150);
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [input, steps]);

  const change = (index: number, patch: Partial<DecoderStep>) =>
    setSteps(steps.map((s, i) => (i === index ? { ...s, ...patch } : s)));
  const remove = (index: number) => setSteps(steps.filter((_, i) => i !== index));
  const add = () => setSteps([...steps, { transform: "base64", direction: "decode" }]);
  const takeOutput = (index: number) => {
    const r = results[index];
    if (r && !r.binary) {
      setInput(r.text);
      setSteps([]);
    }
  };

  return (
    <section className="tool-page">
      <div className="pane">
        <div className="toolbar">
          <strong>Decoder</strong>
          <span className="grow" />
          <button className="subtle" onClick={() => setInput("")}>
            Clear
          </button>
        </div>
        <textarea
          className="mono tool-input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Paste text to encode or decode"
          spellCheck={false}
          aria-label="Input"
        />
        {error && <div className="banner error">{error}</div>}
        <ol className="steps">
          {steps.map((step, i) => {
            const r = results[i];
            return (
              <li key={i}>
                <div className="toolbar">
                  <span className="muted">{i + 1}.</span>
                  <select
                    value={step.direction}
                    onChange={(e) => change(i, { direction: e.target.value as DecoderStep["direction"] })}
                    aria-label="Direction"
                  >
                    <option value="decode">Decode</option>
                    <option value="encode">Encode</option>
                  </select>
                  <select
                    value={step.transform}
                    onChange={(e) => change(i, { transform: e.target.value as Transform })}
                    aria-label="Transform"
                  >
                    {TRANSFORMS.map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.label}
                      </option>
                    ))}
                  </select>
                  <span className="grow" />
                  {r && !r.error && (
                    <span className="muted small">
                      {r.size} bytes{r.binary ? ", binary" : ""}
                      {r.cut ? ", shown in part" : ""}
                    </span>
                  )}
                  <button
                    className="subtle"
                    onClick={() => takeOutput(i)}
                    disabled={!r || !!r.error || r.binary}
                    title="Replace the input with this output and clear the steps"
                  >
                    Use as input
                  </button>
                  <button className="subtle" onClick={() => remove(i)} aria-label={`Remove step ${i + 1}`}>
                    x
                  </button>
                </div>
                {r?.error && <div className="banner error">{r.error}</div>}
                {r?.warnings.map((w) => (
                  <p key={w} className="warn-text small pad">
                    {w}
                  </p>
                ))}
                {r && !r.error && <pre className="raw">{r.binary ? r.hex : r.text}</pre>}
                {!r && i > 0 && results.length > 0 && (
                  <p className="muted small pad">Not run: an earlier step failed.</p>
                )}
              </li>
            );
          })}
        </ol>
        <div className="toolbar">
          <button onClick={add}>Add step</button>
          <span className="muted small">
            Steps run top to bottom. Binary output is shown as hex and can feed further steps.
          </span>
        </div>
      </div>
    </section>
  );
}
