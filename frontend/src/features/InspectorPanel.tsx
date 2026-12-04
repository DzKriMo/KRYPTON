import { useEffect, useState } from "react";
import {
  api,
  errorText,
  type InspectedParam,
  type Inspection,
  type InspectorEdit,
  type ParamLocation,
} from "../lib/api";

/** A name and value pair that commits when focus leaves it or Enter is pressed. */
function PairRow({
  name,
  value,
  note,
  readOnly,
  onCommit,
  onRemove,
}: {
  name: string;
  value: string;
  note?: string;
  readOnly: boolean;
  onCommit: (name: string, value: string) => void;
  onRemove: () => void;
}) {
  const [n, setN] = useState(name);
  const [v, setV] = useState(value);
  const commit = () => {
    if (n !== name || v !== value) onCommit(n, v);
  };
  const keys = (e: React.KeyboardEvent) => {
    if (e.key === "Enter") (e.target as HTMLInputElement).blur();
    if (e.key === "Escape") {
      setN(name);
      setV(value);
    }
  };
  return (
    <tr>
      <td>
        <input className="mono" value={n} readOnly={readOnly} onChange={(e) => setN(e.target.value)} onBlur={commit} onKeyDown={keys} aria-label="Name" />
      </td>
      <td className="grow">
        <input className="mono" value={v} readOnly={readOnly} onChange={(e) => setV(e.target.value)} onBlur={commit} onKeyDown={keys} aria-label="Value" title={note} />
      </td>
      <td>
        {!readOnly && (
          <button className="subtle" onClick={onRemove} aria-label={`Remove ${name}`}>
            x
          </button>
        )}
      </td>
    </tr>
  );
}

function AddRow({ onAdd }: { onAdd: (name: string, value: string) => void }) {
  const [n, setN] = useState("");
  const [v, setV] = useState("");
  return (
    <tr>
      <td>
        <input className="mono" placeholder="name" value={n} onChange={(e) => setN(e.target.value)} />
      </td>
      <td className="grow">
        <input
          className="mono"
          placeholder="value"
          value={v}
          onChange={(e) => setV(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && n.trim()) {
              onAdd(n.trim(), v);
              setN("");
              setV("");
            }
          }}
        />
      </td>
      <td>
        <button
          className="subtle"
          disabled={!n.trim()}
          onClick={() => {
            onAdd(n.trim(), v);
            setN("");
            setV("");
          }}
        >
          Add
        </button>
      </td>
    </tr>
  );
}

function pretty(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

/**
 * Headers, cookies, parameters, JSON and tokens of a raw message. The raw
 * text stays the source of truth: each edit is applied to it by the
 * backend, which rewrites only the edited part, and the view is read again
 * from the result. Without `onChange` the panel is read-only.
 */
export function InspectorPanel({ text, onChange }: { text: string; onChange?: (text: string) => void }) {
  const [parts, setParts] = useState<Inspection | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [updateLength, setUpdateLength] = useState(true);
  const [json, setJson] = useState<string | null>(null);
  const readOnly = !onChange;

  useEffect(() => {
    let current = true;
    const timer = window.setTimeout(() => {
      api.inspectMessage(text).then(
        (p) => {
          if (!current) return;
          setParts(p);
          setJson(p.body.json);
          setError(null);
        },
        (e) => current && setError(errorText(e)),
      );
    }, 120);
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [text]);

  const edit = async (change: InspectorEdit) => {
    if (!onChange) return;
    try {
      onChange(await api.applyInspectorEdit(text, change, updateLength));
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  };

  if (!parts) return <p className="muted pad">Reading the message.</p>;

  const params = (title: string, location: ParamLocation, list: InspectedParam[], canAdd: boolean) =>
    (list.length > 0 || (canAdd && !readOnly)) && (
      <section className="inspector-section">
        <h3>
          {title} <span className="muted">({list.length})</span>
        </h3>
        <table className="pairs">
          <tbody>
            {list.map((p, i) => (
              <PairRow
                key={`${location}:${i}:${p.name}:${p.value}`}
                name={p.name}
                value={p.value}
                note={p.lossy ? "Decoded bytes are not valid UTF-8" : undefined}
                readOnly={readOnly}
                onCommit={(name, value) => void edit({ op: "set_param", location, index: i, name, value })}
                onRemove={() => void edit({ op: "remove_param", location, index: i })}
              />
            ))}
            {!readOnly && canAdd && (
              <AddRow onAdd={(name, value) => void edit({ op: "add_param", location, name, value })} />
            )}
          </tbody>
        </table>
      </section>
    );

  const line = parts.start_line;
  const isRequest = line.kind === "request";
  const jsonValid = json === null || (() => {
    try {
      JSON.parse(json);
      return true;
    } catch {
      return false;
    }
  })();

  return (
    <div className="inspector">
      {error && <div className="banner error">{error}</div>}
      <p className="mono pad small">
        {line.kind === "request" && `${line.method} ${line.target} ${line.version}`}
        {line.kind === "response" && `${line.version} ${line.status ?? ""} ${line.reason}`}
        {line.kind === "unknown" && line.text}
      </p>
      {!readOnly && (
        <label className="check pad small" title="Correct Content-Length after body edits">
          <input type="checkbox" checked={updateLength} onChange={(e) => setUpdateLength(e.target.checked)} />
          Update Content-Length
        </label>
      )}

      <section className="inspector-section">
        <h3>
          Headers <span className="muted">({parts.headers.length})</span>
        </h3>
        <table className="pairs">
          <tbody>
            {parts.headers.map((h, i) => (
              <PairRow
                key={`h:${i}:${h.name}:${h.value}`}
                name={h.name}
                value={h.value}
                readOnly={readOnly}
                onCommit={(name, value) => void edit({ op: "set_header", index: i, name, value })}
                onRemove={() => void edit({ op: "remove_header", index: i })}
              />
            ))}
            {!readOnly && <AddRow onAdd={(name, value) => void edit({ op: "add_header", name, value })} />}
          </tbody>
        </table>
      </section>

      {params("Query parameters", "query", parts.query, isRequest)}
      {params("Cookies", "cookie", parts.cookies, isRequest)}
      {parts.set_cookies.length > 0 && (
        <section className="inspector-section">
          <h3>Set-Cookie</h3>
          <ul className="plain mono small">
            {parts.set_cookies.map((c, i) => (
              <li key={i}>
                {c.name}={c.value} <span className="muted">{c.attributes.join("; ")}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {params(
        "Form body",
        "form",
        parts.form,
        isRequest && (parts.body.content_type ?? "").toLowerCase().includes("x-www-form-urlencoded"),
      )}

      {parts.body.encoding && (
        <p className="muted small pad">
          The body is {parts.body.encoding} encoded ({parts.body.size} bytes); decode it in the Decoder.
        </p>
      )}
      {json !== null && (
        <section className="inspector-section">
          <h3>JSON body</h3>
          <textarea
            className="mono json"
            value={json}
            readOnly={readOnly}
            onChange={(e) => setJson(e.target.value)}
            spellCheck={false}
            rows={Math.min(20, json.split("\n").length + 1)}
          />
          {!readOnly && (
            <div className="row">
              <button disabled={!jsonValid || json === parts.body.json} onClick={() => void edit({ op: "set_body", text: json })}>
                Apply JSON
              </button>
              {!jsonValid && <span className="muted small">Not valid JSON yet.</span>}
            </div>
          )}
        </section>
      )}

      {parts.jwts.map((jwt) => (
        <section key={jwt.token} className="inspector-section">
          <h3>
            JWT in {jwt.location}{" "}
            <span className="muted">
              alg {jwt.alg ?? "?"}, {jwt.signed ? "signed" : "not signed"}
            </span>
          </h3>
          {jwt.notes.map((n) => (
            <p key={n} className="warn-text small">
              {n}
            </p>
          ))}
          {jwt.times.map(([claim, at]) => (
            <p key={claim} className="small mono">
              {claim} {at.replace("T", " ").replace("Z", " UTC")}
            </p>
          ))}
          <pre className="raw">{pretty(jwt.header)}</pre>
          <pre className="raw">{pretty(jwt.claims)}</pre>
        </section>
      ))}
      <p className="muted small pad">
        Token signatures are not checked. Edit tokens in the Decoder.
      </p>
    </div>
  );
}
