import { useEffect, useState, type FormEvent } from "react";
import { api, errorText, type RewriteAction, type RewriteRule } from "../lib/api";

type Kind = RewriteAction["kind"];

const KINDS: { id: Kind; label: string }[] = [
  { id: "set_header", label: "Set header" },
  { id: "remove_header", label: "Remove header" },
  { id: "replace_in_head", label: "Replace in head" },
  { id: "replace_in_body", label: "Replace in body" },
];

function describe(action: RewriteAction): string {
  switch (action.kind) {
    case "set_header":
      return `set ${action.name}: ${action.value}`;
    case "remove_header":
      return `remove ${action.name}`;
    case "replace_in_head":
    case "replace_in_body": {
      const where = action.kind === "replace_in_head" ? "head" : "body";
      const how = action.regex ? "regex" : "text";
      return `${where} (${how}): ${action.pattern}  becomes  ${action.replacement}`;
    }
  }
}

/** Match-and-replace rules applied by the proxy, in order. */
export function RulesPage() {
  const [rules, setRules] = useState<RewriteRule[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [target, setTarget] = useState<"request" | "response">("request");
  const [kind, setKind] = useState<Kind>("set_header");
  const [first, setFirst] = useState("");
  const [second, setSecond] = useState("");
  const [regex, setRegex] = useState(false);
  const [allHosts, setAllHosts] = useState(false);

  useEffect(() => {
    api.rewriteRules().then(setRules, (e) => setError(errorText(e)));
  }, []);

  const run = async (action: () => Promise<RewriteRule[]>) => {
    try {
      setRules(await action());
      setError(null);
      return true;
    } catch (e) {
      setError(errorText(e));
      return false;
    }
  };

  const action = (): RewriteAction => {
    switch (kind) {
      case "set_header":
        return { kind, name: first.trim(), value: second };
      case "remove_header":
        return { kind, name: first.trim() };
      default:
        return { kind, pattern: first, replacement: second, regex };
    }
  };

  const add = async (e: FormEvent) => {
    e.preventDefault();
    const rule: RewriteRule = {
      id: "00000000-0000-0000-0000-000000000000",
      name,
      enabled: true,
      target,
      action: action(),
      in_scope_only: !allHosts,
    };
    if (await run(() => api.addRewriteRule(rule))) {
      setName("");
      setFirst("");
      setSecond("");
    }
  };

  const labels: Record<Kind, [string, string | null]> = {
    set_header: ["Header name", "Value"],
    remove_header: ["Header name", null],
    replace_in_head: ["Find", "Replace with"],
    replace_in_body: ["Find", "Replace with"],
  };
  const [firstLabel, secondLabel] = labels[kind];

  return (
    <section className="tool-page">
      <div className="pane">
        <div className="toolbar">
          <strong>Match and replace</strong>
          <span className="muted small">
            Rules apply in order to traffic through the proxy, in scope unless marked otherwise.
            History keeps what was sent and received before and after.
          </span>
        </div>
        {error && <div className="banner error">{error}</div>}
        {rules.length === 0 ? (
          <p className="muted pad">No rules yet.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>On</th>
                <th>Name</th>
                <th>Applies to</th>
                <th>Does</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td>
                    <input
                      type="checkbox"
                      checked={r.enabled}
                      onChange={(e) => void run(() => api.updateRewriteRule({ ...r, enabled: e.target.checked }))}
                      aria-label={`Enable ${r.name}`}
                    />
                  </td>
                  <td>{r.name}</td>
                  <td>
                    {r.target === "request" ? "Requests" : "Responses"}
                    {r.in_scope_only ? "" : ", all hosts"}
                  </td>
                  <td className="mono small">{describe(r.action)}</td>
                  <td>
                    <button className="subtle" onClick={() => void run(() => api.removeRewriteRule(r.id))}>
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <form className="pane rule-form" onSubmit={(e) => void add(e)}>
        <div className="toolbar">
          <strong>New rule</strong>
        </div>
        <div className="row pad">
          <input placeholder="Name" value={name} onChange={(e) => setName(e.target.value)} />
          <select value={target} onChange={(e) => setTarget(e.target.value as "request" | "response")}>
            <option value="request">Requests</option>
            <option value="response">Responses</option>
          </select>
          <select value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
            {KINDS.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label}
              </option>
            ))}
          </select>
        </div>
        <div className="row pad">
          <input
            className="mono grow"
            placeholder={firstLabel}
            value={first}
            onChange={(e) => setFirst(e.target.value)}
            spellCheck={false}
          />
          {secondLabel && (
            <input
              className="mono grow"
              placeholder={secondLabel}
              value={second}
              onChange={(e) => setSecond(e.target.value)}
              spellCheck={false}
            />
          )}
        </div>
        <div className="row pad">
          {(kind === "replace_in_head" || kind === "replace_in_body") && (
            <label className="check" title="Use a regular expression; $1 refers to a group">
              <input type="checkbox" checked={regex} onChange={(e) => setRegex(e.target.checked)} />
              Regular expression
            </label>
          )}
          <label className="check">
            <input type="checkbox" checked={allHosts} onChange={(e) => setAllHosts(e.target.checked)} />
            Apply to out-of-scope hosts too
          </label>
          <span className="grow" />
          <button type="submit" disabled={!name.trim() || !first.trim()}>
            Add rule
          </button>
        </div>
      </form>
    </section>
  );
}
