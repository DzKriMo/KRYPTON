import { useEffect, useState, type FormEvent } from "react";
import { api, errorText, type Decision, type RuleInput, type ScopeView } from "../lib/api";

const EMPTY_RULE: RuleInput = { action: "include", kind: "domain", value: "" };

const VERDICT_TEXT: Record<Decision["verdict"], string> = {
  in_scope: "In scope",
  excluded: "Excluded",
  not_included: "Not in scope",
};

export function ScopePage() {
  const [scope, setScope] = useState<ScopeView | null>(null);
  const [rule, setRule] = useState<RuleInput>(EMPTY_RULE);
  const [checkUrl, setCheckUrl] = useState("");
  const [redirectFrom, setRedirectFrom] = useState("");
  const [decision, setDecision] = useState<Decision | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = () => api.getScope().then(setScope, (e) => setError(errorText(e)));
  useEffect(() => {
    void refresh();
  }, []);

  const guarded = async (action: () => Promise<unknown>) => {
    setError(null);
    try {
      await action();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const add = (e: FormEvent) => {
    e.preventDefault();
    void guarded(async () => {
      await api.addScopeRule(rule);
      setRule({ ...EMPTY_RULE, action: rule.action, kind: rule.kind });
      await refresh();
    });
  };

  const remove = (id: string) =>
    guarded(async () => {
      await api.removeScopeRule(id);
      await refresh();
    });

  const check = (e: FormEvent) => {
    e.preventDefault();
    void guarded(async () => setDecision(await api.checkUrl(checkUrl, redirectFrom)));
  };

  return (
    <section>
      <h2>Scope</h2>
      <p className="muted">
        A URL is in scope when an include rule matches it and no exclude rule does. Exclude
        rules always win. With no rules, nothing is in scope.
      </p>

      <div className="card">
        <div className="card-title">Rules (policy version {scope?.version ?? 0})</div>
        {scope && scope.rules.length === 0 && <p className="muted">No rules yet.</p>}
        <ul className="rules">
          {scope?.rules.map((r) => (
            <li key={r.id}>
              <span className={r.action === "exclude" ? "tag exclude" : "tag include"}>
                {r.action}
              </span>
              <span className="grow">{r.text.replace(/^(include|exclude) /, "")}</span>
              <button className="subtle" onClick={() => void remove(r.id)}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      </div>

      <form className="card" onSubmit={add}>
        <div className="card-title">Add a rule</div>
        <div className="row wrap">
          <select
            value={rule.action}
            onChange={(e) => setRule({ ...rule, action: e.target.value as RuleInput["action"] })}
          >
            <option value="include">Include</option>
            <option value="exclude">Exclude</option>
          </select>
          <select
            value={rule.kind}
            onChange={(e) => setRule({ ...rule, kind: e.target.value as RuleInput["kind"] })}
          >
            <option value="domain">Domain and subdomains</option>
            <option value="host">Exact host</option>
            <option value="ip">IP or network</option>
          </select>
          <input
            className="grow mono"
            placeholder={rule.kind === "ip" ? "10.0.0.0/8" : "example.com"}
            value={rule.value}
            onChange={(e) => setRule({ ...rule, value: e.target.value })}
            spellCheck={false}
          />
        </div>
        <div className="row wrap">
          <select
            value={rule.scheme ?? ""}
            onChange={(e) => setRule({ ...rule, scheme: e.target.value || undefined })}
          >
            <option value="">Any scheme</option>
            <option value="http">http</option>
            <option value="https">https</option>
          </select>
          <input
            className="narrow mono"
            placeholder="Any port"
            value={rule.port ?? ""}
            onChange={(e) => {
              const n = Number(e.target.value);
              setRule({ ...rule, port: e.target.value && Number.isInteger(n) ? n : undefined });
            }}
          />
          <input
            className="grow mono"
            placeholder="Any path (or a prefix like /api)"
            value={rule.path ?? ""}
            onChange={(e) => setRule({ ...rule, path: e.target.value || undefined })}
            spellCheck={false}
          />
          <button type="submit" disabled={!rule.value.trim()}>
            Add
          </button>
        </div>
      </form>

      <form className="card" onSubmit={check}>
        <div className="card-title">Check a URL</div>
        <div className="row">
          <input
            className="grow mono"
            placeholder="https://api.example.com/v1/users"
            value={checkUrl}
            onChange={(e) => setCheckUrl(e.target.value)}
            spellCheck={false}
          />
          <button type="submit" disabled={!checkUrl.trim()}>
            Check
          </button>
        </div>
        <input
          className="mono"
          placeholder="Optional: treat it as a redirect Location issued by this URL"
          value={redirectFrom}
          onChange={(e) => setRedirectFrom(e.target.value)}
          spellCheck={false}
        />
        {decision && (
          <div className={`verdict ${decision.verdict}`}>
            <strong>{VERDICT_TEXT[decision.verdict]}</strong>{" "}
            <span className="mono">{decision.target}</span>
            <div className="muted small">{decision.explanation}</div>
          </div>
        )}
      </form>
      {error && <div className="banner error">{error}</div>}
    </section>
  );
}
