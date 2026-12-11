import { useCallback, useEffect, useState } from "react";
import { api, errorText, type ExtractFrom, type Role, type RoleDefinition } from "../lib/api";

type Kind = ExtractFrom["kind"];

interface ExtractRow {
  name: string;
  kind: Kind;
  /** A header or cookie name, or a regular expression. */
  field: string;
}

const EMPTY: RoleDefinition = {
  name: "",
  headers: [],
  login: null,
  extract: [],
  relogin: { statuses: [401], body_match: null },
};

function lines(text: string): string[] {
  return text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
}

function toRows(d: RoleDefinition): ExtractRow[] {
  return d.extract.map((e) => ({
    name: e.name,
    kind: e.from.kind,
    field: e.from.kind === "body" ? e.from.pattern : e.from.name,
  }));
}

function fromRow(r: ExtractRow): RoleDefinition["extract"][number] {
  const from: ExtractFrom = r.kind === "body" ? { kind: "body", pattern: r.field } : { kind: r.kind, name: r.field };
  return { name: r.name.trim(), from };
}

/** Roles: headers, a session and a login request to send as. */
export function RolesPage() {
  const [roles, setRoles] = useState<Role[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [headers, setHeaders] = useState("");
  const [loginTarget, setLoginTarget] = useState("");
  const [loginRequest, setLoginRequest] = useState("");
  const [prepare, setPrepare] = useState("");
  const [rows, setRows] = useState<ExtractRow[]>([]);
  const [statuses, setStatuses] = useState("401");
  const [bodyMatch, setBodyMatch] = useState("");
  const [exchange, setExchange] = useState("");
  const [session, setSession] = useState<Role["state"] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api.roles().then(setRoles, (e) => setError(errorText(e)));
  }, []);
  useEffect(load, [load]);

  const edit = (role: Role | null) => {
    const d = role?.definition ?? EMPTY;
    setSelected(role ? d.name : null);
    setName(d.name);
    setHeaders(d.headers.join("\n"));
    setLoginTarget(d.login?.target ?? "");
    setLoginRequest(d.login?.request ?? "");
    setPrepare(d.login?.prepare ?? "");
    setRows(toRows(d));
    setStatuses(d.relogin.statuses.join(", "));
    setBodyMatch(d.relogin.body_match ?? "");
    setSession(role?.state ?? null);
    setExchange("");
  };

  const definition = (): RoleDefinition => ({
    name: name.trim(),
    headers: lines(headers),
    login: loginRequest.trim()
      ? { target: loginTarget.trim(), request: loginRequest, raw: false, prepare: prepare.trim() ? prepare : null }
      : null,
    extract: rows.filter((r) => r.name.trim() && r.field.trim()).map(fromRow),
    relogin: {
      statuses: statuses
        .split(",")
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isInteger(n) && n > 0),
      body_match: bodyMatch.trim() || null,
    },
  });

  const run = async (action: () => Promise<Role | void>) => {
    try {
      const role = await action();
      setError(null);
      load();
      if (role) edit(role);
    } catch (e) {
      setError(errorText(e));
    }
  };

  const setRow = (i: number, patch: Partial<ExtractRow>) =>
    setRows(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)));

  return (
    <section className="split">
      <div className="pane">
        <div className="toolbar">
          <strong>Roles</strong>
          <span className="grow" />
          <button onClick={() => edit(null)}>New role</button>
        </div>
        {roles.length === 0 ? (
          <p className="muted pad">
            No roles yet. A role holds the headers and session of one user, so Repeater, Intruder and the crawler can
            send as that user and stay logged in.
          </p>
        ) : (
          <table>
            <tbody>
              {roles.map((r) => (
                <tr
                  key={r.definition.name}
                  className={r.definition.name === selected ? "selected" : undefined}
                  onClick={() => edit(r)}
                >
                  <td>{r.definition.name}</td>
                  <td className="muted small">
                    {r.definition.login ? "login" : "no login"},{" "}
                    {r.state.logged_in_at ? `logged in ${r.state.logged_in_at.slice(0, 19).replace("T", " ")}` : "not logged in"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="pane detail">
        <div className="toolbar">
          <input placeholder="Role name" value={name} onChange={(e) => setName(e.target.value)} disabled={selected !== null} />
          <span className="grow" />
          <button onClick={() => void run(() => api.saveRole(definition()))} disabled={!name.trim()}>
            Save
          </button>
          {selected && (
            <>
              <button onClick={() => void run(() => api.loginRole(selected))} disabled={!loginRequest.trim()}>
                Log in now
              </button>
              <button className="subtle" onClick={() => void run(() => api.clearRole(selected))}>
                Clear session
              </button>
              <button className="subtle" onClick={() => void run(() => api.revealRole(selected))} title="Show cookie and value contents; audited">
                Reveal
              </button>
              <button
                className="subtle"
                onClick={() =>
                  void run(async () => {
                    await api.removeRole(selected);
                    edit(null);
                  })
                }
              >
                Remove
              </button>
            </>
          )}
        </div>
        {error && <div className="banner error">{error}</div>}
        <div className="tool-page role-editor">
          <label className="small">
            Headers for every request, one per line. Use {"{{name}}"} for values below.
            <textarea
              className="mono tool-input"
              placeholder="Authorization: Bearer {{token}}"
              value={headers}
              onChange={(e) => setHeaders(e.target.value)}
              spellCheck={false}
            />
          </label>
          <label className="small">
            Login request. {"{{name}}"} takes project variables, so the password can stay in one.
            <input
              className="mono"
              placeholder="https://app.example"
              value={loginTarget}
              onChange={(e) => setLoginTarget(e.target.value)}
              spellCheck={false}
            />
            <textarea
              className="mono tool-input"
              placeholder={"POST /login HTTP/1.1\nHost: app.example\nContent-Type: application/x-www-form-urlencoded\n\nuser=alice&pass={{password}}"}
              value={loginRequest}
              onChange={(e) => setLoginRequest(e.target.value)}
              spellCheck={false}
            />
          </label>
          <label className="small">
            First request, optional: sent before the login, such as a GET of the login page. Its cookies go with the
            login, and extraction rules run on it, so a CSRF token can be sent as {"{{name}}"}.
            <textarea
              className="mono tool-input"
              placeholder={"GET /login HTTP/1.1\nHost: app.example"}
              value={prepare}
              onChange={(e) => setPrepare(e.target.value)}
              spellCheck={false}
            />
          </label>
          {selected && (
            <div className="row">
              <input
                className="mono grow"
                placeholder="Exchange id of a captured login"
                value={exchange}
                onChange={(e) => setExchange(e.target.value)}
              />
              <button
                className="subtle"
                disabled={!exchange.trim()}
                onClick={() => void run(() => api.roleLoginFrom(selected, exchange.trim()))}
                title="Loads the request with credentials; audited"
              >
                Use as login
              </button>
            </div>
          )}
          <div className="small">Values to keep from responses, such as tokens and CSRF fields:</div>
          {rows.map((r, i) => (
            <div className="row wrap" key={i}>
              <input className="mono" placeholder="Name" value={r.name} onChange={(e) => setRow(i, { name: e.target.value })} />
              <select value={r.kind} onChange={(e) => setRow(i, { kind: e.target.value as Kind })}>
                <option value="header">from header</option>
                <option value="cookie">from cookie</option>
                <option value="body">from regex</option>
              </select>
              <input
                className="mono grow"
                placeholder={r.kind === "body" ? 'name="csrf" value="([^"]+)"' : "Name"}
                value={r.field}
                onChange={(e) => setRow(i, { field: e.target.value })}
              />
              <button className="subtle" onClick={() => setRows(rows.filter((_, j) => j !== i))}>
                Remove
              </button>
            </div>
          ))}
          <div className="row">
            <button className="subtle" onClick={() => setRows([...rows, { name: "", kind: "body", field: "" }])}>
              Add value
            </button>
          </div>
          <div className="row">
            <label className="small">
              Log in again on status
              <input className="narrow" value={statuses} onChange={(e) => setStatuses(e.target.value)} />
            </label>
            <label className="small grow">
              or when the response matches
              <input className="mono" placeholder="Please sign in" value={bodyMatch} onChange={(e) => setBodyMatch(e.target.value)} />
            </label>
          </div>
          {session && (
            <div className="small">
              <div className="muted">
                {session.logged_in_at ? `Logged in ${session.logged_in_at.slice(0, 19).replace("T", " ")}` : "Not logged in"},
                login {session.generation}
              </div>
              {Object.entries(session.cookies).map(([k, v]) => (
                <div key={`c${k}`} className="mono">
                  cookie {k}={v}
                </div>
              ))}
              {Object.entries(session.values).map(([k, v]) => (
                <div key={`v${k}`} className="mono">
                  value {k}={v}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
