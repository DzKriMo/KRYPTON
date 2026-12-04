import { useCallback, useEffect, useMemo, useState } from "react";
import { api, errorText, type EndpointDetail, type EndpointView } from "../lib/api";
import type { RepeaterSeed } from "./RepeaterPage";

type Scope = "in" | "out" | "mixed";

/** A directory in the path tree. */
interface Dir {
  name: string;
  dirs: Map<string, Dir>;
  /** Endpoints whose last path segment sits in this directory, by segment. */
  leaves: Map<string, EndpointView[]>;
  scope: Scope;
}

function newDir(name: string): Dir {
  return { name, dirs: new Map(), leaves: new Map(), scope: "in" };
}

function combine(a: Scope | null, b: Scope): Scope {
  if (a === null || a === b) return b;
  return "mixed";
}

/** Fills in each directory's scope from everything below it. */
function settle(dir: Dir): Scope {
  let scope: Scope | null = null;
  for (const child of dir.dirs.values()) scope = combine(scope, settle(child));
  for (const endpoints of dir.leaves.values()) {
    for (const e of endpoints) scope = combine(scope, e.inScope ? "in" : "out");
  }
  dir.scope = scope ?? "in";
  return dir.scope;
}

/** Groups endpoints by origin, then by path segment. */
function buildTree(endpoints: EndpointView[]): Dir[] {
  const origins = new Map<string, Dir>();
  for (const e of endpoints) {
    let dir: Dir = origins.get(e.origin) ?? newDir(e.origin);
    origins.set(e.origin, dir);
    const segments = e.path.replace(/^\//, "").split("/");
    const leaf = segments.pop() ?? "";
    for (const segment of segments) {
      let next = dir.dirs.get(segment);
      if (!next) {
        next = newDir(segment);
        dir.dirs.set(segment, next);
      }
      dir = next;
    }
    const list = dir.leaves.get(leaf) ?? [];
    list.push(e);
    dir.leaves.set(leaf, list);
  }
  const roots = [...origins.values()];
  roots.forEach(settle);
  return roots;
}

function hits(n: number): string {
  return n === 1 ? "1 hit" : `${n} hits`;
}

function ScopeMark({ scope }: { scope: Scope }) {
  if (scope === "in") return null;
  return <span className={`scope-mark ${scope}`}>{scope === "out" ? "out of scope" : "mixed"}</span>;
}

function DirNode({
  dir,
  depth,
  selected,
  onSelect,
}: {
  dir: Dir;
  depth: number;
  selected: number | null;
  onSelect: (id: number) => void;
}) {
  const dirs = [...dir.dirs.values()].sort((a, b) => a.name.localeCompare(b.name));
  const leaves = [...dir.leaves.entries()].sort(([a], [b]) => a.localeCompare(b));
  return (
    <details open={depth < 3}>
      <summary className={depth === 0 ? "origin" : undefined}>
        <span className="mono">{depth === 0 ? dir.name : `${dir.name}/`}</span>
        <ScopeMark scope={dir.scope} />
      </summary>
      <ul>
        {dirs.map((child) => (
          <li key={`d:${child.name}`}>
            <DirNode dir={child} depth={depth + 1} selected={selected} onSelect={onSelect} />
          </li>
        ))}
        {leaves.map(([name, endpoints]) => (
          <li key={`l:${name}`} className="leaf">
            <span className="mono">{name || "/"}</span>
            {endpoints.map((e) => (
              <button
                key={e.id}
                className={`method${selected === e.id ? " selected" : ""}${e.inScope ? "" : " out"}`}
                onClick={() => onSelect(e.id)}
                title={`${hits(e.hits)}${e.inScope ? "" : ", out of scope"}`}
              >
                {e.method}
              </button>
            ))}
          </li>
        ))}
      </ul>
    </details>
  );
}

export function SiteMapPage({ onSendToRepeater }: { onSendToRepeater: (s: RepeaterSeed) => void }) {
  const [host, setHost] = useState("");
  const [inScopeOnly, setInScopeOnly] = useState(false);
  const [live, setLive] = useState(true);
  const [endpoints, setEndpoints] = useState<EndpointView[]>([]);
  const [selected, setSelected] = useState<EndpointDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const load = useCallback(() => {
    api.siteMap(host, inScopeOnly).then(
      (list) => {
        setEndpoints(list);
        setError(null);
      },
      (e) => setError(errorText(e)),
    );
  }, [host, inScopeOnly]);

  useEffect(() => {
    load();
    if (!live) return;
    const timer = window.setInterval(load, 3000);
    return () => window.clearInterval(timer);
  }, [load, live]);

  const tree = useMemo(() => buildTree(endpoints), [endpoints]);

  const select = async (id: number) => {
    try {
      setSelected(await api.siteMapEndpoint(id));
    } catch (e) {
      setError(errorText(e));
    }
  };

  const rebuild = async () => {
    try {
      const count = await api.rebuildSiteMap();
      setNote(`Rebuilt from ${count} exchanges.`);
      setSelected(null);
      load();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const openLatest = async () => {
    if (!selected) return;
    try {
      // Loads the real request, credentials included; audited.
      const full = await api.getExchange(selected.lastExchange, true);
      onSendToRepeater({
        target: selected.origin,
        request: full.request?.text ?? "",
        parent: full.summary.id,
      });
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <section className="split">
      <div className="pane">
        <div className="toolbar">
          <input placeholder="Host" value={host} onChange={(e) => setHost(e.target.value)} />
          <label className="check">
            <input
              type="checkbox"
              checked={inScopeOnly}
              onChange={(e) => setInScopeOnly(e.target.checked)}
            />
            In scope
          </label>
          <label className="check">
            <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
            Live
          </label>
          <span className="grow" />
          <button className="subtle" onClick={rebuild} title="Rebuild the site map from all history">
            Rebuild
          </button>
        </div>
        {error && <div className="banner error">{error}</div>}
        {note && <div className="banner">{note}</div>}
        <div className="tree">
          {tree.map((root) => (
            <DirNode
              key={root.name}
              dir={root}
              depth={0}
              selected={selected?.id ?? null}
              onSelect={(id) => void select(id)}
            />
          ))}
          {endpoints.length === 0 && (
            <p className="muted pad">No endpoints yet. Capture some traffic through the proxy.</p>
          )}
        </div>
      </div>

      <div className="pane detail">
        {selected ? (
          <>
            <div className="toolbar">
              <span className="mono ellipsis" title={selected.lastUrl}>
                {selected.method} {selected.origin}
                {selected.path}
              </span>
              <span className="grow" />
              <button onClick={openLatest} title="Loads the latest request with credentials; audited">
                Latest in Repeater
              </button>
            </div>
            <div className="pad">
              <p className={selected.inScope ? "" : "warn-text"}>
                {selected.inScope ? "In scope" : "Out of scope"}: {selected.scopeExplanation}
              </p>
              <p className="muted small">
                {hits(selected.hits)}, first {selected.firstSeen.slice(0, 19).replace("T", " ")}, last{" "}
                {selected.lastSeen.slice(0, 19).replace("T", " ")}
              </p>
              {selected.statuses.length > 0 && (
                <p>
                  Status codes:{" "}
                  <span className="mono">
                    {selected.statuses.map((s) => `${s.value} (${s.count}x)`).join(", ")}
                  </span>
                </p>
              )}
              {selected.contentTypes.length > 0 && (
                <p>
                  Content types:{" "}
                  <span className="mono">
                    {selected.contentTypes.map((s) => `${s.value} (${s.count}x)`).join(", ")}
                  </span>
                </p>
              )}
            </div>
            <div className="message-head">Parameters</div>
            {selected.params.length === 0 ? (
              <p className="muted pad">No parameters seen.</p>
            ) : (
              <table className="params">
                <thead>
                  <tr>
                    <th>Where</th>
                    <th>Name</th>
                    <th>Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {selected.params.map((p) => (
                    <tr key={`${p.location}:${p.name}`}>
                      <td>{p.location}</td>
                      <td className="mono">{p.name}</td>
                      <td>{p.count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <div className="message-head">Raw URLs</div>
            <ul className="urls mono">
              {selected.sampleUrls.map((u) => (
                <li key={u}>{u}</li>
              ))}
            </ul>
          </>
        ) : (
          <p className="muted pad">Select a method to see the endpoint.</p>
        )}
      </div>
    </section>
  );
}
