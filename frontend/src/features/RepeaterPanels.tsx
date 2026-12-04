import { useEffect, useState } from "react";
import { api, errorText, type Collection, type RepeaterTab, type Variable } from "../lib/api";

/** A button that asks for a second click before doing something final. */
function ConfirmButton({ label, onConfirm }: { label: string; onConfirm: () => void }) {
  const [armed, setArmed] = useState(false);
  return (
    <button
      className="subtle"
      onClick={() => (armed ? onConfirm() : setArmed(true))}
      onBlur={() => setArmed(false)}
    >
      {armed ? `Confirm ${label.toLowerCase()}` : label}
    </button>
  );
}

export function CollectionsPanel({
  collections,
  tabs,
  onOpen,
  onChanged,
}: {
  collections: Collection[];
  tabs: RepeaterTab[];
  onOpen: (tab: RepeaterTab) => void;
  onChanged: () => void;
}) {
  const [name, setName] = useState("");
  const [renaming, setRenaming] = useState<{ id: string; name: string } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async (action: () => Promise<unknown>) => {
    try {
      await action();
      setError(null);
      onChanged();
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <div className="drawer">
      {error && <div className="banner error">{error}</div>}
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          void run(() => api.createCollection(name)).then(() => setName(""));
        }}
      >
        <input placeholder="New collection" value={name} onChange={(e) => setName(e.target.value)} />
        <button type="submit" disabled={!name.trim()}>
          Create
        </button>
      </form>
      {collections.length === 0 && (
        <p className="muted small">
          No collections yet. Put a tab in a collection to keep it after closing it.
        </p>
      )}
      {collections.map((c) => (
        <div key={c.id} className="collection">
          <div className="row">
            {renaming?.id === c.id ? (
              <form
                className="row grow"
                onSubmit={(e) => {
                  e.preventDefault();
                  void run(() => api.renameCollection(c.id, renaming.name)).then(() =>
                    setRenaming(null),
                  );
                }}
              >
                <input
                  autoFocus
                  value={renaming.name}
                  onChange={(e) => setRenaming({ id: c.id, name: e.target.value })}
                />
                <button type="submit">Save</button>
              </form>
            ) : (
              <strong className="grow">{c.name}</strong>
            )}
            <button className="subtle" onClick={() => setRenaming({ id: c.id, name: c.name })}>
              Rename
            </button>
            <ConfirmButton label="Delete" onConfirm={() => void run(() => api.deleteCollection(c.id))} />
          </div>
          <ul className="saved-tabs">
            {tabs
              .filter((t) => t.collection === c.id)
              .map((t) => (
                <li key={t.id} className="row">
                  <button className="link grow" onClick={() => onOpen(t)}>
                    {t.name}
                  </button>
                  {t.open && <span className="muted small">open</span>}
                  <ConfirmButton
                    label="Delete"
                    onConfirm={() => void run(() => api.deleteRepeaterTab(t.id))}
                  />
                </li>
              ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

export function VariablesPanel() {
  const [vars, setVars] = useState<Variable[]>([]);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [name, setName] = useState("");
  const [value, setValue] = useState("");
  const [show, setShow] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.variables().then(setVars, (e) => setError(errorText(e)));
  }, []);

  const run = async (action: () => Promise<Variable[]>) => {
    try {
      setVars(await action());
      setDrafts({});
      setError(null);
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <div className="drawer">
      {error && <div className="banner error">{error}</div>}
      <p className="muted small">
        Use a variable as {"{{name}}"} in a target or request. Changes are written to the audit
        log by name; values are not.
      </p>
      <table className="vars">
        <tbody>
          {vars.map((v) => {
            const draft = drafts[v.name];
            return (
              <tr key={v.name}>
                <td className="mono">{`{{${v.name}}}`}</td>
                <td className="grow">
                  <input
                    className="mono"
                    type={show ? "text" : "password"}
                    value={draft ?? v.value}
                    onChange={(e) => setDrafts({ ...drafts, [v.name]: e.target.value })}
                    aria-label={`Value of ${v.name}`}
                  />
                </td>
                <td>
                  {draft !== undefined && draft !== v.value && (
                    <button onClick={() => void run(() => api.setVariable(v.name, draft))}>Save</button>
                  )}
                  <button className="subtle" onClick={() => void run(() => api.removeVariable(v.name))}>
                    Remove
                  </button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <form
        className="row"
        onSubmit={(e) => {
          e.preventDefault();
          void run(() => api.setVariable(name, value)).then(() => {
            setName("");
            setValue("");
          });
        }}
      >
        <input className="mono" placeholder="name" value={name} onChange={(e) => setName(e.target.value)} />
        <input
          className="mono grow"
          type={show ? "text" : "password"}
          placeholder="value"
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
        <button type="submit" disabled={!name.trim()}>
          Add
        </button>
        <label className="check">
          <input type="checkbox" checked={show} onChange={(e) => setShow(e.target.checked)} />
          Show values
        </label>
      </form>
    </div>
  );
}
