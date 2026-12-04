import { useState, type FormEvent } from "react";
import { api, errorText, type Overview } from "../lib/api";

const LAST_PATH = "krypton.lastProjectPath";

export function ProjectPicker({ onOpened }: { onOpened: (o: Overview) => void }) {
  const [path, setPath] = useState(() => localStorage.getItem(LAST_PATH) ?? "");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (action: () => Promise<Overview>) => {
    setBusy(true);
    setError(null);
    try {
      const overview = await action();
      localStorage.setItem(LAST_PATH, path.trim());
      onOpened(overview);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const open = (e: FormEvent) => {
    e.preventDefault();
    void run(() => api.openProject(path));
  };

  const create = (e: FormEvent) => {
    e.preventDefault();
    void run(() => api.createProject(path, name));
  };

  return (
    <div className="picker">
      <h1>KRYPTON</h1>
      <p className="muted">
        Open a project folder, or create a new one. A project holds scope rules, captured
        traffic and the audit log.
      </p>
      <form className="card" onSubmit={open}>
        <label>
          Project folder
          <input
            value={path}
            onChange={(e) => setPath(e.target.value)}
            placeholder="C:\work\shop-test"
            autoFocus
            spellCheck={false}
          />
        </label>
        <div className="row">
          <button type="submit" disabled={busy || !path.trim()}>
            Open
          </button>
        </div>
      </form>
      <form className="card" onSubmit={create}>
        <label>
          New project name
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Shop test" />
        </label>
        <div className="row">
          <button type="submit" disabled={busy || !path.trim() || !name.trim()}>
            Create in the folder above
          </button>
        </div>
      </form>
      {error && (
        <div className="banner error" role="alert">
          {error}
        </div>
      )}
      <p className="muted small">
        Only test applications you own or have written permission to test.
      </p>
    </div>
  );
}
