import { useCallback, useEffect, useRef, useState } from "react";
import { api, errorText, type RepeaterTab, type Workspace } from "../lib/api";
import { CollectionsPanel, VariablesPanel } from "./RepeaterPanels";
import { TabEditor } from "./TabEditor";

export interface RepeaterSeed {
  target: string;
  request: string;
  parent: string | null;
}

const EXAMPLE_TARGET = "https://example.com";
const EXAMPLE = "GET / HTTP/1.1\nHost: example.com\nUser-Agent: KRYPTON\n\n";
/** How long after the last edit a tab is saved. */
const SAVE_DELAY_MS = 500;

type Panel = "none" | "collections" | "variables";

export function RepeaterPage({ seed }: { seed: RepeaterSeed | null }) {
  const [workspace, setWorkspace] = useState<Workspace | null>(null);
  const [active, setActive] = useState<string | null>(null);
  const [panel, setPanel] = useState<Panel>("none");
  const [renaming, setRenaming] = useState<{ id: string; name: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const timers = useRef(new Map<string, number>());
  const pending = useRef(new Map<string, RepeaterTab>());
  const handledSeed = useRef<RepeaterSeed | null>(null);

  const reload = useCallback(async () => {
    const w = await api.repeaterWorkspace();
    setWorkspace(w);
    return w;
  }, []);

  const fail = (e: unknown) => setError(errorText(e));

  /** Saves a tab now if it has an edit waiting. */
  const flush = useCallback(async (id: string) => {
    const timer = timers.current.get(id);
    if (timer !== undefined) window.clearTimeout(timer);
    timers.current.delete(id);
    const tab = pending.current.get(id);
    pending.current.delete(id);
    if (tab) await api.saveRepeaterTab(tab);
  }, []);

  useEffect(() => {
    reload().then((w) => {
      setActive((current) => current ?? w.tabs.find((t) => t.open)?.id ?? null);
    }, fail);
    // Edits still waiting when the page is left are saved straight away.
    const ids = pending.current;
    return () => {
      for (const id of [...ids.keys()]) void flush(id).catch(() => undefined);
    };
  }, [reload, flush]);

  // A request sent here from Traffic or the site map opens in a new tab.
  useEffect(() => {
    if (!seed || handledSeed.current === seed) return;
    handledSeed.current = seed;
    api
      .newRepeaterTab(seed.target, seed.request, seed.parent)
      .then(async (tab) => {
        await reload();
        setActive(tab.id);
      })
      .catch(fail);
  }, [seed, reload]);

  const update = (tab: RepeaterTab) => {
    setWorkspace((w) => w && { ...w, tabs: w.tabs.map((t) => (t.id === tab.id ? tab : t)) });
    pending.current.set(tab.id, tab);
    const old = timers.current.get(tab.id);
    if (old !== undefined) window.clearTimeout(old);
    timers.current.set(
      tab.id,
      window.setTimeout(() => void flush(tab.id).then(() => setError(null), fail), SAVE_DELAY_MS),
    );
  };

  const newTab = async () => {
    try {
      const tab = await api.newRepeaterTab(EXAMPLE_TARGET, EXAMPLE, null);
      await reload();
      setActive(tab.id);
    } catch (e) {
      fail(e);
    }
  };

  const closeTab = async (id: string) => {
    try {
      await flush(id);
      await api.closeRepeaterTab(id);
      const w = await reload();
      if (active === id) setActive(w.tabs.find((t) => t.open)?.id ?? null);
    } catch (e) {
      fail(e);
    }
  };

  const openSaved = async (tab: RepeaterTab) => {
    try {
      if (!tab.open) await api.openRepeaterTab(tab.id);
      await reload();
      setActive(tab.id);
    } catch (e) {
      fail(e);
    }
  };

  const rename = async () => {
    if (!renaming || !workspace) return;
    const tab = workspace.tabs.find((t) => t.id === renaming.id);
    setRenaming(null);
    if (!tab || tab.name === renaming.name) return;
    try {
      await flush(tab.id);
      await api.saveRepeaterTab({ ...tab, name: renaming.name });
      await reload();
    } catch (e) {
      fail(e);
    }
  };

  const openTabs = workspace?.tabs.filter((t) => t.open) ?? [];
  const current = openTabs.find((t) => t.id === active) ?? null;
  const toggle = (p: Panel) => setPanel(panel === p ? "none" : p);

  return (
    <section className="repeater">
      <div className="tabstrip" role="tablist">
        {openTabs.map((t) => (
          <div key={t.id} className={t.id === active ? "tab active" : "tab"}>
            {renaming?.id === t.id ? (
              <input
                autoFocus
                value={renaming.name}
                onChange={(e) => setRenaming({ id: t.id, name: e.target.value })}
                onBlur={() => void rename()}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void rename();
                  if (e.key === "Escape") setRenaming(null);
                }}
                aria-label="Tab name"
              />
            ) : (
              <button
                role="tab"
                aria-selected={t.id === active}
                onClick={() => setActive(t.id)}
                onDoubleClick={() => setRenaming({ id: t.id, name: t.name })}
                title={t.collection ? "Saved in a collection. Double-click to rename." : "Double-click to rename"}
              >
                {t.name}
                {t.collection && <span className="saved-mark">saved</span>}
              </button>
            )}
            <button className="close" onClick={() => void closeTab(t.id)} aria-label={`Close ${t.name}`}>
              x
            </button>
          </div>
        ))}
        <button className="subtle new-tab" onClick={() => void newTab()} title="New tab">
          New tab
        </button>
        <span className="grow" />
        <button
          className={panel === "collections" ? "" : "subtle"}
          onClick={() => toggle("collections")}
        >
          Collections
        </button>
        <button className={panel === "variables" ? "" : "subtle"} onClick={() => toggle("variables")}>
          Variables
        </button>
      </div>
      {error && (
        <div className="banner error">
          {error}
          <button className="link" onClick={() => setError(null)}>
            Dismiss
          </button>
        </div>
      )}
      {panel === "collections" && workspace && (
        <CollectionsPanel
          collections={workspace.collections}
          tabs={workspace.tabs}
          onOpen={(t) => void openSaved(t)}
          onChanged={() => void reload().catch(fail)}
        />
      )}
      {panel === "variables" && <VariablesPanel />}
      {current && workspace ? (
        <TabEditor tab={current} collections={workspace.collections} onChange={update} />
      ) : (
        workspace && (
          <p className="muted pad">
            No tabs open. Start a <button className="link" onClick={() => void newTab()}>new tab</button>
            , open one from Collections, or send a request here from Traffic or the site map.
          </p>
        )
      )}
    </section>
  );
}
