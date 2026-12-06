import { useCallback, useEffect, useState } from "react";
import { api, errorText, type Overview } from "./lib/api";
import { ProjectPicker } from "./features/ProjectPicker";
import { Dashboard } from "./features/Dashboard";
import { ProxyPage } from "./features/ProxyPage";
import { InterceptPage } from "./features/InterceptPage";
import { TrafficPage } from "./features/TrafficPage";
import { SiteMapPage } from "./features/SiteMapPage";
import { ScopePage } from "./features/ScopePage";
import { RepeaterPage, type RepeaterSeed } from "./features/RepeaterPage";
import { AuditPage } from "./features/AuditPage";
import { DecoderPage } from "./features/DecoderPage";
import { ComparerPage } from "./features/ComparerPage";
import { RulesPage } from "./features/RulesPage";
import { IntruderPage, type IntruderSeed } from "./features/IntruderPage";
import { CrawlerPage } from "./features/CrawlerPage";
import { RolesPage } from "./features/RolesPage";
import { AccessPage } from "./features/AccessPage";
import { AgentPage } from "./features/AgentPage";
import { FindingsPage } from "./features/FindingsPage";

type Page =
  | "dashboard"
  | "proxy"
  | "intercept"
  | "traffic"
  | "sitemap"
  | "scope"
  | "repeater"
  | "intruder"
  | "crawler"
  | "roles"
  | "access"
  | "findings"
  | "agent"
  | "decoder"
  | "comparer"
  | "rules"
  | "audit";

const PAGES: { id: Page; label: string }[] = [
  { id: "dashboard", label: "Dashboard" },
  { id: "proxy", label: "Proxy" },
  { id: "intercept", label: "Intercept" },
  { id: "traffic", label: "Traffic" },
  { id: "sitemap", label: "Site map" },
  { id: "scope", label: "Scope" },
  { id: "repeater", label: "Repeater" },
  { id: "intruder", label: "Intruder" },
  { id: "crawler", label: "Crawler" },
  { id: "roles", label: "Roles" },
  { id: "access", label: "Access control" },
  { id: "findings", label: "Findings" },
  { id: "agent", label: "Agent" },
  { id: "decoder", label: "Decoder" },
  { id: "comparer", label: "Comparer" },
  { id: "rules", label: "Match and replace" },
  { id: "audit", label: "Audit log" },
];

export function App() {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [page, setPage] = useState<Page>("dashboard");
  const [seed, setSeed] = useState<RepeaterSeed | null>(null);
  const [intruderSeed, setIntruderSeed] = useState<IntruderSeed | null>(null);
  const [trafficFocus, setTrafficFocus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Ctrl+1 to Ctrl+9 switch to the first nine pages.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!e.ctrlKey || e.altKey || e.shiftKey) return;
      const index = Number(e.key) - 1;
      if (index >= 0 && index < PAGES.length) {
        e.preventDefault();
        setPage(PAGES[index].id);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const sendToRepeater = useCallback((next: RepeaterSeed) => {
    setSeed(next);
    setPage("repeater");
  }, []);

  const sendToIntruder = useCallback((next: IntruderSeed) => {
    setIntruderSeed(next);
    setPage("intruder");
  }, []);

  const close = async () => {
    try {
      await api.closeProject();
      setOverview(null);
      setPage("dashboard");
    } catch (e) {
      setError(errorText(e));
    }
  };

  if (!overview) {
    return <ProjectPicker onOpened={setOverview} />;
  }

  return (
    <div className="shell">
      <nav className="sidebar" aria-label="Main">
        <div className="brand">KRYPTON</div>
        <div className="project-name" title={overview.path}>
          {overview.project.name}
        </div>
        {PAGES.map((p, i) => (
          <button
            key={p.id}
            className={p.id === page ? "nav-item active" : "nav-item"}
            onClick={() => setPage(p.id)}
            title={i < 9 ? `Ctrl+${i + 1}` : undefined}
          >
            {p.label}
          </button>
        ))}
        <div className="spacer" />
        <button className="nav-item subtle" onClick={close}>
          Close project
        </button>
      </nav>
      <main className="content">
        {error && (
          <div className="banner error" role="alert">
            {error}
            <button className="link" onClick={() => setError(null)}>
              Dismiss
            </button>
          </div>
        )}
        {page === "dashboard" && <Dashboard overview={overview} onRefresh={setOverview} />}
        {page === "proxy" && <ProxyPage />}
        {page === "intercept" && <InterceptPage />}
        {page === "traffic" && <TrafficPage onSendToRepeater={sendToRepeater} onSendToIntruder={sendToIntruder} focus={trafficFocus} />}
        {page === "sitemap" && <SiteMapPage onSendToRepeater={sendToRepeater} />}
        {page === "scope" && <ScopePage />}
        {page === "repeater" && <RepeaterPage seed={seed} />}
        {page === "intruder" && <IntruderPage seed={intruderSeed} />}
        {page === "roles" && <RolesPage />}
        {page === "access" && <AccessPage />}
        {page === "findings" && (
          <FindingsPage
            onOpenExchange={(id) => {
              setTrafficFocus(id);
              setPage("traffic");
            }}
          />
        )}
        {page === "agent" && (
          <AgentPage
            onOpenExchange={(id) => {
              setTrafficFocus(id);
              setPage("traffic");
            }}
          />
        )}
        {page === "crawler" && <CrawlerPage onOpenSiteMap={() => setPage("sitemap")} />}
        {page === "decoder" && <DecoderPage />}
        {page === "comparer" && <ComparerPage />}
        {page === "rules" && <RulesPage />}
        {page === "audit" && <AuditPage />}
      </main>
    </div>
  );
}
