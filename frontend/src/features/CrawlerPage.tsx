import { useCallback, useEffect, useState } from "react";
import { RoleSelect } from "./RoleSelect";
import { api, errorText, type CrawlSpec, type JobLimits, type JobRecord, type JobResult } from "../lib/api";

const DEFAULT_EXCLUDE = "(?i)log-?out|sign-?out|log-?off";
const PAGE = 500;

function lines(text: string): string[] {
  return text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
}

/** Follows links, forms, scripts and API documents from in-scope URLs. */
export function CrawlerPage({ onOpenSiteMap }: { onOpenSiteMap: () => void }) {
  const [name, setName] = useState("");
  const [seeds, setSeeds] = useState("");
  const [depth, setDepth] = useState(5);
  const [headers, setHeaders] = useState("");
  const [exclude, setExclude] = useState(DEFAULT_EXCLUDE);
  const [wellKnown, setWellKnown] = useState(true);
  const [graphql, setGraphql] = useState(false);
  const [role, setRole] = useState<string | null>(null);
  const [limits, setLimits] = useState<JobLimits>({ requests_per_second: 10, concurrency: 4, max_requests: 10000 });
  const [jobs, setJobs] = useState<JobRecord[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [results, setResults] = useState<JobResult[]>([]);
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [browsing, setBrowsing] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [discoverBase, setDiscoverBase] = useState("");
  const [extensions, setExtensions] = useState("");
  const [words, setWords] = useState("");

  const browse = async () => {
    setBrowsing(true);
    setNote("A headless browser is opening the pages; this takes a moment per page.");
    try {
      const r = await api.browse(lines(seeds), depth, limits.max_requests, role);
      const blocked = Object.entries(r.blocked_hosts)
        .map(([host, n]) => `${host} (${n})`)
        .join(", ");
      setNote(
        `Opened ${r.pages} pages; ${r.requests} requests recorded, ${r.links_found} links found.` +
          (blocked ? ` Blocked as out of scope: ${blocked}.` : "") +
          (r.https_recorded ? "" : " HTTPS was not recorded: create a CA to decrypt it."),
      );
      setError(null);
    } catch (e) {
      setNote(null);
      setError(errorText(e));
    } finally {
      setBrowsing(false);
    }
  };

  const loadJobs = useCallback(() => {
    api.jobs().then(
      (all) => setJobs(all.filter((j) => j.kind === "crawl" || j.kind === "discover")),
      (e) => setError(errorText(e)),
    );
  }, []);

  const selectedJob = jobs.find((j) => j.id === selected) ?? null;
  const discovering = selectedJob?.kind === "discover";
  const loadResults = useCallback(() => {
    if (!selected) return;
    // A discovery's results are mostly names that are not there; show the
    // ones found.
    api
      .jobResults(selected, "seq", false, null, discovering, PAGE, offset)
      .then(setResults, (e) => setError(errorText(e)));
  }, [selected, offset, discovering]);

  useEffect(loadJobs, [loadJobs]);
  useEffect(loadResults, [loadResults]);

  const active = jobs.some((j) => j.status === "running" || j.status === "paused");
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => {
      loadJobs();
      loadResults();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [active, loadJobs, loadResults]);

  const spec = (): CrawlSpec => ({
    seeds: lines(seeds),
    max_depth: depth,
    headers: lines(headers),
    exclude: lines(exclude),
    well_known: wellKnown,
    graphql,
    role,
  });

  const start = async () => {
    try {
      const job = await api.startCrawl(name, spec(), limits);
      setError(null);
      setSelected(job.id);
      setOffset(0);
      loadJobs();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const discover = async () => {
    try {
      const job = await api.startDiscover(
        name,
        {
          base: discoverBase.trim(),
          words: lines(words),
          extensions: extensions
            .split(",")
            .map((e) => e.trim())
            .filter(Boolean),
          max_depth: 2,
          role,
        },
        limits,
      );
      setError(null);
      setSelected(job.id);
      setOffset(0);
      loadJobs();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const control = async (id: string, action: "pause" | "resume" | "cancel") => {
    try {
      await api.controlJob(id, action);
      loadJobs();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const loadSettings = async (id: string) => {
    try {
      const s = await api.crawlSpec(id);
      setSeeds(s.seeds.join("\n"));
      setDepth(s.max_depth);
      setHeaders(s.headers.join("\n"));
      setExclude(s.exclude.join("\n"));
      setWellKnown(s.well_known);
      setGraphql(s.graphql);
      setRole(s.role);
      const job = jobs.find((j) => j.id === id);
      if (job) setLimits(job.limits);
    } catch (e) {
      setError(errorText(e));
    }
  };

  const setLimit = (patch: Partial<JobLimits>) => setLimits({ ...limits, ...patch });
  const job = selectedJob;

  return (
    <section className="tool-page">
      <div className="pane">
        <div className="toolbar">
          <strong>Crawler</strong>
          <span className="muted small">
            Follows links, GET forms, paths in scripts, robots.txt, sitemaps and OpenAPI documents, in scope only.
            Forms that post are never submitted.
          </span>
        </div>
        {error && <div className="banner error">{error}</div>}
        <div className="row pad">
          <textarea
            className="mono tool-input grow"
            placeholder="URLs to start from, one per line"
            value={seeds}
            onChange={(e) => setSeeds(e.target.value)}
            spellCheck={false}
          />
          <textarea
            className="mono tool-input grow"
            placeholder="Headers for every request, such as Cookie: session=..."
            value={headers}
            onChange={(e) => setHeaders(e.target.value)}
            spellCheck={false}
          />
        </div>
        <div className="row pad">
          <textarea
            className="mono tool-input grow"
            placeholder="Skip URLs matching (one regex per line)"
            value={exclude}
            onChange={(e) => setExclude(e.target.value)}
            spellCheck={false}
          />
        </div>
        <div className="row wrap pad">
          <input placeholder="Job name" value={name} onChange={(e) => setName(e.target.value)} />
          <label className="small">
            Depth{" "}
            <input className="narrower" type="number" min={0} value={depth} onChange={(e) => setDepth(Number(e.target.value))} />
          </label>
          <label className="small" title="At most 50">
            Per second{" "}
            <input
              className="narrower"
              type="number"
              min={0.1}
              step={0.5}
              value={limits.requests_per_second}
              onChange={(e) => setLimit({ requests_per_second: Number(e.target.value) })}
            />
          </label>
          <label className="small" title="At most 20">
            At once{" "}
            <input
              className="narrower"
              type="number"
              min={1}
              value={limits.concurrency}
              onChange={(e) => setLimit({ concurrency: Number(e.target.value) })}
            />
          </label>
          <label className="small" title="At most 100000">
            Up to{" "}
            <input
              className="narrow"
              type="number"
              min={1}
              value={limits.max_requests}
              onChange={(e) => setLimit({ max_requests: Number(e.target.value) })}
            />
          </label>
          <label className="check" title="robots.txt, sitemap.xml and common OpenAPI paths on each origin">
            <input type="checkbox" checked={wellKnown} onChange={(e) => setWellKnown(e.target.checked)} />
            Well-known files
          </label>
          <label className="check" title="Sends one POST to each path ending in /graphql">
            <input type="checkbox" checked={graphql} onChange={(e) => setGraphql(e.target.checked)} />
            GraphQL introspection
          </label>
          <RoleSelect value={role} onChange={setRole} />
          <span className="grow" />
          <button onClick={() => void start()} disabled={lines(seeds).length === 0}>
            Start crawl
          </button>
          <button
            className="subtle"
            onClick={() => void browse()}
            disabled={lines(seeds).length === 0 || browsing}
            title="Open the pages in a headless Chrome or Edge, for links and API calls made by scripts"
          >
            {browsing ? "Browsing..." : "Crawl with a browser"}
          </button>
        </div>
        {note && <div className="banner">{note}</div>}
        <div className="toolbar">
          <strong className="small">Discover content</strong>
          <span className="muted small">
            Asks a folder for names from a list, after learning how it answers a name that is not there, and lists
            only answers that differ.
          </span>
        </div>
        <div className="row wrap pad">
          <input
            className="mono grow"
            placeholder="Folder to start in, such as https://app.example/"
            value={discoverBase}
            onChange={(e) => setDiscoverBase(e.target.value)}
          />
          <input
            className="narrow"
            placeholder="Extensions: php,bak"
            value={extensions}
            onChange={(e) => setExtensions(e.target.value)}
          />
          <button onClick={() => void discover()} disabled={!discoverBase.trim()}>
            Discover
          </button>
        </div>
        <div className="row pad">
          <textarea
            className="mono tool-input grow"
            placeholder="Names to try, one per line; empty uses the built-in list"
            value={words}
            onChange={(e) => setWords(e.target.value)}
            spellCheck={false}
          />
        </div>
      </div>

      <div className="pane">
        <div className="toolbar">
          <strong>Crawls</strong>
          <span className="grow" />
          <button className="subtle" onClick={onOpenSiteMap}>
            Open site map
          </button>
          <button className="subtle" onClick={loadJobs}>
            Refresh
          </button>
        </div>
        {jobs.length === 0 ? (
          <p className="muted pad">No crawls yet.</p>
        ) : (
          <table>
            <tbody>
              {jobs.map((j) => (
                <tr
                  key={j.id}
                  className={j.id === selected ? "selected" : undefined}
                  onClick={() => {
                    setSelected(j.id);
                    setOffset(0);
                  }}
                >
                  <td className="mono small">{j.created_at.slice(0, 19).replace("T", " ")}</td>
                  <td>{j.name}</td>
                  <td>
                    {j.status}, {j.done} sent of {j.total} found, {j.errors} failed
                  </td>
                  <td className="row">
                    {j.status === "running" && <button onClick={() => void control(j.id, "pause")}>Pause</button>}
                    {j.status === "paused" && <button onClick={() => void control(j.id, "resume")}>Resume</button>}
                    {(j.status === "running" || j.status === "paused") && (
                      <button className="subtle" onClick={() => void control(j.id, "cancel")}>
                        Cancel
                      </button>
                    )}
                    <button className="subtle" onClick={() => void loadSettings(j.id)}>
                      Load settings
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {job && (
        <div className="pane">
          <div className="toolbar">
            <strong>{job.name}</strong>
            {job.error && <span className="error-text small">{job.error}</span>}
            <span className="grow" />
            <button className="subtle" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
              Previous
            </button>
            <button className="subtle" disabled={results.length < PAGE} onClick={() => setOffset(offset + PAGE)}>
              Next
            </button>
          </div>
          <div className="table-wrap results">
            <table className="traffic">
              <thead>
                <tr>
                  <th>#</th>
                  <th>{discovering ? "Found" : "Request"}</th>
                  <th>Status</th>
                  <th>Length</th>
                  <th>Time</th>
                  <th>Error</th>
                </tr>
              </thead>
              <tbody>
                {results.map((r) => (
                  <tr key={r.seq}>
                    <td className="mono">{r.seq}</td>
                    <td className="mono url" title={discovering ? r.payloads[3] : r.payloads[0]}>
                      {discovering ? r.payloads[3] : r.payloads[0]}
                    </td>
                    <td className="mono">{r.status ?? ""}</td>
                    <td className="mono">{r.length ?? ""}</td>
                    <td className="mono">{r.duration_ms === null ? "" : `${r.duration_ms} ms`}</td>
                    <td className="muted small">{r.error ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {results.length === 0 && (
              <p className="muted pad">{discovering ? "Nothing found yet." : "Nothing sent yet."}</p>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
