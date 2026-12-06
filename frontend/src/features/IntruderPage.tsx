import { useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  errorText,
  type AttackType,
  type ExchangeDetail,
  type IntruderSpec,
  type JobLimits,
  type JobRecord,
  type JobResult,
  type PayloadProcessor,
  type PayloadSet,
  type ResultSort,
} from "../lib/api";
import { MessageView } from "./MessageView";
import { RoleSelect } from "./RoleSelect";

/** Marks the start and end of a position in the template. */
const MARKER = "§";
const PAGE = 500;

const ATTACKS: { id: AttackType; label: string; hint: string }[] = [
  { id: "sniper", label: "Sniper", hint: "One set; each position in turn, the others keep their values." },
  { id: "battering_ram", label: "Battering ram", hint: "One set; the same payload in every position." },
  { id: "pitchfork", label: "Pitchfork", hint: "One set per position, advanced together." },
  { id: "cluster_bomb", label: "Cluster bomb", hint: "One set per position, every combination." },
];

/** A payload set as the form edits it. */
interface SetForm {
  kind: "list" | "numbers";
  items: string;
  from: string;
  to: string;
  step: string;
  width: string;
  prefix: string;
  suffix: string;
  replaceFrom: string;
  replaceTo: string;
  /** Decoder steps, separated by commas, such as url-encode. */
  steps: string;
}

const EMPTY_SET: SetForm = {
  kind: "list",
  items: "",
  from: "1",
  to: "10",
  step: "1",
  width: "0",
  prefix: "",
  suffix: "",
  replaceFrom: "",
  replaceTo: "",
  steps: "",
};

export interface IntruderSeed {
  target: string;
  request: string;
}

function positions(template: string): number {
  const markers = template.split(MARKER).length - 1;
  return markers % 2 === 0 ? markers / 2 : -1;
}

function toPayloadSet(form: SetForm): PayloadSet {
  const processors: PayloadProcessor[] = [];
  if (form.prefix) processors.push({ kind: "prefix", text: form.prefix });
  if (form.suffix) processors.push({ kind: "suffix", text: form.suffix });
  if (form.replaceFrom) processors.push({ kind: "replace", from: form.replaceFrom, to: form.replaceTo });
  for (const step of form.steps.split(",").map((s) => s.trim()).filter(Boolean)) {
    processors.push({ kind: "transform", step });
  }
  const source =
    form.kind === "list"
      ? { kind: "list" as const, items: form.items.split(/\r?\n/).filter((l) => l !== "") }
      : {
          kind: "numbers" as const,
          from: Number(form.from),
          to: Number(form.to),
          step: Number(form.step),
          width: Number(form.width),
        };
  return { source, processors };
}

function fromPayloadSet(set: PayloadSet): SetForm {
  const form: SetForm = { ...EMPTY_SET };
  if (set.source.kind === "list") {
    form.kind = "list";
    form.items = set.source.items.join("\n");
  } else {
    form.kind = "numbers";
    form.from = String(set.source.from);
    form.to = String(set.source.to);
    form.step = String(set.source.step);
    form.width = String(set.source.width);
  }
  const steps: string[] = [];
  for (const p of set.processors) {
    if (p.kind === "prefix") form.prefix = p.text;
    if (p.kind === "suffix") form.suffix = p.text;
    if (p.kind === "replace") {
      form.replaceFrom = p.from;
      form.replaceTo = p.to;
    }
    if (p.kind === "transform") steps.push(p.step);
  }
  form.steps = steps.join(", ");
  return form;
}

function lines(text: string): string[] {
  return text.split(/\r?\n/).filter((l) => l.trim() !== "");
}

function SetEditor({ index, form, onChange }: { index: number; form: SetForm; onChange: (f: SetForm) => void }) {
  const set = (patch: Partial<SetForm>) => onChange({ ...form, ...patch });
  return (
    <div className="payload-set">
      <div className="row">
        <strong className="small">Set {index + 1}</strong>
        <select value={form.kind} onChange={(e) => set({ kind: e.target.value as SetForm["kind"] })}>
          <option value="list">List</option>
          <option value="numbers">Numbers</option>
        </select>
      </div>
      {form.kind === "list" ? (
        <textarea
          className="mono tool-input"
          placeholder="One payload per line"
          value={form.items}
          onChange={(e) => set({ items: e.target.value })}
          spellCheck={false}
        />
      ) : (
        <div className="row">
          <label className="small">
            From <input className="narrower" value={form.from} onChange={(e) => set({ from: e.target.value })} />
          </label>
          <label className="small">
            To <input className="narrower" value={form.to} onChange={(e) => set({ to: e.target.value })} />
          </label>
          <label className="small">
            Step <input className="narrower" value={form.step} onChange={(e) => set({ step: e.target.value })} />
          </label>
          <label className="small" title="Pad with zeros to this many digits">
            Width <input className="narrower" value={form.width} onChange={(e) => set({ width: e.target.value })} />
          </label>
        </div>
      )}
      <div className="row wrap">
        <input className="mono" placeholder="Prefix" value={form.prefix} onChange={(e) => set({ prefix: e.target.value })} />
        <input className="mono" placeholder="Suffix" value={form.suffix} onChange={(e) => set({ suffix: e.target.value })} />
        <input
          className="mono"
          placeholder="Replace"
          value={form.replaceFrom}
          onChange={(e) => set({ replaceFrom: e.target.value })}
        />
        <input
          className="mono"
          placeholder="with"
          value={form.replaceTo}
          onChange={(e) => set({ replaceTo: e.target.value })}
        />
        <input
          className="mono grow"
          placeholder="Decoder steps, such as url-encode, base64-encode"
          value={form.steps}
          onChange={(e) => set({ steps: e.target.value })}
        />
      </div>
    </div>
  );
}

function statusLabel(job: JobRecord): string {
  return `${job.status}, ${job.done}/${job.total} sent, ${job.errors} failed`;
}

/** Fills a request template's positions with payloads and sends them as a job. */
export function IntruderPage({ seed }: { seed: IntruderSeed | null }) {
  const [name, setName] = useState("");
  const [target, setTarget] = useState("https://example.com");
  const [template, setTemplate] = useState(`GET /?q=${MARKER}test${MARKER} HTTP/1.1\nHost: example.com\n\n`);
  const [attack, setAttack] = useState<AttackType>("sniper");
  const [sets, setSets] = useState<SetForm[]>([{ ...EMPTY_SET }]);
  const [grepMatch, setGrepMatch] = useState("");
  const [grepExtract, setGrepExtract] = useState("");
  const [raw, setRaw] = useState(false);
  const [role, setRole] = useState<string | null>(null);
  const [limits, setLimits] = useState<JobLimits>({ requests_per_second: 10, concurrency: 4, max_requests: 10000 });
  const [jobs, setJobs] = useState<JobRecord[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [results, setResults] = useState<JobResult[]>([]);
  const [sort, setSort] = useState<ResultSort>("seq");
  const [descending, setDescending] = useState(false);
  const [statusFilter, setStatusFilter] = useState("");
  const [matchedOnly, setMatchedOnly] = useState(false);
  const [offset, setOffset] = useState(0);
  const [detail, setDetail] = useState<ExchangeDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const editor = useRef<HTMLTextAreaElement>(null);
  const handledSeed = useRef<IntruderSeed | null>(null);

  useEffect(() => {
    if (seed && seed !== handledSeed.current) {
      handledSeed.current = seed;
      setTarget(seed.target);
      setTemplate(seed.request);
    }
  }, [seed]);

  const count = positions(template);
  const oneSet = attack === "sniper" || attack === "battering_ram";
  const wantedSets = oneSet ? 1 : Math.max(count, 1);

  // Keep one payload set per position for the attacks that need it.
  useEffect(() => {
    setSets((current) => {
      if (current.length === wantedSets) return current;
      const next = current.slice(0, wantedSets);
      while (next.length < wantedSets) next.push({ ...EMPTY_SET });
      return next;
    });
  }, [wantedSets]);

  const loadJobs = useCallback(() => {
    api.jobs().then(
      (all) => setJobs(all.filter((j) => j.kind === "intruder")),
      (e) => setError(errorText(e)),
    );
  }, []);

  const loadResults = useCallback(() => {
    if (!selected) return;
    const status = statusFilter.trim() === "" ? null : Number(statusFilter);
    api
      .jobResults(selected, sort, descending, Number.isInteger(status) ? status : null, matchedOnly, PAGE, offset)
      .then(setResults, (e) => setError(errorText(e)));
  }, [selected, sort, descending, statusFilter, matchedOnly, offset]);

  useEffect(loadJobs, [loadJobs]);
  useEffect(loadResults, [loadResults]);

  // While a job is running, refresh its progress and results.
  const active = jobs.some((j) => j.status === "running" || j.status === "paused");
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => {
      loadJobs();
      loadResults();
    }, 1000);
    return () => window.clearInterval(timer);
  }, [active, loadJobs, loadResults]);

  const mark = () => {
    const el = editor.current;
    if (!el) return;
    const { selectionStart: start, selectionEnd: end } = el;
    setTemplate(template.slice(0, start) + MARKER + template.slice(start, end) + MARKER + template.slice(end));
    window.requestAnimationFrame(() => {
      el.focus();
      el.setSelectionRange(start + 1, end + 1);
    });
  };

  const spec = (): IntruderSpec => ({
    target: target.trim(),
    template,
    attack,
    payload_sets: sets.map(toPayloadSet),
    grep_match: lines(grepMatch),
    grep_extract: lines(grepExtract),
    raw,
    role,
  });

  const start = async () => {
    try {
      const job = await api.startIntruder(name, spec(), limits);
      setError(null);
      setSelected(job.id);
      setOffset(0);
      setDetail(null);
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
      const s = await api.intruderSpec(id);
      setTarget(s.target);
      setTemplate(s.template);
      setAttack(s.attack);
      setSets(s.payload_sets.map(fromPayloadSet));
      setGrepMatch(s.grep_match.join("\n"));
      setGrepExtract(s.grep_extract.join("\n"));
      setRaw(s.raw);
      setRole(s.role);
      const job = jobs.find((j) => j.id === id);
      if (job) setLimits(job.limits);
    } catch (e) {
      setError(errorText(e));
    }
  };

  const showResult = async (r: JobResult) => {
    if (!r.exchange) {
      setDetail(null);
      return;
    }
    try {
      setDetail(await api.getExchange(r.exchange));
    } catch (e) {
      setError(errorText(e));
    }
  };

  const sortBy = (column: ResultSort) => {
    if (sort === column) {
      setDescending(!descending);
    } else {
      setSort(column);
      setDescending(column !== "seq");
    }
    setOffset(0);
  };

  const header = (column: ResultSort, label: string) => (
    <th>
      <button className="link" onClick={() => sortBy(column)}>
        {label}
        {sort === column ? (descending ? " (high first)" : " (low first)") : ""}
      </button>
    </th>
  );

  const job = jobs.find((j) => j.id === selected) ?? null;
  const matchTerms = lines(grepMatch);
  const setLimit = (patch: Partial<JobLimits>) => setLimits({ ...limits, ...patch });

  return (
    <section className="tool-page">
      <div className="pane">
        <div className="toolbar">
          <strong>Intruder</strong>
          <span className="muted small">
            Mark positions with pairs of {MARKER}. Every request is checked against scope and kept in history.
          </span>
        </div>
        {error && <div className="banner error">{error}</div>}
        <div className="row pad">
          <input className="grow mono" placeholder="Target, such as https://shop.example" value={target} onChange={(e) => setTarget(e.target.value)} />
          <input placeholder="Job name" value={name} onChange={(e) => setName(e.target.value)} />
          <select value={attack} onChange={(e) => setAttack(e.target.value as AttackType)} title={ATTACKS.find((a) => a.id === attack)?.hint}>
            {ATTACKS.map((a) => (
              <option key={a.id} value={a.id}>
                {a.label}
              </option>
            ))}
          </select>
          <button onClick={mark} title="Wrap the selected text in markers">
            Add {MARKER}
          </button>
          <button className="subtle" onClick={() => setTemplate(template.split(MARKER).join(""))}>
            Clear {MARKER}
          </button>
        </div>
        <textarea
          ref={editor}
          className="mono tool-input intruder-template"
          value={template}
          onChange={(e) => setTemplate(e.target.value)}
          spellCheck={false}
          aria-label="Request template"
        />
        <div className="row pad small">
          <span className={count < 0 ? "error-text" : "muted"}>
            {count < 0 ? `An odd number of ${MARKER} markers` : `${count} position${count === 1 ? "" : "s"}`}
          </span>
          <span className="muted">{ATTACKS.find((a) => a.id === attack)?.hint}</span>
          <span className="grow" />
          <RoleSelect value={role} onChange={setRole} />
          <label className="check" title="Send line endings and Content-Length exactly as written">
            <input type="checkbox" checked={raw} onChange={(e) => setRaw(e.target.checked)} />
            Raw
          </label>
        </div>
      </div>

      <div className="pane">
        <div className="toolbar">
          <strong>Payloads</strong>
          <span className="muted small">Processors run in order: prefix, suffix, replace, then Decoder steps.</span>
        </div>
        <div className="pad">
          {sets.map((form, i) => (
            <SetEditor key={i} index={i} form={form} onChange={(f) => setSets(sets.map((s, j) => (j === i ? f : s)))} />
          ))}
        </div>
      </div>

      <div className="pane">
        <div className="toolbar">
          <strong>Grep and limits</strong>
        </div>
        <div className="row pad">
          <textarea
            className="mono tool-input grow"
            placeholder="Flag responses containing (one per line, any case)"
            value={grepMatch}
            onChange={(e) => setGrepMatch(e.target.value)}
            spellCheck={false}
          />
          <textarea
            className="mono tool-input grow"
            placeholder="Extract the first group of (one regex per line)"
            value={grepExtract}
            onChange={(e) => setGrepExtract(e.target.value)}
            spellCheck={false}
          />
        </div>
        <div className="row pad">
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
            />{" "}
            requests
          </label>
          <span className="grow" />
          <button onClick={() => void start()} disabled={count < 1 || !target.trim()}>
            Start attack
          </button>
        </div>
      </div>

      <div className="pane">
        <div className="toolbar">
          <strong>Attacks</strong>
          <span className="grow" />
          <button className="subtle" onClick={loadJobs}>
            Refresh
          </button>
        </div>
        {jobs.length === 0 ? (
          <p className="muted pad">No attacks yet.</p>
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
                    setDetail(null);
                  }}
                >
                  <td className="mono small">{j.created_at.slice(0, 19).replace("T", " ")}</td>
                  <td>{j.name}</td>
                  <td>
                    <progress max={Math.max(j.total, 1)} value={j.done} /> {statusLabel(j)}
                  </td>
                  <td className="row">
                    {j.status === "running" && <button onClick={() => void control(j.id, "pause")}>Pause</button>}
                    {j.status === "paused" && <button onClick={() => void control(j.id, "resume")}>Resume</button>}
                    {(j.status === "running" || j.status === "paused") && (
                      <button className="subtle" onClick={() => void control(j.id, "cancel")}>
                        Cancel
                      </button>
                    )}
                    <button className="subtle" onClick={() => void loadSettings(j.id)} title="Fill the form with this attack's settings">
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
            <span className="muted small">{statusLabel(job)}</span>
            {job.error && <span className="error-text small">{job.error}</span>}
            <span className="grow" />
            <input
              className="narrower"
              placeholder="Status"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setOffset(0);
              }}
            />
            <label className="check">
              <input
                type="checkbox"
                checked={matchedOnly}
                onChange={(e) => {
                  setMatchedOnly(e.target.checked);
                  setOffset(0);
                }}
              />
              Matched only
            </label>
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
                  {header("seq", "#")}
                  <th>Payloads</th>
                  {header("status", "Status")}
                  {header("length", "Length")}
                  {header("time", "Time")}
                  {matchTerms.map((t, i) => (
                    <th key={`m${i}`}>{t}</th>
                  ))}
                  <th>Extracted</th>
                  <th>Error</th>
                </tr>
              </thead>
              <tbody>
                {results.map((r) => (
                  <tr
                    key={r.seq}
                    className={detail?.summary.id === r.exchange ? "selected" : undefined}
                    onClick={() => void showResult(r)}
                  >
                    <td className="mono">{r.seq}</td>
                    <td className="mono url" title={r.payloads.join(" | ")}>
                      {r.payloads.join(" | ")}
                    </td>
                    <td className="mono">{r.status ?? ""}</td>
                    <td className="mono">{r.length ?? ""}</td>
                    <td className="mono">{r.duration_ms === null ? "" : `${r.duration_ms} ms`}</td>
                    {matchTerms.map((_, i) => (
                      <td key={`m${i}`}>{r.matches[i] ? "yes" : ""}</td>
                    ))}
                    <td className="mono">{r.extracts.filter((x) => x !== null).join(", ")}</td>
                    <td className="muted small">{r.error ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {results.length === 0 && <p className="muted pad">No results yet.</p>}
          </div>
        </div>
      )}

      {detail && (
        <div className="pane">
          <div className="toolbar">
            <span className="mono ellipsis">
              {detail.summary.method} {detail.summary.url}
            </span>
          </div>
          <div className="row intruder-detail">
            <MessageView title="Request" message={detail.request} />
            <MessageView title="Response" message={detail.response} />
          </div>
        </div>
      )}
    </section>
  );
}
