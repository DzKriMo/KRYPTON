// Typed wrappers over the desktop app's Tauri commands. The Rust side owns
// all behaviour; this file only describes the shapes that cross the bridge.

import { invoke } from "@tauri-apps/api/core";

export interface ProjectInfo {
  id: string;
  name: string;
  schema_version: number;
  created_at: string;
}

export interface Overview {
  project: ProjectInfo;
  path: string;
  scope_version: number;
  scope_rules: number;
  exchanges: number;
  in_scope_exchanges: number;
}

export interface ExchangeSummary {
  id: string;
  source: string;
  method: string;
  url: string;
  host: string;
  port: number;
  protocol: string;
  status: number | null;
  inScope: boolean;
  startedAt: string;
  durationMs: number | null;
  requestSize: number;
  responseSize: number | null;
  error: string | null;
  parent: string | null;
}

export interface Message {
  text: string;
  binary: boolean;
  size: number;
  storedTruncated: boolean;
  displayTruncated: boolean;
  redactedHeaders: number;
}

export interface ExchangeDetail {
  summary: ExchangeSummary;
  request: Message | null;
  /** The client's request, if it was changed before sending (edited while
   * held, rewritten by rules, or a WebSocket compression offer removed). */
  originalRequest: Message | null;
  response: Message | null;
  /** The server's response, if rules changed it before the client got it. */
  originalResponse: Message | null;
  /** Match-and-replace rules that changed the exchange, and notes. */
  rewrites: string[];
}

export type RewriteAction =
  | { kind: "replace_in_head"; pattern: string; replacement: string; regex: boolean }
  | { kind: "replace_in_body"; pattern: string; replacement: string; regex: boolean }
  | { kind: "set_header"; name: string; value: string }
  | { kind: "remove_header"; name: string };

/** Field names follow the domain types (snake_case). */
export interface RewriteRule {
  id: string;
  name: string;
  enabled: boolean;
  target: "request" | "response";
  action: RewriteAction;
  in_scope_only: boolean;
}

export type AttackType = "sniper" | "battering_ram" | "pitchfork" | "cluster_bomb";

export type PayloadSource =
  | { kind: "list"; items: string[] }
  | { kind: "numbers"; from: number; to: number; step: number; width: number };

export type PayloadProcessor =
  | { kind: "prefix"; text: string }
  | { kind: "suffix"; text: string }
  | { kind: "replace"; from: string; to: string }
  | { kind: "transform"; step: string };

export interface PayloadSet {
  source: PayloadSource;
  processors: PayloadProcessor[];
}

/** Field names follow the domain types (snake_case). */
export interface IntruderSpec {
  target: string;
  template: string;
  attack: AttackType;
  payload_sets: PayloadSet[];
  grep_match: string[];
  grep_extract: string[];
  raw: boolean;
  role: string | null;
}

export type ExtractFrom =
  | { kind: "header"; name: string }
  | { kind: "cookie"; name: string }
  | { kind: "body"; pattern: string };

/** Field names follow the domain types (snake_case). */
export interface RoleDefinition {
  name: string;
  headers: string[];
  login: { target: string; request: string; raw: boolean; prepare?: string | null } | null;
  extract: { name: string; from: ExtractFrom }[];
  relogin: { statuses: number[]; body_match: string | null };
}

export interface Role {
  definition: RoleDefinition;
  state: {
    /** Values are "(hidden)" unless the role was revealed. */
    cookies: Record<string, string>;
    values: Record<string, string>;
    generation: number;
    logged_in_at: string | null;
  };
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type FindingStatus = "open" | "confirmed" | "false_positive" | "fixed";

/** Field names follow the domain types (snake_case). */
export interface Finding {
  id: string;
  check: string;
  title: string;
  severity: Severity;
  confidence: "tentative" | "firm" | "certain";
  host: string;
  location: string;
  detail: string;
  description: string;
  remediation: string;
  reproduction: string[];
  evidence: { exchange: string | null; part: string; snippet: string }[];
  count: number;
  status: FindingStatus;
  first_seen: string;
  last_seen: string;
}

/** A WebAssembly plugin's manifest (ADR 0026). */
export interface PluginManifest {
  id: string;
  name: string;
  version: string;
  description: string;
  author: string;
  license: string;
  api: number;
  kind: string;
  permissions: string[];
  limits: { fuel: number; memory_mb: number };
}

export interface PluginInfo {
  manifest: PluginManifest;
  sha256: string;
  enabled: boolean;
  installed_by: string;
  installed_at: string;
}

/** How much history a project keeps (ADR 0024). */
export interface RetentionPolicy {
  max_age_days: number | null;
  out_of_scope_days: number | null;
  max_exchanges: number | null;
}

/** A test plan an AI client proposed (ADR 0021). */
export interface PlanView {
  id: string;
  title: string;
  rationale: string;
  steps: ({ kind: "crawl" | "scan" | "access"; spec: Record<string, unknown> })[];
  budget: { max_requests: number; requests_per_second: number; concurrency: number; hours: number };
  status: "proposed" | "approved" | "rejected";
  proposed_by: string;
  proposed_at: string;
  decided_by: string | null;
  decided_at: string | null;
  expires_at: string | null;
  runs: { step: number; job: string }[];
  used_requests: number;
  remaining_requests: number;
  expired: boolean;
  pending_steps: number[];
}

/** Something an AI client suspects; not a finding until a person promotes it. */
export interface Hypothesis {
  id: string;
  title: string;
  class: string;
  host: string;
  location: string;
  reasoning: string;
  status: "open" | "testing" | "supported" | "refuted" | "promoted";
  evidence: string[];
  notes: string[];
  author: string;
  created_at: string;
  updated_at: string;
  finding: string | null;
}

export interface AccessSpec {
  exchanges: string[];
  roles: string[];
  anonymous: boolean;
  include_unsafe: boolean;
}

export type AccessVerdict = "same" | "similar" | "denied" | "different" | "failed";

export interface AccessRow {
  exchange: string;
  method: string;
  url: string;
  original_status: number | null;
  cells: {
    role: string;
    status: number | null;
    length: number | null;
    verdict: AccessVerdict;
    exchange: string | null;
  }[];
}

export interface CrawlSpec {
  seeds: string[];
  max_depth: number;
  headers: string[];
  exclude: string[];
  well_known: boolean;
  graphql: boolean;
  role: string | null;
}

export interface JobLimits {
  requests_per_second: number;
  concurrency: number;
  max_requests: number;
}

export type JobStatus = "running" | "paused" | "cancelled" | "finished" | "failed" | "interrupted";

export interface JobRecord {
  id: string;
  kind: string;
  name: string;
  status: JobStatus;
  total: number;
  done: number;
  errors: number;
  limits: JobLimits;
  actor: string;
  created_at: string;
  finished_at: string | null;
  error: string | null;
}

export interface JobResult {
  seq: number;
  exchange: string | null;
  payloads: string[];
  status: number | null;
  length: number | null;
  duration_ms: number | null;
  error: string | null;
  matches: boolean[];
  extracts: (string | null)[];
}

export type ResultSort = "seq" | "status" | "length" | "time";

export interface WsMessage {
  seq: number;
  direction: "client_to_server" | "server_to_client";
  kind: "text" | "binary" | "close" | "ping" | "pong" | "other";
  text: string;
  binary: boolean;
  size: number;
  storedTruncated: boolean;
  displayTruncated: boolean;
  compressed: boolean;
  injected: boolean;
  at: string;
}

export interface WebSocketView {
  messages: WsMessage[];
  total: number;
  /** True while the connection is open through the running proxy. */
  live: boolean;
}

export interface Count {
  value: string;
  count: number;
}

export interface EndpointView {
  id: number;
  /** `scheme://host[:port]`, default port left out. */
  origin: string;
  method: string;
  /** Path template, such as `/users/{n}`. */
  path: string;
  hits: number;
  statuses: Count[];
  contentTypes: Count[];
  paramCount: number;
  inScope: boolean;
  lastSeen: string;
  lastExchange: string;
  lastUrl: string;
}

export interface EndpointDetail extends EndpointView {
  firstSeen: string;
  params: { location: string; name: string; count: number }[];
  sampleUrls: string[];
  scopeExplanation: string;
}

export interface RepeaterTab {
  id: string;
  collection: string | null;
  name: string;
  target: string;
  request: string;
  raw: boolean;
  useVariables: boolean;
  parent: string | null;
  open: boolean;
  position: number;
  updatedAt: string;
  role: string | null;
}

export interface Collection {
  id: string;
  name: string;
}

export interface Workspace {
  collections: Collection[];
  /** Open and saved tabs, in position order. */
  tabs: RepeaterTab[];
}

export interface Variable {
  name: string;
  value: string;
}

export interface DiffLine {
  number: number;
  text: string;
}

export interface DiffRow {
  kind: "equal" | "removed" | "added" | "changed";
  left: DiffLine | null;
  right: DiffLine | null;
}

export type CompareMode = "text" | "bytes" | "json";

export interface JsonDifference {
  path: string;
  change: "added" | "removed" | "type_changed" | "value_changed";
  left: unknown;
  right: unknown;
}

/** Field names follow the application layer (snake_case). */
export interface CompareOptions {
  mode: CompareMode;
  ignore_case: boolean;
  ignore_whitespace: boolean;
  ignore_patterns: string[];
  json: { ignore_values: boolean; ignore_paths: string[] };
}

export type Transform =
  | "url"
  | "base64"
  | "base64url"
  | "hex"
  | "html"
  | "unicode"
  | "gzip"
  | "deflate"
  | "jwt";

export interface DecoderStep {
  transform: Transform;
  direction: "encode" | "decode";
}

export interface DecodedStep {
  text: string;
  hex: string | null;
  binary: boolean;
  size: number;
  cut: boolean;
  warnings: string[];
  error: string | null;
}

/** Field names follow the application layer (snake_case). */
export interface Comparison {
  mode: CompareMode;
  json: JsonDifference[];
  rows: DiffRow[];
  identical: boolean;
  removed: number;
  added: number;
  changed: number;
  left_size: number;
  right_size: number;
  cut: boolean;
  redacted_headers: number;
}

export interface InspectedParam {
  name: string;
  value: string;
  lossy: boolean;
}

export interface Jwt {
  token: string;
  location: string;
  header: unknown;
  claims: unknown;
  alg: string | null;
  signed: boolean;
  times: [string, string][];
  notes: string[];
}

/** Field names follow the codec (snake_case). */
export interface Inspection {
  start_line:
    | { kind: "request"; method: string; target: string; version: string }
    | { kind: "response"; version: string; status: number | null; reason: string }
    | { kind: "unknown"; text: string };
  headers: { name: string; value: string }[];
  query: InspectedParam[];
  cookies: InspectedParam[];
  set_cookies: { name: string; value: string; attributes: string[] }[];
  form: InspectedParam[];
  body: { size: number; content_type: string | null; encoding: string | null; json: string | null };
  jwts: Jwt[];
}

export type ParamLocation = "query" | "cookie" | "form";

export type InspectorEdit =
  | { op: "set_header"; index: number; name: string; value: string }
  | { op: "add_header"; name: string; value: string }
  | { op: "remove_header"; index: number }
  | { op: "set_param"; location: ParamLocation; index: number; name: string; value: string }
  | { op: "add_param"; location: ParamLocation; name: string; value: string }
  | { op: "remove_param"; location: ParamLocation; index: number }
  | { op: "set_body"; text: string };

export interface UpdateInfo {
  currentVersion: string;
  version: string;
  notes: string | null;
  date: string | null;
}

export interface HoldRules {
  inScopeOnly: boolean;
  urlContains: string | null;
  methods: string[];
  /** Also hold the responses to the requests these rules pick. */
  responses: boolean;
  /** Also hold messages on WebSocket connections these rules pick. */
  websockets: boolean;
}

export interface HeldRequest {
  id: number;
  kind: "request" | "response" | "ws_to_server" | "ws_to_client";
  method: string;
  url: string;
  text: string;
  binary: boolean;
  heldAt: string;
}

export interface InterceptState {
  enabled: boolean;
  rules: HoldRules;
  held: HeldRequest[];
}

export interface TrafficFilter {
  host?: string;
  method?: string;
  status?: number;
  search?: string;
  inScopeOnly?: boolean;
  limit?: number;
  offset?: number;
}

export interface RuleView {
  id: string;
  action: string;
  text: string;
}

export interface ScopeView {
  version: number;
  rules: RuleView[];
}

export interface RuleInput {
  action: "include" | "exclude";
  kind: "host" | "domain" | "ip";
  value: string;
  scheme?: string;
  port?: number;
  path?: string;
}

export interface Decision {
  verdict: "in_scope" | "excluded" | "not_included";
  target: string;
  policy_version: number;
  matched_rule: string | null;
  explanation: string;
}

export interface ProxyStatus {
  running: boolean;
  address: string | null;
  interceptFingerprint: string | null;
  caPath: string | null;
  caFingerprint: string | null;
}

export interface AuditEntry {
  at: string;
  actor: string;
  action: string;
  outcome: string;
  target: string | null;
  detail: string | null;
}

export type McpSendPolicy = "off" | "in_scope";

/** Where the callback server for blind checks is. The token is never sent back. */
export interface CallbackSettings {
  server: string;
  domain: string | null;
  probe_url: string | null;
  wait_seconds: number;
}

export const api = {
  openProject: (path: string) => invoke<Overview>("open_project", { path }),
  createProject: (path: string, name: string) =>
    invoke<Overview>("create_project", { path, name }),
  closeProject: () => invoke<void>("close_project"),
  overview: () => invoke<Overview>("overview"),

  listTraffic: (filter: TrafficFilter) =>
    invoke<ExchangeSummary[]>("list_traffic", { filter }),
  getExchange: (id: string, reveal = false) =>
    invoke<ExchangeDetail>("get_exchange", { id, reveal }),

  siteMap: (host: string, inScopeOnly: boolean) =>
    invoke<EndpointView[]>("site_map", { host: host || null, inScopeOnly }),
  siteMapEndpoint: (id: number) => invoke<EndpointDetail>("site_map_endpoint", { id }),
  rebuildSiteMap: () => invoke<number>("rebuild_site_map"),
  websocketMessages: (id: string, limit: number, offset: number) =>
    invoke<WebSocketView>("websocket_messages", { id, limit, offset }),
  sendWebsocketMessage: (id: string, payload: string, binary: boolean) =>
    invoke<void>("send_websocket_message", { id, payload, binary }),
  getScope: () => invoke<ScopeView>("get_scope"),
  addScopeRule: (rule: RuleInput) => invoke<number>("add_scope_rule", { rule }),
  removeScopeRule: (id: string) => invoke<number>("remove_scope_rule", { id }),
  checkUrl: (url: string, redirectFrom?: string) =>
    invoke<Decision>("check_url", { url, redirectFrom: redirectFrom || null }),

  sendRequest: (
    target: string,
    request: string,
    parent: string | null,
    raw: boolean,
    tab: string | null = null,
    useVariables = false,
    role: string | null = null,
  ) =>
    invoke<ExchangeDetail>("send_request", { target, request, parent, raw, tab, useVariables, role }),

  race: (
    target: string,
    request: string,
    raw: boolean,
    count: number,
    role: string | null,
    parent: string | null,
    http2 = false,
  ) =>
    invoke<{
      spread_ms: number;
      groups: { status: number | null; length: number | null; count: number; example: string }[];
    }>("race", { target, request, raw, count, role, parent, http2 }),

  findings: (minSeverity: string, status: string, host: string) =>
    invoke<Finding[]>("findings", { minSeverity, status, host }),
  markFinding: (id: string, status: FindingStatus) => invoke<Finding>("mark_finding", { id, status }),
  reportText: (
    format: "md" | "html" | "json",
    minSeverity: string,
    statuses: string[],
    includeMessages: boolean,
    redact: string[],
    reveal: boolean,
  ) => invoke<string>("report_text", { format, minSeverity, statuses, includeMessages, redact, reveal }),
  exportProject: (dir: string, inScopeOnly: boolean, redact: string[], reveal: boolean) =>
    invoke<{ exchanges: number; findings: number; hypotheses: number; redacted: boolean; not_exported: string }>(
      "export_project",
      { dir, inScopeOnly, redact, reveal },
    ),
  retentionPolicy: () => invoke<RetentionPolicy | null>("retention_policy"),
  setRetentionPolicy: (policy: RetentionPolicy | null) => invoke<void>("set_retention_policy", { policy }),
  pruneHistory: (dryRun: boolean) =>
    invoke<{ exchanges: number; kept: number; bytes: number; stray_files: number }>("prune_history", { dryRun }),
  plugins: () => invoke<PluginInfo[]>("plugins"),
  inspectPlugin: (dir: string) => invoke<PluginManifest>("inspect_plugin", { dir }),
  installPlugin: (dir: string, grant: string[]) => invoke<PluginInfo>("install_plugin", { dir, grant }),
  setPluginEnabled: (id: string, enabled: boolean) => invoke<void>("set_plugin_enabled", { id, enabled }),
  removePlugin: (id: string) => invoke<void>("remove_plugin", { id }),
  browse: (seeds: string[], depth: number, maxRequests: number, role: string | null) =>
    invoke<{
      pages: number;
      requests: number;
      blocked: number;
      blocked_hosts: Record<string, number>;
      links_found: number;
      https_recorded: boolean;
    }>("browse", { seeds, depth, maxRequests, role }),
  mergeProject: (dir: string, withScope: boolean) =>
    invoke<{
      from: string;
      exported_by: string;
      exchanges_added: number;
      findings_added: number;
      findings_updated: number;
      conflicts: string[];
      hypotheses_added: number;
      scope_added: string[];
      scope_not_added: string[];
    }>("merge_project", { dir, withScope }),
  testPlans: () => invoke<PlanView[]>("test_plans"),
  decidePlan: (planId: string, approve: boolean) => invoke<PlanView>("decide_plan", { planId, approve }),
  hypotheses: () => invoke<Hypothesis[]>("hypotheses"),
  promoteHypothesis: (hypothesisId: string, severity: Severity) =>
    invoke<Finding>("promote_hypothesis", { hypothesisId, severity }),
  scanHistory: () => invoke<{ exchanges: number; new_findings: number }>("scan_history"),
  callbackSettings: () => invoke<CallbackSettings | null>("callback_settings"),
  setCallbackSettings: (
    server: string,
    token: string,
    domain: string | null,
    probeUrl: string | null,
    waitSeconds: number,
  ) => invoke<void>("set_callback_settings", { server, token, domain, probeUrl, waitSeconds }),
  clearCallbackSettings: () => invoke<void>("clear_callback_settings"),
  pollCallbacks: () => invoke<{ interactions: number; matched: number; new_findings: number }>("poll_callbacks"),

  roles: () => invoke<Role[]>("roles"),
  saveRole: (definition: RoleDefinition) => invoke<Role>("save_role", { definition }),
  removeRole: (name: string) => invoke<void>("remove_role", { name }),
  loginRole: (name: string) => invoke<Role>("login_role", { name }),
  clearRole: (name: string) => invoke<Role>("clear_role", { name }),
  revealRole: (name: string) => invoke<Role>("reveal_role", { name }),
  roleLoginFrom: (name: string, exchange: string) => invoke<Role>("role_login_from", { name, exchange }),

  repeaterWorkspace: () => invoke<Workspace>("repeater_workspace"),
  newRepeaterTab: (target: string, request: string, parent: string | null) =>
    invoke<RepeaterTab>("new_repeater_tab", { target, request, parent }),
  saveRepeaterTab: (tab: RepeaterTab) => invoke<RepeaterTab>("save_repeater_tab", { tab }),
  closeRepeaterTab: (id: string) => invoke<void>("close_repeater_tab", { id }),
  openRepeaterTab: (id: string) => invoke<RepeaterTab>("open_repeater_tab", { id }),
  deleteRepeaterTab: (id: string) => invoke<void>("delete_repeater_tab", { id }),
  repeaterHistory: (id: string) => invoke<ExchangeSummary[]>("repeater_history", { id }),
  createCollection: (name: string) => invoke<Collection>("create_repeater_collection", { name }),
  renameCollection: (id: string, name: string) =>
    invoke<void>("rename_repeater_collection", { id, name }),
  deleteCollection: (id: string) => invoke<void>("delete_repeater_collection", { id }),

  variables: () => invoke<Variable[]>("variables"),
  setVariable: (name: string, value: string) => invoke<Variable[]>("set_variable", { name, value }),
  removeVariable: (name: string) => invoke<Variable[]>("remove_variable", { name }),

  inspectMessage: (text: string) => invoke<Inspection>("inspect_message", { text }),
  applyInspectorEdit: (text: string, edit: InspectorEdit, updateLength: boolean) =>
    invoke<string>("apply_inspector_edit", { text, edit, updateLength }),

  compareExchanges: (
    left: string,
    right: string,
    part: "request" | "response",
    reveal: boolean,
    options: CompareOptions | null = null,
  ) => invoke<Comparison>("compare_exchanges", { left, right, part, reveal, options }),
  compareTexts: (left: string, right: string, options: CompareOptions) =>
    invoke<Comparison>("compare_texts", { left, right, options }),
  runDecoder: (input: string, steps: DecoderStep[]) =>
    invoke<DecodedStep[]>("run_decoder", { input, steps }),
  replay: (id: string) => invoke<ExchangeDetail>("replay", { id }),

  auditLog: (limit: number) => invoke<AuditEntry[]>("audit_log", { limit }),

  proxyStatus: () => invoke<ProxyStatus>("proxy_status"),
  startProxy: (
    listen: string,
    interceptHttps: boolean,
    interceptOutOfScope: boolean,
    auth: string | null = null,
  ) => invoke<ProxyStatus>("start_proxy", { listen, interceptHttps, interceptOutOfScope, auth }),
  upstreamProxy: () => invoke<string | null>("upstream_proxy"),
  setUpstreamProxy: (url: string) => invoke<string | null>("set_upstream_proxy", { url }),
  checkForUpdate: () => invoke<UpdateInfo | null>("check_for_update"),
  installUpdate: () => invoke<void>("install_update"),
  rewriteRules: () => invoke<RewriteRule[]>("rewrite_rules"),
  addRewriteRule: (rule: RewriteRule) => invoke<RewriteRule[]>("add_rewrite_rule", { rule }),
  updateRewriteRule: (rule: RewriteRule) => invoke<RewriteRule[]>("update_rewrite_rule", { rule }),
  removeRewriteRule: (id: string) => invoke<RewriteRule[]>("remove_rewrite_rule", { id }),
  stopProxy: () => invoke<ProxyStatus>("stop_proxy"),
  createCa: () => invoke<string>("create_ca"),

  interceptState: () => invoke<InterceptState>("intercept_state"),
  setInterceptEnabled: (enabled: boolean) =>
    invoke<InterceptState>("set_intercept_enabled", { enabled }),
  setHoldRules: (rules: HoldRules) => invoke<InterceptState>("set_hold_rules", { rules }),
  forwardHeld: (id: number, edited: string | null, fixLength: boolean) =>
    invoke<InterceptState>("forward_held", { id, edited, fixLength }),
  dropHeld: (id: number) => invoke<InterceptState>("drop_held", { id }),

  startIntruder: (name: string, spec: IntruderSpec, limits: JobLimits) =>
    invoke<JobRecord>("start_intruder", { name, spec, limits }),
  startCrawl: (name: string, spec: CrawlSpec, limits: JobLimits) =>
    invoke<JobRecord>("start_crawl", { name, spec, limits }),
  candidateRequests: (host: string, url: string, limit: number, includeUnsafe: boolean) =>
    invoke<ExchangeSummary[]>("candidate_requests", { host, url, limit, includeUnsafe }),
  startScan: (
    spec: { exchanges: string[]; checks: string[]; include_unsafe: boolean; role: string | null },
    limits: JobLimits,
  ) => invoke<JobRecord>("start_scan", { spec, limits }),
  startAccessTest: (name: string, spec: AccessSpec, limits: JobLimits) =>
    invoke<JobRecord>("start_access_test", { name, spec, limits }),
  accessMatrix: (id: string) => invoke<AccessRow[]>("access_matrix", { id }),
  crawlSpec: (id: string) => invoke<CrawlSpec>("crawl_spec", { id }),
  startDiscover: (
    name: string,
    spec: { base: string; words: string[]; extensions: string[]; max_depth: number; role: string | null },
    limits: JobLimits,
  ) => invoke<JobRecord>("start_discover", { name, spec, limits }),
  domScan: (exchanges: string[], role: string | null) =>
    invoke<{ pages: number; loads: number; requests: number; findings: number }>("dom_scan", { exchanges, role }),
  jobs: () => invoke<JobRecord[]>("jobs"),
  job: (id: string) => invoke<JobRecord>("job", { id }),
  jobResults: (
    id: string,
    sort: ResultSort,
    descending: boolean,
    status: number | null,
    matchedOnly: boolean,
    limit: number,
    offset: number,
  ) =>
    invoke<JobResult[]>("job_results", { id, sort, descending, status, matchedOnly, limit, offset }),
  controlJob: (id: string, action: "pause" | "resume" | "cancel") =>
    invoke<JobRecord>("control_job", { id, action }),
  intruderSpec: (id: string) => invoke<IntruderSpec>("intruder_spec", { id }),

  mcpSendPolicy: () => invoke<McpSendPolicy>("mcp_send_policy"),
  setMcpSendPolicy: (policy: McpSendPolicy) =>
    invoke<McpSendPolicy>("set_mcp_send_policy", { policy }),
};

/** Turns whatever a command rejected with into text for the user. */
export function errorText(e: unknown): string {
  return typeof e === "string" ? e : e instanceof Error ? e.message : String(e);
}

/** The `scheme://host:port` part of an exchange's URL, for Repeater. */
export function targetOf(summary: ExchangeSummary): string {
  const scheme = summary.url.toLowerCase().startsWith("https://") ? "https" : "http";
  return `${scheme}://${summary.host}:${summary.port}`;
}
