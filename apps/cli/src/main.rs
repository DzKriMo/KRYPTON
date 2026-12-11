//! `krypton`: command line client for KRYPTON projects.

mod agent;
mod assess;
mod commands;
mod findings;
mod history;
mod jobs;
mod oast;
mod output;
mod plugins;
mod report;
mod roles;
mod rules;
mod tools;

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "krypton",
    version,
    about = "Web application security testing workbench"
)]
struct Cli {
    /// Project directory.
    #[arg(
        long,
        short = 'p',
        global = true,
        env = "KRYPTON_PROJECT",
        default_value = "."
    )]
    project: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new project.
    Init {
        /// Directory to create the project in.
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Project name. Defaults to the directory name.
        #[arg(long)]
        name: Option<String>,
    },
    /// Show a summary of the project.
    Status,
    /// Manage and test scope rules.
    #[command(subcommand)]
    Scope(ScopeCommand),
    /// Run the capture proxy.
    Proxy(ProxyArgs),
    /// Manage the local certificate authority used for HTTPS interception.
    #[command(subcommand)]
    Ca(CaCommand),
    /// Browse captured traffic.
    #[command(subcommand)]
    Traffic(TrafficCommand),
    /// Project variables, used as {{name}} by `krypton send --vars` and
    /// the desktop Repeater.
    #[command(subcommand)]
    Vars(VarsCommand),
    /// Compare two stored messages line by line.
    Diff(DiffArgs),
    /// Compare two files as text, bytes or JSON.
    Compare(CompareArgs),
    /// Run text or bytes through encode and decode steps in order.
    Decode(DecodeArgs),
    /// Show a stored message as headers, cookies, parameters, JSON and
    /// decoded JWTs.
    Inspect {
        id: String,
        /// Which message to read.
        #[arg(long, value_enum, default_value = "request")]
        part: PartArg,
        /// Show credential headers (and tokens in them) instead of
        /// redacting them. Audited.
        #[arg(long)]
        reveal: bool,
    },
    /// Match-and-replace rules applied to proxied traffic.
    #[command(subcommand)]
    Rules(RulesCommand),
    /// Endpoints found in captured traffic, by host and path.
    #[command(subcommand)]
    Sitemap(SitemapCommand),
    /// Send a request (Repeater). The target must be in scope.
    Send(SendArgs),
    /// Send copies of a request so they reach the server at the same
    /// moment, to test race conditions such as a code redeemed twice. Each
    /// copy is written but for its last byte, then the last bytes go out
    /// together. Responses are grouped by status and length.
    Race(RaceArgs),
    /// Collect many samples of a token the application hands out, such as
    /// a session cookie or a reset code, and judge how hard the next one
    /// is to guess.
    Sequencer(SequencerArgs),
    /// Read a GraphQL endpoint's schema and send one operation for each
    /// query, with its arguments as variables, so `krypton scan` can test
    /// every argument. Mutations change data and are sent only when asked.
    Graphql(GraphqlArgs),
    /// Fill a request template's positions with payloads and send every
    /// request as a job. Positions are marked with pairs of §.
    Intruder(IntruderArgs),
    /// Follow links, forms, scripts and API documents from in-scope URLs
    /// as a job. What it finds lands in history and the site map.
    Crawl(CrawlArgs),
    /// Crawl with a headless Chrome or Edge, for pages that build their
    /// links and API calls in JavaScript. Requests go through a KRYPTON
    /// proxy and are recorded; out-of-scope ones are blocked.
    Browse(BrowseArgs),
    /// Look for files and folders nothing links to, from a word list, in a
    /// folder and the folders found in it. Each folder's answer for a
    /// missing name is learned first, so only answers that differ count.
    Discover(DiscoverArgs),
    /// Send captured requests again as other roles and with no
    /// credentials, and compare what each gets back.
    #[command(subcommand)]
    Access(AccessCommand),
    /// What the scanner found: list, show and mark findings, or run the
    /// passive checks over history.
    #[command(subcommand)]
    Findings(FindingsCommand),
    /// Actively test the parameters of captured requests for injection
    /// flaws. Findings are recorded as checks confirm them.
    Scan(ScanArgs),
    /// The callback server for blind checks: run one, point the project
    /// at one, and poll it.
    #[command(subcommand)]
    Oast(OastCommand),
    /// Test plans proposed by AI clients: review, approve or reject them.
    #[command(subcommand)]
    Plans(PlansCommand),
    /// Hypotheses recorded by AI clients: review them and make the ones
    /// you have checked into findings.
    #[command(subcommand)]
    Hypotheses(HypothesesCommand),
    /// Run an assessment file headless, as in CI, and compare its findings
    /// with an earlier run. Exits 0 if it passed, 1 if new findings fail
    /// it, 2 if it could not run.
    #[command(subcommand)]
    Assess(AssessCommand),
    /// Write a report of findings in Markdown, HTML or JSON. Credentials
    /// and secrets are redacted.
    Report(ReportArgs),
    /// How long captured traffic is kept, and removing what is older.
    #[command(subcommand)]
    History(HistoryCommand),
    /// WebAssembly plugins that add passive checks, each seeing only what
    /// it was granted.
    #[command(subcommand)]
    Plugins(PluginsCommand),
    /// Export a project to a folder of JSON files, redacted, or import one.
    #[command(subcommand)]
    Project(ProjectCommand),
    /// What has been captured in scope, and the endpoints worth a look.
    Surface {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Roles to send requests as: headers, a session and a login request.
    #[command(subcommand)]
    Roles(RolesCommand),
    /// Background jobs: list, inspect, pause, resume and cancel.
    #[command(subcommand)]
    Jobs(JobsCommand),
    /// Send a captured request again, unchanged, to the same origin.
    Replay {
        id: String,
        /// Show credential headers instead of redacting them. Audited.
        #[arg(long)]
        reveal: bool,
    },
    /// Show or change project settings.
    #[command(subcommand)]
    Settings(SettingsCommand),
    /// Show the audit log, newest first.
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Model Context Protocol server.
    #[command(subcommand)]
    Mcp(McpCommand),
}

#[derive(Clone, Copy, ValueEnum)]
enum AttackArg {
    /// One set; each position in turn.
    Sniper,
    /// One set; the same payload in every position.
    BatteringRam,
    /// One set per position, advanced together.
    Pitchfork,
    /// One set per position, every combination.
    ClusterBomb,
}

impl From<AttackArg> for krypton_domain::AttackType {
    fn from(arg: AttackArg) -> Self {
        match arg {
            AttackArg::Sniper => Self::Sniper,
            AttackArg::BatteringRam => Self::BatteringRam,
            AttackArg::Pitchfork => Self::Pitchfork,
            AttackArg::ClusterBomb => Self::ClusterBomb,
        }
    }
}

#[derive(Args)]
struct IntruderArgs {
    /// A JSON Intruder spec with every setting. The flags below are
    /// ignored when it is given; `krypton jobs spec` prints one.
    #[arg(long)]
    spec: Option<PathBuf>,
    /// Where to send, such as https://shop.example.
    #[arg(long)]
    target: Option<String>,
    /// File holding the request, with positions marked by pairs of §.
    #[arg(long)]
    template: Option<PathBuf>,
    #[arg(long, value_enum, default_value = "sniper")]
    attack: AttackArg,
    /// A payload set: list:PATH (one per line) or
    /// numbers:FROM:TO[:STEP[:WIDTH]]. Repeat for each position in
    /// pitchfork and cluster bomb attacks.
    #[arg(long)]
    set: Vec<String>,
    /// Put this before every payload.
    #[arg(long)]
    prefix: Option<String>,
    /// Put this after every payload.
    #[arg(long)]
    suffix: Option<String>,
    /// Run every payload through a Decoder step, such as url-encode.
    /// Repeatable; applied after --prefix and --suffix.
    #[arg(long, value_name = "STEP")]
    transform: Vec<String>,
    /// Flag responses containing this text, ignoring case. Repeatable.
    #[arg(long = "match", value_name = "TEXT")]
    grep_match: Vec<String>,
    /// Record the first group of this regular expression from each
    /// response. Repeatable.
    #[arg(long, value_name = "REGEX")]
    extract: Vec<String>,
    /// Send the template exactly as written: no CRLF line endings and no
    /// Content-Length update.
    #[arg(long)]
    raw: bool,
    /// Requests per second (at most 50).
    #[arg(long)]
    rate: Option<f64>,
    /// Requests in flight at once (at most 20).
    #[arg(long)]
    concurrency: Option<u32>,
    /// Stop after this many requests (at most 100000).
    #[arg(long)]
    max: Option<u64>,
    /// A name for the job.
    #[arg(long, default_value = "")]
    name: String,
    /// How many results to print at the end.
    #[arg(long, default_value_t = 50)]
    show: u32,
    /// Send as this role, with its headers and session.
    #[arg(long)]
    role: Option<String>,
}

#[derive(Args)]
struct CrawlArgs {
    /// A JSON crawl spec with every setting. The flags below are ignored
    /// when it is given; `krypton jobs spec` prints one.
    #[arg(long)]
    spec: Option<PathBuf>,
    /// A URL to start from. Repeatable. Each must be in scope.
    #[arg(long, required_unless_present = "spec")]
    seed: Vec<String>,
    /// How many links away from a seed to go.
    #[arg(long, default_value_t = 5)]
    depth: u32,
    /// Send this header with every request, such as "Cookie: session=...".
    /// Repeatable.
    #[arg(long, value_name = "NAME: VALUE")]
    header: Vec<String>,
    /// Do not request URLs matching this regular expression. Repeatable;
    /// replaces the default, which skips logout links.
    #[arg(long, value_name = "REGEX")]
    exclude: Vec<String>,
    /// Do not request robots.txt, sitemap.xml and common OpenAPI paths.
    #[arg(long)]
    no_well_known: bool,
    /// Send a GraphQL introspection query to paths ending in /graphql.
    #[arg(long)]
    graphql: bool,
    /// Requests per second (at most 50).
    #[arg(long)]
    rate: Option<f64>,
    /// Requests in flight at once (at most 20).
    #[arg(long)]
    concurrency: Option<u32>,
    /// Stop after this many requests (at most 100000).
    #[arg(long)]
    max: Option<u64>,
    /// A name for the job.
    #[arg(long, default_value = "")]
    name: String,
    /// How many results to print at the end.
    #[arg(long, default_value_t = 50)]
    show: u32,
    /// Send as this role, with its headers and session.
    #[arg(long)]
    role: Option<String>,
}

#[derive(Subcommand)]
enum FindingsCommand {
    /// List findings, most severe first.
    List {
        /// info, low, medium, high or critical.
        #[arg(long)]
        min_severity: Option<String>,
        /// open, confirmed, false_positive or fixed.
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        host: Option<String>,
        /// A check id, such as error-message.
        #[arg(long)]
        check: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: u32,
        /// Print the findings as a JSON array, with evidence, for scripts.
        #[arg(long)]
        json: bool,
    },
    /// Show a finding with its evidence and how to reproduce it.
    Show { id: String },
    /// Record what you decided: open, confirmed, false_positive or fixed.
    Mark { id: String, status: String },
    /// Run the passive checks over all in-scope history. Sends nothing.
    Scan,
}

#[derive(Args)]
struct ScanArgs {
    /// A captured exchange to test. Repeatable.
    #[arg(long, value_name = "ID")]
    exchange: Vec<String>,
    /// Take requests from history for this host.
    #[arg(long)]
    host: Option<String>,
    /// Only requests whose URL contains this text.
    #[arg(long)]
    url: Option<String>,
    /// How many requests to take from history.
    #[arg(long, default_value_t = 50)]
    limit: u32,
    /// Run only this check. Repeatable. Checks: reflected-xss,
    /// sql-injection-error, sql-injection-boolean, sql-injection-time,
    /// path-traversal, open-redirect, template-injection,
    /// command-injection, ssrf, command-injection-blind, stored-xss,
    /// stored-template-injection, xxe, jwt-signature,
    /// host-header-injection, web-cache-poisoning, oauth-redirect-uri,
    /// request-smuggling.
    #[arg(long)]
    check: Vec<String>,
    /// Also test requests whose method may change data. Stored values
    /// are only looked for when this is on.
    #[arg(long)]
    include_unsafe: bool,
    /// Afterwards, open the GET pages in a headless browser with probes
    /// in their query and fragment to find DOM-based cross-site scripting.
    #[arg(long)]
    dom: bool,
    /// The browser for --dom. Defaults to Chrome or Edge, or
    /// $KRYPTON_BROWSER.
    #[arg(long)]
    browser: Option<PathBuf>,
    /// Send as this role.
    #[arg(long)]
    role: Option<String>,
    /// Requests per second (at most 50).
    #[arg(long)]
    rate: Option<f64>,
    /// Requests in flight at once (at most 20).
    #[arg(long)]
    concurrency: Option<u32>,
    /// Stop after this many requests (at most 100000).
    #[arg(long)]
    max: Option<u64>,
}

#[derive(Subcommand)]
enum AccessCommand {
    /// Start a test. Pick requests by id, or from history by host and URL.
    Run(AccessArgs),
    /// Show a finished test as one row per request and a column per role.
    Show {
        id: String,
        /// Only requests where some role got the same response as the
        /// original user.
        #[arg(long)]
        same_only: bool,
    },
}

#[derive(Args)]
struct AccessArgs {
    /// A captured exchange to send again. Repeatable.
    #[arg(long, value_name = "ID")]
    exchange: Vec<String>,
    /// Take requests from history for this host.
    #[arg(long)]
    host: Option<String>,
    /// Only requests whose URL contains this text.
    #[arg(long)]
    url: Option<String>,
    /// How many requests to take from history.
    #[arg(long, default_value_t = 50)]
    limit: u32,
    /// A role to send each request as. Repeatable.
    #[arg(long)]
    role: Vec<String>,
    /// Do not also send each request with no credentials.
    #[arg(long)]
    no_anonymous: bool,
    /// Also send requests whose method may change data (POST, PUT,
    /// DELETE and so on).
    #[arg(long)]
    include_unsafe: bool,
    /// Requests per second (at most 50).
    #[arg(long)]
    rate: Option<f64>,
    /// Requests in flight at once (at most 20).
    #[arg(long)]
    concurrency: Option<u32>,
    /// A name for the job.
    #[arg(long, default_value = "")]
    name: String,
}

#[derive(Subcommand)]
enum RolesCommand {
    /// List roles.
    List,
    /// Show a role's definition and session. Values are hidden unless
    /// --reveal (audited).
    Show {
        name: String,
        #[arg(long)]
        reveal: bool,
    },
    /// Add a role with fixed headers, or replace its headers.
    New {
        name: String,
        /// A header for every request, such as "Authorization: Bearer
        /// {{token}}". Repeatable.
        #[arg(long, value_name = "NAME: VALUE")]
        header: Vec<String>,
    },
    /// Add or replace a role from a JSON definition.
    Set { file: PathBuf },
    /// Use a captured request as the role's login. Passwords can be put
    /// back as {{variable}} with `krypton vars` and the role's JSON.
    LoginFrom { name: String, exchange: String },
    /// Run the role's login request now.
    Login { name: String },
    /// Forget the role's cookies and values.
    Clear { name: String },
    /// Delete a role.
    Remove { name: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum SortArg {
    Seq,
    Status,
    Length,
    Time,
}

#[derive(Subcommand)]
enum JobsCommand {
    /// List jobs, newest first.
    List {
        #[arg(long, default_value_t = 20)]
        limit: u32,
    },
    /// Show a job's progress and limits.
    Show { id: String },
    /// List a job's results.
    Results {
        id: String,
        #[arg(long, value_enum, default_value = "seq")]
        sort: SortArg,
        /// Largest first.
        #[arg(long)]
        desc: bool,
        /// Only results with this status code.
        #[arg(long)]
        status: Option<u16>,
        /// Only results where a --match term was found.
        #[arg(long)]
        matched: bool,
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    /// Print the spec an Intruder job ran with, as JSON for --spec.
    Spec { id: String },
    /// Pause a running job. Works across processes.
    Pause { id: String },
    /// Resume a paused job.
    Resume { id: String },
    /// Stop a job for good.
    Cancel { id: String },
}

#[derive(Subcommand)]
enum RulesCommand {
    /// List rules in the order they apply.
    List,
    /// Add a rule. It applies to in-scope traffic unless --all-hosts.
    Add(AddRewriteArgs),
    /// Remove a rule.
    Remove { id: uuid::Uuid },
    /// Turn a rule on.
    Enable { id: uuid::Uuid },
    /// Turn a rule off.
    Disable { id: uuid::Uuid },
}

#[derive(Clone, Copy, ValueEnum)]
enum RuleTargetArg {
    Request,
    Response,
}

#[derive(Args)]
#[group(id = "action", required = true, multiple = false)]
struct RewriteActionArgs {
    /// Replace PATTERN with REPLACEMENT in the start line and headers.
    #[arg(long, num_args = 2, value_names = ["PATTERN", "REPLACEMENT"], group = "action")]
    replace_head: Option<Vec<String>>,
    /// Replace PATTERN with REPLACEMENT in the body.
    #[arg(long, num_args = 2, value_names = ["PATTERN", "REPLACEMENT"], group = "action")]
    replace_body: Option<Vec<String>>,
    /// Set header NAME to VALUE, replacing or adding it.
    #[arg(long, num_args = 2, value_names = ["NAME", "VALUE"], group = "action")]
    set_header: Option<Vec<String>>,
    /// Remove every header called NAME.
    #[arg(long, value_name = "NAME", group = "action")]
    remove_header: Option<String>,
}

#[derive(Args)]
struct AddRewriteArgs {
    /// A short name, shown in history when the rule changes something.
    #[arg(long)]
    name: String,
    /// Which messages the rule changes.
    #[arg(long, value_enum)]
    target: RuleTargetArg,
    #[command(flatten)]
    action: RewriteActionArgs,
    /// Treat the pattern as a regular expression ($1 for groups).
    #[arg(long)]
    regex: bool,
    /// Apply to every host, not only in-scope ones.
    #[arg(long)]
    all_hosts: bool,
    /// Add the rule switched off.
    #[arg(long)]
    disabled: bool,
}

#[derive(Subcommand)]
enum VarsCommand {
    /// List variables and their values.
    List,
    /// Set a variable. Audited by name; the value is not logged.
    Set { name: String, value: String },
    /// Remove a variable.
    Unset { name: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum PartArg {
    Request,
    Response,
}

#[derive(Args)]
struct DiffArgs {
    /// Exchange on the left.
    left: String,
    /// Exchange on the right.
    right: String,
    /// Which message to compare.
    #[arg(long, value_enum, default_value = "response")]
    part: PartArg,
    /// Show credential headers instead of redacting them. Audited.
    #[arg(long)]
    reveal: bool,
    #[command(flatten)]
    compare: CompareFlags,
}

#[derive(Clone, Copy, ValueEnum)]
enum ModeArg {
    Text,
    Bytes,
    Json,
}

/// How to compare and what to ignore.
#[derive(Args)]
struct CompareFlags {
    #[arg(long, value_enum, default_value = "text")]
    mode: ModeArg,
    /// Text mode: compare lines regardless of case.
    #[arg(long)]
    ignore_case: bool,
    /// Text mode: ignore differences in spaces and tabs.
    #[arg(long)]
    ignore_whitespace: bool,
    /// Text mode: ignore text matching this regular expression. Repeatable.
    #[arg(long, value_name = "REGEX")]
    ignore: Vec<String>,
    /// JSON mode: compare only keys and value types.
    #[arg(long)]
    ignore_values: bool,
    /// JSON mode: skip this path and everything below it, `*` for any key
    /// or index, such as $.meta or $.items[*].id. Repeatable.
    #[arg(long, value_name = "PATH")]
    ignore_path: Vec<String>,
}

#[derive(Args)]
struct CompareArgs {
    /// File on the left, or - for standard input.
    left: PathBuf,
    /// File on the right.
    right: PathBuf,
    #[command(flatten)]
    compare: CompareFlags,
}

#[derive(Args)]
struct DecodeArgs {
    /// Steps in order, such as url-decode base64-decode gzip-decode.
    /// Transforms: url, base64, base64url, hex, html, unicode, gzip,
    /// deflate, jwt; each with -encode or -decode.
    #[arg(required = true)]
    steps: Vec<String>,
    /// The input text. Reads --file or standard input when omitted.
    #[arg(long, short = 'i')]
    input: Option<String>,
    /// File to read the input from.
    #[arg(long, short = 'f', conflicts_with = "input")]
    file: Option<PathBuf>,
    /// Print every step's output, not only the last.
    #[arg(long)]
    each: bool,
}

#[derive(Subcommand)]
enum SitemapCommand {
    /// List endpoints grouped by origin.
    List {
        /// Only this host.
        #[arg(long)]
        host: Option<String>,
        /// Only endpoints in scope under the current rules.
        #[arg(long)]
        in_scope: bool,
    },
    /// Show one endpoint with its parameters and raw URLs.
    Show { id: u64 },
    /// Rebuild the site map from all captured traffic.
    Rebuild,
}

#[derive(Subcommand)]
enum ScopeCommand {
    /// List rules in evaluation order.
    List,
    /// Add an include or exclude rule.
    Add(AddRuleArgs),
    /// Remove a rule by id.
    Remove { id: uuid::Uuid },
    /// Explain whether a URL is in scope.
    Check {
        url: String,
        /// Treat URL as a redirect Location issued by this URL.
        #[arg(long, value_name = "URL")]
        from: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ActionArg {
    Include,
    Exclude,
}

#[derive(Args)]
#[group(id = "host_matcher", required = true, multiple = false)]
struct HostArgs {
    /// Match exactly this host name.
    #[arg(long, group = "host_matcher")]
    host: Option<String>,
    /// Match this domain and all of its subdomains.
    #[arg(long, group = "host_matcher")]
    domain: Option<String>,
    /// Match an IP address or CIDR network, for example 10.0.0.0/8.
    #[arg(long, group = "host_matcher")]
    ip: Option<String>,
}

#[derive(Args)]
struct AddRuleArgs {
    action: ActionArg,
    #[command(flatten)]
    host: HostArgs,
    /// Limit the rule to http or https.
    #[arg(long)]
    scheme: Option<String>,
    #[arg(long)]
    port: Option<u16>,
    /// Limit the rule to a path prefix, matched on whole segments.
    #[arg(long)]
    path: Option<String>,
}

#[derive(Args)]
struct ProxyArgs {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// Allow listening on a non-loopback address. Anyone who can reach it
    /// can then use the proxy and have their traffic recorded.
    #[arg(long)]
    allow_remote: bool,
    /// Bytes kept per request or response; the rest is forwarded but not
    /// stored.
    #[arg(long, default_value_t = 10 * 1024 * 1024)]
    max_capture_bytes: usize,
    /// Decrypt HTTPS for hosts where something is in scope, using the
    /// KRYPTON CA. Other hosts get a blind tunnel.
    #[arg(long)]
    intercept_https: bool,
    /// With --intercept-https, decrypt every host, not only in-scope ones.
    #[arg(long, requires = "intercept_https")]
    intercept_out_of_scope: bool,
    /// Require clients to log in to the proxy with user:password (Basic).
    /// Required with --allow-remote unless --no-auth is given.
    #[arg(long, env = "KRYPTON_PROXY_AUTH", value_name = "USER:PASSWORD")]
    auth: Option<String>,
    /// With --allow-remote, run without a password anyway.
    #[arg(long, requires = "allow_remote", conflicts_with = "auth")]
    no_auth: bool,
    /// Send traffic through another proxy, such as socks5://127.0.0.1:1080.
    /// Overrides the project's upstream setting for this run.
    #[arg(long, value_name = "URL")]
    upstream: Option<String>,
    /// Ignore the project's match-and-replace rules for this run.
    #[arg(long)]
    no_rules: bool,
    #[command(flatten)]
    ca: CaDir,
}

#[derive(Args)]
struct CaDir {
    /// Directory holding the KRYPTON CA. Defaults to a `krypton/ca` folder
    /// in the user's local data directory.
    #[arg(long, env = "KRYPTON_CA_DIR", value_name = "DIR")]
    ca_dir: Option<PathBuf>,
}

#[derive(Subcommand)]
enum CaCommand {
    /// Create the CA. Fails if one already exists.
    Init(CaDir),
    /// Show where the CA is and its fingerprint.
    Show(CaDir),
    /// Write the CA certificate (not the key) to a file.
    Export {
        file: PathBuf,
        #[command(flatten)]
        ca: CaDir,
    },
    /// Replace the CA with a new one. Clients that trusted the old one
    /// must be updated.
    Regenerate(CaDir),
}

#[derive(Args)]
struct SendArgs {
    /// Where to send it: scheme://host[:port], no path.
    #[arg(long)]
    target: String,
    /// File holding the raw request. Reads stdin when omitted.
    #[arg(long, short = 'f')]
    file: Option<PathBuf>,
    /// Send the bytes exactly as given. By default bare LF line endings in
    /// the head are turned into CRLF, which servers expect.
    #[arg(long)]
    raw: bool,
    /// Exchange this request was derived from, to link them in history.
    #[arg(long, value_name = "ID")]
    parent: Option<String>,
    /// Replace `{{name}}` with project variables before sending.
    #[arg(long)]
    vars: bool,
    /// Send as this role, with its headers and session.
    #[arg(long)]
    role: Option<String>,
    /// Show credential headers instead of redacting them. Audited.
    #[arg(long)]
    reveal: bool,
}

#[derive(Args)]
struct GraphqlArgs {
    /// The endpoint, such as https://app.test/graphql. Must be in scope.
    #[arg(long)]
    url: String,
    /// Also send mutations, which change data.
    #[arg(long)]
    mutations: bool,
    /// Send as this role.
    #[arg(long)]
    role: Option<String>,
    /// Requests per second (at most 50).
    #[arg(long)]
    rate: Option<f64>,
    /// Requests in flight at once (at most 20).
    #[arg(long)]
    concurrency: Option<u32>,
}

#[derive(Args)]
struct SequencerArgs {
    /// The captured exchange whose request hands out the token.
    #[arg(long, value_name = "ID", required_unless_present = "job")]
    exchange: Option<String>,
    /// The token is this cookie the response sets.
    #[arg(long, conflicts_with_all = ["header", "body"])]
    cookie: Option<String>,
    /// The token is this response header.
    #[arg(long, conflicts_with = "body")]
    header: Option<String>,
    /// The token is the first group of this pattern over the response.
    #[arg(long)]
    body: Option<String>,
    /// How many samples to collect.
    #[arg(long, default_value_t = 200)]
    count: u32,
    /// Send as this role.
    #[arg(long)]
    role: Option<String>,
    /// Judge the samples of an earlier run instead of collecting more.
    #[arg(long, value_name = "ID")]
    job: Option<String>,
    /// Requests per second (at most 50).
    #[arg(long)]
    rate: Option<f64>,
    /// Requests in flight at once (at most 20).
    #[arg(long)]
    concurrency: Option<u32>,
}

#[derive(Args)]
struct RaceArgs {
    /// A captured exchange whose request to send. Its stored request is
    /// read, which is audited.
    #[arg(long, value_name = "ID", conflicts_with_all = ["target", "file"])]
    exchange: Option<String>,
    /// Where to send a request from a file: scheme://host[:port].
    #[arg(long, requires = "file")]
    target: Option<String>,
    /// File holding the raw request.
    #[arg(long, short = 'f')]
    file: Option<PathBuf>,
    /// How many copies, 2 to 50.
    #[arg(long, default_value_t = 10)]
    count: u32,
    /// Send every copy as a stream on one HTTP/2 connection, the final
    /// frames in one packet. HTTPS targets that speak HTTP/2 only.
    #[arg(long)]
    http2: bool,
    /// Send with this role's headers and session.
    #[arg(long)]
    role: Option<String>,
}

#[derive(Subcommand)]
enum AssessCommand {
    /// Run an assessment file into a new project.
    Run {
        file: PathBuf,
        /// Where to create the project. Defaults to a new folder in the
        /// system's temporary folder.
        #[arg(long)]
        project_dir: Option<PathBuf>,
        /// The result file of an earlier run, to compare with.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Write the result (krypton-assessment/1 JSON) here.
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
        /// Append a Markdown summary here, such as $GITHUB_STEP_SUMMARY.
        #[arg(long)]
        summary: Option<PathBuf>,
    },
    /// Compare two result files and print what is new and fixed.
    Diff { baseline: PathBuf, current: PathBuf },
}

#[derive(Clone, Copy, ValueEnum)]
enum ReportFormat {
    Md,
    Html,
    Json,
}

#[derive(Args)]
struct ReportArgs {
    #[arg(long, value_enum, default_value = "md")]
    format: ReportFormat,
    /// Write to this file instead of standard output.
    #[arg(long, short = 'o')]
    out: Option<PathBuf>,
    /// info, low, medium, high or critical.
    #[arg(long)]
    min_severity: Option<String>,
    /// Findings with this status. Repeatable. Default: open and confirmed.
    #[arg(long)]
    status: Vec<String>,
    #[arg(long)]
    host: Option<String>,
    /// Include the requests and responses behind the evidence, redacted.
    #[arg(long)]
    messages: bool,
    /// Also redact text matching this regular expression. Repeatable.
    #[arg(long, value_name = "REGEX")]
    redact: Vec<String>,
    /// Redact nothing. The report may then contain credentials. Audited.
    #[arg(long)]
    reveal: bool,
}

#[derive(Args, Clone, Copy)]
struct RetentionArgs {
    /// Remove exchanges older than this many days.
    #[arg(long)]
    max_age_days: Option<u32>,
    /// Remove out-of-scope exchanges older than this many days.
    #[arg(long)]
    out_of_scope_days: Option<u32>,
    /// Keep at most this many exchanges, the newest.
    #[arg(long)]
    max_exchanges: Option<u64>,
}

#[derive(Subcommand)]
enum HistoryCommand {
    /// Show or set the project's retention policy. A running proxy applies
    /// it every hour. Evidence of findings and hypotheses, and Repeater
    /// sends, are always kept.
    Retention {
        #[command(flatten)]
        limits: RetentionArgs,
        /// Keep everything again.
        #[arg(long)]
        clear: bool,
    },
    /// Remove history now, by the given limits or the project's policy,
    /// and blob files nothing refers to.
    Prune {
        #[command(flatten)]
        limits: RetentionArgs,
        /// Only count what would go.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Args)]
struct DiscoverArgs {
    /// The folder to start in, such as https://app.test/. Must be in scope.
    #[arg(long)]
    base: String,
    /// A file of names, one per line. Defaults to a built-in list of
    /// admin areas, configuration and backup files, version control and
    /// API documents.
    #[arg(long)]
    wordlist: Option<PathBuf>,
    /// Also try each name with this extension, such as php or bak.
    /// Repeatable.
    #[arg(long = "ext")]
    extensions: Vec<String>,
    /// How many levels into found folders to go.
    #[arg(long, default_value_t = 2)]
    depth: u32,
    /// Send as this role.
    #[arg(long)]
    role: Option<String>,
    /// Requests per second (at most 50).
    #[arg(long)]
    rate: Option<f64>,
    /// Requests in flight at once (at most 20).
    #[arg(long)]
    concurrency: Option<u32>,
    /// Stop after this many requests (at most 100000).
    #[arg(long)]
    max: Option<u64>,
}

#[derive(Args)]
struct BrowseArgs {
    /// A URL to start from. Repeatable. Each must be in scope.
    #[arg(long, required = true)]
    seed: Vec<String>,
    /// How many links away from a seed to go.
    #[arg(long, default_value_t = 3)]
    depth: u32,
    /// Most pages to open.
    #[arg(long, default_value_t = 50)]
    max_pages: u32,
    /// Most requests the pages may make, together.
    #[arg(long, default_value_t = 2000)]
    max_requests: u64,
    /// Milliseconds to wait after each page loads for its scripts.
    #[arg(long, default_value_t = 1500)]
    wait_ms: u64,
    /// Browse as this role, with its headers and session.
    #[arg(long)]
    role: Option<String>,
    /// The browser to run. Defaults to Chrome or Edge, or $KRYPTON_BROWSER.
    #[arg(long)]
    browser: Option<PathBuf>,
}

#[derive(Subcommand)]
enum PluginsCommand {
    /// List installed plugins.
    List,
    /// Show a plugin folder's manifest and what it asks to see, without
    /// installing it.
    Inspect {
        dir: PathBuf,
    },
    /// Install a plugin from a folder with plugin.toml and plugin.wasm.
    Install {
        dir: PathBuf,
        /// Permissions you grant, comma separated, which must match what
        /// the plugin asks for: request-head, request-body, response-head,
        /// response-body, credentials.
        #[arg(long, value_delimiter = ',')]
        grant: Vec<String>,
    },
    Enable {
        id: String,
    },
    Disable {
        id: String,
    },
    /// Uninstall a plugin. Its findings stay.
    Remove {
        id: String,
    },
}

#[derive(Subcommand)]
enum ProjectCommand {
    /// Write the project's scope, traffic, findings and hypotheses to a new
    /// folder. Roles, variables, rules and the audit log are left out.
    Export {
        dir: PathBuf,
        /// Leave out traffic that was not in scope.
        #[arg(long)]
        in_scope_only: bool,
        /// Also redact text matching this regular expression. Repeatable.
        #[arg(long, value_name = "REGEX")]
        redact: Vec<String>,
        /// Redact nothing. Audited.
        #[arg(long)]
        reveal: bool,
    },
    /// Merge a teammate's export into this project: traffic, findings and
    /// hypotheses. Their scope rules are only added with --with-scope.
    Merge {
        export: PathBuf,
        /// Also add their scope rules that this project lacks.
        #[arg(long)]
        with_scope: bool,
    },
    /// Create a new project from an export.
    Import {
        export: PathBuf,
        /// Where to create the project.
        dest: PathBuf,
        /// Name for the project. Defaults to the exported one.
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Subcommand)]
enum PlansCommand {
    /// List plans, newest first.
    List,
    /// Show a plan with every step in full, so you know what you approve.
    Show {
        id: String,
    },
    /// Allow the plan's steps to run, within its budget, until it expires.
    Approve {
        id: String,
    },
    Reject {
        id: String,
    },
}

#[derive(Subcommand)]
enum HypothesesCommand {
    /// List hypotheses, newest first.
    List,
    Show {
        id: String,
    },
    /// Make a hypothesis you have checked a confirmed finding.
    Promote {
        id: String,
        /// info, low, medium, high or critical.
        #[arg(long)]
        severity: String,
    },
}

#[derive(Subcommand)]
enum OastCommand {
    /// Run a callback server. It needs no project. Records are kept in
    /// memory until it stops.
    Serve {
        /// Where to listen for HTTP.
        #[arg(long, default_value = "0.0.0.0:8080")]
        http: SocketAddr,
        /// Where to listen for DNS (UDP), such as 0.0.0.0:53. The callback
        /// domain's NS record must point at this host.
        #[arg(long)]
        dns: Option<SocketAddr>,
        /// The IPv4 address DNS answers A questions with, usually this
        /// host's public address.
        #[arg(long)]
        answer: Option<std::net::Ipv4Addr>,
        /// The token clients poll with. One is made up and printed if not
        /// given.
        #[arg(long, env = "KRYPTON_OAST_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
    /// Point this project at a callback server.
    Set {
        /// scheme://host[:port] of the server, as KRYPTON reaches it.
        #[arg(long)]
        server: String,
        #[arg(long, env = "KRYPTON_OAST_TOKEN", hide_env_values = true)]
        token: String,
        /// The domain served by the server's DNS listener.
        #[arg(long)]
        domain: Option<String>,
        /// The address probes send the target to, if it reaches the server
        /// by another name, such as http://host.docker.internal:8080.
        #[arg(long)]
        probe_url: Option<String>,
        /// Seconds a scan waits for callbacks after its last probe.
        #[arg(long, default_value_t = 10)]
        wait: u64,
    },
    /// Show the project's callback settings, with the token hidden.
    Show,
    /// Stop using a callback server. Blind checks are skipped.
    Clear,
    /// Ask the server what it heard and record findings for matches.
    Poll,
}

#[derive(Subcommand)]
enum SettingsCommand {
    /// Show current settings.
    Show,
    /// Whether MCP clients may send requests: `off` (default) or `in-scope`.
    McpSend { policy: String },
    /// Another proxy for all traffic, such as socks5://user:pass@host:1080
    /// or http://host:8080, or `none`.
    Upstream { url: String },
}

#[derive(Subcommand)]
enum TrafficCommand {
    /// List captured exchanges, newest first.
    List(TrafficFilter),
    /// Show one exchange.
    Show {
        id: String,
        /// Show credential headers instead of redacting them. Audited.
        #[arg(long)]
        reveal: bool,
    },
    /// Show the messages of a WebSocket connection, given its handshake.
    Ws {
        id: String,
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
}

#[derive(Args)]
struct TrafficFilter {
    #[arg(long)]
    host: Option<String>,
    #[arg(long)]
    method: Option<String>,
    #[arg(long)]
    status: Option<u16>,
    /// Case-insensitive URL substring.
    #[arg(long)]
    search: Option<String>,
    /// Only exchanges that were in scope when captured.
    #[arg(long)]
    in_scope: bool,
    #[arg(long, default_value_t = 50)]
    limit: u32,
    #[arg(long, default_value_t = 0)]
    offset: u32,
}

#[derive(Subcommand)]
enum McpCommand {
    /// Serve MCP for the project. Stdout carries protocol messages only;
    /// logs go to stderr.
    Serve {
        #[arg(long, value_enum, default_value_t = Transport::Stdio)]
        transport: Transport,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Transport {
    Stdio,
}

fn init_logging(default: &str) {
    let filter = EnvFilter::try_from_env("KRYPTON_LOG").unwrap_or_else(|_| EnvFilter::new(default));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Command::Assess(cmd) = cli.command {
        init_logging("warn");
        std::process::exit(assess::run(cmd));
    }
    let quiet = matches!(cli.command, Command::Mcp(_));
    init_logging(if quiet { "warn" } else { "info" });

    match cli.command {
        Command::Init { dir, name } => commands::init(&dir, name),
        Command::Status => commands::status(&cli.project),
        Command::Scope(cmd) => commands::scope(&cli.project, cmd),
        Command::Proxy(args) => commands::proxy(&cli.project, args),
        Command::Ca(cmd) => commands::ca(cmd),
        Command::Traffic(cmd) => commands::traffic(&cli.project, cmd),
        Command::Vars(cmd) => commands::vars(&cli.project, cmd),
        Command::Diff(args) => tools::diff(&cli.project, args),
        Command::Compare(args) => tools::compare(args),
        Command::Decode(args) => tools::decode(args),
        Command::Inspect { id, part, reveal } => commands::inspect(&cli.project, &id, part, reveal),
        Command::Rules(cmd) => rules::run(&cli.project, cmd),
        Command::Sitemap(cmd) => commands::sitemap(&cli.project, cmd),
        Command::Send(args) => commands::send(&cli.project, args),
        Command::Race(args) => commands::race(&cli.project, args),
        Command::Sequencer(args) => jobs::sequencer(&cli.project, args),
        Command::Graphql(args) => jobs::graphql(&cli.project, args),
        Command::Intruder(args) => jobs::intruder(&cli.project, args),
        Command::Crawl(args) => jobs::crawl(&cli.project, args),
        Command::Browse(args) => jobs::browse(&cli.project, args),
        Command::Roles(cmd) => roles::run(&cli.project, cmd),
        Command::Findings(cmd) => findings::run(&cli.project, cmd),
        Command::Scan(args) => jobs::scan(&cli.project, args),
        Command::Discover(args) => jobs::discover(&cli.project, args),
        Command::Oast(cmd) => oast::run(&cli.project, cmd),
        Command::Plans(cmd) => agent::plans(&cli.project, cmd),
        Command::Hypotheses(cmd) => agent::hypotheses(&cli.project, cmd),
        Command::Surface { json } => agent::surface(&cli.project, json),
        Command::Assess(_) => unreachable!("handled above"),
        Command::Report(args) => report::report(&cli.project, args),
        Command::Project(cmd) => report::project(&cli.project, cmd),
        Command::History(cmd) => history::run(&cli.project, cmd),
        Command::Plugins(cmd) => plugins::run(&cli.project, cmd),
        Command::Access(cmd) => jobs::access(&cli.project, cmd),
        Command::Jobs(cmd) => jobs::jobs(&cli.project, cmd),
        Command::Replay { id, reveal } => commands::replay(&cli.project, &id, reveal),
        Command::Settings(cmd) => commands::settings(&cli.project, cmd),
        Command::Audit { limit } => commands::audit(&cli.project, limit),
        Command::Mcp(McpCommand::Serve { transport }) => match transport {
            Transport::Stdio => commands::mcp_stdio(&cli.project),
        },
    }
}
