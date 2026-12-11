//! `krypton intruder` and `krypton jobs`.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use krypton_application::{Krypton, ResultOrder, ResultQuery, StartedJob};
use krypton_domain::{
    AccessSpec, AccessVerdict, Actor, CrawlSpec, ExchangeId, IntruderSpec, JobLimits, JobRecord,
    JobResult, JobStatus, PayloadProcessor, PayloadSet, PayloadSource, ScanSpec, TrafficQuery,
    default_exclude,
};
use uuid::Uuid;

use crate::commands::open;
use crate::commands::parse_exchange_id;
use crate::output::timestamp;
use crate::{AccessCommand, CrawlArgs, IntruderArgs, JobsCommand, ScanArgs, SortArg};

/// Reads `list:PATH` (one payload per line) or
/// `numbers:FROM:TO[:STEP[:WIDTH]]`.
fn payload_source(text: &str) -> Result<PayloadSource> {
    let (kind, rest) = text
        .split_once(':')
        .ok_or_else(|| anyhow!("`{text}` should be list:PATH or numbers:FROM:TO"))?;
    match kind {
        "list" => {
            let content = std::fs::read_to_string(rest)
                .with_context(|| format!("could not read payload list {rest}"))?;
            let items = content
                .lines()
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect();
            Ok(PayloadSource::List { items })
        }
        "numbers" => {
            let parts: Vec<&str> = rest.split(':').collect();
            let number = |i: usize, default: i64| -> Result<i64> {
                parts.get(i).map_or(Ok(default), |p| {
                    p.parse()
                        .with_context(|| format!("`{p}` in `{text}` is not a number"))
                })
            };
            if parts.len() < 2 || parts.len() > 4 {
                bail!("`{text}` should be numbers:FROM:TO[:STEP[:WIDTH]]");
            }
            let from = number(0, 0)?;
            let to = number(1, 0)?;
            let step = number(2, if to < from { -1 } else { 1 })?;
            let width = usize::try_from(number(3, 0)?).context("the width cannot be negative")?;
            Ok(PayloadSource::Numbers {
                from,
                to,
                step,
                width,
            })
        }
        other => bail!("unknown payload source `{other}`; use list or numbers"),
    }
}

fn spec_from_args(args: &IntruderArgs) -> Result<IntruderSpec> {
    if let Some(path) = &args.spec {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("could not read {}", path.display()))?;
        return serde_json::from_str(&text)
            .with_context(|| format!("{} is not a valid Intruder spec", path.display()));
    }
    let target = args
        .target
        .clone()
        .ok_or_else(|| anyhow!("--target is required without --spec"))?;
    let template = match &args.template {
        Some(path) => std::fs::read_to_string(path)
            .with_context(|| format!("could not read {}", path.display()))?,
        None => bail!("--template is required without --spec"),
    };
    if args.set.is_empty() {
        bail!("give at least one payload set with --set");
    }
    let mut processors = Vec::new();
    if let Some(text) = &args.prefix {
        processors.push(PayloadProcessor::Prefix { text: text.clone() });
    }
    if let Some(text) = &args.suffix {
        processors.push(PayloadProcessor::Suffix { text: text.clone() });
    }
    for step in &args.transform {
        processors.push(PayloadProcessor::Transform { step: step.clone() });
    }
    let payload_sets = args
        .set
        .iter()
        .map(|s| {
            Ok(PayloadSet {
                source: payload_source(s)?,
                processors: processors.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(IntruderSpec {
        target,
        template,
        attack: args.attack.into(),
        payload_sets,
        grep_match: args.grep_match.clone(),
        grep_extract: args.extract.clone(),
        raw: args.raw,
        role: args.role.clone(),
    })
}

fn job_line(job: &JobRecord) -> String {
    format!(
        "{}  {}  {:<9} {:<11} {:>6}/{:<6} {:>5} failed  {}",
        job.id,
        timestamp(job.created_at),
        job.kind,
        job.status.as_str(),
        job.done,
        job.total,
        job.errors,
        job.name
    )
}

fn print_results(results: &[JobResult]) {
    for r in results {
        let status = r.status.map_or_else(|| "---".into(), |s| s.to_string());
        let length = r.length.map_or_else(|| "-".into(), |l| l.to_string());
        let ms = r
            .duration_ms
            .map_or_else(|| "-".into(), |d| format!("{d}ms"));
        let grep: String = r
            .matches
            .iter()
            .map(|m| if *m { 'x' } else { '.' })
            .collect();
        let mut line = format!(
            "{:>6}  {status:>3}  {length:>8}  {ms:>7}  {grep:<4}  {}",
            r.seq,
            r.payloads.join(" | ")
        );
        for extract in r.extracts.iter().flatten() {
            line.push_str(&format!("  [{extract}]"));
        }
        if let Some(error) = &r.error {
            line.push_str(&format!("  ({error})"));
        }
        println!("{line}");
    }
}

pub fn intruder(project: &Path, args: IntruderArgs) -> Result<()> {
    let app = open(project)?;
    let spec = spec_from_args(&args)?;
    let limits = limits_from(args.rate, args.concurrency, args.max);
    let options = app.client_options()?;
    let job = app.start_intruder(&Actor::Cli, &args.name, &spec, limits, options)?;
    let id = job.id();
    let finished = run_in_foreground(&app, job)?;
    let results = app.job_results(
        id,
        &ResultQuery {
            limit: args.show,
            ..Default::default()
        },
    )?;
    print_results(&results);
    if finished.done > u64::from(args.show) {
        eprintln!(
            "Showing the first {}; see `krypton jobs results {id}`.",
            args.show
        );
    }
    Ok(())
}

/// Runs a job until it ends, printing progress. Ctrl+C cancels it.
fn run_in_foreground(app: &Krypton, job: StartedJob) -> Result<JobRecord> {
    let id = job.id();
    let limits = job.record().limits;
    let size = if job.record().kind == "crawl" {
        format!("{} URLs to start with", job.record().total)
    } else {
        format!("{} requests", job.record().total)
    };
    eprintln!(
        "Job {id}: {size}, at up to {} per second, {} at once. Ctrl+C cancels.",
        limits.requests_per_second, limits.concurrency
    );
    let runtime = tokio::runtime::Runtime::new()?;
    let finished = runtime.block_on(async {
        let mut run = tokio::spawn(job.run());
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                joined = &mut run => {
                    break joined
                        .map_err(|e| anyhow!("the job stopped: {e}"))?
                        .map_err(anyhow::Error::from);
                }
                _ = tokio::signal::ctrl_c() => {
                    eprintln!("Cancelling...");
                    app.control_job(&Actor::Cli, id, JobStatus::Cancelled).ok();
                }
                _ = tick.tick() => {
                    if let Ok(job) = app.job(id) {
                        eprintln!("  {}/{} sent, {} failed", job.done, job.total, job.errors);
                    }
                }
            }
        }
    })?;
    eprintln!(
        "Job {id} {}: {} sent, {} failed.",
        finished.status, finished.done, finished.errors
    );
    Ok(finished)
}

fn limits_from(rate: Option<f64>, concurrency: Option<u32>, max: Option<u64>) -> JobLimits {
    let defaults = JobLimits::default();
    JobLimits {
        requests_per_second: rate.unwrap_or(defaults.requests_per_second),
        concurrency: concurrency.unwrap_or(defaults.concurrency),
        max_requests: max.unwrap_or(defaults.max_requests),
    }
}

pub fn crawl(project: &Path, args: CrawlArgs) -> Result<()> {
    let app = open(project)?;
    let spec = match &args.spec {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("could not read {}", path.display()))?;
            serde_json::from_str(&text)
                .with_context(|| format!("{} is not a valid crawl spec", path.display()))?
        }
        None => CrawlSpec {
            seeds: args.seed.clone(),
            max_depth: args.depth,
            headers: args.header.clone(),
            exclude: if args.exclude.is_empty() {
                default_exclude()
            } else {
                args.exclude.clone()
            },
            well_known: !args.no_well_known,
            graphql: args.graphql,
            role: args.role.clone(),
        },
    };
    let limits = limits_from(args.rate, args.concurrency, args.max);
    let options = app.client_options()?;
    let job = app.start_crawl(&Actor::Cli, &args.name, &spec, limits, options)?;
    let id = job.id();
    let finished = run_in_foreground(&app, job)?;
    let results = app.job_results(
        id,
        &ResultQuery {
            limit: args.show,
            ..Default::default()
        },
    )?;
    print_results(&results);
    if finished.done > u64::from(args.show) {
        eprintln!(
            "Showing the first {}; see `krypton jobs results {id}` or `krypton sitemap list`.",
            args.show
        );
    }
    Ok(())
}

pub fn access(project: &Path, cmd: AccessCommand) -> Result<()> {
    let app = open(project)?;
    let id = match cmd {
        AccessCommand::Show { id, same_only } => {
            return print_matrix(&app, parse_job(&id)?, same_only);
        }
        AccessCommand::Run(args) => {
            let exchanges = pick(
                &app,
                &args.exchange,
                args.host.clone(),
                args.url.clone(),
                args.limit,
                args.include_unsafe,
            )?;
            let spec = AccessSpec {
                exchanges,
                roles: args.role.clone(),
                anonymous: !args.no_anonymous,
                include_unsafe: args.include_unsafe,
            };
            let limits = limits_from(args.rate, args.concurrency, None);
            let options = app.client_options()?;
            let job = app.start_access_test(&Actor::Cli, &args.name, &spec, limits, options)?;
            let id = job.id();
            run_in_foreground(&app, job)?;
            id
        }
    };
    print_matrix(&app, id, false)
}

/// Exchange ids from flags and from history.
fn pick(
    app: &Krypton,
    ids: &[String],
    host: Option<String>,
    url: Option<String>,
    limit: u32,
    include_unsafe: bool,
) -> Result<Vec<ExchangeId>> {
    let mut exchanges = ids
        .iter()
        .map(|e| parse_exchange_id(e))
        .collect::<Result<Vec<_>>>()?;
    if host.is_some() || url.is_some() {
        let found = app.candidate_requests(
            &TrafficQuery {
                host,
                url_contains: url,
                limit,
                ..Default::default()
            },
            include_unsafe,
        )?;
        exchanges.extend(found.into_iter().map(|r| r.id));
    }
    if exchanges.is_empty() {
        bail!("no requests to test; give --exchange or --host");
    }
    Ok(exchanges)
}

pub fn scan(project: &Path, args: ScanArgs) -> Result<()> {
    let app = open(project)?;
    let exchanges = pick(
        &app,
        &args.exchange,
        args.host.clone(),
        args.url.clone(),
        args.limit,
        args.include_unsafe,
    )?;
    let spec = ScanSpec {
        exchanges: exchanges.clone(),
        checks: args.check.clone(),
        include_unsafe: args.include_unsafe,
        role: args.role.clone(),
    };
    let limits = limits_from(args.rate, args.concurrency, args.max);
    let options = app.client_options()?;
    let job = app.start_scan(&Actor::Cli, "", &spec, limits, options)?;
    let started = job.record().created_at;
    run_in_foreground(&app, job)?;
    if args.dom {
        let spec = krypton_application::DomScanSpec {
            exchanges,
            role: args.role.clone(),
            browser: args.browser.clone(),
            settle: Duration::from_millis(500),
            max_requests: args.max.unwrap_or(5000),
        };
        let runtime = tokio::runtime::Runtime::new()?;
        let report = runtime.block_on(app.dom_scan(&Actor::Cli, &spec))?;
        println!(
            "Browser: {} pages opened {} times with probes, {} requests.",
            report.pages, report.loads, report.requests
        );
    }
    let active = Krypton::active_checks();
    let found: Vec<_> = app
        .findings(&krypton_domain::FindingQuery::default())?
        .into_iter()
        .filter(|f| {
            (active.contains(&f.check.as_str()) || f.check == "dom-xss") && f.last_seen >= started
        })
        .collect();
    if found.is_empty() {
        println!("No active findings.");
    }
    if app.callback_config()?.is_none() {
        println!("Blind checks were skipped: no callback server is set (krypton oast set).");
    }
    for f in &found {
        println!(
            "{}  {:<8} {:<9} {} {}  {}",
            f.id,
            f.severity.as_str(),
            f.confidence.as_str(),
            f.host,
            f.location,
            f.title
        );
    }
    Ok(())
}

fn print_matrix(app: &Krypton, id: Uuid, same_only: bool) -> Result<()> {
    let rows = app.access_matrix(id)?;
    for row in rows {
        let same = row.cells.iter().any(|c| c.verdict == AccessVerdict::Same);
        if same_only && !same {
            continue;
        }
        let original = row
            .original_status
            .map_or_else(|| "---".into(), |s| s.to_string());
        println!("{} {}  (original {original})", row.method, row.url);
        for cell in &row.cells {
            let status = cell.status.map_or_else(|| "---".into(), |s| s.to_string());
            let mark = if cell.verdict == AccessVerdict::Same {
                "  <- check"
            } else {
                ""
            };
            println!(
                "    {:<20} {status:>3}  {:<9}{mark}",
                cell.role,
                cell.verdict.as_str()
            );
        }
    }
    Ok(())
}

fn parse_job(text: &str) -> Result<Uuid> {
    Uuid::parse_str(text).with_context(|| format!("`{text}` is not a valid job id"))
}

fn control(app: &Krypton, id: &str, status: JobStatus) -> Result<()> {
    let job = app.control_job(&Actor::Cli, parse_job(id)?, status)?;
    println!("{}", job_line(&job));
    Ok(())
}

pub fn jobs(project: &Path, cmd: JobsCommand) -> Result<()> {
    let app = open(project)?;
    match cmd {
        JobsCommand::List { limit } => {
            let jobs = app.jobs(limit)?;
            if jobs.is_empty() {
                println!("No jobs yet.");
            }
            for job in &jobs {
                println!("{}", job_line(job));
            }
        }
        JobsCommand::Show { id } => {
            let job = app.job(parse_job(&id)?)?;
            println!("{}", job_line(&job));
            println!(
                "limits: {} per second, {} at once, at most {} requests",
                job.limits.requests_per_second, job.limits.concurrency, job.limits.max_requests
            );
            println!("started by {}", job.actor);
            if let Some(at) = job.finished_at {
                println!("ended {}", timestamp(at));
            }
            if let Some(error) = &job.error {
                println!("error: {error}");
            }
        }
        JobsCommand::Results {
            id,
            sort,
            desc,
            status,
            matched,
            limit,
            offset,
        } => {
            let order = match sort {
                SortArg::Seq => ResultOrder::Seq,
                SortArg::Status => ResultOrder::Status,
                SortArg::Length => ResultOrder::Length,
                SortArg::Time => ResultOrder::Duration,
            };
            let results = app.job_results(
                parse_job(&id)?,
                &ResultQuery {
                    order,
                    descending: desc,
                    status,
                    matched_only: matched,
                    limit,
                    offset,
                },
            )?;
            print_results(&results);
        }
        JobsCommand::Spec { id } => {
            let id = parse_job(&id)?;
            let text = match app.job(id)?.kind.as_str() {
                "crawl" => serde_json::to_string_pretty(&app.crawl_spec(id)?)?,
                "access" => serde_json::to_string_pretty(&app.access_spec(id)?)?,
                "scan" => serde_json::to_string_pretty(&app.scan_spec(id)?)?,
                "discover" => serde_json::to_string_pretty(&app.discover_spec(id)?)?,
                _ => serde_json::to_string_pretty(&app.intruder_spec(id)?)?,
            };
            println!("{text}");
        }
        JobsCommand::Pause { id } => control(&app, &id, JobStatus::Paused)?,
        JobsCommand::Resume { id } => control(&app, &id, JobStatus::Running)?,
        JobsCommand::Cancel { id } => control(&app, &id, JobStatus::Cancelled)?,
    }
    Ok(())
}

pub fn graphql(project: &Path, args: crate::GraphqlArgs) -> Result<()> {
    let app = open(project)?;
    let spec = krypton_domain::GraphqlSpec {
        url: args.url.clone(),
        include_mutations: args.mutations,
        role: args.role.clone(),
    };
    let limits = limits_from(args.rate, args.concurrency, None);
    let options = app.client_options()?;
    let job = app.start_graphql(&Actor::Cli, "", &spec, limits, options)?;
    let record = run_in_foreground(&app, job)?;
    let results = app.job_results(
        record.id,
        &ResultQuery {
            limit: 1000,
            ..ResultQuery::default()
        },
    )?;
    if results.len() <= 1 {
        println!("No operations: the endpoint did not answer introspection with a schema.");
        return Ok(());
    }
    for r in results.iter().skip(1) {
        let status = r.status.map_or_else(|| "---".into(), |s| s.to_string());
        println!(
            "{status:>3}  {}",
            r.payloads.first().map_or("", String::as_str)
        );
    }
    println!(
        "{} operations sent and recorded. Test their arguments with: krypton scan --url {}",
        results.len() - 1,
        args.url
    );
    Ok(())
}

pub fn sequencer(project: &Path, args: crate::SequencerArgs) -> Result<()> {
    let app = open(project)?;
    let id = match &args.job {
        Some(job) => parse_job(job)?,
        None => {
            let from = match (&args.cookie, &args.header, &args.body) {
                (Some(name), _, _) => krypton_domain::ExtractFrom::Cookie { name: name.clone() },
                (_, Some(name), _) => krypton_domain::ExtractFrom::Header { name: name.clone() },
                (_, _, Some(pattern)) => krypton_domain::ExtractFrom::Body {
                    pattern: pattern.clone(),
                },
                _ => anyhow::bail!("say where the token is: --cookie, --header or --body"),
            };
            let exchange = args.exchange.as_deref().context("give --exchange")?;
            let spec = krypton_domain::SequencerSpec {
                exchange: krypton_domain::ExchangeId::from_uuid(parse_job(exchange)?),
                from,
                count: args.count,
                role: args.role.clone(),
            };
            let limits = limits_from(args.rate, args.concurrency, Some(u64::from(args.count)));
            let options = app.client_options()?;
            let job = app.start_sequencer(&Actor::Cli, "", &spec, limits, options)?;
            run_in_foreground(&app, job)?.id
        }
    };
    let r = app.sequencer_report(id)?;
    println!(
        "{} samples, {} distinct, {} to {} characters of {} ({} characters seen).",
        r.samples, r.distinct, r.min_length, r.max_length, r.alphabet, r.alphabet_size
    );
    println!(
        "Entropy: about {:.0} bits over {} changing positions, at most.",
        r.entropy_bits,
        r.positions.len()
    );
    for test in &r.bit_tests {
        let mark = if test.passed { "pass" } else { "FAIL" };
        println!("  {mark}  {}: {}", test.name, test.detail);
    }
    for note in &r.notes {
        println!("  {note}");
    }
    println!("Verdict: {}.", r.verdict);
    Ok(())
}

pub fn discover(project: &Path, args: crate::DiscoverArgs) -> Result<()> {
    let app = open(project)?;
    let words = match &args.wordlist {
        Some(path) => std::fs::read_to_string(path)
            .with_context(|| format!("could not read {}", path.display()))?
            .lines()
            .map(str::to_string)
            .collect(),
        None => Vec::new(),
    };
    let spec = krypton_domain::DiscoverSpec {
        base: args.base.clone(),
        words,
        extensions: args
            .extensions
            .iter()
            .flat_map(|e| e.split(','))
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty())
            .collect(),
        max_depth: args.depth,
        role: args.role.clone(),
    };
    let limits = limits_from(args.rate, args.concurrency, args.max);
    let options = app.client_options()?;
    let job = app.start_discover(&Actor::Cli, "", &spec, limits, options)?;
    let record = run_in_foreground(&app, job)?;
    let found = app.job_results(
        record.id,
        &ResultQuery {
            matched_only: true,
            limit: 1000,
            ..ResultQuery::default()
        },
    )?;
    if found.is_empty() {
        println!("Nothing found.");
    }
    for r in &found {
        let status = r.status.map_or_else(|| "---".into(), |s| s.to_string());
        let length = r.length.map_or_else(|| "-".into(), |l| l.to_string());
        println!(
            "{status:>3} {length:>8}  {}",
            r.payloads.get(3).map_or("", String::as_str)
        );
    }
    Ok(())
}

pub fn browse(project: &Path, args: crate::BrowseArgs) -> Result<()> {
    let app = open(project)?;
    let spec = krypton_application::BrowseSpec {
        seeds: args.seed,
        max_depth: args.depth,
        max_pages: args.max_pages,
        max_requests: args.max_requests,
        settle: Duration::from_millis(args.wait_ms),
        role: args.role,
        browser: args.browser,
    };
    let runtime = tokio::runtime::Runtime::new()?;
    let report = runtime.block_on(app.browse(&Actor::Cli, &spec))?;
    println!(
        "Opened {} pages; {} requests recorded, {} blocked, {} in-scope links found.",
        report.pages, report.requests, report.blocked, report.links_found
    );
    if !report.https_recorded {
        println!(
            "HTTPS was not decrypted, so HTTPS requests were not recorded: create a CA with `krypton ca init`."
        );
    }
    for (host, count) in &report.blocked_hosts {
        println!("  blocked {count} requests to {host}");
    }
    Ok(())
}
