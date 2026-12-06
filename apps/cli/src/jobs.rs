//! `krypton intruder` and `krypton jobs`.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use krypton_application::{Krypton, ResultOrder, ResultQuery};
use krypton_domain::{
    Actor, IntruderSpec, JobLimits, JobRecord, JobResult, JobStatus, PayloadProcessor, PayloadSet,
    PayloadSource,
};
use uuid::Uuid;

use crate::commands::open;
use crate::output::timestamp;
use crate::{IntruderArgs, JobsCommand, SortArg};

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
    let defaults = JobLimits::default();
    let limits = JobLimits {
        requests_per_second: args.rate.unwrap_or(defaults.requests_per_second),
        concurrency: args.concurrency.unwrap_or(defaults.concurrency),
        max_requests: args.max.unwrap_or(defaults.max_requests),
    };
    let options = app.client_options()?;
    let job = app.start_intruder(&Actor::Cli, &args.name, &spec, limits, options)?;
    let id = job.id();
    let limits = job.record().limits;
    eprintln!(
        "Job {id}: {} requests at up to {} per second, {} at once. Ctrl+C cancels.",
        job.record().total,
        limits.requests_per_second,
        limits.concurrency
    );

    let runtime = tokio::runtime::Runtime::new()?;
    let finished = runtime.block_on(async {
        let mut run = tokio::spawn(job.run());
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                joined = &mut run => break joined.map_err(|e| anyhow!("the job stopped: {e}"))?.map_err(anyhow::Error::from),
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
            let spec = app.intruder_spec(parse_job(&id)?)?;
            println!("{}", serde_json::to_string_pretty(&spec)?);
        }
        JobsCommand::Pause { id } => control(&app, &id, JobStatus::Paused)?,
        JobsCommand::Resume { id } => control(&app, &id, JobStatus::Running)?,
        JobsCommand::Cancel { id } => control(&app, &id, JobStatus::Cancelled)?,
    }
    Ok(())
}
