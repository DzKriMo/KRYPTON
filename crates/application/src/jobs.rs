//! The engine that runs every bulk send (ADR 0014). A job is a lazily
//! produced list of requests. The engine paces them, keeps a bounded number
//! in flight, reads the job's row for pause and cancel before each send,
//! and records one result per request.

use std::sync::Arc;
use std::time::Duration;

use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, JobLimits, JobRecord, JobResult, JobStatus, Source,
};
use krypton_proxy::client::{ClientOptions, is_connect_failure};
use krypton_storage::ResultQuery;
use time::OffsetDateTime;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until};
use tracing::warn;
use uuid::Uuid;

use crate::repeater::{JobLink, McpSendPolicy, SendRequest};
use crate::service::{AppError, Krypton};

type Result<T> = std::result::Result<T, AppError>;

/// The most any job may do, whoever starts it.
pub const MAX_LIMITS: JobLimits = JobLimits {
    requests_per_second: 50.0,
    concurrency: 20,
    max_requests: 100_000,
};

/// The most a job started by an MCP client may do.
pub const MCP_LIMITS: JobLimits = JobLimits {
    requests_per_second: 2.0,
    concurrency: 1,
    max_requests: 500,
};

/// How long to wait before sending again after a connection failure.
const RETRY_AFTER: Duration = Duration::from_secs(2);

/// How often a paused job checks whether it was resumed.
const PAUSE_POLL: Duration = Duration::from_millis(250);

/// One request a job will send.
pub(crate) struct Planned {
    pub target: String,
    pub request: Vec<u8>,
    /// What went into it, recorded with its result.
    pub payloads: Vec<String>,
    /// The role to send it as, if any.
    pub role: Option<String>,
    /// Looks at this request's response instead of the job's inspector.
    pub inspect: Option<Inspector>,
}

/// Looks at a response and returns grep matches and extracts.
pub(crate) type Inspector = Arc<dyn Fn(&[u8]) -> (Vec<bool>, Vec<Option<String>>) + Send + Sync>;

/// What a job sends. The engine asks for requests one at a time and
/// reports each response back, so work such as a crawl can grow as it
/// goes.
pub(crate) trait JobWork: Send {
    /// The next request, or `None` if there is nothing to send until a
    /// request in flight finishes.
    fn next(&mut self) -> Option<Planned>;
    /// Requests known so far, sent or not.
    fn total(&self) -> u64;
    /// Looks at each response on the task that sent it.
    fn inspector(&self) -> Inspector;
    /// Called with each response that came back, in order of arrival,
    /// with its result (which names the exchange it was recorded as).
    fn finished(&mut self, _result: &mut JobResult, _url: &str, _response: &[u8]) {}
}

/// Everything the engine needs to start a job.
pub(crate) struct JobPlan {
    pub kind: &'static str,
    pub name: String,
    pub source: Source,
    /// Shown in the audit log.
    pub target: String,
    /// The spec as JSON, kept so a job can be read back or run again.
    pub spec: String,
    pub work: Box<dyn JobWork>,
    /// Out-of-band probes to wait for once every request is sent.
    pub settle: Option<Settle>,
}

/// A job that sent probes with callback ids waits this long after its
/// last request, then polls the callback server once (ADR 0020).
pub(crate) struct Settle {
    pub wait: Duration,
    /// How many probes went out; nothing to wait for if none did.
    pub sent: Arc<std::sync::atomic::AtomicU64>,
}

/// A job that has been recorded and audited and is ready to run.
pub struct StartedJob {
    app: Krypton,
    actor: Actor,
    record: JobRecord,
    plan: JobPlan,
    options: ClientOptions,
}

impl StartedJob {
    pub fn id(&self) -> Uuid {
        self.record.id
    }

    pub fn record(&self) -> &JobRecord {
        &self.record
    }

    /// Sends every request, then records how the job ended. Returns the
    /// final job record. Errors only when the project itself fails.
    pub async fn run(self) -> Result<JobRecord> {
        let StartedJob {
            app,
            actor,
            record,
            plan,
            options,
        } = self;
        let id = record.id;
        let settle = plan.settle.as_ref().map(|s| (s.wait, Arc::clone(&s.sent)));
        let outcome = drive(&app, &actor, &record, plan, options.clone()).await;
        if let (Ok((JobStatus::Finished, _)), Some((wait, sent))) = (&outcome, settle)
            && sent.load(std::sync::atomic::Ordering::Relaxed) > 0
        {
            sleep(wait).await;
            if let Err(e) = app.poll_callbacks(&actor, &options).await {
                warn!(job = %id, "could not poll the callback server: {e}");
            }
        }
        let store = app.store();
        let (status, error, counts) = match &outcome {
            Ok((status, counts)) => (*status, None, *counts),
            Err(e) => (JobStatus::Failed, Some(e.to_string()), (0, 0)),
        };
        store.finish_job(id, status, error.as_deref())?;
        let finished = store
            .job(id)?
            .ok_or_else(|| AppError::NotFound(format!("job {id} disappeared")))?;
        let (done, errors) = if outcome.is_ok() {
            counts
        } else {
            (finished.done, finished.errors)
        };
        app.audit(
            AuditEvent::now(
                &actor,
                format!("{}.finish", record.kind),
                AuditOutcome::Allowed,
            )
            .with_target(record.name.clone())
            .with_detail(format!(
                "job {id} {}; {done} sent, {errors} failed{}",
                finished.status,
                error.map(|e| format!("; {e}")).unwrap_or_default()
            )),
        )?;
        outcome.map(|_| finished)
    }
}

/// Applies the engine's ceilings to what a caller asked for.
pub fn clamp_limits(asked: JobLimits, actor: &Actor) -> Result<JobLimits> {
    if !asked.requests_per_second.is_finite() || asked.requests_per_second <= 0.0 {
        return Err(AppError::Invalid(
            "requests per second must be a positive number".into(),
        ));
    }
    if asked.concurrency == 0 || asked.max_requests == 0 {
        return Err(AppError::Invalid(
            "concurrency and the request limit must be at least 1".into(),
        ));
    }
    let ceiling = if matches!(actor, Actor::Mcp(_)) {
        MCP_LIMITS
    } else {
        MAX_LIMITS
    };
    Ok(JobLimits {
        requests_per_second: asked.requests_per_second.min(ceiling.requests_per_second),
        concurrency: asked.concurrency.min(ceiling.concurrency),
        max_requests: asked.max_requests.min(ceiling.max_requests),
    })
}

impl Krypton {
    /// Records and audits a job, after checking that the actor may run
    /// one. The job does nothing until [`StartedJob::run`] is awaited.
    pub(crate) fn start_job(
        &self,
        actor: &Actor,
        plan: JobPlan,
        limits: JobLimits,
        options: ClientOptions,
    ) -> Result<StartedJob> {
        let action = format!("{}.start", plan.kind);
        if matches!(actor, Actor::Mcp(_)) && self.mcp_send_policy()? == McpSendPolicy::Off {
            let reason = "sending through MCP is turned off for this project";
            self.audit(
                AuditEvent::now(actor, action, AuditOutcome::Denied)
                    .with_target(plan.target.clone())
                    .with_detail(reason),
            )?;
            return Err(AppError::NotPermitted(reason.into()));
        }
        let limits = clamp_limits(limits, actor)?;
        let known = plan.work.total();
        if known == 0 {
            return Err(AppError::Invalid("the job has no requests to send".into()));
        }
        let record = JobRecord {
            id: Uuid::new_v4(),
            kind: plan.kind.to_string(),
            name: plan.name.clone(),
            status: JobStatus::Running,
            total: known.min(limits.max_requests),
            done: 0,
            errors: 0,
            limits,
            actor: actor.to_string(),
            created_at: OffsetDateTime::now_utc(),
            finished_at: None,
            error: None,
        };
        self.store().insert_job(&record, &plan.spec)?;
        let capped = if known > record.total {
            format!(" (capped from {known})")
        } else {
            String::new()
        };
        self.audit(
            AuditEvent::now(actor, action, AuditOutcome::Allowed)
                .with_target(plan.target.clone())
                .with_detail(format!(
                    "job {} `{}`: {} requests{capped}, {} per second, {} at once",
                    record.id,
                    record.name,
                    record.total,
                    limits.requests_per_second,
                    limits.concurrency
                )),
        )?;
        Ok(StartedJob {
            app: self.clone(),
            actor: actor.clone(),
            record,
            plan,
            options,
        })
    }

    pub fn jobs(&self, limit: u32) -> Result<Vec<JobRecord>> {
        Ok(self.store().jobs(limit.clamp(1, 500))?)
    }

    pub fn job(&self, id: Uuid) -> Result<JobRecord> {
        self.store()
            .job(id)?
            .ok_or_else(|| AppError::NotFound(format!("no job with id {id}")))
    }

    pub fn job_results(&self, id: Uuid, query: &ResultQuery) -> Result<Vec<JobResult>> {
        self.job(id)?;
        let mut query = query.clone();
        // 0 means the store's default page.
        query.limit = query.limit.min(1000);
        Ok(self.store().job_results(id, &query)?)
    }

    /// Pauses, resumes or cancels a job, from any process with the
    /// project open. The engine running it notices before its next send.
    pub fn control_job(&self, actor: &Actor, id: Uuid, status: JobStatus) -> Result<JobRecord> {
        if !matches!(
            status,
            JobStatus::Running | JobStatus::Paused | JobStatus::Cancelled
        ) {
            return Err(AppError::Invalid(format!(
                "a job can be paused, resumed or cancelled, not set to {status}"
            )));
        }
        let job = self.job(id)?;
        if !self.store().set_job_status(id, status)? {
            return Err(AppError::Invalid(format!(
                "job {id} has already ended ({})",
                job.status
            )));
        }
        let verb = match status {
            JobStatus::Running => "resume",
            JobStatus::Paused => "pause",
            _ => "cancel",
        };
        self.audit(
            AuditEvent::now(actor, format!("{}.{verb}", job.kind), AuditOutcome::Allowed)
                .with_target(job.name)
                .with_detail(format!("job {id}")),
        )?;
        self.job(id)
    }
}

/// Runs the sends and returns how the job ended with (sent, failed).
async fn drive(
    app: &Krypton,
    actor: &Actor,
    record: &JobRecord,
    plan: JobPlan,
    options: ClientOptions,
) -> Result<(JobStatus, (u64, u64))> {
    let id = record.id;
    let limits = record.limits;
    let interval = Duration::from_secs_f64(1.0 / limits.requests_per_second);
    let concurrency = usize::try_from(limits.concurrency).unwrap_or(1);
    let link = JobLink {
        id,
        source: plan.source,
    };
    let store = app.store();
    let max = limits.max_requests;
    let mut work = plan.work;
    let inspect = work.inspector();
    let mut pending: Option<Planned> = None;
    let mut in_flight = JoinSet::new();
    let mut next_at = Instant::now();
    let (mut seq, mut done, mut errors) = (0u64, 0u64, 0u64);
    let mut cancelled = false;

    loop {
        let control = store.job_control(id)?;
        cancelled |= control == Some(JobStatus::Cancelled);
        let paused = control == Some(JobStatus::Paused);
        if pending.is_none() && !cancelled && seq < max {
            pending = work.next();
        }
        let can_send = !cancelled && !paused && pending.is_some() && in_flight.len() < concurrency;
        if !can_send && in_flight.is_empty() {
            if paused && !cancelled {
                store.job_progress(id, work.total().min(max), done, errors)?;
                sleep(PAUSE_POLL).await;
                continue;
            }
            break;
        }
        tokio::select! {
            () = sleep_until(next_at), if can_send => {
                let Some(planned) = pending.take() else { continue };
                next_at = Instant::now() + interval;
                let app = app.clone();
                let actor = actor.clone();
                let options = options.clone();
                let inspect = Arc::clone(&inspect);
                let n = seq;
                seq += 1;
                in_flight.spawn(async move {
                    send_one(&app, &actor, link, n, planned, &options, inspect).await
                });
            }
            Some(joined) = in_flight.join_next(), if !in_flight.is_empty() => {
                let (mut result, response) =
                    joined.map_err(|e| AppError::Invalid(format!("a send failed: {e}")))?;
                done += 1;
                if result.error.is_some() {
                    errors += 1;
                }
                // Work hears about every send, even one refused before it
                // left, so it never waits on an answer that will not come.
                let (url, bytes) = response.unwrap_or_default();
                work.finished(&mut result, &url, &bytes);
                store.insert_job_result(id, &result)?;
                store.job_progress(id, work.total().min(max), done, errors)?;
            }
        }
    }
    let status = if cancelled {
        JobStatus::Cancelled
    } else {
        JobStatus::Finished
    };
    Ok((status, (done, errors)))
}

async fn send_one(
    app: &Krypton,
    actor: &Actor,
    link: JobLink,
    seq: u64,
    planned: Planned,
    options: &ClientOptions,
    inspect: Inspector,
) -> (JobResult, Option<(String, Vec<u8>)>) {
    let Planned {
        target,
        request,
        payloads,
        role,
        inspect: own,
    } = planned;
    let inspect = own.unwrap_or(inspect);
    let send = || {
        app.send(
            actor,
            SendRequest {
                role: role.clone(),
                ..SendRequest::new(target.clone(), request.clone())
            },
            options,
            Some(link),
        )
    };
    let mut outcome = send().await;
    // A failure while connecting (a resolver hiccup, a dropped SYN) sent
    // nothing, so one more try cannot repeat an effect on the server.
    if let Ok((record, _)) = &outcome
        && record.error.as_deref().is_some_and(is_connect_failure)
    {
        sleep(RETRY_AFTER).await;
        outcome = send().await;
    }
    match outcome {
        Ok((record, response)) => {
            let response = response.unwrap_or_default();
            let (matches, extracts) = inspect(&response);
            let result = JobResult {
                seq,
                exchange: Some(record.id),
                payloads,
                status: record.status_code,
                length: record.response_size,
                duration_ms: record.duration_ms,
                error: record.error,
                matches,
                extracts,
            };
            (result, Some((record.url, response)))
        }
        Err(e) => (
            JobResult {
                seq,
                exchange: None,
                payloads,
                status: None,
                length: None,
                duration_ms: None,
                error: Some(e.to_string()),
                matches: Vec::new(),
                extracts: Vec::new(),
            },
            None,
        ),
    }
}
