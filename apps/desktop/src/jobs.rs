//! Tauri commands for Intruder and background jobs (ADR 0014). Jobs run on
//! the app's runtime; the page polls their rows for progress, and pausing
//! or cancelling goes through the project, so the CLI sees the same state.

use krypton_application::{AccessRow, ResultOrder, ResultQuery};
use krypton_domain::{
    AccessSpec, CrawlSpec, IntruderSpec, JobLimits, JobRecord, JobResult, JobStatus, ScanSpec,
    TrafficQuery,
};
use tauri::State;
use uuid::Uuid;

use crate::commands::{ACTOR, Result, text};
use crate::state::AppState;
use crate::views::ExchangeSummary;

fn job_id(id: &str) -> Result<Uuid> {
    Uuid::parse_str(id).map_err(|_| format!("`{id}` is not a valid job id"))
}

/// Starts an attack and returns its job at once; it runs in the
/// background.
#[tauri::command]
pub async fn start_intruder(
    name: String,
    spec: IntruderSpec,
    limits: JobLimits,
    state: State<'_, AppState>,
) -> Result<JobRecord> {
    let app = state.app()?;
    let options = app.client_options().map_err(text)?;
    let job = app
        .start_intruder(&ACTOR, &name, &spec, limits, options)
        .map_err(text)?;
    let record = job.record().clone();
    let id = record.id;
    tauri::async_runtime::spawn(async move {
        // The job's row records the failure; this is for the log.
        if let Err(e) = job.run().await {
            tracing::warn!("job {id} failed: {e}");
        }
    });
    Ok(record)
}

/// Starts a crawl and returns its job at once; it runs in the background.
#[tauri::command]
pub async fn start_crawl(
    name: String,
    spec: CrawlSpec,
    limits: JobLimits,
    state: State<'_, AppState>,
) -> Result<JobRecord> {
    let app = state.app()?;
    let options = app.client_options().map_err(text)?;
    let job = app
        .start_crawl(&ACTOR, &name, &spec, limits, options)
        .map_err(text)?;
    let record = job.record().clone();
    let id = record.id;
    tauri::async_runtime::spawn(async move {
        if let Err(e) = job.run().await {
            tracing::warn!("job {id} failed: {e}");
        }
    });
    Ok(record)
}

/// In-scope requests from history to test, one per method and URL.
#[tauri::command]
pub async fn candidate_requests(
    host: Option<String>,
    url: Option<String>,
    limit: u32,
    include_unsafe: bool,
    state: State<'_, AppState>,
) -> Result<Vec<ExchangeSummary>> {
    let records = state
        .app()?
        .candidate_requests(
            &TrafficQuery {
                host: host.filter(|h| !h.is_empty()),
                url_contains: url.filter(|u| !u.is_empty()),
                limit,
                ..Default::default()
            },
            include_unsafe,
        )
        .map_err(text)?;
    Ok(records.iter().map(ExchangeSummary::from).collect())
}

/// Starts an active scan; it runs in the background and records findings
/// as checks confirm them.
#[tauri::command]
pub async fn start_scan(
    spec: ScanSpec,
    limits: JobLimits,
    state: State<'_, AppState>,
) -> Result<JobRecord> {
    let app = state.app()?;
    let options = app.client_options().map_err(text)?;
    let job = app
        .start_scan(&ACTOR, "", &spec, limits, options)
        .map_err(text)?;
    let record = job.record().clone();
    let id = record.id;
    tauri::async_runtime::spawn(async move {
        if let Err(e) = job.run().await {
            tracing::warn!("job {id} failed: {e}");
        }
    });
    Ok(record)
}

/// Starts an access-control test; it runs in the background.
#[tauri::command]
pub async fn start_access_test(
    name: String,
    spec: AccessSpec,
    limits: JobLimits,
    state: State<'_, AppState>,
) -> Result<JobRecord> {
    let app = state.app()?;
    let options = app.client_options().map_err(text)?;
    let job = app
        .start_access_test(&ACTOR, &name, &spec, limits, options)
        .map_err(text)?;
    let record = job.record().clone();
    let id = record.id;
    tauri::async_runtime::spawn(async move {
        if let Err(e) = job.run().await {
            tracing::warn!("job {id} failed: {e}");
        }
    });
    Ok(record)
}

#[tauri::command]
pub async fn access_matrix(id: String, state: State<'_, AppState>) -> Result<Vec<AccessRow>> {
    state.app()?.access_matrix(job_id(&id)?).map_err(text)
}

#[tauri::command]
pub async fn crawl_spec(id: String, state: State<'_, AppState>) -> Result<CrawlSpec> {
    state.app()?.crawl_spec(job_id(&id)?).map_err(text)
}

#[tauri::command]
pub async fn jobs(state: State<'_, AppState>) -> Result<Vec<JobRecord>> {
    state.app()?.jobs(100).map_err(text)
}

#[tauri::command]
pub async fn job(id: String, state: State<'_, AppState>) -> Result<JobRecord> {
    state.app()?.job(job_id(&id)?).map_err(text)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn job_results(
    id: String,
    sort: String,
    descending: bool,
    status: Option<u16>,
    matched_only: bool,
    limit: u32,
    offset: u32,
    state: State<'_, AppState>,
) -> Result<Vec<JobResult>> {
    let order = match sort.as_str() {
        "status" => ResultOrder::Status,
        "length" => ResultOrder::Length,
        "time" => ResultOrder::Duration,
        _ => ResultOrder::Seq,
    };
    state
        .app()?
        .job_results(
            job_id(&id)?,
            &ResultQuery {
                order,
                descending,
                status,
                matched_only,
                limit,
                offset,
            },
        )
        .map_err(text)
}

/// `pause`, `resume` or `cancel`.
#[tauri::command]
pub async fn control_job(
    id: String,
    action: String,
    state: State<'_, AppState>,
) -> Result<JobRecord> {
    let status = match action.as_str() {
        "pause" => JobStatus::Paused,
        "resume" => JobStatus::Running,
        "cancel" => JobStatus::Cancelled,
        other => return Err(format!("unknown job action `{other}`")),
    };
    state
        .app()?
        .control_job(&ACTOR, job_id(&id)?, status)
        .map_err(text)
}

#[tauri::command]
pub async fn intruder_spec(id: String, state: State<'_, AppState>) -> Result<IntruderSpec> {
    state.app()?.intruder_spec(job_id(&id)?).map_err(text)
}

/// Crawls with a headless browser and returns when it is done.
#[tauri::command]
pub async fn browse(
    seeds: Vec<String>,
    depth: u32,
    max_requests: u64,
    role: Option<String>,
    state: State<'_, AppState>,
) -> Result<krypton_application::BrowseReport> {
    let spec = krypton_application::BrowseSpec {
        seeds,
        max_depth: depth,
        max_pages: 200,
        max_requests,
        settle: std::time::Duration::from_millis(1500),
        role,
        browser: None,
    };
    state.app()?.browse(&ACTOR, &spec).await.map_err(text)
}

/// Starts content discovery; it runs in the background.
#[tauri::command]
pub async fn start_discover(
    name: String,
    spec: krypton_domain::DiscoverSpec,
    limits: JobLimits,
    state: State<'_, AppState>,
) -> Result<JobRecord> {
    let app = state.app()?;
    let options = app.client_options().map_err(text)?;
    let job = app
        .start_discover(&ACTOR, &name, &spec, limits, options)
        .map_err(text)?;
    let record = job.record().clone();
    let id = record.id;
    tauri::async_runtime::spawn(async move {
        if let Err(e) = job.run().await {
            tracing::warn!("job {id} failed: {e}");
        }
    });
    Ok(record)
}

/// Opens captured pages in a headless browser with probes in their query
/// and fragment, for DOM-based cross-site scripting.
#[tauri::command]
pub async fn dom_scan(
    exchanges: Vec<String>,
    role: Option<String>,
    state: State<'_, AppState>,
) -> Result<krypton_application::DomScanReport> {
    let exchanges = exchanges
        .iter()
        .map(|id| crate::commands::parse_id(id))
        .collect::<Result<Vec<_>>>()?;
    let spec = krypton_application::DomScanSpec {
        exchanges,
        role,
        browser: None,
        settle: std::time::Duration::from_millis(500),
        max_requests: 5000,
    };
    state.app()?.dom_scan(&ACTOR, &spec).await.map_err(text)
}
