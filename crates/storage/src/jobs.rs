//! Jobs and their per-request results (ADR 0014). A job's row is also how
//! processes control it: pausing or cancelling sets its status, and the
//! engine running it reads that before each request.

use krypton_domain::{ExchangeId, JobLimits, JobRecord, JobResult, JobStatus};
use rusqlite::{OptionalExtension, Row, params};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::store::{Store, StoreError, from_ms, to_i64, to_ms, to_u64};

type Result<T> = std::result::Result<T, StoreError>;

/// A running or paused job whose heartbeat is older than this is shown as
/// interrupted.
const STALE_MS: i64 = 30_000;

const JOB_COLUMNS: &str = "id, kind, name, status, total, done, errors, limits, actor,
    created_ms, heartbeat_ms, finished_ms, error";

/// How to order job results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResultOrder {
    #[default]
    Seq,
    Status,
    Length,
    Duration,
}

/// Which job results to list.
#[derive(Debug, Clone, Default)]
pub struct ResultQuery {
    pub order: ResultOrder,
    pub descending: bool,
    pub status: Option<u16>,
    /// Only results where at least one grep term matched.
    pub matched_only: bool,
    pub limit: u32,
    pub offset: u32,
}

fn json<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(e.to_string()))
}

fn parse<T: serde::de::DeserializeOwned>(text: &str, what: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| StoreError::Corrupt(format!("{what}: {e}")))
}

fn job_from_row(r: &Row<'_>, now_ms: i64) -> rusqlite::Result<Result<JobRecord>> {
    let id: String = r.get(0)?;
    let status: String = r.get(3)?;
    let limits: String = r.get(7)?;
    let heartbeat: i64 = r.get(10)?;
    let finished: Option<i64> = r.get(11)?;
    let (kind, name, actor, error): (String, String, String, Option<String>) =
        (r.get(1)?, r.get(2)?, r.get(8)?, r.get(12)?);
    let (total, done, errors, created): (i64, i64, i64, i64) =
        (r.get(4)?, r.get(5)?, r.get(6)?, r.get(9)?);
    Ok((|| {
        let mut status: JobStatus = status.parse().map_err(StoreError::Corrupt)?;
        if !status.is_over() && now_ms - heartbeat > STALE_MS {
            status = JobStatus::Interrupted;
        }
        Ok(JobRecord {
            id: id
                .parse()
                .map_err(|_| StoreError::Corrupt(format!("job id `{id}`")))?,
            kind,
            name,
            status,
            total: to_u64(total)?,
            done: to_u64(done)?,
            errors: to_u64(errors)?,
            limits: parse::<JobLimits>(&limits, "job limits")?,
            actor,
            created_at: from_ms(created)?,
            finished_at: finished.map(from_ms).transpose()?,
            error,
        })
    })())
}

impl Store {
    /// Records a new running job.
    pub fn insert_job(&self, job: &JobRecord, spec: &str) -> Result<()> {
        let now = to_ms(OffsetDateTime::now_utc());
        self.lock().execute(
            "INSERT INTO jobs (id, kind, name, spec, status, total, done, errors, limits, actor,
                created_ms, heartbeat_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, ?8, ?9, ?9)",
            params![
                job.id.to_string(),
                job.kind,
                job.name,
                spec,
                job.status.as_str(),
                to_i64(job.total)?,
                json(&job.limits)?,
                job.actor,
                now,
            ],
        )?;
        Ok(())
    }

    pub fn job(&self, id: Uuid) -> Result<Option<JobRecord>> {
        let now = to_ms(OffsetDateTime::now_utc());
        self.lock()
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM jobs WHERE id = ?1"),
                params![id.to_string()],
                |r| job_from_row(r, now),
            )
            .optional()?
            .transpose()
    }

    /// The JSON spec a job was started with.
    pub fn job_spec(&self, id: Uuid) -> Result<Option<String>> {
        Ok(self
            .lock()
            .query_row(
                "SELECT spec FROM jobs WHERE id = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Newest first.
    pub fn jobs(&self, limit: u32) -> Result<Vec<JobRecord>> {
        let now = to_ms(OffsetDateTime::now_utc());
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {JOB_COLUMNS} FROM jobs ORDER BY created_ms DESC, rowid DESC LIMIT ?1"
        ))?;
        stmt.query_map(params![limit], |r| job_from_row(r, now))?
            .map(|row| row?)
            .collect()
    }

    /// Changes the status of a job that is still running or paused.
    /// Returns false if it had already ended.
    pub fn set_job_status(&self, id: Uuid, status: JobStatus) -> Result<bool> {
        let finished = status.is_over().then(|| to_ms(OffsetDateTime::now_utc()));
        Ok(self.lock().execute(
            "UPDATE jobs SET status = ?2, finished_ms = COALESCE(?3, finished_ms)
             WHERE id = ?1 AND status IN ('running', 'paused')",
            params![id.to_string(), status.as_str(), finished],
        )? > 0)
    }

    /// The status a person set, without the interrupted reading, for the
    /// engine running the job.
    pub fn job_control(&self, id: Uuid) -> Result<Option<JobStatus>> {
        self.lock()
            .query_row(
                "SELECT status FROM jobs WHERE id = ?1",
                params![id.to_string()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|s| s.parse().map_err(StoreError::Corrupt))
            .transpose()
    }

    /// Records progress and that the job's process is alive.
    pub fn job_progress(&self, id: Uuid, total: u64, done: u64, errors: u64) -> Result<()> {
        self.lock().execute(
            "UPDATE jobs SET total = ?2, done = ?3, errors = ?4, heartbeat_ms = ?5 WHERE id = ?1",
            params![
                id.to_string(),
                to_i64(total)?,
                to_i64(done)?,
                to_i64(errors)?,
                to_ms(OffsetDateTime::now_utc()),
            ],
        )?;
        Ok(())
    }

    /// Ends a job, keeping a cancellation that came first.
    pub fn finish_job(&self, id: Uuid, status: JobStatus, error: Option<&str>) -> Result<()> {
        let now = to_ms(OffsetDateTime::now_utc());
        self.lock().execute(
            "UPDATE jobs SET
                status = CASE WHEN status = 'cancelled' THEN status ELSE ?2 END,
                finished_ms = ?3, heartbeat_ms = ?3, error = ?4
             WHERE id = ?1",
            params![id.to_string(), status.as_str(), now, error],
        )?;
        Ok(())
    }

    pub fn insert_job_result(&self, job: Uuid, result: &JobResult) -> Result<()> {
        self.lock().execute(
            "INSERT INTO job_results (job_id, seq, exchange_id, payloads, status, length,
                duration_ms, error, matches, extracts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                job.to_string(),
                to_i64(result.seq)?,
                result.exchange.map(|e| e.to_string()),
                json(&result.payloads)?,
                result.status,
                result.length.map(to_i64).transpose()?,
                result.duration_ms.map(to_i64).transpose()?,
                result.error,
                json(&result.matches)?,
                json(&result.extracts)?,
            ],
        )?;
        Ok(())
    }

    pub fn job_results(&self, job: Uuid, q: &ResultQuery) -> Result<Vec<JobResult>> {
        let column = match q.order {
            ResultOrder::Seq => "seq",
            ResultOrder::Status => "status",
            ResultOrder::Length => "length",
            ResultOrder::Duration => "duration_ms",
        };
        let direction = if q.descending { "DESC" } else { "ASC" };
        let mut filter = String::from("job_id = ?1");
        if q.status.is_some() {
            filter.push_str(" AND status = ?4");
        } else {
            filter.push_str(" AND ?4 IS NULL");
        }
        if q.matched_only {
            filter.push_str(" AND matches LIKE '%true%'");
        }
        let limit = if q.limit == 0 { 100 } else { q.limit };
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT seq, exchange_id, payloads, status, length, duration_ms, error, matches,
                extracts
             FROM job_results WHERE {filter}
             ORDER BY {column} {direction}, seq ASC LIMIT ?2 OFFSET ?3"
        ))?;
        let rows = stmt.query_map(params![job.to_string(), limit, q.offset, q.status], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<u16>>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, Option<i64>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        rows.map(|row| {
            let (seq, exchange, payloads, status, length, duration, error, matches, extracts) =
                row?;
            Ok(JobResult {
                seq: to_u64(seq)?,
                exchange: exchange
                    .map(|e| {
                        e.parse::<ExchangeId>()
                            .map_err(|_| StoreError::Corrupt(format!("exchange id `{e}`")))
                    })
                    .transpose()?,
                payloads: parse(&payloads, "payloads")?,
                status,
                length: length.map(to_u64).transpose()?,
                duration_ms: duration.map(to_u64).transpose()?,
                error,
                matches: parse(&matches, "grep matches")?,
                extracts: parse(&extracts, "grep extracts")?,
            })
        })
        .collect()
    }

    pub fn job_result_count(&self, job: Uuid) -> Result<u64> {
        let n: i64 = self.lock().query_row(
            "SELECT COUNT(*) FROM job_results WHERE job_id = ?1",
            params![job.to_string()],
            |r| r.get(0),
        )?;
        to_u64(n)
    }
}
