//! Scanner findings (ADR 0018). Sightings with the same key merge into
//! one finding that counts how often it was seen.

use krypton_domain::{
    Confidence, Evidence, Finding, FindingQuery, FindingStatus, Severity, Sighting,
};
use rusqlite::{OptionalExtension, Row, params};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::store::{Store, StoreError, from_ms, to_i64, to_ms, to_u64};

type Result<T> = std::result::Result<T, StoreError>;

/// What merging one finding did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergedFinding {
    Added,
    /// Already here; their decision was taken because ours was open.
    Updated,
    /// Already here, nothing to decide.
    Same,
    /// Both sides decided, differently. Ours was kept.
    Conflict {
        ours: FindingStatus,
        theirs: FindingStatus,
    },
}

/// Evidence kept per finding.
const MAX_EVIDENCE: usize = 5;

const COLUMNS: &str = "id, check_id, title, severity, confidence, host, location, detail,
    description, remediation, reproduction, evidence, count, status, first_ms, last_ms";

const SEVERITIES: [Severity; 5] = [
    Severity::Info,
    Severity::Low,
    Severity::Medium,
    Severity::High,
    Severity::Critical,
];
const CONFIDENCES: [Confidence; 3] = [Confidence::Tentative, Confidence::Firm, Confidence::Certain];

fn rank<T: PartialEq>(all: &[T], value: &T) -> i64 {
    all.iter().position(|v| v == value).unwrap_or(0) as i64
}

fn from_rank<T: Copy>(all: &[T], rank: i64) -> Result<T> {
    usize::try_from(rank)
        .ok()
        .and_then(|i| all.get(i).copied())
        .ok_or_else(|| StoreError::Corrupt(format!("rank {rank}")))
}

fn json<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(e.to_string()))
}

fn parse<T: serde::de::DeserializeOwned>(text: &str, what: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| StoreError::Corrupt(format!("{what}: {e}")))
}

type RawFinding = (
    String,
    String,
    String,
    i64,
    i64,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    i64,
    i64,
);

fn raw(r: &Row<'_>) -> rusqlite::Result<RawFinding> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        r.get(14)?,
        r.get(15)?,
    ))
}

fn finding(raw: RawFinding) -> Result<Finding> {
    let (
        id,
        check,
        title,
        severity,
        confidence,
        host,
        location,
        detail,
        description,
        remediation,
        reproduction,
        evidence,
        count,
        status,
        first,
        last,
    ) = raw;
    Ok(Finding {
        id: id
            .parse()
            .map_err(|_| StoreError::Corrupt(format!("finding id `{id}`")))?,
        check,
        title,
        severity: from_rank(&SEVERITIES, severity)?,
        confidence: from_rank(&CONFIDENCES, confidence)?,
        host,
        location,
        detail,
        description,
        remediation,
        reproduction: parse(&reproduction, "reproduction")?,
        evidence: parse(&evidence, "evidence")?,
        count: to_u64(count)?,
        status: status.parse().map_err(StoreError::Corrupt)?,
        first_seen: from_ms(first)?,
        last_seen: from_ms(last)?,
    })
}

impl Store {
    /// Adds an observation: a new finding, or one more sighting of an
    /// existing one. A fixed finding seen again is open again. Returns the
    /// finding's id and whether it is new.
    pub fn record_finding(&self, o: &Sighting) -> Result<(Uuid, bool)> {
        let now = to_ms(OffsetDateTime::now_utc());
        let key = o.key();
        let conn = self.lock();
        let existing: Option<(String, String, i64, i64, String)> = conn
            .query_row(
                "SELECT id, evidence, severity, confidence, status FROM findings WHERE key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((id, evidence, severity, confidence, status)) = existing else {
            let id = Uuid::new_v4();
            let evidence: Vec<&Evidence> = o.evidence.iter().take(MAX_EVIDENCE).collect();
            conn.execute(
                "INSERT INTO findings (id, key, check_id, title, severity, confidence, host,
                    location, detail, description, remediation, reproduction, evidence, count,
                    status, first_ms, last_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 1, 'open',
                    ?14, ?14)",
                params![
                    id.to_string(),
                    key,
                    o.check,
                    o.title,
                    rank(&SEVERITIES, &o.severity),
                    rank(&CONFIDENCES, &o.confidence),
                    o.host,
                    o.location,
                    o.detail,
                    o.description,
                    o.remediation,
                    json(&o.reproduction)?,
                    json(&evidence)?,
                    now,
                ],
            )?;
            return Ok((id, true));
        };
        let mut kept: Vec<Evidence> = parse(&evidence, "evidence")?;
        for e in &o.evidence {
            if kept.len() < MAX_EVIDENCE && !kept.iter().any(|k| k.exchange == e.exchange) {
                kept.push(e.clone());
            }
        }
        let status = if status == FindingStatus::Fixed.as_str() {
            FindingStatus::Open.as_str().to_string()
        } else {
            status
        };
        conn.execute(
            "UPDATE findings SET count = count + 1, last_ms = ?2, evidence = ?3,
                severity = ?4, confidence = ?5, status = ?6
             WHERE id = ?1",
            params![
                id,
                now,
                json(&kept)?,
                severity.max(rank(&SEVERITIES, &o.severity)),
                confidence.max(rank(&CONFIDENCES, &o.confidence)),
                status,
            ],
        )?;
        let id = id
            .parse()
            .map_err(|_| StoreError::Corrupt(format!("finding id `{id}`")))?;
        Ok((id, false))
    }

    /// Stores a finding exactly as given, for importing a project. A
    /// finding with the same key already present is left alone. Returns
    /// whether it was added.
    pub fn import_finding(&self, f: &Finding) -> Result<bool> {
        let key = format!("{}|{}|{}|{}", f.check, f.host, f.location, f.detail);
        let added = self.lock().execute(
            "INSERT OR IGNORE INTO findings (id, key, check_id, title, severity, confidence, host,
                location, detail, description, remediation, reproduction, evidence, count,
                status, first_ms, last_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                f.id.to_string(),
                key,
                f.check,
                f.title,
                rank(&SEVERITIES, &f.severity),
                rank(&CONFIDENCES, &f.confidence),
                f.host,
                f.location,
                f.detail,
                f.description,
                f.remediation,
                json(&f.reproduction)?,
                json(&f.evidence)?,
                to_i64(f.count)?,
                f.status.as_str(),
                to_ms(f.first_seen),
                to_ms(f.last_seen),
            ],
        )?;
        Ok(added == 1)
    }

    /// Merges a finding from someone else's project. A new key is added
    /// as it is. For a key already here, evidence is joined (up to the
    /// usual limit), the count and times widened, and their decision taken
    /// if ours is still open. When both decided differently, ours stays
    /// and the conflict is returned.
    pub fn merge_finding(&self, theirs: &Finding) -> Result<MergedFinding> {
        if self.import_finding(theirs)? {
            return Ok(MergedFinding::Added);
        }
        let key = format!(
            "{}|{}|{}|{}",
            theirs.check, theirs.host, theirs.location, theirs.detail
        );
        let conn = self.lock();
        let (id, status, evidence, count, first, last): (String, String, String, i64, i64, i64) =
            conn.query_row(
                "SELECT id, status, evidence, count, first_ms, last_ms FROM findings WHERE key = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )?;
        let mut kept: Vec<Evidence> = parse(&evidence, "evidence")?;
        for e in &theirs.evidence {
            if kept.len() < MAX_EVIDENCE && !kept.iter().any(|k| k.exchange == e.exchange) {
                kept.push(e.clone());
            }
        }
        let ours: FindingStatus = status
            .parse()
            .map_err(|_| StoreError::Corrupt(format!("finding status `{status}`")))?;
        let (next, outcome) = if ours == theirs.status {
            (ours, MergedFinding::Same)
        } else if ours == FindingStatus::Open {
            (theirs.status, MergedFinding::Updated)
        } else if theirs.status == FindingStatus::Open {
            (ours, MergedFinding::Same)
        } else {
            (
                ours,
                MergedFinding::Conflict {
                    ours,
                    theirs: theirs.status,
                },
            )
        };
        conn.execute(
            "UPDATE findings SET evidence = ?2, count = ?3, first_ms = ?4, last_ms = ?5,
                status = ?6 WHERE id = ?1",
            params![
                id,
                json(&kept)?,
                count.max(to_i64(theirs.count)?),
                first.min(to_ms(theirs.first_seen)),
                last.max(to_ms(theirs.last_seen)),
                next.as_str(),
            ],
        )?;
        Ok(outcome)
    }

    pub fn finding(&self, id: Uuid) -> Result<Option<Finding>> {
        self.lock()
            .query_row(
                &format!("SELECT {COLUMNS} FROM findings WHERE id = ?1"),
                params![id.to_string()],
                raw,
            )
            .optional()?
            .map(finding)
            .transpose()
    }

    /// Most severe first, then most recently seen.
    pub fn findings(&self, q: &FindingQuery) -> Result<Vec<Finding>> {
        let limit = if q.limit == 0 { 200 } else { q.limit.min(1000) };
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM findings
             WHERE severity >= ?1
               AND (?2 IS NULL OR status = ?2)
               AND (?3 IS NULL OR host = ?3)
               AND (?4 IS NULL OR check_id = ?4)
             ORDER BY severity DESC, last_ms DESC
             LIMIT ?5 OFFSET ?6"
        ))?;
        let rows = stmt.query_map(
            params![
                q.min_severity.map_or(0, |s| rank(&SEVERITIES, &s)),
                q.status.map(|s| s.as_str()),
                q.host,
                q.check,
                limit,
                q.offset,
            ],
            raw,
        )?;
        rows.map(|row| finding(row?)).collect()
    }

    pub fn set_finding_status(&self, id: Uuid, status: FindingStatus) -> Result<bool> {
        Ok(self.lock().execute(
            "UPDATE findings SET status = ?2 WHERE id = ?1",
            params![id.to_string(), status.as_str()],
        )? > 0)
    }
}
