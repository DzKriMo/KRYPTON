//! The site map index (ADR 0007). The application decides what an
//! observation contains; this module only counts and lists.

use std::collections::HashMap;

use krypton_domain::{
    EndpointDetail, EndpointKey, EndpointParam, EndpointSummary, ExchangeId, Observation,
};
use rusqlite::{OptionalExtension, Row, ToSql, params};

use crate::store::{Store, StoreError, from_ms, to_i64, to_ms, to_u64};

type Result<T> = std::result::Result<T, StoreError>;

/// Most parameter names kept per endpoint.
pub const MAX_PARAMS_PER_ENDPOINT: u64 = 200;
/// Most distinct raw URLs kept per endpoint.
pub const MAX_URLS_PER_ENDPOINT: u64 = 10;

const SUMMARY_COLUMNS: &str = "e.id, e.scheme, e.host, e.port, e.method, e.path, e.hits,
    e.first_seen_ms, e.last_seen_ms, e.last_exchange_id, e.last_url,
    (SELECT COUNT(*) FROM endpoint_params p WHERE p.endpoint_id = e.id)";

impl Store {
    /// Adds one observation to the index.
    pub fn record_observation(&self, o: &Observation) -> Result<()> {
        let mut conn = self.lock();
        // A savepoint, so this also works inside a recording batch.
        let tx = conn.savepoint()?;
        let at = to_ms(o.at);
        let k = &o.key;
        // In an upsert, every expression sees the row as it was before the
        // update, so the CASEs compare against the previous last_seen_ms.
        tx.prepare_cached(
            "INSERT INTO endpoints (scheme, host, port, method, path, hits,
                first_seen_ms, last_seen_ms, last_exchange_id, last_url)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?6, ?7, ?8)
             ON CONFLICT (scheme, host, port, method, path) DO UPDATE SET
                hits = hits + 1,
                first_seen_ms = min(first_seen_ms, excluded.first_seen_ms),
                last_exchange_id = CASE WHEN excluded.last_seen_ms >= last_seen_ms
                    THEN excluded.last_exchange_id ELSE last_exchange_id END,
                last_url = CASE WHEN excluded.last_seen_ms >= last_seen_ms
                    THEN excluded.last_url ELSE last_url END,
                last_seen_ms = max(last_seen_ms, excluded.last_seen_ms)",
        )?
        .execute(params![
            k.scheme,
            k.host.to_ascii_lowercase(),
            k.port,
            k.method,
            k.path,
            at,
            o.exchange.to_string(),
            o.url,
        ])?;
        let id: i64 = tx
            .prepare_cached(
                "SELECT id FROM endpoints
             WHERE scheme = ?1 AND host = ?2 AND port = ?3 AND method = ?4 AND path = ?5",
            )?
            .query_row(
                params![
                    k.scheme,
                    k.host.to_ascii_lowercase(),
                    k.port,
                    k.method,
                    k.path
                ],
                |r| r.get(0),
            )?;

        if let Some(status) = o.status {
            tx.prepare_cached(
                "INSERT INTO endpoint_statuses (endpoint_id, status, count) VALUES (?1, ?2, 1)
                 ON CONFLICT (endpoint_id, status) DO UPDATE SET count = count + 1",
            )?
            .execute(params![id, status])?;
        }
        if let Some(content_type) = &o.content_type {
            tx.prepare_cached(
                "INSERT INTO endpoint_content_types (endpoint_id, content_type, count)
                 VALUES (?1, ?2, 1)
                 ON CONFLICT (endpoint_id, content_type) DO UPDATE SET count = count + 1",
            )?
            .execute(params![id, content_type])?;
        }

        let mut known: i64 = tx
            .prepare_cached("SELECT COUNT(*) FROM endpoint_params WHERE endpoint_id = ?1")?
            .query_row(params![id], |r| r.get(0))?;
        for (location, name) in &o.params {
            let updated = tx
                .prepare_cached(
                    "UPDATE endpoint_params SET count = count + 1
                 WHERE endpoint_id = ?1 AND location = ?2 AND name = ?3",
                )?
                .execute(params![id, location.as_str(), name])?;
            if updated == 0 && to_u64(known)? < MAX_PARAMS_PER_ENDPOINT {
                tx.prepare_cached(
                    "INSERT INTO endpoint_params (endpoint_id, location, name, count)
                     VALUES (?1, ?2, ?3, 1)",
                )?
                .execute(params![id, location.as_str(), name])?;
                known += 1;
            }
        }

        let urls: i64 = tx
            .prepare_cached("SELECT COUNT(*) FROM endpoint_urls WHERE endpoint_id = ?1")?
            .query_row(params![id], |r| r.get(0))?;
        if to_u64(urls)? < MAX_URLS_PER_ENDPOINT {
            tx.prepare_cached(
                "INSERT OR IGNORE INTO endpoint_urls (endpoint_id, url) VALUES (?1, ?2)",
            )?
            .execute(params![id, o.url])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Removes everything from the index, before a rebuild.
    pub fn clear_endpoints(&self) -> Result<()> {
        self.lock().execute_batch(
            "DELETE FROM endpoint_urls;
             DELETE FROM endpoint_params;
             DELETE FROM endpoint_content_types;
             DELETE FROM endpoint_statuses;
             DELETE FROM endpoints;",
        )?;
        Ok(())
    }

    /// Every endpoint, optionally for one host, ordered by origin, path and
    /// method.
    pub fn endpoints(&self, host: Option<&str>) -> Result<Vec<EndpointSummary>> {
        let host = host.map(str::to_ascii_lowercase);
        let (filter, args): (&str, Vec<&dyn ToSql>) = match &host {
            Some(h) => ("WHERE e.host = ?1", vec![h]),
            None => ("", vec![]),
        };
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {SUMMARY_COLUMNS} FROM endpoints e {filter}
             ORDER BY e.scheme, e.host, e.port, e.path, e.method"
        ))?;
        let mut summaries = stmt
            .query_map(args.as_slice(), RawSummary::from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?
            .into_iter()
            .map(RawSummary::into_summary)
            .collect::<Result<Vec<_>>>()?;

        let mut statuses: HashMap<u64, Vec<(u16, u64)>> = HashMap::new();
        let mut stmt = conn.prepare(&format!(
            "SELECT s.endpoint_id, s.status, s.count FROM endpoint_statuses s
             JOIN endpoints e ON e.id = s.endpoint_id {filter} ORDER BY s.status"
        ))?;
        for row in stmt.query_map(args.as_slice(), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, u16>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })? {
            let (id, status, count) = row?;
            statuses
                .entry(to_u64(id)?)
                .or_default()
                .push((status, to_u64(count)?));
        }

        let mut types: HashMap<u64, Vec<(String, u64)>> = HashMap::new();
        let mut stmt = conn.prepare(&format!(
            "SELECT c.endpoint_id, c.content_type, c.count FROM endpoint_content_types c
             JOIN endpoints e ON e.id = c.endpoint_id {filter}
             ORDER BY c.count DESC, c.content_type"
        ))?;
        for row in stmt.query_map(args.as_slice(), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })? {
            let (id, content_type, count) = row?;
            types
                .entry(to_u64(id)?)
                .or_default()
                .push((content_type, to_u64(count)?));
        }

        for s in &mut summaries {
            s.statuses = statuses.remove(&s.id).unwrap_or_default();
            s.content_types = types.remove(&s.id).unwrap_or_default();
        }
        Ok(summaries)
    }

    pub fn endpoint(&self, id: u64) -> Result<Option<EndpointDetail>> {
        let id = to_i64(id)?;
        let conn = self.lock();
        let raw = conn
            .query_row(
                &format!("SELECT {SUMMARY_COLUMNS} FROM endpoints e WHERE e.id = ?1"),
                params![id],
                RawSummary::from_row,
            )
            .optional()?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let mut summary = raw.into_summary()?;

        let mut stmt = conn.prepare(
            "SELECT status, count FROM endpoint_statuses WHERE endpoint_id = ?1 ORDER BY status",
        )?;
        summary.statuses = stmt
            .query_map(params![id], |r| {
                Ok((r.get::<_, u16>(0)?, r.get::<_, i64>(1)?))
            })?
            .map(|row| {
                let (status, count) = row?;
                Ok((status, to_u64(count)?))
            })
            .collect::<Result<_>>()?;

        let mut stmt = conn.prepare(
            "SELECT content_type, count FROM endpoint_content_types WHERE endpoint_id = ?1
             ORDER BY count DESC, content_type",
        )?;
        summary.content_types = stmt
            .query_map(params![id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?
            .map(|row| {
                let (content_type, count) = row?;
                Ok((content_type, to_u64(count)?))
            })
            .collect::<Result<_>>()?;

        let mut stmt = conn.prepare(
            "SELECT location, name, count FROM endpoint_params WHERE endpoint_id = ?1
             ORDER BY location, name",
        )?;
        let params = stmt
            .query_map(params![id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?
            .map(|row| {
                let (location, name, count) = row?;
                Ok(EndpointParam {
                    location: location.parse().map_err(StoreError::Corrupt)?,
                    name,
                    count: to_u64(count)?,
                })
            })
            .collect::<Result<_>>()?;

        let mut stmt =
            conn.prepare("SELECT url FROM endpoint_urls WHERE endpoint_id = ?1 ORDER BY rowid")?;
        let sample_urls = stmt
            .query_map(params![id], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<_, _>>()?;

        Ok(Some(EndpointDetail {
            summary,
            params,
            sample_urls,
        }))
    }

    /// Exchange ids in the order they were stored, after position `after`,
    /// for walking all of history. Returns `(position, id)` pairs.
    pub fn exchange_ids_after(&self, after: i64, limit: u32) -> Result<Vec<(i64, ExchangeId)>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT rowid, id FROM exchanges WHERE rowid > ?1 ORDER BY rowid LIMIT ?2")?;
        stmt.query_map(params![after, limit], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })?
        .map(|row| {
            let (position, id) = row?;
            let id = id
                .parse()
                .map_err(|_| StoreError::Corrupt(format!("exchange id `{id}`")))?;
            Ok((position, id))
        })
        .collect()
    }
}

struct RawSummary {
    id: i64,
    key: EndpointKey,
    hits: i64,
    first_seen: i64,
    last_seen: i64,
    last_exchange: String,
    last_url: String,
    param_count: i64,
}

impl RawSummary {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            key: EndpointKey {
                scheme: r.get(1)?,
                host: r.get(2)?,
                port: r.get(3)?,
                method: r.get(4)?,
                path: r.get(5)?,
            },
            hits: r.get(6)?,
            first_seen: r.get(7)?,
            last_seen: r.get(8)?,
            last_exchange: r.get(9)?,
            last_url: r.get(10)?,
            param_count: r.get(11)?,
        })
    }

    fn into_summary(self) -> Result<EndpointSummary> {
        Ok(EndpointSummary {
            id: to_u64(self.id)?,
            key: self.key,
            hits: to_u64(self.hits)?,
            first_seen: from_ms(self.first_seen)?,
            last_seen: from_ms(self.last_seen)?,
            last_exchange: self.last_exchange.parse().map_err(|_| {
                StoreError::Corrupt(format!("exchange id `{}`", self.last_exchange))
            })?,
            last_url: self.last_url,
            statuses: Vec::new(),
            content_types: Vec::new(),
            param_count: to_u64(self.param_count)?,
        })
    }
}
