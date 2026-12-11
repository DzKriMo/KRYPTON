//! Removing old history (ADR 0024).

use std::collections::HashSet;

use krypton_domain::{BlobId, ExchangeId, Finding, FindingQuery, Hypothesis};
use rusqlite::{OptionalExtension, params};
use time::OffsetDateTime;

use crate::store::{Store, StoreError, to_ms};

type Result<T> = std::result::Result<T, StoreError>;

/// An exchange's request, response and original message blob ids.
type BlobColumns = (String, Option<String>, Option<String>, Option<String>);

/// Which exchanges to remove. Every limit is optional.
#[derive(Debug, Clone, Copy, Default)]
pub struct PruneRule {
    /// Remove exchanges captured before this.
    pub before: Option<OffsetDateTime>,
    /// Remove out-of-scope exchanges captured before this.
    pub out_of_scope_before: Option<OffsetDateTime>,
    /// Keep only this many of the newest exchanges.
    pub keep_newest: Option<u64>,
}

/// What a prune removed, or would remove.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Pruned {
    pub exchanges: u64,
    /// Exchanges that matched but are kept as evidence or in Repeater.
    pub kept: u64,
    pub bytes: u64,
}

fn parse_ids(text: &str) -> Option<ExchangeId> {
    text.parse().ok()
}

impl Store {
    /// Exchanges that must stay: evidence of findings and hypotheses,
    /// sends in Repeater tabs, and evidence waiting on a callback.
    pub fn pinned_exchanges(&self) -> Result<HashSet<ExchangeId>> {
        let mut pinned = HashSet::new();
        let findings: Vec<Finding> = self.findings(&FindingQuery {
            limit: 1_000_000,
            ..Default::default()
        })?;
        for f in findings {
            pinned.extend(f.evidence.iter().filter_map(|e| e.exchange));
        }
        let hypotheses: Vec<Hypothesis> = self.hypotheses()?;
        for h in hypotheses {
            pinned.extend(h.evidence);
        }
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT exchange_id FROM repeater_sends")?;
        for id in stmt.query_map([], |r| r.get::<_, String>(0))? {
            pinned.extend(parse_ids(&id?));
        }
        let mut stmt = conn.prepare("SELECT sighting FROM callback_probes")?;
        for text in stmt.query_map([], |r| r.get::<_, String>(0))? {
            if let Ok(s) = serde_json::from_str::<krypton_domain::Sighting>(&text?) {
                pinned.extend(s.evidence.iter().filter_map(|e| e.exchange));
            }
        }
        Ok(pinned)
    }

    /// The exchanges a rule matches, oldest first, with whether each is
    /// pinned.
    fn matching(&self, rule: &PruneRule) -> Result<Vec<ExchangeId>> {
        let conn = self.lock();
        let mut ids = Vec::new();
        let mut collect = |sql: &str, value: i64| -> Result<()> {
            let mut stmt = conn.prepare(sql)?;
            for id in stmt.query_map(params![value], |r| r.get::<_, String>(0))? {
                ids.extend(parse_ids(&id?));
            }
            Ok(())
        };
        if let Some(before) = rule.before {
            collect(
                "SELECT id FROM exchanges WHERE started_at_ms < ?1",
                to_ms(before),
            )?;
        }
        if let Some(before) = rule.out_of_scope_before {
            collect(
                "SELECT id FROM exchanges WHERE in_scope = 0 AND started_at_ms < ?1",
                to_ms(before),
            )?;
        }
        if let Some(keep) = rule.keep_newest {
            collect(
                "SELECT id FROM exchanges ORDER BY started_at_ms DESC LIMIT -1 OFFSET ?1",
                i64::try_from(keep).unwrap_or(i64::MAX),
            )?;
        }
        let mut seen = HashSet::new();
        ids.retain(|id| seen.insert(*id));
        Ok(ids)
    }

    /// Removes the exchanges a rule matches, except pinned ones, with
    /// their WebSocket messages and blobs. Job results that pointed at
    /// them keep their numbers but lose the link. With `dry_run`, only
    /// counts.
    pub fn prune(&self, rule: &PruneRule, dry_run: bool) -> Result<Pruned> {
        let pinned = self.pinned_exchanges()?;
        let matching = self.matching(rule)?;
        let (keep, remove): (Vec<_>, Vec<_>) =
            matching.into_iter().partition(|id| pinned.contains(id));
        let mut pruned = Pruned {
            exchanges: remove.len() as u64,
            kept: keep.len() as u64,
            bytes: 0,
        };
        if dry_run || remove.is_empty() {
            if dry_run {
                pruned.bytes = self.blob_bytes(&remove)?;
            }
            return Ok(pruned);
        }
        let mut blobs: Vec<BlobId> = Vec::new();
        {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            for chunk in remove.chunks(500) {
                for id in chunk {
                    let id = id.to_string();
                    let row: Option<BlobColumns> = tx
                        .query_row(
                            "SELECT request_blob, response_blob, original_request_blob,
                                original_response_blob FROM exchanges WHERE id = ?1",
                            params![id],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .ok();
                    if let Some((a, b, c, d)) = row {
                        blobs.extend(
                            [Some(a), b, c, d]
                                .into_iter()
                                .flatten()
                                .filter_map(|t| t.parse::<BlobId>().ok()),
                        );
                    }
                    tx.execute(
                        "DELETE FROM ws_messages WHERE exchange_id = ?1",
                        params![id],
                    )?;
                    tx.execute(
                        "UPDATE job_results SET exchange_id = NULL WHERE exchange_id = ?1",
                        params![id],
                    )?;
                    tx.execute(
                        "UPDATE exchanges SET parent_id = NULL WHERE parent_id = ?1",
                        params![id],
                    )?;
                    tx.execute("DELETE FROM exchanges WHERE id = ?1", params![id])?;
                }
            }
            tx.commit()?;
        }
        for blob in blobs {
            pruned.bytes += self.remove_blob(blob)?;
        }
        Ok(pruned)
    }

    fn blob_bytes(&self, ids: &[ExchangeId]) -> Result<u64> {
        let mut total = 0;
        let conn = self.lock();
        for id in ids {
            let sizes: Option<(i64, Option<i64>)> = conn
                .query_row(
                    "SELECT request_size, response_size FROM exchanges WHERE id = ?1",
                    params![id.to_string()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .ok();
            if let Some((a, b)) = sizes {
                total += u64::try_from(a).unwrap_or(0) + u64::try_from(b.unwrap_or(0)).unwrap_or(0);
            }
        }
        Ok(total)
    }

    /// Every blob an exchange refers to.
    pub fn referenced_blobs(&self) -> Result<HashSet<BlobId>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT request_blob, response_blob, original_request_blob, original_response_blob
             FROM exchanges",
        )?;
        let mut out = HashSet::new();
        let rows = stmt.query_map([], |r| {
            Ok([
                Some(r.get::<_, String>(0)?),
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ])
        })?;
        for row in rows {
            out.extend(
                row?.into_iter()
                    .flatten()
                    .filter_map(|t| t.parse::<BlobId>().ok()),
            );
        }
        Ok(out)
    }

    /// Deletes blob files nothing refers to, and stray files in the blob
    /// folder. Returns how many files and bytes went.
    pub fn clean_blobs(&self, dry_run: bool) -> Result<(u64, u64)> {
        let referenced = self.referenced_blobs()?;
        let (mut files, mut bytes) = (0, 0);
        let inline: Vec<(String, u64)> = {
            let conn = self.lock();
            let mut stmt = conn.prepare("SELECT id, length(data) FROM inline_blobs")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows.into_iter()
                .map(|(id, len)| (id, u64::try_from(len).unwrap_or(0)))
                .collect()
        };
        for (id, size) in inline {
            if id
                .parse::<BlobId>()
                .is_ok_and(|id| referenced.contains(&id))
            {
                continue;
            }
            if !dry_run {
                self.lock()
                    .execute("DELETE FROM inline_blobs WHERE id = ?1", params![id])?;
            }
            files += 1;
            bytes += size;
        }
        for (id, path, size) in self.blobs.list()? {
            if id.is_some_and(|id| referenced.contains(&id)) {
                continue;
            }
            if !dry_run {
                self.blobs.remove_path(&path)?;
            }
            files += 1;
            bytes += size;
        }
        Ok((files, bytes))
    }

    fn remove_blob(&self, id: BlobId) -> Result<u64> {
        let conn = self.lock();
        let size: Option<i64> = conn
            .query_row(
                "SELECT length(data) FROM inline_blobs WHERE id = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(size) = size {
            conn.execute(
                "DELETE FROM inline_blobs WHERE id = ?1",
                params![id.to_string()],
            )?;
            return Ok(u64::try_from(size).unwrap_or(0));
        }
        drop(conn);
        Ok(self.blobs.remove(id)?)
    }

    /// Gives back the space SQLite holds after large deletes.
    pub fn vacuum(&self) -> Result<()> {
        self.lock().execute_batch("VACUUM")?;
        Ok(())
    }
}
