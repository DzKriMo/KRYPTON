use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use krypton_domain::{
    AuditEvent, AuditId, AuditOutcome, BlobId, ExchangeId, ExchangeRecord, ProjectId, ProjectInfo,
    TrafficQuery, WsDirection, WsMessage,
};
use krypton_scope::{ScopePolicy, ScopeRule};
use rusqlite::{Connection, OptionalExtension, Row, ToSql, params};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::blobs::BlobStore;
use crate::migrations;
use crate::{BLOB_DIR, DB_FILE};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("a project already exists in {0}")]
    AlreadyExists(PathBuf),
    #[error("{0} is not a KRYPTON project (no {DB_FILE} found)")]
    NotAProject(PathBuf),
    #[error("project schema version {found} is newer than this build supports ({supported})")]
    NewerSchema { found: u32, supported: u32 },
    #[error("stored data is corrupt: {0}")]
    Corrupt(String),
}

type Result<T> = std::result::Result<T, StoreError>;

/// Handle to one open project. Safe to share between threads; database
/// access is serialized through a mutex and each call holds it briefly.
/// Blobs up to this size are kept in the database.
const INLINE_LIMIT: usize = 256 * 1024;

#[derive(Debug)]
pub struct Store {
    root: PathBuf,
    conn: Mutex<Connection>,
    /// The scope policy last built, reused while its version is current,
    /// since every captured exchange asks for it.
    scope_cache: Mutex<Option<ScopePolicy>>,
    /// Bumped whenever this process changes match-and-replace rules, so
    /// caches of them in this process know at once.
    rules_generation: std::sync::atomic::AtomicU64,
    pub(crate) blobs: BlobStore,
}

impl Store {
    /// Creates a new project in `dir`, creating the directory if needed.
    pub fn create(dir: &Path, name: &str) -> Result<Self> {
        let db_path = dir.join(DB_FILE);
        if db_path.exists() {
            return Err(StoreError::AlreadyExists(dir.to_path_buf()));
        }
        std::fs::create_dir_all(dir.join(BLOB_DIR))?;
        let store = Self::connect(dir)?;
        store
            .lock()
            .prepare_cached(
                "INSERT INTO project (singleton, id, name, created_at_ms) VALUES (1, ?1, ?2, ?3)",
            )?
            .execute(params![
                ProjectId::new().to_string(),
                name,
                to_ms(OffsetDateTime::now_utc())
            ])?;
        Ok(store)
    }

    /// Opens an existing project and applies any pending migrations.
    pub fn open(dir: &Path) -> Result<Self> {
        if !dir.join(DB_FILE).is_file() {
            return Err(StoreError::NotAProject(dir.to_path_buf()));
        }
        Self::connect(dir)
    }

    fn connect(dir: &Path) -> Result<Self> {
        let mut conn = Connection::open(dir.join(DB_FILE))?;
        // The proxy, the CLI and the MCP server may have the same project
        // open at once. WAL plus a busy timeout lets them take turns.
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        // With WAL, NORMAL keeps the database consistent through a crash
        // and only a power cut can lose the last transactions, which is
        // the right trade for captured traffic.
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        migrations::migrate(&mut conn)?;
        Ok(Self {
            root: dir.to_path_buf(),
            conn: Mutex::new(conn),
            scope_cache: Mutex::new(None),
            rules_generation: std::sync::atomic::AtomicU64::new(0),
            blobs: BlobStore::new(dir.join(BLOB_DIR)),
        })
    }

    /// How many times this process has changed match-and-replace rules.
    pub fn rules_generation(&self) -> u64 {
        self.rules_generation
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn rules_changed(&self) {
        self.rules_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Runs `work` inside one transaction on this store's connection, so
    /// many small writes are committed together. Only for a store no other
    /// thread writes through at the same time, such as the recorder's own.
    pub fn batch<T>(&self, work: impl FnOnce() -> T) -> Result<T> {
        self.lock().execute_batch("BEGIN")?;
        let out = work();
        self.lock().execute_batch("COMMIT")?;
        Ok(out)
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock cannot leave SQLite in a broken
        // state (transactions roll back on drop), so recover the guard.
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn project(&self) -> Result<ProjectInfo> {
        let conn = self.lock();
        let (id, name, created): (String, String, i64) = conn
            .prepare_cached("SELECT id, name, created_at_ms FROM project WHERE singleton = 1")?
            .query_row([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(ProjectInfo {
            id: parse_id(&id)?,
            name,
            schema_version: migrations::current_version(&conn)?,
            created_at: from_ms(created)?,
        })
    }

    // Scope ---------------------------------------------------------------

    pub fn scope_policy(&self) -> Result<ScopePolicy> {
        let conn = self.lock();
        let version: i64 = conn
            .prepare_cached("SELECT scope_version FROM project WHERE singleton = 1")?
            .query_row([], |r| r.get(0))?;
        let mut cache = self.scope_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(policy) = cache.as_ref()
            && policy.version() == to_u64(version)?
        {
            return Ok(policy.clone());
        }
        let mut stmt = conn.prepare("SELECT spec FROM scope_rules ORDER BY position")?;
        let rules = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .map(|spec| {
                let spec = spec?;
                serde_json::from_str::<ScopeRule>(&spec)
                    .map_err(|e| StoreError::Corrupt(format!("scope rule: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        let policy = ScopePolicy::new(to_u64(version)?, rules);
        *cache = Some(policy.clone());
        Ok(policy)
    }

    /// Appends a rule and returns the new policy version.
    pub fn add_scope_rule(&self, rule: &ScopeRule) -> Result<u64> {
        let spec = serde_json::to_string(rule)
            .map_err(|e| StoreError::Corrupt(format!("scope rule: {e}")))?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.prepare_cached(
            "INSERT INTO scope_rules (id, position, spec)
             VALUES (?1, (SELECT COALESCE(MAX(position), 0) + 1 FROM scope_rules), ?2)",
        )?
        .execute(params![rule.id.to_string(), spec])?;
        let version = bump_scope_version(&tx)?;
        tx.commit()?;
        Ok(version)
    }

    /// Removes a rule. Returns the new policy version, or `None` if no
    /// rule had that id.
    pub fn remove_scope_rule(&self, id: Uuid) -> Result<Option<u64>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let removed = tx
            .prepare_cached("DELETE FROM scope_rules WHERE id = ?1")?
            .execute(params![id.to_string()])?;
        if removed == 0 {
            return Ok(None);
        }
        let version = bump_scope_version(&tx)?;
        tx.commit()?;
        Ok(Some(version))
    }

    // Blobs ---------------------------------------------------------------

    /// Stores message bytes: in the database up to `INLINE_LIMIT`, as a
    /// file above it.
    pub fn put_blob(&self, bytes: &[u8]) -> Result<BlobId> {
        if bytes.len() > INLINE_LIMIT {
            return Ok(self.blobs.put(bytes)?);
        }
        let id = BlobId::new();
        self.lock()
            .prepare_cached("INSERT INTO inline_blobs (id, data) VALUES (?1, ?2)")?
            .execute(params![id.to_string(), bytes])?;
        Ok(id)
    }

    pub fn blob(&self, id: BlobId) -> Result<Vec<u8>> {
        let inline: Option<Vec<u8>> = self
            .lock()
            .prepare_cached("SELECT data FROM inline_blobs WHERE id = ?1")?
            .query_row(params![id.to_string()], |r| r.get(0))
            .optional()?;
        match inline {
            Some(bytes) => Ok(bytes),
            None => Ok(self.blobs.get(id)?),
        }
    }

    // Traffic -------------------------------------------------------------

    pub fn insert_exchange(&self, rec: &ExchangeRecord) -> Result<()> {
        self.lock().prepare_cached("INSERT INTO exchanges (
                id, source, method, url, host, port, protocol,
                request_blob, request_size, request_truncated,
                response_blob, response_size, response_truncated,
                status_code, started_at_ms, duration_ms, in_scope, error, parent_id,
                original_request_blob, original_request_size,
                original_response_blob, original_response_size, rewrites, job_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
                ?20, ?21, ?22, ?23, ?24, ?25)")?.execute(params![
                rec.id.to_string(),
                rec.source.as_str(),
                rec.method,
                rec.url,
                rec.host.to_ascii_lowercase(),
                rec.port,
                rec.protocol,
                rec.request_blob.to_string(),
                to_i64(rec.request_size)?,
                rec.request_truncated,
                rec.response_blob.map(|b| b.to_string()),
                rec.response_size.map(to_i64).transpose()?,
                rec.response_truncated,
                rec.status_code,
                to_ms(rec.started_at),
                rec.duration_ms.map(to_i64).transpose()?,
                rec.in_scope,
                rec.error,
                rec.parent.map(|p| p.to_string()),
                rec.original_request_blob.map(|b| b.to_string()),
                rec.original_request_size.map(to_i64).transpose()?,
                rec.original_response_blob.map(|b| b.to_string()),
                rec.original_response_size.map(to_i64).transpose()?,
                (!rec.rewrites.is_empty())
                    .then(|| serde_json::to_string(&rec.rewrites))
                    .transpose()
                    .map_err(|e| StoreError::Corrupt(e.to_string()))?,
                rec.job.map(|j| j.to_string()),
            ])?;
        Ok(())
    }

    pub fn exchange(&self, id: ExchangeId) -> Result<Option<ExchangeRecord>> {
        let conn = self.lock();
        let row = conn
            .query_row(
                &format!("SELECT {EXCHANGE_COLUMNS} FROM exchanges WHERE id = ?1"),
                params![id.to_string()],
                RawExchange::from_row,
            )
            .optional()?;
        row.map(RawExchange::into_record).transpose()
    }

    /// Newest first. A `limit` of 0 means 50.
    pub fn search_exchanges(&self, q: &TrafficQuery) -> Result<Vec<ExchangeRecord>> {
        let mut clauses: Vec<&str> = Vec::new();
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        if let Some(host) = &q.host {
            clauses.push("host = ?");
            args.push(Box::new(host.to_ascii_lowercase()));
        }
        if let Some(method) = &q.method {
            clauses.push("method = ?");
            args.push(Box::new(method.to_ascii_uppercase()));
        }
        if let Some(status) = q.status {
            clauses.push("status_code = ?");
            args.push(Box::new(status));
        }
        if let Some(text) = &q.url_contains {
            clauses.push("lower(url) LIKE ? ESCAPE '\\'");
            args.push(Box::new(format!("%{}%", escape_like(&text.to_lowercase()))));
        }
        if q.in_scope_only {
            clauses.push("in_scope = 1");
        }
        let filter = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let limit = if q.limit == 0 { 50 } else { q.limit };
        args.push(Box::new(limit));
        args.push(Box::new(q.offset));

        let sql = format!(
            "SELECT {EXCHANGE_COLUMNS} FROM exchanges {filter}
             ORDER BY started_at_ms DESC, rowid DESC LIMIT ? OFFSET ?"
        );
        let conn = self.lock();
        let mut stmt = conn.prepare(&sql)?;
        let params: Vec<&dyn ToSql> = args.iter().map(|a| a.as_ref()).collect();
        let rows = stmt
            .query_map(params.as_slice(), RawExchange::from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.into_iter().map(RawExchange::into_record).collect()
    }

    /// Returns `(total, in_scope)` exchange counts.
    pub fn exchange_counts(&self) -> Result<(u64, u64)> {
        let (total, in_scope): (i64, i64) = self
            .lock()
            .prepare_cached("SELECT COUNT(*), COALESCE(SUM(in_scope), 0) FROM exchanges")?
            .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok((to_u64(total)?, to_u64(in_scope)?))
    }

    // WebSocket messages --------------------------------------------------

    pub fn insert_ws_message(&self, message: &WsMessage) -> Result<()> {
        self.lock()
            .prepare_cached(
                "INSERT INTO ws_messages (exchange_id, seq, direction, opcode, payload, size,
                truncated, compressed, injected, at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?
            .execute(params![
                message.exchange.to_string(),
                to_i64(message.seq)?,
                message.direction.as_str(),
                message.opcode,
                message.payload,
                to_i64(message.size)?,
                message.truncated,
                message.compressed,
                message.injected,
                to_ms(message.at),
            ])?;
        Ok(())
    }

    /// Messages of one connection in order.
    pub fn ws_messages(
        &self,
        exchange: ExchangeId,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<WsMessage>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT seq, direction, opcode, payload, size, truncated, compressed, injected, at_ms
             FROM ws_messages WHERE exchange_id = ?1 ORDER BY seq LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt
            .query_map(params![exchange.to_string(), limit, offset], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u8>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, bool>(5)?,
                    r.get::<_, bool>(6)?,
                    r.get::<_, bool>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(
                |(seq, direction, opcode, payload, size, truncated, compressed, injected, at)| {
                    Ok(WsMessage {
                        exchange,
                        seq: to_u64(seq)?,
                        direction: match direction.as_str() {
                            "client_to_server" => WsDirection::ClientToServer,
                            "server_to_client" => WsDirection::ServerToClient,
                            other => {
                                return Err(StoreError::Corrupt(format!(
                                    "WebSocket direction `{other}`"
                                )));
                            }
                        },
                        opcode,
                        payload,
                        size: to_u64(size)?,
                        truncated,
                        compressed,
                        injected,
                        at: from_ms(at)?,
                    })
                },
            )
            .collect()
    }

    pub fn ws_message_count(&self, exchange: ExchangeId) -> Result<u64> {
        let count: i64 = self
            .lock()
            .prepare_cached("SELECT COUNT(*) FROM ws_messages WHERE exchange_id = ?1")?
            .query_row(params![exchange.to_string()], |r| r.get(0))?;
        to_u64(count)
    }

    // Settings ------------------------------------------------------------

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .lock()
            .prepare_cached("SELECT value FROM settings WHERE key = ?1")?
            .query_row(params![key], |r| r.get(0))
            .optional()?)
    }

    pub fn clear_setting(&self, key: &str) -> Result<()> {
        self.lock()
            .prepare_cached("DELETE FROM settings WHERE key = ?1")?
            .execute(params![key])?;
        Ok(())
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.lock()
            .prepare_cached(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            )?
            .execute(params![key, value])?;
        Ok(())
    }

    // Audit ---------------------------------------------------------------

    pub fn append_audit(&self, event: &AuditEvent) -> Result<()> {
        self.lock()
            .prepare_cached(
                "INSERT INTO audit_log (id, at_ms, actor, action, target, outcome, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?
            .execute(params![
                event.id.to_string(),
                to_ms(event.at),
                event.actor,
                event.action,
                event.target,
                event.outcome.as_str(),
                event.detail,
            ])?;
        Ok(())
    }

    /// Newest first.
    pub fn audit_events(&self, limit: u32, offset: u32) -> Result<Vec<AuditEvent>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, at_ms, actor, action, target, outcome, detail FROM audit_log
             ORDER BY at_ms DESC, rowid DESC LIMIT ?1 OFFSET ?2",
        )?;
        let rows = stmt
            .query_map(params![limit, offset], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(id, at, actor, action, target, outcome, detail)| {
                Ok(AuditEvent {
                    id: parse_id::<AuditId>(&id)?,
                    at: from_ms(at)?,
                    actor,
                    action,
                    target,
                    outcome: match outcome.as_str() {
                        "allowed" => AuditOutcome::Allowed,
                        "denied" => AuditOutcome::Denied,
                        "failed" => AuditOutcome::Failed,
                        other => {
                            return Err(StoreError::Corrupt(format!("audit outcome `{other}`")));
                        }
                    },
                    detail,
                })
            })
            .collect()
    }
}

const EXCHANGE_COLUMNS: &str = "id, source, method, url, host, port, protocol,
    request_blob, request_size, request_truncated,
    response_blob, response_size, response_truncated,
    status_code, started_at_ms, duration_ms, in_scope, error, parent_id,
    original_request_blob, original_request_size,
    original_response_blob, original_response_size, rewrites, job_id";

/// A row as SQLite returns it, before ids and enums are validated.
struct RawExchange {
    id: String,
    source: String,
    method: String,
    url: String,
    host: String,
    port: u16,
    protocol: String,
    request_blob: String,
    request_size: i64,
    request_truncated: bool,
    response_blob: Option<String>,
    response_size: Option<i64>,
    response_truncated: bool,
    status_code: Option<u16>,
    started_at_ms: i64,
    duration_ms: Option<i64>,
    in_scope: bool,
    error: Option<String>,
    parent_id: Option<String>,
    original_request_blob: Option<String>,
    original_request_size: Option<i64>,
    original_response_blob: Option<String>,
    original_response_size: Option<i64>,
    rewrites: Option<String>,
    job_id: Option<String>,
}

impl RawExchange {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            source: r.get(1)?,
            method: r.get(2)?,
            url: r.get(3)?,
            host: r.get(4)?,
            port: r.get(5)?,
            protocol: r.get(6)?,
            request_blob: r.get(7)?,
            request_size: r.get(8)?,
            request_truncated: r.get(9)?,
            response_blob: r.get(10)?,
            response_size: r.get(11)?,
            response_truncated: r.get(12)?,
            status_code: r.get(13)?,
            started_at_ms: r.get(14)?,
            duration_ms: r.get(15)?,
            in_scope: r.get(16)?,
            error: r.get(17)?,
            parent_id: r.get(18)?,
            original_request_blob: r.get(19)?,
            original_request_size: r.get(20)?,
            original_response_blob: r.get(21)?,
            original_response_size: r.get(22)?,
            rewrites: r.get(23)?,
            job_id: r.get(24)?,
        })
    }

    fn into_record(self) -> Result<ExchangeRecord> {
        Ok(ExchangeRecord {
            id: parse_id(&self.id)?,
            source: self.source.parse().map_err(StoreError::Corrupt)?,
            method: self.method,
            url: self.url,
            host: self.host,
            port: self.port,
            protocol: self.protocol,
            request_blob: parse_id(&self.request_blob)?,
            request_size: to_u64(self.request_size)?,
            request_truncated: self.request_truncated,
            original_request_blob: self
                .original_request_blob
                .as_deref()
                .map(parse_id)
                .transpose()?,
            original_request_size: self.original_request_size.map(to_u64).transpose()?,
            response_blob: self.response_blob.as_deref().map(parse_id).transpose()?,
            response_size: self.response_size.map(to_u64).transpose()?,
            response_truncated: self.response_truncated,
            original_response_blob: self
                .original_response_blob
                .as_deref()
                .map(parse_id)
                .transpose()?,
            original_response_size: self.original_response_size.map(to_u64).transpose()?,
            rewrites: match self.rewrites {
                None => Vec::new(),
                Some(json) => serde_json::from_str(&json)
                    .map_err(|e| StoreError::Corrupt(format!("rewrites list: {e}")))?,
            },
            job: self
                .job_id
                .as_deref()
                .map(|j| {
                    j.parse()
                        .map_err(|_| StoreError::Corrupt(format!("job id `{j}`")))
                })
                .transpose()?,
            status_code: self.status_code,
            started_at: from_ms(self.started_at_ms)?,
            duration_ms: self.duration_ms.map(to_u64).transpose()?,
            in_scope: self.in_scope,
            error: self.error,
            parent: self.parent_id.as_deref().map(parse_id).transpose()?,
        })
    }
}

fn bump_scope_version(tx: &rusqlite::Transaction<'_>) -> Result<u64> {
    tx.prepare_cached("UPDATE project SET scope_version = scope_version + 1 WHERE singleton = 1")?
        .execute([])?;
    let version: i64 = tx
        .prepare_cached("SELECT scope_version FROM project WHERE singleton = 1")?
        .query_row([], |r| r.get(0))?;
    to_u64(version)
}

fn escape_like(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn parse_id<T: FromStr>(text: &str) -> Result<T> {
    text.parse()
        .map_err(|_| StoreError::Corrupt(format!("invalid id `{text}`")))
}

pub(crate) fn to_ms(at: OffsetDateTime) -> i64 {
    (at.unix_timestamp_nanos() / 1_000_000) as i64
}

pub(crate) fn from_ms(ms: i64) -> Result<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .map_err(|e| StoreError::Corrupt(format!("timestamp {ms}: {e}")))
}

pub(crate) fn to_i64(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| StoreError::Corrupt(format!("{n} does not fit in i64")))
}

pub(crate) fn to_u64(n: i64) -> Result<u64> {
    u64::try_from(n).map_err(|_| StoreError::Corrupt(format!("negative value {n}")))
}
