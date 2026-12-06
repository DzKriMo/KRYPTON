//! Project export and import (ADR 0022). An export is a folder of plain
//! JSON files that a person can read, diff and check before handing it
//! over; everything taken from traffic goes through the redactor.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, ExchangeId, ExchangeRecord, Finding, FindingQuery, Hypothesis,
    Source, TrafficQuery,
};
use krypton_scope::ScopeRule;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use krypton_storage::MergedFinding;

use crate::report::Redactor;
use crate::service::{AppError, Krypton};

type Result<T> = std::result::Result<T, AppError>;

/// The version of the export format.
pub const EXPORT_FORMAT: &str = "krypton-export/1";

const MANIFEST: &str = "manifest.json";
const SCOPE: &str = "scope.json";
const EXCHANGES: &str = "exchanges.jsonl";
const FINDINGS: &str = "findings.json";
const HYPOTHESES: &str = "hypotheses.json";

/// What is never exported, whatever the options.
pub const NOT_EXPORTED: &str = "Roles and their sessions, project variables, match-and-replace \
rules, the callback server token, test plans, jobs, WebSocket messages and the audit log are \
not exported.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportManifest {
    pub format: String,
    pub project: String,
    #[serde(with = "time::serde::rfc3339")]
    pub exported_at: OffsetDateTime,
    pub exported_by: String,
    pub redacted: bool,
    pub in_scope_only: bool,
    pub exchanges: u64,
    pub findings: u64,
    pub hypotheses: u64,
    pub scope_rules: u64,
    pub not_exported: String,
}

/// One exchange as exported. Messages are Base64 so binary bodies
/// survive; they are redacted before encoding.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExportedExchange {
    id: ExchangeId,
    source: Source,
    method: String,
    url: String,
    host: String,
    port: u16,
    protocol: String,
    status_code: Option<u16>,
    #[serde(with = "time::serde::rfc3339")]
    started_at: OffsetDateTime,
    duration_ms: Option<u64>,
    in_scope: bool,
    error: Option<String>,
    parent: Option<ExchangeId>,
    request: String,
    request_size: u64,
    request_truncated: bool,
    response: Option<String>,
    response_size: Option<u64>,
    response_truncated: bool,
}

/// What an export should hold.
#[derive(Debug, Clone)]
pub struct ExportOptions {
    pub redactor: Redactor,
    /// Leave out exchanges that were not in scope when captured.
    pub in_scope_only: bool,
}

fn io(path: &Path, e: std::io::Error) -> AppError {
    AppError::Invalid(format!("{}: {e}", path.display()))
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let file = File::create(path).map_err(|e| io(path, e))?;
    serde_json::to_writer_pretty(BufWriter::new(file), value)
        .map_err(|e| AppError::Invalid(format!("{}: {e}", path.display())))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let file = File::open(path).map_err(|e| io(path, e))?;
    serde_json::from_reader(BufReader::new(file))
        .map_err(|e| AppError::Invalid(format!("{}: {e}", path.display())))
}

impl Krypton {
    /// Writes the project to `dir`, which must not exist or be empty.
    /// Only a person may export, and the export is audited with whether
    /// it was redacted.
    pub fn export_project(
        &self,
        actor: &Actor,
        dir: &Path,
        options: &ExportOptions,
    ) -> Result<ExportManifest> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can export a project".into(),
            ));
        }
        if dir.exists() && fs::read_dir(dir).map_err(|e| io(dir, e))?.next().is_some() {
            return Err(AppError::Invalid(format!(
                "{} is not empty; export to a new folder",
                dir.display()
            )));
        }
        fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
        let r = &options.redactor;
        let store = self.store();

        let rules: Vec<ScopeRule> = self.scope()?.rules().to_vec();
        write_json(&dir.join(SCOPE), &rules)?;

        let path = dir.join(EXCHANGES);
        let mut out = BufWriter::new(File::create(&path).map_err(|e| io(&path, e))?);
        let mut exchanges = 0u64;
        let mut offset = 0;
        loop {
            let page = store.search_exchanges(&TrafficQuery {
                in_scope_only: options.in_scope_only,
                limit: 500,
                offset,
                ..Default::default()
            })?;
            if page.is_empty() {
                break;
            }
            offset += 500;
            for rec in page {
                let request = r.message(&store.blob(rec.request_blob)?);
                let response = rec
                    .response_blob
                    .map(|b| store.blob(b))
                    .transpose()?
                    .map(|bytes| BASE64.encode(r.message(&bytes)));
                let line = ExportedExchange {
                    id: rec.id,
                    source: rec.source,
                    method: rec.method,
                    url: r.text(&rec.url),
                    host: rec.host,
                    port: rec.port,
                    protocol: rec.protocol,
                    status_code: rec.status_code,
                    started_at: rec.started_at,
                    duration_ms: rec.duration_ms,
                    in_scope: rec.in_scope,
                    error: rec.error,
                    parent: rec.parent,
                    request: BASE64.encode(&request),
                    request_size: rec.request_size,
                    request_truncated: rec.request_truncated,
                    response,
                    response_size: rec.response_size,
                    response_truncated: rec.response_truncated,
                };
                serde_json::to_writer(&mut out, &line)
                    .map_err(|e| AppError::Invalid(e.to_string()))?;
                out.write_all(b"\n").map_err(|e| io(&path, e))?;
                exchanges += 1;
            }
        }
        out.flush().map_err(|e| io(&path, e))?;

        let findings: Vec<Finding> = store
            .findings(&FindingQuery {
                limit: 100_000,
                ..Default::default()
            })?
            .into_iter()
            .map(|mut f| {
                f.detail = r.text(&f.detail);
                f.description = r.text(&f.description);
                f.reproduction = f.reproduction.iter().map(|s| r.text(s)).collect();
                for e in &mut f.evidence {
                    e.snippet = r.text(&e.snippet);
                }
                f
            })
            .collect();
        write_json(&dir.join(FINDINGS), &findings)?;

        let hypotheses: Vec<Hypothesis> = store
            .hypotheses()?
            .into_iter()
            .map(|mut h| {
                h.reasoning = r.text(&h.reasoning);
                h.notes = h.notes.iter().map(|n| r.text(n)).collect();
                h
            })
            .collect();
        write_json(&dir.join(HYPOTHESES), &hypotheses)?;

        let manifest = ExportManifest {
            format: EXPORT_FORMAT.into(),
            project: self.overview()?.project.name,
            exported_at: OffsetDateTime::now_utc(),
            exported_by: actor.to_string(),
            redacted: r.is_on(),
            in_scope_only: options.in_scope_only,
            exchanges,
            findings: findings.len() as u64,
            hypotheses: hypotheses.len() as u64,
            scope_rules: rules.len() as u64,
            not_exported: NOT_EXPORTED.into(),
        };
        write_json(&dir.join(MANIFEST), &manifest)?;
        self.audit(
            AuditEvent::now(actor, "project.export", AuditOutcome::Allowed)
                .with_target(dir.display().to_string())
                .with_detail(format!(
                    "{exchanges} exchanges, {} findings, {}",
                    manifest.findings,
                    if manifest.redacted {
                        "redacted"
                    } else {
                        "NOT redacted"
                    }
                )),
        )?;
        Ok(manifest)
    }

    /// Creates a project at `dest` from an export. Exchanges keep their
    /// ids, so findings still point at their evidence. The site map is
    /// rebuilt from the imported traffic.
    pub fn import_project(
        actor: &Actor,
        export: &Path,
        dest: &Path,
        name: Option<&str>,
    ) -> Result<(Krypton, ExportManifest)> {
        let manifest = read_manifest(export)?;
        let app = Krypton::init(dest, name.unwrap_or(&manifest.project), actor)?;
        let store = app.store();

        let rules: Vec<ScopeRule> = read_json(&export.join(SCOPE))?;
        for rule in rules {
            app.add_scope_rule(actor, rule)?;
        }

        let (exchanges, _) = load_exchanges(store, export)?;

        let findings: Vec<Finding> = read_json(&export.join(FINDINGS))?;
        for f in &findings {
            store.import_finding(f)?;
        }
        let hypotheses: Vec<Hypothesis> = read_json(&export.join(HYPOTHESES))?;
        for h in &hypotheses {
            store.save_hypothesis(h)?;
        }
        app.rebuild_site_map(actor)?;
        app.audit(
            AuditEvent::now(actor, "project.import", AuditOutcome::Allowed)
                .with_target(export.display().to_string())
                .with_detail(format!(
                    "{exchanges} exchanges, {} findings, {} hypotheses from {} ({})",
                    findings.len(),
                    hypotheses.len(),
                    manifest.project,
                    if manifest.redacted {
                        "redacted"
                    } else {
                        "not redacted"
                    }
                )),
        )?;
        Ok((app, manifest))
    }

    /// Merges a teammate's export into this project: their exchanges,
    /// findings and hypotheses join ours. Findings meet by key; a decision
    /// they made is taken where ours is still open, and where both
    /// decided differently ours stays and the conflict is reported.
    /// Scope rules are only added with `with_scope`, since that widens
    /// what this project may send to; otherwise differences are listed.
    pub fn merge_project(
        &self,
        actor: &Actor,
        export: &Path,
        with_scope: bool,
    ) -> Result<MergeSummary> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can merge a project".into(),
            ));
        }
        let manifest = read_manifest(export)?;
        let store = self.store();
        let mut summary = MergeSummary {
            from: manifest.project.clone(),
            exported_by: manifest.exported_by.clone(),
            ..MergeSummary::default()
        };

        let ours: Vec<String> = self.scope()?.rules().iter().map(rule_text).collect();
        let theirs: Vec<ScopeRule> = read_json(&export.join(SCOPE))?;
        for rule in theirs {
            let text = rule_text(&rule);
            if ours.contains(&text) {
                continue;
            }
            if with_scope {
                self.add_scope_rule(actor, rule)?;
                summary.scope_added.push(text);
            } else {
                summary.scope_not_added.push(text);
            }
        }

        let (added, skipped) = load_exchanges(store, export)?;
        summary.exchanges_added = added;
        summary.exchanges_already_here = skipped;

        let findings: Vec<Finding> = read_json(&export.join(FINDINGS))?;
        for f in &findings {
            match store.merge_finding(f)? {
                MergedFinding::Added => summary.findings_added += 1,
                MergedFinding::Updated => summary.findings_updated += 1,
                MergedFinding::Same => {}
                MergedFinding::Conflict { ours, theirs } => summary.conflicts.push(format!(
                    "{} ({} {}): ours {ours}, theirs {theirs}",
                    f.title, f.host, f.location
                )),
            }
        }
        let hypotheses: Vec<Hypothesis> = read_json(&export.join(HYPOTHESES))?;
        for h in &hypotheses {
            match store.hypothesis(h.id)? {
                None => {
                    store.save_hypothesis(h)?;
                    summary.hypotheses_added += 1;
                }
                Some(mine) if h.updated_at > mine.updated_at => {
                    store.save_hypothesis(h)?;
                    summary.hypotheses_updated += 1;
                }
                Some(_) => {}
            }
        }
        if summary.exchanges_added > 0 {
            self.rebuild_site_map(actor)?;
        }
        self.audit(
            AuditEvent::now(actor, "project.merge", AuditOutcome::Allowed)
                .with_target(export.display().to_string())
                .with_detail(format!(
                    "from {} exported by {}: {} exchanges, {} findings added, {} updated, {} conflicts, {} scope rules added",
                    summary.from,
                    summary.exported_by,
                    summary.exchanges_added,
                    summary.findings_added,
                    summary.findings_updated,
                    summary.conflicts.len(),
                    summary.scope_added.len()
                )),
        )?;
        Ok(summary)
    }
}

/// What merging a teammate's export did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MergeSummary {
    pub from: String,
    pub exported_by: String,
    pub exchanges_added: u64,
    pub exchanges_already_here: u64,
    pub findings_added: u64,
    /// Findings here that took their decision.
    pub findings_updated: u64,
    /// Findings both sides decided differently; ours were kept.
    pub conflicts: Vec<String>,
    pub hypotheses_added: u64,
    pub hypotheses_updated: u64,
    pub scope_added: Vec<String>,
    /// Their rules that were not added because scope was not asked for.
    pub scope_not_added: Vec<String>,
}

/// A rule's meaning without its id, to compare rules across projects.
fn rule_text(rule: &ScopeRule) -> String {
    rule.to_string()
}

fn read_manifest(export: &Path) -> Result<ExportManifest> {
    let manifest: ExportManifest = read_json(&export.join(MANIFEST))?;
    if manifest.format != EXPORT_FORMAT {
        return Err(AppError::Invalid(format!(
            "{} is format `{}`; this version reads `{EXPORT_FORMAT}`",
            export.display(),
            manifest.format
        )));
    }
    Ok(manifest)
}

/// Adds the exported exchanges that are not here yet. Returns how many
/// were added and how many were already here.
fn load_exchanges(store: &krypton_storage::Store, export: &Path) -> Result<(u64, u64)> {
    let path = export.join(EXCHANGES);
    let file = File::open(&path).map_err(|e| io(&path, e))?;
    let decode = |text: &str| -> Result<Vec<u8>> {
        BASE64
            .decode(text)
            .map_err(|e| AppError::Invalid(format!("{}: {e}", path.display())))
    };
    let (mut added, mut skipped) = (0u64, 0u64);
    for (n, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|e| io(&path, e))?;
        if line.trim().is_empty() {
            continue;
        }
        let x: ExportedExchange = serde_json::from_str(&line)
            .map_err(|e| AppError::Invalid(format!("{} line {}: {e}", path.display(), n + 1)))?;
        if store.exchange(x.id)?.is_some() {
            skipped += 1;
            continue;
        }
        let request_blob = store.put_blob(&decode(&x.request)?)?;
        let response_blob = x
            .response
            .as_deref()
            .map(|r| decode(r).and_then(|b| Ok(store.put_blob(&b)?)))
            .transpose()?;
        store.insert_exchange(&ExchangeRecord {
            id: x.id,
            source: x.source,
            method: x.method,
            url: x.url,
            host: x.host,
            port: x.port,
            protocol: x.protocol,
            request_blob,
            request_size: x.request_size,
            request_truncated: x.request_truncated,
            original_request_blob: None,
            original_request_size: None,
            response_blob,
            response_size: x.response_size,
            response_truncated: x.response_truncated,
            original_response_blob: None,
            original_response_size: None,
            rewrites: Vec::new(),
            job: None,
            status_code: x.status_code,
            started_at: x.started_at,
            duration_ms: x.duration_ms,
            in_scope: x.in_scope,
            error: x.error,
            parent: x.parent,
        })?;
        added += 1;
    }
    Ok((added, skipped))
}
