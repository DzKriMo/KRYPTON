//! Reports of findings in Markdown, HTML and JSON (ADR 0022), and the
//! redaction applied to everything that leaves the project.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::LazyLock;

use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, Confidence, ExchangeId, Finding, FindingQuery, FindingStatus,
    Severity,
};
use krypton_http_model::redact_headers;
use regex::Regex;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::service::{AppError, Krypton, SENSITIVE_HEADERS};

type Result<T> = std::result::Result<T, AppError>;

/// The version of the JSON report format. Raised when a field changes
/// meaning or goes away; new fields do not raise it.
pub const REPORT_FORMAT: &str = "krypton-report/1";

/// Most bytes of a request or response a report embeds.
const MAX_EMBED: usize = 8 * 1024;

const MASK: &str = "[redacted]";

/// Secrets that are found in text, not just in headers. Each pattern's
/// first group, if it has one, is kept, so a parameter's name stays.
static SECRETS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
        r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*",
        r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b",
        r"\bxox[baprs]-[0-9A-Za-z-]{10,}",
        r"\bsk_live_[0-9A-Za-z]{24,}\b",
        r"\bAIza[0-9A-Za-z_-]{35}\b",
        r"(?i)(\b(?:password|passwd|pwd|pass|secret|token|api_?key|apikey|access_token|refresh_token|session|sessionid|jsessionid|phpsessid)=)[^&\s;'<]+",
        r#"(?i)("(?:password|passwd|pwd|secret|token|api_?key|apikey|access_token|refresh_token|client_secret)"\s*:\s*)"[^"]*""#,
    ]
    .iter()
    .map(|p| Regex::new(p).expect("pattern"))
    .collect()
});

/// Hides credentials before anything leaves the project: the values of
/// credential headers, secrets that look like keys or tokens, values of
/// parameters named like passwords or tokens, and anything matching a
/// pattern the person gave.
#[derive(Debug, Clone)]
pub struct Redactor {
    extra: Vec<Regex>,
    /// Off only when a person asked to reveal everything.
    on: bool,
}

impl Redactor {
    /// Redacts the built-in patterns and the given regular expressions.
    pub fn new(patterns: &[String]) -> Result<Self> {
        let extra = patterns
            .iter()
            .map(|p| {
                Regex::new(p)
                    .map_err(|e| AppError::Invalid(format!("redaction pattern `{p}`: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { extra, on: true })
    }

    /// Redacts nothing. Only for a person who asked, and audited by the
    /// caller.
    pub fn none() -> Self {
        Self {
            extra: Vec::new(),
            on: false,
        }
    }

    pub fn is_on(&self) -> bool {
        self.on
    }

    pub fn text(&self, text: &str) -> String {
        if !self.on {
            return text.to_string();
        }
        let mut out = text.to_string();
        for re in SECRETS.iter() {
            out = re
                .replace_all(&out, |c: &regex::Captures<'_>| {
                    format!("{}{MASK}", c.get(1).map_or("", |m| m.as_str()))
                })
                .into_owned();
        }
        for re in &self.extra {
            out = re.replace_all(&out, MASK).into_owned();
        }
        out
    }

    /// A raw message with credential headers hidden, and secrets in the
    /// rest hidden too when it is text. Binary bodies are kept as they
    /// are, since patterns over them would only corrupt them.
    pub fn message(&self, bytes: &[u8]) -> Vec<u8> {
        if !self.on {
            return bytes.to_vec();
        }
        let (headers_done, _) = redact_headers(bytes, SENSITIVE_HEADERS);
        match String::from_utf8(headers_done) {
            Ok(text) => self.text(&text).into_bytes(),
            Err(e) => e.into_bytes(),
        }
    }
}

/// What a report includes.
#[derive(Debug, Clone)]
pub struct ReportOptions {
    pub min_severity: Option<Severity>,
    /// Findings with these statuses. Empty means open and confirmed.
    pub statuses: Vec<FindingStatus>,
    pub host: Option<String>,
    /// Embed the evidence exchanges' requests and responses.
    pub include_messages: bool,
    pub redactor: Redactor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub format: String,
    pub project: String,
    #[serde(with = "time::serde::rfc3339")]
    pub generated_at: OffsetDateTime,
    pub generated_by: String,
    pub scope: Vec<String>,
    pub statuses: Vec<FindingStatus>,
    pub min_severity: Option<Severity>,
    pub host: Option<String>,
    pub redacted: bool,
    /// Findings per severity, most severe first.
    pub summary: Vec<(Severity, u64)>,
    pub findings: Vec<ReportFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportFinding {
    pub id: uuid::Uuid,
    pub check: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub status: FindingStatus,
    pub host: String,
    pub location: String,
    pub detail: String,
    pub description: String,
    pub remediation: String,
    pub reproduction: Vec<String>,
    pub evidence: Vec<ReportEvidence>,
    pub count: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportEvidence {
    pub exchange: Option<ExchangeId>,
    pub part: String,
    pub snippet: String,
    /// The exchange's URL, when it is still in history.
    pub url: Option<String>,
    pub request: Option<String>,
    pub response: Option<String>,
}

fn cut(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_EMBED)]).into_owned();
    if bytes.len() > MAX_EMBED {
        format!("{text}\n[{} more bytes not shown]", bytes.len() - MAX_EMBED)
    } else {
        text
    }
}

impl Krypton {
    /// Builds a report of findings. Everything taken from traffic goes
    /// through the redactor. Audited, with whether redaction was on.
    pub fn report(&self, actor: &Actor, options: &ReportOptions) -> Result<Report> {
        if !options.redactor.is_on() && actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can make an unredacted report".into(),
            ));
        }
        let statuses = if options.statuses.is_empty() {
            vec![FindingStatus::Open, FindingStatus::Confirmed]
        } else {
            options.statuses.clone()
        };
        let all: Vec<Finding> = self
            .findings(&FindingQuery {
                min_severity: options.min_severity,
                host: options.host.clone(),
                limit: 10_000,
                ..Default::default()
            })?
            .into_iter()
            .filter(|f| statuses.contains(&f.status))
            .collect();
        let r = &options.redactor;
        let mut findings = Vec::with_capacity(all.len());
        let mut summary: BTreeMap<std::cmp::Reverse<Severity>, u64> = BTreeMap::new();
        for f in all {
            *summary.entry(std::cmp::Reverse(f.severity)).or_default() += 1;
            let mut evidence = Vec::new();
            for e in &f.evidence {
                let record = e.exchange.and_then(|id| self.exchange(id).ok());
                let load = |blob: Option<krypton_domain::BlobId>| -> Option<String> {
                    let bytes = self.store().blob(blob?).ok()?;
                    Some(cut(&r.message(&bytes)))
                };
                let (request, response) = match (&record, options.include_messages) {
                    (Some(rec), true) => (load(Some(rec.request_blob)), load(rec.response_blob)),
                    _ => (None, None),
                };
                evidence.push(ReportEvidence {
                    exchange: e.exchange,
                    part: e.part.clone(),
                    snippet: r.text(&e.snippet),
                    url: record.map(|rec| r.text(&rec.url)),
                    request,
                    response,
                });
            }
            findings.push(ReportFinding {
                id: f.id,
                check: f.check,
                title: f.title,
                severity: f.severity,
                confidence: f.confidence,
                status: f.status,
                host: f.host,
                location: f.location,
                detail: r.text(&f.detail),
                description: r.text(&f.description),
                remediation: f.remediation,
                reproduction: f.reproduction.iter().map(|s| r.text(s)).collect(),
                evidence,
                count: f.count,
                first_seen: f.first_seen,
                last_seen: f.last_seen,
            });
        }
        let report = Report {
            format: REPORT_FORMAT.into(),
            project: self.overview()?.project.name,
            generated_at: OffsetDateTime::now_utc(),
            generated_by: actor.to_string(),
            scope: self
                .scope()?
                .rules()
                .iter()
                .map(ToString::to_string)
                .collect(),
            statuses,
            min_severity: options.min_severity,
            host: options.host.clone(),
            redacted: r.is_on(),
            summary: summary.into_iter().map(|(s, n)| (s.0, n)).collect(),
            findings,
        };
        self.audit(
            AuditEvent::now(actor, "report.generate", AuditOutcome::Allowed).with_detail(format!(
                "{} findings, {}",
                report.findings.len(),
                if report.redacted {
                    "redacted"
                } else {
                    "NOT redacted"
                }
            )),
        )?;
        Ok(report)
    }
}

fn severity_label(s: Severity) -> String {
    let text = s.as_str();
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_ascii_uppercase().to_string() + chars.as_str())
        .unwrap_or_default()
}

fn when(at: OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// A fenced block that the text cannot close early.
fn fence(text: &str) -> String {
    let mut ticks = "```".to_string();
    while text.contains(&ticks) {
        ticks.push('`');
    }
    format!("{ticks}\n{}\n{ticks}\n", text.trim_end())
}

/// Markdown for people to read or paste into a ticket.
pub fn render_markdown(report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Findings for {}\n", report.project);
    let _ = writeln!(
        out,
        "Generated {} by {} with KRYPTON. Statuses: {}.{}{}\n",
        when(report.generated_at),
        report.generated_by,
        report
            .statuses
            .iter()
            .map(FindingStatus::as_str)
            .collect::<Vec<_>>()
            .join(", "),
        report
            .min_severity
            .map(|s| format!(" Severity {s} and up."))
            .unwrap_or_default(),
        if report.redacted {
            " Credentials and secrets are redacted."
        } else {
            " **Not redacted: this report may contain credentials.**"
        }
    );
    if !report.scope.is_empty() {
        out.push_str("## Scope\n\n");
        for rule in &report.scope {
            let _ = writeln!(out, "- {rule}");
        }
        out.push('\n');
    }
    out.push_str("## Summary\n\n| Severity | Findings |\n| -------- | -------- |\n");
    for (severity, n) in &report.summary {
        let _ = writeln!(out, "| {} | {n} |", severity_label(*severity));
    }
    if report.findings.is_empty() {
        out.push_str("\nNo findings match.\n");
    }
    out.push('\n');
    for (n, f) in report.findings.iter().enumerate() {
        let _ = writeln!(out, "## {}. {}\n", n + 1, f.title);
        let _ = writeln!(
            out,
            "- **Severity:** {} ({} confidence)\n- **Status:** {}\n- **Where:** `{}` {}\n- **Check:** `{}`, seen {} time{}, first {}, last {}\n",
            severity_label(f.severity),
            f.confidence,
            f.status,
            f.host,
            if f.location == "*" {
                "(whole host)".to_string()
            } else {
                format!("`{}`", f.location)
            },
            f.check,
            f.count,
            if f.count == 1 { "" } else { "s" },
            when(f.first_seen),
            when(f.last_seen),
        );
        let _ = writeln!(out, "{}\n", f.description);
        if !f.remediation.is_empty() {
            let _ = writeln!(out, "**Fix:** {}\n", f.remediation);
        }
        if !f.reproduction.is_empty() {
            out.push_str("**To reproduce:**\n\n");
            for (i, step) in f.reproduction.iter().enumerate() {
                let _ = writeln!(out, "{}. {step}", i + 1);
            }
            out.push('\n');
        }
        if !f.evidence.is_empty() {
            out.push_str("**Evidence:**\n\n");
            for e in &f.evidence {
                let source = match (&e.exchange, &e.url) {
                    (Some(id), Some(url)) => format!("exchange `{id}`, {url}"),
                    (Some(id), None) => format!("exchange `{id}`"),
                    _ => "no exchange".to_string(),
                };
                let _ = writeln!(out, "{} ({source}):\n", e.part);
                out.push_str(&fence(&e.snippet));
                for (label, body) in [("Request", &e.request), ("Response", &e.response)] {
                    if let Some(body) = body {
                        let _ = writeln!(out, "\n{label}:\n");
                        out.push_str(&fence(body));
                    }
                }
                out.push('\n');
            }
        }
    }
    out
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// One self-contained HTML file. Everything from the project is escaped,
/// and the page runs no scripts and loads nothing.
pub fn render_html(report: &Report) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <title>Findings for {}</title>\n<style>\n{}</style>\n</head>\n<body>\n",
        escape(&report.project),
        STYLE
    );
    let _ = writeln!(out, "<h1>Findings for {}</h1>", escape(&report.project));
    let _ = writeln!(
        out,
        "<p class=\"meta\">Generated {} by {} with KRYPTON. Statuses: {}.{}</p>",
        escape(&when(report.generated_at)),
        escape(&report.generated_by),
        escape(
            &report
                .statuses
                .iter()
                .map(FindingStatus::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        if report.redacted {
            " Credentials and secrets are redacted."
        } else {
            " <strong>Not redacted: this report may contain credentials.</strong>"
        }
    );
    if !report.scope.is_empty() {
        out.push_str("<h2>Scope</h2>\n<ul>\n");
        for rule in &report.scope {
            let _ = writeln!(out, "<li>{}</li>", escape(rule));
        }
        out.push_str("</ul>\n");
    }
    out.push_str("<h2>Summary</h2>\n<table>\n<tr><th>Severity</th><th>Findings</th></tr>\n");
    for (severity, n) in &report.summary {
        let _ = writeln!(
            out,
            "<tr><td class=\"sev-{}\">{}</td><td>{n}</td></tr>",
            severity.as_str(),
            severity_label(*severity)
        );
    }
    out.push_str("</table>\n");
    if report.findings.is_empty() {
        out.push_str("<p>No findings match.</p>\n");
    }
    for (n, f) in report.findings.iter().enumerate() {
        let _ = writeln!(
            out,
            "<section>\n<h2>{}. {}</h2>\n<p class=\"meta\"><span class=\"sev-{}\">{}</span>, {} confidence, {}. \
             <code>{}</code> {}. Check <code>{}</code>, seen {} times.</p>",
            n + 1,
            escape(&f.title),
            f.severity.as_str(),
            severity_label(f.severity),
            f.confidence,
            f.status,
            escape(&f.host),
            if f.location == "*" {
                "(whole host)".to_string()
            } else {
                format!("<code>{}</code>", escape(&f.location))
            },
            escape(&f.check),
            f.count
        );
        let _ = writeln!(out, "<p>{}</p>", escape(&f.description));
        if !f.remediation.is_empty() {
            let _ = writeln!(
                out,
                "<p><strong>Fix:</strong> {}</p>",
                escape(&f.remediation)
            );
        }
        if !f.reproduction.is_empty() {
            out.push_str("<h3>To reproduce</h3>\n<ol>\n");
            for step in &f.reproduction {
                let _ = writeln!(out, "<li>{}</li>", escape(step));
            }
            out.push_str("</ol>\n");
        }
        if !f.evidence.is_empty() {
            out.push_str("<h3>Evidence</h3>\n");
            for e in &f.evidence {
                let source = match (&e.exchange, &e.url) {
                    (Some(id), Some(url)) => format!("exchange {id}, {url}"),
                    (Some(id), None) => format!("exchange {id}"),
                    _ => "no exchange".to_string(),
                };
                let _ = writeln!(
                    out,
                    "<p class=\"meta\">{} ({})</p>\n<pre>{}</pre>",
                    escape(&e.part),
                    escape(&source),
                    escape(&e.snippet)
                );
                for (label, body) in [("Request", &e.request), ("Response", &e.response)] {
                    if let Some(body) = body {
                        let _ = writeln!(
                            out,
                            "<details><summary>{label}</summary><pre>{}</pre></details>",
                            escape(body)
                        );
                    }
                }
            }
        }
        out.push_str("</section>\n");
    }
    out.push_str("</body>\n</html>\n");
    out
}

const STYLE: &str = "body { font: 15px/1.5 system-ui, sans-serif; max-width: 960px; margin: 2em auto; padding: 0 1em; color: #1d2330; }
h1, h2, h3 { line-height: 1.2; }
section { border-top: 1px solid #d5d9e0; margin-top: 2em; }
.meta { color: #5b6475; font-size: 14px; }
pre { background: #f3f5f8; padding: 8px 10px; overflow-x: auto; white-space: pre-wrap; word-break: break-all; font-size: 13px; }
table { border-collapse: collapse; }
td, th { border: 1px solid #d5d9e0; padding: 4px 10px; text-align: left; }
.sev-critical, .sev-high { color: #b42318; font-weight: 600; }
.sev-medium { color: #b54708; font-weight: 600; }
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_hidden_and_names_kept() {
        let r = Redactor::new(&["internal-\\d+".into()]).expect("redactor");
        let text = r.text(
            "token=abc123&q=1 Authorization: Bearer abcdefgh12345 {\"password\":\"hunter2\"} \
             eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln AKIAABCDEFGHIJKLMNOP internal-42",
        );
        assert!(text.contains("token=[redacted]&q=1"), "{text}");
        assert!(text.contains("Bearer [redacted]"), "{text}");
        assert!(text.contains("\"password\":[redacted]"), "{text}");
        for gone in ["abc123", "hunter2", "eyJhbGci", "AKIAABCD", "internal-42"] {
            assert!(!text.contains(gone), "{gone} in {text}");
        }
        assert_eq!(Redactor::none().text("token=abc"), "token=abc");
        assert!(Redactor::new(&["(".into()]).is_err());
    }

    #[test]
    fn messages_lose_their_credential_headers() {
        let r = Redactor::new(&[]).expect("redactor");
        let out =
            r.message(b"GET /?q=1 HTTP/1.1\r\nCookie: sid=s3cret\r\nHost: a\r\n\r\npassword=x");
        let out = String::from_utf8(out).expect("text");
        assert!(out.contains("Cookie: [redacted]"));
        assert!(out.contains("password=[redacted]"));
        assert!(!out.contains("s3cret"));
    }

    #[test]
    fn html_escapes_and_fences_hold() {
        assert_eq!(escape("<script>&\""), "&lt;script&gt;&amp;&quot;");
        assert!(fence("a ``` b").starts_with("````\n"));
    }
}
