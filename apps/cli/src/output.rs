//! Plain-text formatting for terminal output.

use krypton_domain::{AuditEvent, ExchangeRecord};
use time::OffsetDateTime;
use time::macros::format_description;

pub fn timestamp(at: OffsetDateTime) -> String {
    at.format(format_description!(
        "[year]-[month]-[day] [hour]:[minute]:[second]"
    ))
    .unwrap_or_else(|_| at.to_string())
}

pub fn exchange_line(r: &ExchangeRecord) -> String {
    let status = r
        .status_code
        .map(|s| s.to_string())
        .unwrap_or_else(|| "---".into());
    let scope = if r.in_scope { "in " } else { "out" };
    let mut line = format!(
        "{}  {}  {scope}  {:<7} {status:>3}  {}",
        r.id,
        timestamp(r.started_at),
        r.method,
        r.url
    );
    if let Some(error) = &r.error {
        line.push_str(&format!("  ({error})"));
    }
    line
}

pub fn audit_line(e: &AuditEvent) -> String {
    let mut line = format!(
        "{}  {:<16} {:<22} {:<8}",
        timestamp(e.at),
        e.actor,
        e.action,
        e.outcome.as_str()
    );
    if let Some(target) = &e.target {
        line.push_str(&format!("  {target}"));
    }
    if let Some(detail) = &e.detail {
        line.push_str(&format!("  ({detail})"));
    }
    line.trim_end().to_string()
}
