//! Side-by-side line diff of two stored messages (ADR 0008).

use std::time::Duration;

use krypton_domain::{Actor, ExchangeId};
use serde::Serialize;
use similar::{DiffOp, TextDiff};

use crate::service::{AppError, Krypton, MessagePart, Redaction};

/// Most bytes of each message compared.
const MAX_DIFF_BYTES: usize = 1024 * 1024;
/// After this long the diff stops looking for the smallest result.
const DIFF_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Equal,
    /// Only on the left.
    Removed,
    /// Only on the right.
    Added,
    /// Different on each side.
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffLine {
    /// Line number, from 1.
    pub number: usize,
    /// The line without its line ending.
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffRow {
    pub kind: DiffKind,
    pub left: Option<DiffLine>,
    pub right: Option<DiffLine>,
}

/// One side of a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffSide {
    pub exchange: ExchangeId,
    pub part: MessagePart,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Comparison {
    pub rows: Vec<DiffRow>,
    pub identical: bool,
    pub removed: usize,
    pub added: usize,
    pub changed: usize,
    /// Sizes on the wire.
    pub left_size: u64,
    pub right_size: u64,
    /// True if either message was longer than the part compared.
    pub cut: bool,
    pub redacted_headers: usize,
}

/// Lines with their endings, the way the diff splits them.
fn lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

fn line(lines: &[&str], index: usize) -> DiffLine {
    DiffLine {
        number: index + 1,
        text: lines[index].trim_end_matches(['\r', '\n']).to_string(),
    }
}

/// Compares two texts line by line.
pub fn diff_lines(left: &str, right: &str) -> Vec<DiffRow> {
    let (old, new) = (lines(left), lines(right));
    let diff = TextDiff::configure()
        .timeout(DIFF_TIMEOUT)
        .diff_lines(left, right);
    let mut rows = Vec::new();
    for op in diff.ops() {
        match *op {
            DiffOp::Equal {
                old_index,
                new_index,
                len,
            } => rows.extend((0..len).map(|i| DiffRow {
                kind: DiffKind::Equal,
                left: Some(line(&old, old_index + i)),
                right: Some(line(&new, new_index + i)),
            })),
            DiffOp::Delete {
                old_index, old_len, ..
            } => rows.extend((0..old_len).map(|i| DiffRow {
                kind: DiffKind::Removed,
                left: Some(line(&old, old_index + i)),
                right: None,
            })),
            DiffOp::Insert {
                new_index, new_len, ..
            } => rows.extend((0..new_len).map(|i| DiffRow {
                kind: DiffKind::Added,
                left: None,
                right: Some(line(&new, new_index + i)),
            })),
            DiffOp::Replace {
                old_index,
                old_len,
                new_index,
                new_len,
            } => rows.extend((0..old_len.max(new_len)).map(|i| {
                let left = (i < old_len).then(|| line(&old, old_index + i));
                let right = (i < new_len).then(|| line(&new, new_index + i));
                let kind = match (&left, &right) {
                    (Some(_), Some(_)) => DiffKind::Changed,
                    (Some(_), None) => DiffKind::Removed,
                    _ => DiffKind::Added,
                };
                DiffRow { kind, left, right }
            })),
        }
    }
    rows
}

impl Krypton {
    /// Compares two stored messages. Credential headers are redacted on
    /// both sides unless `redaction` reveals them, which is audited.
    pub fn compare(
        &self,
        actor: &Actor,
        left: DiffSide,
        right: DiffSide,
        redaction: Redaction,
    ) -> Result<Comparison, AppError> {
        let load = |side: DiffSide| {
            self.message(actor, side.exchange, side.part, redaction)?
                .ok_or_else(|| {
                    AppError::NotFound(format!(
                        "exchange {} has no stored {}",
                        side.exchange,
                        match side.part {
                            MessagePart::Request => "request",
                            MessagePart::Response => "response",
                            MessagePart::OriginalRequest => "original request",
                        }
                    ))
                })
        };
        let (a, b) = (load(left)?, load(right)?);
        let cut = a.bytes.len() > MAX_DIFF_BYTES || b.bytes.len() > MAX_DIFF_BYTES;
        let text = |bytes: &[u8]| {
            String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_DIFF_BYTES)]).into_owned()
        };
        let rows = diff_lines(&text(&a.bytes), &text(&b.bytes));
        let count = |kind| rows.iter().filter(|r| r.kind == kind).count();
        Ok(Comparison {
            identical: rows.iter().all(|r| r.kind == DiffKind::Equal) && !cut,
            removed: count(DiffKind::Removed),
            added: count(DiffKind::Added),
            changed: count(DiffKind::Changed),
            rows,
            left_size: a.total_len,
            right_size: b.total_len,
            cut,
            redacted_headers: a.redacted_headers + b.redacted_headers,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(rows: &[DiffRow]) -> Vec<(DiffKind, Option<usize>, Option<usize>)> {
        rows.iter()
            .map(|r| {
                (
                    r.kind,
                    r.left.as_ref().map(|l| l.number),
                    r.right.as_ref().map(|l| l.number),
                )
            })
            .collect()
    }

    #[test]
    fn rows_line_up_side_by_side() {
        let left = "HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\nbody\n";
        let right = "HTTP/1.1 403 Forbidden\r\nA: 1\r\nC: 3\r\nD: 4\r\n\r\nbody\n";
        let rows = diff_lines(left, right);
        use DiffKind::*;
        assert_eq!(
            shape(&rows),
            [
                (Changed, Some(1), Some(1)),
                (Equal, Some(2), Some(2)),
                (Changed, Some(3), Some(3)),
                (Added, None, Some(4)),
                (Equal, Some(4), Some(5)),
                (Equal, Some(5), Some(6)),
            ]
        );
        assert_eq!(
            rows[0].right.as_ref().map(|l| l.text.as_str()),
            Some("HTTP/1.1 403 Forbidden")
        );
    }

    #[test]
    fn removed_lines_and_empty_sides() {
        use DiffKind::*;
        assert_eq!(
            shape(&diff_lines("a\nb\nc\n", "a\nc\n")),
            [
                (Equal, Some(1), Some(1)),
                (Removed, Some(2), None),
                (Equal, Some(3), Some(2))
            ]
        );
        assert_eq!(shape(&diff_lines("", "x")), [(Added, None, Some(1))]);
        assert!(diff_lines("", "").is_empty());
        assert!(
            diff_lines("same\n", "same\n")
                .iter()
                .all(|r| r.kind == Equal)
        );
    }
}
