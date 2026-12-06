//! Comparing two messages: a side-by-side line diff of text or a hex dump,
//! or a structural JSON comparison, with rules for what to ignore
//! (ADR 0008, ADR 0010).

use std::time::{Duration, Instant};

use krypton_codec::{JsonDifference, JsonOptions};
use krypton_domain::{Actor, ExchangeId};
use regex::Regex;
use serde::{Deserialize, Serialize};
use similar::{Algorithm, DiffOp, capture_diff_slices_deadline};

use crate::service::{AppError, Krypton, MessagePart, Redaction};

/// Most bytes of each message compared.
const MAX_DIFF_BYTES: usize = 1024 * 1024;
/// After this long the diff stops looking for the smallest result.
const DIFF_TIMEOUT: Duration = Duration::from_secs(2);
/// Bytes per line of a hex dump.
const DUMP_WIDTH: usize = 16;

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareMode {
    /// Line by line.
    #[default]
    Text,
    /// A hex dump, line by line.
    Bytes,
    /// JSON documents (or JSON bodies) by structure.
    Json,
}

/// What to compare and what to ignore.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct CompareOptions {
    pub mode: CompareMode,
    /// Text mode: compare lines regardless of case.
    pub ignore_case: bool,
    /// Text mode: treat runs of spaces and tabs as one, and ignore them at
    /// the ends of lines.
    pub ignore_whitespace: bool,
    /// Text mode: regular expressions whose matches are ignored, such as
    /// `csrf=[0-9a-f]+` or a date header.
    pub ignore_patterns: Vec<String>,
    /// JSON mode options.
    pub json: JsonOptions,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Comparison {
    pub mode: CompareMode,
    /// Text and bytes modes.
    pub rows: Vec<DiffRow>,
    /// JSON mode.
    pub json: Vec<JsonDifference>,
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

/// Lines with their endings, the way they are compared.
fn lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

fn display(line: &str) -> String {
    line.trim_end_matches(['\r', '\n']).to_string()
}

/// Rows from diff operations over line indices.
fn rows(ops: &[DiffOp], old: &[String], new: &[String]) -> Vec<DiffRow> {
    let line = |lines: &[String], index: usize| DiffLine {
        number: index + 1,
        text: lines[index].clone(),
    };
    let mut rows = Vec::new();
    for op in ops {
        match *op {
            DiffOp::Equal {
                old_index,
                new_index,
                len,
            } => rows.extend((0..len).map(|i| DiffRow {
                kind: DiffKind::Equal,
                left: Some(line(old, old_index + i)),
                right: Some(line(new, new_index + i)),
            })),
            DiffOp::Delete {
                old_index, old_len, ..
            } => rows.extend((0..old_len).map(|i| DiffRow {
                kind: DiffKind::Removed,
                left: Some(line(old, old_index + i)),
                right: None,
            })),
            DiffOp::Insert {
                new_index, new_len, ..
            } => rows.extend((0..new_len).map(|i| DiffRow {
                kind: DiffKind::Added,
                left: None,
                right: Some(line(new, new_index + i)),
            })),
            DiffOp::Replace {
                old_index,
                old_len,
                new_index,
                new_len,
            } => rows.extend((0..old_len.max(new_len)).map(|i| {
                let left = (i < old_len).then(|| line(old, old_index + i));
                let right = (i < new_len).then(|| line(new, new_index + i));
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

/// Diffs two lists of lines, comparing them by `keys` but showing them as
/// written.
fn diff_by_keys(
    old: Vec<String>,
    new: Vec<String>,
    old_keys: &[String],
    new_keys: &[String],
) -> Vec<DiffRow> {
    let ops = capture_diff_slices_deadline(
        Algorithm::Myers,
        old_keys,
        new_keys,
        Some(Instant::now() + DIFF_TIMEOUT),
    );
    rows(&ops, &old, &new)
}

/// What a line is compared by, after the ignore rules.
struct Normalizer {
    ignore_case: bool,
    ignore_whitespace: bool,
    patterns: Vec<Regex>,
}

impl Normalizer {
    fn new(options: &CompareOptions) -> Result<Self, AppError> {
        let patterns = options
            .ignore_patterns
            .iter()
            .filter(|p| !p.is_empty())
            .map(|p| {
                Regex::new(p).map_err(|e| {
                    AppError::Invalid(format!("ignore pattern `{p}` is not valid: {e}"))
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            ignore_case: options.ignore_case,
            ignore_whitespace: options.ignore_whitespace,
            patterns,
        })
    }

    fn key(&self, line: &str) -> String {
        let mut key = line.to_string();
        for pattern in &self.patterns {
            key = pattern.replace_all(&key, "\u{0}").into_owned();
        }
        if self.ignore_whitespace {
            key = key.split_whitespace().collect::<Vec<_>>().join(" ");
        }
        if self.ignore_case {
            key = key.to_lowercase();
        }
        key
    }
}

/// Compares two texts line by line.
pub fn diff_lines(left: &str, right: &str) -> Vec<DiffRow> {
    diff_text(left, right, &CompareOptions::default()).unwrap_or_default()
}

/// Compares two texts line by line, applying the ignore rules.
pub fn diff_text(
    left: &str,
    right: &str,
    options: &CompareOptions,
) -> Result<Vec<DiffRow>, AppError> {
    let normalizer = Normalizer::new(options)?;
    let (old, new) = (lines(left), lines(right));
    let keys = |lines: &[&str]| lines.iter().map(|l| normalizer.key(l)).collect::<Vec<_>>();
    let (old_keys, new_keys) = (keys(&old), keys(&new));
    let shown = |lines: &[&str]| lines.iter().map(|l| display(l)).collect::<Vec<_>>();
    Ok(diff_by_keys(shown(&old), shown(&new), &old_keys, &new_keys))
}

/// A hex dump line: offset, hex bytes and printable characters.
fn dump(bytes: &[u8]) -> (Vec<String>, Vec<String>) {
    bytes
        .chunks(DUMP_WIDTH)
        .enumerate()
        .map(|(i, chunk)| {
            let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
            let text: String = chunk
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            let hex = hex.join(" ");
            (
                format!(
                    "{:08x}  {hex:<width$}  |{text}|",
                    i * DUMP_WIDTH,
                    width = DUMP_WIDTH * 3 - 1
                ),
                hex,
            )
        })
        .unzip()
}

/// The JSON document in `bytes`: the whole content, or the body of an
/// HTTP message.
fn json_of(bytes: &[u8], side: &str) -> Result<serde_json::Value, AppError> {
    if let Ok(value) = serde_json::from_slice(bytes) {
        return Ok(value);
    }
    let body = krypton_http_model::find_head_end(bytes).map_or(bytes, |end| &bytes[end..]);
    serde_json::from_slice(body)
        .map_err(|_| AppError::Invalid(format!("the {side} side is not JSON and has no JSON body")))
}

/// Compares two pieces of content. Each side is cut to the first MiB.
pub fn compare_content(
    left: &[u8],
    right: &[u8],
    options: &CompareOptions,
) -> Result<Comparison, AppError> {
    let cut = left.len() > MAX_DIFF_BYTES || right.len() > MAX_DIFF_BYTES;
    let (l, r) = (
        &left[..left.len().min(MAX_DIFF_BYTES)],
        &right[..right.len().min(MAX_DIFF_BYTES)],
    );
    let mut comparison = Comparison {
        mode: options.mode,
        rows: Vec::new(),
        json: Vec::new(),
        identical: false,
        removed: 0,
        added: 0,
        changed: 0,
        left_size: left.len() as u64,
        right_size: right.len() as u64,
        cut,
        redacted_headers: 0,
    };
    match options.mode {
        CompareMode::Text => {
            comparison.rows = diff_text(
                &String::from_utf8_lossy(l),
                &String::from_utf8_lossy(r),
                options,
            )?;
        }
        CompareMode::Bytes => {
            let ((old, old_keys), (new, new_keys)) = (dump(l), dump(r));
            comparison.rows = diff_by_keys(old, new, &old_keys, &new_keys);
        }
        CompareMode::Json => {
            comparison.json = krypton_codec::jsondiff::compare(
                &json_of(l, "left")?,
                &json_of(r, "right")?,
                &options.json,
            );
        }
    }
    let count = |kind| comparison.rows.iter().filter(|r| r.kind == kind).count();
    comparison.removed = count(DiffKind::Removed);
    comparison.added = count(DiffKind::Added);
    comparison.changed = count(DiffKind::Changed);
    comparison.identical = !cut
        && comparison.json.is_empty()
        && comparison.rows.iter().all(|r| r.kind == DiffKind::Equal);
    Ok(comparison)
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
        options: &CompareOptions,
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
                            MessagePart::OriginalResponse => "original response",
                        }
                    ))
                })
        };
        let (a, b) = (load(left)?, load(right)?);
        let mut comparison = compare_content(&a.bytes, &b.bytes, options)?;
        comparison.left_size = a.total_len;
        comparison.right_size = b.total_len;
        comparison.redacted_headers = a.redacted_headers + b.redacted_headers;
        Ok(comparison)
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

    #[test]
    fn ignore_rules_hide_noise() {
        let left = "HTTP/1.1 200 OK\nDate: Mon, 01 Jan 2024\ncsrf=abc123\nHello  World\n";
        let right = "HTTP/1.1 200 OK\nDate: Tue, 02 Jan 2024\ncsrf=ffff00\nhello world \n";
        let plain = diff_text(left, right, &CompareOptions::default()).expect("diff");
        assert_eq!(
            plain.iter().filter(|r| r.kind == DiffKind::Changed).count(),
            3
        );
        let options = CompareOptions {
            ignore_case: true,
            ignore_whitespace: true,
            ignore_patterns: vec!["^Date: .*".into(), "csrf=[0-9a-f]+".into()],
            ..Default::default()
        };
        let rows = diff_text(left, right, &options).expect("diff");
        assert!(rows.iter().all(|r| r.kind == DiffKind::Equal));
        assert_eq!(
            rows[1].right.as_ref().map(|l| l.text.as_str()),
            Some("Date: Tue, 02 Jan 2024"),
            "lines are shown as written"
        );
        let bad = CompareOptions {
            ignore_patterns: vec!["(".into()],
            ..Default::default()
        };
        assert!(matches!(
            diff_text("a", "b", &bad),
            Err(AppError::Invalid(_))
        ));
    }

    #[test]
    fn bytes_mode_compares_hex_dumps() {
        let mut left = vec![0u8; 40];
        let mut right = left.clone();
        right.insert(0, 0xff);
        left[39] = b'A';
        right[40] = b'A';
        let options = CompareOptions {
            mode: CompareMode::Bytes,
            ..Default::default()
        };
        let c = compare_content(&left, &right, &options).expect("compare");
        assert!(!c.identical);
        // The extra byte shows up as an added line; lines of zeros that
        // only moved still match, since offsets are not compared.
        assert_eq!(c.rows[0].kind, DiffKind::Added);
        assert!(
            c.rows[0]
                .right
                .as_ref()
                .is_some_and(|l| l.text.starts_with("00000000  ff 00"))
        );
        assert!(c.rows.iter().any(|r| r.kind == DiffKind::Equal));
        assert!(
            compare_content(&left, &left, &options)
                .expect("same")
                .identical
        );
    }

    #[test]
    fn json_mode_reads_bodies() {
        let options = CompareOptions {
            mode: CompareMode::Json,
            ..Default::default()
        };
        let left = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"role\":\"user\"}";
        let right = b"{\"role\":\"admin\"}";
        let c = compare_content(left, right, &options).expect("compare");
        assert_eq!(c.json.len(), 1);
        assert_eq!(c.json[0].path, "$.role");
        assert!(!c.identical);
        assert!(compare_content(b"not json", right, &options).is_err());
    }
}
