//! Structured views of raw HTTP messages (ADR 0009).
//!
//! The raw text is the source of truth. [`inspect`] reads it into headers,
//! cookies, parameters, a JSON body and tokens, remembering where each one
//! sits. [`apply`] makes one edit by rewriting only that part of the text,
//! so everything the person did not touch stays byte for byte.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;

use crate::jwt::{self, Jwt};
use crate::urlenc::{decode_component, encode_component};

/// A byte range in the inspected text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Span {
    start: usize,
    end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StartLine {
    Request {
        method: String,
        target: String,
        version: String,
    },
    Response {
        version: String,
        status: Option<u16>,
        reason: String,
    },
    Unknown {
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeaderItem {
    pub name: String,
    pub value: String,
    #[serde(skip)]
    line: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamLocation {
    Query,
    Cookie,
    Form,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Param {
    /// Decoded name and value. Cookies are shown as written.
    pub name: String,
    pub value: String,
    /// True if decoding produced bytes that are not valid UTF-8.
    pub lossy: bool,
    #[serde(skip)]
    pair: Span,
    /// The header line a cookie belongs to.
    #[serde(skip)]
    header: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetCookie {
    pub name: String,
    pub value: String,
    /// Attributes such as `Path=/`, `HttpOnly`, as written.
    pub attributes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Body {
    pub size: usize,
    pub content_type: Option<String>,
    /// `Content-Encoding`, if the body is compressed.
    pub encoding: Option<String>,
    /// The body as pretty-printed JSON, when it parses as JSON.
    pub json: Option<String>,
}

/// A message read into parts.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Inspection {
    pub start_line: StartLine,
    pub headers: Vec<HeaderItem>,
    pub query: Vec<Param>,
    pub cookies: Vec<Param>,
    pub set_cookies: Vec<SetCookie>,
    pub form: Vec<Param>,
    pub body: Body,
    pub jwts: Vec<Jwt>,
    #[serde(skip)]
    layout: Layout,
}

/// Where the parts of the message are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Layout {
    /// The first line, without its ending.
    start_line: Span,
    /// The request target inside the first line.
    target: Span,
    /// Offset where header lines start.
    headers_start: usize,
    /// Offset just after the last header line (where a new one goes).
    headers_end: usize,
    body_start: usize,
    /// `\r\n` or `\n`.
    crlf: bool,
}

/// One change made from the structured view.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Edit {
    SetHeader {
        index: usize,
        name: String,
        value: String,
    },
    AddHeader {
        name: String,
        value: String,
    },
    RemoveHeader {
        index: usize,
    },
    SetParam {
        location: ParamLocation,
        index: usize,
        name: String,
        value: String,
    },
    AddParam {
        location: ParamLocation,
        name: String,
        value: String,
    },
    RemoveParam {
        location: ParamLocation,
        index: usize,
    },
    SetBody {
        text: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditError(pub String);

impl std::fmt::Display for EditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EditError {}

/// Lines with their start offsets and their length without the ending.
fn lines(text: &str) -> impl Iterator<Item = (usize, &str, usize)> {
    let mut offset = 0;
    text.split_inclusive('\n').map(move |raw| {
        let start = offset;
        offset += raw.len();
        let line = raw.trim_end_matches('\n').trim_end_matches('\r');
        (start, line, raw.len())
    })
}

/// Reads `text` into parts. Never fails: what cannot be read is left out.
pub fn inspect(text: &str, now: OffsetDateTime) -> Inspection {
    let mut layout = Layout::default();
    let mut headers = Vec::new();
    let mut start_line = StartLine::Unknown {
        text: String::new(),
    };
    let mut body_start = text.len();
    let mut headers_end = None;

    for (n, (offset, line, raw_len)) in lines(text).enumerate() {
        if n == 0 {
            layout.crlf = text[offset..offset + raw_len].ends_with("\r\n");
            layout.start_line = Span {
                start: offset,
                end: offset + line.len(),
            };
            layout.headers_start = offset + raw_len;
            let (parsed, target) = parse_start_line(line);
            start_line = parsed;
            layout.target = Span {
                start: offset + target.start,
                end: offset + target.end,
            };
            continue;
        }
        if line.is_empty() {
            headers_end = Some(offset);
            body_start = offset + raw_len;
            break;
        }
        let (name, value) = match line.split_once(':') {
            Some((name, value)) => (name.trim().to_string(), value.trim().to_string()),
            None => (line.trim().to_string(), String::new()),
        };
        headers.push(HeaderItem {
            name,
            value,
            line: Span {
                start: offset,
                end: offset + raw_len,
            },
        });
    }
    layout.headers_end = headers_end
        .or_else(|| headers.last().map(|h| h.line.end))
        .unwrap_or(layout.headers_start);
    layout.body_start = body_start.min(text.len());

    let header = |name: &str| {
        headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.clone())
    };
    let content_type = header("content-type");
    let encoding = header("content-encoding").filter(|e| !e.eq_ignore_ascii_case("identity"));
    let body_text = &text[layout.body_start..];
    let media = content_type.as_deref().map(|c| {
        c.split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    });

    let query = if matches!(start_line, StartLine::Request { .. }) {
        query_params(text, layout.target)
    } else {
        Vec::new()
    };
    let cookies = cookie_params(text, &headers);
    let set_cookies = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("set-cookie"))
        .map(|h| parse_set_cookie(&h.value))
        .collect();
    let form =
        if encoding.is_none() && media.as_deref() == Some("application/x-www-form-urlencoded") {
            pairs(text, layout.body_start, text.len(), '&')
        } else {
            Vec::new()
        };
    let json = (encoding.is_none() && !body_text.trim().is_empty())
        .then(|| serde_json::from_str::<Value>(body_text).ok())
        .flatten()
        .filter(|v| v.is_object() || v.is_array())
        .and_then(|v| serde_json::to_string_pretty(&v).ok());

    let jwts = jwt::find(text, now, |at| locate(at, &layout, &headers));

    Inspection {
        start_line,
        body: Body {
            size: body_text.len(),
            content_type,
            encoding,
            json,
        },
        headers,
        query,
        cookies,
        set_cookies,
        form,
        jwts,
        layout,
    }
}

/// Names where a byte offset falls, for reporting tokens.
fn locate(at: usize, layout: &Layout, headers: &[HeaderItem]) -> String {
    if at < layout.headers_start {
        return "start line".to_string();
    }
    if let Some(h) = headers
        .iter()
        .find(|h| h.line.start <= at && at < h.line.end)
    {
        return format!("header {}", h.name);
    }
    "body".to_string()
}

/// Splits a start line and returns where the request target is, relative
/// to the line.
fn parse_start_line(line: &str) -> (StartLine, Span) {
    let mut words = line.splitn(3, ' ');
    let (a, b, c) = (
        words.next().unwrap_or_default(),
        words.next().unwrap_or_default(),
        words.next().unwrap_or_default(),
    );
    if a.starts_with("HTTP/") {
        return (
            StartLine::Response {
                version: a.to_string(),
                status: b.parse().ok(),
                reason: c.to_string(),
            },
            Span::default(),
        );
    }
    if !a.is_empty() && !b.is_empty() {
        let start = a.len() + 1;
        return (
            StartLine::Request {
                method: a.to_string(),
                target: b.to_string(),
                version: c.to_string(),
            },
            Span {
                start,
                end: start + b.len(),
            },
        );
    }
    (
        StartLine::Unknown {
            text: line.to_string(),
        },
        Span::default(),
    )
}

/// `name=value` pairs between `start` and `end`, split on `separator`.
fn pairs(text: &str, start: usize, end: usize, separator: char) -> Vec<Param> {
    let mut out = Vec::new();
    let mut offset = start;
    for piece in text[start..end].split(separator) {
        let piece_start = offset;
        offset += piece.len() + separator.len_utf8();
        if piece.is_empty() {
            continue;
        }
        let (raw_name, raw_value) = piece.split_once('=').unwrap_or((piece, ""));
        let (name, value) = (decode_component(raw_name), decode_component(raw_value));
        let lossy = std::str::from_utf8(&name).is_err() || std::str::from_utf8(&value).is_err();
        out.push(Param {
            name: String::from_utf8_lossy(&name).into_owned(),
            value: String::from_utf8_lossy(&value).into_owned(),
            lossy,
            pair: Span {
                start: piece_start,
                end: piece_start + piece.len(),
            },
            header: None,
        });
    }
    out
}

fn query_params(text: &str, target: Span) -> Vec<Param> {
    let target_text = &text[target.start..target.end];
    let Some(q) = target_text.find('?') else {
        return Vec::new();
    };
    let end = target_text
        .find('#')
        .map_or(target.end, |f| target.start + f);
    let start = target.start + q + 1;
    if start > end {
        return Vec::new();
    }
    pairs(text, start, end, '&')
}

fn cookie_params(text: &str, headers: &[HeaderItem]) -> Vec<Param> {
    let mut out = Vec::new();
    for (index, h) in headers.iter().enumerate() {
        if !h.name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        let line = &text[h.line.start..h.line.end];
        let Some(colon) = line.find(':') else {
            continue;
        };
        let value_start = h.line.start + colon + 1;
        let value_end = h.line.start + line.trim_end_matches(['\r', '\n']).len();
        let mut offset = value_start;
        for piece in text[value_start..value_end].split(';') {
            let piece_start = offset;
            offset += piece.len() + 1;
            let trimmed = piece.trim_start();
            let lead = piece.len() - trimmed.len();
            let trimmed = trimmed.trim_end();
            if trimmed.is_empty() {
                continue;
            }
            let (name, value) = trimmed.split_once('=').unwrap_or((trimmed, ""));
            out.push(Param {
                name: name.to_string(),
                value: value.to_string(),
                lossy: false,
                pair: Span {
                    start: piece_start + lead,
                    end: piece_start + lead + trimmed.len(),
                },
                header: Some(index),
            });
        }
    }
    out
}

fn parse_set_cookie(value: &str) -> SetCookie {
    let mut parts = value.split(';');
    let first = parts.next().unwrap_or_default().trim();
    let (name, value) = first.split_once('=').unwrap_or((first, ""));
    SetCookie {
        name: name.to_string(),
        value: value.to_string(),
        attributes: parts
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_string)
            .collect(),
    }
}

fn replace(text: &str, span: Span, with: &str) -> String {
    let mut out = String::with_capacity(text.len() + with.len());
    out.push_str(&text[..span.start]);
    out.push_str(with);
    out.push_str(&text[span.end..]);
    out
}

fn check_header(name: &str, value: &str) -> Result<(), EditError> {
    if name.is_empty() || name.contains([':', '\r', '\n']) || name.contains(char::is_whitespace) {
        return Err(EditError(format!("`{name}` is not a valid header name")));
    }
    if value.contains(['\r', '\n']) {
        return Err(EditError("header values cannot contain line breaks".into()));
    }
    Ok(())
}

fn encode_pair(location: ParamLocation, name: &str, value: &str) -> Result<String, EditError> {
    match location {
        ParamLocation::Cookie => {
            if name.is_empty()
                || name.contains([';', '=', '\r', '\n'])
                || value.contains([';', '\r', '\n'])
            {
                return Err(EditError(
                    "cookie names cannot be empty or contain `;` or `=`, and values cannot contain `;`".into(),
                ));
            }
            Ok(format!("{name}={value}"))
        }
        _ => Ok(format!(
            "{}={}",
            encode_component(name.as_bytes()),
            encode_component(value.as_bytes())
        )),
    }
}

/// Removes a pair and one separator next to it.
fn remove_pair(text: &str, pair: Span, separator: &str, region: Span) -> String {
    let before = &text[region.start..pair.start];
    let after = &text[pair.end..region.end];
    let span = if let Some(stripped) = after.strip_prefix(separator) {
        let extra = stripped.len() - stripped.trim_start().len();
        Span {
            start: pair.start,
            end: pair.end + separator.len() + extra,
        }
    } else if before.trim_end().ends_with(separator.trim()) {
        let trimmed = before.trim_end();
        Span {
            start: region.start + trimmed.len() - separator.trim().len(),
            end: pair.end,
        }
    } else {
        pair
    };
    replace(text, span, "")
}

/// Sets `Content-Length` to the body's length when there is exactly one
/// and no `Transfer-Encoding`.
pub fn fix_length(text: &str) -> String {
    let parts = inspect(text, OffsetDateTime::UNIX_EPOCH);
    let lengths: Vec<_> = parts
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("content-length"))
        .collect();
    let chunked = parts
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("transfer-encoding"));
    if lengths.len() != 1 || chunked {
        return text.to_string();
    }
    let actual = (text.len() - parts.layout.body_start).to_string();
    if lengths[0].value == actual {
        return text.to_string();
    }
    let line = &text[lengths[0].line.start..lengths[0].line.end];
    let ending = &line[line.trim_end_matches(['\r', '\n']).len()..];
    let name = line.split(':').next().unwrap_or("Content-Length");
    replace(text, lengths[0].line, &format!("{name}: {actual}{ending}"))
}

/// Applies one edit to `text`. With `update_length`, a body change also
/// updates `Content-Length`.
pub fn apply(text: &str, edit: &Edit, update_length: bool) -> Result<String, EditError> {
    let parts = inspect(text, OffsetDateTime::UNIX_EPOCH);
    let layout = parts.layout;
    let le = if layout.crlf { "\r\n" } else { "\n" };
    let header = |index: usize| {
        parts
            .headers
            .get(index)
            .ok_or_else(|| EditError(format!("there is no header {index}")))
    };
    let params = |location: ParamLocation| match location {
        ParamLocation::Query => &parts.query,
        ParamLocation::Cookie => &parts.cookies,
        ParamLocation::Form => &parts.form,
    };
    let param = |location: ParamLocation, index: usize| {
        params(location)
            .get(index)
            .ok_or_else(|| EditError(format!("there is no parameter {index}")))
    };
    let body_changes = matches!(
        edit,
        Edit::SetBody { .. }
            | Edit::SetParam {
                location: ParamLocation::Form,
                ..
            }
            | Edit::AddParam {
                location: ParamLocation::Form,
                ..
            }
            | Edit::RemoveParam {
                location: ParamLocation::Form,
                ..
            }
    );

    let out = match edit {
        Edit::SetHeader { index, name, value } => {
            check_header(name, value)?;
            let line = header(*index)?.line;
            let ending = &text[line.start..line.end];
            let ending = &ending[ending.trim_end_matches(['\r', '\n']).len()..];
            replace(text, line, &format!("{name}: {value}{ending}"))
        }
        Edit::AddHeader { name, value } => {
            check_header(name, value)?;
            if layout.start_line.end == layout.headers_start {
                // A message with only a start line and no line ending.
                let at = Span {
                    start: text.len(),
                    end: text.len(),
                };
                replace(text, at, &format!("{le}{name}: {value}{le}{le}"))
            } else {
                let at = Span {
                    start: layout.headers_end,
                    end: layout.headers_end,
                };
                // A last header line without an ending needs one first.
                let lead = if text[..at.start].ends_with('\n') {
                    ""
                } else {
                    le
                };
                replace(text, at, &format!("{lead}{name}: {value}{le}"))
            }
        }
        Edit::RemoveHeader { index } => replace(text, header(*index)?.line, ""),
        Edit::SetParam {
            location,
            index,
            name,
            value,
        } => replace(
            text,
            param(*location, *index)?.pair,
            &encode_pair(*location, name, value)?,
        ),
        Edit::AddParam {
            location,
            name,
            value,
        } => {
            let pair = encode_pair(*location, name, value)?;
            match location {
                ParamLocation::Query => {
                    if !matches!(parts.start_line, StartLine::Request { .. }) {
                        return Err(EditError("only requests have a query string".into()));
                    }
                    let target = &text[layout.target.start..layout.target.end];
                    let end = target
                        .find('#')
                        .map_or(layout.target.end, |f| layout.target.start + f);
                    let joiner = match target.find('?') {
                        None => "?",
                        Some(q) if layout.target.start + q + 1 == end => "",
                        Some(_) => "&",
                    };
                    replace(text, Span { start: end, end }, &format!("{joiner}{pair}"))
                }
                ParamLocation::Cookie => match parts.cookies.last() {
                    Some(last) => replace(
                        text,
                        Span {
                            start: last.pair.end,
                            end: last.pair.end,
                        },
                        &format!("; {pair}"),
                    ),
                    None => {
                        return apply(
                            text,
                            &Edit::AddHeader {
                                name: "Cookie".into(),
                                value: pair,
                            },
                            update_length,
                        );
                    }
                },
                ParamLocation::Form => {
                    let body = &text[layout.body_start..];
                    let joiner = if body.is_empty() || body.ends_with('&') {
                        ""
                    } else {
                        "&"
                    };
                    let at = Span {
                        start: text.len(),
                        end: text.len(),
                    };
                    replace(text, at, &format!("{joiner}{pair}"))
                }
            }
        }
        Edit::RemoveParam { location, index } => {
            let p = param(*location, *index)?;
            match location {
                ParamLocation::Query => {
                    let target = &text[layout.target.start..layout.target.end];
                    let question = layout.target.start + target.find('?').unwrap_or(0);
                    let end = target
                        .find('#')
                        .map_or(layout.target.end, |f| layout.target.start + f);
                    if parts.query.len() == 1 {
                        // The only parameter: drop the whole query, `?` included.
                        replace(
                            text,
                            Span {
                                start: question,
                                end,
                            },
                            "",
                        )
                    } else {
                        remove_pair(
                            text,
                            p.pair,
                            "&",
                            Span {
                                start: question + 1,
                                end,
                            },
                        )
                    }
                }
                ParamLocation::Cookie => {
                    let h = &parts.headers[p.header.unwrap_or_default()];
                    let line = &text[h.line.start..h.line.end];
                    let value_start = h.line.start + line.find(':').map_or(0, |c| c + 1);
                    let value_end = h.line.start + line.trim_end_matches(['\r', '\n']).len();
                    let same_header = parts
                        .cookies
                        .iter()
                        .filter(|c| c.header == p.header)
                        .count();
                    if same_header == 1 {
                        replace(text, h.line, "")
                    } else {
                        remove_pair(
                            text,
                            p.pair,
                            "; ",
                            Span {
                                start: value_start,
                                end: value_end,
                            },
                        )
                    }
                }
                ParamLocation::Form => remove_pair(
                    text,
                    p.pair,
                    "&",
                    Span {
                        start: layout.body_start,
                        end: text.len(),
                    },
                ),
            }
        }
        Edit::SetBody { text: body } => replace(
            text,
            Span {
                start: layout.body_start,
                end: text.len(),
            },
            body,
        ),
    };
    Ok(if body_changes && update_length {
        fix_length(&out)
    } else {
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time")
    }

    const REQUEST: &str = "POST /login?next=%2Fhome&lang=en#top HTTP/1.1\r\n\
        Host: shop.test\r\n\
        Cookie: sid=abc; theme=dark\r\n\
        Content-Type: application/x-www-form-urlencoded\r\n\
        Content-Length: 22\r\n\
        \r\n\
        user=alice&pass=a%2Bb+";

    fn edit(text: &str, e: Edit) -> String {
        apply(text, &e, true).expect("edit")
    }

    #[test]
    fn requests_are_read_into_parts() {
        let p = inspect(REQUEST, now());
        assert_eq!(
            p.start_line,
            StartLine::Request {
                method: "POST".into(),
                target: "/login?next=%2Fhome&lang=en#top".into(),
                version: "HTTP/1.1".into()
            }
        );
        let names = |ps: &[Param]| -> Vec<(String, String)> {
            ps.iter()
                .map(|p| (p.name.clone(), p.value.clone()))
                .collect()
        };
        assert_eq!(
            names(&p.query),
            [
                ("next".into(), "/home".into()),
                ("lang".into(), "en".into())
            ]
        );
        assert_eq!(
            names(&p.cookies),
            [
                ("sid".into(), "abc".into()),
                ("theme".into(), "dark".into())
            ]
        );
        assert_eq!(
            names(&p.form),
            [
                ("user".into(), "alice".into()),
                ("pass".into(), "a+b ".into())
            ]
        );
        assert_eq!(p.headers.len(), 4);
        assert_eq!(p.body.size, 22);
    }

    #[test]
    fn responses_show_set_cookies_and_json() {
        let response = "HTTP/1.1 200 OK\nSet-Cookie: sid=xyz; Path=/; HttpOnly\n\
            Content-Type: application/json\n\n{\"ok\":true,\"items\":[1]}";
        let p = inspect(response, now());
        assert_eq!(
            p.start_line,
            StartLine::Response {
                version: "HTTP/1.1".into(),
                status: Some(200),
                reason: "OK".into()
            }
        );
        assert_eq!(p.set_cookies[0].name, "sid");
        assert_eq!(p.set_cookies[0].attributes, ["Path=/", "HttpOnly"]);
        assert!(
            p.body
                .json
                .as_deref()
                .is_some_and(|j| j.contains("\"items\": ["))
        );
        assert!(p.query.is_empty());
    }

    #[test]
    fn header_edits_touch_only_their_line() {
        let out = edit(
            REQUEST,
            Edit::SetHeader {
                index: 0,
                name: "Host".into(),
                value: "admin.shop.test".into(),
            },
        );
        assert_eq!(
            out,
            REQUEST.replace("Host: shop.test", "Host: admin.shop.test")
        );

        let out = edit(
            REQUEST,
            Edit::AddHeader {
                name: "X-Forwarded-For".into(),
                value: "127.0.0.1".into(),
            },
        );
        assert!(out.contains("Content-Length: 22\r\nX-Forwarded-For: 127.0.0.1\r\n\r\nuser="));

        let out = edit(REQUEST, Edit::RemoveHeader { index: 1 });
        assert!(!out.contains("Cookie"));
        assert!(out.starts_with(
            "POST /login?next=%2Fhome&lang=en#top HTTP/1.1\r\nHost: shop.test\r\nContent-Type"
        ));

        assert!(
            apply(
                REQUEST,
                &Edit::SetHeader {
                    index: 0,
                    name: "Host".into(),
                    value: "a\r\nInjected: 1".into()
                },
                true
            )
            .is_err()
        );
    }

    #[test]
    fn query_edits_encode_values() {
        let out = edit(
            REQUEST,
            Edit::SetParam {
                location: ParamLocation::Query,
                index: 1,
                name: "lang".into(),
                value: "fr&x=1".into(),
            },
        );
        assert!(out.starts_with("POST /login?next=%2Fhome&lang=fr%26x%3D1#top HTTP/1.1"));

        let out = edit(
            REQUEST,
            Edit::AddParam {
                location: ParamLocation::Query,
                name: "debug".into(),
                value: "1".into(),
            },
        );
        assert!(out.starts_with("POST /login?next=%2Fhome&lang=en&debug=1#top HTTP/1.1"));

        let out = edit(
            REQUEST,
            Edit::RemoveParam {
                location: ParamLocation::Query,
                index: 0,
            },
        );
        assert!(out.starts_with("POST /login?lang=en#top HTTP/1.1"), "{out}");

        let bare = "GET /a HTTP/1.1\nHost: x\n\n";
        let out = edit(
            bare,
            Edit::AddParam {
                location: ParamLocation::Query,
                name: "q".into(),
                value: "a b".into(),
            },
        );
        assert!(out.starts_with("GET /a?q=a%20b HTTP/1.1\n"));
        let out = edit(
            &out,
            Edit::RemoveParam {
                location: ParamLocation::Query,
                index: 0,
            },
        );
        assert_eq!(out, bare);
    }

    #[test]
    fn cookie_edits_keep_the_header_tidy() {
        let out = edit(
            REQUEST,
            Edit::SetParam {
                location: ParamLocation::Cookie,
                index: 0,
                name: "sid".into(),
                value: "other".into(),
            },
        );
        assert!(out.contains("Cookie: sid=other; theme=dark\r\n"));
        let out = edit(
            REQUEST,
            Edit::RemoveParam {
                location: ParamLocation::Cookie,
                index: 0,
            },
        );
        assert!(out.contains("Cookie: theme=dark\r\n"), "{out}");
        let out = edit(
            REQUEST,
            Edit::RemoveParam {
                location: ParamLocation::Cookie,
                index: 1,
            },
        );
        assert!(out.contains("Cookie: sid=abc\r\n"), "{out}");
        let out = edit(
            REQUEST,
            Edit::AddParam {
                location: ParamLocation::Cookie,
                name: "admin".into(),
                value: "1".into(),
            },
        );
        assert!(out.contains("Cookie: sid=abc; theme=dark; admin=1\r\n"));

        let one = "GET / HTTP/1.1\nCookie: a=1\nHost: x\n\n";
        let out = edit(
            one,
            Edit::RemoveParam {
                location: ParamLocation::Cookie,
                index: 0,
            },
        );
        assert_eq!(out, "GET / HTTP/1.1\nHost: x\n\n");
        let out = edit(
            &out,
            Edit::AddParam {
                location: ParamLocation::Cookie,
                name: "b".into(),
                value: "2".into(),
            },
        );
        assert_eq!(out, "GET / HTTP/1.1\nHost: x\nCookie: b=2\n\n");
    }

    #[test]
    fn body_edits_update_the_length() {
        let out = edit(
            REQUEST,
            Edit::SetParam {
                location: ParamLocation::Form,
                index: 0,
                name: "user".into(),
                value: "admin".into(),
            },
        );
        assert!(out.ends_with("Content-Length: 22\r\n\r\nuser=admin&pass=a%2Bb+"));
        let out = edit(
            REQUEST,
            Edit::RemoveParam {
                location: ParamLocation::Form,
                index: 1,
            },
        );
        assert!(
            out.ends_with("Content-Length: 10\r\n\r\nuser=alice"),
            "{out}"
        );
        let out = edit(
            REQUEST,
            Edit::SetBody {
                text: "{\"a\":1}".into(),
            },
        );
        assert!(out.ends_with("Content-Length: 7\r\n\r\n{\"a\":1}"));
        let kept = apply(REQUEST, &Edit::SetBody { text: "x".into() }, false).expect("edit");
        assert!(
            kept.contains("Content-Length: 22\r\n"),
            "lengths change only when asked"
        );
    }

    #[test]
    fn tokens_are_located() {
        let t = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln";
        let u = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.c2ln";
        let text = format!("GET /?t={t} HTTP/1.1\nAuthorization: Bearer {u}\nX: {t}\n\n{u}");
        let p = inspect(&text, now());
        let found: Vec<_> = p.jwts.iter().map(|j| j.location.as_str()).collect();
        assert_eq!(
            found,
            ["start line", "header Authorization"],
            "repeats are reported once"
        );
        let body = format!("POST / HTTP/1.1\nX: 1\n\n{{\"t\":\"{t}\"}}");
        assert_eq!(inspect(&body, now()).jwts[0].location, "body");
    }

    #[test]
    fn odd_input_does_not_panic() {
        for text in [
            "",
            "\n",
            "GET",
            "GET /?",
            "GET /?& HTTP/1.1\n\n",
            "HTTP/1.1\r\n\r\n",
            "x: y",
            "\u{e9}?\u{e9}=\u{e9} \u{e9}\n\u{e9}:\u{e9}\n\n\u{e9}",
        ] {
            let p = inspect(text, now());
            let _ = apply(
                text,
                &Edit::AddHeader {
                    name: "A".into(),
                    value: "b".into(),
                },
                true,
            );
            let _ = apply(
                text,
                &Edit::AddParam {
                    location: ParamLocation::Query,
                    name: "a".into(),
                    value: "b".into(),
                },
                true,
            );
            for i in 0..p.query.len() {
                let _ = apply(
                    text,
                    &Edit::RemoveParam {
                        location: ParamLocation::Query,
                        index: i,
                    },
                    true,
                );
            }
        }
    }

    #[test]
    fn edits_read_the_shape_the_desktop_sends() {
        let edit: Edit = serde_json::from_str(
            r#"{"op":"set_param","location":"cookie","index":0,"name":"sid","value":"x"}"#,
        )
        .expect("parses");
        assert_eq!(
            edit,
            Edit::SetParam {
                location: ParamLocation::Cookie,
                index: 0,
                name: "sid".into(),
                value: "x".into()
            }
        );
        let body: Edit = serde_json::from_str(r#"{"op":"set_body","text":"{}"}"#).expect("parses");
        assert_eq!(body, Edit::SetBody { text: "{}".into() });
    }

    proptest::proptest! {
        #[test]
        fn no_input_or_edit_panics(
            text in "(GET|POST|HTTP/1.1)? ?[ -~\u{e9}\r\n?&=;#%:]{0,80}",
            index in 0usize..4,
            pick in 0usize..7,
        ) {
            let location = [ParamLocation::Query, ParamLocation::Cookie, ParamLocation::Form][index % 3];
            let edit = match pick {
                0 => Edit::AddHeader { name: "A".into(), value: "b".into() },
                1 => Edit::RemoveHeader { index },
                2 => Edit::SetHeader { index, name: "A".into(), value: "b".into() },
                3 => Edit::AddParam { location, name: "a".into(), value: "b c".into() },
                4 => Edit::RemoveParam { location, index },
                5 => Edit::SetParam { location, index, name: "a".into(), value: "b".into() },
                _ => Edit::SetBody { text: "x".into() },
            };
            if let Ok(out) = apply(&text, &edit, true) {
                let _ = inspect(&out, now());
            }
        }
    }
}
