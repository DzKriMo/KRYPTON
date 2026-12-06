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
    "path-traversal",
    "open-redirect",
    "template-injection",
    "command-injection",
    "ssrf",
    "command-injection-blind",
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
    Json,
}

impl Place {
    fn as_str(&self) -> &'static str {
        match self {
            Place::Query => "query",
            Place::Form => "body",
            Place::Json => "JSON",
        }
    }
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
    Redirect,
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
    /// (check, exchange, point) already reported.
    reported: HashSet<(String, ExchangeId, String)>,
    role: Option<String>,
    sent: u64,
    callbacks: Option<CallbackTarget>,
    /// Probes sent with callback ids.
    blind_sent: Arc<AtomicU64>,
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
        && let Ok(serde_json::Value::Object(map)) = serde_json::from_str(&body)
    {
        for (name, value) in map {
            let value = match value {
                serde_json::Value::String(s) => s,
                serde_json::Value::Number(n) => n.to_string(),
                _ => continue,
            };
            out.push(Point {
                place: Place::Json,
                name,
                value,
            });
        }
    }
    let mut seen = HashSet::new();
    out.retain(|p| seen.insert((p.place.clone(), p.name.clone())));
    out
}

/// The request with one point's value replaced.
fn inject(request: &[u8], point: &Point, value: &str) -> Vec<u8> {
    let head_end = find_head_end(request).unwrap_or(request.len());
    let (head, body) = request.split_at(head_end);
    match point.place {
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
        Place::Json => {
            let Ok(serde_json::Value::Object(mut map)) =
                serde_json::from_slice::<serde_json::Value>(body)
            else {
                return request.to_vec();
            };
            map.insert(
                point.name.clone(),
                serde_json::Value::String(value.to_string()),
            );
            let mut out = head.to_vec();
            out.extend_from_slice(serde_json::Value::Object(map).to_string().as_bytes());
            fix_content_length(&out).unwrap_or(out)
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
            token,
            queue: VecDeque::new(),
            waiting: HashMap::new(),
            next_id: 0,
            reported: HashSet::new(),
            role,
            sent: 0,
            callbacks,
            blind_sent: Arc::new(AtomicU64::new(0)),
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
        let points = points(&request);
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
            request,
        });
        for point in &points {
            let probe = |check: &'static str, step: Step| Probe {
                base: Arc::clone(&base),
                point: point.clone(),
                check,
                step,
            };
            if checks.contains("reflected-xss") {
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
            if checks.contains("path-traversal")
                && (FILE_PARAM.is_match(&point.name)
                    || point.value.contains('.')
                    || point.value.contains('/'))
            {
                for index in 0..TRAVERSALS.len() {
                    self.push(probe("path-traversal", Step::Traversal { index }));
                }
            }
            if checks.contains("open-redirect")
                && (REDIRECT_PARAM.is_match(&point.name)
                    || point.value.starts_with("http")
                    || point.value.starts_with('/'))
            {
                self.push(probe("open-redirect", Step::Redirect));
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
        }
        points.len()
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
            Step::Redirect => format!("https://{REDIRECT_HOST}/"),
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
        let key = (
            probe.check.to_string(),
            probe.base.exchange,
            probe.point.name.clone(),
        );
        if !self.reported.insert(key) {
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
        let found = if probe.check == "ssrf" {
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
        self.reported.contains(&(
            probe.check.to_string(),
            probe.base.exchange,
            probe.point.name.clone(),
        ))
    }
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
            let (id, probe) = self.queue.pop_front()?;
            if self.done(&probe) {
                continue;
            }
            let value = self.value(&probe);
            if let Step::Blind { id, .. } = &probe.step {
                self.register(&probe, id, &value);
                self.blind_sent.fetch_add(1, Ordering::Relaxed);
            }
            let request = inject(&probe.base.request, &probe.point, &value);
            let planned = Planned {
                target: probe.base.target.clone(),
                request,
                payloads: vec![
                    id.to_string(),
                    probe.check.to_string(),
                    probe.point.name.clone(),
                    value,
                ],
                role: self.role.clone(),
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

    fn finished(&mut self, result: &JobResult, _url: &str, response: &[u8]) {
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
            Step::Xss { marker } => {
                let raw = format!("{marker}<x");
                if media(response).contains("html") && text.contains(&raw) {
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
            Step::Redirect => {
                let (headers, _) = split_message(response);
                let location = header_values(headers, "location")
                    .next()
                    .unwrap_or_default();
                let to_us = Url::parse(&location)
                    .or_else(|_| Url::parse(&format!("https:{location}")))
                    .is_ok_and(|u| u.host_str() == Some(REDIRECT_HOST));
                if status.is_some_and(|s| (300..400).contains(&s)) && to_us {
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
                            evidence: vec![(exchange, "response", format!("Location: {location}"))],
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
        assert_eq!(names, ["id", "name"]);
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
    fn similar_responses() {
        assert!(alike(Some(200), 1000, Some(200), 1010));
        assert!(!alike(Some(200), 1000, Some(200), 800));
        assert!(!alike(Some(200), 1000, Some(404), 1000));
    }
}
