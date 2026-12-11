//! The crawler (ADR 0015). It runs as a job: each response is read for
//! links, form targets, paths in scripts, robots.txt and sitemap entries
//! and OpenAPI paths, and every new in-scope URL is queued. Every request
//! lands in history and so in the site map.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock};

use krypton_domain::{Actor, CrawlSpec, JobLimits, JobResult, Source};
use krypton_proxy::client::ClientOptions;
use krypton_scope::ScopePolicy;
use regex::Regex;
use url::{Position, Url};

use crate::jobs::{Inspector, JobPlan, JobWork, Planned, StartedJob};
use crate::service::{AppError, Krypton};
use crate::sitemap::{dechunk, header_values, split_message};

type Result<T> = std::result::Result<T, AppError>;

/// At most this many URLs that differ only in their query string are
/// requested for one path, so calendars and paging do not run forever.
const PER_PATH: u32 = 20;

/// Bodies larger than this are read only this far for links.
const MAX_READ: usize = 2 * 1024 * 1024;

const WELL_KNOWN: &[&str] = &[
    "/robots.txt",
    "/sitemap.xml",
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
];

/// Files that never lead anywhere new.
const SKIP_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "woff", "woff2", "ttf", "otf", "eot",
    "css", "mp4", "mp3", "webm", "wav", "avi", "mov", "pdf", "zip", "gz", "tar", "7z", "rar",
    "exe", "dmg", "iso",
];

const INTROSPECTION: &str = r#"{"query":"query { __schema { queryType { name } mutationType { name } types { name kind fields { name args { name type { name kind ofType { name kind } } } type { name kind ofType { name kind } } } } } }"}"#;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a valid built-in pattern")
}

/// Attributes that hold links. Form actions are left to the form reader,
/// which follows only forms that use GET.
static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
    regex(r#"(?i)\b(?:href|src|data-src|data-url)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#)
});
static FORM: LazyLock<Regex> = LazyLock::new(|| regex(r"(?is)<form\b([^>]*)>(.*?)</form>"));
static FIELD: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)<(?:input|select|textarea)\b([^>]*)>"));
static SCRIPT_PATH: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"["'`](/[A-Za-z0-9_\-.~/%]{1,200}(?:\?[^"'`\s<>]{0,200})?)["'`]"#));
static SCRIPT_URL: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"["'`](https?://[^"'`\s<>]{3,300})["'`]"#));
static INLINE_SCRIPT: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?is)<script\b[^>]*>(.*?)</script>"));
static LOC: LazyLock<Regex> = LazyLock::new(|| regex(r"(?is)<loc>\s*(.*?)\s*</loc>"));
static PATH_PARAM: LazyLock<Regex> = LazyLock::new(|| regex(r"\{[^}/]+\}"));

/// The value of an attribute in the text of a tag.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let re = Regex::new(&format!(
        r#"(?i)\b{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))"#
    ))
    .ok()?;
    let caps = re.captures(tag)?;
    caps.get(1)
        .or_else(|| caps.get(2))
        .or_else(|| caps.get(3))
        .map(|m| decode_entities(m.as_str()))
}

fn decode_entities(text: &str) -> String {
    text.replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&quot;", "\"")
        .replace("&#x2F;", "/")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Method {
    Get,
    /// A GraphQL introspection query.
    Introspect,
}

#[derive(Debug)]
struct Queued {
    url: Url,
    method: Method,
}

struct CrawlWork {
    scope: ScopePolicy,
    exclude: Vec<Regex>,
    /// Extra header lines, each ending in CRLF.
    headers: String,
    max_depth: u32,
    well_known: bool,
    graphql: bool,
    role: Option<String>,
    queue: VecDeque<Queued>,
    seen: HashSet<(Method, String)>,
    depth: HashMap<String, u32>,
    per_path: HashMap<String, u32>,
    origins: HashSet<String>,
}

impl CrawlWork {
    /// Queues a URL if it is new, wanted and in scope.
    fn offer(&mut self, mut url: Url, depth: u32, method: Method) {
        url.set_fragment(None);
        if !matches!(url.scheme(), "http" | "https") || depth > self.max_depth {
            return;
        }
        let text = url.to_string();
        if self.exclude.iter().any(|re| re.is_match(&text)) {
            return;
        }
        if method == Method::Get {
            let extension = url
                .path()
                .rsplit('/')
                .next()
                .and_then(|name| name.rsplit_once('.'))
                .map(|(_, ext)| ext.to_ascii_lowercase());
            if extension.is_some_and(|e| SKIP_EXTENSIONS.contains(&e.as_str())) {
                return;
            }
        }
        if !self
            .scope
            .evaluate_url(&text)
            .is_ok_and(|d| d.is_in_scope())
        {
            return;
        }
        if self.seen.contains(&(method, text.clone())) {
            return;
        }
        if method == Method::Get {
            let path_key = format!("{}{}", url.origin().ascii_serialization(), url.path());
            let count = self.per_path.entry(path_key).or_default();
            if *count >= PER_PATH {
                return;
            }
            *count += 1;
        }
        self.seen.insert((method, text.clone()));
        self.depth.entry(text).or_insert(depth);

        let origin = url.origin().ascii_serialization();
        let first_visit = self.origins.insert(origin);
        let graphql = self.graphql && method == Method::Get && url.path().ends_with("/graphql");
        self.queue.push_back(Queued {
            url: url.clone(),
            method,
        });
        if graphql {
            self.offer(url.clone(), depth, Method::Introspect);
        }
        if first_visit && self.well_known {
            for path in WELL_KNOWN {
                if let Ok(known) = url.join(path) {
                    self.offer(known, depth, Method::Get);
                }
            }
        }
    }

    fn offer_text(&mut self, base: &Url, link: &str, depth: u32) {
        let link = link.trim();
        if link.is_empty()
            || ["javascript:", "mailto:", "data:", "tel:", "#"]
                .iter()
                .any(|p| link.to_ascii_lowercase().starts_with(p))
        {
            return;
        }
        if let Ok(url) = base.join(link) {
            self.offer(url, depth, Method::Get);
        }
    }

    fn read_html(&mut self, base: &Url, html: &str, depth: u32) {
        let base = LazyLock::force(&BASE_TAG)
            .captures(html)
            .and_then(|c| c.get(1))
            .and_then(|m| base.join(m.as_str()).ok())
            .unwrap_or_else(|| base.clone());
        let links: Vec<String> = ATTRIBUTE
            .captures_iter(html)
            .filter_map(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)))
            .map(|m| decode_entities(m.as_str()))
            .collect();
        for link in links {
            self.offer_text(&base, &link, depth);
        }
        let forms: Vec<(String, String)> = FORM
            .captures_iter(html)
            .map(|c| (c[1].to_string(), c[2].to_string()))
            .collect();
        for (attributes, body) in forms {
            // Forms that post would change something; only GET forms are
            // filled in and followed.
            let method = attribute(&attributes, "method").unwrap_or_default();
            if !method.is_empty() && !method.eq_ignore_ascii_case("get") {
                continue;
            }
            let action = attribute(&attributes, "action").unwrap_or_default();
            let Ok(mut url) = base.join(&action) else {
                continue;
            };
            url.set_query(None);
            {
                let mut query = url.query_pairs_mut();
                for field in FIELD.captures_iter(&body) {
                    if let Some(name) = attribute(&field[1], "name") {
                        let value = attribute(&field[1], "value").unwrap_or_else(|| "1".into());
                        query.append_pair(&name, &value);
                    }
                }
            }
            if url.query() == Some("") {
                url.set_query(None);
            }
            self.offer(url, depth, Method::Get);
        }
    }

    fn read_script(&mut self, base: &Url, script: &str, depth: u32) {
        let found: Vec<String> = SCRIPT_PATH
            .captures_iter(script)
            .chain(SCRIPT_URL.captures_iter(script))
            .map(|c| c[1].to_string())
            .collect();
        for link in found {
            self.offer_text(base, &link, depth);
        }
    }

    fn read_robots(&mut self, base: &Url, text: &str, depth: u32) {
        for line in text.lines() {
            let Some((field, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match field.trim().to_ascii_lowercase().as_str() {
                "allow" | "disallow" => {
                    let path = value.split(['*', '$']).next().unwrap_or_default();
                    if path.len() > 1 {
                        self.offer_text(base, path, depth);
                    }
                }
                // `Sitemap: https://...` splits at the scheme's colon.
                "sitemap" => {
                    let full = line.trim()[line.find(':').map_or(0, |i| i + 1)..].trim();
                    self.offer_text(base, full, depth);
                }
                _ => {}
            }
        }
    }

    fn read_openapi(&mut self, base: &Url, doc: &serde_json::Value, depth: u32) {
        let Some(paths) = doc.get("paths").and_then(|p| p.as_object()) else {
            return;
        };
        if doc.get("openapi").is_none() && doc.get("swagger").is_none() {
            return;
        }
        let root = doc
            .pointer("/servers/0/url")
            .and_then(|u| u.as_str())
            .and_then(|u| base.join(u).ok())
            .or_else(|| {
                doc.get("basePath")
                    .and_then(|b| b.as_str())
                    .and_then(|b| base.join(b).ok())
            })
            .unwrap_or_else(|| base.join("/").expect("the root joins"));
        let root = root.as_str().trim_end_matches('/').to_string();
        let gets: Vec<String> = paths
            .iter()
            .filter(|(_, item)| item.get("get").is_some())
            .map(|(path, _)| PATH_PARAM.replace_all(path, "1").into_owned())
            .collect();
        for path in gets {
            if let Ok(url) = Url::parse(&format!("{root}{path}")) {
                self.offer(url, depth, Method::Get);
            }
        }
    }
}

static BASE_TAG: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?i)<base\b[^>]*\bhref\s*=\s*["']([^"']+)["']"#));

impl JobWork for CrawlWork {
    fn next(&mut self) -> Option<Planned> {
        let Queued { url, method } = self.queue.pop_front()?;
        let host = match url.port() {
            Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_string(),
        };
        let target = url.origin().ascii_serialization();
        let path = &url[Position::BeforePath..Position::AfterQuery];
        let common = format!(
            "Host: {host}\r\nUser-Agent: KRYPTON crawler\r\nAccept: */*\r\nAccept-Encoding: identity\r\n{}",
            self.headers
        );
        let (request, label) = match method {
            Method::Get => (format!("GET {path} HTTP/1.1\r\n{common}\r\n"), "GET"),
            Method::Introspect => (
                format!(
                    "POST {path} HTTP/1.1\r\n{common}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{INTROSPECTION}",
                    INTROSPECTION.len()
                ),
                "GraphQL introspection",
            ),
        };
        Some(Planned {
            target,
            request: request.into_bytes(),
            payloads: vec![format!("{label} {url}")],
            role: self.role.clone(),
            inspect: None,
        })
    }

    fn total(&self) -> u64 {
        u64::try_from(self.seen.len()).unwrap_or(u64::MAX)
    }

    fn inspector(&self) -> Inspector {
        Arc::new(|_| (Vec::new(), Vec::new()))
    }

    fn finished(&mut self, _result: &mut JobResult, url: &str, response: &[u8]) {
        let Ok(base) = Url::parse(url) else {
            return;
        };
        let depth = self.depth.get(base.as_str()).copied().unwrap_or(0) + 1;
        let (headers, body) = split_message(response);
        if let Some(location) = header_values(headers, "location").next() {
            self.offer_text(&base, &location, depth);
        }
        let body = if header_values(headers, "transfer-encoding")
            .any(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            dechunk(body)
        } else {
            body.to_vec()
        };
        let text = String::from_utf8_lossy(&body[..body.len().min(MAX_READ)]);
        let media = header_values(headers, "content-type")
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let path = base.path().to_ascii_lowercase();
        if path.ends_with("/robots.txt") {
            self.read_robots(&base, &text, depth);
        } else if media.contains("xml") || path.ends_with(".xml") {
            for loc in LOC.captures_iter(&text) {
                let link = decode_entities(&loc[1]);
                self.offer_text(&base, &link, depth);
            }
        } else if media.contains("json") || text.trim_start().starts_with('{') {
            if let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) {
                self.read_openapi(&base, &doc, depth);
            }
        } else if media.contains("html") {
            self.read_html(&base, &text, depth);
            let inline: Vec<String> = INLINE_SCRIPT
                .captures_iter(&text)
                .map(|c| c[1].to_string())
                .collect();
            for script in inline {
                self.read_script(&base, &script, depth);
            }
        } else if media.contains("javascript") || path.ends_with(".js") {
            self.read_script(&base, &text, depth);
        }
    }
}

/// Turns `Name: value` lines into header lines, refusing anything that
/// could add a second header or request.
fn header_lines(headers: &[String]) -> Result<String> {
    let mut out = String::new();
    for header in headers {
        let header = header.trim();
        if header.is_empty() {
            continue;
        }
        if header.contains(['\r', '\n']) || !header.contains(':') {
            return Err(AppError::Invalid(format!(
                "`{header}` should be one header written as Name: value"
            )));
        }
        out.push_str(header);
        out.push_str("\r\n");
    }
    Ok(out)
}

impl Krypton {
    /// Checks a crawl and records it as a job. Run it with
    /// [`StartedJob::run`].
    pub fn start_crawl(
        &self,
        actor: &Actor,
        name: &str,
        spec: &CrawlSpec,
        limits: JobLimits,
        options: ClientOptions,
    ) -> Result<StartedJob> {
        if let Some(role) = &spec.role {
            self.role(actor, role)?;
        }
        if spec.seeds.is_empty() {
            return Err(AppError::Invalid(
                "give at least one URL to start from".into(),
            ));
        }
        let scope = self.scope()?;
        let exclude = spec
            .exclude
            .iter()
            .map(|p| {
                Regex::new(p).map_err(|e| AppError::Invalid(format!("exclude pattern `{p}`: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut work = CrawlWork {
            scope: scope.clone(),
            exclude,
            headers: header_lines(&spec.headers)?,
            max_depth: spec.max_depth,
            well_known: spec.well_known,
            graphql: spec.graphql,
            role: spec.role.clone(),
            queue: VecDeque::new(),
            seen: HashSet::new(),
            depth: HashMap::new(),
            per_path: HashMap::new(),
            origins: HashSet::new(),
        };
        for seed in &spec.seeds {
            let url = Url::parse(seed.trim())
                .map_err(|e| AppError::Invalid(format!("`{seed}` is not a URL: {e}")))?;
            let decision = scope.evaluate_url(url.as_str())?;
            if !decision.is_in_scope() {
                return Err(AppError::Invalid(format!(
                    "{url} is out of scope: {}",
                    decision.explanation
                )));
            }
            work.offer(url, 0, Method::Get);
        }
        let name = if name.trim().is_empty() {
            format!("crawl of {}", spec.seeds[0].trim())
        } else {
            name.trim().to_string()
        };
        let plan = JobPlan {
            kind: "crawl",
            name,
            source: Source::Crawler,
            target: spec.seeds.join(", "),
            spec: serde_json::to_string(spec).map_err(|e| AppError::Invalid(e.to_string()))?,
            work: Box::new(work),
            settle: None,
        };
        self.start_job(actor, plan, limits, options)
    }

    /// The spec a crawl was started with, to run it again.
    pub fn crawl_spec(&self, id: uuid::Uuid) -> Result<CrawlSpec> {
        let job = self.job(id)?;
        if job.kind != "crawl" {
            return Err(AppError::Invalid(format!("job {id} is not a crawl")));
        }
        let spec = self
            .store()
            .job_spec(id)?
            .ok_or_else(|| AppError::NotFound(format!("no job with id {id}")))?;
        serde_json::from_str(&spec).map_err(|e| AppError::Invalid(format!("stored spec: {e}")))
    }
}
