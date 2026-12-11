//! Content discovery (ADR 0030): requesting names from a word list in a
//! folder to find files and folders nothing links to. Each folder is
//! first asked for names that cannot exist, so the answer a missing file
//! gets is known and only answers that differ count as found.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use krypton_domain::{Actor, DiscoverSpec, JobLimits, JobResult, Source};
use krypton_proxy::client::ClientOptions;
use krypton_scope::ScopePolicy;
use url::{Position, Url};

use crate::jobs::{Inspector, JobPlan, JobWork, Planned, StartedJob};
use crate::service::{AppError, Krypton};
use crate::sitemap::{header_values, split_message};

type Result<T> = std::result::Result<T, AppError>;

/// Names tried when no list is given: admin areas, configuration and
/// backup files, version control, API documents, framework and server
/// pages. Kept short so a run takes minutes, not hours.
const WORDS: &[&str] = &[
    ".DS_Store",
    ".env",
    ".env.bak",
    ".env.local",
    ".env.production",
    ".git/HEAD",
    ".git/config",
    ".gitignore",
    ".hg/store",
    ".htaccess",
    ".htpasswd",
    ".idea/workspace.xml",
    ".npmrc",
    ".svn/entries",
    ".vscode/settings.json",
    ".well-known/security.txt",
    "_admin",
    "actuator",
    "actuator/env",
    "actuator/health",
    "actuator/heapdump",
    "actuator/mappings",
    "admin",
    "admin.php",
    "administrator",
    "admin-console",
    "adminer.php",
    "api",
    "api-docs",
    "api/v1",
    "api/v2",
    "app",
    "app.config",
    "application.properties",
    "application.yml",
    "assets",
    "auth",
    "backup",
    "backup.sql",
    "backup.zip",
    "backups",
    "bin",
    "build",
    "cgi-bin",
    "composer.json",
    "composer.lock",
    "config",
    "config.inc.php",
    "config.json",
    "config.php",
    "config.php.bak",
    "config.yml",
    "console",
    "crossdomain.xml",
    "dashboard",
    "data",
    "database.sql",
    "db",
    "db.sql",
    "debug",
    "default",
    "demo",
    "dev",
    "docker-compose.yml",
    "Dockerfile",
    "docs",
    "download",
    "downloads",
    "dump.sql",
    "elmah.axd",
    "env",
    "error_log",
    "errors",
    "export",
    "files",
    "ftp",
    "graphiql",
    "graphql",
    "health",
    "heapdump",
    "home",
    "include",
    "includes",
    "index.bak",
    "index.php.bak",
    "info.php",
    "install",
    "install.php",
    "internal",
    "jenkins",
    "js",
    "lib",
    "log",
    "login",
    "logs",
    "manage",
    "management",
    "manager",
    "manager/html",
    "metrics",
    "monitor",
    "old",
    "openapi.json",
    "openapi.yaml",
    "package.json",
    "panel",
    "phpinfo.php",
    "phpmyadmin",
    "portal",
    "private",
    "prometheus",
    "public",
    "readme",
    "README.md",
    "register",
    "rest",
    "robots.txt",
    "secret",
    "server-info",
    "server-status",
    "settings",
    "setup",
    "setup.php",
    "sitemap.xml",
    "sql",
    "staging",
    "stats",
    "status",
    "storage",
    "swagger",
    "swagger-ui",
    "swagger-ui.html",
    "swagger.json",
    "swagger.yaml",
    "system",
    "temp",
    "test",
    "test.php",
    "tests",
    "tmp",
    "trace.axd",
    "upload",
    "uploads",
    "user",
    "users",
    "v1",
    "v2",
    "v3/api-docs",
    "vendor",
    "version",
    "web.config",
    "web.config.bak",
    "webadmin",
    "wp-admin",
    "wp-config.php.bak",
    "wp-login.php",
    "www",
    "xmlrpc.php",
];

/// Statuses that mean something is there.
fn counts(status: u16) -> bool {
    matches!(status, 200..=299 | 300..=399 | 401 | 403 | 405)
}

/// How a missing name is answered in one folder.
#[derive(Debug, Clone)]
struct NotFound {
    status: Option<u16>,
    shape: Shape,
    redirect: bool,
}

/// What a body looks like, for telling a missing page from a real one.
/// Pages that say what was not found repeat the name, which changes their
/// length but rarely their count of words and lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Shape {
    length: usize,
    words: usize,
    lines: usize,
}

fn shape(body: &[u8], name: &str) -> Shape {
    let text = String::from_utf8_lossy(body);
    Shape {
        length: length_without(&text, name),
        words: text.split_whitespace().count(),
        lines: text.lines().count(),
    }
}

/// A body's length with the requested name taken out, since pages that
/// say what was not found repeat it.
fn length_without(text: &str, name: &str) -> usize {
    let repeats = if name.is_empty() {
        0
    } else {
        text.matches(name).count()
    };
    text.len().saturating_sub(repeats * name.len())
}

fn status_of(response: &[u8]) -> Option<u16> {
    let line = response.split(|&b| b == b'\n').next()?;
    String::from_utf8_lossy(line)
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// Whether an answer is the folder's answer for a missing name.
fn missing(prints: &[NotFound], status: Option<u16>, seen: Shape, redirect: bool) -> bool {
    let Some(status) = status else {
        return true;
    };
    if status == 404 || !counts(status) {
        return true;
    }
    prints.iter().any(|p| {
        p.status == Some(status)
            && (redirect && p.redirect
                || (p.shape.words == seen.words && p.shape.lines == seen.lines)
                || {
                    let (a, b) = (p.shape.length.max(1), seen.length.max(1));
                    (a.abs_diff(b) as f64 / a.max(b) as f64) <= 0.05
                })
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A name that cannot exist, to learn the folder's missing answer.
    Print,
    Word,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Print => "baseline",
            Kind::Word => "name",
        }
    }
}

struct Folder {
    url: Url,
    depth: u32,
}

struct DiscoverWork {
    scope: ScopePolicy,
    role: Option<String>,
    words: Arc<Vec<String>>,
    max_depth: u32,
    folders: VecDeque<Folder>,
    /// The folder being tested and its depth.
    current: Option<(Url, u32)>,
    queue: VecDeque<(Url, Kind, String)>,
    words_queued: bool,
    prints_waiting: usize,
    prints: HashMap<String, Vec<NotFound>>,
    depth_of: HashMap<String, u32>,
    seen: HashSet<String>,
    sent: u64,
    token: String,
}

impl DiscoverWork {
    fn offer(&mut self, url: Url, depth: u32) {
        if depth > self.max_depth
            || !self
                .scope
                .evaluate_url(url.as_str())
                .is_ok_and(|d| d.is_in_scope())
            || !self.seen.insert(url.to_string())
        {
            return;
        }
        self.folders.push_back(Folder { url, depth });
    }

    /// Every word, with each extension added to names that have none.
    fn names(&self) -> &[String] {
        &self.words
    }
}

fn expand(words: &[String], extensions: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for word in words {
        let word = word.trim().trim_start_matches('/');
        if word.is_empty() || word.starts_with('#') {
            continue;
        }
        if seen.insert(word.to_string()) {
            out.push(word.to_string());
        }
        let last = word.rsplit('/').next().unwrap_or(word);
        if !last.contains('.') {
            for ext in extensions {
                let name = format!("{word}.{}", ext.trim().trim_start_matches('.'));
                if seen.insert(name.clone()) {
                    out.push(name);
                }
            }
        }
    }
    out
}

impl JobWork for DiscoverWork {
    fn next(&mut self) -> Option<Planned> {
        loop {
            if self.current.is_none() {
                let folder = self.folders.pop_front()?;
                let names = [
                    format!("kr{}nf", self.token),
                    format!("kr{}nf.html", self.token),
                    format!(".kr{}nf", self.token),
                ];
                for name in names {
                    if let Ok(url) = folder.url.join(&name) {
                        self.queue.push_back((url, Kind::Print, name));
                        self.prints_waiting += 1;
                    }
                }
                self.prints.insert(folder.url.to_string(), Vec::new());
                self.depth_of.insert(folder.url.to_string(), folder.depth);
                self.current = Some((folder.url, folder.depth));
                self.words_queued = false;
            }
            if self.queue.is_empty() {
                if self.prints_waiting > 0 {
                    // The folder's missing answer must be known before its
                    // names are judged.
                    return None;
                }
                if !self.words_queued {
                    self.words_queued = true;
                    if let Some((folder, _)) = &self.current {
                        let folder = folder.clone();
                        for name in self.names().to_vec() {
                            if let Ok(url) = folder.join(&name) {
                                self.queue.push_back((url, Kind::Word, name));
                            }
                        }
                    }
                    continue;
                }
                self.current = None;
                continue;
            }
            let (url, kind, name) = self.queue.pop_front()?;
            let folder = self
                .current
                .as_ref()
                .map(|(f, _)| f.to_string())
                .unwrap_or_default();
            let host = match url.port() {
                Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
                None => url.host_str().unwrap_or_default().to_string(),
            };
            let path = &url[Position::BeforePath..Position::AfterQuery];
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: KRYPTON discovery\r\nAccept: */*\r\nAccept-Encoding: identity\r\n\r\n"
            );
            self.sent += 1;
            return Some(Planned {
                target: url.origin().ascii_serialization(),
                request: request.into_bytes(),
                payloads: vec![kind.as_str().to_string(), folder, name, url.to_string()],
                role: self.role.clone(),
                inspect: None,
            });
        }
    }

    fn total(&self) -> u64 {
        let per_folder = self.words.len() as u64 + 3;
        self.sent + self.queue.len() as u64 + self.folders.len() as u64 * per_folder
    }

    fn inspector(&self) -> Inspector {
        Arc::new(|_| (Vec::new(), Vec::new()))
    }

    fn finished(&mut self, result: &mut JobResult, _url: &str, response: &[u8]) {
        let (Some(kind), Some(folder), Some(name)) = (
            result.payloads.first().cloned(),
            result.payloads.get(1).cloned(),
            result.payloads.get(2).cloned(),
        ) else {
            return;
        };
        let status = status_of(response);
        let (headers, body) = split_message(response);
        let location = header_values(headers, "location").next();
        let seen = shape(body, &name);
        if kind == Kind::Print.as_str() {
            self.prints_waiting = self.prints_waiting.saturating_sub(1);
            if let Some(prints) = self.prints.get_mut(&folder) {
                prints.push(NotFound {
                    status,
                    shape: seen,
                    redirect: location.is_some(),
                });
            }
            return;
        }
        let prints = self.prints.get(&folder).cloned().unwrap_or_default();
        if result.error.is_some() || missing(&prints, status, seen, location.is_some()) {
            return;
        }
        // Marked as a match, so `--matched` lists what was found.
        result.matches.push(true);
        // A folder answers its name without a slash by redirecting to it
        // with one; look inside it next.
        let depth = self.depth_of.get(&folder).copied().unwrap_or(0);
        if let (Some(location), Ok(base)) = (location, Url::parse(&folder))
            && let Ok(target) = base.join(&location)
            && target
                .path()
                .ends_with(&format!("/{}/", name.trim_end_matches('/')))
        {
            self.offer(target, depth + 1);
        }
    }
}

impl Krypton {
    /// Checks a discovery job and records it. Run it with
    /// [`StartedJob::run`]. MCP clients cannot start one: it sends many
    /// requests for names that mostly do not exist.
    pub fn start_discover(
        &self,
        actor: &Actor,
        name: &str,
        spec: &DiscoverSpec,
        limits: JobLimits,
        options: ClientOptions,
    ) -> Result<StartedJob> {
        if matches!(actor, Actor::Mcp(_)) {
            return Err(AppError::NotPermitted(
                "MCP clients cannot start content discovery".into(),
            ));
        }
        if let Some(role) = &spec.role {
            self.role(actor, role)?;
        }
        let mut base = Url::parse(spec.base.trim())
            .map_err(|e| AppError::Invalid(format!("`{}` is not a URL: {e}", spec.base)))?;
        base.set_query(None);
        base.set_fragment(None);
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }
        let scope = self.scope()?;
        let decision = scope.evaluate_url(base.as_str())?;
        if !decision.is_in_scope() {
            return Err(AppError::Invalid(format!(
                "{base} is out of scope: {}",
                decision.explanation
            )));
        }
        let words: Vec<String> = if spec.words.is_empty() {
            WORDS.iter().map(|w| (*w).to_string()).collect()
        } else {
            spec.words.clone()
        };
        let words = expand(&words, &spec.extensions);
        if words.is_empty() {
            return Err(AppError::Invalid("the word list has no names".into()));
        }
        let mut work = DiscoverWork {
            scope,
            role: spec.role.clone(),
            words: Arc::new(words),
            max_depth: spec.max_depth,
            folders: VecDeque::new(),
            current: None,
            queue: VecDeque::new(),
            words_queued: false,
            prints_waiting: 0,
            prints: HashMap::new(),
            depth_of: HashMap::new(),
            seen: HashSet::new(),
            sent: 0,
            token: uuid::Uuid::new_v4().simple().to_string()[..8].to_string(),
        };
        work.offer(base.clone(), 0);
        let name = if name.trim().is_empty() {
            format!("discovery in {base}")
        } else {
            name.trim().to_string()
        };
        let plan = JobPlan {
            kind: "discover",
            name,
            source: Source::Crawler,
            target: base.to_string(),
            spec: serde_json::to_string(spec).map_err(|e| AppError::Invalid(e.to_string()))?,
            work: Box::new(work),
            settle: None,
        };
        self.start_job(actor, plan, limits, options)
    }

    /// The spec a discovery job was started with, to run it again.
    pub fn discover_spec(&self, id: uuid::Uuid) -> Result<DiscoverSpec> {
        let job = self.job(id)?;
        if job.kind != "discover" {
            return Err(AppError::Invalid(format!("job {id} is not a discovery")));
        }
        let spec = self
            .store()
            .job_spec(id)?
            .ok_or_else(|| AppError::NotFound(format!("no job with id {id}")))?;
        serde_json::from_str(&spec).map_err(|e| AppError::Invalid(format!("stored spec: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_get_extensions_once() {
        let words: Vec<String> = ["admin", "admin", "/backup", "x.php", "# a comment", ""]
            .iter()
            .map(|w| (*w).to_string())
            .collect();
        assert_eq!(
            expand(&words, &["php".into(), ".bak".into()]),
            [
                "admin",
                "admin.php",
                "admin.bak",
                "backup",
                "backup.php",
                "backup.bak",
                "x.php"
            ]
        );
    }

    #[test]
    fn a_soft_missing_page_is_not_found() {
        // The site answers every missing name with a 200 page that says
        // the name back.
        let prints = vec![NotFound {
            status: Some(200),
            shape: shape(b"<p>No page called krabcnf here</p>", "krabcnf"),
            redirect: false,
        }];
        // The name is said twice here, so the length is off, but not the
        // shape.
        let soft = shape(b"<p>No page called page here</p>", "page");
        assert!(missing(&prints, Some(200), soft, false));
        let real = shape(&[b'x'; 4000], "admin");
        assert!(!missing(&prints, Some(200), real, false));
        assert!(!missing(&prints, Some(403), soft, false));
        assert!(missing(&prints, Some(404), real, false));
    }
}
