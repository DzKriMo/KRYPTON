//! Crawling with a headless browser (ADR 0027), for pages that build
//! their links and API calls in JavaScript.
//!
//! A local Chrome or Edge is started with a throwaway profile and sent
//! through a KRYPTON proxy in this process, so every request it makes is
//! recorded like any other. Through the DevTools protocol, every request
//! the page makes is paused and let through only if it is in scope and
//! within the budget; the rest fail without leaving the machine.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use krypton_domain::{Actor, AuditEvent, AuditOutcome, Source, default_exclude};
use krypton_proxy::{Interceptor, Proxy, ProxyConfig};
use krypton_scope::ScopePolicy;
use krypton_tls::{CertificateAuthority, default_ca_dir};
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Notify, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};
use url::Url;

use crate::intercept::InterceptMode;
use crate::roles::apply_role;
use crate::service::{AppError, Krypton};

type Result<T> = std::result::Result<T, AppError>;

/// How long a page may take to load before the crawl moves on.
const LOAD_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the browser may take to start.
const START_TIMEOUT: Duration = Duration::from_secs(20);

/// What a browser crawl does.
#[derive(Debug, Clone)]
pub struct BrowseSpec {
    pub seeds: Vec<String>,
    pub max_depth: u32,
    pub max_pages: u32,
    /// Every request the pages make, together.
    pub max_requests: u64,
    /// How long to wait after a page loads for its scripts to fetch more.
    pub settle: Duration,
    /// Send each request with this role's headers and session.
    pub role: Option<String>,
    /// The browser to run; found on this machine when not given.
    pub browser: Option<PathBuf>,
}

/// What a browser crawl did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BrowseReport {
    pub pages: u64,
    pub requests: u64,
    pub blocked: u64,
    /// Hosts whose requests were blocked as out of scope, with counts.
    pub blocked_hosts: BTreeMap<String, u64>,
    pub links_found: u64,
    /// Whether HTTPS was decrypted and recorded.
    pub https_recorded: bool,
}

/// Browsers looked for, in order.
fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(path) = std::env::var("KRYPTON_BROWSER") {
        out.push(PathBuf::from(path));
    }
    if cfg!(windows) {
        for base in ["C:\\Program Files", "C:\\Program Files (x86)"] {
            out.push(PathBuf::from(base).join("Google\\Chrome\\Application\\chrome.exe"));
            out.push(PathBuf::from(base).join("Microsoft\\Edge\\Application\\msedge.exe"));
        }
    } else if cfg!(target_os = "macos") {
        out.push("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into());
        out.push("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge".into());
        out.push("/Applications/Chromium.app/Contents/MacOS/Chromium".into());
    } else {
        for name in [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
        ] {
            for dir in ["/usr/bin", "/usr/local/bin", "/snap/bin"] {
                out.push(Path::new(dir).join(name));
            }
        }
    }
    out
}

/// Finds a Chrome or Edge to run.
pub fn find_browser() -> Option<PathBuf> {
    candidates().into_iter().find(|p| p.is_file())
}

/// A small DevTools protocol client over one WebSocket.
struct Cdp {
    send: tokio::sync::Mutex<
        futures_util::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            Message,
        >,
    >,
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, oneshot::Sender<std::result::Result<Value, String>>>>,
}

impl Cdp {
    async fn call(&self, session: Option<&str>, method: &str, params: Value) -> Result<Value> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.waiting
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, tx);
        let mut message = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        self.send
            .lock()
            .await
            .send(Message::text(message.to_string()))
            .await
            .map_err(|e| AppError::Invalid(format!("browser connection: {e}")))?;
        match tokio::time::timeout(LOAD_TIMEOUT, rx).await {
            Ok(Ok(Ok(value))) => Ok(value),
            Ok(Ok(Err(e))) => Err(AppError::Invalid(format!("browser: {method}: {e}"))),
            _ => Err(AppError::Invalid(format!(
                "browser: {method} got no answer"
            ))),
        }
    }
}

/// Decides each paused request, counting what it lets through.
struct Gate {
    policy: ScopePolicy,
    budget: u64,
    allowed: AtomicU64,
    blocked: Mutex<BTreeMap<String, u64>>,
}

impl Gate {
    fn admit(&self, url: &str) -> bool {
        let in_scope = self.policy.evaluate_url(url).is_ok_and(|d| d.is_in_scope());
        if in_scope && self.allowed.fetch_add(1, Ordering::SeqCst) < self.budget {
            return true;
        }
        let host = Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| "(not a URL)".into());
        *self
            .blocked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(if in_scope {
                format!("{host} (over the budget)")
            } else {
                host
            })
            .or_default() += 1;
        false
    }
}

fn strip_fragment(url: &str) -> Option<String> {
    let mut u = Url::parse(url).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    u.set_fragment(None);
    Some(u.to_string())
}

/// Headers to send with every request for a role: its fixed headers and
/// its session cookies, as the role would add them to a request.
pub(crate) fn role_headers(app: &Krypton, actor: &Actor, name: &str) -> Result<Value> {
    let role = app.role(actor, name)?;
    let applied = apply_role(
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        &role.state,
        &role.definition.headers,
    );
    let text = String::from_utf8_lossy(&applied);
    let mut headers = serde_json::Map::new();
    for line in text.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && !name.trim().eq_ignore_ascii_case("host")
        {
            headers.insert(name.trim().to_string(), json!(value.trim()));
        }
    }
    Ok(Value::Object(headers))
}

/// Pages, and the DevTools session that drives them, in a running browser.
pub(crate) struct Session {
    cdp: Arc<Cdp>,
    gate: Arc<Gate>,
    loaded: Arc<Notify>,
    /// Arguments of every call to the `__krypton` binding, in order.
    called: Arc<Mutex<Vec<String>>>,
    id: String,
    reader: tokio::task::JoinHandle<()>,
}

impl Session {
    /// Connects to the browser's DevTools port, opens a page, and pauses
    /// every request it makes for the gate to decide.
    async fn open(
        child: &mut Child,
        policy: &ScopePolicy,
        budget: u64,
        extra_headers: Option<Value>,
    ) -> Result<Self> {
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| AppError::Invalid("browser has no stderr".into()))?;
        let mut lines = BufReader::new(stderr).lines();
        let endpoint = tokio::time::timeout(START_TIMEOUT, async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(at) = line.find("ws://") {
                    return Some(line[at..].trim().to_string());
                }
            }
            None
        })
        .await
        .ok()
        .flatten()
        .ok_or_else(|| AppError::Invalid("the browser did not open its DevTools port".into()))?;
        // Keep reading so the browser never blocks on a full pipe.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

        let (socket, _) = tokio_tungstenite::connect_async(&endpoint)
            .await
            .map_err(|e| AppError::Invalid(format!("browser DevTools: {e}")))?;
        let (send, mut receive) = socket.split();
        let cdp = Arc::new(Cdp {
            send: tokio::sync::Mutex::new(send),
            next: AtomicU64::new(1),
            waiting: Mutex::new(HashMap::new()),
        });
        let gate = Arc::new(Gate {
            policy: policy.clone(),
            budget,
            allowed: AtomicU64::new(0),
            blocked: Mutex::new(BTreeMap::new()),
        });
        let loaded = Arc::new(Notify::new());
        let called = Arc::new(Mutex::new(Vec::new()));

        // Routes answers to their callers and handles events: paused
        // requests are let through or failed, loads are announced, dialogs
        // are closed so they never hold a page, and binding calls are kept.
        let reader = {
            let (cdp, gate, loaded, called) = (
                Arc::clone(&cdp),
                Arc::clone(&gate),
                Arc::clone(&loaded),
                Arc::clone(&called),
            );
            tokio::spawn(async move {
                while let Some(Ok(message)) = receive.next().await {
                    let Message::Text(text) = message else {
                        continue;
                    };
                    let Ok(value) = serde_json::from_str::<Value>(&text) else {
                        continue;
                    };
                    if let Some(id) = value.get("id").and_then(Value::as_u64) {
                        let tx = cdp
                            .waiting
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&id);
                        if let Some(tx) = tx {
                            let answer = match value.get("error") {
                                Some(e) => Err(e.to_string()),
                                None => Ok(value.get("result").cloned().unwrap_or(Value::Null)),
                            };
                            let _ = tx.send(answer);
                        }
                        continue;
                    }
                    let session = value
                        .get("sessionId")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let params = &value["params"];
                    let decision = match value.get("method").and_then(Value::as_str) {
                        Some("Fetch.requestPaused") => {
                            let id = params["requestId"].as_str().unwrap_or_default().to_string();
                            let url = params["request"]["url"].as_str().unwrap_or_default();
                            Some(if gate.admit(url) {
                                ("Fetch.continueRequest", json!({ "requestId": id }))
                            } else {
                                (
                                    "Fetch.failRequest",
                                    json!({ "requestId": id, "errorReason": "BlockedByClient" }),
                                )
                            })
                        }
                        Some("Page.javascriptDialogOpening") => {
                            Some(("Page.handleJavaScriptDialog", json!({ "accept": true })))
                        }
                        Some("Page.loadEventFired") => {
                            loaded.notify_waiters();
                            None
                        }
                        Some("Runtime.bindingCalled") if params["name"] == BINDING => {
                            called
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(params["payload"].as_str().unwrap_or_default().to_string());
                            None
                        }
                        _ => None,
                    };
                    if let Some((method, args)) = decision {
                        let cdp = Arc::clone(&cdp);
                        tokio::spawn(async move {
                            if let Err(e) = cdp.call(session.as_deref(), method, args).await {
                                debug!("browser {method}: {e}");
                            }
                        });
                    }
                }
            })
        };

        let target = cdp
            .call(None, "Target.createTarget", json!({ "url": "about:blank" }))
            .await?;
        let target_id = target["targetId"].as_str().unwrap_or_default().to_string();
        let attached = cdp
            .call(
                None,
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
            )
            .await?;
        let id = attached["sessionId"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let session = Self {
            cdp,
            gate,
            loaded,
            called,
            id,
            reader,
        };
        session
            .call(
                "Fetch.enable",
                json!({ "patterns": [{ "urlPattern": "*", "requestStage": "Request" }] }),
            )
            .await?;
        session.call("Page.enable", json!({})).await?;
        session.call("Network.enable", json!({})).await?;
        session.call("Runtime.enable", json!({})).await?;
        session
            .call("Runtime.addBinding", json!({ "name": BINDING }))
            .await?;
        if let Some(headers) = extra_headers {
            session
                .call("Network.setExtraHTTPHeaders", json!({ "headers": headers }))
                .await?;
        }
        Ok(session)
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.cdp.call(Some(&self.id), method, params).await
    }

    /// Opens a URL and waits for it to load and then for `settle`.
    pub(crate) async fn load(&self, url: &str, settle: Duration) -> bool {
        let wait = self.loaded.notified();
        tokio::pin!(wait);
        wait.as_mut().enable();
        if let Err(e) = self.call("Page.navigate", json!({ "url": url })).await {
            warn!(url, "browser could not open the page: {e}");
            return false;
        }
        let _ = tokio::time::timeout(LOAD_TIMEOUT, wait).await;
        tokio::time::sleep(settle).await;
        true
    }

    /// Runs a script in the page and returns its string result.
    async fn evaluate(&self, expression: &str) -> Option<String> {
        self.call(
            "Runtime.evaluate",
            json!({ "expression": expression, "returnByValue": true }),
        )
        .await
        .ok()
        .and_then(|v| v["result"]["value"].as_str().map(str::to_string))
    }

    /// The binding calls made since the last time this was asked.
    pub(crate) fn take_calls(&self) -> Vec<String> {
        std::mem::take(&mut *self.called.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub(crate) fn requests_left(&self) -> bool {
        self.gate.allowed.load(Ordering::SeqCst) < self.gate.budget
    }

    /// Closes the browser and returns what the gate let through and the
    /// hosts it blocked.
    async fn close(self) -> (u64, BTreeMap<String, u64>) {
        let _ = self.cdp.call(None, "Browser.close", json!({})).await;
        self.reader.abort();
        let blocked = self
            .gate
            .blocked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        (
            self.gate
                .allowed
                .load(Ordering::SeqCst)
                .min(self.gate.budget),
            blocked,
        )
    }
}

/// The function pages can call to show that a probe's script ran.
const BINDING: &str = "__krypton";

/// A headless browser running behind a proxy of its own.
pub(crate) struct Running {
    pub(crate) session: Session,
    child: Child,
    profile: PathBuf,
    stop_proxy: oneshot::Sender<()>,
    proxy_task: tokio::task::JoinHandle<()>,
    https_recorded: bool,
}

impl Running {
    /// Closes the browser and the proxy. Returns what the gate let
    /// through and the hosts it blocked.
    pub(crate) async fn finish(mut self) -> (u64, BTreeMap<String, u64>) {
        let counts = self.session.close().await;
        let _ = self.child.kill().await;
        let _ = self.stop_proxy.send(());
        let _ = self.proxy_task.await;
        let _ = std::fs::remove_dir_all(&self.profile);
        counts
    }
}

impl Krypton {
    /// Starts a headless browser behind a proxy that records as `source`.
    pub(crate) async fn start_browser(
        &self,
        browser: &Path,
        source: Source,
        policy: &ScopePolicy,
        budget: u64,
        extra_headers: Option<Value>,
    ) -> Result<Running> {
        let mut proxy = Proxy::bind(
            ProxyConfig {
                listen: "127.0.0.1:0"
                    .parse()
                    .map_err(|_| AppError::Invalid("address".into()))?,
                upstream: self.upstream_proxy()?,
                ..ProxyConfig::default()
            },
            self.capture_sink_as(source),
        )
        .await
        .map_err(|e| AppError::Invalid(format!("could not start the proxy: {e}")))?
        .with_rewriter(self.rewriter());
        let mut https_recorded = false;
        if let Some(ca) = default_ca_dir().and_then(|d| CertificateAuthority::load(&d).ok()) {
            if let Ok(interceptor) = Interceptor::new(ca) {
                proxy = proxy.with_interception(
                    Arc::new(interceptor),
                    self.intercept_policy(InterceptMode::InScope),
                );
                https_recorded = true;
            }
        }
        let proxy_addr = proxy
            .local_addr()
            .map_err(|e| AppError::Invalid(e.to_string()))?;
        let (stop_proxy, stopped) = oneshot::channel::<()>();
        let proxy_task = tokio::spawn(async move {
            let _ = proxy
                .run(async {
                    let _ = stopped.await;
                })
                .await;
        });
        let profile =
            std::env::temp_dir().join(format!("krypton-browser-{}", uuid::Uuid::new_v4().simple()));
        let started = match spawn_browser(browser, &profile, proxy_addr) {
            Ok(mut child) => match Session::open(&mut child, policy, budget, extra_headers).await {
                Ok(session) => Ok((session, child)),
                Err(e) => {
                    let _ = child.kill().await;
                    Err(e)
                }
            },
            Err(e) => Err(e),
        };
        match started {
            Ok((session, child)) => Ok(Running {
                session,
                child,
                profile,
                stop_proxy,
                proxy_task,
                https_recorded,
            }),
            Err(e) => {
                let _ = stop_proxy.send(());
                let _ = proxy_task.await;
                let _ = std::fs::remove_dir_all(&profile);
                Err(e)
            }
        }
    }

    /// Crawls with a headless browser. Only people may: it runs a program
    /// on this machine.
    pub async fn browse(&self, actor: &Actor, spec: &BrowseSpec) -> Result<BrowseReport> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can start a browser crawl".into(),
            ));
        }
        if spec.seeds.is_empty() || spec.max_pages == 0 || spec.max_requests == 0 {
            return Err(AppError::Invalid(
                "a browser crawl needs a seed, and pages and requests above zero".into(),
            ));
        }
        let policy = self.scope()?;
        for seed in &spec.seeds {
            if !policy.evaluate_url(seed).is_ok_and(|d| d.is_in_scope()) {
                return Err(AppError::Invalid(format!("{seed} is not in scope")));
            }
        }
        let browser = spec
            .browser
            .clone()
            .or_else(find_browser)
            .ok_or_else(no_browser)?;
        let extra_headers = spec
            .role
            .as_deref()
            .map(|r| role_headers(self, actor, r))
            .transpose()?;
        self.audit(
            AuditEvent::now(actor, "browse.start", AuditOutcome::Allowed)
                .with_target(spec.seeds.join(", "))
                .with_detail(format!(
                    "{} with up to {} pages and {} requests",
                    browser.display(),
                    spec.max_pages,
                    spec.max_requests
                )),
        )?;
        let running = self
            .start_browser(
                &browser,
                Source::Crawler,
                &policy,
                spec.max_requests,
                extra_headers,
            )
            .await?;
        let mut report = crawl(&running.session, &policy, spec).await;
        report.https_recorded = running.https_recorded;
        let (allowed, blocked) = running.finish().await;
        report.requests = allowed;
        report.blocked = blocked.values().sum();
        report.blocked_hosts = blocked;
        self.audit(
            AuditEvent::now(actor, "browse.finish", AuditOutcome::Allowed)
                .with_target(spec.seeds.join(", "))
                .with_detail(format!(
                    "{} pages, {} requests, {} blocked",
                    report.pages, report.requests, report.blocked
                )),
        )?;
        Ok(report)
    }
}

pub(crate) fn no_browser() -> AppError {
    AppError::Invalid(
        "no Chrome or Edge found; install one or set KRYPTON_BROWSER to its path".into(),
    )
}

/// Starts the browser with a throwaway profile, through the proxy.
fn spawn_browser(browser: &Path, profile: &Path, proxy: std::net::SocketAddr) -> Result<Child> {
    Command::new(browser)
        .args([
            "--headless=new".to_string(),
            "--disable-gpu".into(),
            "--no-first-run".into(),
            "--no-default-browser-check".into(),
            "--disable-extensions".into(),
            "--disable-background-networking".into(),
            "--disable-component-update".into(),
            "--disable-sync".into(),
            "--metrics-recording-only".into(),
            // The proxy presents KRYPTON's own certificates, which this
            // throwaway profile does not otherwise trust.
            "--ignore-certificate-errors".into(),
            format!("--proxy-server=http://{proxy}"),
            "--proxy-bypass-list=<-loopback>".into(),
            format!("--user-data-dir={}", profile.display()),
            "--remote-debugging-port=0".into(),
            "about:blank".into(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::Invalid(format!("could not start {}: {e}", browser.display())))
}

/// Opens pages from the seeds outwards, following links in scope.
async fn crawl(session: &Session, policy: &ScopePolicy, spec: &BrowseSpec) -> BrowseReport {
    let exclude: Vec<Regex> = default_exclude()
        .iter()
        .filter_map(|p| Regex::new(p).ok())
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, u32)> = VecDeque::new();
    for seed in &spec.seeds {
        if let Some(url) = strip_fragment(seed)
            && seen.insert(url.clone())
        {
            queue.push_back((url, 0));
        }
    }
    let mut report = BrowseReport::default();
    while let Some((url, depth)) = queue.pop_front() {
        if report.pages >= u64::from(spec.max_pages) || !session.requests_left() {
            break;
        }
        if !session.load(&url, spec.settle).await {
            continue;
        }
        report.pages += 1;
        let links = session
            .evaluate("JSON.stringify(Array.from(document.querySelectorAll('a[href],area[href],iframe[src],frame[src]')).map(e => e.href || e.src))")
            .await
            .and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok())
            .unwrap_or_default();
        if depth >= spec.max_depth {
            continue;
        }
        for link in links {
            let Some(link) = strip_fragment(&link) else {
                continue;
            };
            if exclude.iter().any(|re| re.is_match(&link))
                || !policy.evaluate_url(&link).is_ok_and(|d| d.is_in_scope())
            {
                continue;
            }
            if seen.insert(link.clone()) {
                report.links_found += 1;
                queue.push_back((link, depth + 1));
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_lose_fragments_and_odd_schemes() {
        assert_eq!(
            strip_fragment("https://a.test/x#top").as_deref(),
            Some("https://a.test/x")
        );
        assert!(strip_fragment("javascript:alert(1)").is_none());
        assert!(strip_fragment("mailto:a@b.test").is_none());
    }
}
