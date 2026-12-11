//! The DOM check opens captured pages in a browser with probes in the
//! query and fragment, and reports only places where a probe ran. Skipped
//! when no Chrome or Edge is installed.

use std::time::Duration;

use krypton_application::{DomScanSpec, Krypton, find_browser};
use krypton_domain::{Actor, ExchangeId, FindingQuery};
use krypton_proxy::{CapturedExchange, CapturedMessage};
use krypton_scope::{HostMatcher, ScopeRule};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Writes the parameter into the page as HTML.
const WRITES: &str = "<!doctype html><html><body><script>\
  var p = new URLSearchParams(location.search);\
  document.write('<p>' + p.get('name') + '</p>');\
</script></body></html>";

/// Shows the parameter as text, which is safe.
const SAFE: &str = "<!doctype html><html><body><p id=o></p><script>\
  var p = new URLSearchParams(location.search);\
  document.getElementById('o').textContent = p.get('name');\
</script></body></html>";

/// Puts the fragment into the page as HTML.
const HASH: &str = "<!doctype html><html><body><div id=o></div><script>\
  document.getElementById('o').innerHTML = decodeURIComponent(location.hash.slice(1));\
</script></body></html>";

fn page(path: &str) -> &'static str {
    match path {
        "/writes" => WRITES,
        "/safe" => SAFE,
        "/hash" => HASH,
        "/echo" => "<!doctype html><p>Hello ann</p>",
        _ => "",
    }
}

async fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buf = [0u8; 4096];
                while !received.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&received);
                let target = head.split(' ').nth(1).unwrap_or("/").to_string();
                let path_and_query = target
                    .rsplit_once("://")
                    .map_or(target.as_str(), |(_, rest)| {
                        rest.find('/').map_or("/", |i| &rest[i..])
                    })
                    .to_string();
                let (path, query) = path_and_query
                    .split_once('?')
                    .unwrap_or((path_and_query.as_str(), ""));
                let body = if path == "/echo" {
                    // The server writes the parameter into the page itself.
                    let name = url::form_urlencoded::parse(query.as_bytes())
                        .find(|(k, _)| k == "name")
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_default();
                    format!("<!doctype html><p>Hello {name}</p>")
                } else {
                    page(path).to_string()
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

fn capture(app: &Krypton, port: u16, path_and_query: &str) -> ExchangeId {
    let url = format!("http://127.0.0.1:{port}{path_and_query}");
    let request =
        format!("GET {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes();
    let path = path_and_query.split('?').next().unwrap_or("/");
    let body = page(path);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    let id = uuid::Uuid::new_v4();
    app.capture_sink().record(CapturedExchange {
        id,
        started_at: OffsetDateTime::now_utc(),
        duration: Duration::from_millis(2),
        method: "GET".into(),
        target: url,
        host: "127.0.0.1".into(),
        port,
        protocol: "HTTP/1.1".into(),
        request: CapturedMessage {
            total_len: request.len() as u64,
            bytes: request,
            truncated: false,
        },
        original_request: None,
        original_response: None,
        rewrites: Vec::new(),
        response: Some(CapturedMessage {
            total_len: response.len() as u64,
            bytes: response,
            truncated: false,
        }),
        status: Some(200),
        error: None,
        tunnel: false,
    });
    ExchangeId::from_uuid(id)
}

#[tokio::test]
async fn only_probes_that_run_are_reported() {
    let Some(browser) = find_browser() else {
        eprintln!("no Chrome or Edge on this machine; skipping");
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "dom", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve().await;
    let exchanges = vec![
        capture(&app, port, "/writes?name=ann"),
        capture(&app, port, "/safe?name=ann"),
        capture(&app, port, "/hash"),
        capture(&app, port, "/echo?name=ann"),
    ];
    let spec = DomScanSpec {
        exchanges,
        role: None,
        browser: Some(browser),
        settle: Duration::from_millis(300),
        max_requests: 500,
    };
    assert!(
        app.dom_scan(&Actor::Mcp(None), &spec).await.is_err(),
        "agents cannot start a browser"
    );
    let report = app.dom_scan(&Actor::Cli, &spec).await.expect("dom scan");
    assert_eq!(report.pages, 4, "{report:?}");

    let mut found: Vec<String> = app
        .findings(&FindingQuery::default())
        .expect("findings")
        .into_iter()
        .filter(|f| f.check.ends_with("xss"))
        .map(|f| format!("{} {} {}", f.check, f.location, f.detail))
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "dom-xss GET /hash fragment:",
            "dom-xss GET /writes query:name",
            "reflected-xss GET /echo query:name"
        ]
    );
}
