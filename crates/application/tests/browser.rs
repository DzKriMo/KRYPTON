//! A browser crawl finds what only JavaScript makes, records it through
//! the proxy, and blocks requests that are out of scope. Skipped when no
//! Chrome or Edge is installed.

use std::time::Duration;

use krypton_application::{BrowseSpec, Krypton, find_browser};
use krypton_domain::{Actor, Source, TrafficQuery};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The links and the API call are built at run time, so only a browser
/// sees them. The page also tries to reach a host that is not in scope.
const HOME: &str = r#"<!doctype html><html><body><script>
  const path = ['/ne', 'xt'].join('');
  document.body.innerHTML = '<a href="' + path + '">next</a>';
  fetch(['/ap', 'i/items?page=1'].join(''));
  fetch('http://outside.test:9/collect').catch(() => {});
</script></body></html>"#;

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
                let path = target
                    .rsplit_once("://")
                    .map_or(target.as_str(), |(_, rest)| {
                        rest.find('/').map_or("/", |i| &rest[i..])
                    })
                    .to_string();
                let (media, body) = match path.split('?').next().unwrap_or("/") {
                    "/" => ("text/html", HOME.to_string()),
                    "/next" => ("text/html", "<p>next page</p>".to_string()),
                    "/api/items" => ("application/json", "[]".to_string()),
                    _ => ("text/plain", String::new()),
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn a_browser_finds_what_scripts_make_and_stays_in_scope() {
    let Some(browser) = find_browser() else {
        eprintln!("no Chrome or Edge on this machine; skipping");
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "browse", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve().await;

    let spec = BrowseSpec {
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        max_depth: 2,
        max_pages: 5,
        max_requests: 100,
        settle: Duration::from_millis(1500),
        role: None,
        browser: Some(browser),
    };
    assert!(
        app.browse(&Actor::Mcp(None), &spec).await.is_err(),
        "agents cannot start a browser"
    );
    let report = app.browse(&Actor::Cli, &spec).await.expect("browse");
    assert!(report.pages >= 2, "{report:?}");
    assert!(
        report.blocked_hosts.contains_key("outside.test"),
        "{report:?}"
    );

    let recorded: Vec<String> = app
        .search_traffic(&TrafficQuery {
            limit: 200,
            ..Default::default()
        })
        .expect("traffic")
        .into_iter()
        .filter(|r| r.source == Source::Crawler)
        .map(|r| r.url)
        .collect();
    assert!(
        recorded.iter().any(|u| u.ends_with("/next")),
        "{recorded:?}"
    );
    assert!(
        recorded.iter().any(|u| u.contains("/api/items?page=1")),
        "{recorded:?}"
    );
    assert!(
        !recorded.iter().any(|u| u.contains("outside.test")),
        "nothing out of scope reached the proxy: {recorded:?}"
    );
}
