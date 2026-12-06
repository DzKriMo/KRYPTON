use std::time::Duration;

use krypton_application::{ClientOptions, Krypton, ResultQuery, default_client_options};
use krypton_domain::{Actor, CrawlSpec, JobLimits, JobStatus, Source, default_exclude};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn project() -> (tempfile::TempDir, Krypton) {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "crawl", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("add rule");
    (dir, app)
}

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

const HOME: &str = r#"<html><body>
<a href="/a">A</a> <a href='/b?x=1#top'>B</a> <a href="/logout">out</a>
<a href="http://outside.test/">elsewhere</a> <img src="/logo.png">
<form action="/search"><input name="q" value="shoes"><input type="submit"></form>
<form method="post" action="/delete"><input name="id"></form>
<script src="/app.js"></script>
<script>fetch("/api/inline");</script>
</body></html>"#;

const SCRIPT: &str = r#"fetch("/api/items"); const u = '/api/cart?id=2';"#;

const OPENAPI: &str = r#"{"openapi":"3.0.0","paths":{
  "/api/users/{id}":{"get":{}},
  "/api/admin":{"post":{}}
}}"#;

/// Serves a small site and answers anything else with a short page.
async fn site() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buf = [0u8; 2048];
                while !received.ends_with(b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&received);
                let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                let (media, body) = match path.as_str() {
                    "/" => ("text/html", HOME.to_string()),
                    "/app.js" => ("application/javascript", SCRIPT.to_string()),
                    "/openapi.json" => ("application/json", OPENAPI.to_string()),
                    "/robots.txt" => ("text/plain", "User-agent: *\nDisallow: /secret\n".into()),
                    "/a" => ("text/html", r#"<a href="/a/deeper">d</a>"#.into()),
                    "/a/deeper" => ("text/html", r#"<a href="/a/deeper/still">d</a>"#.into()),
                    _ => ("text/plain", "ok".to_string()),
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

fn spec(port: u16, max_depth: u32) -> CrawlSpec {
    CrawlSpec {
        seeds: vec![format!("http://127.0.0.1:{port}/")],
        max_depth,
        headers: vec!["X-Test: yes".into()],
        exclude: default_exclude(),
        well_known: true,
        graphql: false,
        role: None,
    }
}

fn fast() -> JobLimits {
    JobLimits {
        requests_per_second: 50.0,
        concurrency: 4,
        max_requests: 1000,
    }
}

async fn crawled(app: &Krypton, spec: &CrawlSpec) -> Vec<String> {
    let finished = app
        .start_crawl(&Actor::Cli, "", spec, fast(), options())
        .expect("start")
        .run()
        .await
        .expect("run");
    assert_eq!(finished.status, JobStatus::Finished);
    let mut paths: Vec<String> = app
        .job_results(finished.id, &ResultQuery::default())
        .expect("results")
        .into_iter()
        .map(|r| {
            let url = r.payloads[0].trim_start_matches("GET ").to_string();
            let parsed = url::Url::parse(&url).expect("url");
            match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_string(),
            }
        })
        .collect();
    paths.sort();
    paths
}

#[tokio::test]
async fn a_crawl_follows_links_forms_scripts_and_api_documents() {
    let (_dir, app) = project();
    let port = site().await;
    let paths = crawled(&app, &spec(port, 5)).await;
    for expected in [
        "/",
        "/a",
        "/a/deeper",
        "/a/deeper/still",
        "/b?x=1",
        "/search?q=shoes",
        "/app.js",
        "/api/items",
        "/api/cart?id=2",
        "/api/inline",
        "/api/users/1",
        "/robots.txt",
        "/secret",
        "/openapi.json",
    ] {
        assert!(
            paths.iter().any(|p| p == expected),
            "{expected} missing from {paths:?}"
        );
    }
    for unwanted in ["/logout", "/logo.png", "/delete", "/api/admin"] {
        assert!(
            !paths.iter().any(|p| p == unwanted),
            "{unwanted} was requested"
        );
    }

    // Every request is in history as the crawler's, and so in the site map.
    let page = app
        .search_traffic(&krypton_domain::TrafficQuery {
            limit: 100,
            ..Default::default()
        })
        .expect("traffic");
    assert!(page.iter().all(|r| r.source == Source::Crawler));
    assert!(page.iter().all(|r| r.url.contains("127.0.0.1")));
}

#[tokio::test]
async fn depth_limits_how_far_a_crawl_goes() {
    let (_dir, app) = project();
    let port = site().await;
    let mut shallow = spec(port, 1);
    shallow.well_known = false;
    let paths = crawled(&app, &shallow).await;
    assert!(paths.iter().any(|p| p == "/a"));
    assert!(!paths.iter().any(|p| p == "/a/deeper"));
    assert!(!paths.iter().any(|p| p == "/robots.txt"));
}

#[test]
fn seeds_must_be_in_scope_and_headers_single_lines() {
    let (_dir, app) = project();
    let mut outside = spec(1, 2);
    outside.seeds = vec!["http://outside.test/".into()];
    assert!(
        app.start_crawl(&Actor::Cli, "", &outside, fast(), options())
            .is_err()
    );
    let mut smuggled = spec(1, 2);
    smuggled.headers = vec!["X-A: 1\r\nX-B: 2".into()];
    assert!(
        app.start_crawl(&Actor::Cli, "", &smuggled, fast(), options())
            .is_err()
    );
}
