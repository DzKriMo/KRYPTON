//! Each active check must find its bug in a vulnerable endpoint and stay
//! quiet on a safe version of the same endpoint.

use std::time::Duration;

use krypton_application::{ClientOptions, Krypton, SendRequest, default_client_options};
use krypton_domain::{Actor, Confidence, FindingQuery, JobLimits, JobStatus, ScanSpec};
use krypton_scope::{HostMatcher, ScopeRule};
use regex::Regex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const ITEM: &str = "Item 1: a lamp, a nice lamp with a long description of the lamp";

/// What the test application answers: status, extra headers, content
/// type and body.
fn answer(path: &str, value: &str) -> (&'static str, String, &'static str, String) {
    let html = "text/html";
    let text = "text/plain";
    let product = |re: &str| {
        Regex::new(re)
            .expect("pattern")
            .replace_all(value, |c: &regex::Captures<'_>| {
                let a: u64 = c[1].parse().unwrap_or(0);
                let b: u64 = c[2].parse().unwrap_or(0);
                (a * b).to_string()
            })
    };
    match path {
        "/search" => (
            "200 OK",
            String::new(),
            html,
            format!("<p>Results for {value}</p>"),
        ),
        "/safe/search" => (
            "200 OK",
            String::new(),
            html,
            format!("<p>Results for {}</p>", escape(value)),
        ),
        "/item" => {
            if value.matches('\'').count() % 2 == 1 {
                (
                    "500 Internal Server Error",
                    String::new(),
                    text,
                    "You have an error in your SQL syntax near ''".into(),
                )
            } else if value.contains("1=2") || value.contains("'1'='2") {
                ("200 OK", String::new(), text, "No item".into())
            } else {
                ("200 OK", String::new(), text, ITEM.into())
            }
        }
        "/safe/item" => ("200 OK", String::new(), text, ITEM.into()),
        // Breaks on an odd number of quotes, with no message.
        "/coupon" if value.matches('\'').count() % 2 == 1 => (
            "500 Internal Server Error",
            String::new(),
            html,
            "<h1>Server Error (500)</h1>".into(),
        ),
        "/coupon" => ("200 OK", String::new(), text, "Coupon applied".into()),
        // Refuses any quote at all, which is not injection.
        "/safe/coupon" if value.contains('\'') => (
            "500 Internal Server Error",
            String::new(),
            html,
            "<h1>Server Error (500)</h1>".into(),
        ),
        "/safe/coupon" => ("200 OK", String::new(), text, "Coupon applied".into()),
        "/file" => {
            if value.contains("../") && value.contains("etc/passwd") {
                (
                    "200 OK",
                    String::new(),
                    text,
                    "root:x:0:0:root:/root:/bin/bash".into(),
                )
            } else {
                ("200 OK", String::new(), text, format!("file {value}"))
            }
        }
        "/safe/file" => ("404 Not Found", String::new(), text, "no such file".into()),
        "/go" => (
            "302 Found",
            format!("Location: {value}\r\n"),
            text,
            String::new(),
        ),
        "/safe/go" => (
            "302 Found",
            "Location: /home\r\n".into(),
            text,
            String::new(),
        ),
        "/hello" => (
            "200 OK",
            String::new(),
            text,
            format!("Hello {}", product(r"\{\{(\d+)\*(\d+)\}\}")),
        ),
        "/safe/hello" => ("200 OK", String::new(), text, format!("Hello {value}")),
        "/ping" => {
            let out = Regex::new(r"echo kr\$\(\((\d+)\*(\d+)\)\)kr")
                .expect("pattern")
                .captures(value)
                .map(|c| {
                    let a: u64 = c[1].parse().unwrap_or(0);
                    let b: u64 = c[2].parse().unwrap_or(0);
                    format!("kr{}kr", a * b)
                })
                .unwrap_or_default();
            ("200 OK", String::new(), text, format!("PING ok\n{out}"))
        }
        "/safe/ping" => ("200 OK", String::new(), text, "PING ok".into()),
        _ => ("404 Not Found", String::new(), text, String::new()),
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
                while !received.ends_with(b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&received);
                let target = head.split(' ').nth(1).unwrap_or("/");
                let url = url::Url::parse(&format!("http://app{target}")).expect("url");
                let value = url
                    .query_pairs()
                    .next()
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                let (status, extra, media, body) = answer(url.path(), &value);
                let reply = format!(
                    "HTTP/1.1 {status}\r\n{extra}Content-Type: {media}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

const PATHS: &[(&str, &str)] = &[
    ("/search", "q=shoes"),
    ("/item", "id=1"),
    ("/coupon", "code=TRAC075"),
    ("/file", "name=report.txt"),
    ("/go", "next=/home"),
    ("/hello", "name=ann"),
    ("/ping", "host=example.org"),
];

#[tokio::test]
async fn each_check_finds_its_bug_and_stays_quiet_on_the_safe_twin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "scan", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve().await;

    let mut exchanges = Vec::new();
    for (path, query) in PATHS {
        for prefix in ["", "/safe"] {
            let record = app
                .send_request(
                    &Actor::Cli,
                    SendRequest::new(
                        format!("http://127.0.0.1:{port}"),
                        format!("GET {prefix}{path}?{query} HTTP/1.1\r\nHost: app\r\n\r\n")
                            .into_bytes(),
                    ),
                    &options(),
                )
                .await
                .expect("send");
            exchanges.push(record.id);
        }
    }

    let spec = ScanSpec {
        exchanges,
        checks: Vec::new(),
        include_unsafe: false,
        role: None,
    };
    let limits = JobLimits {
        requests_per_second: 50.0,
        concurrency: 10,
        max_requests: 5000,
    };
    let finished = app
        .start_scan(&Actor::Cli, "", &spec, limits, options())
        .expect("start")
        .run()
        .await
        .expect("run");
    assert_eq!(finished.status, JobStatus::Finished);

    let active = Krypton::active_checks();
    let found: Vec<_> = app
        .findings(&FindingQuery::default())
        .expect("findings")
        .into_iter()
        .filter(|f| active.contains(&f.check.as_str()))
        .collect();
    let at = |location: &str| -> Vec<String> {
        let mut checks: Vec<String> = found
            .iter()
            .filter(|f| f.location == location)
            .map(|f| f.check.clone())
            .collect();
        checks.sort();
        checks
    };
    assert_eq!(at("GET /search"), ["reflected-xss"]);
    assert_eq!(
        at("GET /item"),
        ["sql-injection-boolean", "sql-injection-error"]
    );
    assert_eq!(at("GET /coupon"), ["sql-injection-error"]);
    assert_eq!(at("GET /file"), ["path-traversal"]);
    assert_eq!(at("GET /go"), ["open-redirect"]);
    assert_eq!(at("GET /hello"), ["template-injection"]);
    assert_eq!(at("GET /ping"), ["command-injection"]);
    let quiet: Vec<_> = found
        .iter()
        .filter(|f| f.location.starts_with("GET /safe"))
        .map(|f| format!("{} {}", f.check, f.location))
        .collect();
    assert!(quiet.is_empty(), "false positives: {quiet:?}");

    let coupon = found
        .iter()
        .find(|f| f.location == "GET /coupon")
        .expect("coupon");
    assert_eq!(coupon.confidence, Confidence::Tentative);

    let injection = found
        .iter()
        .find(|f| f.check == "command-injection")
        .expect("finding");
    assert_eq!(injection.confidence, Confidence::Certain);
    assert!(
        injection
            .evidence
            .iter()
            .any(|e| e.snippet.contains("kr2051kr"))
    );
}
