//! Content discovery finds files nothing links to, on a site that answers
//! every missing name with a 200 page, goes into folders it finds, and
//! leaves what it finds to the passive checks.

use std::time::Duration;

use krypton_application::{ClientOptions, Krypton, ResultQuery, default_client_options};
use krypton_domain::{Actor, DiscoverSpec, FindingQuery, JobLimits, JobStatus};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

fn answer(path: &str) -> (u16, String, String) {
    match path {
        "/admin" => (301, "Location: /admin/\r\n".into(), String::new()),
        "/admin/" => (200, String::new(), "<h1>Admin</h1>".into()),
        "/admin/.env" => (200, String::new(), "DB_PASSWORD=hunter2\n".into()),
        "/.git/HEAD" => (200, String::new(), "ref: refs/heads/main\n".into()),
        // Every missing name gets a friendly page that names it.
        _ => (
            200,
            String::new(),
            format!("<p>Sorry, nothing at {path}.</p>"),
        ),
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
                let path = head.split(' ').nth(1).unwrap_or("/").to_string();
                let (status, headers, body) = answer(&path);
                let reply = format!(
                    "HTTP/1.1 {status} X\r\n{headers}Content-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn discovery_finds_what_differs_from_a_missing_page() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "discover", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve().await;
    let spec = DiscoverSpec {
        base: format!("http://127.0.0.1:{port}/"),
        words: ["admin", ".git/HEAD", ".env", "nothing", "old"]
            .iter()
            .map(|w| (*w).to_string())
            .collect(),
        extensions: Vec::new(),
        max_depth: 2,
        role: None,
    };
    let limits = JobLimits {
        requests_per_second: 50.0,
        concurrency: 4,
        max_requests: 500,
    };
    assert!(
        app.start_discover(&Actor::Mcp(None), "", &spec, limits, options())
            .is_err()
    );
    let finished = app
        .start_discover(&Actor::Cli, "", &spec, limits, options())
        .expect("start")
        .run()
        .await
        .expect("run");
    assert_eq!(finished.status, JobStatus::Finished);
    let mut found: Vec<String> = app
        .job_results(
            finished.id,
            &ResultQuery {
                matched_only: true,
                ..ResultQuery::default()
            },
        )
        .expect("results")
        .into_iter()
        .filter_map(|r| r.payloads.get(3).cloned())
        .map(|u| {
            u.split_once(&format!(":{port}"))
                .map_or(u.clone(), |(_, p)| p.to_string())
        })
        .collect();
    found.sort();
    assert_eq!(found, ["/.git/HEAD", "/admin", "/admin/.env"]);

    let mut exposed: Vec<String> = app
        .findings(&FindingQuery::default())
        .expect("findings")
        .into_iter()
        .filter(|f| f.check.starts_with("exposed-"))
        .map(|f| f.check)
        .collect();
    exposed.sort();
    assert_eq!(exposed, ["exposed-env", "exposed-git"]);
}
