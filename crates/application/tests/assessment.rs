//! An assessment file runs end to end into a new project, fails on a new
//! finding, and passes when run again against its own result.

use krypton_application::{AssessmentFile, Krypton, RunOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Echoes the query into an HTML page, unencoded.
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
                let value: String = url.query_pairs().map(|(_, v)| v.into_owned()).collect();
                let body = format!("<p>{value}</p>");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn an_assessment_fails_on_new_findings_and_passes_against_its_baseline() {
    let dir = tempfile::tempdir().expect("tempdir");
    let port = serve().await;
    std::fs::create_dir(dir.path().join("requests")).expect("mkdir");
    // Bare LF and no Content-Length: the runner fixes both.
    std::fs::write(
        dir.path().join("requests/01-search.http"),
        "GET /search?q=lamp HTTP/1.1\nHost: app\n\n",
    )
    .expect("write");
    let text = format!(
        r#"
name = "local"

[scope]
include = [{{ ip = "127.0.0.1", port = {port} }}]

[[requests]]
target = "http://127.0.0.1:{port}"
files = ["requests"]

[scan]
checks = ["reflected-xss"]

[limits]
requests_per_second = 50
concurrency = 4
max_requests = 500

[fail]
on = "high"
ignore = [{{ check = "missing-csp", reason = "known" }}]
"#
    );
    let file = AssessmentFile::parse(&text).expect("parse");

    let (_, first) = Krypton::run_assessment(
        &file,
        &RunOptions {
            base: dir.path().to_path_buf(),
            project: dir.path().join("run-1"),
            baseline: None,
        },
    )
    .await
    .expect("first run");
    assert!(!first.passed, "the reflection is a new high finding");
    assert_eq!(first.failing.len(), 1);
    assert!(first.failing[0].starts_with("reflected-xss|127.0.0.1|GET /search|"));
    assert!(
        first
            .findings
            .iter()
            .any(|f| f.finding.check == "missing-csp" && f.ignored.is_some())
    );
    assert_eq!(
        first
            .steps
            .iter()
            .find(|s| s.step == "requests")
            .expect("step")
            .requests,
        1
    );

    let (_, second) = Krypton::run_assessment(
        &file,
        &RunOptions {
            base: dir.path().to_path_buf(),
            project: dir.path().join("run-2"),
            baseline: Some(first.clone()),
        },
    )
    .await
    .expect("second run");
    assert!(second.passed, "nothing new since the baseline");
    assert!(second.diff.new.is_empty());
    assert_eq!(second.diff.unchanged.len(), first.findings.len());
    assert!(second.diff.fixed.is_empty());
}
