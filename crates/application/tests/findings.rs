use std::time::Duration;

use krypton_application::{AppError, ClientOptions, Krypton, SendRequest, default_client_options};
use krypton_domain::{Actor, FindingQuery, FindingStatus, Severity};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const REPLY: &str = "HTTP/1.1 500 Internal Server Error\r\nServer: Apache/2.4.49\r\n\
    Set-Cookie: sessionid=abc; Path=/\r\nContent-Length: 46\r\n\r\n\
    You have an error in your SQL syntax near ''1'";

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

async fn origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buf = [0u8; 1024];
                while !received.ends_with(b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = sock.write_all(REPLY.as_bytes()).await;
            });
        }
    });
    port
}

fn send(port: u16, path: &str) -> SendRequest {
    SendRequest::new(
        format!("http://127.0.0.1:{port}"),
        format!("GET {path} HTTP/1.1\r\nHost: shop\r\n\r\n").into_bytes(),
    )
}

#[tokio::test]
async fn sends_produce_findings_that_merge_and_can_be_marked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "findings", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = origin().await;

    for path in ["/item?id=1", "/item?id=2", "/other"] {
        app.send_request(&Actor::Cli, send(port, path), &options())
            .await
            .expect("send");
    }

    let all = app.findings(&FindingQuery::default()).expect("findings");
    let sql: Vec<_> = all.iter().filter(|f| f.check == "error-message").collect();
    // One per endpoint: /item twice merges, /other is separate.
    assert_eq!(sql.len(), 2);
    let item = sql
        .iter()
        .find(|f| f.location == "GET /item")
        .expect("item finding");
    assert_eq!(item.count, 2);
    assert_eq!(item.severity, Severity::Medium);
    assert_eq!(item.evidence.len(), 2);
    // Host-wide checks merge across endpoints.
    let version = all
        .iter()
        .find(|f| f.check == "version-disclosure")
        .expect("version");
    assert_eq!((version.location.as_str(), version.count), ("*", 3));

    let medium = app
        .findings(&FindingQuery {
            min_severity: Some(Severity::Medium),
            ..Default::default()
        })
        .expect("filtered");
    assert!(medium.iter().all(|f| f.severity >= Severity::Medium));

    let marked = app
        .mark_finding(&Actor::Cli, item.id, FindingStatus::FalsePositive)
        .expect("mark");
    assert_eq!(marked.status, FindingStatus::FalsePositive);
    assert!(matches!(
        app.mark_finding(&Actor::Mcp(None), item.id, FindingStatus::Open),
        Err(AppError::NotPermitted(_))
    ));

    // A fixed finding that shows up again is open again.
    app.mark_finding(&Actor::Cli, version.id, FindingStatus::Fixed)
        .expect("mark");
    let scan = app.scan_history(&Actor::Cli).expect("scan");
    assert_eq!((scan.exchanges, scan.new_findings), (3, 0));
    assert_eq!(
        app.finding(version.id).expect("finding").status,
        FindingStatus::Open
    );
    assert_eq!(
        app.finding(item.id).expect("finding").status,
        FindingStatus::FalsePositive
    );
}
