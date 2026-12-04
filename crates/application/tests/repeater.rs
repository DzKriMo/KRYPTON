use std::time::Duration;

use krypton_application::{
    AppError, ClientOptions, Krypton, McpSendPolicy, SendRequest, default_client_options,
};
use krypton_domain::{Actor, AuditOutcome, Source, TrafficQuery};
use krypton_proxy::{CapturedExchange, CapturedMessage};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

fn project() -> (tempfile::TempDir, Krypton) {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "repeater", &Actor::Cli).expect("init");
    (dir, app)
}

fn allow_localhost(app: &Krypton) {
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("add rule");
}

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

/// An origin that answers every connection with `REPLY` and reports the
/// request head it received.
async fn origin() -> (u16, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            while !received.ends_with(b"\r\n\r\n") {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                }
            }
            let _ = tx.send(received);
            let _ = sock.write_all(REPLY).await;
        }
    });
    (port, rx)
}

fn request(port: u16) -> SendRequest {
    SendRequest {
        target: format!("http://127.0.0.1:{port}"),
        request: b"GET /item?id=1 HTTP/1.1\r\nHost: shop\r\n\r\n".to_vec(),
        parent: None,
    }
}

fn last_audit(app: &Krypton) -> krypton_domain::AuditEvent {
    app.audit_log(1, 0).expect("audit").remove(0)
}

#[tokio::test]
async fn in_scope_requests_are_sent_recorded_and_audited() {
    let (_dir, app) = project();
    allow_localhost(&app);
    let (port, mut seen) = origin().await;

    let record = app
        .send_request(&Actor::Cli, request(port), &options())
        .await
        .expect("send");
    assert_eq!(
        seen.recv().await.expect("origin saw it"),
        b"GET /item?id=1 HTTP/1.1\r\nHost: shop\r\n\r\n"
    );
    assert_eq!(record.source, Source::Repeater);
    assert_eq!(record.status_code, Some(200));
    assert_eq!(record.url, format!("http://127.0.0.1:{port}/item?id=1"));
    assert!(record.in_scope);

    let event = last_audit(&app);
    assert_eq!(event.action, "repeater.send");
    assert_eq!(event.outcome, AuditOutcome::Allowed);
    assert!(event.detail.expect("detail").contains("status 200"));
}

#[tokio::test]
async fn out_of_scope_requests_are_refused_before_sending() {
    let (_dir, app) = project();
    let (port, mut seen) = origin().await;

    let result = app
        .send_request(&Actor::Cli, request(port), &options())
        .await;
    assert!(matches!(result, Err(AppError::OutOfScope(_))));
    assert!(seen.try_recv().is_err(), "nothing may reach the server");
    assert!(
        app.search_traffic(&TrafficQuery::default())
            .expect("search")
            .is_empty()
    );
    assert_eq!(last_audit(&app).outcome, AuditOutcome::Denied);
}

#[tokio::test]
async fn mcp_sends_need_a_person_to_allow_them() {
    let (_dir, app) = project();
    allow_localhost(&app);
    let (port, _seen) = origin().await;
    let mcp = Actor::Mcp(Some("agent".into()));

    assert_eq!(app.mcp_send_policy().expect("policy"), McpSendPolicy::Off);
    let refused = app.send_request(&mcp, request(port), &options()).await;
    assert!(matches!(refused, Err(AppError::NotPermitted(_))));
    assert_eq!(last_audit(&app).outcome, AuditOutcome::Denied);

    // An MCP client cannot turn the switch on for itself.
    assert!(matches!(
        app.set_mcp_send_policy(&mcp, McpSendPolicy::InScope),
        Err(AppError::NotPermitted(_))
    ));
    assert_eq!(app.mcp_send_policy().expect("policy"), McpSendPolicy::Off);

    app.set_mcp_send_policy(&Actor::Cli, McpSendPolicy::InScope)
        .expect("person allows it");
    let record = app
        .send_request(&mcp, request(port), &options())
        .await
        .expect("send");
    assert_eq!(record.source, Source::Mcp);
    assert_eq!(last_audit(&app).action, "mcp.send");
}

#[tokio::test]
async fn replays_send_the_stored_bytes_and_link_back() {
    let (_dir, app) = project();
    allow_localhost(&app);
    let (port, mut seen) = origin().await;

    // A request as the proxy would have captured it, in absolute form.
    let captured = format!(
        "GET http://127.0.0.1:{port}/cart HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: s=1\r\n\r\n"
    );
    app.capture_sink().record(CapturedExchange {
        id: uuid::Uuid::new_v4(),
        started_at: time::OffsetDateTime::now_utc(),
        duration: Duration::from_millis(1),
        method: "GET".into(),
        target: format!("http://127.0.0.1:{port}/cart"),
        host: "127.0.0.1".into(),
        port,
        protocol: "HTTP/1.1".into(),
        request: CapturedMessage {
            bytes: captured.clone().into_bytes(),
            total_len: captured.len() as u64,
            truncated: false,
        },
        original_request: None,
        response: None,
        status: None,
        error: None,
        tunnel: false,
    });
    let original = app
        .search_traffic(&TrafficQuery::default())
        .expect("search")[0]
        .id;

    let replay = app
        .replay(&Actor::Cli, original, &options())
        .await
        .expect("replay");
    assert_eq!(replay.parent, Some(original));
    assert_eq!(
        seen.recv().await.expect("origin saw it"),
        b"GET /cart HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: s=1\r\n\r\n"
    );
}

#[tokio::test]
async fn bad_requests_are_rejected_without_sending() {
    let (_dir, app) = project();
    allow_localhost(&app);
    let bad = SendRequest {
        target: "http://127.0.0.1:1".into(),
        request: b"GET / HTTP/1.1\r\n".to_vec(),
        parent: None,
    };
    assert!(matches!(
        app.send_request(&Actor::Cli, bad, &options()).await,
        Err(AppError::Invalid(_))
    ));
}
