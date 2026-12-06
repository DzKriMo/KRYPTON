use std::net::SocketAddr;
use std::time::Duration;

use krypton_application::{
    AppError, HeldKind, HoldRules, InterceptSession, Krypton, MessagePart, Redaction,
};
use krypton_domain::{Actor, TrafficQuery};
use krypton_proxy::{Proxy, ProxyConfig};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

struct Setup {
    _dir: tempfile::TempDir,
    app: Krypton,
    session: InterceptSession,
    proxy: SocketAddr,
    origin: SocketAddr,
    _stop: oneshot::Sender<()>,
}

/// A project scoped to 127.0.0.1, a proxy with holding wired in, and an
/// origin that echoes the request it received in the response body.
async fn setup() -> Setup {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "intercept", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("scope");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            // Read until the peer has sent a full head; bodies in these tests
            // arrive in the same write.
            while !received.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            if let Ok(n) = sock.try_read(&mut buf) {
                received.extend_from_slice(&buf[..n]);
            }
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                received.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
            let _ = sock.write_all(&received).await;
        }
    });

    let session = app.intercept_session_with_timeout(Duration::from_secs(5));
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        ..ProxyConfig::default()
    };
    let proxy = Proxy::bind(config, app.capture_sink())
        .await
        .expect("bind")
        .with_holds(session.controller());
    let proxy_addr = proxy.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));
    Setup {
        _dir: dir,
        app,
        session,
        proxy: proxy_addr,
        origin,
        _stop: stop,
    }
}

async fn request(proxy: SocketAddr, raw: String) -> String {
    let mut client = TcpStream::connect(proxy).await.expect("connect");
    client.write_all(raw.as_bytes()).await.expect("write");
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut out))
        .await
        .expect("in time")
        .expect("read");
    String::from_utf8_lossy(&out).into_owned()
}

async fn first_held(session: &InterceptSession) -> krypton_application::HeldRequest {
    for _ in 0..500 {
        if let Some(held) = session.pending().into_iter().next() {
            return held;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nothing was held");
}

#[tokio::test]
async fn edited_requests_are_sent_recorded_with_their_original_and_audited() {
    let s = setup().await;
    s.session.set_enabled(&Actor::Desktop, true).expect("on");
    let original = format!(
        "POST http://{}/login HTTP/1.1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nuser",
        s.origin
    );
    let client = tokio::spawn(request(s.proxy, original.clone()));

    let held = first_held(&s.session).await;
    // The person changes the body without touching Content-Length and asks
    // KRYPTON to fix it.
    let edited = "POST /login HTTP/1.1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nadmin";
    s.session
        .forward(
            &Actor::Desktop,
            held.id,
            Some(edited.as_bytes().to_vec()),
            true,
        )
        .expect("forward");

    let response = client.await.expect("client");
    assert!(
        response.contains("POST /login HTTP/1.1\r\nContent-Length: 5\r\n")
            && response.ends_with("\r\n\r\nadmin"),
        "the origin must see the fixed length: {response}"
    );

    let mut record = None;
    for _ in 0..200 {
        record = s
            .app
            .search_traffic(&TrafficQuery::default())
            .expect("search")
            .into_iter()
            .next();
        if record.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let record = record.expect("recorded");
    assert!(record.original_request_blob.is_some());
    let original_view = s
        .app
        .message(
            &Actor::Cli,
            record.id,
            MessagePart::OriginalRequest,
            Redaction::Redact,
        )
        .expect("load")
        .expect("present");
    assert_eq!(original_view.bytes, original.as_bytes());

    let actions: Vec<_> = s
        .app
        .audit_log(5, 0)
        .expect("audit")
        .into_iter()
        .map(|e| (e.action, e.detail))
        .collect();
    assert!(actions.contains(&("intercept.forward".into(), Some("request, edited".into()))));
    assert!(actions.iter().any(|(a, _)| a == "intercept.on"));
}

#[tokio::test]
async fn rules_decide_what_is_held() {
    let s = setup().await;
    s.session.set_enabled(&Actor::Desktop, true).expect("on");
    s.session
        .set_rules(
            &Actor::Desktop,
            HoldRules {
                in_scope_only: true,
                url_contains: Some("/API/".into()),
                methods: vec!["POST".into()],
                responses: false,
                websockets: false,
            },
        )
        .expect("rules");

    // Wrong method and wrong path pass straight through.
    let get = request(
        s.proxy,
        format!(
            "GET http://{}/api/x HTTP/1.1\r\nConnection: close\r\n\r\n",
            s.origin
        ),
    )
    .await;
    assert!(get.starts_with("HTTP/1.1 200"));
    let other = request(
        s.proxy,
        format!(
            "POST http://{}/web HTTP/1.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            s.origin
        ),
    )
    .await;
    assert!(other.starts_with("HTTP/1.1 200"));
    assert!(s.session.pending().is_empty());

    // A match is held until dropped.
    let client = tokio::spawn(request(
        s.proxy,
        format!(
            "POST http://{}/api/x HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
            s.origin
        ),
    ));
    let held = first_held(&s.session).await;
    s.session
        .drop_request(&Actor::Desktop, held.id)
        .expect("drop");
    assert!(client.await.expect("client").starts_with("HTTP/1.1 403"));

    assert!(matches!(
        s.session.drop_request(&Actor::Desktop, held.id),
        Err(AppError::NotFound(_))
    ));
}

#[tokio::test]
async fn out_of_scope_requests_are_not_held_by_default() {
    let s = setup().await;
    s.app
        .remove_scope_rule(&Actor::Cli, s.app.scope().expect("scope").rules()[0].id)
        .expect("remove");
    s.session.set_enabled(&Actor::Desktop, true).expect("on");
    let response = request(
        s.proxy,
        format!(
            "GET http://{}/ HTTP/1.1\r\nConnection: close\r\n\r\n",
            s.origin
        ),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"));
    assert!(s.session.pending().is_empty());
}

#[tokio::test]
async fn responses_can_be_held_edited_and_given_a_matching_length() {
    let s = setup().await;
    s.session.set_enabled(&Actor::Desktop, true).expect("on");
    s.session
        .set_rules(
            &Actor::Desktop,
            HoldRules {
                responses: true,
                ..HoldRules::default()
            },
        )
        .expect("rules");
    let proxy = s.proxy;
    let url = format!("http://{}/r", s.origin);
    let raw = format!("GET {url} HTTP/1.1\r\nConnection: close\r\n\r\n");
    let client = tokio::spawn(async move { request(proxy, raw).await });

    let held = first_held(&s.session).await;
    assert_eq!(held.kind, HeldKind::Request);
    s.session
        .forward(&Actor::Desktop, held.id, None, true)
        .expect("forward request");
    let held = first_held(&s.session).await;
    assert_eq!(held.kind, HeldKind::Response);
    let edited =
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nchanged by a person"
            .to_vec();
    s.session
        .forward(&Actor::Desktop, held.id, Some(edited), true)
        .expect("forward response");

    let response = client.await.expect("client");
    assert_eq!(
        response,
        "HTTP/1.1 200 OK\r\nContent-Length: 19\r\nConnection: close\r\n\r\nchanged by a person"
    );
    let entry = s.app.audit_log(1, 0).expect("audit").remove(0);
    assert_eq!(entry.action, "intercept.forward");
    assert_eq!(entry.detail.as_deref(), Some("response, edited"));

    let mut record = None;
    for _ in 0..200 {
        record = s
            .app
            .search_traffic(&TrafficQuery::default())
            .expect("search")
            .into_iter()
            .next();
        if record.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let id = record.expect("recorded").id;
    let original = s
        .app
        .message(
            &Actor::Cli,
            id,
            MessagePart::OriginalResponse,
            Redaction::Redact,
        )
        .expect("read")
        .expect("kept");
    assert!(String::from_utf8_lossy(&original.bytes).contains("GET /r HTTP/1.1"));
}
