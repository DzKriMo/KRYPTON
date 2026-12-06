//! Match-and-replace rules from a project, applied by the real proxy and
//! recorded in history.

use std::net::SocketAddr;
use std::time::Duration;

use krypton_application::{AppError, Krypton, MessagePart, Redaction};
use krypton_domain::{Actor, RewriteAction, RewriteRule, RuleTarget, TrafficQuery};
use krypton_proxy::{Proxy, ProxyConfig};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

fn rule(name: &str, target: RuleTarget, action: RewriteAction) -> RewriteRule {
    RewriteRule {
        id: uuid::Uuid::nil(),
        name: name.into(),
        enabled: true,
        target,
        action,
        in_scope_only: true,
    }
}

/// Answers every request with a small JSON body and reports the head.
async fn origin() -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if sock.read(&mut byte).await.expect("read") == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                      Content-Length: 15\r\nConnection: close\r\n\r\n{\"admin\":false}",
                )
                .await;
        }
    });
    (addr, rx)
}

async fn through(proxy: SocketAddr, url: &str) -> String {
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    s.write_all(format!("GET {url} HTTP/1.1\r\nHost: x\r\nUser-Agent: curl\r\n\r\n").as_bytes())
        .await
        .expect("write");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn project_rules_rewrite_in_scope_traffic_and_are_recorded() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "rules", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("scope");
    app.add_rewrite_rule(
        &Actor::Cli,
        rule(
            "agent",
            RuleTarget::Request,
            RewriteAction::SetHeader {
                name: "User-Agent".into(),
                value: "KRYPTON".into(),
            },
        ),
    )
    .expect("add");
    app.add_rewrite_rule(
        &Actor::Cli,
        rule(
            "make admin",
            RuleTarget::Response,
            RewriteAction::ReplaceInBody {
                pattern: "\"admin\":false".into(),
                replacement: "\"admin\":true".into(),
                regex: false,
            },
        ),
    )
    .expect("add");
    let mut off = rule(
        "off",
        RuleTarget::Response,
        RewriteAction::RemoveHeader {
            name: "Content-Type".into(),
        },
    );
    off.enabled = false;
    app.add_rewrite_rule(&Actor::Cli, off).expect("add");

    let (origin, mut seen) = origin().await;
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        idle_timeout: Duration::from_secs(5),
        ..ProxyConfig::default()
    };
    let proxy = Proxy::bind(config, app.capture_sink())
        .await
        .expect("bind")
        .with_rewriter(app.rewriter());
    let addr = proxy.local_addr().expect("addr");
    let (_stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));

    let response = through(addr, &format!("http://{origin}/me")).await;
    assert!(
        response.ends_with(
            "Content-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"admin\":true}"
        ),
        "the length follows the new body, and disabled rules do nothing: {response}"
    );
    let head = seen.recv().await.expect("origin");
    assert!(head.contains("User-Agent: KRYPTON\r\n"), "{head}");

    let mut record = None;
    for _ in 0..200 {
        record = app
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
    assert_eq!(record.rewrites, ["agent", "make admin"]);
    let original = app
        .message(
            &Actor::Cli,
            record.id,
            MessagePart::OriginalResponse,
            Redaction::Redact,
        )
        .expect("read")
        .expect("kept");
    assert!(String::from_utf8_lossy(&original.bytes).ends_with("{\"admin\":false}"));
    let original_request = app
        .message(
            &Actor::Cli,
            record.id,
            MessagePart::OriginalRequest,
            Redaction::Redact,
        )
        .expect("read")
        .expect("kept");
    assert!(String::from_utf8_lossy(&original_request.bytes).contains("User-Agent: curl"));

    // Out of scope: nothing changes.
    let rule_id = app.scope().expect("scope").rules()[0].id;
    app.remove_scope_rule(&Actor::Cli, rule_id).expect("remove");
    let response = through(addr, &format!("http://{origin}/me")).await;
    assert!(response.ends_with("{\"admin\":false}"), "{response}");
    assert!(
        seen.recv()
            .await
            .expect("origin")
            .contains("User-Agent: curl")
    );
}

#[test]
fn rules_and_the_upstream_are_managed_by_people_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "rules", &Actor::Cli).expect("init");
    let mcp = Actor::Mcp(None);
    let r = rule(
        "x",
        RuleTarget::Request,
        RewriteAction::RemoveHeader { name: "X".into() },
    );
    assert!(matches!(
        app.add_rewrite_rule(&mcp, r.clone()),
        Err(AppError::NotPermitted(_))
    ));
    let added = app.add_rewrite_rule(&Actor::Cli, r).expect("add");
    assert_ne!(added.id, uuid::Uuid::nil(), "a new id is assigned");
    assert_eq!(app.audit_log(1, 0).expect("audit")[0].action, "rewrite.add");

    app.set_upstream_proxy(&Actor::Cli, Some("socks5://me:s3cret@127.0.0.1:9050"))
        .expect("set");
    let entry = app.audit_log(1, 0).expect("audit").remove(0);
    let detail = entry.detail.expect("detail");
    assert!(detail.contains("socks5://me@127.0.0.1:9050") && !detail.contains("s3cret"));
    assert_eq!(
        app.client_options()
            .expect("options")
            .upstream
            .map(|u| u.port),
        Some(9050)
    );
    assert!(
        app.set_upstream_proxy(&Actor::Cli, Some("ftp://x"))
            .is_err()
    );
    assert!(app.set_upstream_proxy(&mcp, None).is_err());
    app.set_upstream_proxy(&Actor::Cli, None).expect("clear");
    assert!(app.upstream_proxy().expect("read").is_none());
}
