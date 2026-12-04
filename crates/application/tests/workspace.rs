//! Repeater tabs, collections, variables and response diff, through the
//! application services.

use std::time::Duration;

use krypton_application::{
    AppError, ClientOptions, CompareOptions, DiffKind, DiffSide, Krypton, MessagePart, NewTab,
    Redaction, SendRequest, default_client_options,
};
use krypton_domain::Actor;
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn project() -> (tempfile::TempDir, Krypton) {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "workspace", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("scope");
    (dir, app)
}

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

/// An origin whose nth response says `visit n`, and which reports each
/// request head it received.
async fn origin() -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut visit = 0;
        while let Ok((mut sock, _)) = listener.accept().await {
            visit += 1;
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            while !received.ends_with(b"\r\n\r\n") {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&received).into_owned());
            let body = format!("visit {visit}\n");
            let reply = format!(
                "HTTP/1.1 200 OK\r\nX-Visit: {visit}\r\nSet-Cookie: s={visit}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    (port, rx)
}

#[test]
fn tabs_and_collections_persist_across_opens() {
    let (dir, app) = project();
    let login = app
        .new_repeater_tab(NewTab {
            target: "http://127.0.0.1:1".into(),
            request: "POST /login HTTP/1.1\nHost: a\n\n".into(),
            ..Default::default()
        })
        .expect("tab");
    assert_eq!(login.name, "POST /login");
    let scratch = app
        .new_repeater_tab(NewTab {
            name: Some("scratch".into()),
            ..Default::default()
        })
        .expect("tab");

    let auth = app.create_repeater_collection("Auth").expect("collection");
    let mut saved = login.clone();
    saved.collection = Some(auth.id);
    saved.request = "POST /login HTTP/1.1\nHost: {{host}}\n\n".into();
    app.save_repeater_tab(saved).expect("save");

    // Closing keeps a saved tab and deletes an unsaved one.
    app.close_repeater_tab(login.id).expect("close");
    app.close_repeater_tab(scratch.id).expect("close");

    drop(app);
    let app = Krypton::open(dir.path()).expect("reopen");
    let workspace = app.repeater_workspace().expect("workspace");
    assert_eq!(workspace.collections.len(), 1);
    assert_eq!(workspace.tabs.len(), 1);
    let kept = &workspace.tabs[0];
    assert!(!kept.open);
    assert_eq!(kept.request, "POST /login HTTP/1.1\nHost: {{host}}\n\n");

    let reopened = app.open_repeater_tab(kept.id).expect("open");
    assert!(reopened.open);

    let mut bad = reopened.clone();
    bad.collection = Some(uuid::Uuid::new_v4());
    assert!(matches!(
        app.save_repeater_tab(bad),
        Err(AppError::NotFound(_))
    ));
    let mut blank = reopened;
    blank.name = "  ".into();
    assert!(matches!(
        app.save_repeater_tab(blank),
        Err(AppError::Invalid(_))
    ));

    app.delete_repeater_collection(auth.id).expect("delete");
    let workspace = app.repeater_workspace().expect("workspace");
    assert!(workspace.collections.is_empty());
    assert_eq!(workspace.tabs[0].collection, None, "the open tab stays");
}

#[tokio::test]
async fn sends_use_variables_join_tab_history_and_can_be_compared() {
    let (_dir, app) = project();
    let (port, mut seen) = origin().await;
    app.set_variable(&Actor::Desktop, "token", "s3cret")
        .expect("set");
    app.set_variable(&Actor::Desktop, "port", &port.to_string())
        .expect("set");
    let tab = app
        .new_repeater_tab(NewTab {
            name: Some("me".into()),
            ..Default::default()
        })
        .expect("tab");

    let send = || SendRequest {
        tab: Some(tab.id),
        use_variables: true,
        ..SendRequest::new(
            "http://127.0.0.1:{{port}}",
            b"GET /me?q={{7*7}} HTTP/1.1\r\nAuthorization: Bearer {{token}}\r\n\r\n".to_vec(),
        )
    };
    let first = app
        .send_request(&Actor::Desktop, send(), &options())
        .await
        .expect("send");
    let head = seen.recv().await.expect("request");
    assert!(head.starts_with("GET /me?q={{7*7}} HTTP/1.1"), "{head}");
    assert!(head.contains("Authorization: Bearer s3cret"), "{head}");
    let audit = app.audit_log(1, 0).expect("audit").remove(0);
    let detail = audit.detail.expect("detail");
    assert!(detail.contains("variables port, token"), "{detail}");
    assert!(!detail.contains("s3cret"));

    let second = app
        .send_request(&Actor::Desktop, send(), &options())
        .await
        .expect("send");
    let history: Vec<_> = app
        .repeater_history(tab.id)
        .expect("history")
        .into_iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(history, [second.id, first.id]);

    let side = |exchange| DiffSide {
        exchange,
        part: MessagePart::Response,
    };
    let comparison = app
        .compare(
            &Actor::Desktop,
            side(first.id),
            side(second.id),
            Redaction::Redact,
            &CompareOptions::default(),
        )
        .expect("compare");
    assert!(!comparison.identical);
    // Set-Cookie differs too, but both sides are redacted, so it matches.
    assert_eq!(comparison.changed, 2);
    assert_eq!(comparison.redacted_headers, 2);
    let changed: Vec<_> = comparison
        .rows
        .iter()
        .filter(|r| r.kind == DiffKind::Changed)
        .map(|r| r.right.as_ref().map(|l| l.text.clone()).unwrap_or_default())
        .collect();
    assert_eq!(changed, ["X-Visit: 2", "visit 2"]);
}

#[tokio::test]
async fn mcp_clients_cannot_use_variables() {
    let (_dir, app) = project();
    let mcp = Actor::Mcp(None);
    assert!(matches!(
        app.variables(&mcp),
        Err(AppError::NotPermitted(_))
    ));
    assert!(matches!(
        app.set_variable(&mcp, "token", "x"),
        Err(AppError::NotPermitted(_))
    ));
    let request = SendRequest {
        use_variables: true,
        ..SendRequest::new("http://127.0.0.1:1", b"GET / HTTP/1.1\r\n\r\n".to_vec())
    };
    assert!(matches!(
        app.send_request(&mcp, request, &options()).await,
        Err(AppError::NotPermitted(_))
    ));
    assert!(matches!(
        app.set_variable(&Actor::Cli, "7*7", "x"),
        Err(AppError::Invalid(_))
    ));
    let entry = {
        app.set_variable(&Actor::Cli, "token", "hidden")
            .expect("set");
        app.audit_log(1, 0).expect("audit").remove(0)
    };
    assert_eq!(
        (entry.action.as_str(), entry.target.as_deref(), entry.detail),
        ("variables.set", Some("token"), None)
    );
}
