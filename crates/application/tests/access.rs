use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use krypton_application::{ClientOptions, Krypton, SendRequest, default_client_options};
use krypton_domain::{
    AccessSpec, AccessVerdict, Actor, JobLimits, JobStatus, LoginMacro, Relogin, RoleDefinition,
    Source,
};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn project() -> (tempfile::TempDir, Krypton) {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "access", &Actor::Cli).expect("init");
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

/// Users log in with `POST /login` and a body of `user=NAME`. Any
/// logged-in user can read `/orders/1`, which belongs to alice: the bug
/// to find. `/admin` is for admin only.
async fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let sessions: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let sessions = Arc::clone(&sessions);
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buf = [0u8; 2048];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                    let text = String::from_utf8_lossy(&received);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length: usize = text
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if received.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&received).into_owned();
                let user = text
                    .split("sid=")
                    .nth(1)
                    .and_then(|rest| rest.split([';', '\r']).next())
                    .and_then(|sid| sessions.lock().expect("lock").get(sid).cloned());
                let (status, extra, body) = if text.starts_with("POST /login") {
                    let name = text.rsplit("user=").next().unwrap_or_default().to_string();
                    let sid = format!("{name}-sid");
                    sessions.lock().expect("lock").insert(sid.clone(), name);
                    (
                        "200 OK",
                        format!("Set-Cookie: sid={sid}\r\n"),
                        "welcome".to_string(),
                    )
                } else if user.is_none() {
                    ("401 Unauthorized", String::new(), String::new())
                } else if text.starts_with("GET /orders/1 ") {
                    (
                        "200 OK",
                        String::new(),
                        "order 1 for alice: 2 lamps".to_string(),
                    )
                } else if text.starts_with("GET /admin ") {
                    if user.as_deref() == Some("admin") {
                        ("200 OK", String::new(), "admin panel".to_string())
                    } else {
                        ("403 Forbidden", String::new(), String::new())
                    }
                } else {
                    ("404 Not Found", String::new(), String::new())
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

fn user(name: &str, port: u16) -> RoleDefinition {
    RoleDefinition {
        name: name.into(),
        headers: Vec::new(),
        login: Some(LoginMacro {
            target: format!("http://127.0.0.1:{port}"),
            request: format!("POST /login HTTP/1.1\nHost: app\nContent-Length: 0\n\nuser={name}"),
            raw: false,
            prepare: None,
        }),
        extract: Vec::new(),
        relogin: Relogin::default(),
    }
}

async fn as_admin(app: &Krypton, port: u16, path: &str) -> krypton_domain::ExchangeId {
    let request = SendRequest {
        role: Some("admin".into()),
        ..SendRequest::new(
            format!("http://127.0.0.1:{port}"),
            format!("GET {path} HTTP/1.1\r\nHost: app\r\n\r\n").into_bytes(),
        )
    };
    let record = app
        .send_request(&Actor::Cli, request, &options())
        .await
        .expect("send");
    assert_eq!(record.status_code, Some(200));
    record.id
}

#[tokio::test]
async fn requests_sent_as_other_roles_are_compared_with_the_original() {
    let (_dir, app) = project();
    let port = serve().await;
    for name in ["admin", "bob"] {
        app.save_role(&Actor::Cli, user(name, port)).expect("role");
    }
    let order = as_admin(&app, port, "/orders/1").await;
    let admin = as_admin(&app, port, "/admin").await;

    let spec = AccessSpec {
        exchanges: vec![order, admin],
        roles: vec!["bob".into()],
        anonymous: true,
        include_unsafe: false,
    };
    let limits = JobLimits {
        requests_per_second: 50.0,
        concurrency: 2,
        max_requests: 100,
    };
    let finished = app
        .start_access_test(&Actor::Cli, "", &spec, limits, options())
        .expect("start")
        .run()
        .await
        .expect("run");
    assert_eq!(finished.status, JobStatus::Finished);
    assert_eq!(finished.done, 4);

    let rows = app.access_matrix(finished.id).expect("matrix");
    let cell = |exchange, role: &str| {
        rows.iter()
            .find(|r| r.exchange == exchange)
            .and_then(|r| r.cells.iter().find(|c| c.role == role))
            .map(|c| c.verdict)
            .expect("cell")
    };
    // Bob reads alice's order: the finding.
    assert_eq!(cell(order, "bob"), AccessVerdict::Same);
    assert_eq!(cell(order, "anonymous"), AccessVerdict::Denied);
    assert_eq!(cell(admin, "bob"), AccessVerdict::Denied);
    assert_eq!(cell(admin, "anonymous"), AccessVerdict::Denied);

    // The anonymous send really carried no credentials.
    let anonymous = rows
        .iter()
        .flat_map(|r| &r.cells)
        .find(|c| c.role == "anonymous")
        .and_then(|c| c.exchange)
        .expect("exchange");
    let record = app.exchange(anonymous).expect("record");
    assert_eq!(record.source, Source::Access);
    let sent = app
        .message(
            &Actor::Cli,
            anonymous,
            krypton_application::MessagePart::Request,
            krypton_application::Redaction::Reveal,
        )
        .expect("message")
        .expect("stored");
    assert!(
        !String::from_utf8_lossy(&sent.bytes)
            .to_ascii_lowercase()
            .contains("cookie")
    );
}

#[tokio::test]
async fn unsafe_methods_are_skipped_unless_asked_for() {
    let (_dir, app) = project();
    let port = serve().await;
    app.save_role(&Actor::Cli, user("bob", port)).expect("role");
    let login = app
        .send_request(
            &Actor::Cli,
            SendRequest::new(
                format!("http://127.0.0.1:{port}"),
                b"POST /login HTTP/1.1\r\nHost: app\r\nContent-Length: 9\r\n\r\nuser=carl".to_vec(),
            ),
            &options(),
        )
        .await
        .expect("send");
    let spec = AccessSpec {
        exchanges: vec![login.id],
        roles: vec!["bob".into()],
        anonymous: false,
        include_unsafe: false,
    };
    assert!(
        app.start_access_test(&Actor::Cli, "", &spec, JobLimits::default(), options())
            .is_err()
    );
    let unsafe_too = AccessSpec {
        include_unsafe: true,
        ..spec
    };
    assert!(
        app.start_access_test(
            &Actor::Cli,
            "",
            &unsafe_too,
            JobLimits::default(),
            options()
        )
        .is_ok()
    );
}
