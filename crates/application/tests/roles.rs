use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use krypton_application::{
    AppError, ClientOptions, Krypton, ResultQuery, SendRequest, default_client_options,
};
use krypton_domain::{
    Actor, AttackType, ExtractFrom, Extraction, IntruderSpec, JobLimits, LoginMacro, PayloadSet,
    PayloadSource, Relogin, RoleDefinition,
};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn project() -> (tempfile::TempDir, Krypton) {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "roles", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("add rule");
    app.set_variable(&Actor::Cli, "password", "hunter2")
        .expect("variable");
    (dir, app)
}

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

/// An application with one user. `POST /login` with the right password
/// starts a new session; `/me` answers 401 without the current one.
#[derive(Clone, Default)]
struct App {
    logins: Arc<AtomicU32>,
    session: Arc<Mutex<String>>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl App {
    fn expire(&self) {
        *self.session.lock().expect("lock") = String::new();
    }
}

async fn serve() -> (u16, App) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let app = App::default();
    let state = app.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let state = state.clone();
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
                state.seen.lock().expect("lock").push(text.clone());
                let reply = if text.starts_with("POST /login") {
                    if text.ends_with("user=alice&pass=hunter2") {
                        let n = state.logins.fetch_add(1, Ordering::SeqCst) + 1;
                        let sid = format!("S{n}");
                        *state.session.lock().expect("lock") = sid.clone();
                        let body = format!("<input name=\"csrf\" value=\"C{n}\">");
                        format!(
                            "HTTP/1.1 200 OK\r\nSet-Cookie: sid={sid}; HttpOnly\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                } else {
                    let session = state.session.lock().expect("lock").clone();
                    if !session.is_empty() && text.contains(&format!("sid={session}")) {
                        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalice".to_string()
                    } else {
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                };
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    (port, app)
}

fn alice(port: u16) -> RoleDefinition {
    RoleDefinition {
        name: "alice".into(),
        headers: vec!["X-Csrf: {{csrf}}".into()],
        login: Some(LoginMacro {
            target: format!("http://127.0.0.1:{port}"),
            request: "POST /login HTTP/1.1\nHost: app\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 0\n\nuser=alice&pass={{password}}".into(),
            raw: false,
            prepare: None,
        }),
        extract: vec![Extraction {
            name: "csrf".into(),
            from: ExtractFrom::Body {
                pattern: r#"name="csrf" value="([^"]+)""#.into(),
            },
        }],
        relogin: Relogin::default(),
    }
}

fn me(port: u16) -> SendRequest {
    SendRequest {
        role: Some("alice".into()),
        ..SendRequest::new(
            format!("http://127.0.0.1:{port}"),
            b"GET /me HTTP/1.1\r\nHost: app\r\n\r\n".to_vec(),
        )
    }
}

#[tokio::test]
async fn a_role_logs_in_sends_its_session_and_logs_in_again() {
    let (_dir, app) = project();
    let (port, server) = serve().await;
    app.save_role(&Actor::Cli, alice(port)).expect("save");

    let record = app
        .send_request(&Actor::Cli, me(port), &options())
        .await
        .expect("send");
    assert_eq!(record.status_code, Some(200));
    assert_eq!(server.logins.load(Ordering::SeqCst), 1);
    let last = server
        .seen
        .lock()
        .expect("lock")
        .last()
        .cloned()
        .expect("seen");
    assert!(last.contains("Cookie: sid=S1"), "{last}");
    assert!(last.contains("X-Csrf: C1"), "{last}");

    // The session ends on the server; the next send logs in again once.
    server.expire();
    let record = app
        .send_request(&Actor::Cli, me(port), &options())
        .await
        .expect("send");
    assert_eq!(record.status_code, Some(200));
    assert_eq!(server.logins.load(Ordering::SeqCst), 2);
    let role = app.role(&Actor::Cli, "alice").expect("role");
    assert_eq!(role.state.generation, 2);
    assert_eq!(
        role.state.cookies.get("sid").map(String::as_str),
        Some("S2")
    );

    // The password came from a variable and never reaches the audit log.
    let log = app.audit_log(50, 0).expect("audit");
    assert_eq!(log.iter().filter(|e| e.action == "role.login").count(), 2);
    assert!(
        log.iter()
            .all(|e| !e.detail.as_deref().unwrap_or("").contains("hunter2"))
    );
}

#[tokio::test]
async fn parallel_sends_as_a_role_log_in_once() {
    let (_dir, app) = project();
    let (port, server) = serve().await;
    app.save_role(&Actor::Cli, alice(port)).expect("save");
    app.login_role(&Actor::Cli, "alice", &options())
        .await
        .expect("login");
    server.expire();

    let spec = IntruderSpec {
        target: format!("http://127.0.0.1:{port}"),
        template: "GET /me?n=§0§ HTTP/1.1\nHost: app\n\n".into(),
        attack: AttackType::Sniper,
        payload_sets: vec![PayloadSet {
            source: PayloadSource::Numbers {
                from: 1,
                to: 8,
                step: 1,
                width: 0,
            },
            processors: Vec::new(),
        }],
        grep_match: Vec::new(),
        grep_extract: Vec::new(),
        raw: false,
        role: Some("alice".into()),
    };
    let limits = JobLimits {
        requests_per_second: 50.0,
        concurrency: 4,
        max_requests: 100,
    };
    let finished = app
        .start_intruder(&Actor::Cli, "", &spec, limits, options())
        .expect("start")
        .run()
        .await
        .expect("run");
    let results = app
        .job_results(finished.id, &ResultQuery::default())
        .expect("results");
    assert!(results.iter().all(|r| r.status == Some(200)), "{results:?}");
    // One login before the job, one after the session expired.
    assert_eq!(server.logins.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn mcp_clients_cannot_use_roles() {
    let (_dir, app) = project();
    let (port, _server) = serve().await;
    app.save_role(&Actor::Cli, alice(port)).expect("save");
    let mcp = Actor::Mcp(None);
    assert!(matches!(app.roles(&mcp), Err(AppError::NotPermitted(_))));
    let err = app
        .send_request(&mcp, me(port), &options())
        .await
        .expect_err("refused");
    assert!(matches!(err, AppError::NotPermitted(_)));
}
