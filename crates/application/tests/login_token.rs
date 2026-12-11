//! A role whose login form carries a CSRF token: a first request fetches
//! the login page, and the login sends its token with its session cookie.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use krypton_application::{Krypton, SendRequest, default_client_options};
use krypton_domain::{Actor, ExtractFrom, Extraction, LoginMacro, Relogin, RoleDefinition};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// `GET /login` hands out a pre-session cookie and a token tied to it;
/// `POST /login` accepts only that pair and starts a session; `/me`
/// answers only in that session.
async fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let issued: Arc<Mutex<u32>> = Arc::default();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let issued = Arc::clone(&issued);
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
                let n = *issued.lock().expect("lock");
                let reply = if text.starts_with("GET /login") {
                    let n = {
                        let mut issued = issued.lock().expect("lock");
                        *issued += 1;
                        *issued
                    };
                    let body = format!("<input type=hidden name=token value='T{n}'>");
                    format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: pre=P{n}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                } else if text.starts_with("POST /login") {
                    if text.contains(&format!("pre=P{n}"))
                        && text.ends_with(&format!("user=bob&token=T{n}"))
                    {
                        "HTTP/1.1 302 Found\r\nSet-Cookie: sid=OK\r\nLocation: /me\r\nContent-Length: 0\r\n\r\n"
                            .to_string()
                    } else {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                } else if text.contains("sid=OK") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbob".to_string()
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_string()
                };
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn a_login_fetches_its_token_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "token", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve().await;
    app.save_role(
        &Actor::Cli,
        RoleDefinition {
            name: "bob".into(),
            headers: Vec::new(),
            login: Some(LoginMacro {
                target: format!("http://127.0.0.1:{port}"),
                request: "POST /login HTTP/1.1\nHost: app\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 0\n\nuser=bob&token={{token}}".into(),
                raw: false,
                prepare: Some("GET /login HTTP/1.1\nHost: app\n\n".into()),
            }),
            extract: vec![Extraction {
                name: "token".into(),
                from: ExtractFrom::Body {
                    pattern: "name=token value='([^']+)'".into(),
                },
            }],
            relogin: Relogin::default(),
        },
    )
    .expect("role");

    let mut options = default_client_options().expect("options");
    options.idle_timeout = Duration::from_secs(5);
    let request = SendRequest {
        role: Some("bob".into()),
        ..SendRequest::new(
            format!("http://127.0.0.1:{port}"),
            b"GET /me HTTP/1.1\r\nHost: app\r\n\r\n".to_vec(),
        )
    };
    let record = app
        .send_request(&Actor::Cli, request, &options)
        .await
        .expect("send");
    assert_eq!(record.status_code, Some(200), "logged in with the token");
    let role = app.reveal_role(&Actor::Cli, "bob").expect("role");
    assert_eq!(
        role.state.cookies.get("sid").map(String::as_str),
        Some("OK")
    );
}
