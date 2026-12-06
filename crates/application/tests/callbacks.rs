//! Blind checks confirm through the callback server: a blind SSRF and a
//! blind command injection are found, and their safe twins are not.

use std::sync::Arc;
use std::time::Duration;

use krypton_application::{ClientOptions, Krypton, SendRequest, default_client_options};
use krypton_domain::{
    Actor, CallbackConfig, Confidence, FindingQuery, JobLimits, JobStatus, ScanSpec,
};
use krypton_scope::{HostMatcher, ScopeRule};
use regex::Regex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const TOKEN: &str = "a-test-token-0123456789";

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

/// What the vulnerable application does with a URL: fetch it, if it is
/// on this machine, and ignore the answer.
async fn fetch(address: &str) {
    let Ok(url) = url::Url::parse(address) else {
        return;
    };
    if url.host_str() != Some("127.0.0.1") {
        return;
    }
    let port = url.port().unwrap_or(80);
    let attempt = async {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
        let request = format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", url.path());
        stream.write_all(request.as_bytes()).await.ok()?;
        let mut sink = Vec::new();
        stream.read_to_end(&mut sink).await.ok()
    };
    let _ = timeout(Duration::from_secs(3), attempt).await;
}

async fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let curl = Regex::new(r"curl -s (http://[0-9.:]+/kr[0-9a-f]+)").expect("pattern");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let curl = curl.clone();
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
                let value = url
                    .query_pairs()
                    .next()
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_default();
                match url.path() {
                    "/fetch" => fetch(&value).await,
                    "/run" => {
                        if let Some(c) = curl.captures(&value) {
                            fetch(&c[1]).await;
                        }
                    }
                    _ => {}
                }
                let reply =
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

async fn callback_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(krypton_oast::serve_http(
        listener,
        Arc::new(krypton_oast::Log::new()),
        TOKEN.into(),
    ));
    port
}

#[tokio::test]
async fn blind_flaws_are_confirmed_by_callbacks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "blind", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve().await;
    let oast = callback_server().await;

    let spec = |exchanges| ScanSpec {
        exchanges,
        checks: vec!["ssrf".into(), "command-injection-blind".into()],
        include_unsafe: false,
        role: None,
    };
    let Err(err) = app.start_scan(
        &Actor::Cli,
        "",
        &spec(Vec::new()),
        JobLimits::default(),
        options(),
    ) else {
        panic!("a blind check needs a callback server");
    };
    assert!(err.to_string().contains("callback server"), "{err}");

    app.set_callback_config(
        &Actor::Cli,
        Some(CallbackConfig {
            server: format!("http://127.0.0.1:{oast}"),
            token: TOKEN.into(),
            domain: None,
            probe_url: None,
            wait_seconds: 1,
        }),
    )
    .expect("config");

    let mut exchanges = Vec::new();
    for (path, query) in [
        ("/fetch", "url=http://127.0.0.1:1/logo.png"),
        ("/run", "host=example.org"),
    ] {
        for prefix in ["", "/safe"] {
            let record = app
                .send_request(
                    &Actor::Cli,
                    SendRequest::new(
                        format!("http://127.0.0.1:{port}"),
                        format!("GET {prefix}{path}?{query} HTTP/1.1\r\nHost: app\r\n\r\n")
                            .into_bytes(),
                    ),
                    &options(),
                )
                .await
                .expect("send");
            exchanges.push(record.id);
        }
    }

    let limits = JobLimits {
        requests_per_second: 50.0,
        concurrency: 4,
        max_requests: 1000,
    };
    let finished = app
        .start_scan(&Actor::Cli, "", &spec(exchanges), limits, options())
        .expect("start")
        .run()
        .await
        .expect("run");
    assert_eq!(finished.status, JobStatus::Finished);

    let found: Vec<_> = app
        .findings(&FindingQuery::default())
        .expect("findings")
        .into_iter()
        .filter(|f| Krypton::blind_checks().contains(&f.check.as_str()))
        .collect();
    let mut seen: Vec<String> = found
        .iter()
        .map(|f| format!("{} {}", f.check, f.location))
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        ["command-injection-blind GET /run", "ssrf GET /fetch"],
        "only the vulnerable endpoints"
    );
    let ssrf = found.iter().find(|f| f.check == "ssrf").expect("ssrf");
    assert_eq!(ssrf.confidence, Confidence::Certain);
    assert!(
        ssrf.evidence
            .iter()
            .any(|e| e.part == "callback" && e.snippet.starts_with("HTTP request")),
        "{:?}",
        ssrf.evidence
    );
    assert!(
        ssrf.evidence
            .iter()
            .any(|e| e.part == "request" && e.exchange.is_some())
    );

    // Polling again finds nothing new.
    let again = app
        .poll_callbacks(&Actor::Cli, &options())
        .await
        .expect("poll");
    assert_eq!(again.interactions, 0);
}
