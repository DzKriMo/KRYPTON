//! The sequencer collects a token from many responses and judges it: a
//! session id that counts up is poor.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use krypton_application::{Krypton, default_client_options};
use krypton_domain::{Actor, ExchangeId, ExtractFrom, JobLimits, SequencerSpec};
use krypton_proxy::{CapturedExchange, CapturedMessage};
use krypton_scope::{HostMatcher, ScopeRule};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn serve(next: Arc<AtomicU64>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let next = Arc::clone(&next);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let mut received = Vec::new();
                while !received.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                }
                let id = next.fetch_add(1, Ordering::SeqCst);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: sid={id}; HttpOnly\r\nContent-Length: 2\r\n\r\nok"
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn a_counting_session_id_is_poor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "seq", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve(Arc::new(AtomicU64::new(100_000))).await;
    let request = format!("GET /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").into_bytes();
    let id = uuid::Uuid::new_v4();
    app.capture_sink().record(CapturedExchange {
        id,
        started_at: OffsetDateTime::now_utc(),
        duration: Duration::from_millis(1),
        method: "GET".into(),
        target: format!("http://127.0.0.1:{port}/login"),
        host: "127.0.0.1".into(),
        port,
        protocol: "HTTP/1.1".into(),
        request: CapturedMessage {
            total_len: request.len() as u64,
            bytes: request,
            truncated: false,
        },
        original_request: None,
        original_response: None,
        rewrites: Vec::new(),
        response: None,
        status: Some(200),
        error: None,
        tunnel: false,
    });
    let spec = SequencerSpec {
        exchange: ExchangeId::from_uuid(id),
        from: ExtractFrom::Cookie { name: "sid".into() },
        count: 60,
        role: None,
    };
    let limits = JobLimits {
        requests_per_second: 50.0,
        concurrency: 4,
        max_requests: 1000,
    };
    let options = default_client_options().expect("options");
    assert!(
        app.start_sequencer(&Actor::Mcp(None), "", &spec, limits, options.clone())
            .is_err()
    );
    let job = app
        .start_sequencer(&Actor::Cli, "", &spec, limits, options)
        .expect("start")
        .run()
        .await
        .expect("run");
    let report = app.sequencer_report(job.id).expect("report");
    assert_eq!(report.samples, 60);
    assert_eq!(report.distinct, 60);
    assert_eq!(report.alphabet, "decimal");
    assert_eq!(report.verdict, "poor", "{report:?}");
}
