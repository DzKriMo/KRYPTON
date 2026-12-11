//! A race sends copies of a request so they reach the server together. A
//! code meant to be redeemed once, checked and then marked used with a
//! gap between, is redeemed by more than one copy.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use krypton_application::{Krypton, RaceSpec, default_client_options};
use krypton_domain::Actor;
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn serve(used: Arc<AtomicBool>, redeemed: Arc<AtomicU32>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (used, redeemed) = (Arc::clone(&used), Arc::clone(&redeemed));
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buf = [0u8; 1024];
                // The whole request, body included: the last byte comes
                // when the race releases it.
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
                // Check, then do the work, then mark the code used.
                let free = !used.load(Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(150)).await;
                used.store(true, Ordering::SeqCst);
                let reply = if free {
                    redeemed.fetch_add(1, Ordering::SeqCst);
                    "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nredeemed"
                } else {
                    "HTTP/1.1 409 Conflict\r\nContent-Length: 4\r\n\r\nused"
                };
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn copies_sent_together_overtake_a_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "race", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let (used, redeemed) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU32::new(0)),
    );
    let port = serve(Arc::clone(&used), Arc::clone(&redeemed)).await;
    let spec = RaceSpec {
        target: format!("http://127.0.0.1:{port}"),
        request: b"POST /redeem HTTP/1.1\r\nHost: shop\r\nContent-Length: 9\r\n\r\ncode=GIFT"
            .to_vec(),
        count: 10,
        role: None,
        parent: None,
        http2: false,
    };
    let options = default_client_options().expect("options");
    assert!(app.race(&Actor::Mcp(None), &spec, &options).await.is_err());

    let report = app.race(&Actor::Cli, &spec, &options).await.expect("race");
    assert_eq!(report.exchanges.len(), 10);
    assert!(
        redeemed.load(Ordering::SeqCst) > 1,
        "more than one copy got through: {:?}",
        report.groups
    );
    assert_eq!(report.groups[0].status, Some(200), "{:?}", report.groups);
    assert!(report.spread_ms < 100, "{}", report.spread_ms);

    // Sent one after another, only the first gets through.
    used.store(false, Ordering::SeqCst);
    redeemed.store(0, Ordering::SeqCst);
    for _ in 0..3 {
        let one = RaceSpec {
            count: 2,
            ..spec.clone()
        };
        let _ = app.race(&Actor::Cli, &one, &options).await.expect("race");
    }
    assert!(redeemed.load(Ordering::SeqCst) <= 2);
}
