//! Measures how fast an HTTP proxy passes plain requests.
//!
//! `krypton-perf origin <port>` serves a fixed 1 KiB page on 127.0.0.1.
//! `krypton-perf load <proxy|direct> <origin port> <requests> <workers>`
//! sends GET requests through the proxy (or straight to the origin),
//! each worker on one kept-alive connection, and prints throughput and
//! latency. Memory is read from outside, from the proxy's process.

use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const BODY: &[u8] = &[b'k'; 1024];

async fn origin(port: u16) {
    let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("bind");
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            let mut reader = BufReader::new(sock);
            loop {
                // Read one request head; these requests have no body.
                let mut line = String::new();
                let mut seen_any = false;
                loop {
                    line.clear();
                    match reader.read_line(&mut line).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    if line == "\r\n" || line == "\n" {
                        if seen_any {
                            break;
                        }
                        continue;
                    }
                    seen_any = true;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                    BODY.len()
                );
                let sock = reader.get_mut();
                if sock.write_all(head.as_bytes()).await.is_err()
                    || sock.write_all(BODY).await.is_err()
                {
                    return;
                }
            }
        });
    }
}

/// Reads one response with a Content-Length body.
async fn read_response(reader: &mut BufReader<TcpStream>) -> Option<u16> {
    let mut line = String::new();
    reader.read_line(&mut line).await.ok()?;
    let status = line.split_whitespace().nth(1)?.parse().ok()?;
    let mut length = 0usize;
    loop {
        line.clear();
        if reader.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        if line == "\r\n" {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = v.trim().parse().ok()?;
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).await.ok()?;
    Some(status)
}

async fn worker(
    via: Option<String>,
    origin: u16,
    jobs: std::sync::Arc<std::sync::atomic::AtomicU64>,
    total: u64,
) -> (Vec<Duration>, u64) {
    let address = via.clone().unwrap_or_else(|| format!("127.0.0.1:{origin}"));
    let mut times = Vec::new();
    let mut errors = 0;
    let mut conn: Option<BufReader<TcpStream>> = None;
    loop {
        let n = jobs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if n >= total {
            return (times, errors);
        }
        let target = if via.is_some() {
            format!("http://127.0.0.1:{origin}/item?n={n}")
        } else {
            format!("/item?n={n}")
        };
        let request =
            format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\nAccept: */*\r\n\r\n");
        let started = Instant::now();
        let mut ok = false;
        for _ in 0..2 {
            if conn.is_none() {
                conn = TcpStream::connect(&address).await.ok().map(BufReader::new);
            }
            let Some(reader) = conn.as_mut() else {
                break;
            };
            if reader.get_mut().write_all(request.as_bytes()).await.is_ok()
                && read_response(reader).await == Some(200)
            {
                ok = true;
                break;
            }
            // The connection was closed: open another and try once more.
            conn = None;
        }
        if ok {
            times.push(started.elapsed());
        } else {
            errors += 1;
        }
    }
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i].as_secs_f64() * 1000.0
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("origin") => origin(args[2].parse().expect("port")).await,
        // Times each part of recording one exchange, in a new project.
        Some("record-parts") => {
            let dir = std::path::PathBuf::from(&args[2]);
            let n: u32 = args[3].parse().expect("count");
            let store = krypton_storage::Store::create(&dir.join("parts"), "parts").expect("store");
            let body = vec![b'k'; 1024];
            let t = Instant::now();
            for _ in 0..n {
                store.put_blob(&body).expect("blob");
            }
            println!(
                "put_blob: {:.3} ms each",
                t.elapsed().as_secs_f64() * 1000.0 / f64::from(n)
            );
            let t = Instant::now();
            for _ in 0..n {
                store.scope_policy().expect("scope");
            }
            println!(
                "scope_policy: {:.3} ms each",
                t.elapsed().as_secs_f64() * 1000.0 / f64::from(n)
            );
            let app = krypton_application::Krypton::init(
                &dir.join("full"),
                "full",
                &krypton_domain::Actor::Cli,
            )
            .expect("init");
            if args.get(4).map(String::as_str) == Some("in-scope") {
                app.add_scope_rule(
                    &krypton_domain::Actor::Cli,
                    krypton_scope::ScopeRule::include(
                        krypton_scope::HostMatcher::network("127.0.0.1").expect("ip"),
                    ),
                )
                .expect("rule");
            }
            let sink = app.capture_sink();
            let request =
                b"GET http://127.0.0.1:19001/item?n=1 HTTP/1.1\r\nHost: 127.0.0.1:19001\r\n\r\n"
                    .to_vec();
            let mut response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .into_bytes();
            response.extend_from_slice(&body);
            let t = Instant::now();
            for i in 0..n {
                sink.record(krypton_proxy::CapturedExchange {
                    id: uuid::Uuid::new_v4(),
                    started_at: time::OffsetDateTime::now_utc(),
                    duration: Duration::from_millis(1),
                    method: "GET".into(),
                    target: format!("http://127.0.0.1:19001/item?n={i}"),
                    host: "127.0.0.1".into(),
                    port: 19001,
                    protocol: "HTTP/1.1".into(),
                    request: krypton_proxy::CapturedMessage {
                        total_len: request.len() as u64,
                        bytes: request.clone(),
                        truncated: false,
                    },
                    original_request: None,
                    original_response: None,
                    rewrites: Vec::new(),
                    response: Some(krypton_proxy::CapturedMessage {
                        total_len: response.len() as u64,
                        bytes: response.clone(),
                        truncated: false,
                    }),
                    status: Some(200),
                    error: None,
                    tunnel: false,
                });
            }
            println!(
                "whole record: {:.3} ms each",
                t.elapsed().as_secs_f64() * 1000.0 / f64::from(n)
            );
        }
        // KRYPTON's proxy with a sink that keeps nothing: the cost of
        // proxying alone, without recording.
        Some("proxy-null") => {
            struct Null;
            impl krypton_proxy::CaptureSink for Null {
                fn record(&self, _: krypton_proxy::CapturedExchange) {}
            }
            let proxy = krypton_proxy::Proxy::bind(
                krypton_proxy::ProxyConfig {
                    listen: format!("127.0.0.1:{}", args[2]).parse().expect("address"),
                    ..krypton_proxy::ProxyConfig::default()
                },
                std::sync::Arc::new(Null),
            )
            .await
            .expect("bind");
            proxy.run(std::future::pending::<()>()).await;
        }
        Some("load") => {
            let via = (args[2] != "direct").then(|| args[2].clone());
            let origin: u16 = args[3].parse().expect("origin port");
            let total: u64 = args[4].parse().expect("requests");
            let workers: usize = args[5].parse().expect("workers");
            let jobs = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let started = Instant::now();
            let handles: Vec<_> = (0..workers)
                .map(|_| tokio::spawn(worker(via.clone(), origin, jobs.clone(), total)))
                .collect();
            let mut times = Vec::new();
            let mut errors = 0;
            for h in handles {
                let (t, e) = h.await.expect("worker");
                times.extend(t);
                errors += e;
            }
            let elapsed = started.elapsed().as_secs_f64();
            times.sort_unstable();
            println!(
                "{} ok, {errors} failed in {elapsed:.2} s: {:.0} requests/s, p50 {:.2} ms, p95 {:.2} ms, p99 {:.2} ms",
                times.len(),
                times.len() as f64 / elapsed,
                percentile(&times, 0.50),
                percentile(&times, 0.95),
                percentile(&times, 0.99),
            );
        }
        _ => eprintln!(
            "usage: krypton-perf origin <port> | load <proxy|direct> <origin port> <requests> <workers>"
        ),
    }
}
