//! Chaining through another proxy, and authentication on the listener.
//! The upstream proxies here are minimal but speak the real protocols.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use krypton_proxy::client::{self, ClientOptions};
use krypton_proxy::{
    CaptureSink, CapturedExchange, Proxy, ProxyConfig, ProxyCredentials, UpstreamProxy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

#[derive(Default)]
struct MemorySink(Mutex<Vec<CapturedExchange>>);

impl CaptureSink for MemorySink {
    fn record(&self, exchange: CapturedExchange) {
        self.0.lock().expect("lock").push(exchange);
    }
}

async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.expect("read") == 0 {
            break;
        }
        head.push(byte[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// Answers every request with `ok` and reports the head it got.
async fn origin() -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let head = read_head(&mut sock).await;
            let _ = tx.send(head);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    (addr, rx)
}

/// An HTTP proxy that only does CONNECT and reports each CONNECT head.
async fn http_proxy() -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let head = read_head(&mut client).await;
                let target = head
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let _ = tx.send(head);
                let mut server = TcpStream::connect(target).await.expect("connect");
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .expect("reply");
                let _ = copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    (addr, rx)
}

/// A SOCKS5 proxy requiring `user`/`pass`, reporting each target.
async fn socks5_proxy() -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                c.read_exact(&mut head).await.expect("greeting");
                let mut methods = vec![0u8; head[1] as usize];
                c.read_exact(&mut methods).await.expect("methods");
                assert!(methods.contains(&2), "credentials are offered");
                c.write_all(&[5, 2]).await.expect("choose");
                let mut ver = [0u8; 2];
                c.read_exact(&mut ver).await.expect("auth");
                let mut user = vec![0u8; ver[1] as usize];
                c.read_exact(&mut user).await.expect("user");
                let mut len = [0u8; 1];
                c.read_exact(&mut len).await.expect("len");
                let mut pass = vec![0u8; len[0] as usize];
                c.read_exact(&mut pass).await.expect("pass");
                let ok = user == b"user" && pass == b"pass";
                c.write_all(&[1, if ok { 0 } else { 1 }])
                    .await
                    .expect("status");
                if !ok {
                    return;
                }
                let mut req = [0u8; 4];
                c.read_exact(&mut req).await.expect("request");
                let host = match req[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        c.read_exact(&mut ip).await.expect("ip");
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    3 => {
                        let mut n = [0u8; 1];
                        c.read_exact(&mut n).await.expect("n");
                        let mut name = vec![0u8; n[0] as usize];
                        c.read_exact(&mut name).await.expect("name");
                        String::from_utf8(name).expect("utf8")
                    }
                    other => panic!("address type {other}"),
                };
                let mut port = [0u8; 2];
                c.read_exact(&mut port).await.expect("port");
                let target = format!("{host}:{}", u16::from_be_bytes(port));
                let _ = tx.send(target.clone());
                let mut server = TcpStream::connect(target).await.expect("connect");
                c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .expect("reply");
                let _ = copy_bidirectional(&mut c, &mut server).await;
            });
        }
    });
    (addr, rx)
}

async fn start(config: ProxyConfig) -> (SocketAddr, Arc<MemorySink>, oneshot::Sender<()>) {
    let sink = Arc::new(MemorySink::default());
    let proxy = Proxy::bind(config, sink.clone()).await.expect("bind");
    let addr = proxy.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));
    (addr, sink, stop)
}

fn config(upstream: Option<UpstreamProxy>, auth: Option<ProxyCredentials>) -> ProxyConfig {
    ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        connect_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
        upstream,
        auth,
        ..ProxyConfig::default()
    }
}

async fn get_through(proxy: SocketAddr, origin: SocketAddr, extra: &str) -> String {
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    let request = format!("GET http://{origin}/x HTTP/1.1\r\nHost: {origin}\r\n{extra}\r\n");
    s.write_all(request.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    s.read_to_end(&mut response).await.expect("read");
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn traffic_goes_through_an_http_upstream() {
    let (origin, mut origin_saw) = origin().await;
    let (upstream, mut upstream_saw) = http_proxy().await;
    let up: UpstreamProxy = format!("http://u:p@{upstream}").parse().expect("upstream");
    let (proxy, sink, _stop) = start(config(Some(up.clone()), None)).await;

    let response = get_through(proxy, origin, "").await;
    assert!(response.ends_with("ok"), "{response}");
    let connect = upstream_saw.recv().await.expect("upstream used");
    assert!(
        connect.starts_with(&format!("CONNECT {origin} HTTP/1.1")),
        "{connect}"
    );
    assert!(connect.contains(&format!(
        "Proxy-Authorization: Basic {}",
        STANDARD.encode("u:p")
    )));
    assert!(
        origin_saw
            .recv()
            .await
            .expect("origin")
            .starts_with("GET /x HTTP/1.1")
    );
    assert_eq!(sink.0.lock().expect("lock")[0].status, Some(200));

    // The Repeater client uses the upstream too.
    let mut options = ClientOptions::new(krypton_tls::client_config().expect("tls"));
    options.upstream = Some(up);
    let sent = client::prepare(
        &format!("http://{origin}"),
        b"GET /y HTTP/1.1\r\nHost: x\r\n\r\n",
        options.tls.clone(),
    )
    .expect("prepare")
    .send(&options)
    .await;
    assert_eq!(sent.status, Some(200), "{:?}", sent.error);
    assert!(upstream_saw.recv().await.is_some());
}

#[tokio::test]
async fn traffic_goes_through_a_socks5_upstream_with_a_password() {
    let (origin, _origin_saw) = origin().await;
    let (socks, mut socks_saw) = socks5_proxy().await;
    let up: UpstreamProxy = format!("socks5://user:pass@{socks}")
        .parse()
        .expect("upstream");
    let (proxy, _sink, _stop) = start(config(Some(up), None)).await;
    let response = get_through(proxy, origin, "").await;
    assert!(response.ends_with("ok"), "{response}");
    assert_eq!(socks_saw.recv().await.expect("target"), origin.to_string());

    let wrong: UpstreamProxy = format!("socks5://user:nope@{socks}")
        .parse()
        .expect("upstream");
    let (proxy, sink, _stop) = start(config(Some(wrong), None)).await;
    let response = get_through(proxy, origin, "").await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    let recorded = sink.0.lock().expect("lock")[0]
        .error
        .clone()
        .expect("error");
    assert!(
        recorded.contains("rejected the username or password"),
        "{recorded}"
    );
}

#[tokio::test]
async fn the_listener_asks_for_credentials_and_keeps_them_to_itself() {
    let (origin, mut origin_saw) = origin().await;
    let creds: ProxyCredentials = "alice:s3cret".parse().expect("creds");
    let (proxy, sink, _stop) = start(config(None, Some(creds))).await;

    let denied = get_through(proxy, origin, "").await;
    assert!(denied.starts_with("HTTP/1.1 407"), "{denied}");
    assert!(denied.contains("Proxy-Authenticate: Basic realm=\"KRYPTON\""));
    let wrong = format!(
        "Proxy-Authorization: Basic {}\r\n",
        STANDARD.encode("alice:no")
    );
    assert!(
        get_through(proxy, origin, &wrong)
            .await
            .starts_with("HTTP/1.1 407")
    );

    let right = format!(
        "Proxy-Authorization: Basic {}\r\n",
        STANDARD.encode("alice:s3cret")
    );
    let response = get_through(proxy, origin, &right).await;
    assert!(response.ends_with("ok"), "{response}");
    let head = origin_saw.recv().await.expect("origin");
    assert!(
        !head.to_ascii_lowercase().contains("proxy-authorization"),
        "{head}"
    );
    {
        let recorded = sink.0.lock().expect("lock");
        assert_eq!(recorded.len(), 1, "refused requests are not recorded");
        assert!(!String::from_utf8_lossy(&recorded[0].request.bytes).contains("s3cret"));
    }

    // CONNECT needs credentials too.
    let mut s = TcpStream::connect(proxy).await.expect("connect");
    s.write_all(format!("CONNECT {origin} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .expect("write");
    let mut reply = Vec::new();
    s.read_to_end(&mut reply).await.expect("read");
    assert!(reply.starts_with(b"HTTP/1.1 407"));
}
