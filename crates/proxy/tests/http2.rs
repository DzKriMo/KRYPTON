//! HTTP/2 through an intercepted tunnel: a client that trusts the KRYPTON
//! CA offers h2, the proxy checks what the real server speaks, and both
//! sides end up on the same version.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request, Response};
use krypton_proxy::{
    CaptureSink, CapturedExchange, HoldController, HoldPolicy, InterceptPolicy, Interceptor, Proxy,
    ProxyConfig,
};
use krypton_tls::CertificateAuthority;
use krypton_tls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use krypton_tls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Default)]
struct MemorySink(Mutex<Vec<CapturedExchange>>);

impl CaptureSink for MemorySink {
    fn record(&self, exchange: CapturedExchange) {
        self.0.lock().expect("lock").push(exchange);
    }
}

impl MemorySink {
    async fn wait_for(&self, count: usize) -> Vec<CapturedExchange> {
        for _ in 0..500 {
            if self.0.lock().expect("lock").len() >= count {
                let mut all = std::mem::take(&mut *self.0.lock().expect("lock"));
                all.sort_by(|a, b| a.target.cmp(&b.target));
                return all;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected {count} captured exchanges");
    }
}

struct Always;

impl InterceptPolicy for Always {
    fn should_intercept(&self, _host: &str, _port: u16) -> bool {
        true
    }
}

struct Never;

impl HoldPolicy for Never {
    fn should_hold(&self, _method: &str, _url: &str) -> bool {
        false
    }
}

fn provider() -> Arc<krypton_tls::rustls::crypto::CryptoProvider> {
    Arc::new(krypton_tls::rustls::crypto::aws_lc_rs::default_provider())
}

fn roots(cert: &CertificateDer<'static>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).expect("root");
    roots
}

/// A TLS origin for `localhost`. With `h2`, it speaks HTTP/2: each
/// response echoes the path and the request body size, and `/trailers`
/// ends with a trailer. Without, it speaks HTTP/1.1 and says so.
async fn start_origin(h2: bool) -> (SocketAddr, CertificateDer<'static>) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server config");
    config.alpn_protocols = if h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                    serve_h2(tls).await;
                } else {
                    serve_h1(tls).await;
                }
            });
        }
    });
    (addr, cert)
}

async fn serve_h2<S>(io: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Ok(mut conn) = h2::server::handshake(io).await else {
        return;
    };
    while let Some(Ok((request, mut respond))) = conn.accept().await {
        tokio::spawn(async move {
            let path = request.uri().path().to_string();
            let mut body = request.into_body();
            let mut received = 0;
            while let Some(Ok(chunk)) = body.data().await {
                received += chunk.len();
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            let response = Response::builder()
                .status(200)
                .header("x-origin", "h2")
                .body(())
                .expect("response");
            let Ok(mut send) = respond.send_response(response, false) else {
                return;
            };
            let _ = send.send_data(Bytes::from(format!("{path} got {received}")), false);
            if path == "/trailers" {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().expect("value"));
                let _ = send.send_trailers(trailers);
            } else {
                let _ = send.send_data(Bytes::new(), true);
            }
        });
    }
}

async fn serve_h1<S>(mut io: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut received = Vec::new();
    let mut buf = [0u8; 1024];
    while !received.ends_with(b"\r\n\r\n") {
        match io.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => received.extend_from_slice(&buf[..n]),
        }
    }
    let _ = io
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nh1")
        .await;
    let _ = io.shutdown().await;
}

struct Harness {
    addr: SocketAddr,
    sink: Arc<MemorySink>,
    ca: CertificateDer<'static>,
    _stop: oneshot::Sender<()>,
}

async fn start_proxy(origin_cert: &CertificateDer<'static>, holding: bool) -> Harness {
    let ca = CertificateAuthority::generate().expect("ca");
    let ca_cert = ca.cert_der().clone();
    let interceptor =
        Interceptor::with_upstream_roots(ca, roots(origin_cert)).expect("interceptor");
    let sink = Arc::new(MemorySink::default());
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        idle_timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(5),
        ..ProxyConfig::default()
    };
    let holds = HoldController::new(Arc::new(Never), Duration::from_secs(5));
    holds.set_enabled(holding);
    let proxy = Proxy::bind(config, sink.clone())
        .await
        .expect("bind")
        .with_interception(Arc::new(interceptor), Arc::new(Always))
        .with_holds(holds);
    let addr = proxy.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));
    Harness {
        addr,
        sink,
        ca: ca_cert,
        _stop: stop,
    }
}

/// Opens a tunnel and a TLS session offering h2 and HTTP/1.1, trusting
/// the KRYPTON CA. Returns the stream and the protocol agreed.
async fn open_tunnel(
    proxy: SocketAddr,
    origin: SocketAddr,
    ca: &CertificateDer<'static>,
) -> (tokio_rustls::client::TlsStream<TcpStream>, Vec<u8>) {
    let mut tcp = TcpStream::connect(proxy).await.expect("connect");
    let authority = format!("localhost:{}", origin.port());
    tcp.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .expect("write");
    let mut established = [0u8; 39];
    tcp.read_exact(&mut established).await.expect("read");

    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots(ca))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").expect("name"), tcp)
        .await
        .expect("TLS through the proxy");
    let alpn = tls.get_ref().1.alpn_protocol().unwrap_or_default().to_vec();
    (tls, alpn)
}

#[tokio::test]
async fn http2_streams_are_relayed_and_recorded() {
    let (origin, cert) = start_origin(true).await;
    let proxy = start_proxy(&cert, false).await;
    let (tls, alpn) = open_tunnel(proxy.addr, origin, &proxy.ca).await;
    assert_eq!(alpn, b"h2", "the client must be offered HTTP/2");

    let (sender, connection) = h2::client::handshake(tls).await.expect("h2 handshake");
    tokio::spawn(connection);
    let base = format!("https://localhost:{}", origin.port());
    let upload = Bytes::from(vec![b'x'; 100 * 1024]);
    let mut results = Vec::new();
    for (method, path, body) in [
        ("GET", "/hello", None),
        ("POST", "/upload", Some(upload)),
        ("GET", "/trailers", None),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(format!("{base}{path}"))
            .header("cookie", "s=1")
            .body(())
            .expect("request");
        let mut sender = sender.clone().ready().await.expect("ready");
        let (response, mut send) = sender.send_request(request, body.is_none()).expect("send");
        if let Some(mut body) = body {
            while !body.is_empty() {
                send.reserve_capacity(body.len());
                let granted = std::future::poll_fn(|cx| send.poll_capacity(cx))
                    .await
                    .expect("open")
                    .expect("capacity");
                if granted > 0 {
                    send.send_data(body.split_to(granted.min(body.len())), false)
                        .expect("data");
                }
            }
            send.send_data(Bytes::new(), true).expect("end");
        }
        let response = response.await.expect("response");
        assert_eq!(response.headers()["x-origin"], "h2");
        let mut body = response.into_body();
        let mut text = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("chunk");
            let _ = body.flow_control().release_capacity(chunk.len());
            text.extend_from_slice(&chunk);
        }
        let trailers = body.trailers().await.expect("trailers");
        results.push((String::from_utf8(text).expect("utf8"), trailers));
    }
    assert_eq!(results[0].0, "/hello got 0");
    assert_eq!(results[1].0, format!("/upload got {}", 100 * 1024));
    assert_eq!(results[2].1.as_ref().expect("trailers")["grpc-status"], "0");

    let captured = proxy.sink.wait_for(3).await;
    for ex in &captured {
        assert_eq!(ex.protocol, "HTTP/2");
        assert_eq!(ex.status, Some(200));
        assert!(ex.error.is_none(), "{:?}", ex.error);
    }
    let upload = captured
        .iter()
        .find(|e| e.target.ends_with("/upload"))
        .expect("upload recorded");
    let request = String::from_utf8_lossy(&upload.request.bytes);
    assert!(
        request.starts_with(&format!(
            "POST /upload HTTP/2\r\nhost: localhost:{}\r\ncookie: s=1\r\n\r\nxxx",
            origin.port()
        )),
        "{}",
        &request[..120.min(request.len())]
    );
    assert_eq!(
        upload.request.total_len as usize,
        request.find("\r\n\r\n").expect("head") + 4 + 100 * 1024
    );
    let trailers = captured
        .iter()
        .find(|e| e.target.ends_with("/trailers"))
        .expect("trailers recorded");
    let response =
        String::from_utf8_lossy(&trailers.response.as_ref().expect("response").bytes).into_owned();
    assert!(
        response.starts_with("HTTP/2 200\r\nx-origin: h2\r\n"),
        "{response}"
    );
    assert!(
        response.ends_with("/trailers got 0\r\n[trailers]\r\ngrpc-status: 0\r\n"),
        "{response}"
    );
}

#[tokio::test]
async fn servers_without_http2_keep_the_client_on_http1() {
    let (origin, cert) = start_origin(false).await;
    let proxy = start_proxy(&cert, false).await;
    let (mut tls, alpn) = open_tunnel(proxy.addr, origin, &proxy.ca).await;
    assert_eq!(alpn, b"http/1.1");

    tls.write_all(b"GET /old HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut out)).await;
    assert!(String::from_utf8_lossy(&out).ends_with("h1"));
    let ex = proxy.sink.wait_for(1).await.remove(0);
    assert_eq!(ex.protocol, "HTTP/1.1");
}

#[tokio::test]
async fn holding_keeps_connections_on_http1_so_requests_can_be_edited() {
    let (origin, cert) = start_origin(true).await;
    let proxy = start_proxy(&cert, true).await;
    let (_tls, alpn) = open_tunnel(proxy.addr, origin, &proxy.ca).await;
    assert_eq!(alpn, b"http/1.1");
}
