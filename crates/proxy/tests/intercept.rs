//! HTTPS interception end to end: a client that trusts the KRYPTON CA
//! talks through the proxy to a TLS origin with its own certificate.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use krypton_proxy::{
    CaptureSink, CapturedExchange, InterceptPolicy, Interceptor, Proxy, ProxyConfig,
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
                return std::mem::take(&mut *self.0.lock().expect("lock"));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected {count} captured exchanges");
    }
}

struct Policy(bool);

impl InterceptPolicy for Policy {
    fn should_intercept(&self, _host: &str, _port: u16) -> bool {
        self.0
    }
}

fn provider() -> Arc<krypton_tls::rustls::crypto::CryptoProvider> {
    Arc::new(krypton_tls::rustls::crypto::aws_lc_rs::default_provider())
}

/// A TLS origin for `localhost` with a self-signed certificate. Answers
/// one request per connection.
struct Origin {
    addr: SocketAddr,
    cert: CertificateDer<'static>,
}

async fn start_origin(body: &'static str) -> Origin {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut received = Vec::new();
                let mut buf = [0u8; 1024];
                while !received.ends_with(b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(reply.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Origin { addr, cert }
}

struct Harness {
    addr: SocketAddr,
    sink: Arc<MemorySink>,
    _stop: oneshot::Sender<()>,
}

async fn start_proxy(interceptor: Interceptor, intercept: bool) -> Harness {
    let sink = Arc::new(MemorySink::default());
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        idle_timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(5),
        ..ProxyConfig::default()
    };
    let proxy = Proxy::bind(config, sink.clone())
        .await
        .expect("bind")
        .with_interception(Arc::new(interceptor), Arc::new(Policy(intercept)));
    let addr = proxy.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));
    Harness {
        addr,
        sink,
        _stop: stop,
    }
}

fn roots(cert: &CertificateDer<'static>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).expect("root");
    roots
}

/// Opens a CONNECT tunnel through the proxy and runs a TLS client inside
/// it that trusts `trusted`. Returns everything the server sent back.
async fn https_get(
    proxy: SocketAddr,
    origin: SocketAddr,
    trusted: &CertificateDer<'static>,
    path: &str,
) -> std::io::Result<Vec<u8>> {
    let mut tcp = TcpStream::connect(proxy).await?;
    let authority = format!("localhost:{}", origin.port());
    tcp.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await?;
    let mut established = [0u8; 39];
    tcp.read_exact(&mut established).await?;
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");

    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots(trusted))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let mut tls = connector
        .connect(ServerName::try_from("localhost").expect("name"), tcp)
        .await?;
    tls.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer t\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    let mut out = Vec::new();
    // A peer that closes without close_notify is fine for this test.
    let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut out)).await;
    Ok(out)
}

#[tokio::test]
async fn intercepted_https_is_recorded_in_plain_text() {
    let origin = start_origin("secret page").await;
    let ca = CertificateAuthority::generate().expect("ca");
    let ca_cert = ca.cert_der().clone();
    let interceptor =
        Interceptor::with_upstream_roots(ca, roots(&origin.cert)).expect("interceptor");
    let proxy = start_proxy(interceptor, true).await;

    let response = https_get(proxy.addr, origin.addr, &ca_cert, "/account?id=7")
        .await
        .expect("request through proxy");
    assert!(String::from_utf8_lossy(&response).ends_with("secret page"));

    let ex = proxy.sink.wait_for(1).await.remove(0);
    assert!(!ex.tunnel);
    assert_eq!(
        ex.target,
        format!("https://localhost:{}/account?id=7", origin.addr.port())
    );
    assert_eq!(ex.status, Some(200));
    assert!(
        String::from_utf8_lossy(&ex.request.bytes).starts_with("GET /account?id=7 HTTP/1.1\r\n")
    );
    assert!(
        String::from_utf8_lossy(&ex.response.expect("response").bytes).ends_with("secret page")
    );
}

#[tokio::test]
async fn hosts_the_policy_rejects_get_a_blind_tunnel() {
    let origin = start_origin("direct").await;
    let interceptor = Interceptor::with_upstream_roots(
        CertificateAuthority::generate().expect("ca"),
        roots(&origin.cert),
    )
    .expect("interceptor");
    let proxy = start_proxy(interceptor, false).await;

    // The client trusts the origin's own certificate, which only works if
    // the proxy stays out of the TLS session.
    let response = https_get(proxy.addr, origin.addr, &origin.cert, "/")
        .await
        .expect("request through tunnel");
    assert!(String::from_utf8_lossy(&response).ends_with("direct"));

    let ex = proxy.sink.wait_for(1).await.remove(0);
    assert!(ex.tunnel);
    assert_eq!(ex.method, "CONNECT");
}

#[tokio::test]
async fn untrusted_upstream_certificate_is_refused() {
    let origin = start_origin("should not be seen").await;
    let ca = CertificateAuthority::generate().expect("ca");
    let ca_cert = ca.cert_der().clone();
    // The interceptor trusts nothing, so the origin's certificate fails.
    let interceptor =
        Interceptor::with_upstream_roots(ca, RootCertStore::empty()).expect("interceptor");
    let proxy = start_proxy(interceptor, true).await;

    let response = https_get(proxy.addr, origin.addr, &ca_cert, "/")
        .await
        .expect("request through proxy");
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 502 "), "{text}");
    assert!(!text.contains("should not be seen"));

    let ex = proxy.sink.wait_for(1).await.remove(0);
    assert!(ex.error.expect("error").contains("TLS handshake"));
}

#[tokio::test]
async fn client_that_does_not_trust_the_ca_is_recorded() {
    let origin = start_origin("x").await;
    let interceptor = Interceptor::with_upstream_roots(
        CertificateAuthority::generate().expect("ca"),
        roots(&origin.cert),
    )
    .expect("interceptor");
    let proxy = start_proxy(interceptor, true).await;

    // The client trusts only the origin's certificate, not the KRYPTON CA.
    let result = https_get(proxy.addr, origin.addr, &origin.cert, "/").await;
    assert!(result.is_err());

    let ex = proxy.sink.wait_for(1).await.remove(0);
    assert!(ex.tunnel);
    assert!(
        ex.error
            .expect("error")
            .contains("client TLS handshake failed")
    );
}
