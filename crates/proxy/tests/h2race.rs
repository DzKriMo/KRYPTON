//! An HTTP/2 race sends every copy as a stream on one connection and
//! releases their final frames together: the server sees every request
//! complete within a moment of the others.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Response;
use krypton_proxy::client::{self, ClientOptions};
use krypton_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use krypton_tls::rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn provider() -> Arc<krypton_tls::rustls::crypto::CryptoProvider> {
    Arc::new(krypton_tls::rustls::crypto::aws_lc_rs::default_provider())
}

/// A TLS origin for `localhost` that speaks HTTP/2 when `h2`, noting when
/// each request's body is complete.
async fn start(h2: bool, done: Arc<Mutex<Vec<Instant>>>) -> (SocketAddr, CertificateDer<'static>) {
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
        vec![b"h2".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, done) = (acceptor.clone(), Arc::clone(&done));
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = conn.accept().await {
                    let done = Arc::clone(&done);
                    tokio::spawn(async move {
                        let mut body = request.into_body();
                        let mut received = 0;
                        while let Some(Ok(chunk)) = body.data().await {
                            received += chunk.len();
                            let _ = body.flow_control().release_capacity(chunk.len());
                        }
                        done.lock().expect("lock").push(Instant::now());
                        let response = Response::builder().status(200).body(()).expect("response");
                        if let Ok(mut send) = respond.send_response(response, false) {
                            let _ = send.send_data(Bytes::from(format!("got {received}")), true);
                        }
                    });
                }
            });
        }
    });
    (addr, cert)
}

fn options(cert: &CertificateDer<'static>) -> ClientOptions {
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).expect("root");
    let mut options =
        ClientOptions::new(krypton_tls::client_config_with_roots(roots).expect("tls"));
    options.idle_timeout = Duration::from_secs(5);
    options
}

#[tokio::test]
async fn final_frames_go_out_together() {
    let done = Arc::new(Mutex::new(Vec::new()));
    let (addr, cert) = start(true, Arc::clone(&done)).await;
    let options = options(&cert);
    let request = b"POST /redeem HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\ncode=GIFT";
    let target = format!("https://localhost:{}", addr.port());
    let copies: Vec<_> = (0..10)
        .map(|_| client::prepare(&target, request, options.tls.clone()).expect("prepare"))
        .collect();
    let sent = client::send_together_h2(&copies, &options)
        .await
        .expect("race");
    assert_eq!(sent.len(), 10);
    for s in &sent {
        assert_eq!(s.status, Some(200), "{:?}", s.error);
        assert_eq!(s.protocol, "HTTP/2");
        let body =
            String::from_utf8_lossy(&s.response.as_ref().expect("response").bytes).into_owned();
        assert!(body.ends_with("got 9"), "{body}");
    }
    let times = done.lock().expect("lock").clone();
    let spread = *times.iter().max().expect("times") - *times.iter().min().expect("times");
    assert!(spread < Duration::from_millis(30), "spread {spread:?}");

    // A server without HTTP/2 is refused before anything is sent.
    let (addr, cert) = start(false, Arc::new(Mutex::new(Vec::new()))).await;
    let options = self::options(&cert);
    let target = format!("https://localhost:{}", addr.port());
    let one = vec![client::prepare(&target, request, options.tls.clone()).expect("prepare")];
    assert!(client::send_together_h2(&one, &options).await.is_err());
}
