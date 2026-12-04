use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use time::{Duration, OffsetDateTime};
use tracing::warn;

use crate::{CaError, CertificateAuthority};

/// Issued certificates are reused for this long, well inside their
/// validity.
const LEAF_REUSE: Duration = Duration::days(1);
/// Upper bound on cached certificates. The cache is simply emptied when
/// full; regenerating a certificate takes about a millisecond.
const MAX_CACHED_LEAVES: usize = 1024;

/// Everything the proxy needs to sit in the middle of a TLS connection:
/// certificates for the client side and a verifying configuration for the
/// upstream side.
pub struct Interceptor {
    ca: CertificateAuthority,
    leaves: Mutex<HashMap<String, (OffsetDateTime, Arc<CertifiedKey>)>>,
    /// Offers HTTP/1.1 only.
    upstream: Arc<ClientConfig>,
    /// Offers HTTP/2 first, then HTTP/1.1, to learn what a server speaks.
    upstream_h2: Arc<ClientConfig>,
}

impl fmt::Debug for Interceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Interceptor")
            .field("ca", &self.ca)
            .finish_non_exhaustive()
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

const HTTP1: &[u8] = b"http/1.1";
const H2: &[u8] = b"h2";

fn default_roots() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}

fn verifying_client(roots: RootCertStore, alpn: &[&[u8]]) -> Result<Arc<ClientConfig>, CaError> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Client settings that verify servers against the Mozilla root store and
/// offer only HTTP/1.1. Used for requests KRYPTON sends itself.
pub fn client_config() -> Result<Arc<ClientConfig>, CaError> {
    client_config_with_roots(default_roots())
}

/// Like [`client_config`], trusting `roots` instead.
pub fn client_config_with_roots(roots: RootCertStore) -> Result<Arc<ClientConfig>, CaError> {
    verifying_client(roots, &[HTTP1])
}

impl Interceptor {
    /// Verifies upstream servers against the Mozilla root store.
    pub fn new(ca: CertificateAuthority) -> Result<Self, CaError> {
        Self::with_upstream_roots(ca, default_roots())
    }

    /// Verifies upstream servers against `roots` instead of the default
    /// store. Useful for internal CAs and for tests.
    pub fn with_upstream_roots(
        ca: CertificateAuthority,
        roots: RootCertStore,
    ) -> Result<Self, CaError> {
        Ok(Self {
            ca,
            leaves: Mutex::new(HashMap::new()),
            upstream: verifying_client(roots.clone(), &[HTTP1])?,
            upstream_h2: verifying_client(roots, &[H2, HTTP1])?,
        })
    }

    pub fn ca(&self) -> &CertificateAuthority {
        &self.ca
    }

    /// Server configuration for one intercepted connection. Certificates
    /// are chosen by the client's SNI, falling back to `connect_host` (the
    /// host from the CONNECT request) when the client sends none, which is
    /// normal for IP addresses.
    ///
    /// With `offer_h2`, the client is offered HTTP/2 only; otherwise
    /// HTTP/1.1 only. The proxy decides after seeing what the real server
    /// agreed to, so the two sides always speak the same version.
    pub fn server_config(
        self: &Arc<Self>,
        connect_host: &str,
        offer_h2: bool,
    ) -> Result<Arc<ServerConfig>, CaError> {
        let resolver = Resolver {
            interceptor: Arc::clone(self),
            fallback: connect_host.to_string(),
        };
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = vec![if offer_h2 { H2 } else { HTTP1 }.to_vec()];
        Ok(Arc::new(config))
    }

    /// Upstream settings that offer HTTP/1.1 only.
    pub fn upstream_config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.upstream)
    }

    /// Upstream settings that offer HTTP/2 and HTTP/1.1, so the server's
    /// choice can be seen before talking to the client.
    pub fn upstream_config_h2(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.upstream_h2)
    }

    fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>, CaError> {
        let host = host.to_ascii_lowercase();
        let now = OffsetDateTime::now_utc();
        let mut leaves = self.leaves.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((issued, key)) = leaves.get(&host) {
            if now - *issued < LEAF_REUSE {
                return Ok(Arc::clone(key));
            }
        }
        if leaves.len() >= MAX_CACHED_LEAVES {
            leaves.clear();
        }
        let key = Arc::new(self.ca.issue(&host)?);
        leaves.insert(host, (now, Arc::clone(&key)));
        Ok(key)
    }
}

struct Resolver {
    interceptor: Arc<Interceptor>,
    fallback: String,
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resolver")
            .field("fallback", &self.fallback)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name().unwrap_or(&self.fallback);
        match self.interceptor.leaf(host) {
            Ok(key) => Some(key),
            Err(e) => {
                warn!(host, "could not issue a certificate: {e}");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_are_cached_per_host() {
        let interceptor =
            Interceptor::new(CertificateAuthority::generate().expect("ca")).expect("interceptor");
        let a = interceptor.leaf("Shop.Example").expect("leaf");
        let b = interceptor.leaf("shop.example").expect("leaf");
        let c = interceptor.leaf("other.example").expect("leaf");
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &c));
    }

    #[test]
    fn configs_offer_the_protocols_asked_for() {
        let interceptor = Arc::new(
            Interceptor::new(CertificateAuthority::generate().expect("ca")).expect("interceptor"),
        );
        let server = interceptor
            .server_config("shop.example", false)
            .expect("config");
        assert_eq!(server.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let h2 = interceptor
            .server_config("shop.example", true)
            .expect("config");
        assert_eq!(h2.alpn_protocols, vec![b"h2".to_vec()]);
        assert_eq!(
            interceptor.upstream_config_h2().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert_eq!(
            interceptor.upstream_config().alpn_protocols,
            vec![b"http/1.1".to_vec()]
        );
    }
}
