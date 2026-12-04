//! The local certificate authority and the TLS settings used to intercept
//! HTTPS. The rules this crate follows are in
//! `docs/architecture/tls-trust-model.md`.

mod ca;
mod interceptor;

pub use ca::{CA_CERT_FILE, CA_KEY_FILE, CaError, CertificateAuthority, default_ca_dir};
pub use interceptor::{Interceptor, client_config, client_config_with_roots};
pub use rustls;
