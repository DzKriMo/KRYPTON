use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use thiserror::Error;
use time::{Duration, OffsetDateTime};

/// File holding the CA certificate. Safe to share; this is what users
/// add to a trust store.
pub const CA_CERT_FILE: &str = "krypton-ca.pem";
/// File holding the CA private key. Never shared.
pub const CA_KEY_FILE: &str = "krypton-ca.key";

const CA_VALIDITY: Duration = Duration::days(730);
const LEAF_VALIDITY: Duration = Duration::days(7);
/// Certificates start a day in the past so a client with a slow clock
/// still accepts them.
const CLOCK_SKEW: Duration = Duration::days(1);

#[derive(Debug, Error)]
pub enum CaError {
    #[error("certificate error: {0}")]
    Certificate(#[from] rcgen::Error),
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("I/O error on {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("no CA found in {0}; create one with `krypton ca init`")]
    Missing(PathBuf),
    #[error("a CA already exists in {0}")]
    AlreadyExists(PathBuf),
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> CaError + '_ {
    move |source| CaError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Where the CA lives unless the user says otherwise: a `krypton/ca`
/// folder in the user's local (not roaming) data directory, so the key is
/// never synced to other machines.
pub fn default_ca_dir() -> Option<PathBuf> {
    dirs::data_local_dir().map(|d| d.join("krypton").join("ca"))
}

/// A KRYPTON certificate authority: its certificate and the key that
/// signs per-host certificates.
pub struct CertificateAuthority {
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    key_pem: String,
}

impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl CertificateAuthority {
    /// Creates a new CA with a fresh key.
    pub fn generate() -> Result<Self, CaError> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, "KRYPTON Local CA");
        name.push(DnType::OrganizationName, "KRYPTON");
        name.push(
            DnType::OrganizationalUnitName,
            "Generated on this machine for HTTPS interception",
        );
        params.distinguished_name = name;
        // Path length 0: this CA may sign server certificates but not other
        // CAs.
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + CA_VALIDITY;

        let cert = params.self_signed(&key)?;
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        Self::from_pem(&cert_pem, &key_pem)
    }

    fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self, CaError> {
        let key = KeyPair::from_pem(key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key)?;
        let cert_der = pem_to_der(cert_pem)?;
        Ok(Self {
            cert_pem: cert_pem.to_string(),
            cert_der,
            issuer,
            key_pem: key_pem.to_string(),
        })
    }

    /// Loads the CA stored in `dir`.
    pub fn load(dir: &Path) -> Result<Self, CaError> {
        let cert_path = dir.join(CA_CERT_FILE);
        let key_path = dir.join(CA_KEY_FILE);
        if !cert_path.is_file() || !key_path.is_file() {
            return Err(CaError::Missing(dir.to_path_buf()));
        }
        let cert_pem = fs::read_to_string(&cert_path).map_err(io_error(&cert_path))?;
        let key_pem = fs::read_to_string(&key_path).map_err(io_error(&key_path))?;
        Self::from_pem(&cert_pem, &key_pem)
    }

    /// Writes the CA to `dir`. Refuses to overwrite an existing CA unless
    /// `replace` is set. The key file is readable by the owner only on
    /// Unix; on Windows it inherits the permissions of the user's profile
    /// directory.
    pub fn save(&self, dir: &Path, replace: bool) -> Result<(), CaError> {
        let cert_path = dir.join(CA_CERT_FILE);
        let key_path = dir.join(CA_KEY_FILE);
        if !replace && (cert_path.exists() || key_path.exists()) {
            return Err(CaError::AlreadyExists(dir.to_path_buf()));
        }
        fs::create_dir_all(dir).map_err(io_error(dir))?;
        write_private(&key_path, self.key_pem.as_bytes())?;
        fs::write(&cert_path, &self.cert_pem).map_err(io_error(&cert_path))?;
        Ok(())
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert_der
    }

    /// SHA-256 of the certificate, as colon-separated hex. Lets users check
    /// that the certificate they trust is the one KRYPTON uses.
    pub fn fingerprint(&self) -> String {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.cert_der);
        digest
            .as_ref()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// Issues a short-lived server certificate for `host` (a DNS name or
    /// an IP address, with or without brackets).
    pub fn issue(&self, host: &str) -> Result<CertifiedKey, CaError> {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, host);
        params.distinguished_name = name;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + LEAF_VALIDITY;

        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.issuer)?;
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&private)?;
        Ok(CertifiedKey::new(
            vec![cert.der().clone(), self.cert_der.clone()],
            signing_key,
        ))
    }
}

fn pem_to_der(pem: &str) -> Result<CertificateDer<'static>, CaError> {
    use rustls::pki_types::pem::PemObject;
    CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| CaError::Certificate(rcgen::Error::CouldNotParseCertificate))
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), CaError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(io_error(path))?;
    file.write_all(bytes).map_err(io_error(path))
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), CaError> {
    fs::write(path, bytes).map_err(io_error(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_save_and_load_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca = CertificateAuthority::generate().expect("generate");
        ca.save(dir.path(), false).expect("save");
        assert!(matches!(
            ca.save(dir.path(), false),
            Err(CaError::AlreadyExists(_))
        ));

        let loaded = CertificateAuthority::load(dir.path()).expect("load");
        assert_eq!(loaded.fingerprint(), ca.fingerprint());
        assert_eq!(loaded.fingerprint().len(), 32 * 3 - 1);
    }

    #[test]
    fn missing_ca_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(matches!(
            CertificateAuthority::load(dir.path()),
            Err(CaError::Missing(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        CertificateAuthority::generate()
            .expect("generate")
            .save(dir.path(), false)
            .expect("save");
        let mode = fs::metadata(dir.path().join(CA_KEY_FILE))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn issues_leaf_chains_for_names_and_ips() {
        let ca = CertificateAuthority::generate().expect("generate");
        for host in ["shop.example", "127.0.0.1", "[::1]"] {
            let leaf = ca.issue(host).expect("issue");
            assert_eq!(leaf.cert.len(), 2);
            assert_eq!(&leaf.cert[1], ca.cert_der());
        }
    }
}
