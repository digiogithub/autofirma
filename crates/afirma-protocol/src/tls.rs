//! Local TLS identity for the `wss://127.0.0.1` server.
//!
//! Like the original configurator, a private root CA (`Autofirma ROOT`) issues a server
//! certificate for `127.0.0.1` / `localhost`; the installer makes browsers trust the CA.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const CA_FILE: &str = "Autofirma_ROOT.pem";
pub const CERT_FILE: &str = "autofirma-localhost.pem";
pub const KEY_FILE: &str = "autofirma-localhost.key";

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("error generando certificados: {0}")]
    Generate(String),
    #[error("error de E/S: {0}")]
    Io(#[from] std::io::Error),
    #[error("configuracion TLS no valida: {0}")]
    Config(String),
}

pub struct Identity {
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
}

fn validity(params: &mut CertificateParams, years: i64) {
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(365 * years);
}

/// Generates a new CA and a `127.0.0.1` server certificate.
pub fn generate() -> Result<Identity, TlsError> {
    let g = |e: rcgen::Error| TlsError::Generate(e.to_string());
    let ca_key = KeyPair::generate().map_err(g)?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).map_err(g)?;
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Autofirma ROOT");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    validity(&mut ca_params, 10);
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).map_err(g)?;

    let key = KeyPair::generate().map_err(g)?;
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).map_err(g)?;
    params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    validity(&mut params, 10);
    let cert = params.signed_by(&key, &ca).map_err(g)?;
    Ok(Identity {
        ca_pem: ca.pem(),
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    })
}

impl Identity {
    /// Loads the identity from `dir`, generating and storing it when missing.
    pub fn load_or_create(dir: &Path) -> Result<Self, TlsError> {
        let (ca, cert, key) = (dir.join(CA_FILE), dir.join(CERT_FILE), dir.join(KEY_FILE));
        if ca.exists() && cert.exists() && key.exists() {
            return Ok(Self {
                ca_pem: std::fs::read_to_string(ca)?,
                cert_pem: std::fs::read_to_string(cert)?,
                key_pem: std::fs::read_to_string(key)?,
            });
        }
        std::fs::create_dir_all(dir)?;
        let id = generate()?;
        std::fs::write(&ca, &id.ca_pem)?;
        std::fs::write(&cert, &id.cert_pem)?;
        write_private(&key, &id.key_pem)?;
        Ok(id)
    }

    pub fn ca_path(dir: &Path) -> PathBuf {
        dir.join(CA_FILE)
    }

    pub fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, TlsError> {
        let certs: Vec<_> = rustls_pemfile::certs(&mut self.cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| TlsError::Config(e.to_string()))?;
        let key = rustls_pemfile::private_key(&mut self.key_pem.as_bytes())
            .map_err(|e| TlsError::Config(e.to_string()))?
            .ok_or_else(|| TlsError::Config("sin clave privada".into()))?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| TlsError::Config(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| TlsError::Config(e.to_string()))?;
        Ok(Arc::new(cfg))
    }
}

fn write_private(path: &Path, content: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        std::io::Write::write_all(&mut f, content.as_bytes())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, content)
    }
}
