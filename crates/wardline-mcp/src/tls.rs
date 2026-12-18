#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;

use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("failed opening TLS cert '{}': {e}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed parsing PEM certs '{}': {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("no PEM certificates found in '{}'", path.display()));
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    PrivateKeyDer::from_pem_file(path)
        .map_err(|e| format!("failed parsing PEM private key '{}': {e}", path.display()))
}

/// Builds a pure-Rust `rustls` TLS 1.2/1.3 `ServerConfig` with optional mTLS client
/// certificate verification (`client_ca_pem`).
pub fn load_tls_server_config(
    cert_pem: &Path,
    key_pem: &Path,
    client_ca_pem: Option<&Path>,
) -> Result<Arc<ServerConfig>, String> {
    let certs = load_certs(cert_pem)?;
    let key = load_private_key(key_pem)?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol version config failed: {e}"))?;

    let config = if let Some(ca_path) = client_ca_pem {
        let ca_certs = load_certs(ca_path)?;
        let mut root_store = RootCertStore::empty();
        for c in ca_certs {
            root_store
                .add(c)
                .map_err(|e| format!("failed adding client CA cert: {e}"))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
            .map_err(|e| format!("failed building mTLS client verifier: {e}"))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| format!("mTLS server cert/key mismatch: {e}"))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("TLS server cert/key mismatch: {e}"))?
    };

    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_empty_pem_fails_closed() {
        let missing = Path::new("nonexistent_wardline_cert.pem");
        assert!(load_tls_server_config(missing, missing, None).is_err());

        let tmp =
            std::env::temp_dir().join(format!("wardline_tls_empty_{}.pem", std::process::id()));
        std::fs::write(&tmp, b"not a pem cert").unwrap();
        assert!(load_tls_server_config(&tmp, &tmp, None).is_err());
        let _ = std::fs::remove_file(&tmp);
    }
}
