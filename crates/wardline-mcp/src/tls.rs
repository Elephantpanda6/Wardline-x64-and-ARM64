#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;

use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::fs_safe::{read_regular_file_bounded, read_secret_file_bounded, MAX_PEM_BYTES};

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem_bytes = read_regular_file_bounded(path, MAX_PEM_BYTES, "TLS certificate PEM")?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed parsing PEM certs '{}': {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("no PEM certificates found in '{}'", path.display()));
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let pem_bytes = read_secret_file_bounded(path, MAX_PEM_BYTES, "TLS private key PEM")?;
    PrivateKeyDer::from_pem_slice(&pem_bytes)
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
    use uuid::Uuid;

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

    #[test]
    fn s5a_m3_rejects_oversized_pem_and_non_regular_files() {
        let dir = std::env::temp_dir().join(format!(
            "wardline_tls_s5a_m3_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let huge_cert = dir.join("huge.pem");
        std::fs::write(&huge_cert, vec![b'A'; MAX_PEM_BYTES + 1]).unwrap();
        let err = load_certs(&huge_cert).unwrap_err();
        assert!(err.contains("exceeds maximum size"), "unexpected: {err}");

        assert!(load_certs(&dir).is_err());
        assert!(load_private_key(&dir).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let world_key = dir.join("world.key");
            std::fs::write(&world_key, b"-----BEGIN PRIVATE KEY-----\n").unwrap();
            std::fs::set_permissions(&world_key, std::fs::Permissions::from_mode(0o644)).unwrap();
            let kerr = load_private_key(&world_key).unwrap_err();
            assert!(
                kerr.contains("owner-only permission check"),
                "unexpected: {kerr}"
            );

            let link = dir.join("cert_link.pem");
            std::os::unix::fs::symlink(&huge_cert, &link).unwrap();
            assert!(load_certs(&link).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
