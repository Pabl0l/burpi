use parking_lot::RwLock;
use rcgen::{CertificateParams, KeyPair};
use rustls::ServerConfig;
use std::collections::HashMap;
use std::sync::Arc;

use super::error::BurpResult;

/// Gestor de certificados TLS para el proxy MITM.
///
/// Mantiene una CA auto-firmada en memoria y genera certs dinámicos
/// por hostname, con cache para evitar regeneraciones.
pub struct TlsManager {
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
    ca_subject: String,
    cert_cache: RwLock<HashMap<String, Arc<ServerConfig>>>,
}

impl TlsManager {
    /// Crea un nuevo TlsManager generando una CA auto-firmada.
    pub fn new() -> BurpResult<Self> {
        let mut params = CertificateParams::new(vec!["Burpi CA".into()])
            .map_err(|e| super::error::BurpError::Tls(e.to_string()))?;

        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);

        let ca_key =
            KeyPair::generate().map_err(|e| super::error::BurpError::Tls(e.to_string()))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| super::error::BurpError::Tls(e.to_string()))?;

        let ca_subject = "CN=Burpi CA".to_string();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_subject,
            cert_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Genera (o retorna del cache) un `ServerConfig` para el hostname dado.
    pub fn get_or_generate_config(&self, hostname: &str) -> BurpResult<Arc<ServerConfig>> {
        // Check cache first
        {
            let cache = self.cert_cache.read();
            if let Some(config) = cache.get(hostname) {
                return Ok(Arc::clone(config));
            }
        }

        // Generate new certificate for this hostname
        let mut params = CertificateParams::new(vec![hostname.to_string()])
            .map_err(|e| super::error::BurpError::Tls(e.to_string()))?;
        params.is_ca = rcgen::IsCa::NoCa;

        let key = KeyPair::generate().map_err(|e| super::error::BurpError::Tls(e.to_string()))?;
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .map_err(|e| super::error::BurpError::Tls(e.to_string()))?;

        // Build root cert store
        let mut root_store = rustls::RootCertStore::empty();
        let ca_der = self.ca_cert.der().clone();
        root_store
            .add(ca_der)
            .map_err(|e| super::error::BurpError::Tls(e.to_string()))?;

        // Build server config
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der())
                    .map_err(|e| super::error::BurpError::Tls(e.to_string()))?,
            )
            .map_err(|e| super::error::BurpError::Tls(e.to_string()))?;

        let config = Arc::new(config);

        // Cache it
        {
            let mut cache = self.cert_cache.write();
            cache.insert(hostname.to_string(), Arc::clone(&config));
        }

        Ok(config)
    }

    /// Exporta el certificado CA en formato PEM.
    pub fn export_ca_cert_pem(&self) -> String {
        self.ca_cert.pem()
    }

    /// Guarda el certificado CA en un archivo.
    pub fn save_ca_cert(&self, path: &std::path::Path) -> BurpResult<()> {
        let pem = self.export_ca_cert_pem();
        std::fs::write(path, pem)?;
        Ok(())
    }

    /// Retorna el subject del certificado CA (para debugging).
    pub fn ca_subject(&self) -> &str {
        &self.ca_subject
    }
}

impl std::fmt::Debug for TlsManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsManager")
            .field("ca_subject", &self.ca_subject)
            .field("cached_certs", &self.cert_cache.read().len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_tls_manager() {
        let mgr = TlsManager::new().unwrap();
        assert!(!mgr.ca_subject().is_empty());
    }

    #[test]
    fn generate_cert_for_localhost() {
        let mgr = TlsManager::new().unwrap();
        let _config = mgr.get_or_generate_config("localhost").unwrap();
        // Config generated successfully
    }

    #[test]
    fn cert_cache_hit() {
        let mgr = TlsManager::new().unwrap();
        let c1 = mgr.get_or_generate_config("example.com").unwrap();
        let c2 = mgr.get_or_generate_config("example.com").unwrap();
        // Should be the same Arc (cache hit)
        assert!(Arc::ptr_eq(&c1, &c2));
    }

    #[test]
    fn different_hosts_get_different_certs() {
        let mgr = TlsManager::new().unwrap();
        let c1 = mgr.get_or_generate_config("a.com").unwrap();
        let c2 = mgr.get_or_generate_config("b.com").unwrap();
        // Different hosts → different configs
        assert!(!Arc::ptr_eq(&c1, &c2));
    }

    #[test]
    fn export_ca_pem() {
        let mgr = TlsManager::new().unwrap();
        let pem = mgr.export_ca_cert_pem();
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(pem.contains("END CERTIFICATE"));
    }

    #[test]
    fn save_ca_to_file() {
        let mgr = TlsManager::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        mgr.save_ca_cert(&path).unwrap();
        assert!(path.exists());
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("BEGIN CERTIFICATE"));
    }
}
