use crate::shared::error::BurpResult;
use crate::shared::tls::TlsManager;
use std::sync::Arc;

pub struct MitmEngine {
    tls_manager: Arc<TlsManager>,
}

impl MitmEngine {
    pub fn new() -> BurpResult<Self> {
        let tls_manager = Arc::new(TlsManager::new()?);
        Ok(Self { tls_manager })
    }

    pub fn tls_manager(&self) -> &Arc<TlsManager> {
        &self.tls_manager
    }

    pub fn export_ca_cert_pem(&self) -> String {
        self.tls_manager.export_ca_cert_pem()
    }

    pub fn save_ca_cert(&self, path: &std::path::Path) -> BurpResult<()> {
        self.tls_manager.save_ca_cert(path)
    }

    pub fn get_or_generate_server_config(
        &self,
        hostname: &str,
    ) -> BurpResult<Arc<rustls::ServerConfig>> {
        self.tls_manager.get_or_generate_config(hostname)
    }
}

impl std::fmt::Debug for MitmEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmEngine")
            .field("tls_manager", &self.tls_manager)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_mitm_engine() {
        let engine = MitmEngine::new().unwrap();
        assert!(!engine.export_ca_cert_pem().is_empty());
    }

    #[test]
    fn ca_cert_is_valid_pem() {
        let engine = MitmEngine::new().unwrap();
        let pem = engine.export_ca_cert_pem();
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(pem.contains("END CERTIFICATE"));
        // PEM is non-empty and properly structured
        assert!(pem.len() > 100);
    }

    #[test]
    fn save_ca_cert_to_file() {
        let engine = MitmEngine::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        engine.save_ca_cert(&path).unwrap();
        assert!(path.exists());
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn generate_server_config_for_hostname() {
        let engine = MitmEngine::new().unwrap();
        let config = engine.get_or_generate_server_config("example.com").unwrap();
        // Config is valid (would fail TLS handshake setup if invalid)
        assert!(!format!("{:?}", config).is_empty());
    }

    #[test]
    fn server_config_cache_hit() {
        let engine = MitmEngine::new().unwrap();
        let c1 = engine.get_or_generate_server_config("cached.com").unwrap();
        let c2 = engine.get_or_generate_server_config("cached.com").unwrap();
        assert!(Arc::ptr_eq(&c1, &c2));
    }

    #[test]
    fn different_hostnames_different_configs() {
        let engine = MitmEngine::new().unwrap();
        let c1 = engine.get_or_generate_server_config("host-a.com").unwrap();
        let c2 = engine.get_or_generate_server_config("host-b.com").unwrap();
        assert!(!Arc::ptr_eq(&c1, &c2));
    }

    #[test]
    fn localhost_config_works() {
        let engine = MitmEngine::new().unwrap();
        let config = engine.get_or_generate_server_config("localhost").unwrap();
        assert!(!format!("{:?}", config).is_empty());
    }

    #[test]
    fn ip_address_config_works() {
        let engine = MitmEngine::new().unwrap();
        let config = engine.get_or_generate_server_config("127.0.0.1").unwrap();
        assert!(!format!("{:?}", config).is_empty());
    }

    #[test]
    fn tls_manager_accessible() {
        let engine = MitmEngine::new().unwrap();
        let _mgr = engine.tls_manager();
    }

    #[test]
    fn engine_debug() {
        let engine = MitmEngine::new().unwrap();
        let debug = format!("{:?}", engine);
        assert!(debug.contains("MitmEngine"));
    }
}
