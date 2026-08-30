use crate::shared::config::ProxyConfig;
use crate::shared::error::BurpResult;

pub struct UpstreamConnector {
    config: ProxyConfig,
}

impl UpstreamConnector {
    pub fn new(config: ProxyConfig) -> BurpResult<Self> {
        Ok(Self { config })
    }

    pub fn config(&self) -> &ProxyConfig {
        &self.config
    }
}

impl std::fmt::Debug for UpstreamConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamConnector")
            .field("listen_addr", &self.config.listen_addr)
            .field("listen_port", &self.config.listen_port)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_proxy_config() -> ProxyConfig {
        ProxyConfig {
            listen_addr: "127.0.0.1".into(),
            listen_port: 8080,
            upstream_proxy: None,
            intercept_requests: true,
            intercept_responses: true,
            max_connections: 256,
            timeout_ms: 30_000,
        }
    }

    #[test]
    fn create_connector() {
        let config = default_proxy_config();
        let connector = UpstreamConnector::new(config).unwrap();
        assert_eq!(connector.config().listen_addr, "127.0.0.1");
    }

    #[test]
    fn connector_with_custom_config() {
        let mut config = default_proxy_config();
        config.listen_addr = "0.0.0.0".into();
        config.listen_port = 9090;
        let connector = UpstreamConnector::new(config).unwrap();
        assert_eq!(connector.config().listen_addr, "0.0.0.0");
        assert_eq!(connector.config().listen_port, 9090);
    }

    #[test]
    fn connector_debug() {
        let config = default_proxy_config();
        let connector = UpstreamConnector::new(config).unwrap();
        let debug = format!("{:?}", connector);
        assert!(debug.contains("UpstreamConnector"));
        assert!(debug.contains("127.0.0.1"));
    }
}
