use parking_lot::RwLock;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Mutex};
use tracing::{info, warn};

use super::dns_server::DnsServer;
use super::http_server::HttpServer;
use super::token::TokenManager;
use super::{OoastCallback, OoastConfig, OoastManager, OoastStats};

/// Built-in OOAST manager with DNS and HTTP servers.
pub struct BuiltInOoastManager {
    config: OoastConfig,
    token_mgr: TokenManager,
    callback_tx: mpsc::UnboundedSender<OoastCallback>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    running: RwLock<bool>,
}

impl BuiltInOoastManager {
    pub fn new(config: OoastConfig) -> Arc<Self> {
        let (callback_tx, callback_rx) = mpsc::unbounded_channel();
        let token_mgr = TokenManager::new(&config.base_domain);

        let mgr = Arc::new(Self {
            config,
            token_mgr,
            callback_tx,
            shutdown_tx: Mutex::new(None),
            running: RwLock::new(false),
        });

        // Spawn background callback processor
        let mgr_clone = Arc::clone(&mgr);
        tokio::spawn(async move {
            let mut rx = callback_rx;
            while let Some(callback) = rx.recv().await {
                mgr_clone.token_mgr.record_callback(callback);
            }
        });

        mgr
    }
}

#[async_trait::async_trait]
impl OoastManager for BuiltInOoastManager {
    fn generate_subdomain(&self) -> String {
        let token = TokenManager::generate_token();
        self.token_mgr.subdomain(&token)
    }

    fn build_url(&self, token: &str, path: &str) -> String {
        self.token_mgr.url(token, path)
    }

    fn build_hostname(&self, token: &str) -> String {
        self.token_mgr.subdomain(token)
    }

    async fn wait_for_callback(&self, token: &str, timeout: Duration) -> Option<OoastCallback> {
        let start = std::time::Instant::now();
        let poll_interval = Duration::from_millis(100);

        loop {
            let callbacks = self.token_mgr.get_callbacks(token);
            if let Some(cb) = callbacks.into_iter().next() {
                return Some(cb);
            }

            if start.elapsed() >= timeout {
                return None;
            }

            tokio::time::sleep(poll_interval).await;
        }
    }

    fn get_callbacks(&self, token: &str) -> Vec<OoastCallback> {
        self.token_mgr.get_callbacks(token)
    }

    fn get_stats(&self, token: &str) -> OoastStats {
        self.token_mgr.get_stats(token)
    }

    async fn start(&self) -> Result<(), String> {
        if *self.running.read() {
            return Err("OOAST server already running".to_string());
        }

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        // DNS server
        let dns_addr: SocketAddr = format!(
            "{}:{}",
            self.config.dns_listen_addr, self.config.dns_listen_port
        )
        .parse()
        .map_err(|e| format!("Invalid DNS address: {}", e))?;

        let dns = DnsServer::new(
            dns_addr,
            self.config.callback_ip.clone(),
            self.config.base_domain.clone(),
            self.callback_tx.clone(),
        );

        tokio::spawn(async move {
            tokio::select! {
                result = dns.run() => {
                    if let Err(e) = result {
                        warn!("DNS server stopped with error: {}", e);
                    }
                }
                _ = &mut shutdown_rx => {
                    info!("DNS server shutting down");
                }
            }
        });

        // HTTP server
        let http_addr: SocketAddr = format!(
            "{}:{}",
            self.config.http_listen_addr, self.config.http_listen_port
        )
        .parse()
        .map_err(|e| format!("Invalid HTTP address: {}", e))?;

        let http = HttpServer::new(
            http_addr,
            self.config.base_domain.clone(),
            self.callback_tx.clone(),
        );

        tokio::spawn(async move {
            if let Err(e) = http.run().await {
                warn!("HTTP server stopped with error: {}", e);
            }
        });

        // Store shutdown sender
        *self.shutdown_tx.lock().await = Some(shutdown_tx);
        *self.running.write() = true;

        info!(
            "OOAST servers started: DNS={}, HTTP={}",
            self.config.dns_listen_port, self.config.http_listen_port
        );

        Ok(())
    }

    async fn stop(&self) {
        if let Some(tx) = self.shutdown_tx.lock().await.take() {
            let _ = tx.send(());
        }
        *self.running.write() = false;
        info!("OOAST servers stopped");
    }
}

/// Placeholder for external OOAST provider (Burp Collaborator, Interactsh).
pub struct ExternalOoastManager {
    _provider: super::OoastProvider,
}

#[async_trait::async_trait]
impl OoastManager for ExternalOoastManager {
    fn generate_subdomain(&self) -> String {
        todo!("External OOAST provider not yet implemented")
    }

    fn build_url(&self, _token: &str, _path: &str) -> String {
        todo!("External OOAST provider not yet implemented")
    }

    fn build_hostname(&self, _token: &str) -> String {
        todo!("External OOAST provider not yet implemented")
    }

    async fn wait_for_callback(&self, _token: &str, _timeout: Duration) -> Option<OoastCallback> {
        todo!("External OOAST provider not yet implemented")
    }

    fn get_callbacks(&self, _token: &str) -> Vec<OoastCallback> {
        todo!("External OOAST provider not yet implemented")
    }

    fn get_stats(&self, _token: &str) -> OoastStats {
        todo!("External OOAST provider not yet implemented")
    }

    async fn start(&self) -> Result<(), String> {
        todo!("External OOAST provider not yet implemented")
    }

    async fn stop(&self) {
        todo!("External OOAST provider not yet implemented")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn builtin_manager_creates_unique_subdomains() {
        let config = OoastConfig::default();
        let mgr = BuiltInOoastManager::new(config);

        let s1 = mgr.generate_subdomain();
        let s2 = mgr.generate_subdomain();
        assert_ne!(s1, s2);
        assert!(s1.ends_with(".oast.burpi.local"));
        assert!(s2.ends_with(".oast.burpi.local"));
    }

    #[tokio::test]
    async fn builtin_manager_build_url() {
        let config = OoastConfig::default();
        let mgr = BuiltInOoastManager::new(config);

        let url = mgr.build_url("abc123def4567890", "/callback");
        assert_eq!(url, "http://abc123def4567890.oast.burpi.local/callback");
    }

    #[tokio::test]
    async fn builtin_manager_build_hostname() {
        let config = OoastConfig::default();
        let mgr = BuiltInOoastManager::new(config);

        let host = mgr.build_hostname("abc123def4567890");
        assert_eq!(host, "abc123def4567890.oast.burpi.local");
    }

    #[test]
    fn default_config_values() {
        let config = OoastConfig::default();
        assert_eq!(config.dns_listen_port, 5354);
        assert_eq!(config.http_listen_port, 8888);
        assert_eq!(config.base_domain, "oast.burpi.local");
        assert_eq!(config.callback_timeout, Duration::from_secs(10));
    }

    #[tokio::test]
    async fn http_callback_e2e() {
        let config = OoastConfig {
            dns_listen_addr: "127.0.0.1".to_string(),
            dns_listen_port: 0,
            http_listen_addr: "127.0.0.1".to_string(),
            http_listen_port: 0,
            base_domain: "oast.test.local".to_string(),
            callback_ip: "127.0.0.1".to_string(),
            callback_timeout: Duration::from_secs(5),
            max_concurrent: 10,
        };

        // We can't use port 0 with axum easily, so use high random ports
        let http_port = 19876;
        let config = OoastConfig {
            http_listen_port: http_port,
            ..config
        };

        let mgr = BuiltInOoastManager::new(config);

        // Start only the HTTP server directly (skip DNS for this test)
        let http_addr: SocketAddr = format!("127.0.0.1:{}", http_port).parse().unwrap();
        let http = crate::core::scanner::ooast::http_server::HttpServer::new(
            http_addr,
            "oast.test.local".to_string(),
            mgr.callback_tx.clone(),
        );

        tokio::spawn(async move {
            let _ = http.run().await;
        });

        // Give server time to start
        tokio::time::sleep(Duration::from_millis(200)).await;

        let token = "aabbccddeeff0011";
        let _url = format!("http://127.0.0.1:{}/test?data=exfil", http_port);

        // Send HTTP callback using reqwest
        let client = reqwest::Client::builder()
            .resolve(
                "aabbccddeeff0011.oast.test.local",
                "127.0.0.1:19876".parse().unwrap(),
            )
            .build()
            .unwrap();

        let resp = client
            .get("http://aabbccddeeff0011.oast.test.local/test?data=exfil")
            .send()
            .await
            .unwrap();

        assert_eq!(resp.status(), 200);

        // Give callback processor time to record
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Verify callback was recorded
        let callbacks = mgr.get_callbacks(token);
        assert_eq!(callbacks.len(), 1);
        assert_eq!(callbacks[0].protocol, "http");
        assert_eq!(callbacks[0].token, token);
        assert_eq!(
            callbacks[0]
                .request_data
                .as_ref()
                .unwrap()
                .query_params
                .get("data")
                .unwrap(),
            "exfil"
        );
    }
}
