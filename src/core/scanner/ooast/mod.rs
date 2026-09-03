use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

mod dns_server;
pub(crate) mod http_server;
pub mod manager;
pub mod token;

pub use manager::BuiltInOoastManager;
pub use token::TokenManager;

/// Configuration for the built-in OOAST server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OoastConfig {
    /// Address to bind the DNS server (e.g. "0.0.0.0").
    pub dns_listen_addr: String,
    /// Port for the DNS server.
    pub dns_listen_port: u16,
    /// Address to bind the HTTP callback server.
    pub http_listen_addr: String,
    /// Port for the HTTP callback server.
    pub http_listen_port: u16,
    /// Base domain for OOAST subdomains (e.g. "oast.burpi.local").
    pub base_domain: String,
    /// IP address that DNS will resolve OOAST subdomains to.
    /// Should be the IP where the HTTP server is listening.
    pub callback_ip: String,
    /// Maximum time to wait for a callback.
    pub callback_timeout: Duration,
    /// Maximum number of concurrent OOAST tasks.
    pub max_concurrent: usize,
}

impl Default for OoastConfig {
    fn default() -> Self {
        Self {
            dns_listen_addr: "127.0.0.1".to_string(),
            dns_listen_port: 5354,
            http_listen_addr: "127.0.0.1".to_string(),
            http_listen_port: 8888,
            base_domain: "oast.burpi.local".to_string(),
            callback_ip: "127.0.0.1".to_string(),
            callback_timeout: Duration::from_secs(10),
            max_concurrent: 50,
        }
    }
}

/// Provider for external OOAST services.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OoastProvider {
    BuiltIn,
    BurpCollaborator { host: String, api_key: String },
    Interactsh { server: String, token: String },
}

/// A single callback received by the OOAST server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OoastCallback {
    /// Unique token that identifies this callback.
    pub token: String,
    /// Protocol used (dns, http, https).
    pub protocol: String,
    /// Remote IP that triggered the callback.
    pub remote_ip: SocketAddr,
    /// The full request data (for HTTP callbacks).
    pub request_data: Option<HttpRequestData>,
    /// DNS record type (for DNS callbacks).
    pub dns_record_type: Option<String>,
    /// Queried name (for DNS callbacks).
    pub dns_query_name: Option<String>,
    /// Timestamp of the callback.
    pub timestamp: DateTime<Utc>,
}

/// Parsed HTTP request data from a callback.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequestData {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub query_params: HashMap<String, String>,
    pub body: Option<String>,
    pub source_ip: SocketAddr,
}

/// Statistics for an OOAST token.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OoastStats {
    pub token: String,
    pub total_callbacks: usize,
    pub dns_callbacks: usize,
    pub http_callbacks: usize,
    pub https_callbacks: usize,
    pub first_callback: Option<DateTime<Utc>>,
    pub last_callback: Option<DateTime<Utc>>,
    pub callbacks: Vec<OoastCallback>,
}

/// Trait for OOAST providers (built-in or external).
#[async_trait::async_trait]
pub trait OoastManager: Send + Sync {
    /// Generate a unique subdomain for this scan.
    fn generate_subdomain(&self) -> String;

    /// Build the full OOAST URL for a given token.
    fn build_url(&self, token: &str, path: &str) -> String;

    /// Build the full OOAST hostname for a given token.
    fn build_hostname(&self, token: &str) -> String;

    /// Wait for a callback matching the given token.
    async fn wait_for_callback(&self, token: &str, timeout: Duration) -> Option<OoastCallback>;

    /// Get all callbacks received for a token.
    fn get_callbacks(&self, token: &str) -> Vec<OoastCallback>;

    /// Get statistics for a token.
    fn get_stats(&self, token: &str) -> OoastStats;

    /// Start the OOAST server (if built-in).
    async fn start(&self) -> Result<(), String>;

    /// Stop the OOAST server (if built-in).
    async fn stop(&self);
}
