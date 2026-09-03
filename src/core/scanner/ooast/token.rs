use parking_lot::RwLock;
use rand::Rng;
use std::collections::HashMap;
use std::sync::Arc;

use super::{OoastCallback, OoastStats};

/// Generates and tracks OOAST tokens.
pub struct TokenManager {
    base_domain: String,
    callbacks: Arc<RwLock<HashMap<String, Vec<OoastCallback>>>>,
}

impl TokenManager {
    pub fn new(base_domain: &str) -> Self {
        Self {
            base_domain: base_domain.to_string(),
            callbacks: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Generate a random token (16 hex chars).
    pub fn generate_token() -> String {
        let mut rng = rand::thread_rng();
        let bytes: Vec<u8> = (0..8).map(|_| rng.gen::<u8>()).collect();
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// Build a subdomain from a token: `<token>.<base_domain>`
    pub fn subdomain(&self, token: &str) -> String {
        format!("{}.{}", token, self.base_domain)
    }

    /// Build a full HTTP URL from a token.
    pub fn url(&self, token: &str, path: &str) -> String {
        let path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{}", path)
        };
        format!("http://{}{}", self.subdomain(token), path)
    }

    /// Record a callback for a token.
    pub fn record_callback(&self, callback: OoastCallback) {
        let mut callbacks = self.callbacks.write();
        callbacks
            .entry(callback.token.clone())
            .or_default()
            .push(callback);
    }

    /// Get all callbacks for a token.
    pub fn get_callbacks(&self, token: &str) -> Vec<OoastCallback> {
        let callbacks = self.callbacks.read();
        callbacks.get(token).cloned().unwrap_or_default()
    }

    /// Get stats for a token.
    pub fn get_stats(&self, token: &str) -> OoastStats {
        let callbacks = self.get_callbacks(token);
        let total = callbacks.len();
        let dns = callbacks.iter().filter(|c| c.protocol == "dns").count();
        let http = callbacks.iter().filter(|c| c.protocol == "http").count();
        let https = callbacks.iter().filter(|c| c.protocol == "https").count();
        let first = callbacks.iter().map(|c| c.timestamp).min();
        let last = callbacks.iter().map(|c| c.timestamp).max();

        OoastStats {
            token: token.to_string(),
            total_callbacks: total,
            dns_callbacks: dns,
            http_callbacks: http,
            https_callbacks: https,
            first_callback: first,
            last_callback: last,
            callbacks,
        }
    }

    /// Check if a hostname belongs to our OOAST domain and extract the token.
    pub fn extract_token(&self, hostname: &str) -> Option<String> {
        let suffix = format!(".{}", self.base_domain);
        if hostname.ends_with(&suffix) {
            let token_len = hostname.len() - suffix.len();
            let token = &hostname[..token_len];
            if token.len() == 16 && token.chars().all(|c| c.is_ascii_hexdigit()) {
                Some(token.to_string())
            } else {
                None
            }
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_token_returns_16_hex_chars() {
        let token = TokenManager::generate_token();
        assert_eq!(token.len(), 16);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn generate_token_unique() {
        let t1 = TokenManager::generate_token();
        let t2 = TokenManager::generate_token();
        assert_ne!(t1, t2);
    }

    #[test]
    fn subdomain_format() {
        let tm = TokenManager::new("oast.burpi.local");
        assert_eq!(
            tm.subdomain("abc123def4567890"),
            "abc123def4567890.oast.burpi.local"
        );
    }

    #[test]
    fn url_format() {
        let tm = TokenManager::new("oast.burpi.local");
        assert_eq!(
            tm.url("abc123def4567890", "/callback"),
            "http://abc123def4567890.oast.burpi.local/callback"
        );
    }

    #[test]
    fn url_format_without_leading_slash() {
        let tm = TokenManager::new("oast.burpi.local");
        assert_eq!(
            tm.url("abc123def4567890", "callback"),
            "http://abc123def4567890.oast.burpi.local/callback"
        );
    }

    #[test]
    fn extract_token_valid() {
        let tm = TokenManager::new("oast.burpi.local");
        assert_eq!(
            tm.extract_token("abc123def4567890.oast.burpi.local"),
            Some("abc123def4567890".to_string())
        );
    }

    #[test]
    fn extract_token_wrong_domain() {
        let tm = TokenManager::new("oast.burpi.local");
        assert_eq!(tm.extract_token("abc123def4567890.evil.com"), None);
    }

    #[test]
    fn extract_token_invalid_hex() {
        let tm = TokenManager::new("oast.burpi.local");
        assert_eq!(tm.extract_token("xyz123def4567890.oast.burpi.local"), None);
    }

    #[test]
    fn extract_token_wrong_length() {
        let tm = TokenManager::new("oast.burpi.local");
        assert_eq!(tm.extract_token("abc123.oast.burpi.local"), None);
    }

    #[test]
    fn record_and_get_callbacks() {
        let tm = TokenManager::new("oast.burpi.local");
        let token = "abc123def4567890";

        let cb = OoastCallback {
            token: token.to_string(),
            protocol: "dns".to_string(),
            remote_ip: "127.0.0.1:12345".parse().unwrap(),
            request_data: None,
            dns_record_type: Some("A".to_string()),
            dns_query_name: Some(format!("{}.oast.burpi.local", token)),
            timestamp: chrono::Utc::now(),
        };

        tm.record_callback(cb);
        let callbacks = tm.get_callbacks(token);
        assert_eq!(callbacks.len(), 1);
        assert_eq!(callbacks[0].protocol, "dns");
    }

    #[test]
    fn stats_tracking() {
        let tm = TokenManager::new("oast.burpi.local");
        let token = "abc123def4567890";

        for i in 0..5 {
            let protocol = if i % 2 == 0 { "dns" } else { "http" };
            tm.record_callback(OoastCallback {
                token: token.to_string(),
                protocol: protocol.to_string(),
                remote_ip: "127.0.0.1:12345".parse().unwrap(),
                request_data: None,
                dns_record_type: if protocol == "dns" {
                    Some("A".to_string())
                } else {
                    None
                },
                dns_query_name: None,
                timestamp: chrono::Utc::now(),
            });
        }

        let stats = tm.get_stats(token);
        assert_eq!(stats.total_callbacks, 5);
        assert_eq!(stats.dns_callbacks, 3);
        assert_eq!(stats.http_callbacks, 2);
        assert!(stats.first_callback.is_some());
        assert!(stats.last_callback.is_some());
    }

    #[test]
    fn get_callbacks_empty_token() {
        let tm = TokenManager::new("oast.burpi.local");
        assert!(tm.get_callbacks("nonexistent").is_empty());
    }
}
