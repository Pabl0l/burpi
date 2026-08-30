use async_trait::async_trait;
use reqwest::Client;

use crate::shared::error::BurpResult;

use super::crawler::ScanTarget;
use super::findings::Finding;

pub mod endpoints;
pub mod headers;
pub mod info_disc;
pub mod redirect;
pub mod sqli;
pub mod xss;

/// Trait that every vulnerability check must implement.
#[async_trait]
pub trait VulnerabilityCheck: Send + Sync {
    /// Check name (e.g. "xss", "sqli").
    fn name(&self) -> &str;

    /// Human-readable description.
    fn description(&self) -> &str;

    /// Vulnerability types this check can detect.
    fn vulnerability_types(&self) -> Vec<super::findings::VulnerabilityType>;

    /// Run the check against a URL (no params needed).
    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>>;

    /// Whether this check requires detected parameters to be useful.
    fn needs_params(&self) -> bool {
        false
    }

    /// Run the check with pre-detected parameters.
    async fn check_with_params(
        &self,
        url: &str,
        _params: &[String],
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        self.check(url, client).await
    }

    /// Run the check against a full scan target (URL + method + body).
    /// Default implementation delegates to check_with_params for GET targets.
    async fn check_with_target(
        &self,
        target: &ScanTarget,
        params: &[String],
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        if target.method == "POST" && target.body.as_deref().is_some_and(|b| !b.is_empty()) {
            // For POST targets, extract param names from the body
            let post_params: Vec<String> = target
                .body
                .as_deref()
                .unwrap_or("")
                .split('&')
                .filter_map(|pair| {
                    let key = pair.split('=').next()?;
                    Some(urlencoding::decode(key).ok()?.to_string())
                })
                .collect();
            self.check_with_params(&target.url, &post_params, client)
                .await
        } else {
            self.check_with_params(&target.url, params, client).await
        }
    }
}

/// Registry of available vulnerability checks.
pub struct CheckRegistry {
    checks: Vec<Box<dyn VulnerabilityCheck>>,
}

impl CheckRegistry {
    pub fn new() -> Self {
        Self { checks: Vec::new() }
    }

    pub fn with_defaults() -> Self {
        let mut registry = Self::new();
        registry.register(Box::new(xss::XssCheck));
        registry.register(Box::new(sqli::SqlInjectionCheck));
        registry.register(Box::new(redirect::OpenRedirectCheck));
        registry.register(Box::new(headers::SecurityHeadersCheck));
        registry.register(Box::new(info_disc::InfoDisclosureCheck));
        registry.register(Box::new(endpoints::EndpointDiscoveryCheck));
        registry
    }

    pub fn register(&mut self, check: Box<dyn VulnerabilityCheck>) {
        self.checks.push(check);
    }

    pub fn get_enabled(&self, enabled_names: &[String]) -> Vec<&dyn VulnerabilityCheck> {
        self.checks
            .iter()
            .filter(|c| enabled_names.iter().any(|n| n == c.name()))
            .map(|c| c.as_ref())
            .collect()
    }

    pub fn list_checks(&self) -> Vec<(&str, &str)> {
        self.checks
            .iter()
            .map(|c| (c.name(), c.description()))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.checks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.checks.is_empty()
    }
}

impl Default for CheckRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scanner::findings::{
        Confidence, Evidence, Finding, Severity, VulnerabilityType,
    };

    // ── Mock check ─────────────────────────────────────────────

    struct MockCheck {
        name: String,
        findings_count: usize,
    }

    #[async_trait]
    impl VulnerabilityCheck for MockCheck {
        fn name(&self) -> &str {
            &self.name
        }

        fn description(&self) -> &str {
            "Mock check for testing"
        }

        fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
            vec![VulnerabilityType::XssReflected]
        }

        async fn check(&self, _url: &str, _client: &Client) -> BurpResult<Vec<Finding>> {
            Ok((0..self.findings_count)
                .map(|i| {
                    Finding::new(
                        VulnerabilityType::XssReflected,
                        Severity::High,
                        Confidence::Firm,
                        format!("Mock finding {}", i),
                        "http://mock.example.com".into(),
                        Evidence {
                            request: "GET /".into(),
                            response: "200".into(),
                            response_snippet: None,
                            payload: None,
                            highlighting: None,
                        },
                    )
                })
                .collect())
        }
    }

    struct ParamCheck;

    #[async_trait]
    impl VulnerabilityCheck for ParamCheck {
        fn name(&self) -> &str {
            "param_check"
        }

        fn description(&self) -> &str {
            "Check that needs params"
        }

        fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
            vec![VulnerabilityType::SqlInjection]
        }

        fn needs_params(&self) -> bool {
            true
        }

        async fn check(&self, _url: &str, _client: &Client) -> BurpResult<Vec<Finding>> {
            Ok(Vec::new())
        }

        async fn check_with_params(
            &self,
            _url: &str,
            params: &[String],
            _client: &Client,
        ) -> BurpResult<Vec<Finding>> {
            Ok(params
                .iter()
                .map(|p| {
                    Finding::new(
                        VulnerabilityType::SqlInjection,
                        Severity::Critical,
                        Confidence::Certain,
                        format!("SQLi in {}", p),
                        "http://mock.example.com".into(),
                        Evidence {
                            request: format!("GET /?{}='", p),
                            response: "500".into(),
                            response_snippet: None,
                            payload: Some("'".into()),
                            highlighting: None,
                        },
                    )
                })
                .collect())
        }
    }

    // ── CheckRegistry tests ────────────────────────────────────

    #[test]
    fn registry_new_is_empty() {
        let reg = CheckRegistry::new();
        assert!(reg.is_empty());
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn registry_register_one() {
        let mut reg = CheckRegistry::new();
        reg.register(Box::new(MockCheck {
            name: "test".into(),
            findings_count: 0,
        }));
        assert_eq!(reg.len(), 1);
        assert!(!reg.is_empty());
    }

    #[test]
    fn registry_list_checks() {
        let mut reg = CheckRegistry::new();
        reg.register(Box::new(MockCheck {
            name: "xss".into(),
            findings_count: 0,
        }));
        reg.register(Box::new(MockCheck {
            name: "sqli".into(),
            findings_count: 0,
        }));
        let list = reg.list_checks();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|(n, _)| *n == "xss"));
        assert!(list.iter().any(|(n, _)| *n == "sqli"));
    }

    #[test]
    fn registry_get_enabled_filter() {
        let mut reg = CheckRegistry::new();
        reg.register(Box::new(MockCheck {
            name: "xss".into(),
            findings_count: 1,
        }));
        reg.register(Box::new(MockCheck {
            name: "sqli".into(),
            findings_count: 2,
        }));
        reg.register(Box::new(MockCheck {
            name: "headers".into(),
            findings_count: 3,
        }));

        let enabled = reg.get_enabled(&["xss".into(), "headers".into()]);
        assert_eq!(enabled.len(), 2);
        assert!(enabled.iter().any(|c| c.name() == "xss"));
        assert!(enabled.iter().any(|c| c.name() == "headers"));
        assert!(!enabled.iter().any(|c| c.name() == "sqli"));
    }

    #[test]
    fn registry_get_enabled_empty() {
        let mut reg = CheckRegistry::new();
        reg.register(Box::new(MockCheck {
            name: "xss".into(),
            findings_count: 0,
        }));
        let enabled = reg.get_enabled(&[]);
        assert!(enabled.is_empty());
    }

    #[test]
    fn registry_get_enabled_no_match() {
        let mut reg = CheckRegistry::new();
        reg.register(Box::new(MockCheck {
            name: "xss".into(),
            findings_count: 0,
        }));
        let enabled = reg.get_enabled(&["sqli".into()]);
        assert!(enabled.is_empty());
    }

    #[test]
    fn registry_default_is_empty() {
        let reg = CheckRegistry::default();
        assert!(reg.is_empty());
    }

    #[test]
    fn registry_with_defaults_has_6() {
        let reg = CheckRegistry::with_defaults();
        assert_eq!(reg.len(), 6);
        let names: Vec<&str> = reg.list_checks().iter().map(|(n, _)| *n).collect();
        assert!(names.contains(&"xss"));
        assert!(names.contains(&"sqli"));
        assert!(names.contains(&"redirect"));
        assert!(names.contains(&"headers"));
        assert!(names.contains(&"info_disc"));
        assert!(names.contains(&"endpoints"));
    }

    // ── Mock check behavior ────────────────────────────────────

    #[tokio::test]
    async fn mock_check_returns_findings() {
        let check = MockCheck {
            name: "test".into(),
            findings_count: 3,
        };
        let client = Client::new();
        let findings = check.check("http://example.com", &client).await.unwrap();
        assert_eq!(findings.len(), 3);
    }

    #[tokio::test]
    async fn mock_check_empty() {
        let check = MockCheck {
            name: "test".into(),
            findings_count: 0,
        };
        let client = Client::new();
        let findings = check.check("http://example.com", &client).await.unwrap();
        assert!(findings.is_empty());
    }

    // ── ParamCheck tests ───────────────────────────────────────

    #[test]
    fn param_check_needs_params() {
        let check = ParamCheck;
        assert!(check.needs_params());
    }

    #[tokio::test]
    async fn param_check_with_params() {
        let check = ParamCheck;
        let client = Client::new();
        let findings = check
            .check_with_params("http://example.com", &["id".into(), "user".into()], &client)
            .await
            .unwrap();
        assert_eq!(findings.len(), 2);
    }

    #[tokio::test]
    async fn param_check_without_params_returns_empty() {
        let check = ParamCheck;
        let client = Client::new();
        let findings = check.check("http://example.com", &client).await.unwrap();
        assert!(findings.is_empty());
    }
}
