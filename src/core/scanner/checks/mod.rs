//! Vulnerability check system for Burpi.
//!
//! This module provides the core infrastructure for vulnerability detection:
//! - `VulnerabilityCheck` trait: Interface that all checks must implement
//! - `CheckRegistry`: Registry of available checks
//! - `base`: Shared functionality (payloads, signatures, context, utils, targets)
//! - `vulnerabilities`: Individual vulnerability detectors
//! - `detectors`: Factory and configuration for detectors

use async_trait::async_trait;
use reqwest::Client;

use crate::shared::error::BurpResult;

use super::crawler::ScanTarget;
use super::findings::Finding;

// Import base modules
pub mod base;

// Import vulnerabilities modules
pub mod vulnerabilities;

// Re-export commonly used items
pub use base::{
    analyze_html_context, assess_xss_risk, build_query_string, contains_all, contains_any, context,
    count_occurrences, extract_all_params, extract_domain, extract_params_from_body,
    extract_params_from_url, extract_path, extract_query, find_reflection, generate_mutations,
    get_baseline, is_client_error_status, is_external_url, is_internal_url, is_redirect_status,
    is_safe_content_type, is_server_error_status, is_success_status, normalize_url,
    parse_form_body, payloads, replace_all, replace_form_param, same_base_url, send_post_request,
    send_with_param, signatures, split_into_chunks, targets, truncate, utils, HtmlContext,
    HttpContext, JsContext, ScanTarget as BaseScanTarget, ScanTargetBuilder,
};

// Re-export vulnerability detectors
pub use vulnerabilities::{
    BruteForceCheck, CommandInjectionCheck, CookieSecurityCheck, CorsCheck, CsrfCheck,
    DomIntruderCheck, EndpointDiscoveryCheck, FileUploadCheck, GraphQLCheck, InfoDisclosureCheck,
    InsecureDeserializationCheck, IdorCheck, JwtAnalysisCheck, MethodTamperCheck, NucleiCheck,
    OpenRedirectCheck, PathTraversalCheck, SecurityHeadersCheck, SqlInjectionCheck, SsrfCheck,
    XssCheck,
};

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
            // Check content type
            let is_json = target
                .content_type
                .as_ref()
                .map(|ct| ct.contains("json"))
                .unwrap_or(false);

            if is_json {
                // For JSON bodies, extract parameter names from JSON
                let json_params: Vec<String> = if let Ok(json) =
                    serde_json::from_str::<serde_json::Value>(target.body.as_deref().unwrap())
                {
                    extract_json_params(&json)
                } else {
                    // Fallback to form body parsing
                    target
                        .body
                        .as_deref()
                        .unwrap_or("")
                        .split('&')
                        .filter_map(|pair| {
                            let key = pair.split('=').next()?;
                            Some(urlencoding::decode(key).ok()?.to_string())
                        })
                        .collect()
                };

                self.check_with_params(&target.url, &json_params, client)
                    .await
            } else {
                // Form-encoded body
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
            }
        } else {
            self.check_with_params(&target.url, params, client).await
        }
    }

    /// Run OOAST-based verification (optional, for checks that support it).
    /// Default implementation returns empty (no OOAST support).
    async fn check_ooast(
        &self,
        _url: &str,
        _params: &[String],
        _client: &Client,
        _ooast: &dyn crate::core::scanner::ooast::OoastManager,
    ) -> BurpResult<Vec<Finding>> {
        Ok(Vec::new())
    }
}

/// Registry of available vulnerability checks.
pub struct CheckRegistry {
    checks: Vec<Box<dyn VulnerabilityCheck>>,
}

/// Extract parameter names from a JSON value recursively.
fn extract_json_params(json: &serde_json::Value) -> Vec<String> {
    let mut params = Vec::new();

    match json {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                params.push(key.clone());
                params.extend(extract_json_params(value));
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                params.extend(extract_json_params(item));
            }
        }
        _ => {}
    }

    params
}

impl CheckRegistry {
    pub fn new() -> Self {
        Self { checks: Vec::new() }
    }

    pub fn with_defaults() -> Self {
        let mut registry = Self::new();

        // Register all vulnerability detectors
        registry.register(Box::new(vulnerabilities::XssCheck));
        registry.register(Box::new(vulnerabilities::SqlInjectionCheck));
        registry.register(Box::new(vulnerabilities::OpenRedirectCheck));
        registry.register(Box::new(vulnerabilities::SecurityHeadersCheck));
        registry.register(Box::new(vulnerabilities::InfoDisclosureCheck));
        registry.register(Box::new(vulnerabilities::EndpointDiscoveryCheck));
        registry.register(Box::new(vulnerabilities::CsrfCheck));
        registry.register(Box::new(vulnerabilities::SsrfCheck));
        registry.register(Box::new(vulnerabilities::CommandInjectionCheck));
        registry.register(Box::new(vulnerabilities::PathTraversalCheck));
        registry.register(Box::new(vulnerabilities::CookieSecurityCheck));
        registry.register(Box::new(vulnerabilities::CorsCheck));
        registry.register(Box::new(vulnerabilities::MethodTamperCheck));
        registry.register(Box::new(vulnerabilities::DomIntruderCheck));
        registry.register(Box::new(vulnerabilities::InsecureDeserializationCheck));
        registry.register(Box::new(vulnerabilities::FileUploadCheck));
        registry.register(Box::new(vulnerabilities::BruteForceCheck));
        registry.register(Box::new(vulnerabilities::GraphQLCheck));
        registry.register(Box::new(vulnerabilities::JwtAnalysisCheck));
        registry.register(Box::new(vulnerabilities::IdorCheck));
        registry.register(Box::new(vulnerabilities::MassAssignmentCheck));
        registry.register(Box::new(vulnerabilities::XxeCheck));

        // Note: Nuclei is NOT registered by default because it requires an external binary.
        // Use CheckRegistry::with_nuclei() or register manually.
        registry
    }

    /// Create a registry with all default checks PLUS nuclei (requires nuclei binary in PATH).
    pub fn with_nuclei(nuclei_config: vulnerabilities::NucleiCheck) -> Self {
        let mut registry = Self::with_defaults();
        registry.register(Box::new(nuclei_config));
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
                            payload: Some("'\n".to_string()),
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
    fn registry_with_defaults_has_20() {
        let reg = CheckRegistry::with_defaults();
        assert_eq!(reg.len(), 22);
        let names: Vec<&str> = reg.list_checks().iter().map(|(n, _)| *n).collect();
        assert!(names.contains(&"xss"));
        assert!(names.contains(&"sqli"));
        assert!(names.contains(&"redirect"));
        assert!(names.contains(&"headers"));
        assert!(names.contains(&"info_disc"));
        assert!(names.contains(&"endpoints"));
        assert!(names.contains(&"csrf"));
        assert!(names.contains(&"ssrf"));
        assert!(names.contains(&"cmd_inj"));
        assert!(names.contains(&"path_traversal"));
        assert!(names.contains(&"cookie_security"));
        assert!(names.contains(&"cors"));
        assert!(names.contains(&"method_tamper"));
        assert!(names.contains(&"insecure_deserialization"));
        assert!(names.contains(&"file_upload"));
        assert!(names.contains(&"brute_force"));
        assert!(names.contains(&"graphql"));
        assert!(names.contains(&"jwt"));
        assert!(names.contains(&"idor"));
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
