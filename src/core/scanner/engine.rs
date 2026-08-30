use std::sync::Arc;

use reqwest::Client;
use tokio::sync::Semaphore;
use tracing::{debug, info};

use crate::shared::config::ScannerConfig;
use crate::shared::error::BurpResult;

use super::checks::CheckRegistry;
use super::findings::Finding;

pub struct ScanEngine {
    config: ScannerConfig,
    registry: CheckRegistry,
    client: Client,
}

impl ScanEngine {
    pub fn new(config: ScannerConfig) -> BurpResult<Self> {
        let client = Client::builder()
            .user_agent(&config.user_agent)
            .timeout(std::time::Duration::from_millis(config.timeout_ms))
            .danger_accept_invalid_certs(true)
            .build()
            .map_err(|e| crate::shared::error::BurpError::Connection(e.to_string()))?;

        Ok(Self {
            config,
            registry: CheckRegistry::with_defaults(),
            client,
        })
    }

    pub fn registry(&self) -> &CheckRegistry {
        &self.registry
    }

    pub fn config(&self) -> &ScannerConfig {
        &self.config
    }

    pub async fn scan(&self, target_url: &str) -> BurpResult<ScanResult> {
        info!("Starting scan against: {}", target_url);
        let start = std::time::Instant::now();

        let params = discover_params(target_url);
        debug!("Discovered {} parameters", params.len());

        let enabled_checks: Vec<String> = self.config.enabled_checks.to_vec();
        let checks = self.registry.get_enabled(&enabled_checks);

        info!("Running {} checks", checks.len());

        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrent_requests));
        let mut all_findings = Vec::new();

        for check in &checks {
            let _permit = semaphore.clone().acquire_owned().await.unwrap();
            let check_name = check.name().to_string();

            let findings = if check.needs_params() && !params.is_empty() {
                check
                    .check_with_params(target_url, &params, &self.client)
                    .await?
            } else {
                check.check(target_url, &self.client).await?
            };

            debug!(
                "Check '{}' found {} vulnerabilities",
                check_name,
                findings.len()
            );
            all_findings.extend(findings);
        }

        let elapsed = start.elapsed();
        info!(
            "Scan completed in {:.2}s: {} findings",
            elapsed.as_secs_f64(),
            all_findings.len()
        );

        Ok(ScanResult {
            target: target_url.to_string(),
            findings: all_findings,
            duration: elapsed,
            checks_run: checks.len(),
            parameters_found: params.len(),
        })
    }
}

pub fn discover_params(url: &str) -> Vec<String> {
    let mut params = Vec::new();

    if let Ok(parsed) = url::Url::parse(url) {
        for (key, _) in parsed.query_pairs() {
            let k = key.to_string();
            if !params.contains(&k) {
                params.push(k);
            }
        }
    }

    let common_params = &[
        "id", "page", "search", "q", "query", "user", "name", "email", "file", "path", "url",
        "redirect", "callback", "action", "cmd", "type", "format", "lang", "debug",
    ];

    for param in common_params {
        if !params.contains(&param.to_string()) {
            params.push(param.to_string());
        }
    }

    params
}

#[derive(Debug)]
pub struct ScanResult {
    pub target: String,
    pub findings: Vec<Finding>,
    pub duration: std::time::Duration,
    pub checks_run: usize,
    pub parameters_found: usize,
}

impl ScanResult {
    pub fn by_severity(&self) -> std::collections::HashMap<String, Vec<&Finding>> {
        let mut map = std::collections::HashMap::new();
        for finding in &self.findings {
            let key = finding.severity.to_string();
            map.entry(key).or_insert_with(Vec::new).push(finding);
        }
        map
    }

    pub fn summary(&self) -> String {
        let by_severity = self.by_severity();
        let mut summary = format!(
            "\n=== Scan Results for {} ===\n\
             Duration: {:.2}s\n\
             Checks run: {}\n\
             Parameters found: {}\n\
             Total findings: {}\n\n",
            self.target,
            self.duration.as_secs_f64(),
            self.checks_run,
            self.parameters_found,
            self.findings.len()
        );

        for severity in &["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] {
            if let Some(findings) = by_severity.get(*severity) {
                summary.push_str(&format!("  {}: {}\n", severity, findings.len()));
            }
        }

        summary
    }
}

#[cfg(test)]
mod tests {
    use super::super::findings::{Confidence, Severity, VulnerabilityType};
    use super::*;

    // ── discover_params ────────────────────────────────────────

    #[test]
    fn discover_params_from_url() {
        let params = discover_params("http://example.com/?id=1&name=test");
        assert!(params.contains(&"id".to_string()));
        assert!(params.contains(&"name".to_string()));
    }

    #[test]
    fn discover_params_no_query() {
        let params = discover_params("http://example.com/");
        // Should still have common params
        assert!(params.contains(&"id".to_string()));
        assert!(params.contains(&"search".to_string()));
    }

    #[test]
    fn discover_params_common_added() {
        let params = discover_params("http://example.com/?id=1");
        assert!(params.contains(&"page".to_string()));
        assert!(params.contains(&"search".to_string()));
        assert!(params.contains(&"q".to_string()));
    }

    #[test]
    fn discover_params_no_duplicates() {
        let params = discover_params("http://example.com/?id=1&id=2");
        let id_count = params.iter().filter(|p| *p == "id").count();
        assert_eq!(id_count, 1);
    }

    #[test]
    fn discover_params_invalid_url() {
        let params = discover_params("not-a-url");
        // Should still have common params
        assert!(!params.is_empty());
    }

    #[test]
    fn discover_params_always_has_common() {
        let params = discover_params("http://any.site.com/path");
        assert!(params.len() >= 19); // 19 common params
    }

    // ── ScanResult ─────────────────────────────────────────────

    fn make_finding(severity: Severity, vuln_type: VulnerabilityType) -> Finding {
        Finding::new(
            vuln_type,
            severity,
            Confidence::Firm,
            "Test finding".into(),
            "http://example.com".into(),
            super::super::findings::Evidence {
                request: "GET /".into(),
                response: "200".into(),
                response_snippet: None,
                payload: None,
                highlighting: None,
            },
        )
    }

    #[test]
    fn scan_result_by_severity_empty() {
        let result = ScanResult {
            target: "http://example.com".into(),
            findings: Vec::new(),
            duration: std::time::Duration::from_secs(1),
            checks_run: 5,
            parameters_found: 10,
        };
        let by_sev = result.by_severity();
        assert!(by_sev.is_empty());
    }

    #[test]
    fn scan_result_by_severity_groups() {
        let result = ScanResult {
            target: "http://example.com".into(),
            findings: vec![
                make_finding(Severity::High, VulnerabilityType::XssReflected),
                make_finding(Severity::High, VulnerabilityType::SqlInjection),
                make_finding(Severity::Medium, VulnerabilityType::MissingSecurityHeader),
                make_finding(Severity::Critical, VulnerabilityType::OpenRedirect),
            ],
            duration: std::time::Duration::from_secs(2),
            checks_run: 5,
            parameters_found: 10,
        };
        let by_sev = result.by_severity();
        assert_eq!(by_sev.get("HIGH").unwrap().len(), 2);
        assert_eq!(by_sev.get("MEDIUM").unwrap().len(), 1);
        assert_eq!(by_sev.get("CRITICAL").unwrap().len(), 1);
    }

    #[test]
    fn scan_result_summary_contains_target() {
        let result = ScanResult {
            target: "http://target.com".into(),
            findings: Vec::new(),
            duration: std::time::Duration::from_millis(500),
            checks_run: 3,
            parameters_found: 5,
        };
        let summary = result.summary();
        assert!(summary.contains("http://target.com"));
        assert!(summary.contains("Checks run: 3"));
        assert!(summary.contains("Parameters found: 5"));
        assert!(summary.contains("Total findings: 0"));
    }

    #[test]
    fn scan_result_summary_with_findings() {
        let result = ScanResult {
            target: "http://target.com".into(),
            findings: vec![
                make_finding(Severity::High, VulnerabilityType::XssReflected),
                make_finding(Severity::Low, VulnerabilityType::InformationDisclosure),
            ],
            duration: std::time::Duration::from_secs(1),
            checks_run: 5,
            parameters_found: 10,
        };
        let summary = result.summary();
        assert!(summary.contains("HIGH: 1"));
        assert!(summary.contains("LOW: 1"));
        assert!(summary.contains("Total findings: 2"));
    }

    // ── ScanEngine::new ────────────────────────────────────────

    #[test]
    fn scan_engine_new() {
        let config = ScannerConfig {
            max_concurrent_requests: 5,
            timeout_ms: 5000,
            user_agent: "TestAgent/1.0".into(),
            follow_redirects: true,
            max_redirect_depth: 3,
            enabled_checks: vec!["xss".into()],
        };
        let engine = ScanEngine::new(config).unwrap();
        assert_eq!(engine.config().max_concurrent_requests, 5);
    }

    #[test]
    fn scan_engine_registry_has_defaults() {
        let config = ScannerConfig {
            max_concurrent_requests: 1,
            timeout_ms: 1000,
            user_agent: "Test".into(),
            follow_redirects: false,
            max_redirect_depth: 1,
            enabled_checks: vec![],
        };
        let engine = ScanEngine::new(config).unwrap();
        assert_eq!(engine.registry().len(), 5);
    }
}
