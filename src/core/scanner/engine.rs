use std::sync::Arc;

use reqwest::Client;
use tokio::sync::Semaphore;
use tracing::{debug, info};

use crate::shared::config::ScannerConfig;
use crate::shared::error::BurpResult;

use super::checks::CheckRegistry;
use super::crawler::{self, ScanTarget};
use super::findings::Finding;

pub struct ScanEngine {
    config: ScannerConfig,
    registry: CheckRegistry,
    client: Client,
}

impl ScanEngine {
    pub fn new(config: ScannerConfig) -> BurpResult<Self> {
        let mut builder = Client::builder()
            .user_agent(&config.user_agent)
            .timeout(std::time::Duration::from_millis(config.timeout_ms))
            .danger_accept_invalid_certs(true);

        if !config.follow_redirects {
            builder = builder.redirect(reqwest::redirect::Policy::none());
        }

        // Inject cookies into all requests when provided
        if let Some(ref cookie) = config.cookie {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(
                reqwest::header::COOKIE,
                reqwest::header::HeaderValue::from_str(cookie)
                    .map_err(|e| crate::shared::error::BurpError::Connection(e.to_string()))?,
            );
            builder = builder.default_headers(headers);
        }

        let client = builder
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

    pub fn registry_mut(&mut self) -> &mut CheckRegistry {
        &mut self.registry
    }

    pub fn config(&self) -> &ScannerConfig {
        &self.config
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub async fn scan(&self, target_url: &str) -> BurpResult<ScanResult> {
        info!("Starting scan against: {}", target_url);
        let start = std::time::Instant::now();

        let enabled_checks: Vec<String> = self.config.enabled_checks.to_vec();
        let checks = self.registry.get_enabled(&enabled_checks);

        info!("Running {} checks", checks.len());

        // Phase 1: Crawl to discover URLs and forms
        let max_urls = 50; // Safety limit
        let targets = if self.config.depth > 0 {
            info!("Crawling up to depth {}...", self.config.depth);
            crawler::crawl_site(target_url, &self.client, self.config.depth, max_urls).await
        } else {
            // Single URL mode — still extract forms from the page
            let (links, forms) = crawler::crawl_page(target_url, &self.client, "").await;
            let mut targets: Vec<ScanTarget> = links
                .into_iter()
                .map(|url| ScanTarget {
                    url,
                    method: "GET".to_string(),
                    body: None,
                    content_type: None,
                    source: "link".to_string(),
                    params: Vec::new(),
                })
                .collect();
            let form_targets = crawler::forms_to_targets(&forms);
            targets.extend(form_targets);
            // Always include the original URL
            targets.insert(
                0,
                ScanTarget {
                    url: target_url.to_string(),
                    method: "GET".to_string(),
                    body: None,
                    content_type: None,
                    source: "original".to_string(),
                    params: Vec::new(),
                },
            );
            targets
        };

        let total_targets = targets.len();
        info!("Discovered {} scan targets (URLs + forms)", total_targets);

        // Phase 2: Run checks against all targets
        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrent_requests));
        let mut all_findings = Vec::new();

        // Per-check timeout: 120 seconds max per check per target
        let check_timeout = std::time::Duration::from_secs(120);

        // Separate param-based checks from non-param checks
        let param_checks: Vec<_> = checks.iter().filter(|c| c.needs_params()).collect();
        let non_param_checks: Vec<_> = checks.iter().filter(|c| !c.needs_params()).collect();

        // Run non-param checks (headers, endpoints, info_disc) once per unique URL
        let mut tested_urls = std::collections::HashSet::new();
        for check in &non_param_checks {
            let _permit = semaphore.clone().acquire_owned().await.unwrap();
            let check_name = check.name().to_string();

            for target in &targets {
                if !tested_urls.insert(target.url.clone()) {
                    continue; // Already tested this URL for non-param checks
                }

                let url = target.url.clone();
                let client = self.client.clone();

                let check_fut = async { check.check(&url, &client).await };

                match tokio::time::timeout(check_timeout, check_fut).await {
                    Ok(Ok(findings)) => {
                        all_findings.extend(findings);
                    }
                    Ok(Err(e)) => {
                        debug!("Check '{}' error on {}: {}", check_name, url, e);
                    }
                    Err(_) => {
                        info!("Check '{}' timed out on {}", check_name, url);
                    }
                }
            }
        }

        // Run param-based checks (xss, sqli) against each target
        for check in &param_checks {
            let _permit = semaphore.clone().acquire_owned().await.unwrap();
            let check_name = check.name().to_string();

            for target in &targets {
                let client = self.client.clone();
                let target_clone = target.clone();
                let check_ref = &check;

                let check_fut = async {
                    check_ref
                        .check_with_target(&target_clone, &[], &client)
                        .await
                };

                match tokio::time::timeout(check_timeout, check_fut).await {
                    Ok(Ok(findings)) => {
                        if !findings.is_empty() {
                            debug!(
                                "Check '{}' found {} vulns on {}",
                                check_name,
                                findings.len(),
                                target.url
                            );
                        }
                        all_findings.extend(findings);
                    }
                    Ok(Err(e)) => {
                        debug!("Check '{}' error on {}: {}", check_name, target.url, e);
                    }
                    Err(_) => {
                        debug!("Check '{}' timed out on {}", check_name, target.url);
                    }
                }
            }
        }

        // Deduplicate: keep one finding per (url, parameter, vuln_type, title) combo
        let mut seen = std::collections::HashSet::new();
        all_findings.retain(|f| {
            let key = (
                f.url.clone(),
                f.parameter.clone(),
                format!("{:?}", f.vulnerability_type),
                f.title.clone(),
            );
            seen.insert(key)
        });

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
            parameters_found: total_targets,
        })
    }
}

/// Discover parameters from URL and common parameter lists.
///
/// If the URL already has query parameters and `force_discover` is false,
/// only the URL's own parameters are returned.
/// If `force_discover` is true, common params are always appended.
pub fn discover_params(url: &str, force_discover: bool) -> Vec<String> {
    let mut params = Vec::new();

    if let Ok(parsed) = url::Url::parse(url) {
        for (key, _) in parsed.query_pairs() {
            let k = key.to_string();
            if !params.contains(&k) {
                params.push(k);
            }
        }
    }

    // Only add common params if URL has no existing params OR force_discover is true
    if params.is_empty() || force_discover {
        let common_params = &[
            "id", "page", "search", "q", "query", "user", "name", "email", "file", "path", "url",
            "redirect", "callback", "action", "cmd", "type", "format", "lang", "debug",
        ];

        for param in common_params {
            if !params.contains(&param.to_string()) {
                params.push(param.to_string());
            }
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
        let params = discover_params("http://example.com/?id=1&name=test", false);
        assert!(params.contains(&"id".to_string()));
        assert!(params.contains(&"name".to_string()));
    }

    #[test]
    fn discover_params_no_query_no_force() {
        let params = discover_params("http://example.com/", false);
        assert!(params.contains(&"id".to_string()));
        assert!(params.contains(&"search".to_string()));
    }

    #[test]
    fn discover_params_with_existing_no_force() {
        let params = discover_params("http://example.com/?id=1", false);
        // URL already has params, no force -> only URL params
        assert_eq!(params.len(), 1);
        assert!(params.contains(&"id".to_string()));
    }

    #[test]
    fn discover_params_with_existing_force() {
        let params = discover_params("http://example.com/?id=1", true);
        // URL has params but force=true -> URL params + common params
        assert!(params.len() > 1);
        assert!(params.contains(&"id".to_string()));
        assert!(params.contains(&"page".to_string()));
    }

    #[test]
    fn discover_params_no_duplicates() {
        let params = discover_params("http://example.com/?id=1&id=2", false);
        let id_count = params.iter().filter(|p| *p == "id").count();
        assert_eq!(id_count, 1);
    }

    #[test]
    fn discover_params_invalid_url() {
        let params = discover_params("not-a-url", false);
        assert!(params.len() >= 19);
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
            method: "GET".into(),
            data: None,
            content_type: None,
            discover_params: false,
            cookie: None,
            depth: 0,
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
            method: "GET".into(),
            data: None,
            content_type: None,
            discover_params: false,
            cookie: None,
            depth: 0,
        };
        let engine = ScanEngine::new(config).unwrap();
        assert_eq!(engine.registry().len(), 22);
    }
}
