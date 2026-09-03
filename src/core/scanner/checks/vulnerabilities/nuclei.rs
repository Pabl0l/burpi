use async_trait::async_trait;
use reqwest::Client;
use serde::Deserialize;
use tokio::process::Command;

use crate::shared::error::{BurpError, BurpResult};

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};

/// Configuration for the Nuclei check.
pub struct NucleiCheck {
    /// Path to the nuclei binary (default: "nuclei").
    pub binary_path: String,
    /// Path to custom templates directory (optional).
    pub templates_path: Option<String>,
    /// Severity filter (e.g., "critical,high,medium").
    pub severity_filter: Option<String>,
    /// Tags to include (e.g., "cve,xss,sqli").
    pub tags: Option<String>,
    /// Rate limit (requests per second).
    pub rate_limit: Option<u32>,
    /// Extra arguments to pass to nuclei.
    pub extra_args: Vec<String>,
    /// Cookie header to pass to nuclei via -H flag.
    pub cookie: Option<String>,
}

impl Default for NucleiCheck {
    fn default() -> Self {
        Self {
            binary_path: "nuclei".into(),
            templates_path: None,
            severity_filter: None,
            tags: None,
            rate_limit: None,
            extra_args: Vec::new(),
            cookie: None,
        }
    }
}

/// Nuclei JSON output line (one finding per line).
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct NucleiResult {
    #[serde(rename = "template-id")]
    template_id: String,
    #[serde(rename = "template-url", default)]
    #[allow(dead_code)]
    template_url: Option<String>,
    info: NucleiInfo,
    #[serde(rename = "matched-at")]
    matched_at: String,
    #[serde(default)]
    #[allow(dead_code)]
    extractor_results: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    curl_command: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    matched_line: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct NucleiInfo {
    name: String,
    severity: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    classification: Option<NucleiClassification>,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default, rename = "tags")]
    tags_raw: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct NucleiClassification {
    #[serde(default, rename = "cvss-metrics")]
    cvss_metrics: Option<String>,
    #[serde(default, rename = "cvss-score")]
    cvss_score: Option<f64>,
    #[serde(default, rename = "cwe-id")]
    cwe_id: Option<serde_json::Value>,
    #[serde(default, rename = "cpe")]
    cpe: Option<String>,
}

impl NucleiCheck {
    /// Build the command arguments for nuclei.
    fn build_args(&self, target: &str) -> Vec<String> {
        let mut args = vec![
            "-u".into(),
            target.into(),
            "-jsonl".into(),
            "-silent".into(),
            "-no-color".into(),
        ];

        if let Some(ref templates) = self.templates_path {
            args.push("-t".into());
            args.push(templates.clone());
        }

        if let Some(ref severity) = self.severity_filter {
            args.push("-severity".into());
            args.push(severity.clone());
        }

        if let Some(ref tags) = self.tags {
            args.push("-tags".into());
            args.push(tags.clone());
        }

        if let Some(rate) = self.rate_limit {
            args.push("-rl".into());
            args.push(rate.to_string());
        }

        // Pass cookies to nuclei via header
        if let Some(ref cookie) = self.cookie {
            args.push("-H".into());
            args.push(format!("Cookie: {}", cookie));
        }

        args.extend(self.extra_args.clone());
        args
    }

    /// Parse a single JSON line from nuclei output into a Finding.
    fn parse_result(result: &NucleiResult) -> Finding {
        let severity = match result.info.severity.to_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        };

        let vuln_type = classify_vulnerability(&result.template_id, &result.info.name);

        let cvss_score = result
            .info
            .classification
            .as_ref()
            .and_then(|c| c.cvss_score);

        let cwe_id = result.info.classification.as_ref().and_then(|c| {
            c.cwe_id.as_ref().and_then(|v| match v {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(format!("CWE-{}", n)),
                serde_json::Value::Array(arr) => arr.first().and_then(|v| match v {
                    serde_json::Value::String(s) => Some(s.clone()),
                    serde_json::Value::Number(n) => Some(format!("CWE-{}", n)),
                    _ => None,
                }),
                _ => None,
            })
        });

        let mut finding = Finding::new(
            vuln_type,
            severity,
            Confidence::Certain,
            format!("[Nuclei] {}: {}", result.template_id, result.info.name),
            result.matched_at.clone(),
            Evidence {
                request: format!("nuclei -u {} -t {}", result.matched_at, result.template_id),
                response: result.info.description.clone().unwrap_or_default(),
                response_snippet: None,
                payload: Some(result.template_id.clone()),
                highlighting: None,
            },
        );

        if let Some(ref desc) = result.info.description {
            finding = finding.with_description(desc);
        }

        if let Some(ref remediation) = result.info.remediation {
            finding = finding.with_remediation(remediation);
        }

        if let Some(cwe) = cwe_id {
            finding = finding.with_cwe(&cwe);
        }

        if let Some(cvss) = cvss_score {
            finding = finding.with_cvss(cvss);
        }

        finding = finding.with_references(vec![format!(
            "https://github.com/projectdiscovery/nuclei-templates/blob/main/{}",
            result.template_id
        )]);

        finding
    }
}

/// Classify a nuclei template into a Burpi VulnerabilityType.
fn classify_vulnerability(template_id: &str, name: &str) -> VulnerabilityType {
    let id_lower = template_id.to_lowercase();
    let name_lower = name.to_lowercase();

    if id_lower.contains("xss") || name_lower.contains("xss") {
        VulnerabilityType::XssReflected
    } else if id_lower.contains("sqli") || id_lower.contains("sql-injection") {
        VulnerabilityType::SqlInjection
    } else if id_lower.contains("redirect") || name_lower.contains("redirect") {
        VulnerabilityType::OpenRedirect
    } else if id_lower.contains("header") || name_lower.contains("header") {
        VulnerabilityType::MissingSecurityHeader
    } else if id_lower.contains("cve") {
        VulnerabilityType::InformationDisclosure
    } else if id_lower.contains("default-login") || id_lower.contains("default-pass") {
        VulnerabilityType::SensitiveDataExposure
    } else if id_lower.contains("listing") || name_lower.contains("directory listing") {
        VulnerabilityType::DirectoryListing
    } else if id_lower.contains("backup") || name_lower.contains("backup") {
        VulnerabilityType::BackupFileExposed
    } else if id_lower.contains("debug") || name_lower.contains("debug") {
        VulnerabilityType::DebugModeEnabled
    } else if id_lower.contains("exposure") || name_lower.contains("exposure") {
        VulnerabilityType::SensitiveDataExposure
    } else {
        VulnerabilityType::InformationDisclosure
    }
}

#[async_trait]
impl VulnerabilityCheck for NucleiCheck {
    fn name(&self) -> &str {
        "nuclei"
    }

    fn description(&self) -> &str {
        "Nuclei template-based vulnerability scanner (12,000+ community templates)"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![
            VulnerabilityType::XssReflected,
            VulnerabilityType::SqlInjection,
            VulnerabilityType::OpenRedirect,
            VulnerabilityType::MissingSecurityHeader,
            VulnerabilityType::InformationDisclosure,
            VulnerabilityType::DirectoryListing,
            VulnerabilityType::BackupFileExposed,
            VulnerabilityType::DebugModeEnabled,
            VulnerabilityType::SensitiveDataExposure,
        ]
    }

    async fn check(&self, url: &str, _client: &Client) -> BurpResult<Vec<Finding>> {
        let args = self.build_args(url);

        let output = Command::new(&self.binary_path)
            .args(&args)
            .output()
            .await
            .map_err(|e| BurpError::CheckFailed {
                check: "nuclei".into(),
                reason: format!(
                    "Failed to execute nuclei binary '{}': {}",
                    self.binary_path, e
                ),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Nuclei returns exit code 0 even when findings exist; non-zero usually means error
            // But some versions return non-zero for "no results" — treat empty stdout as no findings
            if !output.stdout.is_empty() {
                // Parse what we can despite the error status
            } else if stderr.contains("not found") || stderr.contains("no such file") {
                return Err(BurpError::CheckFailed {
                    check: "nuclei".into(),
                    reason: "Nuclei binary not found. Install from https://github.com/projectdiscovery/nuclei".to_string(),
                });
            } else if !stderr.contains("warning") && !stderr.is_empty() {
                return Err(BurpError::CheckFailed {
                    check: "nuclei".into(),
                    reason: format!("Nuclei exited with error: {}", stderr),
                });
            }
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let mut findings = Vec::new();

        for line in stdout.lines().chain(stderr.lines()) {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            match serde_json::from_str::<NucleiResult>(line) {
                Ok(result) => {
                    findings.push(Self::parse_result(&result));
                }
                Err(_) => {
                    // Skip lines that aren't valid JSON (noise, progress, etc.)
                }
            }
        }

        Ok(findings)
    }

    fn needs_params(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nuclei_check_default_config() {
        let check = NucleiCheck::default();
        assert_eq!(check.binary_path, "nuclei");
        assert!(check.templates_path.is_none());
        assert!(check.severity_filter.is_none());
        assert!(check.tags.is_none());
        assert!(check.rate_limit.is_none());
        assert!(check.extra_args.is_empty());
    }

    #[test]
    fn nuclei_check_name_and_description() {
        let check = NucleiCheck::default();
        assert_eq!(check.name(), "nuclei");
        assert!(!check.description().is_empty());
    }

    #[test]
    fn nuclei_check_does_not_need_params() {
        let check = NucleiCheck::default();
        assert!(!check.needs_params());
    }

    #[test]
    fn build_args_basic() {
        let check = NucleiCheck::default();
        let args = check.build_args("http://example.com");
        assert!(args.contains(&"-u".to_string()));
        assert!(args.contains(&"http://example.com".to_string()));
        assert!(args.contains(&"-jsonl".to_string()));
        assert!(args.contains(&"-silent".to_string()));
    }

    #[test]
    fn build_args_with_templates() {
        let check = NucleiCheck {
            templates_path: Some("/path/to/templates".into()),
            ..Default::default()
        };
        let args = check.build_args("http://example.com");
        assert!(args.contains(&"-t".to_string()));
        assert!(args.contains(&"/path/to/templates".to_string()));
    }

    #[test]
    fn build_args_with_severity() {
        let check = NucleiCheck {
            severity_filter: Some("critical,high".into()),
            ..Default::default()
        };
        let args = check.build_args("http://example.com");
        assert!(args.contains(&"-severity".to_string()));
        assert!(args.contains(&"critical,high".to_string()));
    }

    #[test]
    fn build_args_with_tags() {
        let check = NucleiCheck {
            tags: Some("cve,xss".into()),
            ..Default::default()
        };
        let args = check.build_args("http://example.com");
        assert!(args.contains(&"-tags".to_string()));
        assert!(args.contains(&"cve,xss".to_string()));
    }

    #[test]
    fn build_args_with_rate_limit() {
        let check = NucleiCheck {
            rate_limit: Some(50),
            ..Default::default()
        };
        let args = check.build_args("http://example.com");
        assert!(args.contains(&"-rl".to_string()));
        assert!(args.contains(&"50".to_string()));
    }

    #[test]
    fn build_args_with_extra_args() {
        let check = NucleiCheck {
            extra_args: vec!["-proxy".into(), "http://127.0.0.1:8080".into()],
            ..Default::default()
        };
        let args = check.build_args("http://example.com");
        assert!(args.contains(&"-proxy".to_string()));
        assert!(args.contains(&"http://127.0.0.1:8080".to_string()));
    }

    #[test]
    fn build_args_with_cookie() {
        let check = NucleiCheck {
            cookie: Some("PHPSESSID=abc123".into()),
            ..Default::default()
        };
        let args = check.build_args("http://example.com");
        assert!(args.contains(&"-H".to_string()));
        assert!(args.contains(&"Cookie: PHPSESSID=abc123".to_string()));
    }

    #[test]
    fn classify_vulnerability_xss() {
        assert_eq!(
            classify_vulnerability("xss-reflected", "Reflected XSS"),
            VulnerabilityType::XssReflected
        );
    }

    #[test]
    fn classify_vulnerability_sqli() {
        assert_eq!(
            classify_vulnerability("sqli-error", "SQL Injection Error"),
            VulnerabilityType::SqlInjection
        );
    }

    #[test]
    fn classify_vulnerability_redirect() {
        assert_eq!(
            classify_vulnerability("redirect", "Open Redirect"),
            VulnerabilityType::OpenRedirect
        );
    }

    #[test]
    fn classify_vulnerability_cve() {
        assert_eq!(
            classify_vulnerability("cve-2024-1234", "CVE-2024-1234"),
            VulnerabilityType::InformationDisclosure
        );
    }

    #[test]
    fn classify_vulnerability_default_login() {
        assert_eq!(
            classify_vulnerability("default-login", "Default Login"),
            VulnerabilityType::SensitiveDataExposure
        );
    }

    #[test]
    fn classify_vulnerability_directory_listing() {
        assert_eq!(
            classify_vulnerability("directory-listing", "Directory Listing"),
            VulnerabilityType::DirectoryListing
        );
    }

    #[test]
    fn classify_vulnerability_backup() {
        assert_eq!(
            classify_vulnerability("backup-file", "Backup File Exposed"),
            VulnerabilityType::BackupFileExposed
        );
    }

    #[test]
    fn parse_result_severity_mapping() {
        let result = NucleiResult {
            template_id: "test-template".into(),
            template_url: None,
            info: NucleiInfo {
                name: "Test Finding".into(),
                severity: "high".into(),
                description: Some("Test description".into()),
                classification: None,
                remediation: Some("Fix it".into()),
                tags_raw: None,
            },
            matched_at: "http://example.com/vuln".into(),
            extractor_results: vec![],
            curl_command: None,
            matched_line: None,
            host: None,
            ip: None,
            timestamp: None,
        };

        let finding = NucleiCheck::parse_result(&result);
        assert_eq!(finding.severity, Severity::High);
        assert!(finding.title.contains("test-template"));
        assert!(finding.title.contains("Test Finding"));
        assert_eq!(
            finding.vulnerability_type,
            VulnerabilityType::InformationDisclosure
        );
    }

    #[test]
    fn parse_result_severity_critical() {
        let result = NucleiResult {
            template_id: "xss-reflected".into(),
            template_url: None,
            info: NucleiInfo {
                name: "Reflected XSS".into(),
                severity: "critical".into(),
                description: None,
                classification: Some(NucleiClassification {
                    cvss_metrics: None,
                    cvss_score: Some(9.8),
                    cwe_id: Some(serde_json::Value::String("CWE-79".into())),
                    cpe: None,
                }),
                remediation: None,
                tags_raw: None,
            },
            matched_at: "http://example.com/search?q=test".into(),
            extractor_results: vec![],
            curl_command: None,
            matched_line: None,
            host: None,
            ip: None,
            timestamp: None,
        };

        let finding = NucleiCheck::parse_result(&result);
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(finding.cvss_score, Some(9.8));
        assert_eq!(finding.cwe_id, Some("CWE-79".into()));
        assert_eq!(finding.vulnerability_type, VulnerabilityType::XssReflected);
    }

    #[test]
    fn parse_result_severity_medium() {
        let result = NucleiResult {
            template_id: "missing-header".into(),
            template_url: None,
            info: NucleiInfo {
                name: "Missing HSTS Header".into(),
                severity: "medium".into(),
                description: Some("HSTS header not set".into()),
                classification: None,
                remediation: None,
                tags_raw: None,
            },
            matched_at: "http://example.com".into(),
            extractor_results: vec![],
            curl_command: None,
            matched_line: None,
            host: None,
            ip: None,
            timestamp: None,
        };

        let finding = NucleiCheck::parse_result(&result);
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(
            finding.vulnerability_type,
            VulnerabilityType::MissingSecurityHeader
        );
    }

    #[test]
    fn parse_result_severity_low() {
        let result = NucleiResult {
            template_id: "info-exposure".into(),
            template_url: None,
            info: NucleiInfo {
                name: "Server Version Disclosure".into(),
                severity: "low".into(),
                description: None,
                classification: None,
                remediation: None,
                tags_raw: None,
            },
            matched_at: "http://example.com".into(),
            extractor_results: vec![],
            curl_command: None,
            matched_line: None,
            host: None,
            ip: None,
            timestamp: None,
        };

        let finding = NucleiCheck::parse_result(&result);
        assert_eq!(finding.severity, Severity::Low);
    }

    #[test]
    fn parse_result_severity_info() {
        let result = NucleiResult {
            template_id: "tech-detect".into(),
            template_url: None,
            info: NucleiInfo {
                name: "Technology Detection".into(),
                severity: "info".into(),
                description: None,
                classification: None,
                remediation: None,
                tags_raw: None,
            },
            matched_at: "http://example.com".into(),
            extractor_results: vec![],
            curl_command: None,
            matched_line: None,
            host: None,
            ip: None,
            timestamp: None,
        };

        let finding = NucleiCheck::parse_result(&result);
        assert_eq!(finding.severity, Severity::Info);
    }

    #[test]
    fn vulnerability_types_list() {
        let check = NucleiCheck::default();
        let types = check.vulnerability_types();
        assert!(types.len() >= 9);
        assert!(types.contains(&VulnerabilityType::XssReflected));
        assert!(types.contains(&VulnerabilityType::SqlInjection));
        assert!(types.contains(&VulnerabilityType::InformationDisclosure));
    }
}
