//! CORS Misconfiguration vulnerability check.
//!
//! Analyzes Access-Control-Allow-Origin headers for security issues.

use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::base::cors_analysis::{
    analyze_cors, check_cors_issues, CorsIssue,
};
use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct CorsCheck;

fn cors_issue_to_finding(issue: &CorsIssue, url: &str) -> Finding {
    let (vuln_type, cwe) = match issue {
        CorsIssue::WildcardWithCredentials => (VulnerabilityType::MissingSecurityHeader, "CWE-942"),
        CorsIssue::NullOriginAllowed => (VulnerabilityType::MissingSecurityHeader, "CWE-942"),
        CorsIssue::OriginReflected(_) => (VulnerabilityType::MissingSecurityHeader, "CWE-346"),
        CorsIssue::OverlyPermissive(_) => (VulnerabilityType::MissingSecurityHeader, "CWE-942"),
        CorsIssue::MissingCorsHeaders => (VulnerabilityType::MissingSecurityHeader, "CWE-942"),
    };

    Finding::new(
        vuln_type,
        issue.severity(),
        Confidence::Certain,
        format!("CORS: {}", issue.description()),
        url.to_string(),
        Evidence {
            request: format!("GET {}", url),
            response: issue.description(),
            response_snippet: None,
            payload: None,
            highlighting: None,
        },
    )
    .with_description(&issue.description())
    .with_remediation("Configure CORS with a strict whitelist of trusted origins.")
    .with_cwe(cwe)
}

#[async_trait]
impl VulnerabilityCheck for CorsCheck {
    fn name(&self) -> &str {
        "cors"
    }

    fn description(&self) -> &str {
        "Detects CORS misconfigurations (origin reflection, wildcard+credentials, null origin)"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::MissingSecurityHeader]
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        // Extract origin from URL for testing
        let origin = if let Ok(parsed) = url::Url::parse(url) {
            format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""))
        } else {
            return Ok(findings);
        };

        if let Ok(response) = client.get(url).send().await {
            let headers: std::collections::HashMap<String, String> = response
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();

            let analysis = analyze_cors(&origin, &headers);
            let issues = check_cors_issues(&analysis, &origin);
            for issue in &issues {
                findings.push(cors_issue_to_finding(issue, url));
            }
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cors_check_name() {
        assert_eq!(CorsCheck.name(), "cors");
    }

    #[test]
    fn cors_check_description() {
        assert!(!CorsCheck.description().is_empty());
    }

    #[test]
    fn cors_check_types() {
        let types = CorsCheck.vulnerability_types();
        assert_eq!(types.len(), 1);
    }

    #[test]
    fn cors_check_no_params() {
        assert!(!CorsCheck.needs_params());
    }

    #[test]
    fn cors_issue_to_finding_creates_finding() {
        let issue = CorsIssue::WildcardWithCredentials;
        let finding = cors_issue_to_finding(&issue, "https://example.com");
        assert!(finding.title.contains("CORS"));
        assert!(finding.title.contains("wildcard"));
    }
}
