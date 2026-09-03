//! Cookie Security vulnerability check.
//!
//! Analyzes Set-Cookie headers for missing security flags.

use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::base::cookie_security::{
    analyze_cookies_from_headers, CookieIssue,
};
use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct CookieSecurityCheck;

fn issue_to_finding(issue: &CookieIssue, cookie_name: &str, url: &str) -> Finding {
    let (vuln_type, cwe) = match issue {
        CookieIssue::MissingSecure | CookieIssue::MissingHttpOnly => {
            (VulnerabilityType::MissingSecurityHeader, "CWE-614")
        }
        CookieIssue::MissingSameSite => (VulnerabilityType::MissingSecurityHeader, "CWE-352"),
        CookieIssue::SameSiteNoneWithoutSecure => {
            (VulnerabilityType::MissingSecurityHeader, "CWE-614")
        }
        CookieIssue::SensitiveName(_) => (VulnerabilityType::InformationDisclosure, "CWE-200"),
        _ => (VulnerabilityType::MissingSecurityHeader, "CWE-614"),
    };

    Finding::new(
        vuln_type,
        issue.severity(),
        Confidence::Certain,
        format!("Cookie '{}': {}", cookie_name, issue.description()),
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
    .with_remediation("Set Secure, HttpOnly, and SameSite flags on cookies.")
    .with_cwe(cwe)
}

#[async_trait]
impl VulnerabilityCheck for CookieSecurityCheck {
    fn name(&self) -> &str {
        "cookie_security"
    }

    fn description(&self) -> &str {
        "Analyzes cookies for missing security flags (Secure, HttpOnly, SameSite)"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![
            VulnerabilityType::MissingSecurityHeader,
            VulnerabilityType::InformationDisclosure,
        ]
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();
        let is_https = url.starts_with("https");

        if let Ok(response) = client.get(url).send().await {
            let headers: std::collections::HashMap<String, String> = response
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();

            let results = analyze_cookies_from_headers(&headers, is_https);
            for (cookie, issues) in results {
                for issue in &issues {
                    findings.push(issue_to_finding(issue, &cookie.name, url));
                }
            }
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_security_check_name() {
        assert_eq!(CookieSecurityCheck.name(), "cookie_security");
    }

    #[test]
    fn cookie_security_check_description() {
        assert!(!CookieSecurityCheck.description().is_empty());
    }

    #[test]
    fn cookie_security_check_types() {
        let types = CookieSecurityCheck.vulnerability_types();
        assert_eq!(types.len(), 2);
    }

    #[test]
    fn cookie_security_check_no_params() {
        assert!(!CookieSecurityCheck.needs_params());
    }

    #[test]
    fn issue_to_finding_creates_finding() {
        let issue = CookieIssue::MissingSecure;
        let finding = issue_to_finding(&issue, "session", "https://example.com");
        assert!(finding.title.contains("session"));
        assert!(finding.title.contains("Secure"));
    }
}
