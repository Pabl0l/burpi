//! HTTP Method Tampering vulnerability check.
//!
//! Tests different HTTP methods for access control bypass.

use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::base::method_tamper::{
    analyze_method_tampering, is_dangerous_method, MethodTamperIssue, MethodTamperResult,
    TAMPER_METHODS,
};
use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct MethodTamperCheck;

fn tamper_issue_to_finding(issue: &MethodTamperIssue, url: &str) -> Finding {
    let vuln_type = match issue.issue_type {
        crate::core::scanner::checks::base::method_tamper::MethodTamperType::TraceEnabled => {
            VulnerabilityType::MissingSecurityHeader
        }
        crate::core::scanner::checks::base::method_tamper::MethodTamperType::MethodAllowed => {
            VulnerabilityType::MissingSecurityHeader
        }
        crate::core::scanner::checks::base::method_tamper::MethodTamperType::DangerousMethodsAllowed => {
            VulnerabilityType::MissingSecurityHeader
        }
        _ => VulnerabilityType::MissingSecurityHeader,
    };

    Finding::new(
        vuln_type,
        issue.severity.clone(),
        Confidence::Tentative,
        format!("Method Tampering: {}", issue.description),
        url.to_string(),
        Evidence {
            request: format!("{} {}", issue.method, url),
            response: issue.description.clone(),
            response_snippet: None,
            payload: None,
            highlighting: None,
        },
    )
    .with_description(&issue.description)
    .with_remediation("Restrict HTTP methods to only those required. Disable TRACE.")
    .with_cwe("CWE-749")
}

#[async_trait]
impl VulnerabilityCheck for MethodTamperCheck {
    fn name(&self) -> &str {
        "method_tamper"
    }

    fn description(&self) -> &str {
        "Tests HTTP method tampering for access control bypass (TRACE, PUT, DELETE, etc.)"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::MissingSecurityHeader]
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        // Get baseline with GET
        let baseline_status = match client.get(url).send().await {
            Ok(resp) => resp.status().as_u16(),
            Err(_) => return Ok(findings),
        };

        let mut results = Vec::new();

        for &method in TAMPER_METHODS {
            if is_dangerous_method(method)
                || method == "HEAD"
                || method == "PUT"
                || method == "DELETE"
                || method == "PATCH"
            {
                let resp = match method {
                    "GET" | "HEAD" | "OPTIONS" | "TRACE" => {
                        client.request(method.parse().unwrap(), url).send().await
                    }
                    _ => {
                        client
                            .request(method.parse().unwrap(), url)
                            .body("")
                            .send()
                            .await
                    }
                };

                if let Ok(response) = resp {
                    let status = response.status().as_u16();
                    let headers: std::collections::HashMap<String, String> = response
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                        .collect();
                    let body_len = response.text().await.unwrap_or_default().len();

                    results.push(MethodTamperResult {
                        method: method.to_string(),
                        status_code: status,
                        response_len: body_len,
                        headers,
                        potential_issue: false,
                        description: "",
                    });
                }
            }
        }

        let issues = analyze_method_tampering(&results, baseline_status);
        for issue in &issues {
            findings.push(tamper_issue_to_finding(issue, url));
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_tamper_check_name() {
        assert_eq!(MethodTamperCheck.name(), "method_tamper");
    }

    #[test]
    fn method_tamper_check_description() {
        assert!(!MethodTamperCheck.description().is_empty());
    }

    #[test]
    fn method_tamper_check_types() {
        let types = MethodTamperCheck.vulnerability_types();
        assert_eq!(types.len(), 1);
    }

    #[test]
    fn method_tamper_check_no_params() {
        assert!(!MethodTamperCheck.needs_params());
    }
}
