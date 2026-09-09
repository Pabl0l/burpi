//! CORS misconfiguration vulnerability check.
//!
//! Actively probes with different Origin headers to detect:
//! - Origin reflection (any origin reflected back)
//! - Wildcard + credentials
//! - Null origin allowed
//! - Overly permissive subdomain patterns

use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::base::cors_analysis::{analyze_cors, check_cors_issues};
use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::core::scanner::crawler::ScanTarget;
use crate::shared::error::BurpResult;

pub struct CorsCheck;

/// Origins to test when probing the target
struct TestOrigin {
    origin: &'static str,
    severity: Severity,
    cwe: &'static str,
    cvss: f64,
}

const TEST_ORIGINS: &[TestOrigin] = &[
    TestOrigin {
        origin: "null",
        severity: Severity::High,
        cwe: "CWE-346",
        cvss: 6.1,
    },
    TestOrigin {
        origin: "https://evil.com",
        severity: Severity::Critical,
        cwe: "CWE-346",
        cvss: 9.1,
    },
    TestOrigin {
        origin: "https://attacker.com",
        severity: Severity::Critical,
        cwe: "CWE-346",
        cvss: 9.1,
    },
];

struct CorsFindingParams<'a> {
    title: &'a str,
    description: &'a str,
    url: &'a str,
    origin: &'a str,
    severity: Severity,
    cwe: &'static str,
    cvss: f64,
    evidence_response: &'a str,
    payload: Option<String>,
}

fn build_cors_finding(params: CorsFindingParams<'_>) -> Finding {
    Finding::new(
        VulnerabilityType::MissingSecurityHeader,
        params.severity.clone(),
        Confidence::Certain,
        params.title.to_string(),
        params.url.to_string(),
        Evidence {
            request: format!("GET {} (Origin: {})", params.url, params.origin),
            response: params.evidence_response.to_string(),
            response_snippet: None,
            payload: params.payload,
            highlighting: None,
        },
    )
    .with_description(params.description)
    .with_remediation(
        "Configure CORS with a strict whitelist of trusted origins. \
         Never reflect arbitrary origins. \
         Avoid using wildcard (*) with credentials. \
         Restrict null origin in production."
    )
    .with_cwe(params.cwe)
    .with_cvss(params.cvss)
}

#[async_trait]
impl VulnerabilityCheck for CorsCheck {
    fn name(&self) -> &str {
        "cors"
    }

    fn description(&self) -> &str {
        "Detects CORS misconfigurations via active Origin header injection"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::MissingSecurityHeader]
    }

    fn needs_params(&self) -> bool {
        false
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        let origin = if let Ok(parsed) = url::Url::parse(url) {
            format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""))
        } else {
            return Ok(findings);
        };

        // First, check the default response (no custom Origin)
        if let Ok(resp) = client.get(url).send().await {
            let headers = extract_headers(&resp);
            let analysis = analyze_cors(&origin, &headers);
            let issues = check_cors_issues(&analysis, &origin);

            for issue in &issues {
                findings.push(issue_to_finding(issue, url));
            }
        }

        // Then, actively probe with different Origin headers
        for test in TEST_ORIGINS {
            if let Some(finding) = self.probe_origin(url, test, client).await {
                findings.push(finding);
            }
        }

        // Also test subdomain origin
        if let Ok(parsed) = url::Url::parse(url) {
            if let Some(host) = parsed.host_str() {
                let subdomain_origin = format!("{}://sub.{}", parsed.scheme(), host);
                if let Some(finding) = self.probe_subdomain(url, &subdomain_origin, host, client).await {
                    findings.push(finding);
                }
            }
        }

        Ok(findings)
    }

    async fn check_with_target(
        &self,
        target: &ScanTarget,
        _params: &[String],
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        self.check(&target.url, client).await
    }
}

impl CorsCheck {
    async fn probe_origin(
        &self,
        url: &str,
        test: &TestOrigin,
        client: &Client,
    ) -> Option<Finding> {
        let resp = match client
            .get(url)
            .header("Origin", test.origin)
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return None,
        };

        let headers = extract_headers(&resp);
        let acao = headers.get("access-control-allow-origin").map(|s| s.as_str())?;
        let acac = headers
            .get("access-control-allow-credentials")
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        let has_credentials = acac == "true";

        // Check if the injected origin was reflected
        if acao == test.origin {
            let title = if test.origin == "null" {
                "CORS allows null origin with credentials".to_string()
            } else {
                format!("CORS reflects arbitrary origin: '{}'", test.origin)
            };

            let description = if test.origin == "null" {
                "The server sets Access-Control-Allow-Origin: null with credentials. \
                 Sandboxed iframes can send requests with null origin, \
                 allowing cross-origin data theft."
                    .to_string()
            } else {
                format!(
                    "The server reflects the injected Origin '{}' in Access-Control-Allow-Origin. \
                     An attacker can host a malicious page that reads authenticated responses \
                     from this domain.",
                    test.origin
                )
            };

            return Some(build_cors_finding(CorsFindingParams {
                title: &title,
                description: &description,
                url,
                origin: test.origin,
                severity: test.severity.clone(),
                cwe: test.cwe,
                cvss: test.cvss,
                evidence_response: &format!("ACAO: {}, ACAC: {}", acao, has_credentials),
                payload: Some(format!("Origin: {}", test.origin)),
            }));
        }

        // Check for wildcard + credentials (any origin)
        if acao == "*" && has_credentials {
            return Some(build_cors_finding(CorsFindingParams {
                title: "CORS wildcard with credentials",
                description: "The server allows Access-Control-Allow-Origin: * with credentials. \
                     Any origin can read authenticated responses.",
                url,
                origin: test.origin,
                severity: Severity::Critical,
                cwe: "CWE-942",
                cvss: 9.1,
                evidence_response: "ACAO: *, ACAC: true",
                payload: Some(format!("Origin: {}", test.origin)),
            }));
        }

        None
    }

    async fn probe_subdomain(
        &self,
        url: &str,
        subdomain_origin: &str,
        target_host: &str,
        client: &Client,
    ) -> Option<Finding> {
        let resp = match client
            .get(url)
            .header("Origin", subdomain_origin)
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return None,
        };

        let headers = extract_headers(&resp);
        let acao = headers.get("access-control-allow-origin").map(|s| s.as_str())?;
        let acac = headers
            .get("access-control-allow-credentials")
            .map(|s| s.to_lowercase())
            .unwrap_or_default();
        let has_credentials = acac == "true";

        if acao == subdomain_origin && has_credentials {
            // Check if the subdomain is actually under the target domain
            if subdomain_origin.contains(target_host) {
                let title = format!("CORS allows subdomain origin: '{}'", subdomain_origin);
                let description = format!(
                    "The server accepts any subdomain of '{}' as a valid origin with credentials. \
                     If any subdomain is compromised, it can read authenticated responses.",
                    target_host
                );
                let evidence = format!("ACAO: {}, ACAC: true", acao);
                let payload = format!("Origin: {}", subdomain_origin);
                return Some(build_cors_finding(CorsFindingParams {
                    title: &title,
                    description: &description,
                    url,
                    origin: subdomain_origin,
                    severity: Severity::Medium,
                    cwe: "CWE-942",
                    cvss: 5.3,
                    evidence_response: &evidence,
                    payload: Some(payload),
                }));
            }
        }

        None
    }
}

fn extract_headers(resp: &reqwest::Response) -> std::collections::HashMap<String, String> {
    resp.headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

fn issue_to_finding(
    issue: &crate::core::scanner::checks::base::cors_analysis::CorsIssue,
    url: &str,
) -> Finding {
    use crate::core::scanner::checks::base::cors_analysis::CorsIssue;

let (title, description, severity, cwe, cvss): (&str, &str, Severity, &str, f64) = match issue {
        CorsIssue::WildcardWithCredentials => (
            "CORS wildcard with credentials",
            "The server allows Access-Control-Allow-Origin: * with credentials. \
             Any origin can read authenticated responses.",
            Severity::Critical,
            "CWE-942",
            9.1,
        ),
        CorsIssue::NullOriginAllowed => (
            "CORS allows null origin",
            "The server allows null origin. Sandboxed iframes can trigger requests with null origin.",
            Severity::High,
            "CWE-346",
            6.1,
        ),
        CorsIssue::OriginReflected(origin) => (
            origin.as_str(),
            "The server reflects this origin without validation.",
            Severity::Critical,
            "CWE-346",
            9.1,
        ),
        CorsIssue::OverlyPermissive(pattern) => (
            pattern.as_str(),
            "The server uses an overly broad CORS pattern.",
            Severity::Medium,
            "CWE-942",
            5.3,
        ),
        CorsIssue::MissingCorsHeaders => (
            "CORS headers missing",
            "No CORS headers found. This may indicate a same-origin policy or missing configuration.",
            Severity::Info,
            "CWE-942",
            0.0,
        ),
    };

    build_cors_finding(CorsFindingParams {
        title,
        description,
        url,
        origin: "",
        severity,
        cwe,
        cvss,
        evidence_response: &issue.description(),
        payload: None,
    })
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
        assert!(types.contains(&VulnerabilityType::MissingSecurityHeader));
    }

    #[test]
    fn cors_check_no_params() {
        assert!(!CorsCheck.needs_params());
    }

    #[test]
    fn test_origins_count() {
        assert_eq!(TEST_ORIGINS.len(), 3);
    }

    #[test]
    fn test_origins_have_required_fields() {
        for test in TEST_ORIGINS {
            assert!(!test.origin.is_empty());
            assert!(!test.cwe.is_empty());
            assert!(test.cvss >= 0.0);
        }
    }

    #[test]
    fn build_cors_finding_has_all_fields() {
        let f = build_cors_finding(CorsFindingParams {
            title: "test title",
            description: "test desc",
            url: "https://example.com",
            origin: "https://evil.com",
            severity: Severity::High,
            cwe: "CWE-346",
            cvss: 8.0,
            evidence_response: "test evidence",
            payload: Some("test payload".to_string()),
        });
        assert!(f.title.contains("test title"));
        assert!(f.description.contains("test desc"));
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.cvss_score, Some(8.0));
        assert_eq!(f.cwe_id, Some("CWE-346".to_string()));
    }

    #[test]
    fn build_cors_finding_no_payload() {
        let f = build_cors_finding(CorsFindingParams {
            title: "test",
            description: "test",
            url: "https://example.com",
            origin: "https://evil.com",
            severity: Severity::Info,
            cwe: "CWE-942",
            cvss: 0.0,
            evidence_response: "evidence",
            payload: None,
        });
        assert!(f.evidence.payload.is_none());
    }

    #[test]
    fn cors_issue_to_finding_creates_finding() {
        use crate::core::scanner::checks::base::cors_analysis::CorsIssue;
        let issue = CorsIssue::WildcardWithCredentials;
        let finding = issue_to_finding(&issue, "https://example.com");
        assert!(finding.title.contains("CORS"));
        assert!(finding.title.contains("wildcard"));
        assert_eq!(finding.severity, Severity::Critical);
    }

    #[test]
    fn cors_issue_null_origin() {
        use crate::core::scanner::checks::base::cors_analysis::CorsIssue;
        let issue = CorsIssue::NullOriginAllowed;
        let finding = issue_to_finding(&issue, "https://example.com");
        assert!(finding.title.contains("null"));
        assert_eq!(finding.severity, Severity::High);
    }

    #[test]
    fn cors_issue_origin_reflected() {
        use crate::core::scanner::checks::base::cors_analysis::CorsIssue;
        let issue = CorsIssue::OriginReflected("https://evil.com".to_string());
        let finding = issue_to_finding(&issue, "https://example.com");
        assert!(finding.title.contains("evil.com"));
        assert_eq!(finding.severity, Severity::Critical);
    }
}
