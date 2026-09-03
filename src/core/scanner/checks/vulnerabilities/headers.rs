use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct SecurityHeadersCheck;

pub struct HeaderCheck {
    pub name: &'static str,
    pub recommended_value: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub cwe: &'static str,
    pub cvss: f64,
}

pub const HEADER_CHECKS: &[HeaderCheck] = &[
    HeaderCheck {
        name: "strict-transport-security",
        recommended_value: "max-age=31536000; includeSubDomains; preload",
        severity: Severity::High,
        description: "Missing HSTS header. This allows downgrade attacks to HTTP.",
        cwe: "CWE-319",
        cvss: 7.5,
    },
    HeaderCheck {
        name: "content-security-policy",
        recommended_value: "default-src 'self'",
        severity: Severity::High,
        description: "Missing CSP header. This increases exposure to XSS attacks.",
        cwe: "CWE-693",
        cvss: 6.1,
    },
    HeaderCheck {
        name: "x-content-type-options",
        recommended_value: "nosniff",
        severity: Severity::Medium,
        description: "Missing X-Content-Type-Options header. Browsers may MIME-sniff responses.",
        cwe: "CWE-693",
        cvss: 5.0,
    },
    HeaderCheck {
        name: "x-frame-options",
        recommended_value: "DENY",
        severity: Severity::Medium,
        description: "Missing X-Frame-Options header. Page may be framed (clickjacking).",
        cwe: "CWE-1021",
        cvss: 5.0,
    },
    HeaderCheck {
        name: "x-xss-protection",
        recommended_value: "1; mode=block",
        severity: Severity::Low,
        description: "Missing X-XSS-Protection header.",
        cwe: "CWE-79",
        cvss: 3.0,
    },
    HeaderCheck {
        name: "referrer-policy",
        recommended_value: "strict-origin-when-cross-origin",
        severity: Severity::Low,
        description: "Missing Referrer-Policy header. May leak sensitive URL information.",
        cwe: "CWE-200",
        cvss: 3.0,
    },
    HeaderCheck {
        name: "permissions-policy",
        recommended_value: "geolocation=(), camera=(), microphone=()",
        severity: Severity::Low,
        description: "Missing Permissions-Policy header.",
        cwe: "CWE-693",
        cvss: 3.0,
    },
];

/// Check if a header value is weak/insufficient.
pub fn is_weak_header_value(header_name: &str, value: &str) -> bool {
    match header_name {
        "x-frame-options" => value.eq_ignore_ascii_case("ALLOWALL"),
        "x-xss-protection" => value == "0",
        _ => false,
    }
}

/// Check if a response headers map is missing security headers.
pub fn find_missing_headers(
    headers: &std::collections::HashMap<String, String>,
) -> Vec<&'static HeaderCheck> {
    HEADER_CHECKS
        .iter()
        .filter(|check| !headers.contains_key(check.name))
        .collect()
}

/// Check if a response headers map has weak header values.
pub fn find_weak_headers(
    headers: &std::collections::HashMap<String, String>,
) -> Vec<(&'static HeaderCheck, String)> {
    HEADER_CHECKS
        .iter()
        .filter_map(|check| {
            headers.get(check.name).and_then(|value| {
                if is_weak_header_value(check.name, value) {
                    Some((check, value.clone()))
                } else {
                    None
                }
            })
        })
        .collect()
}

#[async_trait]
impl VulnerabilityCheck for SecurityHeadersCheck {
    fn name(&self) -> &str {
        "headers"
    }

    fn description(&self) -> &str {
        "Audits security-related HTTP headers"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::MissingSecurityHeader]
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        let response = client.get(url).send().await?;
        let status = response.status().as_u16();
        let resp_headers = response.headers().clone();

        // Convert to our HashMap for pure-function testing
        let mut headers_map = std::collections::HashMap::new();
        for (name, value) in resp_headers.iter() {
            if let Ok(v) = value.to_str() {
                headers_map.insert(name.to_string(), v.to_string());
            }
        }

        // Missing headers
        for check in find_missing_headers(&headers_map) {
            findings.push(
                Finding::new(
                    VulnerabilityType::MissingSecurityHeader,
                    check.severity.clone(),
                    Confidence::Certain,
                    format!("Missing header: {}", check.name),
                    url.to_string(),
                    Evidence {
                        request: format!("GET {}", url),
                        response: format!("{} (header '{}' not present)", status, check.name),
                        response_snippet: None,
                        payload: None,
                        highlighting: None,
                    },
                )
                .with_description(check.description)
                .with_remediation(&format!(
                    "Add the header '{}' with value: {}",
                    check.name, check.recommended_value
                ))
                .with_cwe(check.cwe)
                .with_cvss(check.cvss),
            );
        }

        // Weak header values
        for (check, current_value) in find_weak_headers(&headers_map) {
            let weak_value = current_value.clone();
            findings.push(
                Finding::new(
                    VulnerabilityType::MissingSecurityHeader,
                    Severity::Medium,
                    Confidence::Certain,
                    format!("Weak header value: {}", check.name),
                    url.to_string(),
                    Evidence {
                        request: format!("GET {}", url),
                        response: format!("{} {} = {}", status, check.name, current_value),
                        response_snippet: Some(format!("Current value: {}", current_value)),
                        payload: None,
                        highlighting: Some(current_value),
                    },
                )
                .with_description(&format!(
                    "The header '{}' has a weak value '{}'. Recommended: {}",
                    check.name, weak_value, check.recommended_value
                ))
                .with_remediation(&format!(
                    "Update '{}' to: {}",
                    check.name, check.recommended_value
                ))
                .with_cwe(check.cwe)
                .with_cvss(check.cvss),
            );
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── SecurityHeadersCheck metadata ──────────────────────────

    #[test]
    fn headers_check_name() {
        let check = SecurityHeadersCheck;
        assert_eq!(check.name(), "headers");
    }

    #[test]
    fn headers_check_description() {
        let check = SecurityHeadersCheck;
        assert!(!check.description().is_empty());
    }

    #[test]
    fn headers_check_vuln_types() {
        let check = SecurityHeadersCheck;
        let types = check.vulnerability_types();
        assert_eq!(types.len(), 1);
        assert_eq!(types[0], VulnerabilityType::MissingSecurityHeader);
    }

    #[test]
    fn headers_check_does_not_need_params() {
        let check = SecurityHeadersCheck;
        assert!(!check.needs_params());
    }

    // ── HEADER_CHECKS ──────────────────────────────────────────

    #[test]
    fn header_checks_non_empty() {
        assert!(!HEADER_CHECKS.is_empty());
    }

    #[test]
    fn header_checks_have_required_fields() {
        for check in HEADER_CHECKS {
            assert!(!check.name.is_empty());
            assert!(!check.recommended_value.is_empty());
            assert!(!check.description.is_empty());
            assert!(!check.cwe.is_empty());
            assert!(check.cvss > 0.0);
        }
    }

    #[test]
    fn header_checks_contain_hsts() {
        assert!(HEADER_CHECKS
            .iter()
            .any(|c| c.name == "strict-transport-security"));
    }

    #[test]
    fn header_checks_contain_csp() {
        assert!(HEADER_CHECKS
            .iter()
            .any(|c| c.name == "content-security-policy"));
    }

    #[test]
    fn header_checks_contain_xfo() {
        assert!(HEADER_CHECKS.iter().any(|c| c.name == "x-frame-options"));
    }

    #[test]
    fn header_checks_contain_xcto() {
        assert!(HEADER_CHECKS
            .iter()
            .any(|c| c.name == "x-content-type-options"));
    }

    // ── is_weak_header_value ───────────────────────────────────

    #[test]
    fn weak_xfo_allowall() {
        assert!(is_weak_header_value("x-frame-options", "ALLOWALL"));
    }

    #[test]
    fn weak_xfo_deny_not_weak() {
        assert!(!is_weak_header_value("x-frame-options", "DENY"));
    }

    #[test]
    fn weak_xss_protection_0() {
        assert!(is_weak_header_value("x-xss-protection", "0"));
    }

    #[test]
    fn weak_xss_protection_1_not_weak() {
        assert!(!is_weak_header_value("x-xss-protection", "1; mode=block"));
    }

    #[test]
    fn weak_unknown_header_not_weak() {
        assert!(!is_weak_header_value(
            "content-security-policy",
            "default-src 'self'"
        ));
    }

    // ── find_missing_headers ───────────────────────────────────

    #[test]
    fn missing_all_headers() {
        let headers = std::collections::HashMap::new();
        let missing = find_missing_headers(&headers);
        assert_eq!(missing.len(), HEADER_CHECKS.len());
    }

    #[test]
    fn missing_no_headers() {
        let mut headers = std::collections::HashMap::new();
        for check in HEADER_CHECKS {
            headers.insert(check.name.to_string(), check.recommended_value.to_string());
        }
        let missing = find_missing_headers(&headers);
        assert!(missing.is_empty());
    }

    #[test]
    fn missing_some_headers() {
        let mut headers = std::collections::HashMap::new();
        headers.insert(
            "strict-transport-security".into(),
            "max-age=31536000".into(),
        );
        headers.insert(
            "content-security-policy".into(),
            "default-src 'self'".into(),
        );
        let missing = find_missing_headers(&headers);
        assert_eq!(missing.len(), HEADER_CHECKS.len() - 2);
        let missing_names: Vec<&str> = missing.iter().map(|c| c.name).collect();
        assert!(!missing_names.contains(&"strict-transport-security"));
        assert!(!missing_names.contains(&"content-security-policy"));
    }

    // ── find_weak_headers ──────────────────────────────────────

    #[test]
    fn weak_headers_none() {
        let mut headers = std::collections::HashMap::new();
        for check in HEADER_CHECKS {
            headers.insert(check.name.to_string(), check.recommended_value.to_string());
        }
        let weak = find_weak_headers(&headers);
        assert!(weak.is_empty());
    }

    #[test]
    fn weak_headers_xfo_allowall() {
        let mut headers = std::collections::HashMap::new();
        headers.insert("x-frame-options".into(), "ALLOWALL".into());
        let weak = find_weak_headers(&headers);
        assert_eq!(weak.len(), 1);
        assert_eq!(weak[0].0.name, "x-frame-options");
    }

    #[test]
    fn weak_headers_xss_protection_0() {
        let mut headers = std::collections::HashMap::new();
        headers.insert("x-xss-protection".into(), "0".into());
        let weak = find_weak_headers(&headers);
        assert_eq!(weak.len(), 1);
        assert_eq!(weak[0].0.name, "x-xss-protection");
    }

    #[test]
    fn weak_headers_multiple() {
        let mut headers = std::collections::HashMap::new();
        headers.insert("x-frame-options".into(), "ALLOWALL".into());
        headers.insert("x-xss-protection".into(), "0".into());
        let weak = find_weak_headers(&headers);
        assert_eq!(weak.len(), 2);
    }
}
