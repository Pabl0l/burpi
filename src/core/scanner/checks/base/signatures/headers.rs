//! Security headers signatures and checks.
//!
//! This module provides signatures and checks for security headers.

use super::SignatureCollection;

/// Header check configuration
#[derive(Debug, Clone)]
pub struct HeaderCheck {
    pub name: &'static str,
    pub recommended_value: &'static str,
    pub severity: crate::core::scanner::findings::Severity,
    pub description: &'static str,
    pub cwe: &'static str,
    pub cvss: f64,
}

/// Security header checks
pub const HEADER_CHECKS: &[HeaderCheck] = &[
    HeaderCheck {
        name: "strict-transport-security",
        recommended_value: "max-age=31536000; includeSubDomains; preload",
        severity: crate::core::scanner::findings::Severity::High,
        description: "Missing HSTS header. This allows downgrade attacks to HTTP.",
        cwe: "CWE-319",
        cvss: 7.5,
    },
    HeaderCheck {
        name: "content-security-policy",
        recommended_value: "default-src 'self'",
        severity: crate::core::scanner::findings::Severity::High,
        description: "Missing CSP header. This increases exposure to XSS attacks.",
        cwe: "CWE-693",
        cvss: 6.1,
    },
    HeaderCheck {
        name: "x-content-type-options",
        recommended_value: "nosniff",
        severity: crate::core::scanner::findings::Severity::Medium,
        description: "Missing X-Content-Type-Options header. Browsers may MIME-sniff responses.",
        cwe: "CWE-693",
        cvss: 5.0,
    },
    HeaderCheck {
        name: "x-frame-options",
        recommended_value: "DENY",
        severity: crate::core::scanner::findings::Severity::Medium,
        description: "Missing X-Frame-Options header. Page may be framed (clickjacking).",
        cwe: "CWE-1021",
        cvss: 5.0,
    },
    HeaderCheck {
        name: "referrer-policy",
        recommended_value: "strict-origin-when-cross-origin",
        severity: crate::core::scanner::findings::Severity::Low,
        description: "Missing Referrer-Policy header. Referrer information may be leaked.",
        cwe: "CWE-1188",
        cvss: 3.7,
    },
    HeaderCheck {
        name: "permissions-policy",
        recommended_value: "geolocation=(), microphone=(), camera=()",
        severity: crate::core::scanner::findings::Severity::Low,
        description: "Missing Permissions-Policy header. Browser features may be accessible without permission.",
        cwe: "CWE-942",
        cvss: 3.1,
    },
    HeaderCheck {
        name: "x-xss-protection",
        recommended_value: "1; mode=block",
        severity: crate::core::scanner::findings::Severity::Low,
        description: "Missing or weak X-XSS-Protection header. XSS filter may not be enabled.",
        cwe: "CWE-693",
        cvss: 2.0,
    },
];

/// Weak header values that should be flagged
pub const WEAK_HEADER_VALUES: &[(&str, &str, &str)] = &[
    // X-Frame-Options
    (
        "x-frame-options",
        "SAMEORIGIN",
        "SAMEORIGIN allows framing by same origin, DENY is safer",
    ),
    (
        "x-frame-options",
        "ALLOW-FROM",
        "ALLOW-FROM is deprecated, use DENY or SAMEORIGIN",
    ),
    // X-XSS-Protection
    ("x-xss-protection", "0", "XSS protection is disabled"),
    (
        "x-xss-protection",
        "1",
        "XSS protection is enabled but mode=block is safer",
    ),
    // HSTS
    (
        "strict-transport-security",
        "max-age=0",
        "HSTS is disabled (max-age=0)",
    ),
    // Content-Security-Policy
    (
        "content-security-policy",
        "unsafe-inline",
        "unsafe-inline allows inline scripts",
    ),
    (
        "content-security-policy",
        "unsafe-eval",
        "unsafe-eval allows eval() and similar",
    ),
];

/// Create a signature collection for header checks
pub fn create_header_signature_collection() -> SignatureCollection {
    let mut collection = SignatureCollection::new();
    for check in HEADER_CHECKS {
        collection.add_string(check.name, check.description);
    }
    collection
}

/// Check if a header value is weak
pub fn is_weak_header_value(header_name: &str, header_value: &str) -> Option<&'static str> {
    for (name, value, reason) in WEAK_HEADER_VALUES {
        if name.eq_ignore_ascii_case(header_name) && header_value.eq_ignore_ascii_case(value) {
            return Some(reason);
        }
    }
    None
}

/// Extract all headers from a response
pub fn extract_headers_from_response(response: &reqwest::Response) -> Vec<(String, String)> {
    response
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

/// Check headers for security issues
pub fn check_security_headers(
    headers: &[(String, String)],
) -> Vec<(String, String, Option<&'static str>)> {
    let mut issues = Vec::new();

    // Check for missing headers
    for check in HEADER_CHECKS {
        let header_name_lower = check.name.to_lowercase();
        let found = headers
            .iter()
            .any(|(k, _)| k.to_lowercase() == header_name_lower);
        if !found {
            issues.push((
                check.name.to_string(),
                check.recommended_value.to_string(),
                None,
            ));
        }
    }

    // Check for weak header values
    for (header_name, header_value) in headers {
        if let Some(reason) = is_weak_header_value(header_name, header_value) {
            issues.push((header_name.clone(), header_value.clone(), Some(reason)));
        }
    }

    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_checks_not_empty() {
        assert!(!HEADER_CHECKS.is_empty());
        assert!(HEADER_CHECKS.len() >= 7);
    }

    #[test]
    fn weak_header_values_not_empty() {
        assert!(!WEAK_HEADER_VALUES.is_empty());
    }

    #[test]
    fn test_create_header_signature_collection() {
        let collection = create_header_signature_collection();
        assert!(collection.matches_any("strict-transport-security"));
    }

    #[test]
    fn is_weak_header_value_true() {
        assert!(is_weak_header_value("x-xss-protection", "0").is_some());
        assert!(is_weak_header_value("x-frame-options", "SAMEORIGIN").is_some());
    }

    #[test]
    fn is_weak_header_value_false() {
        assert!(is_weak_header_value("x-xss-protection", "1; mode=block").is_none());
        assert!(is_weak_header_value("x-frame-options", "DENY").is_none());
    }

    #[test]
    fn check_security_headers_missing() {
        let headers: Vec<(String, String)> = vec![];
        let issues = check_security_headers(&headers);
        assert!(!issues.is_empty());
        assert!(issues.len() >= HEADER_CHECKS.len());
    }

    #[test]
    fn check_security_headers_with_weak_values() {
        let headers = vec![
            ("x-xss-protection".to_string(), "0".to_string()),
            ("x-frame-options".to_string(), "SAMEORIGIN".to_string()),
        ];
        let issues = check_security_headers(&headers);
        assert!(!issues.is_empty());
        // Should find weak values
        assert!(issues.iter().any(|(_, _, reason)| reason.is_some()));
    }
}
