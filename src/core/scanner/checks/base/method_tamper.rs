//! HTTP Method Tampering detection.
//!
//! Tests for vulnerabilities when different HTTP methods are used.

use std::collections::HashMap;

/// Method tampering test result.
#[derive(Debug, Clone)]
pub struct MethodTamperResult {
    pub method: String,
    pub status_code: u16,
    pub response_len: usize,
    pub headers: HashMap<String, String>,
    pub potential_issue: bool,
    pub description: &'static str,
}

/// HTTP methods to test for tampering.
pub const TAMPER_METHODS: &[&str] = &[
    "GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE", "CONNECT",
];

/// Methods that commonly bypass restrictions.
pub const BYPASS_METHODS: &[&str] = &[
    "TRACE", "CONNECT", "TRACK", "DEBUG", "OPTIONS", "HEAD", "PUT", "PATCH",
];

/// Parameters that might behave differently per method.
pub const METHOD_SENSITIVE_PARAMS: &[&str] = &[
    "admin", "debug", "test", "internal", "api", "status", "mode", "type",
];

/// Security headers to check per method.
pub const SECURITY_HEADERS: &[&str] = &[
    "x-frame-options",
    "x-content-type-options",
    "x-xss-protection",
    "strict-transport-security",
    "content-security-policy",
    "x-permitted-cross-domain-policies",
];

/// Check if a method is potentially dangerous for access control.
pub fn is_dangerous_method(method: &str) -> bool {
    matches!(
        method.to_uppercase().as_str(),
        "TRACE" | "CONNECT" | "TRACK" | "DEBUG" | "OPTIONS"
    )
}

/// Analyze method tampering responses to detect access control issues.
pub fn analyze_method_tampering(
    results: &[MethodTamperResult],
    baseline_status: u16,
) -> Vec<MethodTamperIssue> {
    let mut issues = Vec::new();

    for result in results {
        // TRACE method enabled - XSS risk
        if result.method == "TRACE" && result.status_code == 200 {
            issues.push(MethodTamperIssue {
                method: result.method.clone(),
                issue_type: MethodTamperType::TraceEnabled,
                description: "TRACE method is enabled (XST vulnerability)".to_string(),
                severity: crate::core::scanner::findings::Severity::Medium,
            });
        }

        // HEAD returns different status than GET
        if result.method == "HEAD" && result.status_code != baseline_status {
            issues.push(MethodTamperIssue {
                method: result.method.clone(),
                issue_type: MethodTamperType::HeadDifferentStatus,
                description: format!(
                    "HEAD returns {} while GET returns {}",
                    result.status_code, baseline_status
                ),
                severity: crate::core::scanner::findings::Severity::Low,
            });
        }

        // PUT/PATCH/DELETE accessible
        if matches!(result.method.as_str(), "PUT" | "PATCH" | "DELETE") && result.status_code == 200
        {
            issues.push(MethodTamperIssue {
                method: result.method.clone(),
                issue_type: MethodTamperType::MethodAllowed,
                description: format!("{} method returned 200 OK", result.method),
                severity: crate::core::scanner::findings::Severity::Medium,
            });
        }

        // OPTIONS shows allowed methods
        if result.method == "OPTIONS" && result.status_code == 200 {
            if let Some(allow) = result.headers.get("allow") {
                let dangerous = ["PUT", "DELETE", "PATCH", "TRACE"];
                let allowed_dangerous: Vec<String> = allow
                    .split(',')
                    .map(|s| s.trim().to_uppercase())
                    .filter(|m| dangerous.contains(&m.as_str()))
                    .collect();
                if !allowed_dangerous.is_empty() {
                    issues.push(MethodTamperIssue {
                        method: result.method.clone(),
                        issue_type: MethodTamperType::DangerousMethodsAllowed,
                        description: format!(
                            "Dangerous methods allowed: {}",
                            allowed_dangerous.join(", ")
                        ),
                        severity: crate::core::scanner::findings::Severity::High,
                    });
                }
            }
        }

        // Response leaked server info on error
        if result.status_code >= 400 && result.response_len > 1000 {
            issues.push(MethodTamperIssue {
                method: result.method.clone(),
                issue_type: MethodTamperType::VerboseError,
                description: format!(
                    "{} returned verbose error ({} bytes)",
                    result.method, result.response_len
                ),
                severity: crate::core::scanner::findings::Severity::Low,
            });
        }
    }

    issues
}

/// Method tampering issue types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MethodTamperType {
    TraceEnabled,
    HeadDifferentStatus,
    MethodAllowed,
    DangerousMethodsAllowed,
    VerboseError,
}

/// Method tampering issue.
#[derive(Debug, Clone)]
pub struct MethodTamperIssue {
    pub method: String,
    pub issue_type: MethodTamperType,
    pub description: String,
    pub severity: crate::core::scanner::findings::Severity,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tamper_methods_not_empty() {
        assert!(!TAMPER_METHODS.is_empty());
        assert!(TAMPER_METHODS.len() >= 8);
    }

    #[test]
    fn bypass_methods_not_empty() {
        assert!(!BYPASS_METHODS.is_empty());
    }

    #[test]
    fn is_dangerous_method_trace() {
        assert!(is_dangerous_method("TRACE"));
        assert!(is_dangerous_method("trace"));
    }

    #[test]
    fn is_dangerous_method_get() {
        assert!(!is_dangerous_method("GET"));
        assert!(!is_dangerous_method("POST"));
    }

    #[test]
    fn analyze_method_tampering_trace_enabled() {
        let results = vec![MethodTamperResult {
            method: "TRACE".to_string(),
            status_code: 200,
            response_len: 100,
            headers: HashMap::new(),
            potential_issue: false,
            description: "",
        }];
        let issues = analyze_method_tampering(&results, 200);
        assert!(issues
            .iter()
            .any(|i| matches!(i.issue_type, MethodTamperType::TraceEnabled)));
    }

    #[test]
    fn analyze_method_tampering_put_allowed() {
        let results = vec![MethodTamperResult {
            method: "PUT".to_string(),
            status_code: 200,
            response_len: 100,
            headers: HashMap::new(),
            potential_issue: false,
            description: "",
        }];
        let issues = analyze_method_tampering(&results, 405);
        assert!(issues
            .iter()
            .any(|i| matches!(i.issue_type, MethodTamperType::MethodAllowed)));
    }

    #[test]
    fn analyze_method_tampering_dangerous_methods() {
        let mut headers = HashMap::new();
        headers.insert(
            "allow".to_string(),
            "GET, POST, PUT, DELETE, TRACE".to_string(),
        );
        let results = vec![MethodTamperResult {
            method: "OPTIONS".to_string(),
            status_code: 200,
            response_len: 100,
            headers,
            potential_issue: false,
            description: "",
        }];
        let issues = analyze_method_tampering(&results, 200);
        assert!(issues
            .iter()
            .any(|i| matches!(i.issue_type, MethodTamperType::DangerousMethodsAllowed)));
    }

    #[test]
    fn analyze_method_tampering_no_issues() {
        let results = vec![MethodTamperResult {
            method: "GET".to_string(),
            status_code: 200,
            response_len: 100,
            headers: HashMap::new(),
            potential_issue: false,
            description: "",
        }];
        let issues = analyze_method_tampering(&results, 200);
        assert!(issues.is_empty());
    }
}
