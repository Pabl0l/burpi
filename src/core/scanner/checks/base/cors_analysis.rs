//! CORS (Cross-Origin Resource Sharing) misconfiguration detection.
//!
//! Analyzes CORS headers for security issues like origin reflection,
//! wildcard with credentials, and overly permissive policies.

use std::collections::HashMap;

/// CORS configuration analysis result.
#[derive(Debug, Clone)]
pub struct CorsAnalysis {
    pub allows_null_origin: bool,
    pub reflects_origin: bool,
    pub allows_wildcard: bool,
    pub allows_credentials: bool,
    pub trusted_origins: Vec<String>,
    pub raw_headers: HashMap<String, String>,
}

/// CORS misconfiguration issues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorsIssue {
    WildcardWithCredentials,
    NullOriginAllowed,
    OriginReflected(String),
    OverlyPermissive(String),
    MissingCorsHeaders,
}

impl CorsIssue {
    pub fn description(&self) -> String {
        match self {
            Self::WildcardWithCredentials => {
                "CORS allows wildcard (*) with credentials (allows any origin to read responses)"
                    .to_string()
            }
            Self::NullOriginAllowed => {
                "CORS allows null origin (can be triggered from sandboxed iframes)".to_string()
            }
            Self::OriginReflected(origin) => {
                format!("CORS reflects origin '{}' without validation", origin)
            }
            Self::OverlyPermissive(origin) => {
                format!("CORS allows overly broad origin: '{}'", origin)
            }
            Self::MissingCorsHeaders => {
                "No CORS headers found (may indicate same-origin policy)".to_string()
            }
        }
    }

    pub fn severity(&self) -> crate::core::scanner::findings::Severity {
        use crate::core::scanner::findings::Severity;
        match self {
            Self::WildcardWithCredentials | Self::OriginReflected(_) => Severity::Critical,
            Self::NullOriginAllowed => Severity::High,
            Self::OverlyPermissive(_) => Severity::Medium,
            Self::MissingCorsHeaders => Severity::Info,
        }
    }
}

/// Analyze CORS headers from a response.
pub fn analyze_cors(origin: &str, response_headers: &HashMap<String, String>) -> CorsAnalysis {
    let acao = response_headers
        .get("access-control-allow-origin")
        .cloned()
        .unwrap_or_default();
    let acac = response_headers
        .get("access-control-allow-credentials")
        .cloned()
        .unwrap_or_default();

    let allows_null_origin = acao == "null";
    let reflects_origin = acao == origin;
    let allows_wildcard = acao == "*";
    let allows_credentials = acac.to_lowercase() == "true";

    let trusted_origins = if allows_wildcard {
        vec!["*".to_string()]
    } else if reflects_origin {
        vec![origin.to_string()]
    } else if allows_null_origin {
        vec!["null".to_string()]
    } else {
        Vec::new()
    };

    CorsAnalysis {
        allows_null_origin,
        reflects_origin,
        allows_wildcard,
        allows_credentials,
        trusted_origins,
        raw_headers: response_headers.clone(),
    }
}

/// Check CORS analysis for security issues.
pub fn check_cors_issues(analysis: &CorsAnalysis, origin: &str) -> Vec<CorsIssue> {
    let mut issues = Vec::new();

    if analysis.allows_wildcard && analysis.allows_credentials {
        issues.push(CorsIssue::WildcardWithCredentials);
    }

    if analysis.allows_null_origin {
        issues.push(CorsIssue::NullOriginAllowed);
    }

    if analysis.reflects_origin {
        issues.push(CorsIssue::OriginReflected(origin.to_string()));
    }

    // Check for overly permissive patterns
    if let Some(acao) = analysis.raw_headers.get("access-control-allow-origin") {
        if acao.contains("*.") || acao.contains("://*") {
            issues.push(CorsIssue::OverlyPermissive(acao.clone()));
        }
    }

    if !analysis
        .raw_headers
        .contains_key("access-control-allow-origin")
    {
        issues.push(CorsIssue::MissingCorsHeaders);
    }

    issues
}

/// Generate test origins for CORS testing.
pub fn generate_test_origins(target_domain: &str) -> Vec<(String, &'static str)> {
    let subdomain = format!("sub.{}", target_domain);
    vec![
        ("null".to_string(), "Null origin (sandboxed iframe)"),
        ("evil.com".to_string(), "External malicious origin"),
        ("attacker.com".to_string(), "Attacker-controlled domain"),
        (target_domain.to_string(), "Target domain itself"),
        (subdomain, "Subdomain of target"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_headers(acao: &str, acac: &str) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        headers.insert("access-control-allow-origin".to_string(), acao.to_string());
        headers.insert(
            "access-control-allow-credentials".to_string(),
            acac.to_string(),
        );
        headers
    }

    #[test]
    fn analyze_cors_reflects_origin() {
        let headers = make_headers("https://example.com", "true");
        let analysis = analyze_cors("https://example.com", &headers);
        assert!(analysis.reflects_origin);
        assert!(analysis.allows_credentials);
    }

    #[test]
    fn analyze_cors_wildcard() {
        let headers = make_headers("*", "false");
        let analysis = analyze_cors("https://example.com", &headers);
        assert!(analysis.allows_wildcard);
        assert!(!analysis.reflects_origin);
    }

    #[test]
    fn analyze_cors_null_origin() {
        let headers = make_headers("null", "true");
        let analysis = analyze_cors("https://example.com", &headers);
        assert!(analysis.allows_null_origin);
    }

    #[test]
    fn analyze_cors_no_headers() {
        let headers = HashMap::new();
        let analysis = analyze_cors("https://example.com", &headers);
        assert!(!analysis.allows_null_origin);
        assert!(!analysis.reflects_origin);
        assert!(!analysis.allows_wildcard);
    }

    #[test]
    fn check_cors_wildcard_with_credentials() {
        let headers = make_headers("*", "true");
        let analysis = analyze_cors("https://example.com", &headers);
        let issues = check_cors_issues(&analysis, "https://example.com");
        assert!(issues.contains(&CorsIssue::WildcardWithCredentials));
    }

    #[test]
    fn check_cors_null_origin() {
        let headers = make_headers("null", "true");
        let analysis = analyze_cors("https://example.com", &headers);
        let issues = check_cors_issues(&analysis, "https://example.com");
        assert!(issues.contains(&CorsIssue::NullOriginAllowed));
    }

    #[test]
    fn check_cors_origin_reflected() {
        let headers = make_headers("https://evil.com", "true");
        let analysis = analyze_cors("https://evil.com", &headers);
        let issues = check_cors_issues(&analysis, "https://evil.com");
        assert!(issues.contains(&CorsIssue::OriginReflected("https://evil.com".to_string())));
    }

    #[test]
    fn check_cors_no_issues() {
        let headers = make_headers("https://trusted.com", "false");
        let analysis = analyze_cors("https://example.com", &headers);
        let issues = check_cors_issues(&analysis, "https://example.com");
        assert!(issues.is_empty());
    }

    #[test]
    fn generate_test_origins_returns_variants() {
        let origins = generate_test_origins("example.com");
        assert!(origins.len() >= 4);
        assert!(origins.iter().any(|(o, _)| o == "null"));
        assert!(origins.iter().any(|(o, _)| o == "evil.com"));
    }

    #[test]
    fn cors_issue_descriptions() {
        assert!(!CorsIssue::WildcardWithCredentials.description().is_empty());
        assert!(!CorsIssue::NullOriginAllowed.description().is_empty());
    }
}
