//! Content Security Policy (CSP) analysis.
//!
//! Parses CSP headers, detects weaknesses, and suggests bypasses.

/// A parsed CSP directive.
#[derive(Debug, Clone)]
pub struct CspDirective {
    pub name: String,
    pub values: Vec<String>,
}

/// Weaknesses found in CSP configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CspWeakness {
    UnsafeInline,
    UnsafeEval,
    UnsafeInlineStyles,
    WildcardSource,
    NullSource,
    DataUri,
    BlobUri,
    LooseFileSystem,
    NoUpgradeInsecureRequests,
    NoFrameAncestors,
    NoBaseUri,
    NoFormAction,
    ReportOnly,
}

impl CspWeakness {
    pub fn description(&self) -> &'static str {
        match self {
            Self::UnsafeInline => "Allows inline scripts/styles (bypassable with nonce/hash)",
            Self::UnsafeEval => "Allows eval() (enables XSS payload execution)",
            Self::UnsafeInlineStyles => "Allows inline styles (CSS injection possible)",
            Self::WildcardSource => "Wildcard source allows loading from any origin",
            Self::NullSource => "Null origin allowed (can be triggered from sandboxed iframes)",
            Self::DataUri => "Data URIs allowed (can contain malicious content)",
            Self::BlobUri => "Blob URIs allowed (can be used to bypass restrictions)",
            Self::LooseFileSystem => "Filesystem access too permissive",
            Self::NoUpgradeInsecureRequests => "Missing upgrade-insecure-requests",
            Self::NoFrameAncestors => "Missing frame-ancestors (clickjacking possible)",
            Self::NoBaseUri => "Missing base-uri (base tag injection possible)",
            Self::NoFormAction => "Missing form-action (form hijacking possible)",
            Self::ReportOnly => "CSP is report-only (not enforced)",
        }
    }

    pub fn severity(&self) -> crate::core::scanner::findings::Severity {
        use crate::core::scanner::findings::Severity;
        match self {
            Self::UnsafeEval | Self::WildcardSource => Severity::High,
            Self::UnsafeInline | Self::NullSource | Self::DataUri => Severity::Medium,
            Self::NoFrameAncestors | Self::NoBaseUri | Self::NoFormAction => Severity::Medium,
            Self::BlobUri | Self::LooseFileSystem | Self::NoUpgradeInsecureRequests => {
                Severity::Low
            }
            Self::UnsafeInlineStyles | Self::ReportOnly => Severity::Info,
        }
    }
}

/// Analysis result for a CSP header.
#[derive(Debug, Clone)]
pub struct CspAnalysis {
    pub has_csp: bool,
    pub directives: Vec<CspDirective>,
    pub weaknesses: Vec<CspWeakness>,
    pub bypassable: bool,
    pub raw_header: String,
}

/// Parse a CSP header string into directives.
pub fn parse_csp(csp: &str) -> Vec<CspDirective> {
    csp.split(';')
        .filter_map(|part| {
            let part = part.trim();
            if part.is_empty() {
                return None;
            }
            let mut parts = part.splitn(2, ' ');
            let name = parts.next()?.to_string();
            let values = parts
                .next()
                .map(|v| v.split_whitespace().map(|s| s.to_string()).collect())
                .unwrap_or_default();
            Some(CspDirective { name, values })
        })
        .collect()
}

/// Analyze CSP directives for weaknesses.
pub fn analyze_csp(csp: &str) -> CspAnalysis {
    let directives = parse_csp(csp);
    let mut weaknesses = Vec::new();

    for directive in &directives {
        match directive.name.as_str() {
            "script-src" | "default-src" => {
                if directive.values.contains(&"'unsafe-inline'".to_string()) {
                    weaknesses.push(CspWeakness::UnsafeInline);
                }
                if directive.values.contains(&"'unsafe-eval'".to_string()) {
                    weaknesses.push(CspWeakness::UnsafeEval);
                }
                if directive.values.contains(&"'unsafe-hashes'".to_string()) {
                    weaknesses.push(CspWeakness::UnsafeInline);
                }
                if directive.values.contains(&"*".to_string()) {
                    weaknesses.push(CspWeakness::WildcardSource);
                }
                if directive.values.contains(&"null:".to_string())
                    || directive.values.contains(&"null".to_string())
                {
                    weaknesses.push(CspWeakness::NullSource);
                }
                if directive.values.iter().any(|v| v.starts_with("data:")) {
                    weaknesses.push(CspWeakness::DataUri);
                }
                if directive.values.iter().any(|v| v.starts_with("blob:")) {
                    weaknesses.push(CspWeakness::BlobUri);
                }
            }
            "style-src" => {
                if directive.values.contains(&"'unsafe-inline'".to_string()) {
                    weaknesses.push(CspWeakness::UnsafeInlineStyles);
                }
            }
            "frame-ancestors"
                if !directive.values.contains(&"'none'".to_string())
                    && !directive.values.iter().any(|v| v != "*") =>
            {
                weaknesses.push(CspWeakness::NoFrameAncestors);
            }
            "base-uri"
                if !directive.values.contains(&"'self'".to_string())
                    && !directive.values.contains(&"'none'".to_string()) =>
            {
                weaknesses.push(CspWeakness::NoBaseUri);
            }
            "form-action"
                if !directive.values.contains(&"'self'".to_string())
                    && !directive.values.contains(&"'none'".to_string()) =>
            {
                weaknesses.push(CspWeakness::NoFormAction);
            }
            _ => {}
        }
    }

    // Check for upgrade-insecure-requests
    let has_upgrade = directives
        .iter()
        .any(|d| d.name == "upgrade-insecure-requests");
    if !has_upgrade {
        weaknesses.push(CspWeakness::NoUpgradeInsecureRequests);
    }

    let bypassable = weaknesses.iter().any(|w| {
        matches!(
            w,
            CspWeakness::UnsafeInline
                | CspWeakness::UnsafeEval
                | CspWeakness::WildcardSource
                | CspWeakness::NullSource
                | CspWeakness::DataUri
        )
    });

    CspAnalysis {
        has_csp: !directives.is_empty(),
        directives,
        weaknesses,
        bypassable,
        raw_header: csp.to_string(),
    }
}

/// Analyze CSP from HTTP response headers.
pub fn analyze_csp_from_headers(
    headers: &std::collections::HashMap<String, String>,
) -> Option<CspAnalysis> {
    headers
        .get("content-security-policy")
        .map(|csp| analyze_csp(csp))
}

/// Analyze CSP-Report-Only header.
pub fn analyze_csp_report_only(
    headers: &std::collections::HashMap<String, String>,
) -> Option<CspAnalysis> {
    headers
        .get("content-security-policy-report-only")
        .map(|csp| {
            let mut analysis = analyze_csp(csp);
            analysis.weaknesses.push(CspWeakness::ReportOnly);
            analysis
        })
}

/// Suggest CSP bypass techniques based on weaknesses.
pub fn suggest_bypasses(analysis: &CspAnalysis) -> Vec<&'static str> {
    let mut suggestions = Vec::new();

    for weakness in &analysis.weaknesses {
        match weakness {
            CspWeakness::UnsafeInline => {
                suggestions.push("Use <script>标签 with event handlers (onerror, onload)");
                suggestions.push("Use javascript: URI in anchor tags");
            }
            CspWeakness::UnsafeEval => {
                suggestions.push("Use eval() to execute XSS payloads");
                suggestions.push("Use setTimeout/setInterval with string arguments");
            }
            CspWeakness::WildcardSource => {
                suggestions.push("Load script from external domain");
                suggestions.push("Use JSONP endpoint on allowed domain");
            }
            CspWeakness::NullSource => {
                suggestions.push("Use sandboxed iframe with null origin");
                suggestions.push("Use data: URI in iframe");
            }
            CspWeakness::DataUri => {
                suggestions.push("Embed script in data: URI");
                suggestions.push("Use base64 encoded payload in data: URI");
            }
            _ => {}
        }
    }

    suggestions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_csp_basic() {
        let csp = "default-src 'self'; script-src 'self' 'unsafe-inline'";
        let directives = parse_csp(csp);
        assert_eq!(directives.len(), 2);
        assert_eq!(directives[0].name, "default-src");
        assert_eq!(directives[1].name, "script-src");
    }

    #[test]
    fn parse_csp_with_values() {
        let csp = "script-src 'self' https://example.com 'unsafe-inline'";
        let directives = parse_csp(csp);
        assert_eq!(directives.len(), 1);
        assert_eq!(directives[0].values.len(), 3);
        assert!(directives[0].values.contains(&"'self'".to_string()));
        assert!(directives[0]
            .values
            .contains(&"https://example.com".to_string()));
    }

    #[test]
    fn parse_csp_empty() {
        let directives = parse_csp("");
        assert!(directives.is_empty());
    }

    #[test]
    fn analyze_csp_unsafe_inline() {
        let csp = "script-src 'self' 'unsafe-inline'";
        let analysis = analyze_csp(csp);
        assert!(analysis.has_csp);
        assert!(analysis.weaknesses.contains(&CspWeakness::UnsafeInline));
        assert!(analysis.bypassable);
    }

    #[test]
    fn analyze_csp_unsafe_eval() {
        let csp = "script-src 'self' 'unsafe-eval'";
        let analysis = analyze_csp(csp);
        assert!(analysis.weaknesses.contains(&CspWeakness::UnsafeEval));
        assert!(analysis.bypassable);
    }

    #[test]
    fn analyze_csp_wildcard() {
        let csp = "script-src *";
        let analysis = analyze_csp(csp);
        assert!(analysis.weaknesses.contains(&CspWeakness::WildcardSource));
        assert!(analysis.bypassable);
    }

    #[test]
    fn analyze_csp_strict() {
        let csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'";
        let analysis = analyze_csp(csp);
        assert!(analysis.has_csp);
        assert!(!analysis.bypassable);
    }

    #[test]
    fn csp_report_only_analysis() {
        let mut headers = std::collections::HashMap::new();
        headers.insert(
            "content-security-policy-report-only".to_string(),
            "script-src 'self'".to_string(),
        );
        let analysis = analyze_csp_report_only(&headers).unwrap();
        assert!(analysis.weaknesses.contains(&CspWeakness::ReportOnly));
    }

    #[test]
    fn suggest_bypasses_for_eval() {
        let csp = "script-src 'self' 'unsafe-eval'";
        let analysis = analyze_csp(csp);
        let suggestions = suggest_bypasses(&analysis);
        assert!(!suggestions.is_empty());
    }

    #[test]
    fn weakness_severity_mapping() {
        assert_eq!(
            CspWeakness::UnsafeEval.severity(),
            crate::core::scanner::findings::Severity::High
        );
        assert_eq!(
            CspWeakness::WildcardSource.severity(),
            crate::core::scanner::findings::Severity::High
        );
        assert_eq!(
            CspWeakness::UnsafeInline.severity(),
            crate::core::scanner::findings::Severity::Medium
        );
        assert_eq!(
            CspWeakness::ReportOnly.severity(),
            crate::core::scanner::findings::Severity::Info
        );
    }

    #[test]
    fn weakness_description_not_empty() {
        assert!(!CspWeakness::UnsafeInline.description().is_empty());
        assert!(!CspWeakness::WildcardSource.description().is_empty());
    }
}
