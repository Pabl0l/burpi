use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::http_types::{HttpMethod, HttpRequest, HttpResponse, RequestSource};
use chrono::Utc;
use std::collections::HashMap;
use url::Url;
use uuid::Uuid;

/// Create a Finding with full control over severity, type, and title.
pub fn make_finding(severity: Severity, vuln_type: VulnerabilityType, title: &str) -> Finding {
    Finding::new(
        vuln_type,
        severity,
        Confidence::Firm,
        title.into(),
        "http://example.com".into(),
        Evidence {
            request: "GET / HTTP/1.1".into(),
            response: "200 OK".into(),
            response_snippet: None,
            payload: None,
            highlighting: None,
        },
    )
}

/// Create a Finding with severity only (defaults to XssReflected).
pub fn make_finding_simple(severity: Severity) -> Finding {
    make_finding(
        severity,
        VulnerabilityType::XssReflected,
        "Test finding",
    )
}

/// Create a rich Finding with builder methods for testing display/output.
pub fn make_finding_rich(severity: Severity, title: &str) -> Finding {
    Finding::new(
        VulnerabilityType::XssReflected,
        severity,
        Confidence::Firm,
        title.into(),
        "http://example.com/test".into(),
        Evidence {
            request: "GET /test HTTP/1.1\r\nHost: example.com".into(),
            response: "200 OK".into(),
            response_snippet: Some("<script>alert(1)</script>".into()),
            payload: Some("<script>alert(1)</script>".into()),
            highlighting: Some("alert".into()),
        },
    )
    .with_description("Reflected XSS in search parameter")
    .with_parameter("q")
    .with_remediation("Encode output and implement CSP")
    .with_cwe("CWE-79")
    .with_cvss(6.1)
}

/// Create a minimal HttpRequest for testing.
pub fn make_request(url: &str) -> HttpRequest {
    HttpRequest {
        id: Uuid::new_v4(),
        method: HttpMethod::Get,
        url: Url::parse(url).unwrap(),
        headers: HashMap::new(),
        body: None,
        timestamp: Utc::now(),
        source: RequestSource::Scanner,
    }
}

/// Create a minimal HttpResponse for testing.
pub fn make_response(status: u16) -> HttpResponse {
    HttpResponse {
        status_code: status,
        headers: HashMap::new(),
        body: None,
        timestamp: Utc::now(),
        content_length: None,
        content_type: None,
    }
}
