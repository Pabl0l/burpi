use async_trait::async_trait;
use regex::Regex;
use reqwest::Client;
use url::Url;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct CsrfCheck;

/// Common CSRF token input names
pub const CSRF_TOKEN_NAMES: &[&str] = &[
    "csrf",
    "csrf_token",
    "csrfToken",
    "CSRFToken",
    "token",
    "authenticity_token",
    "_token",
    "__RequestVerificationToken",
    "X-CSRF-Token",
    "X-CSRF-TOKEN",
    "csrfmiddlewaretoken",
    "django_middleware_csrf",
];

/// Common CSRF header names
pub const CSRF_HEADER_NAMES: &[&str] = &[
    "X-CSRF-Token",
    "X-CSRF-TOKEN",
    "X-Csrf-Token",
    "CSRF-Token",
    "CSRFToken",
];

/// Patterns that indicate CSRF protection might be present
pub const CSRF_PROTECTION_PATTERNS: &[&str] = &[
    r#"csrf"#,
    r#"token"#,
    r#"authenticity"#,
    r#"__RequestVerificationToken"#,
    r#"csrfmiddlewaretoken"#,
];

#[async_trait]
impl VulnerabilityCheck for CsrfCheck {
    fn name(&self) -> &str {
        "csrf"
    }

    fn description(&self) -> &str {
        "Detects missing or weak CSRF protection in forms and state-changing requests"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::SensitiveDataExposure]
    }

    fn needs_params(&self) -> bool {
        false
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        // First, get the page content
        let response = client.get(url).send().await;

        if let Ok(resp) = response {
            let _status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let body = resp.text().await.unwrap_or_default();

            // Check 1: Forms without CSRF tokens
            if let Some(forms) = extract_forms(&body) {
                for form in forms {
                    if !has_csrf_token(&form) {
                        findings.push(
                            Finding::new(
                                VulnerabilityType::SensitiveDataExposure,
                                Severity::High,
                                Confidence::Firm,
                                format!("Form missing CSRF protection at {}", url),
                                url.to_string(),
                                Evidence {
                                    request: format!("GET {}", url),
                                    response: format!("Form without CSRF token found: {}", form.action),
                                    response_snippet: Some(form.html_snippet),
                                    payload: None,
                                    highlighting: None,
                                },
                            )
                            .with_description(&format!(
                                "The form at {} does not include a CSRF token. \
                                 This allows attackers to perform Cross-Site Request Forgery attacks.",
                                url
                            ))
                            .with_remediation(
                                "Add CSRF tokens to all forms that perform state-changing operations. \
                                 Use frameworks' built-in CSRF protection (Django, Laravel, Spring Security, etc.). \
                                 Ensure tokens are unique per session and validated server-side.",
                            )
                            .with_cwe("CWE-352")
                            .with_cvss(8.8),
                        );
                    }
                }
            }

            // Check 2: State-changing endpoints without CSRF validation
            // Try to find endpoints that might be vulnerable
            if let Some(endpoints) = extract_potential_csrf_endpoints(&body, url) {
                for endpoint in endpoints {
                    // Try to submit a request without CSRF token
                    let endpoint_clone = endpoint.clone();
                    if let Ok(test_response) = client.post(&endpoint).send().await {
                        let test_status = test_response.status().as_u16();
                        // If the request succeeds without CSRF token, it's vulnerable
                        if (200..400).contains(&test_status) {
                            findings.push(
                                Finding::new(
                                    VulnerabilityType::SensitiveDataExposure,
                                    Severity::Critical,
                                    Confidence::Certain,
                                    format!("CSRF vulnerability confirmed: {} accepts requests without token", endpoint_clone),
                                    endpoint_clone,
                                    Evidence {
                                        request: format!("POST {}", endpoint),
                                        response: format!("Status: {}", test_status),
                                        response_snippet: None,
                                        payload: None,
                                        highlighting: None,
                                    },
                                )
                                .with_description(&format!(
                                    "The endpoint {} accepted a POST request without a CSRF token. \
                                     This confirms a CSRF vulnerability.",
                                    endpoint
                                ))
                                .with_remediation(
                                    "Implement CSRF token validation for all state-changing endpoints. \
                                     Use the Synchronizer Token Pattern: include a unique token in forms, \
                                     store it in the user's session, and validate it on submission.",
                                )
                                .with_cwe("CWE-352")
                                .with_cvss(8.8),
                            );
                        }
                    }
                }
            }

            // Check 3: Check for SameSite cookie attribute
            if let Some(cookies) = headers.get("set-cookie") {
                let cookie_str = cookies.to_str().unwrap_or("");
                if !cookie_str.to_lowercase().contains("samesite") {
                    findings.push(
                        Finding::new(
                            VulnerabilityType::SensitiveDataExposure,
                            Severity::Medium,
                            Confidence::Tentative,
                            "Missing SameSite cookie attribute".to_string(),
                            url.to_string(),
                            Evidence {
                                request: format!("GET {}", url),
                                response: format!("Cookies without SameSite attribute: {}", cookie_str),
                                response_snippet: None,
                                payload: None,
                                highlighting: None,
                            },
                        )
                        .with_description(
                            "Cookies are set without the SameSite attribute. This can make CSRF attacks easier. \
                             Modern browsers default to SameSite=Lax, but explicit configuration is recommended.",
                        )
                        .with_remediation(
                            "Set the SameSite attribute on cookies: SameSite=Strict for sensitive cookies, \
                             SameSite=Lax for most others. This prevents cookies from being sent in cross-site requests.",
                        )
                        .with_cwe("CWE-1275")
                        .with_cvss(5.4),
                    );
                }
            }

            // Check 4: Check if the site uses GET for state-changing operations
            if let Some(get_forms) = extract_forms_with_get_method(&body) {
                for form in get_forms {
                    findings.push(
                        Finding::new(
                            VulnerabilityType::SensitiveDataExposure,
                            Severity::High,
                            Confidence::Certain,
                            format!("State-changing form uses GET method at {}", url),
                            url.to_string(),
                            Evidence {
                                request: format!("GET {}", url),
                                response: format!("Form with GET method: {}", form.action),
                                response_snippet: Some(form.html_snippet),
                                payload: None,
                                highlighting: None,
                            },
                        )
                        .with_description(&format!(
                            "The form at {} uses the GET method for what appears to be a state-changing operation. \
                             GET requests can be triggered via images, scripts, or links, making CSRF trivial.",
                            url
                        ))
                        .with_remediation(
                            "Change the form method from GET to POST for all state-changing operations. \
                             GET should only be used for idempotent, read-only requests.",
                        )
                        .with_cwe("CWE-352")
                        .with_cvss(7.5),
                    );
                }
            }
        }

        Ok(findings)
    }
}

/// Form information extracted from HTML
#[derive(Debug)]
struct FormInfo {
    action: String,
    method: String,
    html_snippet: String,
    has_token: bool,
}

/// Extract all forms from HTML
fn extract_forms(html: &str) -> Option<Vec<FormInfo>> {
    let form_regex = Regex::new(r#"(?i)<form\s+([^>]*)>"#).unwrap();
    let mut forms = Vec::new();

    for cap in form_regex.captures_iter(html) {
        let form_attrs = cap.get(1).unwrap().as_str();
        let action = extract_attribute(form_attrs, "action").unwrap_or_default();
        let method = extract_attribute(form_attrs, "method")
            .unwrap_or_else(|| "get".to_string())
            .to_lowercase();

        // Get a snippet of the form
        let start = cap.get(0).unwrap().start();
        let end = html[start..]
            .find("</form>")
            .map(|i| start + i + 7)
            .unwrap_or(html.len());
        let html_snippet = html[start..end.min(start + 200)].to_string();

        let has_token = has_csrf_token_in_form(&html[start..end]);

        forms.push(FormInfo {
            action: if action.is_empty() {
                String::new()
            } else {
                action
            },
            method,
            html_snippet,
            has_token,
        });
    }

    if forms.is_empty() {
        None
    } else {
        Some(forms)
    }
}

/// Check if a form has CSRF token
fn has_csrf_token(form: &FormInfo) -> bool {
    has_csrf_token_in_form(&form.html_snippet)
}

/// Check if HTML snippet contains CSRF token
fn has_csrf_token_in_form(html: &str) -> bool {
    for token_name in CSRF_TOKEN_NAMES {
        if html.to_lowercase().contains(&token_name.to_lowercase()) {
            return true;
        }
    }
    false
}

/// Extract attribute value from HTML attributes string
fn extract_attribute(attrs: &str, attr_name: &str) -> Option<String> {
    let attr_regex = Regex::new(&format!(r#"{}=\"([^\"]*)\""#, attr_name)).unwrap();
    if let Some(cap) = attr_regex.captures(attrs) {
        return Some(cap.get(1).unwrap().as_str().to_string());
    }

    let attr_regex = Regex::new(&format!(r#"{}='([^']*)'"#, attr_name)).unwrap();
    if let Some(cap) = attr_regex.captures(attrs) {
        return Some(cap.get(1).unwrap().as_str().to_string());
    }

    let attr_regex = Regex::new(&format!(r#"{}=([^\s>]*)"#, attr_name)).unwrap();
    if let Some(cap) = attr_regex.captures(attrs) {
        return Some(cap.get(1).unwrap().as_str().to_string());
    }
    None
}

/// Extract forms that use GET method
fn extract_forms_with_get_method(html: &str) -> Option<Vec<FormInfo>> {
    if let Some(forms) = extract_forms(html) {
        let get_forms: Vec<FormInfo> = forms
            .into_iter()
            .filter(|f| f.method == "get")
            .filter(|f| {
                // Filter out forms that are likely search forms (less critical)
                let action_lower = f.action.to_lowercase();
                !action_lower.contains("search")
                    && !action_lower.contains("query")
                    && !action_lower.contains("?q=")
            })
            .collect();
        if get_forms.is_empty() {
            None
        } else {
            Some(get_forms)
        }
    } else {
        None
    }
}

/// Extract potential CSRF endpoints from HTML
fn extract_potential_csrf_endpoints(html: &str, base_url: &str) -> Option<Vec<String>> {
    let mut endpoints = Vec::new();

    // Look for form actions
    if let Some(forms) = extract_forms(html) {
        for form in forms {
            if form.method == "post" && !form.has_token {
                endpoints.push(form.action);
            }
        }
    }

    // Look for common state-changing endpoints
    let common_endpoints = &[
        "login", "logout", "register", "signup", "delete", "remove", "update", "edit", "save",
        "submit", "change", "password", "admin", "user", "account", "profile", "settings",
    ];

    for endpoint in common_endpoints {
        let parsed = Url::parse(base_url).ok()?;
        let path = format!("{}/{}", parsed.path().trim_end_matches('/'), endpoint);
        let full_url = format!("{}://{}{}", parsed.scheme(), parsed.host_str()?, path);
        endpoints.push(full_url);
    }

    if endpoints.is_empty() {
        None
    } else {
        Some(endpoints)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_check_name_and_description() {
        let check = CsrfCheck;
        assert_eq!(check.name(), "csrf");
        assert!(!check.description().is_empty());
    }

    #[test]
    fn csrf_check_vulnerability_types() {
        let check = CsrfCheck;
        let types = check.vulnerability_types();
        assert_eq!(types.len(), 1);
        assert!(types.contains(&VulnerabilityType::SensitiveDataExposure));
    }

    #[test]
    fn csrf_check_does_not_need_params() {
        let check = CsrfCheck;
        assert!(!check.needs_params());
    }

    #[test]
    fn extract_attribute_simple() {
        let attrs = r#"action="/login" method="post""#;
        assert_eq!(
            extract_attribute(attrs, "action"),
            Some("/login".to_string())
        );
        assert_eq!(extract_attribute(attrs, "method"), Some("post".to_string()));
    }

    #[test]
    fn extract_attribute_single_quotes() {
        let attrs = r#"action='/login' method='post'"#;
        assert_eq!(
            extract_attribute(attrs, "action"),
            Some("/login".to_string())
        );
    }

    #[test]
    fn extract_attribute_no_quotes() {
        let attrs = r#"action=/login method=post"#;
        assert_eq!(
            extract_attribute(attrs, "action"),
            Some("/login".to_string())
        );
    }

    #[test]
    fn extract_attribute_not_found() {
        let attrs = r#"action="/login" method="post""#;
        assert_eq!(extract_attribute(attrs, "enctype"), None);
    }

    #[test]
    fn has_csrf_token_in_form_true() {
        let html = r#"<form><input type="hidden" name="csrf_token" value="abc123"></form>"#;
        assert!(has_csrf_token_in_form(html));
    }

    #[test]
    fn has_csrf_token_in_form_false() {
        let html = r#"<form><input type="text" name="username"></form>"#;
        assert!(!has_csrf_token_in_form(html));
    }

    #[test]
    fn extract_forms_basic() {
        let html = r#"
            <form action="/login" method="post"><input name="user"></form>
            <form action="/search" method="get"><input name="q"></form>
        "#;
        let forms = extract_forms(html).unwrap();
        assert_eq!(forms.len(), 2);
        assert_eq!(forms[0].action, "/login");
        assert_eq!(forms[0].method, "post");
        assert_eq!(forms[1].action, "/search");
        assert_eq!(forms[1].method, "get");
    }

    #[test]
    fn extract_forms_no_forms() {
        let html = r#"<div>No forms here</div>"#;
        assert!(extract_forms(html).is_none());
    }

    #[test]
    fn test_extract_forms_with_get_method() {
        let html = r#"
            <form action="/login" method="post"><input name="user"></form>
            <form action="/search" method="get"><input name="q"></form>
            <form action="/delete" method="get"><input name="id"></form>
        "#;
        let forms = extract_forms_with_get_method(html).unwrap();
        // Should return forms with GET method that are not search
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].action, "/delete");
    }

    #[test]
    fn csrf_protection_patterns_cover_common_names() {
        for name in CSRF_TOKEN_NAMES {
            let html = format!(r#"<input type="hidden" name="{}" value="abc">"#, name);
            assert!(
                has_csrf_token_in_form(&html),
                "Should detect token name: {}",
                name
            );
        }
    }
}
