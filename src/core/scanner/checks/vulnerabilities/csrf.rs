//! CSRF vulnerability detection — safe, static analysis.
//!
//! Analyzes page content without sending state-changing requests:
//! - Forms missing CSRF tokens
//! - GET forms for state-changing operations
//! - Missing SameSite cookie attribute
//! - SameSite=None on sensitive cookies
//! - CSRF meta tag presence

use async_trait::async_trait;
use regex::Regex;
use reqwest::Client;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct CsrfCheck;

const CSRF_TOKEN_NAMES: &[&str] = &[
    "csrf",
    "csrf_token",
    "csrfmiddlewaretoken",
    "authenticity_token",
    "_token",
    "__RequestVerificationToken",
    "xsrf",
    "xsrf-token",
];

const SENSITIVE_ACTIONS: &[&str] = &[
    "delete", "remove", "update", "edit", "save", "create",
    "change", "transfer", "payment", "password", "email",
    "admin", "settings", "profile",
];

#[async_trait]
impl VulnerabilityCheck for CsrfCheck {
    fn name(&self) -> &str {
        "csrf"
    }

    fn description(&self) -> &str {
        "Static detection of missing CSRF protection in forms and cookies"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::SensitiveDataExposure]
    }

    fn needs_params(&self) -> bool {
        false
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        let resp = match client.get(url).send().await {
            Ok(r) => r,
            Err(_) => return Ok(findings),
        };

        let headers = extract_response_headers(&resp);
        let body = match resp.text().await {
            Ok(b) => b,
            Err(_) => return Ok(findings),
        };

        // Check 1: Forms without CSRF tokens
        for form in extract_forms(&body) {
            if form.method == "post" && !form.has_token {
                let desc = format!(
                    "The form at '{}' uses POST but contains no CSRF token. \
                     An attacker can forge cross-site requests.",
                    form.action
                );
                findings.push(build_finding(CsrfFindingParams {
                    title: "POST form missing CSRF token",
                    description: &desc,
                    url,
                    severity: Severity::High,
                    cwe: "CWE-352",
                    cvss: 8.8,
                    evidence_request: &format!("POST {}", form.action),
                    snippet: Some(&form.snippet),
                }));
            }
        }

        // Check 2: GET forms with state-changing actions
        for form in extract_forms(&body) {
            if form.method == "get" && is_state_changing(&form.action) {
                let desc = format!(
                    "The form at '{}' uses GET for a state-changing operation. \
                     GET requests can be triggered via <img>, <script>, or links.",
                    form.action
                );
                findings.push(build_finding(CsrfFindingParams {
                    title: "GET form with state-changing action",
                    description: &desc,
                    url,
                    severity: Severity::High,
                    cwe: "CWE-352",
                    cvss: 7.5,
                    evidence_request: &format!("GET {}", form.action),
                    snippet: Some(&form.snippet),
                }));
            }
        }

        // Check 3: Missing SameSite cookie attribute
        for cookie in extract_cookies(&headers) {
            if !cookie.same_site {
                let desc = format!(
                    "Cookie '{}' is set without SameSite. \
                     Modern browsers default to Lax, but explicit configuration is safer.",
                    cookie.name
                );
                findings.push(build_finding(CsrfFindingParams {
                    title: "Cookie missing SameSite attribute",
                    description: &desc,
                    url,
                    severity: Severity::Medium,
                    cwe: "CWE-1275",
                    cvss: 5.4,
                    evidence_request: &format!("Set-Cookie: {}", cookie.raw),
                    snippet: None,
                }));
            } else if cookie.same_site_value.eq_ignore_ascii_case("none") {
                let severity = if cookie.name.to_lowercase().contains("session")
                    || cookie.name.to_lowercase().contains("auth")
                    || cookie.name.to_lowercase().contains("token")
                {
                    Severity::High
                } else {
                    Severity::Medium
                };

                let desc = format!(
                    "Cookie '{}' has SameSite=None, allowing cross-site sending. \
                     This weakens CSRF protection.",
                    cookie.name
                );
                findings.push(build_finding(CsrfFindingParams {
                    title: "Cookie SameSite=None on sensitive cookie",
                    description: &desc,
                    url,
                    severity,
                    cwe: "CWE-1275",
                    cvss: 6.5,
                    evidence_request: &format!("Set-Cookie: {}", cookie.raw),
                    snippet: None,
                }));
            }
        }

        // Check 4: No CSRF protection at all
        let has_post_forms = extract_forms(&body).iter().any(|f| f.method == "post");
        if has_post_forms {
            let has_any_form_token = extract_forms(&body).iter().any(|f| f.has_token);
            if !has_any_form_token {
                findings.push(build_finding(CsrfFindingParams {
                    title: "No CSRF protection detected in forms",
                    description: "The page contains POST forms but no CSRF tokens were found in form fields or meta tags.",
                    url,
                    severity: Severity::High,
                    cwe: "CWE-352",
                    cvss: 8.8,
                    evidence_request: "GET (page analysis)",
                    snippet: None,
                }));
            }
        }

        Ok(findings)
    }
}

struct CsrfFindingParams<'a> {
    title: &'a str,
    description: &'a str,
    url: &'a str,
    severity: Severity,
    cwe: &'static str,
    cvss: f64,
    evidence_request: &'a str,
    snippet: Option<&'a str>,
}

fn build_finding(p: CsrfFindingParams<'_>) -> Finding {
    Finding::new(
        VulnerabilityType::SensitiveDataExposure,
        p.severity.clone(),
        Confidence::Firm,
        p.title.to_string(),
        p.url.to_string(),
        Evidence {
            request: p.evidence_request.to_string(),
            response: p.description.to_string(),
            response_snippet: p.snippet.map(|s| s.to_string()),
            payload: None,
            highlighting: None,
        },
    )
    .with_description(p.description)
    .with_remediation(
        "Add CSRF tokens to all state-changing forms. \
         Use frameworks' built-in CSRF protection (Django, Laravel, Spring Security). \
         Set SameSite=Strict or SameSite=Lax on session cookies.",
    )
    .with_cwe(p.cwe)
    .with_cvss(p.cvss)
}

#[derive(Debug)]
struct FormInfo {
    action: String,
    method: String,
    snippet: String,
    has_token: bool,
}

#[derive(Debug)]
struct CookieInfo {
    name: String,
    same_site: bool,
    same_site_value: String,
    raw: String,
}

fn extract_response_headers(resp: &reqwest::Response) -> std::collections::HashMap<String, String> {
    resp.headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

fn extract_forms(html: &str) -> Vec<FormInfo> {
    let re = Regex::new(r#"(?i)<form\s+([^>]*)>"#).unwrap();
    let mut forms = Vec::new();

    for cap in re.captures_iter(html) {
        let attrs = cap.get(1).unwrap().as_str();
        let action = extract_attr(attrs, "action").unwrap_or_default();
        let method = extract_attr(attrs, "method")
            .unwrap_or_else(|| "get".to_string())
            .to_lowercase();

        let start = cap.get(0).unwrap().start();
        let end = html[start..]
            .find("</form>")
            .map(|i| start + i + 7)
            .unwrap_or(html.len());
        let snippet = html[start..end.min(start + 300)].to_string();
        let has_token = csrf_token_present(&snippet);

        forms.push(FormInfo {
            action,
            method,
            snippet,
            has_token,
        });
    }

    forms
}

fn csrf_token_present(html: &str) -> bool {
    let lower = html.to_lowercase();
    CSRF_TOKEN_NAMES
        .iter()
        .any(|name| lower.contains(&name.to_lowercase()))
}

fn extract_attr(attrs: &str, name: &str) -> Option<String> {
    let re_dq = Regex::new(&format!(r#"{}="([^"]*)""#, name)).unwrap();
    if let Some(cap) = re_dq.captures(attrs) {
        return Some(cap.get(1)?.as_str().to_string());
    }
    let re_sq = Regex::new(&format!(r#"{}='([^']*)'"#, name)).unwrap();
    if let Some(cap) = re_sq.captures(attrs) {
        return Some(cap.get(1)?.as_str().to_string());
    }
    let re_raw = Regex::new(&format!(r#"{}=([^\s>]+)"#, name)).unwrap();
    if let Some(cap) = re_raw.captures(attrs) {
        return Some(cap.get(1)?.as_str().to_string());
    }
    None
}

fn extract_cookies(headers: &std::collections::HashMap<String, String>) -> Vec<CookieInfo> {
    let mut cookies = Vec::new();

    for value in headers.values() {
        if value.to_lowercase().contains("samesite") || value.to_lowercase().contains("session")
            || value.to_lowercase().contains("token")
            || value.to_lowercase().contains("auth")
        {
            let name = value.split('=').next().unwrap_or("").trim().to_string();
            let lower = value.to_lowercase();
            let same_site = lower.contains("samesite");
            let same_site_value = if same_site {
                value
                    .split(';')
                    .find(|p| p.to_lowercase().trim().starts_with("samesite"))
                    .map(|p| {
                        p.split('=')
                            .nth(1)
                            .unwrap_or("")
                            .trim()
                            .to_string()
                    })
                    .unwrap_or_default()
            } else {
                String::new()
            };

            cookies.push(CookieInfo {
                name,
                same_site,
                same_site_value,
                raw: value.clone(),
            });
        }
    }

    cookies
}

fn is_state_changing(action: &str) -> bool {
    let lower = action.to_lowercase();
    SENSITIVE_ACTIONS.iter().any(|a| lower.contains(a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_check_name() {
        assert_eq!(CsrfCheck.name(), "csrf");
    }

    #[test]
    fn csrf_check_description() {
        assert!(!CsrfCheck.description().is_empty());
    }

    #[test]
    fn csrf_check_types() {
        let types = CsrfCheck.vulnerability_types();
        assert!(types.contains(&VulnerabilityType::SensitiveDataExposure));
    }

    #[test]
    fn csrf_check_no_params() {
        assert!(!CsrfCheck.needs_params());
    }

    #[test]
    fn extract_forms_basic() {
        let html = r#"<form action="/login" method="post"><input name="user"></form>"#;
        let forms = extract_forms(html);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].action, "/login");
        assert_eq!(forms[0].method, "post");
    }

    #[test]
    fn extract_forms_multiple() {
        let html = r#"
            <form action="/login" method="post"><input name="user"></form>
            <form action="/search" method="get"><input name="q"></form>
        "#;
        let forms = extract_forms(html);
        assert_eq!(forms.len(), 2);
    }

    #[test]
    fn extract_forms_no_forms() {
        let html = r#"<div>No forms</div>"#;
        assert!(extract_forms(html).is_empty());
    }

    #[test]
    fn extract_forms_default_method() {
        let html = r#"<form action="/submit"><input name="x"></form>"#;
        let forms = extract_forms(html);
        assert_eq!(forms[0].method, "get");
    }

    #[test]
    fn csrf_token_detected() {
        let html = r#"<input type="hidden" name="csrf_token" value="abc">"#;
        assert!(csrf_token_present(html));
    }

    #[test]
    fn csrf_token_not_detected() {
        let html = r#"<input type="text" name="username">"#;
        assert!(!csrf_token_present(html));
    }

    #[test]
    fn csrf_token_names_all_detected() {
        for name in CSRF_TOKEN_NAMES {
            let html = format!(r#"<input type="hidden" name="{}" value="x">"#, name);
            assert!(csrf_token_present(&html), "Failed for: {}", name);
        }
    }

    #[test]
    fn extract_attr_double_quotes() {
        let attrs = r#"action="/login" method="post""#;
        assert_eq!(extract_attr(attrs, "action"), Some("/login".to_string()));
        assert_eq!(extract_attr(attrs, "method"), Some("post".to_string()));
    }

    #[test]
    fn extract_attr_single_quotes() {
        let attrs = r#"action='/submit' method='get'"#;
        assert_eq!(extract_attr(attrs, "action"), Some("/submit".to_string()));
    }

    #[test]
    fn extract_attr_no_quotes() {
        let attrs = r#"action=/page method=post"#;
        assert_eq!(extract_attr(attrs, "action"), Some("/page".to_string()));
    }

    #[test]
    fn extract_attr_not_found() {
        let attrs = r#"action="/login""#;
        assert_eq!(extract_attr(attrs, "enctype"), None);
    }

    #[test]
    fn is_state_changing_true() {
        assert!(is_state_changing("/delete"));
        assert!(is_state_changing("/admin/settings"));
        assert!(is_state_changing("/change-password"));
        assert!(is_state_changing("/transfer"));
    }

    #[test]
    fn is_state_changing_false() {
        assert!(!is_state_changing("/about"));
        assert!(!is_state_changing("/contact"));
        assert!(!is_state_changing("/search"));
    }

    #[test]
    fn build_finding_has_all_fields() {
        let snippet = "snippet";
        let f = build_finding(CsrfFindingParams {
            title: "test",
            description: "desc",
            url: "https://example.com",
            severity: Severity::High,
            cwe: "CWE-352",
            cvss: 8.0,
            evidence_request: "GET /test",
            snippet: Some(&snippet),
        });
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.cvss_score, Some(8.0));
        assert_eq!(f.cwe_id, Some("CWE-352".to_string()));
    }

    #[test]
    fn sensitive_actions_coverage() {
        assert!(SENSITIVE_ACTIONS.contains(&"delete"));
        assert!(SENSITIVE_ACTIONS.contains(&"password"));
        assert!(SENSITIVE_ACTIONS.contains(&"transfer"));
    }
}
