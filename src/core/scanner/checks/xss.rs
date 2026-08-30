use async_trait::async_trait;
use reqwest::Client;

use super::super::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use super::VulnerabilityCheck;
use crate::shared::error::BurpResult;
use crate::shared::text_utils::extract_context;

pub struct XssCheck;

pub const XSS_PAYLOADS: &[(&str, &str)] = &[
    ("<script>alert('XSS')</script>", "Basic script tag"),
    ("<img src=x onerror=alert('XSS')>", "Image onerror"),
    ("<svg onload=alert('XSS')>", "SVG onload"),
    ("javascript:alert('XSS')", "JavaScript URI"),
    ("<body onload=alert('XSS')>", "Body onload"),
    ("\" onmouseover=\"alert('XSS')\"", "Onmouseover attribute"),
    (
        "' onmouseover='alert('XSS')'",
        "Onmouseover attribute (single quote)",
    ),
    (
        "%3Cscript%3Ealert('XSS')%3C/script%3E",
        "URL encoded script tag",
    ),
    (
        "&lt;script&gt;alert('XSS')&lt;/script&gt;",
        "HTML entity encoded",
    ),
    (
        "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcLiCk=alert() )//",
        "Polyglot XSS",
    ),
    (
        "<scr<script>ipt>alert('XSS')</scr</script>ipt>",
        "Double tag bypass",
    ),
    ("<SCRIPT>alert('XSS')</SCRIPT>", "Uppercase tags"),
    ("<ScRiPt>alert('XSS')</ScRiPt>", "Mixed case tags"),
];

#[async_trait]
impl VulnerabilityCheck for XssCheck {
    fn name(&self) -> &str {
        "xss"
    }

    fn description(&self) -> &str {
        "Detects reflected Cross-Site Scripting (XSS) vulnerabilities"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::XssReflected]
    }

    fn needs_params(&self) -> bool {
        true
    }

    async fn check_with_params(
        &self,
        url: &str,
        params: &[String],
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        for param in params {
            for (payload, desc) in XSS_PAYLOADS {
                let mut test_url = url::Url::parse(url)
                    .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;

                test_url.query_pairs_mut().append_pair(param, payload);

                let response = client.get(test_url.as_str()).send().await;

                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    let body = resp.text().await.unwrap_or_default();

                    if body.contains(payload) {
                        let finding = Finding::new(
                            VulnerabilityType::XssReflected,
                            Severity::High,
                            Confidence::Firm,
                            format!("Reflected XSS in parameter '{}'", param),
                            url.to_string(),
                            Evidence {
                                request: format!("GET {}?{}={}", url, param, payload),
                                response: format!("{} {}", status, &body[..body.len().min(500)]),
                                response_snippet: find_reflection(&body, payload),
                                payload: Some(payload.to_string()),
                                highlighting: Some(payload.to_string()),
                            },
                        )
                        .with_parameter(param)
                        .with_description(&format!(
                            "The parameter '{}' reflects the input without proper sanitization. {}",
                            param, desc
                        ))
                        .with_remediation(
                            "Encode all user input before rendering in HTML. \
                             Use Content Security Policy headers. \
                             Validate and sanitize input on both client and server side.",
                        )
                        .with_cwe("CWE-79")
                        .with_cvss(6.1);

                        findings.push(finding);
                    }
                }
            }
        }

        Ok(findings)
    }

    async fn check(&self, _url: &str, _client: &Client) -> BurpResult<Vec<Finding>> {
        Ok(Vec::new())
    }
}

/// Find payload reflection in response body with 50 chars of context.
pub fn find_reflection(body: &str, payload: &str) -> Option<String> {
    extract_context(body, payload, 50)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── XssCheck metadata ──────────────────────────────────────

    #[test]
    fn xss_check_name() {
        let check = XssCheck;
        assert_eq!(check.name(), "xss");
    }

    #[test]
    fn xss_check_description() {
        let check = XssCheck;
        assert!(!check.description().is_empty());
    }

    #[test]
    fn xss_check_vuln_types() {
        let check = XssCheck;
        let types = check.vulnerability_types();
        assert_eq!(types.len(), 1);
        assert_eq!(types[0], VulnerabilityType::XssReflected);
    }

    #[test]
    fn xss_check_needs_params() {
        let check = XssCheck;
        assert!(check.needs_params());
    }

    // ── find_reflection ────────────────────────────────────────

    #[test]
    fn find_reflection_found() {
        let body = "Hello <script>alert('XSS')</script> world";
        let payload = "<script>alert('XSS')</script>";
        let result = find_reflection(body, payload);
        assert!(result.is_some());
        let snippet = result.unwrap();
        assert!(snippet.contains(payload));
        assert!(snippet.starts_with("..."));
        assert!(snippet.ends_with("..."));
    }

    #[test]
    fn find_reflection_not_found() {
        let body = "Hello world";
        let payload = "<script>alert('XSS')</script>";
        let result = find_reflection(body, payload);
        assert!(result.is_none());
    }

    #[test]
    fn find_reflection_at_start() {
        let body = "<script>alert('XSS')</script> rest of page";
        let payload = "<script>alert('XSS')</script>";
        let result = find_reflection(body, payload);
        assert!(result.is_some());
        let snippet = result.unwrap();
        assert!(snippet.contains(payload));
    }

    #[test]
    fn find_reflection_at_end() {
        let body = "page content <script>alert('XSS')</script>";
        let payload = "<script>alert('XSS')</script>";
        let result = find_reflection(body, payload);
        assert!(result.is_some());
    }

    #[test]
    fn find_reflection_context_50_chars() {
        let prefix = "A".repeat(100);
        let body = format!("{}<script>alert(1)</script>{}", prefix, "B".repeat(100));
        let payload = "<script>alert(1)</script>";
        let result = find_reflection(&body, payload).unwrap();
        // Should have ~50 chars before and after
        assert!(result.len() < payload.len() + 120);
        assert!(result.contains(payload));
    }

    #[test]
    fn find_reflection_empty_body() {
        let result = find_reflection("", "test");
        assert!(result.is_none());
    }

    // ── XSS_PAYLOADS coverage ──────────────────────────────────

    #[test]
    fn xss_payloads_non_empty() {
        assert!(!XSS_PAYLOADS.is_empty());
    }

    #[test]
    fn xss_payloads_have_descriptions() {
        for (payload, desc) in XSS_PAYLOADS {
            assert!(!payload.is_empty());
            assert!(!desc.is_empty());
        }
    }

    #[test]
    fn xss_payloads_contain_script_tags() {
        let has_script = XSS_PAYLOADS.iter().any(|(p, _)| p.contains("<script>"));
        assert!(has_script);
    }

    #[test]
    fn xss_payloads_contain_event_handlers() {
        let has_onerror = XSS_PAYLOADS.iter().any(|(p, _)| p.contains("onerror"));
        let has_onload = XSS_PAYLOADS.iter().any(|(p, _)| p.contains("onload"));
        assert!(has_onerror || has_onload);
    }

    #[test]
    fn xss_payloads_contain_javascript_uri() {
        let has_js = XSS_PAYLOADS.iter().any(|(p, _)| p.contains("javascript:"));
        assert!(has_js);
    }

    #[test]
    fn xss_payloads_contain_encoded() {
        let has_encoded = XSS_PAYLOADS.iter().any(|(p, _)| p.contains("%3C"));
        assert!(has_encoded);
    }

    #[test]
    fn xss_payloads_contain_uppercase() {
        let has_upper = XSS_PAYLOADS.iter().any(|(p, _)| p.contains("<SCRIPT>"));
        assert!(has_upper);
    }

    #[test]
    fn xss_payloads_contain_mixed_case() {
        let has_mixed = XSS_PAYLOADS.iter().any(|(p, _)| p.contains("<ScRiPt>"));
        assert!(has_mixed);
    }

    // ── check() without params returns empty ───────────────────

    #[tokio::test]
    async fn xss_check_without_params_returns_empty() {
        let check = XssCheck;
        let client = Client::new();
        let findings = check.check("http://example.com", &client).await.unwrap();
        assert!(findings.is_empty());
    }
}
