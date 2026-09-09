use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct OpenRedirectCheck;

pub const REDIRECT_PAYLOADS: &[&str] = &[
    "https://evil.com",
    "//evil.com",
    "https://evil.com%00.example.com",
    "https://evil.com%0d%0aLocation:%20evil.com",
    "/\\evil.com",
    "https://evil.com@trusted.com",
    "https://trusted.com.evil.com",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
];

pub const REDIRECT_PARAMS: &[&str] = &[
    "url",
    "redirect",
    "return",
    "return_to",
    "next",
    "continue",
    "dest",
    "destination",
    "redir",
    "redirect_url",
    "redirect_uri",
    "return_url",
    "go",
    "goto",
    "out",
    "view",
    "to",
    "link",
];

#[async_trait]
impl VulnerabilityCheck for OpenRedirectCheck {
    fn name(&self) -> &str {
        "redirect"
    }

    fn description(&self) -> &str {
        "Detects Open Redirect vulnerabilities"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::OpenRedirect]
    }

    async fn check(&self, url: &str, _client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();
        let parsed_url = url::Url::parse(url)
            .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;
        let original_host = parsed_url.host_str().unwrap_or("");

        // Build a no-redirect client to observe redirects
        let no_redirect_client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| crate::shared::error::BurpError::Connection(e.to_string()))?;

        // Check existing URL parameters
        for (param, _) in parsed_url.query_pairs() {
            for payload in REDIRECT_PAYLOADS {
                let test_url = match crate::core::scanner::checks::base::utils::replace_url_param(url, &param, payload) {
                    Some(u) => u,
                    None => continue,
                };

                let response = no_redirect_client.get(&test_url).send().await;

                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    if status == 301
                        || status == 302
                        || status == 303
                        || status == 307
                        || status == 308
                    {
                        if let Some(location) = resp.headers().get("location") {
                            let location_str = location.to_str().unwrap_or("");
                            if is_external_redirect(location_str, original_host) {
                                findings.push(
                                    Finding::new(
                                        VulnerabilityType::OpenRedirect,
                                        Severity::Medium,
                                        Confidence::Firm,
                                        format!("Open Redirect via parameter '{}'", param),
                                        url.to_string(),
                                        Evidence {
                                            request: format!(
                                                "GET {}?{}={}",
                                                url, param, payload
                                            ),
                                            response: format!(
                                                "{} Location: {}",
                                                status, location_str
                                            ),
                                            response_snippet: Some(format!(
                                                "Redirects to: {}",
                                                location_str
                                            )),
                                            payload: Some(payload.to_string()),
                                            highlighting: Some(location_str.to_string()),
                                        },
                                    )
                                    .with_parameter(&param)
                                    .with_description(&format!(
                                        "The application redirects to '{}' based on user input in '{}'. \
                                         An attacker could use this to redirect users to malicious sites.",
                                        location_str, param
                                    ))
                                    .with_remediation(
                                        "Validate redirect URLs against a whitelist of allowed domains. \
                                         Use relative URLs or internal redirect identifiers instead of user-supplied URLs.",
                                    )
                                    .with_cwe("CWE-601")
                                    .with_cvss(6.1),
                                );
                            }
                        }
                    }
                }
            }
        }

        // Check common redirect parameters not yet in URL.
        //
        // IMPORTANT: test each candidate param in ISOLATION on a clean base URL
        // (scheme + host + path, no query). If we kept the existing vulnerable
        // param in the URL, the redirect would be misattributed to every candidate
        // param and produce a flood of false positives.
        for param in REDIRECT_PARAMS {
            if parsed_url.query_pairs().any(|(k, _)| k == *param) {
                continue;
            }

            for payload in &REDIRECT_PAYLOADS[..3] {
                // Build a clean base URL without any query string
                let base = format!(
                    "{}://{}",
                    parsed_url.scheme(),
                    parsed_url.host_str().unwrap_or("")
                );
                let mut clean = url::Url::parse(&format!("{}{}", base, parsed_url.path())).unwrap();
                clean.query_pairs_mut().append_pair(param, payload);

                let response = no_redirect_client.get(clean.as_str()).send().await;

                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    if status == 301 || status == 302 || status == 307 {
                        if let Some(location) = resp.headers().get("location") {
                            let location_str = location.to_str().unwrap_or("");
                            if is_external_redirect(location_str, original_host) {
                                findings.push(
                                    Finding::new(
                                        VulnerabilityType::OpenRedirect,
                                        Severity::Medium,
                                        Confidence::Tentative,
                                        format!(
                                            "Potential Open Redirect via parameter '{}'",
                                            param
                                        ),
                                        url.to_string(),
                                        Evidence {
                                            request: format!("GET {}?{}={}", clean.as_str(), param, payload),
                                            response: format!(
                                                "{} Location: {}",
                                                status, location_str
                                            ),
                                            response_snippet: None,
                                            payload: Some(payload.to_string()),
                                            highlighting: None,
                                        },
                                    )
                                    .with_parameter(param)
                                    .with_remediation("Validate redirect URLs against a whitelist.")
                                    .with_cwe("CWE-601")
                                    .with_cvss(6.1),
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }

        Ok(findings)
    }
}

pub fn is_external_redirect(location: &str, original_host: &str) -> bool {
    // Protocol-relative URL pointing to different host
    if let Some(rest) = location.strip_prefix("//") {
        if let Some(host) = rest.split('/').next() {
            return host != original_host;
        }
    }

    // Absolute URL
    if let Ok(parsed) = url::Url::parse(location) {
        if let Some(host) = parsed.host_str() {
            return host != original_host;
        }
    }

    // javascript: or data: URIs
    location.starts_with("javascript:") || location.starts_with("data:")
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── OpenRedirectCheck metadata ─────────────────────────────

    #[test]
    fn redirect_check_name() {
        let check = OpenRedirectCheck;
        assert_eq!(check.name(), "redirect");
    }

    #[test]
    fn redirect_check_description() {
        let check = OpenRedirectCheck;
        assert!(!check.description().is_empty());
    }

    #[test]
    fn redirect_check_vuln_types() {
        let check = OpenRedirectCheck;
        let types = check.vulnerability_types();
        assert_eq!(types.len(), 1);
        assert_eq!(types[0], VulnerabilityType::OpenRedirect);
    }

    #[test]
    fn redirect_check_does_not_need_params() {
        let check = OpenRedirectCheck;
        assert!(!check.needs_params());
    }

    // ── is_external_redirect ───────────────────────────────────

    #[test]
    fn external_redirect_absolute_url() {
        assert!(is_external_redirect("https://evil.com", "trusted.com"));
    }

    #[test]
    fn external_redirect_protocol_relative() {
        assert!(is_external_redirect("//evil.com", "trusted.com"));
    }

    #[test]
    fn internal_redirect_protocol_relative_same_host() {
        assert!(!is_external_redirect("//trusted.com/path", "trusted.com"));
    }

    #[test]
    fn external_redirect_javascript_uri() {
        assert!(is_external_redirect("javascript:alert(1)", "trusted.com"));
    }

    #[test]
    fn external_redirect_data_uri() {
        assert!(is_external_redirect(
            "data:text/html,<script>alert(1)</script>",
            "trusted.com"
        ));
    }

    #[test]
    fn internal_redirect_same_host() {
        assert!(!is_external_redirect(
            "https://trusted.com/page",
            "trusted.com"
        ));
    }

    #[test]
    fn internal_redirect_relative_path() {
        // Relative paths won't parse as absolute URLs, so they fall through
        // to the false branch (not javascript: or data:)
        assert!(!is_external_redirect("/login", "trusted.com"));
    }

    #[test]
    fn internal_redirect_subdomain() {
        // Subdomain is different from original host
        assert!(is_external_redirect(
            "https://sub.trusted.com",
            "trusted.com"
        ));
    }

    #[test]
    fn external_redirect_with_port() {
        assert!(is_external_redirect("https://evil.com:8080", "trusted.com"));
    }

    #[test]
    fn external_redirect_with_path() {
        assert!(is_external_redirect(
            "https://evil.com/phishing",
            "trusted.com"
        ));
    }

    #[test]
    fn redirect_with_credentials_same_host_not_external() {
        // evil.com@trusted.com → host is trusted.com, so not external
        assert!(!is_external_redirect(
            "https://evil.com@trusted.com",
            "trusted.com"
        ));
    }

    #[test]
    fn redirect_with_credentials_different_host() {
        // trusted.com@evil.com → host is evil.com, so external
        assert!(is_external_redirect(
            "https://trusted.com@evil.com",
            "trusted.com"
        ));
    }

    // ── REDIRECT_PAYLOADS ──────────────────────────────────────

    #[test]
    fn redirect_payloads_non_empty() {
        assert!(!REDIRECT_PAYLOADS.is_empty());
    }

    #[test]
    fn redirect_payloads_contain_evil() {
        let has_evil = REDIRECT_PAYLOADS.iter().any(|p| p.contains("evil.com"));
        assert!(has_evil);
    }

    #[test]
    fn redirect_payloads_contain_javascript() {
        let has_js = REDIRECT_PAYLOADS
            .iter()
            .any(|p| p.starts_with("javascript:"));
        assert!(has_js);
    }

    #[test]
    fn redirect_payloads_contain_data_uri() {
        let has_data = REDIRECT_PAYLOADS.iter().any(|p| p.starts_with("data:"));
        assert!(has_data);
    }

    // ── REDIRECT_PARAMS ────────────────────────────────────────

    #[test]
    fn redirect_params_non_empty() {
        assert!(!REDIRECT_PARAMS.is_empty());
    }

    #[test]
    fn redirect_params_contains_common() {
        assert!(REDIRECT_PARAMS.contains(&"url"));
        assert!(REDIRECT_PARAMS.contains(&"redirect"));
        assert!(REDIRECT_PARAMS.contains(&"next"));
        assert!(REDIRECT_PARAMS.contains(&"return"));
        assert!(REDIRECT_PARAMS.contains(&"goto"));
    }

    #[test]
    fn redirect_params_unique() {
        let mut params = REDIRECT_PARAMS.to_vec();
        params.sort();
        params.dedup();
        assert_eq!(params.len(), REDIRECT_PARAMS.len());
    }
}
