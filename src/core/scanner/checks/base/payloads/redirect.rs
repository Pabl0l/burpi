//! Redirect payloads for detecting open redirect vulnerabilities.
//!
//! This module provides payloads for detecting open redirect vulnerabilities
//! that allow attackers to redirect users to external domains.

/// Open redirect payloads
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

/// Parameters that might be vulnerable to open redirect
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

/// Create redirect payloads
pub fn create_redirect_payloads() -> Vec<&'static str> {
    REDIRECT_PAYLOADS.to_vec()
}

/// Check if a redirect is external (points to a different host)
pub fn is_external_redirect(location: &str, original_host: &str) -> bool {
    if let Ok(redirect_url) = url::Url::parse(location) {
        if let Some(host) = redirect_url.host_str() {
            return host != original_host
                && !host.ends_with(original_host)
                && !original_host.ends_with(host);
        }
    }
    // Check for protocol-relative URLs
    if let Some(rest) = location.strip_prefix("//") {
        if let Some(host) = rest.split('/').next() {
            return host != original_host
                && !host.ends_with(original_host)
                && !original_host.ends_with(host);
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_payloads_not_empty() {
        assert!(!REDIRECT_PAYLOADS.is_empty());
    }

    #[test]
    fn redirect_params_not_empty() {
        assert!(!REDIRECT_PARAMS.is_empty());
    }

    #[test]
    fn create_redirect_payloads_not_empty() {
        let payloads = create_redirect_payloads();
        assert!(!payloads.is_empty());
    }

    #[test]
    fn is_external_redirect_true() {
        assert!(is_external_redirect("https://evil.com", "trusted.com"));
        assert!(is_external_redirect("//evil.com", "trusted.com"));
    }

    #[test]
    fn is_external_redirect_false() {
        assert!(!is_external_redirect(
            "https://trusted.com/path",
            "trusted.com"
        ));
        assert!(!is_external_redirect("/path", "trusted.com"));
    }
}
