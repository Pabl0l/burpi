//! CSRF payloads and patterns.
//!
//! This module provides payloads and patterns for detecting CSRF vulnerabilities.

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

/// Create CSRF test payloads
pub fn create_csrf_payloads() -> Vec<(&'static str, &'static str)> {
    vec![
        // Test without CSRF token
        ("", "Empty payload (test for missing token)"),
        // Test with random value
        ("test_csrf_value", "Random CSRF value"),
        // Test with common token names
        ("csrf=test", "CSRF parameter"),
        ("token=test", "Token parameter"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_token_names_not_empty() {
        assert!(!CSRF_TOKEN_NAMES.is_empty());
    }

    #[test]
    fn csrf_header_names_not_empty() {
        assert!(!CSRF_HEADER_NAMES.is_empty());
    }

    #[test]
    fn csrf_protection_patterns_not_empty() {
        assert!(!CSRF_PROTECTION_PATTERNS.is_empty());
    }

    #[test]
    fn create_csrf_payloads_not_empty() {
        let payloads = create_csrf_payloads();
        assert!(!payloads.is_empty());
    }
}
