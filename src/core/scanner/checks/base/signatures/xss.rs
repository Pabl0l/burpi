//! XSS signatures and patterns for detecting Cross-Site Scripting vulnerabilities.
//!
//! This module provides signatures and patterns used to detect successful XSS attacks.

use super::{create_signature_collection, SignatureCollection};

/// XSS success indicators
pub const XSS_SUCCESS_INDICATORS: &[(&str, &str)] = &[
    ("<script>", "Script tag found"),
    ("javascript:", "JavaScript URI found"),
    ("onerror=", "onerror event handler found"),
    ("onload=", "onload event handler found"),
    ("alert(", "Alert function call found"),
    ("document.write", "document.write found"),
    ("innerHTML", "innerHTML assignment found"),
    ("eval(", "eval function call found"),
    ("setTimeout", "setTimeout found"),
    ("setInterval", "setInterval found"),
    ("location.href", "location.href assignment found"),
    ("window.open", "window.open found"),
];

/// XSS false positive patterns
pub const XSS_FALSE_POSITIVE_PATTERNS: &[(&str, &str)] = &[
    ("&lt;", "HTML-encoded less than"),
    ("&gt;", "HTML-encoded greater than"),
    ("&amp;", "HTML-encoded ampersand"),
    ("&quot;", "HTML-encoded quote"),
    ("&#39;", "HTML-encoded single quote"),
    ("\\x3c", "Hex-encoded less than"),
    ("\\x3e", "Hex-encoded greater than"),
];

/// Create a signature collection for XSS success indicators
pub fn create_xss_success_collection() -> SignatureCollection {
    create_signature_collection(XSS_SUCCESS_INDICATORS)
}

/// Create a signature collection for XSS false positives
pub fn create_xss_false_positive_collection() -> SignatureCollection {
    create_signature_collection(XSS_FALSE_POSITIVE_PATTERNS)
}

/// Check if text contains a XSS success indicator
pub fn contains_xss_success(text: &str) -> bool {
    let collection = create_xss_success_collection();
    collection.matches_any(text)
}

/// Check if text contains a XSS false positive
pub fn is_xss_false_positive(text: &str) -> bool {
    let collection = create_xss_false_positive_collection();
    collection.matches_any(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xss_success_indicators_not_empty() {
        assert!(!XSS_SUCCESS_INDICATORS.is_empty());
    }

    #[test]
    fn xss_false_positive_patterns_not_empty() {
        assert!(!XSS_FALSE_POSITIVE_PATTERNS.is_empty());
    }

    #[test]
    fn contains_xss_success_true() {
        assert!(contains_xss_success("<script>alert('XSS')</script>"));
        assert!(contains_xss_success("javascript:alert(1)"));
    }

    #[test]
    fn contains_xss_success_false() {
        assert!(!contains_xss_success("Hello world"));
    }

    #[test]
    fn is_xss_false_positive_true() {
        assert!(is_xss_false_positive("&lt;script&gt;"));
        assert!(is_xss_false_positive("&#39;test&#39;"));
    }

    #[test]
    fn is_xss_false_positive_false() {
        assert!(!is_xss_false_positive("<script>alert('XSS')</script>"));
    }

    #[test]
    fn test_create_xss_success_collection() {
        let collection = create_xss_success_collection();
        assert!(collection.matches_any("<script>"));
    }

    #[test]
    fn test_create_xss_false_positive_collection() {
        let collection = create_xss_false_positive_collection();
        assert!(collection.matches_any("&lt;"));
    }
}
