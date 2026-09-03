//! General signatures and patterns for vulnerability detection.
//!
//! This module provides general-purpose signatures and patterns that can be
//! used across multiple vulnerability detectors.

use super::{create_signature_collection, SignatureCollection};

/// Common error messages that indicate potential vulnerabilities
pub const COMMON_ERROR_SIGNATURES: &[(&str, &str)] = &[
    ("error", "Generic error"),
    ("exception", "Generic exception"),
    ("failed", "Operation failed"),
    ("invalid", "Invalid input"),
    ("unexpected", "Unexpected error"),
    ("syntax error", "Syntax error"),
    ("access denied", "Access denied"),
    ("permission denied", "Permission denied"),
    ("forbidden", "Forbidden"),
    ("not found", "Not found"),
];

/// Common success messages that might indicate successful exploitation
pub const COMMON_SUCCESS_SIGNATURES: &[(&str, &str)] = &[
    ("success", "Operation succeeded"),
    ("true", "Boolean true"),
    ("1", "Numeric 1"),
    ("loaded", "Resource loaded"),
    ("executed", "Command executed"),
    ("completed", "Operation completed"),
];

/// Common false positive patterns
pub const COMMON_FALSE_POSITIVE_PATTERNS: &[(&str, &str)] = &[
    ("test", "Test data"),
    ("example", "Example data"),
    ("sample", "Sample data"),
    ("demo", "Demo data"),
    ("placeholder", "Placeholder text"),
    ("lorem ipsum", "Lorem ipsum text"),
];

/// Create a signature collection for common errors
pub fn create_common_error_collection() -> SignatureCollection {
    create_signature_collection(COMMON_ERROR_SIGNATURES)
}

/// Create a signature collection for common success indicators
pub fn create_common_success_collection() -> SignatureCollection {
    create_signature_collection(COMMON_SUCCESS_SIGNATURES)
}

/// Create a signature collection for common false positives
pub fn create_common_false_positive_collection() -> SignatureCollection {
    create_signature_collection(COMMON_FALSE_POSITIVE_PATTERNS)
}

/// Check if text contains a common error signature
pub fn contains_common_error(text: &str) -> bool {
    let collection = create_common_error_collection();
    collection.matches_any(text)
}

/// Check if text contains a common success signature
pub fn contains_common_success(text: &str) -> bool {
    let collection = create_common_success_collection();
    collection.matches_any(text)
}

/// Check if text contains a common false positive
pub fn is_common_false_positive(text: &str) -> bool {
    let collection = create_common_false_positive_collection();
    collection.matches_any(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_error_signatures_not_empty() {
        assert!(!COMMON_ERROR_SIGNATURES.is_empty());
    }

    #[test]
    fn common_success_signatures_not_empty() {
        assert!(!COMMON_SUCCESS_SIGNATURES.is_empty());
    }

    #[test]
    fn common_false_positive_patterns_not_empty() {
        assert!(!COMMON_FALSE_POSITIVE_PATTERNS.is_empty());
    }

    #[test]
    fn contains_common_error_true() {
        assert!(contains_common_error("An error occurred"));
        assert!(contains_common_error("Syntax error in query"));
    }

    #[test]
    fn contains_common_error_false() {
        assert!(!contains_common_error("Everything is fine"));
    }

    #[test]
    fn contains_common_success_true() {
        assert!(contains_common_success("Operation success"));
        assert!(contains_common_success("true"));
    }

    #[test]
    fn contains_common_success_false() {
        assert!(!contains_common_success("Operation failed"));
    }

    #[test]
    fn is_common_false_positive_true() {
        assert!(is_common_false_positive("This is a test"));
        assert!(is_common_false_positive("lorem ipsum dolor"));
    }

    #[test]
    fn is_common_false_positive_false() {
        assert!(!is_common_false_positive("Real error message"));
    }
}
