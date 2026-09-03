//! Signature modules for vulnerability detection.
//!
//! This module provides error signatures and patterns used to detect
//! successful exploitation of various vulnerabilities.

use std::collections::HashSet;

/// A string signature for pattern matching
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringSignature {
    pub pattern: String,
    pub description: String,
}

impl StringSignature {
    pub fn new(pattern: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            description: description.into(),
        }
    }

    pub fn matches(&self, text: &str) -> bool {
        text.contains(&self.pattern)
    }
}

/// A matcher for string signatures
#[derive(Debug, Clone)]
pub struct SignatureMatcher {
    signatures: Vec<StringSignature>,
}

impl Default for SignatureMatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl SignatureMatcher {
    pub fn new() -> Self {
        Self {
            signatures: Vec::new(),
        }
    }

    pub fn add(&mut self, signature: StringSignature) {
        self.signatures.push(signature);
    }

    pub fn matches_any(&self, text: &str) -> bool {
        self.signatures.iter().any(|sig| sig.matches(text))
    }

    pub fn matches_all(&self, text: &str) -> bool {
        self.signatures.iter().all(|sig| sig.matches(text))
    }
}

/// A collection of string signatures for efficient matching
#[derive(Debug, Clone, Default)]
pub struct SignatureCollection {
    string_signatures: Vec<StringSignature>,
    patterns: HashSet<String>,
}

impl SignatureCollection {
    pub fn new() -> Self {
        Self {
            string_signatures: Vec::new(),
            patterns: HashSet::new(),
        }
    }

    pub fn add_string(&mut self, pattern: impl Into<String>, description: impl Into<String>) {
        let pattern_str = pattern.into();
        let signature = StringSignature::new(pattern_str.clone(), description);
        self.string_signatures.push(signature);
        self.patterns.insert(pattern_str);
    }

    pub fn add_signature(&mut self, signature: StringSignature) {
        self.string_signatures.push(signature.clone());
        self.patterns.insert(signature.pattern);
    }

    pub fn matches_any(&self, text: &str) -> bool {
        self.patterns.iter().any(|pattern| text.contains(pattern))
    }

    pub fn matches_all(&self, text: &str) -> bool {
        self.patterns.iter().all(|pattern| text.contains(pattern))
    }

    pub fn contains_pattern(&self, pattern: &str) -> bool {
        self.patterns.contains(pattern)
    }

    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

/// Create a signature collection from a slice of pattern-description pairs
pub fn create_signature_collection(patterns: &[(&str, &str)]) -> SignatureCollection {
    let mut collection = SignatureCollection::new();
    for (pattern, description) in patterns {
        collection.add_string(*pattern, *description);
    }
    collection
}

pub mod db_fingerprint;
pub mod general;
pub mod headers;
pub mod sqli;
pub mod xss;

// Re-export commonly used items from sqli
pub use sqli::{
    contains_sqli_error, extract_error_snippet, is_sqli_false_positive, ALL_SQLI_ERROR_SIGNATURES,
    SQLI_FALSE_POSITIVE_PATTERNS,
};

// Re-export commonly used items from xss
pub use xss::{
    contains_xss_success, is_xss_false_positive, XSS_FALSE_POSITIVE_PATTERNS,
    XSS_SUCCESS_INDICATORS,
};

// Re-export commonly used items from headers
pub use headers::{
    check_security_headers, extract_headers_from_response, is_weak_header_value, HEADER_CHECKS,
    WEAK_HEADER_VALUES,
};

// Re-export commonly used items from general
pub use general::{
    contains_common_error, contains_common_success, is_common_false_positive,
    COMMON_ERROR_SIGNATURES, COMMON_FALSE_POSITIVE_PATTERNS, COMMON_SUCCESS_SIGNATURES,
};

// Re-export DB fingerprinting
pub use db_fingerprint::{fingerprint_database, fingerprint_from_response};
