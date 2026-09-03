//! Payload modules for vulnerability checks.
//!
//! This module provides categorized payloads for different vulnerability types.
//! Each vulnerability type has its own submodule with organized payloads.

pub mod cmd_inj;
pub mod csrf;
pub mod path_traversal;
pub mod redirect;
pub mod sqli;
pub mod ssrf;
pub mod xss;

// Re-export commonly used types from vulnerabilities::sqli
pub use crate::core::scanner::checks::vulnerabilities::sqli::{DatabaseType, SqliPayload};

// Re-export SQLi payload constants
pub use sqli::{
    get_all_payloads as get_all_sqli_payloads, get_payloads_by_type as get_sqli_payloads_by_type,
    get_payloads_for_database, ALL_PAYLOADS as SQLI_ALL_PAYLOADS, BOOLEAN_BASED_PAYLOADS,
    BYPASS_PAYLOADS as SQLI_BYPASS_PAYLOADS, COMMAND_EXECUTION_PAYLOADS, ERROR_BASED_PAYLOADS,
    STACKED_QUERY_PAYLOADS, TIME_BASED_PAYLOADS,
};

pub use xss::{
    create_xss_payloads, get_payloads_by_type as get_xss_payloads_by_type, XssContext, XssPayload,
    XssType, ALL_PAYLOADS as XSS_ALL_PAYLOADS, BYPASS_PAYLOADS as XSS_BYPASS_PAYLOADS,
    DEFAULT_PAYLOADS, DOM_PAYLOADS, STORED_PAYLOADS,
};

pub use cmd_inj::{
    create_cmd_inj_payloads, CMD_INJ_PARAMS, CMD_INJ_PAYLOADS, CMD_INJ_SUCCESS_INDICATORS,
    SHELL_METACHARACTERS,
};

pub use csrf::{
    create_csrf_payloads, CSRF_HEADER_NAMES, CSRF_PROTECTION_PATTERNS, CSRF_TOKEN_NAMES,
};

pub use path_traversal::{
    create_path_traversal_payloads, FILE_EXTENSIONS, PATH_TRAVERSAL_PARAMS,
    PATH_TRAVERSAL_PAYLOADS, PATH_TRAVERSAL_SUCCESS_INDICATORS,
};

pub use redirect::{
    create_redirect_payloads, is_external_redirect, REDIRECT_PARAMS, REDIRECT_PAYLOADS,
};

pub use ssrf::{
    create_ssrf_payloads, create_ssrf_payloads_with_base, extract_ssrf_candidates_from_js,
    is_internal_ip, SSRF_HEADERS, SSRF_PARAMS, SSRF_PAYLOADS, SSRF_SUCCESS_INDICATORS,
};
