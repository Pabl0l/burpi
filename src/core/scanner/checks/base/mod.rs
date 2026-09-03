//! Base modules for vulnerability checks.
//!
//! This module contains shared functionality used across all vulnerability detectors:
//! - `payloads`: Common payloads for different vulnerability types
//! - `signatures`: Error signatures and patterns for detection
//! - `context`: Context analysis (HTML, JavaScript, HTTP)
//! - `utils`: Utility functions for checks
//! - `targets`: Target and parameter handling

pub mod context;
pub mod cookie_security;
pub mod cors_analysis;
pub mod csp_analysis;
pub mod dom_analysis;
pub mod fingerprint;
pub mod hpp;
pub mod method_tamper;
pub mod os_fingerprint;
pub mod payloads;
pub mod signatures;
pub mod targets;
pub mod utils;
pub mod xss_mutations;

// Re-export commonly used items from submodules
pub use context::{
    analyze_html_context, assess_xss_risk, find_reflection, generate_mutations,
    is_safe_content_type, HtmlContext, HttpContext, JsContext,
};
pub use targets::{
    build_query_string, extract_all_params, extract_params_from_body, extract_params_from_url,
    parse_form_body, replace_form_param, ScanTarget, ScanTargetBuilder,
};
pub use utils::{
    contains_all, contains_any, count_occurrences, extract_domain, extract_path, extract_query,
    get_baseline, is_client_error_status, is_external_url, is_internal_url, is_redirect_status,
    is_server_error_status, is_success_status, normalize_url, replace_all, same_base_url,
    send_post_request, send_with_param, split_into_chunks, truncate,
};
