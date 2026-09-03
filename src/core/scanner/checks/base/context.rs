//! Context analysis for vulnerability detection.
//!
//! This module provides functionality to analyze the context in which
//! payloads appear in responses, helping to determine if a vulnerability
//! is actually exploitable.

/// HTML context types for XSS analysis
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HtmlContext {
    /// Payload is inside <script> tags (always executable)
    InScriptTag,
    /// Payload is directly in HTML body (executable)
    InHtmlBody,
    /// Payload is inside an HTML attribute (executable with attribute breakout)
    InHtmlAttribute,
    /// Payload is inside <pre>, <textarea>, <code> etc (NOT executable)
    InNonExecutableTag,
    /// Payload is inside an HTML comment
    InHtmlComment,
    /// Payload is inside a JSON string (NOT executable in browser)
    InJsonString,
    /// Payload is inside a JavaScript string literal (context-dependent)
    InJsString,
    /// Could not determine context
    Unknown,
}

/// JavaScript context types for DOM XSS analysis
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsContext {
    /// Inside a string literal
    InString,
    /// Inside a template literal
    InTemplateLiteral,
    /// Inside a regular expression
    InRegex,
    /// Inside a comment
    InComment,
    /// In code (not in string, regex, or comment)
    InCode,
    /// Unknown context
    Unknown,
}

/// HTTP context types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpContext {
    /// In URL path
    InPath,
    /// In query parameter
    InQueryParam,
    /// In request body
    InBody,
    /// In header
    InHeader,
    /// In cookie
    InCookie,
    /// Unknown context
    Unknown,
}

/// Safe content types that are NOT vulnerable to reflected XSS
pub const SAFE_CONTENT_TYPES: &[&str] = &[
    "application/json",
    "text/plain",
    "application/octet-stream",
    "image/",
    "font/",
    "audio/",
    "video/",
    "application/xml",
    "text/xml",
];

/// Tags that render content as plain text — scripts inside are NOT executed.
pub const NON_EXECUTABLE_TAGS: &[&str] = &["textarea", "xmp"];

/// Tags that preserve whitespace but scripts inside ARE still executed.
pub const WHITESPACE_ONLY_TAGS: &[&str] = &["pre", "code"];

/// Check if the Content-Type indicates a non-HTML response where XSS is not exploitable.
pub fn is_safe_content_type(content_type: &str) -> bool {
    let ct = content_type.to_lowercase();
    SAFE_CONTENT_TYPES.iter().any(|safe| ct.contains(safe))
}

/// Analyze where the payload appears in the HTML body and whether it's in an executable context.
pub fn analyze_html_context(body: &str, payload: &str) -> HtmlContext {
    let pos = match body.find(payload) {
        Some(p) => p,
        None => return HtmlContext::Unknown,
    };

    let before = &body[..pos];

    // Check if payload contains executable HTML tags — if so, context is always executable
    // even if technically inside a <pre> or <textarea> tag
    let payload_lower = payload.to_lowercase();
    let has_executable_tag = payload_lower.contains("<script")
        || payload_lower.contains("<img")
        || payload_lower.contains("<svg")
        || payload_lower.contains("<iframe")
        || payload_lower.contains("<object")
        || payload_lower.contains("<embed")
        || payload_lower.contains("<video")
        || payload_lower.contains("<audio")
        || payload_lower.contains("<body")
        || payload_lower.contains("<input")
        || payload_lower.contains("<details")
        || payload_lower.contains("onerror")
        || payload_lower.contains("onload")
        || payload_lower.contains("onclick")
        || payload_lower.contains("onmouseover");

    // Check if inside non-executable tags (textarea, xmp — render as plain text)
    for tag in NON_EXECUTABLE_TAGS {
        let open = format!("<{}", tag);
        let close = format!("</{}>", tag);
        let last_open = before.rfind(&open);
        let last_close = before.rfind(&close);
        match (last_open, last_close) {
            (Some(o), Some(c)) if o > c => return HtmlContext::InNonExecutableTag,
            (Some(_), None) => return HtmlContext::InNonExecutableTag,
            _ => {}
        }
    }

    // Check if inside whitespace-preserving tags (pre, code — scripts still execute)
    for tag in WHITESPACE_ONLY_TAGS {
        let open = format!("<{}", tag);
        let close = format!("</{}>", tag);
        let last_open = before.rfind(&open);
        let last_close = before.rfind(&close);
        let inside = match (last_open, last_close) {
            (Some(o), Some(c)) => o > c,
            (Some(_), None) => true,
            _ => false,
        };
        if inside {
            if has_executable_tag {
                return HtmlContext::InHtmlBody;
            }
            // Plain text in <pre>/<code> is not executable
            return HtmlContext::InNonExecutableTag;
        }
    }

    // Check if inside HTML comment
    if let Some(last_open_comment) = before.rfind("<!--") {
        if let Some(last_close_comment) = before.rfind("-->") {
            if last_open_comment > last_close_comment {
                return HtmlContext::InHtmlComment;
            }
        } else {
            // No closing comment found after last opening = inside comment
            return HtmlContext::InHtmlComment;
        }
    } else if before.rfind("-->").is_none() && before.contains("<!--") {
        return HtmlContext::InHtmlComment;
    }

    // Check if inside a <script> tag (scripts execute inline JS)
    let last_script_open = before.rfind("<script");
    let last_script_close = before.rfind("</script>");
    match (last_script_open, last_script_close) {
        (Some(o), Some(c)) if o > c => return HtmlContext::InScriptTag,
        (Some(_), None) => return HtmlContext::InScriptTag,
        _ => {}
    }

    // Check if inside an HTML attribute (between quotes after =)
    let after_last_gt = before.rfind('>').map(|p| &before[p..]).unwrap_or(before);
    if let Some(eq_pos) = after_last_gt.rfind('=') {
        let after_eq = &after_last_gt[eq_pos + 1..];
        let quote_count = after_eq.matches('"').count() + after_eq.matches('\'').count();
        if !quote_count.is_multiple_of(2) {
            return HtmlContext::InHtmlAttribute;
        }
    }

    // Check if we're between < and > (in a tag)
    let last_open_angle = before.rfind('<');
    let last_close_angle = before.rfind('>');
    match (last_open_angle, last_close_angle) {
        (Some(open), Some(close)) if open > close => HtmlContext::InHtmlAttribute,
        (Some(_), None) => HtmlContext::InHtmlAttribute,
        _ => HtmlContext::InHtmlBody,
    }
}

/// Determine severity and confidence based on Content-Type and HTML context.
pub fn assess_xss_risk(
    content_type: &str,
    context: HtmlContext,
) -> (
    crate::core::scanner::findings::Severity,
    crate::core::scanner::findings::Confidence,
) {
    use crate::core::scanner::findings::{Confidence, Severity};

    // If Content-Type is not HTML, XSS is not directly exploitable in browser
    if is_safe_content_type(content_type) {
        return (Severity::Info, Confidence::Tentative);
    }

    match context {
        HtmlContext::InScriptTag => (Severity::High, Confidence::Certain),
        HtmlContext::InHtmlBody => (Severity::High, Confidence::Firm),
        HtmlContext::InHtmlAttribute => (Severity::Medium, Confidence::Firm),
        HtmlContext::InNonExecutableTag => (Severity::Low, Confidence::Tentative),
        HtmlContext::InHtmlComment => (Severity::Low, Confidence::Tentative),
        HtmlContext::InJsonString => (Severity::Info, Confidence::Tentative),
        HtmlContext::InJsString => (Severity::Medium, Confidence::Tentative),
        HtmlContext::Unknown => (Severity::Medium, Confidence::Tentative),
    }
}

/// Analyze JavaScript context
pub fn analyze_js_context(js_code: &str, payload: &str) -> JsContext {
    let pos = match js_code.find(payload) {
        Some(p) => p,
        None => return JsContext::Unknown,
    };

    let before = &js_code[..pos];

    // Check if inside a string literal (single or double quotes)
    let single_quotes = before.matches('\'').count();
    let double_quotes = before.matches('"').count();
    let backticks = before.matches('`').count();

    // If we're inside an odd number of quotes, we're in a string
    if !single_quotes.is_multiple_of(2) {
        return JsContext::InString;
    }
    if !double_quotes.is_multiple_of(2) {
        return JsContext::InString;
    }
    if !backticks.is_multiple_of(2) {
        return JsContext::InTemplateLiteral;
    }

    // Check if inside a regex literal (between /.../)
    let slashes = before.matches('/').count();
    if !slashes.is_multiple_of(2) {
        return JsContext::InRegex;
    }

    // Check if inside a comment
    if before.contains("//") || before.contains("/*") {
        return JsContext::InComment;
    }

    JsContext::InCode
}

/// Analyze HTTP context
pub fn analyze_http_context(url: &str, param: &str) -> HttpContext {
    if url.contains("://") && url.parse::<url::Url>().is_ok() {
        HttpContext::InPath
    } else if param.starts_with("HTTP_")
        || param.eq_ignore_ascii_case("User-Agent")
        || param.eq_ignore_ascii_case("Referer")
    {
        HttpContext::InHeader
    } else if param.eq_ignore_ascii_case("Cookie") {
        HttpContext::InCookie
    } else {
        HttpContext::InQueryParam
    }
}

/// Find payload reflection in response body with context
pub fn find_reflection(body: &str, payload: &str, context_chars: usize) -> Option<String> {
    if let Some(pos) = body.find(payload) {
        let start = pos.saturating_sub(context_chars);
        let end = (pos + payload.len() + context_chars).min(body.len());
        Some(body[start..end].to_string())
    } else {
        None
    }
}

/// Generate payload mutations for bypass attempts
pub fn generate_mutations(payload: &str) -> Vec<String> {
    let mut mutations = vec![];

    // Only generate mutations for payloads that contain angle brackets
    if payload.contains('<') || payload.contains('>') {
        // Double URL encoding
        let single = urlencoding::encode(payload).to_string();
        mutations.push(urlencoding::encode(&single).to_string());

        // Case variations (uppercase/lowercase tags)
        mutations.push(payload.to_uppercase());
        mutations.push(payload.to_lowercase());

        // Null byte injection
        mutations.push(format!("{}%00", payload));

        // Tab/newline inside tags
        if let Some(pos) = payload.find('>') {
            let mut tab_version = payload.to_string();
            tab_version.insert(pos, '\t');
            mutations.push(tab_version);
        }
    }

    mutations
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scanner::findings::{Confidence, Severity};

    #[test]
    fn is_safe_content_type_json() {
        assert!(is_safe_content_type("application/json"));
        assert!(is_safe_content_type("application/json; charset=utf-8"));
    }

    #[test]
    fn is_safe_content_type_text_plain() {
        assert!(is_safe_content_type("text/plain"));
    }

    #[test]
    fn is_safe_content_type_image() {
        assert!(is_safe_content_type("image/png"));
        assert!(is_safe_content_type("image/jpeg"));
    }

    #[test]
    fn unsafe_content_type_html() {
        assert!(!is_safe_content_type("text/html"));
        assert!(!is_safe_content_type("text/html; charset=utf-8"));
        assert!(!is_safe_content_type("application/xhtml+xml"));
    }

    #[test]
    fn analyze_html_context_in_html_body() {
        let body = "<html><body>Hello <script>alert('XSS')</script> world</body></html>";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(analyze_html_context(body, payload), HtmlContext::InHtmlBody);
    }

    #[test]
    fn analyze_html_context_in_script_tag() {
        let body = "<html><script>var x = \"<script>alert('XSS')</script>\";</script></html>";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(
            analyze_html_context(body, payload),
            HtmlContext::InScriptTag
        );
    }

    #[test]
    fn analyze_html_context_in_textarea() {
        let body = "<textarea><script>alert('XSS')</script></textarea>";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(
            analyze_html_context(body, payload),
            HtmlContext::InNonExecutableTag
        );
    }

    #[test]
    fn analyze_html_context_in_pre_tag() {
        let body = "<pre>some text here</pre>";
        let payload = "some text here";
        assert_eq!(
            analyze_html_context(body, payload),
            HtmlContext::InNonExecutableTag
        );
    }

    #[test]
    fn analyze_html_context_executable_payload_in_pre_tag() {
        let body = "<pre><script>alert('XSS')</script></pre>";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(analyze_html_context(body, payload), HtmlContext::InHtmlBody);
    }

    #[test]
    fn analyze_html_context_in_comment() {
        let body = "<!-- <script>alert('XSS')</script> -->";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(
            analyze_html_context(body, payload),
            HtmlContext::InHtmlComment
        );
    }

    #[test]
    fn assess_xss_risk_json_content_type() {
        let (sev, conf) = assess_xss_risk("application/json", HtmlContext::InHtmlBody);
        assert_eq!(sev, Severity::Info);
        assert_eq!(conf, Confidence::Tentative);
    }

    #[test]
    fn assess_xss_risk_html_script_tag() {
        let (sev, conf) = assess_xss_risk("text/html", HtmlContext::InScriptTag);
        assert_eq!(sev, Severity::High);
        assert_eq!(conf, Confidence::Certain);
    }

    #[test]
    fn assess_xss_risk_html_body() {
        let (sev, conf) = assess_xss_risk("text/html", HtmlContext::InHtmlBody);
        assert_eq!(sev, Severity::High);
        assert_eq!(conf, Confidence::Firm);
    }

    #[test]
    fn assess_xss_risk_html_attribute() {
        let (sev, conf) = assess_xss_risk("text/html", HtmlContext::InHtmlAttribute);
        assert_eq!(sev, Severity::Medium);
        assert_eq!(conf, Confidence::Firm);
    }

    #[test]
    fn assess_xss_risk_in_pre_tag() {
        let (sev, conf) = assess_xss_risk("text/html", HtmlContext::InNonExecutableTag);
        assert_eq!(sev, Severity::Low);
        assert_eq!(conf, Confidence::Tentative);
    }

    #[test]
    fn find_reflection_found() {
        let body = "Hello <script>alert('XSS')</script> world";
        let payload = "<script>alert('XSS')</script>";
        let result = find_reflection(body, payload, 50);
        assert!(result.is_some());
        let snippet = result.unwrap();
        assert!(snippet.contains(payload));
    }

    #[test]
    fn find_reflection_not_found() {
        let body = "Hello world";
        let payload = "<script>alert('XSS')</script>";
        let result = find_reflection(body, payload, 50);
        assert!(result.is_none());
    }

    #[test]
    fn generate_mutations_not_empty() {
        let mutations = generate_mutations("<script>alert(1)</script>");
        assert!(!mutations.is_empty());
    }

    #[test]
    fn generate_mutations_no_angle_brackets() {
        let mutations = generate_mutations("javascript:alert(1)");
        assert!(mutations.is_empty());
    }

    #[test]
    fn generate_mutations_include_uppercase() {
        let mutations = generate_mutations("<script>alert(1)</script>");
        assert!(mutations.iter().any(|m| m.contains("<SCRIPT>")));
    }
}
