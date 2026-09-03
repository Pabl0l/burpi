use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::crawler::ScanTarget;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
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

/// Safe content types that are NOT vulnerable to reflected XSS in browser context.
const SAFE_CONTENT_TYPES: &[&str] = &[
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

/// Tags that, when enclosing the payload, make it non-executable HTML context.
/// Note: `script` is NOT here ÔÇö being inside a `<script>` tag IS executable.
const NON_EXECUTABLE_TAGS: &[&str] = &["pre", "textarea", "code", "xmp"];

/// Check if the Content-Type indicates a non-HTML response where XSS is not exploitable.
fn is_safe_content_type(content_type: &str) -> bool {
    let ct = content_type.to_lowercase();
    SAFE_CONTENT_TYPES.iter().any(|safe| ct.contains(safe))
}

/// Determine the HTML context where the payload appears and whether it's executable.
#[derive(Debug, PartialEq)]
enum HtmlContext {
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

/// Analyze where the payload appears in the HTML body and whether it's in an executable context.
fn analyze_html_context(body: &str, payload: &str) -> HtmlContext {
    let pos = match body.find(payload) {
        Some(p) => p,
        None => return HtmlContext::Unknown,
    };

    let before = &body[..pos];

    // Check if inside non-executable tags (pre, textarea, code, xmp)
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

    // Check if inside JSON string (between double quotes in JSON context)
    let in_json = before
        .rfind('"')
        .map(|p| {
            let before_quote = &before[..p];
            before_quote.ends_with('{')
                || before_quote.ends_with(", ")
                || before_quote.ends_with(": ")
        })
        .unwrap_or(false);
    if in_json {
        return HtmlContext::InJsonString;
    }

    // Check if inside JavaScript string (single or double quoted in JS context)
    let single_quotes = before.matches('\'').count();
    let double_quotes = before.matches('"').count();
    if !single_quotes.is_multiple_of(2) || !double_quotes.is_multiple_of(2) {
        return HtmlContext::InJsString;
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
fn assess_xss_risk(content_type: &str, context: &HtmlContext) -> (Severity, Confidence) {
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

/// Generate payload mutations for bypass attempts.
fn generate_mutations(payload: &str) -> Vec<String> {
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

        // Phase 1: Baseline request (no payload) to filter static content
        let baseline_body = match client.get(url).send().await {
            Ok(resp) => resp.text().await.unwrap_or_default(),
            Err(_) => String::new(),
        };

        for param in params {
            let mut reflected_payloads: Vec<(&str, &str, HtmlContext)> = Vec::new();

            for (payload, desc) in XSS_PAYLOADS {
                let mut test_url = url::Url::parse(url)
                    .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;

                test_url.query_pairs_mut().append_pair(param, payload);

                let response = client.get(test_url.as_str()).send().await;

                if let Ok(resp) = response {
                    let status = resp.status().as_u16();

                    // Skip non-200 responses (404, 500, etc. are noise)
                    if !(200..400).contains(&status) {
                        continue;
                    }

                    let content_type = resp
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();

                    let body = resp.text().await.unwrap_or_default();

                    // Check if payload is reflected in body
                    if !body.contains(payload) {
                        continue;
                    }

                    // Skip if payload was already in baseline (static content)
                    if baseline_body.contains(payload) {
                        continue;
                    }

                    // Analyze HTML context
                    let context = analyze_html_context(&body, payload);

                    // Skip non-executable contexts entirely (no finding)
                    if context == HtmlContext::InNonExecutableTag
                        || context == HtmlContext::InHtmlComment
                    {
                        continue;
                    }

                    // Assess risk based on Content-Type and context
                    let (_severity, _confidence) = assess_xss_risk(&content_type, &context);

                    // Track reflected payloads for consolidation
                    reflected_payloads.push((payload, desc, context));
                }
            }

            // Consolidate: create one finding per parameter (not per payload)
            if !reflected_payloads.is_empty() {
                // Use the first payload's context for the primary assessment
                let (_, primary_desc, ref primary_context) = reflected_payloads[0];

                // Determine risk from the most severe context found
                let worst_context = reflected_payloads
                    .iter()
                    .map(|(_, _, ctx)| ctx)
                    .min_by_key(|ctx| match ctx {
                        HtmlContext::InScriptTag => 0,
                        HtmlContext::InHtmlBody => 1,
                        HtmlContext::InJsString => 2,
                        HtmlContext::InHtmlAttribute => 3,
                        HtmlContext::InJsonString => 4,
                        HtmlContext::InNonExecutableTag => 5,
                        HtmlContext::InHtmlComment => 6,
                        HtmlContext::Unknown => 7,
                    })
                    .unwrap_or(primary_context);

                // Get content type from the last successful response for risk assessment
                let content_type = {
                    let mut test_url = url::Url::parse(url).map_err(|e| {
                        crate::shared::error::BurpError::InvalidInput(e.to_string())
                    })?;
                    test_url
                        .query_pairs_mut()
                        .append_pair(param, "test_baseline_value");
                    match client.get(test_url.as_str()).send().await {
                        Ok(resp) => resp
                            .headers()
                            .get("content-type")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string(),
                        Err(_) => String::new(),
                    }
                };

                let (severity, confidence) = assess_xss_risk(&content_type, worst_context);

                let reflected_count = reflected_payloads.len();

                let evidence_payload = reflected_payloads[0].0;
                let test_url_str = format!("{}?{}={}", url, param, evidence_payload);

                let finding = Finding::new(
                    VulnerabilityType::XssReflected,
                    severity.clone(),
                    confidence,
                    format!("Reflected XSS in parameter '{}'", param),
                    url.to_string(),
                    Evidence {
                        request: format!("GET {}", test_url_str),
                        response: format!(
                            "200 (payload reflected in {} context)",
                            format!("{:?}", worst_context).to_lowercase()
                        ),
                        response_snippet: find_reflection(&baseline_body, evidence_payload)
                            .or_else(|| {
                                Some(format!(
                                    "Payload reflected {} time(s) in response body",
                                    reflected_count
                                ))
                            }),
                        payload: Some(evidence_payload.to_string()),
                        highlighting: Some(evidence_payload.to_string()),
                    },
                )
                .with_parameter(param)
                .with_description(&format!(
                    "The parameter '{}' reflects input without sanitization. \
                     {} payload variant(s) confirmed reflected. \
                     Primary: {}. Context: {:?}.",
                    param, reflected_count, primary_desc, worst_context
                ))
                .with_remediation(
                    "Encode all user input before rendering in HTML. \
                     Use Content Security Policy headers. \
                     Set X-Content-Type-Options: nosniff. \
                     Validate and sanitize input on both client and server side.",
                )
                .with_cwe("CWE-79")
                .with_cvss(match severity {
                    Severity::High => 6.1,
                    Severity::Medium => 5.4,
                    _ => 3.1,
                });

                findings.push(finding);
            }

            // Phase 5: Test mutations for bypass attempts (only if basic payloads were reflected)
            if reflected_payloads.is_empty() {
                // No basic payload reflected, try mutations on a single representative payload
                let representative = XSS_PAYLOADS[0]; // <script> tag
                for mutation in generate_mutations(representative.0) {
                    let mut test_url = url::Url::parse(url).map_err(|e| {
                        crate::shared::error::BurpError::InvalidInput(e.to_string())
                    })?;
                    test_url.query_pairs_mut().append_pair(param, &mutation);

                    if let Ok(resp) = client.get(test_url.as_str()).send().await {
                        let status = resp.status().as_u16();
                        if !(200..400).contains(&status) {
                            continue;
                        }
                        let content_type = resp
                            .headers()
                            .get("content-type")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let body = resp.text().await.unwrap_or_default();

                        let decoded = urlencoding::decode(&mutation).unwrap_or_default();
                        if body.contains(decoded.as_ref())
                            && !baseline_body.contains(decoded.as_ref())
                        {
                            let context = analyze_html_context(&body, &decoded);
                            if context != HtmlContext::InNonExecutableTag
                                && context != HtmlContext::InHtmlComment
                            {
                                let (severity, confidence) =
                                    assess_xss_risk(&content_type, &context);
                                if severity >= Severity::Medium {
                                    let mutation_payload = mutation.clone();
                                    let mutation_desc = mutation.clone();
                                    let finding = Finding::new(
                                        VulnerabilityType::XssReflected,
                                        severity,
                                        confidence,
                                        format!("Reflected XSS via mutation in parameter '{}'", param),
                                        url.to_string(),
                                        Evidence {
                                            request: format!(
                                                "GET {}?{}={}",
                                                url, param, mutation_payload
                                            ),
                                            response: format!(
                                                "200 (mutation bypass in {:?} context)",
                                                context
                                            ),
                                            response_snippet: find_reflection(&body, &decoded),
                                            payload: Some(mutation_payload),
                                            highlighting: Some(decoded.to_string()),
                                        },
                                    )
                                    .with_parameter(param)
                                    .with_description(&format!(
                                        "The parameter '{}' reflects input after encoding mutation. \
                                         Bypass payload: {}",
                                        param, mutation_desc
                                    ))
                                    .with_remediation(
                                        "Apply output encoding based on response context. \
                                         Use a WAF with mutation-aware rules. \
                                         Implement Content Security Policy.",
                                    )
                                    .with_cwe("CWE-79")
                                    .with_cvss(6.1);

                                    findings.push(finding);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(findings)
    }

    async fn check_with_target(
        &self,
        target: &ScanTarget,
        _params: &[String],
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        if target.method == "POST" {
            self.check_post_body(target, client).await
        } else {
            let params: Vec<String> = url::Url::parse(&target.url)
                .map(|u| u.query_pairs().map(|(k, _)| k.to_string()).collect())
                .unwrap_or_default();
            self.check_with_params(&target.url, &params, client).await
        }
    }

    async fn check(&self, _url: &str, _client: &Client) -> BurpResult<Vec<Finding>> {
        Ok(Vec::new())
    }
}

/// Find payload reflection in response body with 50 chars of context.
pub fn find_reflection(body: &str, payload: &str) -> Option<String> {
    extract_context(body, payload, 50)
}

impl XssCheck {
    /// Test POST body parameters for reflected XSS.
    async fn check_post_body(
        &self,
        target: &ScanTarget,
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();
        let body = target.body.as_deref().unwrap_or("");

        // Parse param names from the body
        let param_names: Vec<String> = body
            .split('&')
            .filter_map(|pair| {
                let key = pair.split('=').next()?;
                Some(urlencoding::decode(key).ok()?.to_string())
            })
            .collect();

        if param_names.is_empty() {
            return Ok(findings);
        }

        // Baseline: send POST with original body
        let baseline_body = match client
            .post(&target.url)
            .header(
                "Content-Type",
                target
                    .content_type
                    .as_deref()
                    .unwrap_or("application/x-www-form-urlencoded"),
            )
            .body(body.to_string())
            .send()
            .await
        {
            Ok(resp) => resp.text().await.unwrap_or_default(),
            Err(_) => String::new(),
        };

        for param in &param_names {
            let mut reflected_payloads: Vec<(&str, &str, HtmlContext)> = Vec::new();

            for (payload, desc) in XSS_PAYLOADS {
                // Replace the param value with the payload
                let test_body = replace_form_param(body, param, payload);

                let response = client
                    .post(&target.url)
                    .header(
                        "Content-Type",
                        target
                            .content_type
                            .as_deref()
                            .unwrap_or("application/x-www-form-urlencoded"),
                    )
                    .body(test_body)
                    .send()
                    .await;

                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    if !(200..400).contains(&status) {
                        continue;
                    }

                    let _content_type = resp
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();

                    let resp_body = resp.text().await.unwrap_or_default();

                    if !resp_body.contains(payload) {
                        continue;
                    }

                    if baseline_body.contains(payload) {
                        continue;
                    }

                    let context = analyze_html_context(&resp_body, payload);
                    if context == HtmlContext::InNonExecutableTag
                        || context == HtmlContext::InHtmlComment
                    {
                        continue;
                    }

                    reflected_payloads.push((payload, desc, context));
                }
            }

            if !reflected_payloads.is_empty() {
                let (_, primary_desc, ref primary_context) = reflected_payloads[0];
                let worst_context = reflected_payloads
                    .iter()
                    .map(|(_, _, ctx)| ctx)
                    .min_by_key(|ctx| match ctx {
                        HtmlContext::InScriptTag => 0,
                        HtmlContext::InHtmlBody => 1,
                        HtmlContext::InJsString => 2,
                        HtmlContext::InHtmlAttribute => 3,
                        HtmlContext::InJsonString => 4,
                        HtmlContext::InNonExecutableTag => 5,
                        HtmlContext::InHtmlComment => 6,
                        HtmlContext::Unknown => 7,
                    })
                    .unwrap_or(primary_context);

                let content_type = client
                    .post(&target.url)
                    .header(
                        "Content-Type",
                        target
                            .content_type
                            .as_deref()
                            .unwrap_or("application/x-www-form-urlencoded"),
                    )
                    .body(format!("{}=test_baseline", urlencoding::encode(param)))
                    .send()
                    .await
                    .ok()
                    .and_then(|r| {
                        r.headers()
                            .get("content-type")
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string())
                    })
                    .unwrap_or_default();

                let (severity, confidence) = assess_xss_risk(&content_type, worst_context);
                let reflected_count = reflected_payloads.len();
                let evidence_payload = reflected_payloads[0].0;

                let finding = Finding::new(
                    VulnerabilityType::XssReflected,
                    severity.clone(),
                    confidence,
                    format!("Reflected XSS in POST parameter '{}'", param),
                    target.url.clone(),
                    Evidence {
                        request: format!("POST {} {}={}", target.url, param, evidence_payload),
                        response: format!(
                            "200 (payload reflected in {} context)",
                            format!("{:?}", worst_context).to_lowercase()
                        ),
                        response_snippet: Some(format!(
                            "Payload reflected {} time(s) in response body",
                            reflected_count
                        )),
                        payload: Some(evidence_payload.to_string()),
                        highlighting: Some(evidence_payload.to_string()),
                    },
                )
                .with_parameter(param)
                .with_description(&format!(
                    "The POST parameter '{}' reflects input without sanitization. \
                     {} payload variant(s) confirmed reflected. \
                     Primary: {}. Context: {:?}.",
                    param, reflected_count, primary_desc, worst_context
                ))
                .with_remediation(
                    "Encode all user input before rendering in HTML. \
                     Use Content Security Policy headers. \
                     Set X-Content-Type-Options: nosniff.",
                )
                .with_cwe("CWE-79")
                .with_cvss(match severity {
                    Severity::High => 6.1,
                    Severity::Medium => 5.4,
                    _ => 3.1,
                });

                findings.push(finding);
            }
        }

        Ok(findings)
    }
}

/// Replace a form parameter value in a URL-encoded body string.
fn replace_form_param(body: &str, param: &str, new_value: &str) -> String {
    body.split('&')
        .map(|pair| {
            let mut parts = pair.splitn(2, '=');
            let key = parts.next().unwrap_or("");
            let decoded_key = urlencoding::decode(key).unwrap_or_default();
            if decoded_key == param {
                format!("{}={}", key, urlencoding::encode(new_value))
            } else {
                pair.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

pub fn extract_javascript_code(html: &str) -> Vec<String> {
    let mut scripts = Vec::new();
    let mut remaining = html;
    while let Some(start) = remaining.find("<script") {
        let after_tag = &remaining[start..];
        if let Some(close_angle) = after_tag.find('>') {
            let content_start = close_angle + 1;
            if let Some(end_tag) = after_tag[content_start..].find("</script>") {
                let script_content = &after_tag[content_start..content_start + end_tag];
                let trimmed = script_content.trim();
                if !trimmed.is_empty() {
                    scripts.push(trimmed.to_string());
                }
                remaining = &after_tag[content_start + end_tag + 9..];
            } else {
                break;
            }
        } else {
            break;
        }
    }
    scripts
}

pub fn check_dom_xss_patterns(js_code: &str) -> Vec<(String, Severity, Confidence)> {
    let mut findings = Vec::new();
    let dangerous_sinks = [
        ("document.write", Severity::High, Confidence::Firm),
        ("document.writeln", Severity::High, Confidence::Firm),
        ("innerHTML", Severity::High, Confidence::Firm),
        ("outerHTML", Severity::High, Confidence::Firm),
        ("eval(", Severity::Critical, Confidence::Certain),
        ("setTimeout(", Severity::Medium, Confidence::Tentative),
        ("setInterval(", Severity::Medium, Confidence::Tentative),
        ("location.href", Severity::High, Confidence::Firm),
        ("location.assign", Severity::High, Confidence::Firm),
        ("location.replace", Severity::High, Confidence::Firm),
        ("document.location", Severity::High, Confidence::Firm),
        ("window.name", Severity::Medium, Confidence::Tentative),
        ("document.referrer", Severity::Medium, Confidence::Tentative),
    ];

    let sources = [
        "document.URL",
        "document.documentURI",
        "document.referrer",
        "window.location",
        "location.search",
        "location.hash",
        "location.href",
        "document.cookie",
        "window.name",
    ];

    let mut has_source = false;
    for source in &sources {
        if js_code.contains(source) {
            has_source = true;
            break;
        }
    }

    if has_source {
        for (sink, severity, confidence) in &dangerous_sinks {
            if js_code.contains(sink) {
                findings.push((
                    format!(
                        "DOM XSS: source ({}) flows into sink ({})",
                        "user input", sink
                    ),
                    severity.clone(),
                    confidence.clone(),
                ));
            }
        }
    }

    findings
}

pub fn is_dom_xss_payload(payload: &str) -> bool {
    let dom_indicators = ["#", "document.write", "eval(", "innerHTML"];
    let lower = payload.to_lowercase();
    dom_indicators.iter().any(|ind| lower.contains(ind))
}

pub fn is_stored_xss_payload(payload: &str) -> bool {
    let stored_indicators = ["onmouseover", "onfocus", "onerror", "onload", "onclick"];
    let lower = payload.to_lowercase();
    stored_indicators.iter().any(|ind| lower.contains(ind))
}

pub fn check_stored_xss_patterns(body: &str) -> Vec<(String, Severity, Confidence)> {
    let mut findings = Vec::new();
    let lower = body.to_lowercase();

    let patterns = [
        ("onmouseover", Severity::High, Confidence::Firm),
        ("onfocus", Severity::High, Confidence::Firm),
        ("onerror", Severity::High, Confidence::Firm),
        ("onload", Severity::Medium, Confidence::Tentative),
        ("onclick", Severity::Medium, Confidence::Tentative),
        ("onsubmit", Severity::Medium, Confidence::Tentative),
        ("onchange", Severity::Low, Confidence::Tentative),
    ];

    for (pattern, severity, confidence) in &patterns {
        if lower.contains(pattern) {
            findings.push((
                format!("Stored XSS pattern: {}", pattern),
                severity.clone(),
                confidence.clone(),
            ));
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    // ÔöÇÔöÇ XssCheck metadata ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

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

    // ÔöÇÔöÇ is_safe_content_type ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[test]
    fn safe_content_type_json() {
        assert!(is_safe_content_type("application/json"));
        assert!(is_safe_content_type("application/json; charset=utf-8"));
    }

    #[test]
    fn safe_content_type_text_plain() {
        assert!(is_safe_content_type("text/plain"));
    }

    #[test]
    fn safe_content_type_image() {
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
    fn safe_content_type_empty() {
        assert!(!is_safe_content_type(""));
    }

    // ÔöÇÔöÇ analyze_html_context ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[test]
    fn context_in_html_body() {
        let body = "<html><body>Hello <script>alert('XSS')</script> world</body></html>";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(analyze_html_context(body, payload), HtmlContext::InHtmlBody);
    }

    #[test]
    fn context_in_script_tag() {
        let body = "<html><script>var x = \"<script>alert('XSS')</script>\";</script></html>";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(
            analyze_html_context(body, payload),
            HtmlContext::InScriptTag
        );
    }

    #[test]
    fn context_in_textarea() {
        let body = "<textarea><script>alert('XSS')</script></textarea>";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(
            analyze_html_context(body, payload),
            HtmlContext::InNonExecutableTag
        );
    }

    #[test]
    fn context_in_pre_tag() {
        let body = "<pre><script>alert('XSS')</script></pre>";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(
            analyze_html_context(body, payload),
            HtmlContext::InNonExecutableTag
        );
    }

    #[test]
    fn context_in_comment() {
        let body = "<!-- <script>alert('XSS')</script> -->";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(
            analyze_html_context(body, payload),
            HtmlContext::InHtmlComment
        );
    }

    #[test]
    fn context_in_json_string() {
        let body = r#"{"data": "<script>alert('XSS')</script>"}"#;
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(
            analyze_html_context(body, payload),
            HtmlContext::InJsonString
        );
    }

    #[test]
    fn context_payload_not_found() {
        let body = "Hello world";
        let payload = "<script>alert('XSS')</script>";
        assert_eq!(analyze_html_context(body, payload), HtmlContext::Unknown);
    }

    // ÔöÇÔöÇ assess_xss_risk ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[test]
    fn risk_json_content_type() {
        let (sev, conf) = assess_xss_risk("application/json", &HtmlContext::InHtmlBody);
        assert_eq!(sev, Severity::Info);
        assert_eq!(conf, Confidence::Tentative);
    }

    #[test]
    fn risk_html_script_tag() {
        let (sev, conf) = assess_xss_risk("text/html", &HtmlContext::InScriptTag);
        assert_eq!(sev, Severity::High);
        assert_eq!(conf, Confidence::Certain);
    }

    #[test]
    fn risk_html_body() {
        let (sev, conf) = assess_xss_risk("text/html", &HtmlContext::InHtmlBody);
        assert_eq!(sev, Severity::High);
        assert_eq!(conf, Confidence::Firm);
    }

    #[test]
    fn risk_html_attribute() {
        let (sev, conf) = assess_xss_risk("text/html", &HtmlContext::InHtmlAttribute);
        assert_eq!(sev, Severity::Medium);
        assert_eq!(conf, Confidence::Firm);
    }

    #[test]
    fn risk_in_pre_tag() {
        let (sev, conf) = assess_xss_risk("text/html", &HtmlContext::InNonExecutableTag);
        assert_eq!(sev, Severity::Low);
        assert_eq!(conf, Confidence::Tentative);
    }

    // ÔöÇÔöÇ generate_mutations ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[test]
    fn mutations_not_empty() {
        let mutations = generate_mutations("<script>alert(1)</script>");
        assert!(!mutations.is_empty());
    }

    #[test]
    fn mutations_no_angle_brackets() {
        let mutations = generate_mutations("javascript:alert(1)");
        assert!(mutations.is_empty());
    }

    #[test]
    fn mutations_include_uppercase() {
        let mutations = generate_mutations("<script>alert(1)</script>");
        assert!(mutations.iter().any(|m| m.contains("<SCRIPT>")));
    }

    // ÔöÇÔöÇ find_reflection ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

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
    fn find_reflection_empty_body() {
        let result = find_reflection("", "test");
        assert!(result.is_none());
    }

    // ÔöÇÔöÇ XSS_PAYLOADS coverage ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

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

    // ÔöÇÔöÇ check() without params returns empty ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[tokio::test]
    async fn xss_check_without_params_returns_empty() {
        let check = XssCheck;
        let client = Client::new();
        let findings = check.check("http://example.com", &client).await.unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn extract_js_basic() {
        let html = r#"<html><script>alert('xss')</script></html>"#;
        let scripts = extract_javascript_code(html);
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0], "alert('xss')");
    }

    #[test]
    fn extract_js_multiple() {
        let html = r#"<script>var a=1;</script><p>text</p><script>var b=2;</script>"#;
        let scripts = extract_javascript_code(html);
        assert_eq!(scripts.len(), 2);
        assert!(scripts[0].contains("var a=1"));
        assert!(scripts[1].contains("var b=2"));
    }

    #[test]
    fn extract_js_empty() {
        let html = "<html><p>No scripts here</p></html>";
        let scripts = extract_javascript_code(html);
        assert!(scripts.is_empty());
    }

    #[test]
    fn extract_js_empty_script_tag() {
        let html = "<script></script>";
        let scripts = extract_javascript_code(html);
        assert!(scripts.is_empty());
    }

    #[test]
    fn extract_js_whitespace_only() {
        let html = "<script>   \n  </script>";
        let scripts = extract_javascript_code(html);
        assert!(scripts.is_empty());
    }

    #[test]
    fn dom_xss_with_source_and_sink() {
        let js = r#"var x = document.location.hash; document.write(x);"#;
        let findings = check_dom_xss_patterns(js);
        assert!(!findings.is_empty());
        assert!(findings
            .iter()
            .any(|(d, _, _)| d.contains("document.write")));
    }

    #[test]
    fn dom_xss_no_source() {
        let js = "document.write('constant')";
        let findings = check_dom_xss_patterns(js);
        assert!(findings.is_empty());
    }

    #[test]
    fn dom_xss_eval_sink() {
        let js = r#"var x = document.URL; eval(x);"#;
        let findings = check_dom_xss_patterns(js);
        assert!(findings
            .iter()
            .any(|(d, sev, _)| d.contains("eval") && *sev == Severity::Critical));
    }

    #[test]
    fn dom_xss_innerhtml_sink() {
        let js = r#"var x = location.search; el.innerHTML = x;"#;
        let findings = check_dom_xss_patterns(js);
        assert!(findings.iter().any(|(d, _, _)| d.contains("innerHTML")));
    }

    #[test]
    fn dom_xss_multiple_sinks() {
        let js = r#"var s = document.referrer; document.write(s); location.href = s;"#;
        let findings = check_dom_xss_patterns(js);
        assert!(findings.len() >= 2);
    }

    #[test]
    fn dom_payload_with_hash() {
        assert!(is_dom_xss_payload("#<script>alert(1)</script>"));
    }

    #[test]
    fn dom_payload_with_eval() {
        assert!(is_dom_xss_payload("eval(1)"));
    }

    #[test]
    fn not_dom_payload() {
        assert!(!is_dom_xss_payload("<script>alert(1)</script>"));
    }

    #[test]
    fn stored_payload_onmouseover() {
        assert!(is_stored_xss_payload("\" onmouseover=\"alert(1)\""));
    }

    #[test]
    fn stored_payload_onfocus() {
        assert!(is_stored_xss_payload("\" onfocus=\"alert(1)\""));
    }

    #[test]
    fn not_stored_payload() {
        assert!(!is_stored_xss_payload("<script>alert(1)</script>"));
    }

    #[test]
    fn stored_patterns_onmouseover() {
        let body = r#"<div onmouseover="alert(1)">hover me</div>"#;
        let findings = check_stored_xss_patterns(body);
        assert!(!findings.is_empty());
        assert!(findings.iter().any(|(d, _, _)| d.contains("onmouseover")));
    }

    #[test]
    fn stored_patterns_none() {
        let body = "<div>Hello world</div>";
        let findings = check_stored_xss_patterns(body);
        assert!(findings.is_empty());
    }

    #[test]
    fn stored_patterns_multiple() {
        let body = r#"<input onfocus="alert(1)" onmouseover="alert(2)">"#;
        let findings = check_stored_xss_patterns(body);
        assert!(findings.len() >= 2);
    }
}
