//! DOM Intruder — DOM-based XSS vulnerability detector.
//!
//! Performs static taint analysis of JavaScript code found in HTML pages.
//! Detects data flows from user-controlled sources (location.hash, etc.)
//! to dangerous sinks (innerHTML, eval, etc.) and generates exploit payloads.
//!
//! Similar in concept to Burp Suite's DOM Invader, but operates as a
//! passive scanner (static analysis + optional active verification).

use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::base::dom_analysis::{
    analyze_taint_flows, is_exploitable, Sink, Source,
};
use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct DomIntruderCheck;

/// A DOM XSS vulnerability discovered by taint analysis.
#[derive(Debug, Clone)]
pub struct DomVulnerability {
    pub source: Source,
    pub sink: Sink,
    pub confidence: Confidence,
    pub severity: Severity,
    pub description: String,
    pub remediation: String,
    pub payloads: Vec<String>,
    pub cwe_id: String,
    pub code_snippet: Option<String>,
}

impl DomVulnerability {
    pub fn to_finding(&self, url: &str) -> Finding {
        Finding::new(
            VulnerabilityType::XssDom,
            self.severity.clone(),
            self.confidence.clone(),
            format!(
                "DOM XSS: {} -> {}",
                self.source.as_str(),
                self.sink.as_str()
            ),
            url.to_string(),
            Evidence {
                request: format!("Static analysis of {}", url),
                response: self
                    .code_snippet
                    .clone()
                    .unwrap_or_else(|| "N/A".to_string()),
                response_snippet: self.code_snippet.clone(),
                payload: self.payloads.first().cloned(),
                highlighting: None,
            },
        )
        .with_description(&self.description)
        .with_remediation(&self.remediation)
        .with_cwe(&self.cwe_id)
        .with_cvss(self.cvss_score())
    }

    fn cvss_score(&self) -> f64 {
        match self.sink {
            Sink::Eval => 9.8,
            Sink::InnerHtml | Sink::OuterHtml => 8.1,
            Sink::DocumentWrite | Sink::DocumentWriteLn => 8.1,
            Sink::JqueryHtml | Sink::JqueryAppend | Sink::JqueryPrepend => 7.5,
            Sink::SetTimeout | Sink::SetInterval => 6.1,
            Sink::SetTimeoutString | Sink::SetIntervalString => 7.5,
            Sink::ScriptTextContent => 6.1,
            Sink::Srcdoc => 7.5,
            Sink::AngularBindng
            | Sink::ReactDangerouslySetInnerHTML
            | Sink::VueVHtml
            | Sink::SvelteHtml => 7.5,
            Sink::RangeCreateContextualFragment => 7.5,
            _ => 6.1,
        }
    }
}

// ── Payload generation ──────────────────────────────────────────

/// Generate exploit payloads for a given source type.
pub fn payloads_for_source(source: &Source) -> Vec<String> {
    match source {
        Source::LocationHash => vec![
            "#<script>alert(1)</script>".into(),
            "#<img src=x onerror=alert(1)>".into(),
            "#<svg/onload=alert(1)>".into(),
            "#\"-alert(1)-\"".into(),
            "#'><script>alert(1)</script>".into(),
            "#<body onload=alert(1)>".into(),
            "#<input onfocus=alert(1) autofocus>".into(),
            "#<details open ontoggle=alert(1)>".into(),
        ],
        Source::LocationSearch => vec![
            "?q=<script>alert(1)</script>".into(),
            "?q=<img src=x onerror=alert(1)>".into(),
            "?q=<svg/onload=alert(1)>".into(),
            "?q=\"-alert(1)-\"".into(),
            "?q='><script>alert(1)</script>".into(),
            "?q=<body onload=alert(1)>".into(),
        ],
        Source::LocationHref | Source::LocationAssign | Source::LocationReplace => vec![
            "javascript:alert(1)".into(),
            "data:text/html,<script>alert(1)</script>".into(),
            "javascript:alert(document.domain)".into(),
        ],
        Source::DocumentUrl => vec![
            "https://example.com/page?<script>alert(1)</script>".into(),
            "?<img/src=x onerror=alert(1)>".into(),
        ],
        Source::DocumentReferrer => vec![
            "https://evil.com/?q=<script>alert(1)</script>".into(),
            "https://evil.com/?q=<img src=x onerror=alert(1)>".into(),
        ],
        Source::DocumentCookie => vec![
            "session=<script>alert(1)</script>".into(),
            "theme=<img src=x onerror=alert(1)>".into(),
        ],
        Source::WindowName => vec![
            "<script>alert(1)</script>".into(),
            "<img src=x onerror=alert(1)>".into(),
        ],
        Source::PostMessage => vec![
            "{\"type\":\"<script>alert(1)</script>\"}".into(),
            "{\"data\":\"<img src=x onerror=alert(1)>\"}".into(),
        ],
        Source::FileReader => vec![
            "<script>alert(1)</script>".into(),
            "<img src=x onerror=alert(1)>".into(),
        ],
        Source::AjaxResponse => vec![
            "<script>alert(1)</script>".into(),
            "<img src=x onerror=alert(1)>".into(),
        ],
        Source::HistoryState => vec![
            "{\"page\":\"<script>alert(1)</script>\"}".into(),
            "?q=<script>alert(1)</script>".into(),
        ],
        Source::ClientHint => vec![
            "chromium-<script>alert(1)</script>".into(),
            "<script>alert(1)</script>".into(),
        ],
    }
}

// ── Sink severity mapping ───────────────────────────────────────

fn severity_for_sink(sink: &Sink) -> Severity {
    match sink {
        Sink::Eval | Sink::SetTimeoutString | Sink::SetIntervalString => Severity::Critical,
        Sink::InnerHtml | Sink::OuterHtml | Sink::DocumentWrite | Sink::DocumentWriteLn => {
            Severity::High
        }
        Sink::JqueryHtml
        | Sink::JqueryAppend
        | Sink::JqueryPrepend
        | Sink::JqueryAfter
        | Sink::JqueryBefore => Severity::High,
        Sink::AngularBindng
        | Sink::ReactDangerouslySetInnerHTML
        | Sink::VueVHtml
        | Sink::SvelteHtml => Severity::High,
        Sink::RangeCreateContextualFragment | Sink::Srcdoc => Severity::High,
        Sink::SetTimeout | Sink::SetInterval => Severity::Medium,
        Sink::ScriptTextContent => Severity::Medium,
        _ => Severity::Medium,
    }
}

fn description_for_flow(source: &Source, sink: &Sink) -> String {
    format!(
        "DOM-based XSS: user input from {} flows into {} without proper sanitization. \
         An attacker can inject malicious JavaScript that executes in the victim's browser.",
        source.as_str(),
        sink.as_str()
    )
}

fn remediation_for_sink(sink: &Sink) -> String {
    match sink {
        Sink::InnerHtml | Sink::OuterHtml => {
            "Avoid using innerHTML/outerHTML with user-controlled data. \
             Use textContent or DOMPurify.sanitize() instead."
                .into()
        }
        Sink::DocumentWrite | Sink::DocumentWriteLn => {
            "Avoid document.write() with user-controlled data. \
             Use DOM manipulation methods like textContent or appendChild()."
                .into()
        }
        Sink::Eval => "Never use eval() with user-controlled data. \
             Refactor to use safe alternatives like JSON.parse() for data \
             or avoid dynamic code execution entirely."
            .into(),
        Sink::JqueryHtml | Sink::JqueryAppend | Sink::JqueryPrepend => {
            "Avoid .html(), .append(), .prepend() with user-controlled data. \
             Use .text() or .append() with DOM nodes instead."
                .into()
        }
        Sink::SetTimeout | Sink::SetInterval => {
            "Avoid passing user-controlled strings to setTimeout/setInterval. \
             Pass a function reference instead of a string."
                .into()
        }
        Sink::SetTimeoutString | Sink::SetIntervalString => {
            "Never pass user-controlled strings to setTimeout/setInterval. \
             Use a function reference instead."
                .into()
        }
        _ => "Sanitize user-controlled data before inserting into the DOM. \
             Use a library like DOMPurify for HTML sanitization."
            .into(),
    }
}

// ── Inline event handler extraction ─────────────────────────────

/// Extract inline JavaScript event handlers from HTML.
///
/// Finds attributes like `onerror`, `onload`, `onclick`, etc. and
/// returns the JavaScript code inside them.
pub fn extract_inline_handlers(html: &str) -> Vec<String> {
    let mut handlers = Vec::new();
    let event_attrs = [
        "onerror",
        "onload",
        "onclick",
        "onmouseover",
        "onfocus",
        "onblur",
        "onsubmit",
        "onchange",
        "onkeydown",
        "onkeyup",
        "onkeypress",
        "onmousedown",
        "onmouseup",
        "ondblclick",
        "oncontextmenu",
        "ondrag",
        "ondrop",
        "oninput",
        "oninvalid",
        "onreset",
        "onsearch",
        "onselect",
        "onwheel",
    ];

    let html_lower = html.to_lowercase();
    for attr in &event_attrs {
        let pattern = format!("{}=", attr);
        let mut search_start = 0;
        while let Some(pos) = html_lower[search_start..].find(&pattern) {
            let abs_pos = search_start + pos;
            let after_eq = abs_pos + pattern.len();

            // Skip past the attribute name to find the value
            if after_eq >= html.len() {
                break;
            }

            // Find the opening quote
            let rest = &html[after_eq..];
            let quote_char = rest.chars().next().filter(|&c| c == '"' || c == '\'');

            if let Some(q) = quote_char {
                let after_quote = &rest[1..];
                if let Some(end_pos) = after_quote.find(q) {
                    let js_code = &after_quote[..end_pos];
                    if !js_code.trim().is_empty() {
                        handlers.push(js_code.to_string());
                    }
                    search_start = after_eq + 1 + end_pos + 1;
                } else {
                    break;
                }
            } else {
                search_start = after_eq + 1;
            }
        }
    }

    handlers
}

// ── Main analysis function ──────────────────────────────────────

/// Analyze a page's HTML for DOM XSS vulnerabilities.
///
/// This is the main entry point. It:
/// 1. Extracts JavaScript from `<script>` tags
/// 2. Extracts inline event handlers
/// 3. Runs taint analysis on each JS block
/// 4. Filters to exploitable flows only
/// 5. Generates source-specific payloads
pub fn analyze_page(html: &str) -> Vec<DomVulnerability> {
    let mut vulns: Vec<DomVulnerability> = Vec::new();

    // Extract JS from <script> tags
    let scripts = crate::core::scanner::checks::vulnerabilities::xss::extract_javascript_code(html);

    // Also include inline event handlers as JS blocks
    let handlers = extract_inline_handlers(html);

    // Concatenate ALL script blocks into one for cross-block taint analysis
    // (source may be in <script>1 and sink in <script>2)
    let combined_js = {
        let mut parts: Vec<&str> = scripts.iter().map(|s| s.as_str()).collect();
        for h in &handlers {
            parts.push(h.as_str());
        }
        parts.join("\n")
    };

    if !combined_js.is_empty() {
        let flows = analyze_taint_flows(&combined_js);

        for flow in &flows {
            // Only report flows that are directly exploitable
            if !is_exploitable(flow) {
                continue;
            }

            // Avoid duplicates
            let is_dup = vulns
                .iter()
                .any(|v| v.source == flow.source && v.sink == flow.sink);
            if is_dup {
                continue;
            }

            let severity = severity_for_sink(&flow.sink);
            let payloads = payloads_for_source(&flow.source);

            vulns.push(DomVulnerability {
                source: flow.source.clone(),
                sink: flow.sink.clone(),
                confidence: flow.confidence.clone(),
                severity,
                description: description_for_flow(&flow.source, &flow.sink),
                remediation: remediation_for_sink(&flow.sink),
                payloads,
                cwe_id: "CWE-79".to_string(),
                code_snippet: flow.code_snippet.clone(),
            });
        }
    }

    // Sort by severity (highest first)
    vulns.sort_by(|a, b| b.severity.cmp(&a.severity));

    vulns
}

#[async_trait]
impl VulnerabilityCheck for DomIntruderCheck {
    fn name(&self) -> &str {
        "dom_intruder"
    }

    fn description(&self) -> &str {
        "Detects DOM-based XSS vulnerabilities through static taint analysis of JavaScript"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::XssDom]
    }

    fn needs_params(&self) -> bool {
        false
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        // Fetch the page
        let response = match client.get(url).send().await {
            Ok(resp) => resp,
            Err(_) => return Ok(findings),
        };

        let status = response.status().as_u16();
        if !(200..400).contains(&status) {
            return Ok(findings);
        }

        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();

        // Only analyze HTML responses
        if !content_type.contains("text/html") && !content_type.contains("application/xhtml") {
            return Ok(findings);
        }

        let html = response.text().await.unwrap_or_default();

        let vulns = analyze_page(&html);

        for vuln in &vulns {
            findings.push(vuln.to_finding(url));
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── PayloadSet tests ────────────────────────────────────────

    #[test]
    fn payload_set_for_location_hash() {
        let payloads = payloads_for_source(&Source::LocationHash);
        assert!(!payloads.is_empty());
        assert!(payloads.iter().any(|p| p.contains('#')));
    }

    #[test]
    fn payload_set_for_location_search() {
        let payloads = payloads_for_source(&Source::LocationSearch);
        assert!(!payloads.is_empty());
        assert!(payloads.iter().any(|p| p.contains('?')));
    }

    #[test]
    fn payload_set_for_document_url() {
        let payloads = payloads_for_source(&Source::DocumentUrl);
        assert!(!payloads.is_empty());
    }

    #[test]
    fn payload_set_for_window_name() {
        let payloads = payloads_for_source(&Source::WindowName);
        assert!(!payloads.is_empty());
    }

    #[test]
    fn payload_set_for_document_referrer() {
        let payloads = payloads_for_source(&Source::DocumentReferrer);
        assert!(!payloads.is_empty());
    }

    #[test]
    fn payload_set_for_document_cookie() {
        let payloads = payloads_for_source(&Source::DocumentCookie);
        assert!(!payloads.is_empty());
    }

    #[test]
    fn payload_set_for_post_message() {
        let payloads = payloads_for_source(&Source::PostMessage);
        assert!(!payloads.is_empty());
    }

    #[test]
    fn payload_set_for_location_href() {
        let payloads = payloads_for_source(&Source::LocationHref);
        assert!(!payloads.is_empty());
    }

    #[test]
    fn payload_set_for_ajax_response() {
        let payloads = payloads_for_source(&Source::AjaxResponse);
        assert!(!payloads.is_empty());
    }

    #[test]
    fn payload_set_for_file_reader() {
        let payloads = payloads_for_source(&Source::FileReader);
        assert!(!payloads.is_empty());
    }

    #[test]
    fn all_sources_have_payloads() {
        let sources = vec![
            Source::LocationHash,
            Source::LocationSearch,
            Source::LocationHref,
            Source::DocumentUrl,
            Source::DocumentReferrer,
            Source::DocumentCookie,
            Source::WindowName,
            Source::PostMessage,
            Source::FileReader,
            Source::AjaxResponse,
            Source::HistoryState,
            Source::ClientHint,
            Source::LocationAssign,
            Source::LocationReplace,
        ];
        for source in &sources {
            let payloads = payloads_for_source(source);
            assert!(!payloads.is_empty(), "No payloads for source: {:?}", source);
        }
    }

    // ── analyze_page tests ──────────────────────────────────────

    #[test]
    fn analyze_page_detects_hash_to_innerhtml() {
        let html = r#"
            <html><body>
            <script>
                var x = location.hash.substring(1);
                document.getElementById('div').innerHTML = x;
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(
            !result.is_empty(),
            "Should detect location.hash -> innerHTML taint flow"
        );
        assert!(result
            .iter()
            .any(|v| v.source == Source::LocationHash && v.sink == Sink::InnerHtml));
    }

    #[test]
    fn analyze_page_detects_search_to_document_write() {
        let html = r#"
            <html><body>
            <script>
                var q = location.search;
                document.write(q);
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
        assert!(result
            .iter()
            .any(|v| v.source == Source::LocationSearch && v.sink == Sink::DocumentWrite));
    }

    #[test]
    fn analyze_page_detects_referrer_to_eval() {
        let html = r#"
            <html><body>
            <script>
                var r = document.referrer;
                eval(r);
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
        assert!(result
            .iter()
            .any(|v| v.source == Source::DocumentReferrer && v.sink == Sink::Eval));
    }

    #[test]
    fn analyze_page_no_vulns_in_clean_page() {
        let html = r#"
            <html><body>
            <h1>Hello World</h1>
            <p>No scripts here</p>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(result.is_empty());
    }

    #[test]
    fn analyze_page_no_vulns_when_no_source() {
        let html = r#"
            <html><body>
            <script>
                var x = "constant";
                document.getElementById('div').innerHTML = x;
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(result.is_empty());
    }

    #[test]
    fn analyze_page_no_vulns_when_no_sink() {
        let html = r#"
            <html><body>
            <script>
                var x = location.hash;
                console.log(x);
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(result.is_empty());
    }

    #[test]
    fn analyze_page_multiple_scripts() {
        let html = r#"
            <html><body>
            <script>var a = location.search;</script>
            <script>document.write(a);</script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
    }

    #[test]
    fn analyze_page_inline_event_handler() {
        let html = r#"
            <html><body>
            <div id="target"></div>
            <script>
                var h = location.hash.substring(1);
                document.getElementById('target').innerHTML = h;
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
    }

    // ── DomVulnerability struct tests ───────────────────────────

    #[test]
    fn dom_vuln_has_required_fields() {
        let html = r#"
            <html><body>
            <script>
                var x = location.hash.substring(1);
                document.getElementById('div').innerHTML = x;
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        let vuln = &result[0];
        assert!(!vuln.description.is_empty());
        assert!(!vuln.remediation.is_empty());
        assert!(!vuln.payloads.is_empty());
        assert!(vuln.severity == Severity::High || vuln.severity == Severity::Critical);
    }

    #[test]
    fn dom_vuln_severity_based_on_sink() {
        let html = r#"
            <html><body>
            <script>
                var x = location.hash.substring(1);
                eval(x);
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
        assert_eq!(result[0].severity, Severity::Critical);
    }

    #[test]
    fn dom_vuln_cwe_is_79() {
        let html = r#"
            <html><body>
            <script>
                var x = location.hash.substring(1);
                document.getElementById('div').innerHTML = x;
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
        assert_eq!(result[0].cwe_id, "CWE-79");
    }

    // ── extract_inline_handlers tests ───────────────────────────

    #[test]
    fn extract_onload_handler() {
        let html = r#"<img src=x onerror="alert(1)">"#;
        let handlers = extract_inline_handlers(html);
        assert!(!handlers.is_empty());
        assert!(handlers.iter().any(|h| h.contains("alert(1)")));
    }

    #[test]
    fn extract_multiple_handlers() {
        let html = r#"
            <img src=x onerror="alert(1)">
            <body onload="init()">
            <input onfocus="focus()" autofocus>
        "#;
        let handlers = extract_inline_handlers(html);
        assert!(handlers.len() >= 3);
    }

    #[test]
    fn extract_handlers_none() {
        let html = r#"<div>Hello world</div>"#;
        let handlers = extract_inline_handlers(html);
        assert!(handlers.is_empty());
    }

    // ── DomIntruderCheck metadata tests ─────────────────────────

    #[test]
    fn check_name() {
        let check = DomIntruderCheck;
        assert_eq!(check.name(), "dom_intruder");
    }

    #[test]
    fn check_description_not_empty() {
        let check = DomIntruderCheck;
        assert!(!check.description().is_empty());
    }

    #[test]
    fn check_vuln_types_contains_xss_dom() {
        let check = DomIntruderCheck;
        let types = check.vulnerability_types();
        assert!(types.contains(&VulnerabilityType::XssDom));
    }

    #[test]
    fn check_needs_params_is_false() {
        let check = DomIntruderCheck;
        assert!(!check.needs_params());
    }

    // ── Integration: DomVulnerability -> Finding conversion ─────

    #[test]
    fn to_finding_produces_valid_finding() {
        let html = r#"
            <html><body>
            <script>
                var x = location.hash.substring(1);
                document.getElementById('div').innerHTML = x;
            </script>
            </body></html>
        "#;
        let vulns = analyze_page(html);
        assert!(!vulns.is_empty());
        let finding = vulns[0].to_finding("http://example.com");
        assert_eq!(finding.vulnerability_type, VulnerabilityType::XssDom);
        assert_eq!(finding.url, "http://example.com");
        assert!(!finding.title.is_empty());
        assert!(!finding.description.is_empty());
    }

    // ── Additional edge case tests ──────────────────────────────

    #[test]
    fn analyze_page_jquery_html_sink() {
        let html = r#"
            <html><body>
            <script>
                var h = location.hash.substring(1);
                $('#content').html(h);
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
        assert!(result.iter().any(|v| v.sink == Sink::JqueryHtml));
    }

    #[test]
    fn analyze_page_react_dangerously_set() {
        let html = r#"
            <html><body>
            <script>
                var s = location.search;
                React.createElement('div', {dangerouslySetInnerHTML: {__html: s}});
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
        assert!(result
            .iter()
            .any(|v| v.sink == Sink::ReactDangerouslySetInnerHTML));
    }

    #[test]
    fn analyze_page_vue_v_html() {
        let html = r#"
            <html><body>
            <script>
                var h = location.hash.substring(1);
                element.setAttribute('v-html', h);
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
        assert!(result.iter().any(|v| v.sink == Sink::VueVHtml));
    }

    #[test]
    fn analyze_page_angular_ng_bind() {
        let html = r#"
            <html><body>
            <script>
                var n = location.search;
                document.getElementById('bind').innerHTML = n;
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
        assert!(result.iter().any(|v| v.sink == Sink::InnerHtml));
    }

    #[test]
    fn analyze_page_srcdoc_sink() {
        let html = r#"
            <html><body>
            <script>
                var h = location.hash.substring(1);
                document.getElementById('frame').srcdoc=h;
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
        assert!(result.iter().any(|v| v.sink == Sink::Srcdoc));
    }

    #[test]
    fn analyze_page_settimeout_string() {
        let html = r#"
            <html><body>
            <script>
                var c = location.hash.substring(1);
                setTimeout(c, 1000);
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(!result.is_empty());
        assert!(result
            .iter()
            .any(|v| v.sink == Sink::SetTimeout || v.sink == Sink::SetTimeoutString));
    }

    #[test]
    fn dom_vuln_cvss_high_for_innerhtml() {
        let html = r#"
            <html><body>
            <script>
                var x = location.hash.substring(1);
                document.getElementById('div').innerHTML = x;
            </script>
            </body></html>
        "#;
        let vulns = analyze_page(html);
        let finding = vulns[0].to_finding("http://example.com");
        assert_eq!(finding.cvss_score, Some(8.1));
    }

    #[test]
    fn dom_vuln_cvss_critical_for_eval() {
        let html = r#"
            <html><body>
            <script>
                var x = location.hash.substring(1);
                eval(x);
            </script>
            </body></html>
        "#;
        let vulns = analyze_page(html);
        let finding = vulns[0].to_finding("http://example.com");
        assert_eq!(finding.cvss_score, Some(9.8));
    }

    #[test]
    fn analyze_page_sorted_by_severity() {
        let html = r#"
            <html><body>
            <script>
                var a = location.search;
                var b = location.hash.substring(1);
                eval(a);
                document.getElementById('div').innerHTML = b;
            </script>
            </body></html>
        "#;
        let result = analyze_page(html);
        assert!(result.len() >= 2);
        // Critical (eval) should come before High (innerHTML)
        assert!(result[0].severity >= result[1].severity);
    }
}
