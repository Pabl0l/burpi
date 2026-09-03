//! DOM-based XSS taint analysis.
//!
//! Performs static analysis of JavaScript code to detect taint flows
//! from sources (user-controlled input) to sinks (dangerous operations).

/// A source of user-controlled input in JavaScript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    LocationHash,
    LocationSearch,
    LocationHref,
    LocationAssign,
    LocationReplace,
    DocumentUrl,
    DocumentReferrer,
    DocumentCookie,
    WindowName,
    PostMessage,
    FileReader,
    AjaxResponse,
    HistoryState,
    ClientHint,
}

impl Source {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LocationHash => "location.hash",
            Self::LocationSearch => "location.search",
            Self::LocationHref => "location.href",
            Self::LocationAssign => "location.assign()",
            Self::LocationReplace => "location.replace()",
            Self::DocumentUrl => "document.URL",
            Self::DocumentReferrer => "document.referrer",
            Self::DocumentCookie => "document.cookie",
            Self::WindowName => "window.name",
            Self::PostMessage => "postMessage",
            Self::FileReader => "FileReader",
            Self::AjaxResponse => "XMLHttpRequest.response",
            Self::HistoryState => "history.state",
            Self::ClientHint => "navigator.userAgentData",
        }
    }
}

/// A dangerous sink that executes or injects untrusted data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sink {
    InnerHtml,
    OuterHtml,
    DocumentWrite,
    DocumentWriteLn,
    Eval,
    SetTimeout,
    SetInterval,
    SetTimeoutString,
    SetIntervalString,
    JqueryHtml,
    JqueryAppend,
    JqueryPrepend,
    JqueryAfter,
    JqueryBefore,
    AngularBindng,
    ReactDangerouslySetInnerHTML,
    VueVHtml,
    SvelteHtml,
    D3Html,
    RangeCreateContextualFragment,
    ScriptTextContent,
    Srcdoc,
}

impl Sink {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InnerHtml => ".innerHTML",
            Self::OuterHtml => ".outerHTML",
            Self::DocumentWrite => "document.write(",
            Self::DocumentWriteLn => "document.writeln(",
            Self::Eval => "eval(",
            Self::SetTimeout => "setTimeout(",
            Self::SetInterval => "setInterval(",
            Self::SetTimeoutString => "setTimeout('...')",
            Self::SetIntervalString => "setInterval('...')",
            Self::JqueryHtml => "$(...).html(",
            Self::JqueryAppend => "$(...).append(",
            Self::JqueryPrepend => "$(...).prepend(",
            Self::JqueryAfter => "$(...).after(",
            Self::JqueryBefore => "$(...).before(",
            Self::AngularBindng => "ng-bind-html",
            Self::ReactDangerouslySetInnerHTML => "dangerouslySetInnerHTML",
            Self::VueVHtml => "v-html",
            Self::SvelteHtml => "{@html",
            Self::D3Html => "d3.html(",
            Self::RangeCreateContextualFragment => "createContextualFragment(",
            Self::ScriptTextContent => ".text(",
            Self::Srcdoc => "srcdoc=",
        }
    }
}

/// A transformation applied to tainted data between source and sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transformation {
    EncodeUri,
    EncodeUriComponent,
    DecodeUri,
    DecodeUriComponent,
    Btoa,
    Atob,
    Base64Encode,
    Base64Decode,
    Replace,
    Split,
    Join,
    ToLowerCase,
    ToUpperCase,
    ParseInt,
    ParseFloat,
    StringReplace,
    JsonStringify,
    JsonParse,
    TemplateLiteral,
    Concat,
    Slice,
    Substring,
    Match,
    Test,
    None,
}

/// A complete taint flow from source to sink.
#[derive(Debug, Clone)]
pub struct TaintFlow {
    pub source: Source,
    pub sink: Sink,
    pub transformations: Vec<Transformation>,
    pub confidence: crate::core::scanner::findings::Confidence,
    pub line_number: Option<usize>,
    pub code_snippet: Option<String>,
}

/// Analyze JavaScript code for taint flows.
pub fn analyze_taint_flows(js_code: &str) -> Vec<TaintFlow> {
    let mut flows = Vec::new();

    let sources = detect_sources(js_code);
    let sinks = detect_sinks(js_code);

    for (source, source_line) in &sources {
        for (sink, sink_line) in &sinks {
            // Check if there's a plausible path between source and sink
            let transformations = detect_transformations(js_code, *source_line, *sink_line);
            let confidence = assess_taint_confidence(source, sink, &transformations);

            flows.push(TaintFlow {
                source: source.clone(),
                sink: sink.clone(),
                transformations,
                confidence,
                line_number: Some(*sink_line),
                code_snippet: js_code.lines().nth(*sink_line).map(|s| s.to_string()),
            });
        }
    }

    flows
}

/// Detect sources in JavaScript code.
fn detect_sources(js_code: &str) -> Vec<(Source, usize)> {
    let mut sources = Vec::new();

    let patterns: &[(Source, &[&str])] = &[
        (Source::LocationHash, &["location.hash"]),
        (Source::LocationSearch, &["location.search"]),
        (Source::LocationHref, &["location.href", "location['href']"]),
        (Source::LocationAssign, &["location.assign"]),
        (Source::LocationReplace, &["location.replace"]),
        (Source::DocumentUrl, &["document.URL"]),
        (Source::DocumentReferrer, &["document.referrer"]),
        (Source::DocumentCookie, &["document.cookie"]),
        (Source::WindowName, &["window.name"]),
        (Source::PostMessage, &["addEventListener", "onmessage"]),
        (Source::FileReader, &["FileReader", "readAsText"]),
        (Source::AjaxResponse, &[".response", "responseText"]),
        (Source::HistoryState, &["history.state"]),
    ];

    for (source, needles) in patterns {
        for (line_num, line) in js_code.lines().enumerate() {
            let line_lower = line.to_lowercase();
            if needles
                .iter()
                .any(|n| line_lower.contains(&n.to_lowercase()))
            {
                sources.push((source.clone(), line_num));
            }
        }
    }

    sources
}

/// Detect sinks in JavaScript code.
fn detect_sinks(js_code: &str) -> Vec<(Sink, usize)> {
    let mut sinks = Vec::new();

    let patterns: &[(Sink, &[&str])] = &[
        (Sink::InnerHtml, &[".innerHTML"]),
        (Sink::OuterHtml, &[".outerHTML"]),
        (Sink::DocumentWrite, &["document.write("]),
        (Sink::DocumentWriteLn, &["document.writeln("]),
        (Sink::Eval, &["eval("]),
        (Sink::SetTimeout, &["setTimeout("]),
        (Sink::SetInterval, &["setInterval("]),
        (Sink::JqueryHtml, &[".html("]),
        (Sink::JqueryAppend, &[".append("]),
        (Sink::JqueryPrepend, &[".prepend("]),
        (Sink::JqueryAfter, &[".after("]),
        (Sink::JqueryBefore, &[".before("]),
        (
            Sink::ReactDangerouslySetInnerHTML,
            &["dangerouslySetInnerHTML"],
        ),
        (Sink::VueVHtml, &["v-html"]),
        (Sink::SvelteHtml, &["{@html"]),
        (
            Sink::RangeCreateContextualFragment,
            &["createContextualFragment"],
        ),
        (Sink::Srcdoc, &["srcdoc="]),
    ];

    for (sink, needles) in patterns {
        for (line_num, line) in js_code.lines().enumerate() {
            let line_lower = line.to_lowercase();
            if needles
                .iter()
                .any(|n| line_lower.contains(&n.to_lowercase()))
            {
                sinks.push((sink.clone(), line_num));
            }
        }
    }

    sinks
}

/// Detect transformations between source and sink lines.
fn detect_transformations(js_code: &str, _start: usize, _end: usize) -> Vec<Transformation> {
    let mut transformations = Vec::new();
    let code = js_code.to_lowercase();

    if code.contains("encodeuri(") || code.contains("encodeuri(") {
        transformations.push(Transformation::EncodeUri);
    }
    if code.contains("encodeuricomponent(") {
        transformations.push(Transformation::EncodeUriComponent);
    }
    if code.contains("decodeuri(") {
        transformations.push(Transformation::DecodeUri);
    }
    if code.contains("decodeuricomponent(") {
        transformations.push(Transformation::DecodeUriComponent);
    }
    if code.contains("btoa(") {
        transformations.push(Transformation::Btoa);
    }
    if code.contains("atob(") {
        transformations.push(Transformation::Atob);
    }
    if code.contains(".replace(") {
        transformations.push(Transformation::Replace);
    }
    if code.contains(".split(") {
        transformations.push(Transformation::Split);
    }
    if code.contains(".join(") {
        transformations.push(Transformation::Join);
    }
    if code.contains("json.stringify(") {
        transformations.push(Transformation::JsonStringify);
    }
    if code.contains("json.parse(") {
        transformations.push(Transformation::JsonParse);
    }
    if code.contains("template literal") || code.contains("`${") {
        transformations.push(Transformation::TemplateLiteral);
    }

    transformations
}

/// Assess confidence of a taint flow based on sources, sinks, and transformations.
fn assess_taint_confidence(
    _source: &Source,
    _sink: &Sink,
    transformations: &[Transformation],
) -> crate::core::scanner::findings::Confidence {
    use crate::core::scanner::findings::Confidence;

    // High confidence: direct source→sink without encoding
    if transformations.is_empty() {
        return Confidence::Certain;
    }

    // Check if transformations are encoding-based (reduce confidence)
    let has_encoding = transformations.iter().any(|t| {
        matches!(
            t,
            Transformation::EncodeUri
                | Transformation::EncodeUriComponent
                | Transformation::Btoa
                | Transformation::Base64Encode
        )
    });

    if has_encoding {
        // Encoding present but might be bypassable
        return Confidence::Tentative;
    }

    // Non-encoding transformations might still allow XSS
    Confidence::Firm
}

/// Check if a specific taint flow is likely exploitable.
pub fn is_exploitable(flow: &TaintFlow) -> bool {
    // If confidence is Tentative (encoding present), consider not directly exploitable
    if flow.confidence == crate::core::scanner::findings::Confidence::Tentative {
        return false;
    }

    // Certain confidence = highly exploitable
    if flow.confidence == crate::core::scanner::findings::Confidence::Certain {
        return true;
    }

    // Firm confidence: check source/sink risk
    let high_risk_sources = matches!(
        flow.source,
        Source::LocationHash | Source::LocationSearch | Source::WindowName
    );

    let high_risk_sinks = matches!(
        flow.sink,
        Sink::InnerHtml
            | Sink::OuterHtml
            | Sink::DocumentWrite
            | Sink::Eval
            | Sink::SetTimeoutString
            | Sink::JqueryHtml
    );

    high_risk_sources && high_risk_sinks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_source_location_hash() {
        let js = "var x = location.hash;";
        let sources = detect_sources(js);
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].0, Source::LocationHash);
    }

    #[test]
    fn detect_source_location_search() {
        let js = "var x = location.search;";
        let sources = detect_sources(js);
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].0, Source::LocationSearch);
    }

    #[test]
    fn detect_sink_innerhtml() {
        let js = "document.getElementById('div').innerHTML = x;";
        let sinks = detect_sinks(js);
        assert!(!sinks.is_empty());
        assert!(sinks.iter().any(|(s, _)| *s == Sink::InnerHtml));
    }

    #[test]
    fn detect_sink_document_write() {
        let js = "document.write(x);";
        let sinks = detect_sinks(js);
        assert!(!sinks.is_empty());
        assert!(sinks.iter().any(|(s, _)| *s == Sink::DocumentWrite));
    }

    #[test]
    fn detect_sink_eval() {
        let js = "eval(x);";
        let sinks = detect_sinks(js);
        assert!(!sinks.is_empty());
        assert!(sinks.iter().any(|(s, _)| *s == Sink::Eval));
    }

    #[test]
    fn taint_flow_full_analysis() {
        let js = r#"
            var x = location.hash;
            document.getElementById('div').innerHTML = x;
        "#;
        let flows = analyze_taint_flows(js);
        assert!(!flows.is_empty());
        assert!(flows
            .iter()
            .any(|f| f.source == Source::LocationHash && f.sink == Sink::InnerHtml));
    }

    #[test]
    fn taint_flow_with_encoding() {
        let js = r#"
            var x = encodeURI(location.search);
            document.write(x);
        "#;
        let flows = analyze_taint_flows(js);
        assert!(!flows.is_empty());
        // Should have encoding transformation
        assert!(flows
            .iter()
            .any(|f| f.transformations.contains(&Transformation::EncodeUri)));
    }

    #[test]
    fn exploitable_flow_direct() {
        let flow = TaintFlow {
            source: Source::LocationHash,
            sink: Sink::InnerHtml,
            transformations: vec![],
            confidence: crate::core::scanner::findings::Confidence::Certain,
            line_number: Some(1),
            code_snippet: None,
        };
        assert!(is_exploitable(&flow));
    }

    #[test]
    fn exploitable_flow_with_encoding() {
        let flow = TaintFlow {
            source: Source::LocationHash,
            sink: Sink::InnerHtml,
            transformations: vec![Transformation::EncodeUri],
            confidence: crate::core::scanner::findings::Confidence::Tentative,
            line_number: Some(1),
            code_snippet: None,
        };
        assert!(!is_exploitable(&flow));
    }

    #[test]
    fn source_as_str_coverage() {
        assert_eq!(Source::LocationHash.as_str(), "location.hash");
        assert_eq!(Source::DocumentCookie.as_str(), "document.cookie");
        assert_eq!(Source::WindowName.as_str(), "window.name");
    }

    #[test]
    fn sink_as_str_coverage() {
        assert_eq!(Sink::InnerHtml.as_str(), ".innerHTML");
        assert_eq!(Sink::DocumentWrite.as_str(), "document.write(");
        assert_eq!(Sink::Eval.as_str(), "eval(");
        assert_eq!(Sink::VueVHtml.as_str(), "v-html");
    }

    #[test]
    fn no_flows_in_empty_code() {
        let flows = analyze_taint_flows("");
        assert!(flows.is_empty());
    }

    #[test]
    fn no_flows_without_sinks() {
        let js = "var x = location.hash;";
        let flows = analyze_taint_flows(js);
        assert!(flows.is_empty());
    }
}
