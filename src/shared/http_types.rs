use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

use super::error::{BurpError, BurpResult};

/// Identificador único de un HTTP flow (request + response pair).
pub type FlowId = Uuid;

// ---------------------------------------------------------------------------
// HTTP Method
// ---------------------------------------------------------------------------

/// Métodos HTTP soportados por Burpi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Connect,
    Options,
    Trace,
    Patch,
}

impl HttpMethod {
    /// Parsea un string a HttpMethod. Retorna `None` si el método es desconocido.
    pub fn parse_method(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_bytes() {
            b"GET" => Some(Self::Get),
            b"HEAD" => Some(Self::Head),
            b"POST" => Some(Self::Post),
            b"PUT" => Some(Self::Put),
            b"DELETE" => Some(Self::Delete),
            b"CONNECT" => Some(Self::Connect),
            b"OPTIONS" => Some(Self::Options),
            b"TRACE" => Some(Self::Trace),
            b"PATCH" => Some(Self::Patch),
            _ => None,
        }
    }

    /// Retorna true si el método puede tener body (RFC 7231).
    pub fn has_body(&self) -> bool {
        matches!(self, Self::Post | Self::Put | Self::Patch)
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Connect => "CONNECT",
            Self::Options => "OPTIONS",
            Self::Trace => "TRACE",
            Self::Patch => "PATCH",
        };
        f.write_str(label)
    }
}

use std::fmt;

// ---------------------------------------------------------------------------
// Request source
// ---------------------------------------------------------------------------

/// Indica de qué componente de Burpi proviene un request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestSource {
    Proxy,
    Repeater,
    Intruder,
    Scanner,
}

impl fmt::Display for RequestSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proxy => f.write_str("proxy"),
            Self::Repeater => f.write_str("repeater"),
            Self::Intruder => f.write_str("intruder"),
            Self::Scanner => f.write_str("scanner"),
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP Request
// ---------------------------------------------------------------------------

/// Representación completa de un HTTP request dentro de Burpi.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequest {
    pub id: FlowId,
    pub method: HttpMethod,
    pub url: url::Url,
    pub headers: HashMap<String, String>,
    pub body: Option<Bytes>,
    pub timestamp: DateTime<Utc>,
    pub source: RequestSource,
}

impl HttpRequest {
    /// Retorna el header `Host` si existe.
    pub fn host(&self) -> Option<&str> {
        self.headers.get("host").map(|s| s.as_str())
    }

    /// Retorna el content-type si existe.
    pub fn content_type(&self) -> Option<&str> {
        self.headers.get("content-type").map(|s| s.as_str())
    }

    /// Retorna true si la request tiene body.
    pub fn has_body(&self) -> bool {
        self.body.as_ref().is_some_and(|b| !b.is_empty())
    }
}

// ---------------------------------------------------------------------------
// HTTP Response
// ---------------------------------------------------------------------------

/// Representación completa de un HTTP response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub body: Option<Bytes>,
    pub timestamp: DateTime<Utc>,
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
}

impl HttpResponse {
    /// True si el status code indica éxito (2xx).
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status_code)
    }

    /// True si el status code indica redirect (3xx).
    pub fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status_code)
    }

    /// True si el status code indica error del cliente (4xx).
    pub fn is_client_error(&self) -> bool {
        (400..500).contains(&self.status_code)
    }

    /// True si el status code indica error del servidor (5xx).
    pub fn is_server_error(&self) -> bool {
        (500..600).contains(&self.status_code)
    }

    /// Retorna la Location header si existe.
    pub fn location(&self) -> Option<&str> {
        self.headers.get("location").map(|s| s.as_str())
    }

    /// Retorna el body como string UTF-8 (lossy).
    pub fn body_text(&self) -> String {
        self.body
            .as_ref()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// HTTP Flow (request + response)
// ---------------------------------------------------------------------------

/// Un par request-response, con metadata adicional.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpFlow {
    pub id: FlowId,
    pub request: HttpRequest,
    pub response: Option<HttpResponse>,
    pub elapsed_ms: Option<u64>,
    pub tags: Vec<String>,
    pub notes: Option<String>,
}

impl HttpFlow {
    pub fn new(request: HttpRequest) -> Self {
        Self {
            id: request.id,
            request,
            response: None,
            elapsed_ms: None,
            tags: Vec::new(),
            notes: None,
        }
    }

    pub fn with_response(mut self, response: HttpResponse, elapsed_ms: u64) -> Self {
        self.response = Some(response);
        self.elapsed_ms = Some(elapsed_ms);
        self
    }

    pub fn with_tag(mut self, tag: &str) -> Self {
        self.tags.push(tag.to_string());
        self
    }

    pub fn with_note(mut self, note: &str) -> Self {
        self.notes = Some(note.to_string());
        self
    }
}

// ---------------------------------------------------------------------------
// TLS Info
// ---------------------------------------------------------------------------

/// Información de la conexión TLS interceptada.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsInfo {
    pub server_name: Option<String>,
    pub protocol_version: String,
    pub cipher_suite: String,
    pub alpn_protocol: Option<String>,
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

/// Parsea bytes crudos de un HTTP request en `HttpRequest`.
///
/// Soporta requests con formato `METHOD PATH HTTP/1.1` (sin host absoluto)
/// y con host absoluto (`METHOD http://host/path HTTP/1.1`).
pub fn parse_request(raw: &[u8], source: RequestSource) -> BurpResult<HttpRequest> {
    let raw_str =
        std::str::from_utf8(raw).map_err(|e| BurpError::HttpParse(format!("non-UTF-8: {e}")))?;

    let mut lines = raw_str.split("\r\n");

    // --- Request line ---
    let request_line = lines
        .next()
        .ok_or_else(|| BurpError::HttpParse("empty request".into()))?;

    let mut parts = request_line.splitn(3, ' ');
    let method_str = parts
        .next()
        .ok_or_else(|| BurpError::HttpParse("missing method".into()))?;
    let uri = parts
        .next()
        .ok_or_else(|| BurpError::HttpParse("missing URI".into()))?;

    let method = HttpMethod::parse_method(method_str)
        .ok_or_else(|| BurpError::HttpParse(format!("unknown method: {method_str}")))?;

    // Parse URL: absolute or relative
    let parsed_url = if uri.starts_with("http://") || uri.starts_with("https://") {
        url::Url::parse(uri)
    } else {
        // Relative URL — use a placeholder host; caller must fix later.
        url::Url::parse(&format!("http://localhost{uri}"))
    }
    .map_err(|e| BurpError::HttpParse(format!("bad URI '{uri}': {e}")))?;

    // --- Headers ---
    let mut headers = HashMap::new();
    let mut body_raw = String::new();
    let mut in_body = false;

    for line in lines {
        if in_body {
            body_raw.push_str(line);
            body_raw.push_str("\r\n");
        } else if line.is_empty() {
            in_body = true;
        } else {
            if let Some(pos) = line.find(':') {
                let name = line[..pos].trim().to_ascii_lowercase();
                let value = line[pos + 1..].trim().to_string();
                headers.insert(name, value);
            }
        }
    }

    // Remove trailing CRLF from body
    if body_raw.ends_with("\r\n") {
        body_raw.truncate(body_raw.len() - 2);
    }

    let body = if body_raw.is_empty() {
        None
    } else {
        Some(Bytes::from(body_raw))
    };

    Ok(HttpRequest {
        id: Uuid::new_v4(),
        method,
        url: parsed_url,
        headers,
        body,
        timestamp: Utc::now(),
        source,
    })
}

/// Parsea bytes crudos de un HTTP response en `HttpResponse`.
pub fn parse_response(raw: &[u8]) -> BurpResult<HttpResponse> {
    let raw_str = std::str::from_utf8(raw)
        .map_err(|e| BurpError::HttpParse(format!("non-UTF-8 response: {e}")))?;

    let mut lines = raw_str.split("\r\n");

    // --- Status line ---
    let status_line = lines
        .next()
        .ok_or_else(|| BurpError::HttpParse("empty response".into()))?;

    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next(); // HTTP/1.1
    let status_str = parts
        .next()
        .ok_or_else(|| BurpError::HttpParse("missing status code".into()))?;

    let status_code: u16 = status_str
        .parse()
        .map_err(|_| BurpError::HttpParse(format!("invalid status code: {status_str}")))?;

    // --- Headers ---
    let mut headers = HashMap::new();
    let mut body_lines = Vec::new();
    let mut in_body = false;

    for line in lines {
        if in_body {
            body_lines.push(line);
        } else if line.is_empty() {
            in_body = true;
        } else if let Some(pos) = line.find(':') {
            let name = line[..pos].trim().to_ascii_lowercase();
            let value = line[pos + 1..].trim().to_string();
            headers.insert(name, value);
        }
    }

    let body_text = body_lines.join("\r\n");
    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<u64>().ok());
    let content_type = headers.get("content-type").cloned();

    let body = if body_text.is_empty() {
        None
    } else {
        Some(Bytes::from(body_text))
    };

    Ok(HttpResponse {
        status_code,
        headers,
        body,
        timestamp: Utc::now(),
        content_length,
        content_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- HttpMethod --

    #[test]
    fn method_from_str_ok() {
        assert_eq!(HttpMethod::parse_method("GET"), Some(HttpMethod::Get));
        assert_eq!(HttpMethod::parse_method("post"), Some(HttpMethod::Post));
        assert_eq!(HttpMethod::parse_method("DELETE"), Some(HttpMethod::Delete));
    }

    #[test]
    fn method_from_str_invalid() {
        assert_eq!(HttpMethod::parse_method("INVALID"), None);
        assert_eq!(HttpMethod::parse_method(""), None);
    }

    #[test]
    fn method_display() {
        assert_eq!(HttpMethod::Get.to_string(), "GET");
        assert_eq!(HttpMethod::Patch.to_string(), "PATCH");
    }

    #[test]
    fn method_has_body() {
        assert!(HttpMethod::Post.has_body());
        assert!(HttpMethod::Put.has_body());
        assert!(HttpMethod::Patch.has_body());
        assert!(!HttpMethod::Get.has_body());
        assert!(!HttpMethod::Delete.has_body());
    }

    // -- parse_request --

    #[test]
    fn parse_simple_get() {
        let raw =
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: burpi-test\r\n\r\n";
        let req = parse_request(raw, RequestSource::Proxy).unwrap();

        assert_eq!(req.method, HttpMethod::Get);
        assert_eq!(req.url.path(), "/index.html");
        assert_eq!(req.host(), Some("example.com"));
        assert!(!req.has_body());
    }

    #[test]
    fn parse_post_with_body() {
        let raw = b"POST /api/data HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{\"key\": \"value\", \"n\": 1}";
        let req = parse_request(raw, RequestSource::Repeater).unwrap();

        assert_eq!(req.method, HttpMethod::Post);
        assert!(req.has_body());
        let body_bytes = req.body.unwrap();
        let body = String::from_utf8_lossy(&body_bytes);
        assert_eq!(body, "{\"key\": \"value\", \"n\": 1}");
    }

    #[test]
    fn parse_request_with_many_headers() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\nAccept-Language: en-US,en;q=0.9\r\nCookie: sid=abc123\r\nAuthorization: Bearer tok123\r\n\r\n";
        let req = parse_request(raw, RequestSource::Proxy).unwrap();

        assert_eq!(req.headers.len(), 5);
        assert_eq!(req.headers.get("cookie").unwrap(), "sid=abc123");
        assert_eq!(req.headers.get("authorization").unwrap(), "Bearer tok123");
    }

    #[test]
    fn parse_request_empty_body() {
        let raw = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n";
        let req = parse_request(raw, RequestSource::Scanner).unwrap();
        assert!(req.body.is_none());
    }

    #[test]
    fn parse_request_invalid_method() {
        let raw = b"INVALID / HTTP/1.1\r\n\r\n";
        assert!(parse_request(raw, RequestSource::Proxy).is_err());
    }

    #[test]
    fn parse_request_empty() {
        assert!(parse_request(b"", RequestSource::Proxy).is_err());
    }

    // -- parse_response --

    #[test]
    fn parse_200_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\nHello";
        let resp = parse_response(raw).unwrap();

        assert_eq!(resp.status_code, 200);
        assert!(resp.is_success());
        assert_eq!(resp.content_type.as_deref(), Some("text/html"));
        assert_eq!(resp.body_text(), "Hello");
    }

    #[test]
    fn parse_302_redirect() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: https://other.com/\r\n\r\n";
        let resp = parse_response(raw).unwrap();

        assert_eq!(resp.status_code, 302);
        assert!(resp.is_redirect());
        assert_eq!(resp.location(), Some("https://other.com/"));
    }

    #[test]
    fn parse_500_error() {
        let raw = b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\nOops";
        let resp = parse_response(raw).unwrap();

        assert_eq!(resp.status_code, 500);
        assert!(resp.is_server_error());
    }

    #[test]
    fn parse_response_empty() {
        assert!(parse_response(b"").is_err());
    }

    // -- HttpFlow --

    #[test]
    fn flow_builder() {
        let raw = b"GET / HTTP/1.1\r\nHost: x.com\r\n\r\n";
        let req = parse_request(raw, RequestSource::Proxy).unwrap();
        let flow = HttpFlow::new(req.clone())
            .with_tag("interesting")
            .with_note("manually reviewed");

        assert_eq!(flow.request.id, req.id);
        assert!(flow.response.is_none());
        assert_eq!(flow.tags, vec!["interesting"]);
        assert_eq!(flow.notes.as_deref(), Some("manually reviewed"));
    }

    #[test]
    fn flow_with_response() {
        let raw = b"GET / HTTP/1.1\r\nHost: x.com\r\n\r\n";
        let req = parse_request(raw, RequestSource::Scanner).unwrap();
        let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
        let resp = parse_response(resp_raw).unwrap();

        let flow = HttpFlow::new(req).with_response(resp, 150);

        assert!(flow.response.is_some());
        assert_eq!(flow.elapsed_ms, Some(150));
        assert_eq!(flow.response.unwrap().status_code, 200);
    }

    // -- RequestSource Display --

    #[test]
    fn request_source_display() {
        assert_eq!(RequestSource::Proxy.to_string(), "proxy");
        assert_eq!(RequestSource::Repeater.to_string(), "repeater");
        assert_eq!(RequestSource::Intruder.to_string(), "intruder");
        assert_eq!(RequestSource::Scanner.to_string(), "scanner");
    }

    // -- HttpRequest::content_type --

    #[test]
    fn request_content_type_present() {
        let raw = b"POST /data HTTP/1.1\r\nHost: x.com\r\nContent-Type: application/json\r\n\r\n";
        let req = parse_request(raw, RequestSource::Proxy).unwrap();
        assert_eq!(req.content_type(), Some("application/json"));
    }

    #[test]
    fn request_content_type_absent() {
        let raw = b"GET / HTTP/1.1\r\nHost: x.com\r\n\r\n";
        let req = parse_request(raw, RequestSource::Proxy).unwrap();
        assert_eq!(req.content_type(), None);
    }

    // -- HttpResponse::is_client_error --

    #[test]
    fn response_is_client_error() {
        let raw_403 = b"HTTP/1.1 403 Forbidden\r\n\r\n";
        assert!(parse_response(raw_403).unwrap().is_client_error());

        let raw_404 = b"HTTP/1.1 404 Not Found\r\n\r\n";
        assert!(parse_response(raw_404).unwrap().is_client_error());

        let raw_418 = b"HTTP/1.1 418 I'm a teapot\r\n\r\n";
        assert!(parse_response(raw_418).unwrap().is_client_error());

        let raw_200 = b"HTTP/1.1 200 OK\r\n\r\n";
        assert!(!parse_response(raw_200).unwrap().is_client_error());

        let raw_500 = b"HTTP/1.1 500 Error\r\n\r\n";
        assert!(!parse_response(raw_500).unwrap().is_client_error());
    }

    // -- HttpResponse edge cases --

    #[test]
    fn response_body_text_empty_when_none() {
        let raw = b"HTTP/1.1 204 No Content\r\n\r\n";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.body_text(), "");
        assert!(resp.body.is_none());
    }

    #[test]
    fn response_location_absent() {
        let raw = b"HTTP/1.1 200 OK\r\n\r\n";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.location(), None);
    }

    // -- parse_request edge cases --

    #[test]
    fn parse_request_absolute_url() {
        let raw = b"GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let req = parse_request(raw, RequestSource::Proxy).unwrap();
        assert_eq!(req.url.host_str(), Some("example.com"));
        assert_eq!(req.url.path(), "/path");
        assert_eq!(req.url.query(), Some("q=1"));
    }

    #[test]
    fn parse_request_non_utf8() {
        let raw: &[u8] = b"GET / \xff\xfe HTTP/1.1\r\n\r\n";
        assert!(parse_request(raw, RequestSource::Proxy).is_err());
    }

    #[test]
    fn parse_response_invalid_status_code() {
        let raw = b"HTTP/1.1 ABC OK\r\n\r\n";
        assert!(parse_response(raw).is_err());
    }

    #[test]
    fn parse_response_missing_status_code() {
        let raw = b"HTTP/1.1\r\n\r\n";
        assert!(parse_response(raw).is_err());
    }

    // -- HttpMethod edge cases --

    #[test]
    fn method_parse_case_insensitive() {
        assert_eq!(HttpMethod::parse_method("get"), Some(HttpMethod::Get));
        assert_eq!(HttpMethod::parse_method("Head"), Some(HttpMethod::Head));
        assert_eq!(HttpMethod::parse_method("PuT"), Some(HttpMethod::Put));
        assert_eq!(
            HttpMethod::parse_method("OPTIONS"),
            Some(HttpMethod::Options)
        );
        assert_eq!(HttpMethod::parse_method("trace"), Some(HttpMethod::Trace));
    }

    #[test]
    fn method_display_all() {
        assert_eq!(HttpMethod::Head.to_string(), "HEAD");
        assert_eq!(HttpMethod::Put.to_string(), "PUT");
        assert_eq!(HttpMethod::Delete.to_string(), "DELETE");
        assert_eq!(HttpMethod::Connect.to_string(), "CONNECT");
        assert_eq!(HttpMethod::Options.to_string(), "OPTIONS");
        assert_eq!(HttpMethod::Trace.to_string(), "TRACE");
    }

    #[test]
    fn method_has_body_complete() {
        assert!(!HttpMethod::Get.has_body());
        assert!(!HttpMethod::Head.has_body());
        assert!(HttpMethod::Post.has_body());
        assert!(HttpMethod::Put.has_body());
        assert!(!HttpMethod::Delete.has_body());
        assert!(!HttpMethod::Connect.has_body());
        assert!(!HttpMethod::Options.has_body());
        assert!(!HttpMethod::Trace.has_body());
        assert!(HttpMethod::Patch.has_body());
    }

    // -- HttpRequest::host --

    #[test]
    fn request_host_absent() {
        let raw = b"GET / HTTP/1.1\r\n\r\n";
        let req = parse_request(raw, RequestSource::Proxy).unwrap();
        assert_eq!(req.host(), None);
    }

    // -- HttpRequest::has_body with empty body --

    #[test]
    fn request_has_body_false_when_none() {
        let raw = b"GET / HTTP/1.1\r\nHost: x.com\r\n\r\n";
        let req = parse_request(raw, RequestSource::Proxy).unwrap();
        assert!(!req.has_body());
    }

    #[test]
    fn request_has_body_false_when_empty_bytes() {
        let raw = b"POST /data HTTP/1.1\r\nHost: x.com\r\nContent-Length: 0\r\n\r\n";
        let req = parse_request(raw, RequestSource::Proxy).unwrap();
        // body is empty string → Bytes::from("") which is empty
        assert!(!req.has_body());
    }
}
