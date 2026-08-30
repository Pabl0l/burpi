use crate::shared::http_types::HttpResponse;
use crate::shared::scope::Scope;

pub struct ConnectionHandler {
    scope: Scope,
}

impl ConnectionHandler {
    pub fn new(scope: Scope) -> Self {
        Self { scope }
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn format_response(&self, response: &HttpResponse) -> Vec<u8> {
        let mut raw = format!("HTTP/1.1 {}\r\n", response.status_code).into_bytes();

        for (name, value) in &response.headers {
            raw.extend_from_slice(format!("{}: {}\r\n", name, value).as_bytes());
        }
        raw.extend_from_slice(b"\r\n");

        if let Some(body) = &response.body {
            raw.extend_from_slice(body);
        }

        raw
    }

    pub fn should_intercept(&self, url: &url::Url) -> bool {
        self.scope.is_in_scope(url)
    }
}

impl std::fmt::Debug for ConnectionHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionHandler").finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::http_types::HttpResponse;
    use bytes::Bytes;
    use std::collections::HashMap;

    fn make_response(status: u16) -> HttpResponse {
        HttpResponse {
            status_code: status,
            headers: HashMap::new(),
            body: None,
            timestamp: chrono::Utc::now(),
            content_length: None,
            content_type: None,
        }
    }

    #[test]
    fn create_handler() {
        let handler = ConnectionHandler::new(Scope::empty());
        assert!(handler.scope().is_empty());
    }

    #[test]
    fn format_response_200() {
        let handler = ConnectionHandler::new(Scope::empty());
        let resp = make_response(200);
        let raw = handler.format_response(&resp);
        let text = String::from_utf8(raw).unwrap();
        assert!(text.starts_with("HTTP/1.1 200\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn format_response_404() {
        let handler = ConnectionHandler::new(Scope::empty());
        let resp = make_response(404);
        let raw = handler.format_response(&resp);
        let text = String::from_utf8(raw).unwrap();
        assert!(text.starts_with("HTTP/1.1 404\r\n"));
    }

    #[test]
    fn format_response_with_headers() {
        let handler = ConnectionHandler::new(Scope::empty());
        let mut resp = make_response(200);
        resp.headers
            .insert("Content-Type".into(), "text/html".into());
        resp.headers.insert("X-Custom".into(), "value".into());
        let raw = handler.format_response(&resp);
        let text = String::from_utf8(raw).unwrap();
        assert!(text.contains("Content-Type: text/html\r\n"));
        assert!(text.contains("X-Custom: value\r\n"));
    }

    #[test]
    fn format_response_with_body() {
        let handler = ConnectionHandler::new(Scope::empty());
        let mut resp = make_response(200);
        resp.body = Some(Bytes::from_static(b"Hello World"));
        let raw = handler.format_response(&resp);
        assert!(raw.ends_with(b"Hello World"));
    }

    #[test]
    fn format_response_empty_body() {
        let handler = ConnectionHandler::new(Scope::empty());
        let resp = make_response(204);
        let raw = handler.format_response(&resp);
        let text = String::from_utf8(raw).unwrap();
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn should_intercept_in_scope() {
        let mut scope = Scope::empty();
        scope.add_domain("example.com");
        let handler = ConnectionHandler::new(scope);

        let url = url::Url::parse("https://example.com/path").unwrap();
        assert!(handler.should_intercept(&url));
    }

    #[test]
    fn should_not_intercept_out_of_scope() {
        let mut scope = Scope::empty();
        scope.add_domain("example.com");
        let handler = ConnectionHandler::new(scope);

        let url = url::Url::parse("https://evil.com/path").unwrap();
        assert!(!handler.should_intercept(&url));
    }

    #[test]
    fn handler_debug() {
        let handler = ConnectionHandler::new(Scope::empty());
        let debug = format!("{:?}", handler);
        assert!(debug.contains("ConnectionHandler"));
    }
}
