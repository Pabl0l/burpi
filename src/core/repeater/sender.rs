use crate::shared::error::BurpResult;
use crate::shared::http_client::{self, SharedHttpClient};
use crate::shared::http_types::{HttpRequest, HttpResponse};
use crate::shared::tls::TlsManager;
use std::sync::Arc;
use std::time::Duration;

/// Repeater request sender — thin wrapper around SharedHttpClient.
pub struct RequestSender {
    client: SharedHttpClient,
}

impl RequestSender {
    pub fn new(tls_manager: Arc<TlsManager>, timeout_ms: u64) -> Self {
        Self {
            client: SharedHttpClient::new_from_millis(tls_manager, timeout_ms),
        }
    }

    pub async fn send(&self, request: &HttpRequest) -> BurpResult<(HttpResponse, Duration)> {
        self.client.send(request).await
    }

    /// Parse raw HTTP response bytes. Delegates to shared parser.
    pub fn parse_response_static(raw: &[u8]) -> BurpResult<HttpResponse> {
        http_client::parse_response(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_sender() {
        let tls = Arc::new(TlsManager::new().unwrap());
        let sender = RequestSender::new(tls, 5000);
        assert_eq!(sender.client.timeout(), Duration::from_millis(5000));
    }

    #[test]
    fn parse_response_200() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\nHello, World!";
        let resp = RequestSender::parse_response_static(raw).unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.content_type.as_deref(), Some("text/html"));
        assert_eq!(resp.content_length, Some(13));
        assert_eq!(resp.body.as_ref().unwrap().as_ref(), b"Hello, World!");
    }

    #[test]
    fn parse_response_404() {
        let raw = b"HTTP/1.1 404 Not Found\r\n\r\n";
        let resp = RequestSender::parse_response_static(raw).unwrap();
        assert_eq!(resp.status_code, 404);
        assert!(resp.body.is_none());
    }

    #[test]
    fn parse_response_302_redirect() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: https://example.com/new\r\n\r\n";
        let resp = RequestSender::parse_response_static(raw).unwrap();
        assert_eq!(resp.status_code, 302);
        assert_eq!(
            resp.headers.get("location").unwrap(),
            "https://example.com/new"
        );
    }

    #[test]
    fn parse_response_500_error() {
        let raw =
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\nServer error";
        let resp = RequestSender::parse_response_static(raw).unwrap();
        assert_eq!(resp.status_code, 500);
        assert_eq!(resp.body.as_ref().unwrap().as_ref(), b"Server error");
    }

    #[test]
    fn parse_response_empty() {
        assert!(RequestSender::parse_response_static(b"").is_err());
    }

    #[test]
    fn parse_response_invalid_status_line() {
        assert!(RequestSender::parse_response_static(b"NOTHTTP\r\n\r\n").is_err());
    }

    #[test]
    fn parse_response_invalid_status_code() {
        assert!(RequestSender::parse_response_static(b"HTTP/1.1 ABC OK\r\n\r\n").is_err());
    }

    #[test]
    fn parse_response_no_body() {
        let raw = b"HTTP/1.1 204 No Content\r\nServer: nginx\r\n\r\n";
        let resp = RequestSender::parse_response_static(raw).unwrap();
        assert_eq!(resp.status_code, 204);
        assert!(resp.body.is_none());
        assert_eq!(resp.headers.get("server").unwrap(), "nginx");
    }

    #[test]
    fn parse_response_multiline_body() {
        let raw = b"HTTP/1.1 200 OK\r\n\r\nLine 1\nLine 2\nLine 3";
        let resp = RequestSender::parse_response_static(raw).unwrap();
        let body = String::from_utf8_lossy(resp.body.as_ref().unwrap());
        assert!(body.contains("Line 1"));
        assert!(body.contains("Line 3"));
    }

    #[test]
    fn parse_response_case_insensitive_header_names() {
        let raw = b"HTTP/1.1 200 OK\r\nCONTENT-TYPE: text/plain\r\nX-CUSTOM: value\r\n\r\n";
        let resp = RequestSender::parse_response_static(raw).unwrap();
        assert!(resp.headers.contains_key("content-type"));
        assert!(resp.headers.contains_key("x-custom"));
    }

    #[test]
    fn parse_response_non_utf8_body() {
        let mut raw = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0x80, 0x81, 0xFF]);
        let resp = RequestSender::parse_response_static(&raw).unwrap();
        assert_eq!(resp.status_code, 200);
        assert!(resp.body.is_some());
    }
}
