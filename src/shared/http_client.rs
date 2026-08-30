use crate::shared::error::BurpResult;
use crate::shared::http_types::{HttpRequest, HttpResponse};
use crate::shared::tls::TlsManager;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

/// Unified HTTP client used by repeater, intruder, and scanner.
/// Handles TCP connect, TLS handshake, request serialization, and response parsing.
#[derive(Clone)]
pub struct SharedHttpClient {
    tls_manager: Arc<TlsManager>,
    timeout: Duration,
}

impl SharedHttpClient {
    pub fn new(tls_manager: Arc<TlsManager>, timeout: Duration) -> Self {
        Self {
            tls_manager,
            timeout,
        }
    }

    pub fn new_from_millis(tls_manager: Arc<TlsManager>, timeout_ms: u64) -> Self {
        Self::new(tls_manager, Duration::from_millis(timeout_ms))
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn tls_manager(&self) -> &Arc<TlsManager> {
        &self.tls_manager
    }

    pub async fn send(&self, request: &HttpRequest) -> BurpResult<(HttpResponse, Duration)> {
        let start = Instant::now();
        let result = tokio::time::timeout(self.timeout, self.send_inner(request)).await;
        let elapsed = start.elapsed();

        match result {
            Ok(Ok(response)) => Ok((response, elapsed)),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(crate::shared::error::BurpError::Timeout(
                self.timeout.as_millis() as u64,
            )),
        }
    }

    async fn send_inner(&self, request: &HttpRequest) -> BurpResult<HttpResponse> {
        let url = &request.url;
        let is_https = url.scheme() == "https";
        let host = url.host_str().unwrap_or("localhost");
        let port = url
            .port_or_known_default()
            .unwrap_or(if is_https { 443 } else { 80 });
        let addr = format!("{host}:{port}");

        debug!("Sending {} {} to {}", request.method, url, addr);

        let stream = TcpStream::connect(&addr).await?;

        if is_https {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let client_config = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let domain = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
            let tls_stream = connector.connect(domain, stream).await?;
            self.send_on_stream(tls_stream, request).await
        } else {
            self.send_on_stream(stream, request).await
        }
    }

    async fn send_on_stream<S>(
        &self,
        mut stream: S,
        request: &HttpRequest,
    ) -> BurpResult<HttpResponse>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut raw_request =
            format!("{} {} HTTP/1.1\r\n", request.method, request.url.path()).into_bytes();

        let mut headers = request.headers.clone();
        if !headers.contains_key("host") {
            if let Some(host) = request.url.host_str() {
                headers.insert("host".to_string(), host.to_string());
            }
        }
        headers.insert("connection".to_string(), "close".to_string());

        for (name, value) in &headers {
            raw_request.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        raw_request.extend_from_slice(b"\r\n");

        if let Some(body) = &request.body {
            raw_request.extend_from_slice(body);
        }

        stream.write_all(&raw_request).await?;

        let mut response_buf = vec![0u8; 65535];
        let n = stream.read(&mut response_buf).await?;

        if n == 0 {
            return Err(crate::shared::error::BurpError::Connection(
                "Empty response".into(),
            ));
        }

        parse_response(&response_buf[..n])
    }
}

/// Parse raw HTTP response bytes into an HttpResponse.
pub fn parse_response(raw: &[u8]) -> BurpResult<HttpResponse> {
    let separator = b"\r\n\r\n";
    let (header_part, body_part) =
        match raw.windows(separator.len()).position(|w| w == separator) {
            Some(pos) => (&raw[..pos], &raw[pos + separator.len()..]),
            None => (raw, &[] as &[u8]),
        };

    let header_str = std::str::from_utf8(header_part)
        .map_err(|e| crate::shared::error::BurpError::HttpParse(e.to_string()))?;

    let mut lines = header_str.lines();

    let status_line = lines
        .next()
        .ok_or_else(|| crate::shared::error::BurpError::HttpParse("Empty response".into()))?;

    let parts: Vec<&str> = status_line.splitn(3, ' ').collect();
    if parts.len() < 2 {
        return Err(crate::shared::error::BurpError::HttpParse(format!(
            "Invalid status line: {status_line}"
        )));
    }

    let status_code: u16 = parts[1].parse().map_err(|_| {
        crate::shared::error::BurpError::HttpParse(format!("Invalid status code: {}", parts[1]))
    })?;

    let mut headers = std::collections::HashMap::new();

    for line in lines {
        if let Some(pos) = line.find(':') {
            let name = line[..pos].trim().to_string();
            let value = line[pos + 1..].trim().to_string();
            headers.insert(name.to_lowercase(), value);
        }
    }

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<u64>().ok());
    let content_type = headers.get("content-type").cloned();

    let body = if body_part.is_empty() {
        None
    } else {
        Some(bytes::Bytes::copy_from_slice(body_part))
    };

    Ok(HttpResponse {
        status_code,
        headers,
        body,
        timestamp: chrono::Utc::now(),
        content_length,
        content_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_client() {
        let tls = Arc::new(TlsManager::new().unwrap());
        let client = SharedHttpClient::new_from_millis(tls, 5000);
        assert_eq!(client.timeout(), Duration::from_millis(5000));
    }

    #[test]
    fn parse_response_200() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\nHello, World!";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.content_type.as_deref(), Some("text/html"));
        assert_eq!(resp.content_length, Some(13));
        assert_eq!(resp.body.as_ref().unwrap().as_ref(), b"Hello, World!");
    }

    #[test]
    fn parse_response_404() {
        let raw = b"HTTP/1.1 404 Not Found\r\n\r\n";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status_code, 404);
        assert!(resp.body.is_none());
    }

    #[test]
    fn parse_response_302_redirect() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: https://example.com/new\r\n\r\n";
        let resp = parse_response(raw).unwrap();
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
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status_code, 500);
        assert_eq!(resp.body.as_ref().unwrap().as_ref(), b"Server error");
    }

    #[test]
    fn parse_response_empty() {
        assert!(parse_response(b"").is_err());
    }

    #[test]
    fn parse_response_invalid_status_line() {
        assert!(parse_response(b"NOTHTTP\r\n\r\n").is_err());
    }

    #[test]
    fn parse_response_invalid_status_code() {
        assert!(parse_response(b"HTTP/1.1 ABC OK\r\n\r\n").is_err());
    }

    #[test]
    fn parse_response_no_body() {
        let raw = b"HTTP/1.1 204 No Content\r\nServer: nginx\r\n\r\n";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status_code, 204);
        assert!(resp.body.is_none());
        assert_eq!(resp.headers.get("server").unwrap(), "nginx");
    }

    #[test]
    fn parse_response_multiline_body() {
        let raw = b"HTTP/1.1 200 OK\r\n\r\nLine 1\nLine 2\nLine 3";
        let resp = parse_response(raw).unwrap();
        let body = String::from_utf8_lossy(resp.body.as_ref().unwrap());
        assert!(body.contains("Line 1"));
        assert!(body.contains("Line 3"));
    }

    #[test]
    fn parse_response_case_insensitive_header_names() {
        let raw = b"HTTP/1.1 200 OK\r\nCONTENT-TYPE: text/plain\r\nX-CUSTOM: value\r\n\r\n";
        let resp = parse_response(raw).unwrap();
        assert!(resp.headers.contains_key("content-type"));
        assert!(resp.headers.contains_key("x-custom"));
    }

    #[test]
    fn parse_response_non_utf8_body() {
        let mut raw = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0x80, 0x81, 0xFF]);
        let resp = parse_response(&raw).unwrap();
        assert_eq!(resp.status_code, 200);
        assert!(resp.body.is_some());
    }
}
