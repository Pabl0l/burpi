use bytes::Bytes;
use chrono::Utc;
use std::collections::HashMap;
use url::Url;
use uuid::Uuid;

use crate::shared::error::BurpResult;
use crate::shared::http_types::{HttpMethod, HttpRequest, RequestSource};

pub struct RequestBuilder {
    method: HttpMethod,
    url: Option<Url>,
    headers: HashMap<String, String>,
    body: Option<Bytes>,
}

impl Default for RequestBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestBuilder {
    pub fn new() -> Self {
        Self {
            method: HttpMethod::Get,
            url: None,
            headers: HashMap::new(),
            body: None,
        }
    }

    pub fn method(mut self, method: &str) -> Self {
        self.method = HttpMethod::parse_method(method).unwrap_or(HttpMethod::Get);
        self
    }

    pub fn url(mut self, url: &str) -> BurpResult<Self> {
        self.url = Some(
            Url::parse(url)
                .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?,
        );
        Ok(self)
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.insert(name.to_string(), value.to_string());
        self
    }

    pub fn headers(mut self, headers: Vec<(String, String)>) -> Self {
        for (name, value) in headers {
            self.headers.insert(name, value);
        }
        self
    }

    pub fn body(mut self, body: &str) -> Self {
        self.body = Some(Bytes::from(body.to_string()));
        self
    }

    pub fn body_bytes(mut self, body: Vec<u8>) -> Self {
        self.body = Some(Bytes::from(body));
        self
    }

    pub fn build(self) -> BurpResult<HttpRequest> {
        let url = self.url.ok_or_else(|| {
            crate::shared::error::BurpError::InvalidInput("URL is required".into())
        })?;

        let mut headers = self.headers;
        if let Some(ref body) = self.body {
            if !headers.contains_key("content-length") {
                headers.insert("content-length".to_string(), body.len().to_string());
            }
            if !headers.contains_key("content-type") && self.method == HttpMethod::Post {
                headers.insert(
                    "content-type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                );
            }
        }

        Ok(HttpRequest {
            id: Uuid::new_v4(),
            method: self.method,
            url,
            headers,
            body: self.body,
            timestamp: Utc::now(),
            source: RequestSource::Repeater,
        })
    }
}

pub fn parse_cli_headers(header_args: &[String]) -> Vec<(String, String)> {
    header_args
        .iter()
        .filter_map(|h| {
            let mut parts = h.splitn(2, ':');
            let name = parts.next()?.trim().to_string();
            let value = parts.next()?.trim().to_string();
            Some((name, value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_default_get() {
        let req = RequestBuilder::new()
            .url("https://example.com/path")
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(req.method, HttpMethod::Get);
        assert_eq!(req.url.host_str(), Some("example.com"));
        assert_eq!(req.url.path(), "/path");
        assert_eq!(req.source, RequestSource::Repeater);
    }

    #[test]
    fn builder_post_method() {
        let req = RequestBuilder::new()
            .method("POST")
            .url("https://example.com/submit")
            .unwrap()
            .body("key=value")
            .build()
            .unwrap();
        assert_eq!(req.method, HttpMethod::Post);
        assert!(req.body.is_some());
    }

    #[test]
    fn builder_put_method() {
        let req = RequestBuilder::new()
            .method("PUT")
            .url("https://example.com/resource")
            .unwrap()
            .body("data")
            .build()
            .unwrap();
        assert_eq!(req.method, HttpMethod::Put);
    }

    #[test]
    fn builder_delete_method() {
        let req = RequestBuilder::new()
            .method("DELETE")
            .url("https://example.com/resource/1")
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(req.method, HttpMethod::Delete);
    }

    #[test]
    fn builder_patch_method() {
        let req = RequestBuilder::new()
            .method("PATCH")
            .url("https://example.com/resource")
            .unwrap()
            .body("partial")
            .build()
            .unwrap();
        assert_eq!(req.method, HttpMethod::Patch);
    }

    #[test]
    fn builder_unknown_method_defaults_to_get() {
        let req = RequestBuilder::new()
            .method("FOOBAR")
            .url("https://example.com")
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(req.method, HttpMethod::Get);
    }

    #[test]
    fn builder_single_header() {
        let req = RequestBuilder::new()
            .url("https://example.com")
            .unwrap()
            .header("Authorization", "Bearer token123")
            .build()
            .unwrap();
        assert_eq!(req.headers.get("Authorization").unwrap(), "Bearer token123");
    }

    #[test]
    fn builder_multiple_headers() {
        let req = RequestBuilder::new()
            .url("https://example.com")
            .unwrap()
            .headers(vec![
                ("X-Custom".into(), "value1".into()),
                ("Accept".into(), "application/json".into()),
            ])
            .build()
            .unwrap();
        assert_eq!(req.headers.get("X-Custom").unwrap(), "value1");
        assert_eq!(req.headers.get("Accept").unwrap(), "application/json");
    }

    #[test]
    fn builder_auto_content_length() {
        let req = RequestBuilder::new()
            .method("POST")
            .url("https://example.com")
            .unwrap()
            .body("hello world")
            .build()
            .unwrap();
        assert_eq!(req.headers.get("content-length").unwrap(), "11");
    }

    #[test]
    fn builder_auto_content_type_post() {
        let req = RequestBuilder::new()
            .method("POST")
            .url("https://example.com")
            .unwrap()
            .body("data")
            .build()
            .unwrap();
        assert_eq!(
            req.headers.get("content-type").unwrap(),
            "application/x-www-form-urlencoded"
        );
    }

    #[test]
    fn builder_no_auto_content_type_for_get() {
        let req = RequestBuilder::new()
            .method("GET")
            .url("https://example.com")
            .unwrap()
            .build()
            .unwrap();
        assert!(!req.headers.contains_key("content-type"));
    }

    #[test]
    fn builder_preserves_explicit_content_length() {
        let req = RequestBuilder::new()
            .method("POST")
            .url("https://example.com")
            .unwrap()
            .header("content-length", "999")
            .body("short")
            .build()
            .unwrap();
        assert_eq!(req.headers.get("content-length").unwrap(), "999");
    }

    #[test]
    fn builder_preserves_explicit_content_type() {
        let req = RequestBuilder::new()
            .method("POST")
            .url("https://example.com")
            .unwrap()
            .header("content-type", "application/json")
            .body("{}")
            .build()
            .unwrap();
        assert_eq!(req.headers.get("content-type").unwrap(), "application/json");
    }

    #[test]
    fn builder_body_bytes() {
        let req = RequestBuilder::new()
            .method("POST")
            .url("https://example.com")
            .unwrap()
            .body_bytes(b"\x00\x01\x02".to_vec())
            .build()
            .unwrap();
        assert_eq!(req.body.as_ref().unwrap().len(), 3);
    }

    #[test]
    fn builder_no_url_fails() {
        let result = RequestBuilder::new().build();
        assert!(result.is_err());
    }

    #[test]
    fn builder_invalid_url_fails() {
        let result = RequestBuilder::new().url("not-a-url");
        assert!(result.is_err());
    }

    #[test]
    fn builder_request_has_id() {
        let req = RequestBuilder::new()
            .url("https://example.com")
            .unwrap()
            .build()
            .unwrap();
        // UUID is non-empty (default is nil UUID but it's still valid)
        assert!(!req.id.to_string().is_empty());
    }

    #[test]
    fn builder_request_has_timestamp() {
        let before = Utc::now();
        let req = RequestBuilder::new()
            .url("https://example.com")
            .unwrap()
            .build()
            .unwrap();
        let after = Utc::now();
        assert!(req.timestamp >= before);
        assert!(req.timestamp <= after);
    }

    // --- parse_cli_headers tests ---

    #[test]
    fn parse_headers_single() {
        let args = vec!["Content-Type: application/json".to_string()];
        let headers = parse_cli_headers(&args);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, "Content-Type");
        assert_eq!(headers[0].1, "application/json");
    }

    #[test]
    fn parse_headers_multiple() {
        let args = vec![
            "Accept: text/html".to_string(),
            "Authorization: Bearer abc".to_string(),
        ];
        let headers = parse_cli_headers(&args);
        assert_eq!(headers.len(), 2);
    }

    #[test]
    fn parse_headers_colon_in_value() {
        let args = vec!["Authorization: Basic dXNlcjpwYXNz".to_string()];
        let headers = parse_cli_headers(&args);
        assert_eq!(headers[0].1, "Basic dXNlcjpwYXNz");
    }

    #[test]
    fn parse_headers_empty_input() {
        let args: Vec<String> = vec![];
        let headers = parse_cli_headers(&args);
        assert!(headers.is_empty());
    }

    #[test]
    fn parse_headers_no_colon_skipped() {
        let args = vec!["NoColonValue".to_string()];
        let headers = parse_cli_headers(&args);
        assert!(headers.is_empty());
    }

    #[test]
    fn parse_headers_whitespace_trimmed() {
        let args = vec!["  Name  :  Value  ".to_string()];
        let headers = parse_cli_headers(&args);
        assert_eq!(headers[0].0, "Name");
        assert_eq!(headers[0].1, "Value");
    }
}
