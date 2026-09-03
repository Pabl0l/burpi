//! Target and parameter handling for vulnerability checks.
//!
//! This module provides functionality to work with scan targets,
//! including URL parsing, parameter extraction, and target manipulation.

use std::collections::HashMap;
use url::Url;

/// Represents a target for scanning
#[derive(Debug, Clone)]
pub struct ScanTarget {
    /// The URL to scan
    pub url: String,
    /// HTTP method (GET, POST, PUT, DELETE, etc.)
    pub method: String,
    /// Request body (for POST, PUT, etc.)
    pub body: Option<String>,
    /// Content type of the body
    pub content_type: Option<String>,
    /// HTTP headers
    pub headers: Option<HashMap<String, String>>,
    /// Depth for recursive scanning
    pub depth: usize,
    /// Maximum depth for this target
    pub max_depth: usize,
    /// Whether this target has been visited
    pub visited: bool,
    /// Parent target (for tracking scan path)
    pub parent: Option<Box<ScanTarget>>,
}

impl Default for ScanTarget {
    fn default() -> Self {
        Self {
            url: String::new(),
            method: "GET".to_string(),
            body: None,
            content_type: None,
            headers: None,
            depth: 0,
            max_depth: 5,
            visited: false,
            parent: None,
        }
    }
}

impl ScanTarget {
    /// Create a new scan target
    pub fn new(url: &str) -> Self {
        Self {
            url: url.to_string(),
            method: "GET".to_string(),
            ..Default::default()
        }
    }

    /// Create a new scan target with method
    pub fn with_method(url: &str, method: &str) -> Self {
        Self {
            url: url.to_string(),
            method: method.to_uppercase(),
            ..Default::default()
        }
    }

    /// Create a new scan target with method and body
    pub fn with_body(url: &str, method: &str, body: &str) -> Self {
        Self {
            url: url.to_string(),
            method: method.to_uppercase(),
            body: Some(body.to_string()),
            ..Default::default()
        }
    }

    /// Set the method
    pub fn set_method(&mut self, method: &str) -> &mut Self {
        self.method = method.to_uppercase();
        self
    }

    /// Set the body
    pub fn set_body(&mut self, body: &str) -> &mut Self {
        self.body = Some(body.to_string());
        self
    }

    /// Set the content type
    pub fn set_content_type(&mut self, content_type: &str) -> &mut Self {
        self.content_type = Some(content_type.to_string());
        self
    }

    /// Set the depth
    pub fn set_depth(&mut self, depth: usize) -> &mut Self {
        self.depth = depth;
        self
    }

    /// Set the maximum depth
    pub fn set_max_depth(&mut self, max_depth: usize) -> &mut Self {
        self.max_depth = max_depth;
        self
    }

    /// Mark as visited
    pub fn mark_visited(&mut self) -> &mut Self {
        self.visited = true;
        self
    }

    /// Set parent target
    pub fn set_parent(&mut self, parent: ScanTarget) -> &mut Self {
        self.parent = Some(Box::new(parent));
        self
    }

    /// Get the parsed URL
    pub fn parsed_url(&self) -> Option<Url> {
        Url::parse(&self.url).ok()
    }

    /// Get query parameters from the URL
    pub fn query_params(&self) -> Vec<String> {
        self.parsed_url()
            .map(|url| url.query_pairs().map(|(k, _)| k.to_string()).collect())
            .unwrap_or_default()
    }

    /// Get all parameters (URL + body)
    pub fn all_params(&self) -> Vec<String> {
        let mut params = self.query_params();

        if let Some(body) = &self.body {
            let body_params: Vec<String> = body
                .split('&')
                .filter_map(|pair| {
                    let key = pair.split('=').next()?;
                    Some(urlencoding::decode(key).ok()?.to_string())
                })
                .collect();
            params.extend(body_params);
        }

        params
    }

    /// Check if this target can be scanned (not visited, within depth limit)
    pub fn can_scan(&self) -> bool {
        !self.visited && self.depth <= self.max_depth
    }

    /// Get the full path from root to this target
    pub fn path(&self) -> Vec<String> {
        let mut path = vec![self.url.clone()];
        if let Some(parent) = &self.parent {
            path.extend(parent.path());
        }
        path.reverse();
        path
    }
}

/// Target builder for creating scan targets
#[derive(Debug, Default)]
pub struct ScanTargetBuilder {
    url: Option<String>,
    method: Option<String>,
    body: Option<String>,
    content_type: Option<String>,
    headers: Option<HashMap<String, String>>,
    depth: Option<usize>,
    max_depth: Option<usize>,
    visited: Option<bool>,
    parent: Option<Box<ScanTarget>>,
}

impl ScanTargetBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn url(mut self, url: &str) -> Self {
        self.url = Some(url.to_string());
        self
    }

    pub fn method(mut self, method: &str) -> Self {
        self.method = Some(method.to_uppercase());
        self
    }

    pub fn body(mut self, body: &str) -> Self {
        self.body = Some(body.to_string());
        self
    }

    pub fn content_type(mut self, content_type: &str) -> Self {
        self.content_type = Some(content_type.to_string());
        self
    }

    pub fn headers(mut self, headers: HashMap<String, String>) -> Self {
        self.headers = Some(headers);
        self
    }

    pub fn depth(mut self, depth: usize) -> Self {
        self.depth = Some(depth);
        self
    }

    pub fn max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = Some(max_depth);
        self
    }

    pub fn visited(mut self, visited: bool) -> Self {
        self.visited = Some(visited);
        self
    }

    pub fn parent(mut self, parent: ScanTarget) -> Self {
        self.parent = Some(Box::new(parent));
        self
    }

    pub fn build(self) -> ScanTarget {
        ScanTarget {
            url: self.url.unwrap_or_default(),
            method: self.method.unwrap_or_else(|| "GET".to_string()),
            body: self.body,
            content_type: self.content_type,
            headers: self.headers,
            depth: self.depth.unwrap_or(0),
            max_depth: self.max_depth.unwrap_or(5),
            visited: self.visited.unwrap_or(false),
            parent: self.parent,
        }
    }
}

/// Extract parameters from a URL
pub fn extract_params_from_url(url: &str) -> Vec<String> {
    Url::parse(url)
        .ok()
        .map(|u| u.query_pairs().map(|(k, _)| k.to_string()).collect())
        .unwrap_or_default()
}

/// Extract parameters from a form body
pub fn extract_params_from_body(body: &str) -> Vec<String> {
    body.split('&')
        .filter_map(|pair| {
            let key = pair.split('=').next()?;
            Some(urlencoding::decode(key).ok()?.to_string())
        })
        .collect()
}

/// Extract parameters from both URL and body
pub fn extract_all_params(url: &str, body: Option<&str>) -> Vec<String> {
    let mut params = extract_params_from_url(url);
    if let Some(b) = body {
        params.extend(extract_params_from_body(b));
    }
    params
}

/// Replace a form parameter value in a URL-encoded body string
pub fn replace_form_param(body: &str, param: &str, new_value: &str) -> String {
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

/// Parse a form body and return key-value pairs
pub fn parse_form_body(body: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    for pair in body.split('&') {
        let mut parts = pair.splitn(2, '=');
        if let (Some(key), Some(value)) = (parts.next(), parts.next()) {
            let decoded_key = urlencoding::decode(key).unwrap_or_default();
            let decoded_value = urlencoding::decode(value).unwrap_or_default();
            params.insert(decoded_key.to_string(), decoded_value.to_string());
        } else if let Some(key) = parts.next() {
            let decoded_key = urlencoding::decode(key).unwrap_or_default();
            params.insert(decoded_key.to_string(), String::new());
        }
    }
    params
}

/// Build a query string from parameters
pub fn build_query_string(params: &[(&str, &str)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", urlencoding::encode(k), urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_target_new() {
        let target = ScanTarget::new("http://example.com");
        assert_eq!(target.url, "http://example.com");
        assert_eq!(target.method, "GET");
        assert!(target.body.is_none());
    }

    #[test]
    fn scan_target_with_method() {
        let target = ScanTarget::with_method("http://example.com", "POST");
        assert_eq!(target.url, "http://example.com");
        assert_eq!(target.method, "POST");
    }

    #[test]
    fn scan_target_with_body() {
        let target = ScanTarget::with_body("http://example.com", "POST", "param=value");
        assert_eq!(target.url, "http://example.com");
        assert_eq!(target.method, "POST");
        assert_eq!(target.body, Some("param=value".to_string()));
    }

    #[test]
    fn scan_target_builder() {
        let target = ScanTargetBuilder::new()
            .url("http://example.com")
            .method("POST")
            .body("param=value")
            .content_type("application/x-www-form-urlencoded")
            .depth(1)
            .max_depth(5)
            .build();

        assert_eq!(target.url, "http://example.com");
        assert_eq!(target.method, "POST");
        assert_eq!(target.body, Some("param=value".to_string()));
        assert_eq!(
            target.content_type,
            Some("application/x-www-form-urlencoded".to_string())
        );
        assert_eq!(target.depth, 1);
        assert_eq!(target.max_depth, 5);
    }

    #[test]
    fn scan_target_query_params() {
        let target = ScanTarget::new("http://example.com?param1=value1&param2=value2");
        let params = target.query_params();
        assert_eq!(params.len(), 2);
        assert!(params.contains(&"param1".to_string()));
        assert!(params.contains(&"param2".to_string()));
    }

    #[test]
    fn scan_target_all_params() {
        let target = ScanTarget::with_body(
            "http://example.com?url_param=value",
            "POST",
            "body_param=value",
        );
        let params = target.all_params();
        assert_eq!(params.len(), 2);
        assert!(params.contains(&"url_param".to_string()));
        assert!(params.contains(&"body_param".to_string()));
    }

    #[test]
    fn scan_target_can_scan() {
        let mut target = ScanTarget::new("http://example.com");
        assert!(target.can_scan());

        target.visited = true;
        assert!(!target.can_scan());
    }

    #[test]
    fn test_extract_params_from_url() {
        let params = extract_params_from_url("http://example.com?param1=value1&param2=value2");
        assert_eq!(params.len(), 2);
        assert!(params.contains(&"param1".to_string()));
        assert!(params.contains(&"param2".to_string()));
    }

    #[test]
    fn test_extract_params_from_body() {
        let params = extract_params_from_body("param1=value1&param2=value2");
        assert_eq!(params.len(), 2);
        assert!(params.contains(&"param1".to_string()));
        assert!(params.contains(&"param2".to_string()));
    }

    #[test]
    fn test_extract_all_params() {
        let params = extract_all_params(
            "http://example.com?url_param=value",
            Some("body_param=value"),
        );
        assert_eq!(params.len(), 2);
        assert!(params.contains(&"url_param".to_string()));
        assert!(params.contains(&"body_param".to_string()));
    }

    #[test]
    fn test_replace_form_param() {
        let body = "param1=value1&param2=value2";
        let new_body = replace_form_param(body, "param1", "new_value");
        assert_eq!(new_body, "param1=new_value&param2=value2");
    }

    #[test]
    fn test_parse_form_body() {
        let params = parse_form_body("param1=value1&param2=value2");
        assert_eq!(params.len(), 2);
        assert_eq!(params.get("param1"), Some(&"value1".to_string()));
        assert_eq!(params.get("param2"), Some(&"value2".to_string()));
    }

    #[test]
    fn test_build_query_string() {
        let query = build_query_string(&[("param1", "value1"), ("param2", "value2")]);
        assert_eq!(query, "param1=value1&param2=value2");
    }
}
