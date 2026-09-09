//! Utility functions for vulnerability checks.
//!
//! This module provides commonly used utility functions that are shared
//! across multiple vulnerability detectors.

use reqwest::Client;
use std::time::Instant;

/// Result type for utility operations
pub type UtilityResult<T> = std::result::Result<T, String>;

/// Get the baseline response body for a URL (used for comparison)
pub async fn get_baseline(url: &str, client: &Client) -> String {
    match client.get(url).send().await {
        Ok(resp) => resp.text().await.unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// Replace a parameter's value in a URL (or add it if missing)
pub fn replace_url_param(url: &str, param: &str, payload: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let base = format!("{}{}", parsed.origin().ascii_serialization(), parsed.path());
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| k.as_ref() != param)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let encoded_payload = urlencoding::encode(payload);
    let mut result = format!("{}?{}={}", base, param, encoded_payload);
    for (k, v) in &pairs {
        result.push_str(&format!("&{}={}", k, urlencoding::encode(v)));
    }
    Some(result)
}

/// Send a request with a parameter and return the response body
pub async fn send_with_param(
    url: &str,
    param: &str,
    payload: &str,
    client: &Client,
) -> Option<String> {
    let test_url = replace_url_param(url, param, payload)?;
    let resp = client.get(&test_url).send().await.ok()?;
    resp.text().await.ok()
}

/// Send a POST request with form data
pub async fn send_post_request(
    url: &str,
    form_data: &[(&str, &str)],
    client: &Client,
) -> Option<String> {
    let resp = client.post(url).form(form_data).send().await.ok()?;
    resp.text().await.ok()
}

/// Measure the time it takes to execute a request
pub async fn measure_request_time<F, T>(operation: F) -> (T, std::time::Duration)
where
    F: std::future::Future<Output = T>,
{
    let start = Instant::now();
    let result = operation.await;
    let elapsed = start.elapsed();
    (result, elapsed)
}

/// Check if a response indicates a successful request (2xx status)
pub fn is_success_status(status: u16) -> bool {
    (200..300).contains(&status)
}

/// Check if a response indicates a redirect (3xx status)
pub fn is_redirect_status(status: u16) -> bool {
    (300..400).contains(&status)
}

/// Check if a response indicates a client error (4xx status)
pub fn is_client_error_status(status: u16) -> bool {
    (400..500).contains(&status)
}

/// Check if a response indicates a server error (5xx status)
pub fn is_server_error_status(status: u16) -> bool {
    (500..600).contains(&status)
}

/// Extract the domain from a URL
pub fn extract_domain(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
}

/// Extract the path from a URL
pub fn extract_path(url: &str) -> Option<String> {
    url::Url::parse(url).ok().map(|u| u.path().to_string())
}

/// Extract the query string from a URL
pub fn extract_query(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.query().map(|q| q.to_string()))
}

/// Normalize a URL by removing fragments and query parameters
pub fn normalize_url(url: &str) -> Option<String> {
    url::Url::parse(url).ok().map(|mut u| {
        u.set_fragment(None);
        u.set_query(None);
        u.to_string()
    })
}

/// Check if two URLs have the same base (scheme + host)
pub fn same_base_url(url1: &str, url2: &str) -> bool {
    let u1 = url::Url::parse(url1).ok();
    let u2 = url::Url::parse(url2).ok();

    match (u1, u2) {
        (Some(u1), Some(u2)) => u1.scheme() == u2.scheme() && u1.host_str() == u2.host_str(),
        _ => false,
    }
}

/// Check if a URL is internal/private
pub fn is_internal_url(url: &str) -> bool {
    let host = extract_domain(url);
    host.is_some_and(|h| super::payloads::ssrf::is_internal_ip(&h))
}

/// Check if a URL is external
pub fn is_external_url(url: &str, base_url: &str) -> bool {
    let url_host = extract_domain(url);
    let base_host = extract_domain(base_url);

    match (url_host, base_host) {
        (Some(u), Some(b)) => u != b,
        _ => false,
    }
}

/// Generate a random string of a given length
pub fn random_string(length: usize) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..length)
        .map(|_| {
            let c: u8 = rng.gen_range(97..123); // a-z
            c as char
        })
        .collect()
}

/// Generate a random alphanumeric string
pub fn random_alphanumeric(length: usize) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..length)
        .map(|_| {
            let c: u8 = rng.gen_range(b'a'..b'z' + 1);
            if c < b':' {
                (c + b'0' - b'a') as char
            } else {
                c as char
            }
        })
        .collect()
}

/// Delay execution for a specified duration
pub async fn delay(duration: std::time::Duration) {
    tokio::time::sleep(duration).await;
}

/// Retry an operation with exponential backoff
pub async fn retry_with_backoff<F, T, E>(
    operation: F,
    max_retries: usize,
    initial_delay: std::time::Duration,
) -> Result<T, E>
where
    F: Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, E>> + Send>>,
    E: std::fmt::Debug,
{
    let mut retries = 0;
    let mut delay = initial_delay;

    loop {
        match operation().await {
            Ok(result) => return Ok(result),
            Err(e) => {
                if retries >= max_retries {
                    return Err(e);
                }
                retries += 1;
                delay *= 2; // Exponential backoff
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Check if a string contains any of the given patterns
pub fn contains_any(text: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| text.contains(p))
}

/// Check if a string contains all of the given patterns
pub fn contains_all(text: &str, patterns: &[&str]) -> bool {
    patterns.iter().all(|p| text.contains(p))
}

/// Count the number of occurrences of a pattern in a string
pub fn count_occurrences(text: &str, pattern: &str) -> usize {
    text.matches(pattern).count()
}

/// Replace all occurrences of a pattern in a string
pub fn replace_all(text: &str, from: &str, to: &str) -> String {
    text.replace(from, to)
}

/// Truncate a string to a maximum length
pub fn truncate(text: &str, max_len: usize) -> String {
    if text.len() <= max_len {
        text.to_string()
    } else {
        format!("{}...", &text[..max_len.saturating_sub(3)])
    }
}

/// Split a string into chunks of a given size
pub fn split_into_chunks(text: &str, chunk_size: usize) -> Vec<String> {
    text.chars()
        .collect::<Vec<_>>()
        .chunks(chunk_size)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_delay() {
        let start = Instant::now();
        delay(std::time::Duration::from_millis(10)).await;
        let elapsed = start.elapsed();
        assert!(elapsed >= std::time::Duration::from_millis(10));
    }

    #[test]
    fn is_success_status_true() {
        assert!(is_success_status(200));
        assert!(is_success_status(201));
        assert!(is_success_status(299));
    }

    #[test]
    fn is_success_status_false() {
        assert!(!is_success_status(199));
        assert!(!is_success_status(300));
        assert!(!is_success_status(400));
        assert!(!is_success_status(500));
    }

    #[test]
    fn is_redirect_status_true() {
        assert!(is_redirect_status(301));
        assert!(is_redirect_status(302));
        assert!(is_redirect_status(307));
        assert!(is_redirect_status(308));
    }

    #[test]
    fn is_client_error_status_true() {
        assert!(is_client_error_status(400));
        assert!(is_client_error_status(404));
        assert!(is_client_error_status(403));
    }

    #[test]
    fn is_server_error_status_true() {
        assert!(is_server_error_status(500));
        assert!(is_server_error_status(502));
        assert!(is_server_error_status(503));
    }

    #[test]
    fn test_extract_domain() {
        assert_eq!(
            extract_domain("http://example.com/path"),
            Some("example.com".to_string())
        );
        assert_eq!(
            extract_domain("https://sub.example.com:8080/path"),
            Some("sub.example.com".to_string())
        );
    }

    #[test]
    fn test_extract_path() {
        assert_eq!(
            extract_path("http://example.com/path/to/resource"),
            Some("/path/to/resource".to_string())
        );
    }

    #[test]
    fn test_extract_query() {
        assert_eq!(
            extract_query("http://example.com?param=value"),
            Some("param=value".to_string())
        );
    }

    #[test]
    fn test_normalize_url() {
        assert_eq!(
            normalize_url("http://example.com/path?param=value#fragment"),
            Some("http://example.com/path".to_string())
        );
    }

    #[test]
    fn test_same_base_url() {
        assert!(same_base_url(
            "http://example.com/path1",
            "http://example.com/path2"
        ));
        assert!(!same_base_url(
            "http://example.com/path",
            "http://other.com/path"
        ));
    }

    #[test]
    fn test_is_internal_url() {
        assert!(is_internal_url("http://localhost/path"));
        assert!(is_internal_url("http://127.0.0.1/path"));
        assert!(!is_internal_url("http://example.com/path"));
    }

    #[test]
    fn test_is_external_url() {
        assert!(is_external_url(
            "http://other.com/path",
            "http://example.com/path"
        ));
        assert!(!is_external_url(
            "http://example.com/path",
            "http://example.com/other"
        ));
    }

    #[test]
    fn test_contains_any_true() {
        let text = "Hello world";
        assert!(contains_any(text, &["Hello", "world"]));
        assert!(contains_any(text, &["Hello"]));
        assert!(contains_any(text, &["world"]));
    }

    #[test]
    fn test_contains_any_false() {
        let text = "Hello world";
        assert!(!contains_any(text, &["Goodbye", "foo"]));
    }

    #[test]
    fn test_contains_all_true() {
        let text = "Hello world";
        assert!(contains_all(text, &["Hello", "world"]));
    }

    #[test]
    fn test_contains_all_false() {
        let text = "Hello world";
        assert!(!contains_all(text, &["Hello", "foo"]));
    }

    #[test]
    fn test_count_occurrences() {
        let text = "Hello Hello world";
        assert_eq!(count_occurrences(text, "Hello"), 2);
        assert_eq!(count_occurrences(text, "world"), 1);
        assert_eq!(count_occurrences(text, "foo"), 0);
    }

    #[test]
    fn test_replace_all() {
        let text = "Hello world";
        assert_eq!(replace_all(text, "world", "Rust"), "Hello Rust");
        assert_eq!(replace_all(text, "Hello", "Goodbye"), "Goodbye world");
    }

    #[test]
    fn test_truncate_short() {
        let text = "Hello";
        assert_eq!(truncate(text, 10), "Hello");
    }

    #[test]
    fn test_truncate_long() {
        let text = "Hello world";
        assert_eq!(truncate(text, 5), "He...");
    }

    #[test]
    fn test_split_into_chunks() {
        let text = "Hello world";
        let chunks = split_into_chunks(text, 3);
        assert_eq!(chunks.len(), 4);
        assert_eq!(chunks[0], "Hel");
        assert_eq!(chunks[1], "lo ");
        assert_eq!(chunks[2], "wor");
        assert_eq!(chunks[3], "ld");
    }
}
