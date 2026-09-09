//! JavaScript-aware endpoint discovery for SPAs.
//!
//! This module extracts API endpoints from client-side JavaScript without
//! requiring a headless browser. It uses static analysis patterns to find:
//!
//! - `fetch("/api/...")`, `fetch('/api/...')`, `fetch(\`/api/...\`)`
//! - `axios.get/post/put/delete(...)`
//! - `$.ajax({url: "/api/..."})`
//! - `XMLHttpRequest` open calls
//! - String literals matching `/api/...`, `/v1/...`, etc.
//! - Vue/React/Angular route definitions
//! - GraphQL endpoint discovery
//!
//! The crawler fetches HTML pages, extracts `<script src="...">` tags, downloads
//! referenced JS bundles, then applies the regex patterns to discover endpoints.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use reqwest::Client;
use serde_json::Value;
use tracing::{debug, info};
use url::Url;

use super::crawler::ScanTarget;

/// Regex pattern: matches fetch("..."), fetch('...'), fetch(`...`)
static FETCH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)fetch\s*\(\s*['"`]([^'"`]+)['"`]"#).unwrap()
});

/// Regex pattern: matches axios.get/post/put/delete/patch("...")
static AXIOS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)axios\s*\.\s*(?:get|post|put|delete|patch|head|options)\s*\(\s*['"`]([^'"`]+)['"`]"#).unwrap()
});

/// Regex pattern: matches $.ajax({url: "..."}) or jQuery ajax
static JQUERY_AJAX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)url\s*:\s*['"`]([^'"`]+)['"`]"#).unwrap()
});

/// Regex pattern: matches XMLHttpRequest.open("METHOD", "URL")
static XHR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\.open\s*\(\s*['"`]([A-Z]+)['"`]\s*,\s*['"`]([^'"`]+)['"`]"#).unwrap()
});

/// Regex pattern: matches route definitions like path: "/api/users" (Vue/React Router)
static ROUTE_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:path|route|endpoint)\s*[:=]\s*['"`]([/][^'"`]+)['"`]"#).unwrap()
});

/// Regex pattern: matches any URL-like string starting with /
static URL_LITERAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"['"`]([/][a-zA-Z][a-zA-Z0-9_\-/{}:.]*)['"`]"#).unwrap()
});

/// Regex pattern: matches GraphQL endpoint hints
static GRAPHQL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)['"`]([/][^'"`]*graphql[^'"`]*)['"`]"#).unwrap()
});

/// HTTP methods used in extracted endpoints
const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "PATCH"];

/// Discover API endpoints by statically analyzing client-side JavaScript.
///
/// This is a lightweight alternative to a headless browser: it parses the HTML
/// for `<script src="...">` tags, downloads the referenced JS bundles, and
/// applies regex patterns to extract API endpoint paths.
pub async fn discover_endpoints_from_js(
    base_url: &str,
    client: &Client,
    base_host: &str,
) -> Vec<ScanTarget> {
    let mut targets = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // 1. Fetch the base HTML page
    let html = match client.get(base_url).send().await {
        Ok(resp) => match resp.text().await {
            Ok(t) => t,
            Err(e) => {
                debug!("Failed to read HTML from {}: {}", base_url, e);
                return targets;
            }
        },
        Err(e) => {
            debug!("Failed to fetch {}: {}", base_url, e);
            return targets;
        }
    };

    debug!("Analyzing HTML from {} ({} bytes)", base_url, html.len());

    // 2. Extract <script src="..."> tags
    let script_re = Regex::new(r#"(?i)<script[^>]+src\s*=\s*['"`]([^'"`]+)['"`]"#).unwrap();
    let script_srcs: Vec<String> = script_re
        .captures_iter(&html)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
        .collect();

    info!("Found {} <script> tags in HTML", script_srcs.len());

    // 3. Apply regex patterns to the HTML itself (inline scripts)
    extract_endpoints_from_text(&html, base_url, base_host, &mut targets, &mut seen);

    // 4. Download and analyze each external script (limit to 20 to avoid runaway)
    for src in script_srcs.iter().take(20) {
        let script_url = match resolve_url(base_url, src) {
            Some(u) => u,
            None => continue,
        };

        if let Ok(resp) = client.get(&script_url).send().await {
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    debug!("Analyzing JS bundle: {} ({} bytes)", script_url, text.len());
                    extract_endpoints_from_text(&text, &script_url, base_host, &mut targets, &mut seen);
                }
            }
        }
    }

    // 5. Try common JS bundle paths that SPAs load (Webpack, Vite, etc.)
    let common_bundles = [
        "/main.js", "/app.js", "/bundle.js", "/index.js",
        "/static/js/main.js", "/static/js/bundle.js", "/static/js/app.js",
        "/assets/main.js", "/assets/bundle.js", "/assets/index.js",
        "/_next/static/chunks/main.js", "/_nuxt/app.js",
        "/js/app.js", "/js/main.js", "/js/bundle.js",
    ];

    for bundle in &common_bundles {
        if let Ok(mut u) = Url::parse(base_url) {
            u.set_path(bundle);
            let bundle_url = u.as_str();
            if let Ok(resp) = client.get(bundle_url).send().await {
                if resp.status().is_success() {
                    if let Ok(text) = resp.text().await {
                        if text.len() > 1000 {
                            debug!("Analyzing common JS bundle: {}", bundle_url);
                            extract_endpoints_from_text(&text, bundle_url, base_host, &mut targets, &mut seen);
                        }
                    }
                }
            }
        }
    }

    info!("JS discovery found {} unique endpoints", targets.len());
    targets
}

/// Extract endpoints from a chunk of JavaScript/HTML text using regex patterns.
fn extract_endpoints_from_text(
    text: &str,
    source_url: &str,
    base_host: &str,
    targets: &mut Vec<ScanTarget>,
    seen: &mut HashSet<String>,
) {
    // 1. fetch("...")
    for cap in FETCH_RE.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            add_endpoint(m.as_str(), "GET", source_url, base_host, targets, seen);
        }
    }

    // 2. axios.method("...")
    for cap in AXIOS_RE.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            add_endpoint(m.as_str(), "GET", source_url, base_host, targets, seen);
        }
    }

    // 3. jQuery ajax url
    for cap in JQUERY_AJAX_RE.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            add_endpoint(m.as_str(), "GET", source_url, base_host, targets, seen);
        }
    }

    // 4. XMLHttpRequest.open("METHOD", "URL")
    for cap in XHR_RE.captures_iter(text) {
        if let (Some(method_m), Some(url_m)) = (cap.get(1), cap.get(2)) {
            let method = method_m.as_str().to_uppercase();
            if HTTP_METHODS.contains(&method.as_str()) {
                add_endpoint(url_m.as_str(), &method, source_url, base_host, targets, seen);
            }
        }
    }

    // 5. Router path definitions
    for cap in ROUTE_PATH_RE.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            add_endpoint(m.as_str(), "GET", source_url, base_host, targets, seen);
        }
    }

    // 6. GraphQL endpoints (separate handling)
    for cap in GRAPHQL_RE.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            add_endpoint(m.as_str(), "POST", source_url, base_host, targets, seen);
        }
    }

    // 7. Generic URL literals - only look for ones that look like API paths
    for cap in URL_LITERAL_RE.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let path = m.as_str();
            if looks_like_api_path(path) {
                add_endpoint(path, "GET", source_url, base_host, targets, seen);
            }
        }
    }
}

/// Filter URL literals to only those that look like API endpoints.
fn looks_like_api_path(path: &str) -> bool {
    if path.len() < 4 || path.len() > 200 {
        return false;
    }
    if !path.starts_with('/') {
        return false;
    }
    // Skip static asset paths
    let skip_prefixes = [
        "/static/", "/assets/", "/css/", "/js/", "/img/", "/images/", "/fonts/",
        "/favicon", "/robots.txt", "/sitemap", "/.well-known/", "/node_modules/",
    ];
    for prefix in &skip_prefixes {
        if path.starts_with(prefix) {
            return false;
        }
    }
    // Must contain at least one slash beyond the leading one OR look like a known endpoint
    let path_lower = path.to_lowercase();
    let api_keywords = [
        "/api/", "/v1/", "/v2/", "/v3/", "/rest/", "/graphql",
        "/users", "/login", "/logout", "/register", "/auth",
        "/admin", "/search", "/query", "/data", "/items",
        "/products", "/orders", "/posts", "/comments",
        "/profile", "/account", "/session", "/token", "/jwt",
        "/upload", "/download", "/file", "/files",
        "/endpoint", "/endpoints", "/swagger", "/openapi",
    ];
    api_keywords.iter().any(|k| path_lower.contains(k))
}

/// Resolve a relative URL against a base.
fn resolve_url(base: &str, relative: &str) -> Option<String> {
    if relative.starts_with("http://") || relative.starts_with("https://") {
        return Some(relative.to_string());
    }
    if relative.starts_with("//") {
        if let Ok(b) = Url::parse(base) {
            return Some(format!("{}:{}", b.scheme(), relative));
        }
    }
    if let Ok(mut u) = Url::parse(base) {
        if relative.starts_with('/') {
            u.set_path(relative);
        } else {
            let base_path = u.path().trim_end_matches('/').to_string();
            u.set_path(&format!("{}/{}", base_path, relative));
        }
        Some(u.as_str().to_string())
    } else {
        None
    }
}

/// Add an endpoint to the targets list, deduplicating by URL+method.
fn add_endpoint(
    path: &str,
    method: &str,
    source_url: &str,
    _base_host: &str,
    targets: &mut Vec<ScanTarget>,
    seen: &mut HashSet<String>,
) {
    // Normalize: skip template literals like ${var}
    if path.contains("${") {
        return;
    }
    // Skip external URLs
    if path.starts_with("http://") || path.starts_with("https://") {
        return;
    }
    // Skip relative paths without leading slash
    if !path.starts_with('/') {
        return;
    }
    // Skip empty or very short
    if path.len() < 2 {
        return;
    }

    let key = format!("{}:{}", method, path);
    if !seen.insert(key.clone()) {
        return;
    }

    // Build absolute URL using source_url as base
    let absolute = if let Some(resolved) = resolve_url(source_url, path) {
        resolved
    } else {
        return;
    };

    // Don't add if the host doesn't match (cross-origin endpoints)
    if let (Ok(absolute_u), Ok(source_u)) = (Url::parse(&absolute), Url::parse(source_url)) {
        if absolute_u.host_str() != source_u.host_str() {
            return;
        }
    }

    // Build a basic ScanTarget (default values for content_type, body, etc.)
    let is_post = matches!(method, "POST" | "PUT" | "PATCH");
    let target = ScanTarget {
        url: absolute,
        method: method.to_string(),
        params: Vec::new(),
        source: "js_bundle".to_string(),
        content_type: if is_post { Some("application/json".to_string()) } else { None },
        body: if is_post { Some("{}".to_string()) } else { None },
    };
    targets.push(target);
}

/// Try common JSON API discovery paths.
pub async fn discover_json_api_paths(
    base_url: &str,
    client: &Client,
    _base_host: &str,
) -> Vec<ScanTarget> {
    let mut targets = Vec::new();

    // Common paths that SPAs use to expose their API index
    let api_index_paths = [
        "/api", "/api/", "/api/index", "/api/v1", "/api/v1/", "/api/v2", "/api/v2/",
        "/api-docs", "/swagger.json", "/openapi.json", "/swagger/v1/swagger.json",
        "/api/swagger.json", "/api/openapi.json", "/api/schema", "/api/schema.json",
        "/schema", "/schema.json", "/api/help", "/api/info",
        "/allEndPointJson", "/endpoints", "/endpoints.json", "/api/endpoints",
    ];

    for path in &api_index_paths {
        if let Ok(mut u) = Url::parse(base_url) {
            u.set_path(path);
            let url = u.as_str();
            if let Ok(resp) = client.get(url).send().await {
                if resp.status().is_success() {
                    if let Ok(text) = resp.text().await {
                        // Try to parse as JSON
                        if let Ok(value) = serde_json::from_str::<Value>(&text) {
                            debug!("Discovered JSON API index at {}", url);
                            extract_from_json_api_index(&value, url, &mut targets);
                        }
                    }
                }
            }
        }
    }

    targets
}

/// Extract endpoints from a JSON API index response.
fn extract_from_json_api_index(
    value: &Value,
    source_url: &str,
    targets: &mut Vec<ScanTarget>,
) {
    // Handle OpenAPI/Swagger spec
    if let Some(paths) = value.get("paths").and_then(|p| p.as_object()) {
        for (path, methods) in paths {
            for method in &["get", "post", "put", "delete", "patch"] {
                if methods.get(*method).is_some() {
                    let url = if let Ok(u) = Url::parse(source_url) {
                        // Replace the path component
                        let base = u.origin().ascii_serialization();
                        format!("{}{}", base, path)
                    } else {
                        continue;
                    };
                    targets.push(ScanTarget {
                        url,
                        method: method.to_uppercase(),
                        params: Vec::new(),
                        source: "api_index".to_string(),
                        content_type: Some("application/json".to_string()),
                        body: Some("{}".to_string()),
                    });
                }
            }
        }
        return;
    }

    // Handle array of endpoint objects
    if let Some(arr) = value.as_array() {
        for item in arr {
            if let Some(obj) = item.as_object() {
                let name = obj.get("Name").or_else(|| obj.get("name")).and_then(|n| n.as_str());
                let method = obj.get("HttpMethod")
                    .or_else(|| obj.get("method"))
                    .or_else(|| obj.get("httpMethod"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("GET");
                let location = obj.get("Location")
                    .or_else(|| obj.get("location"))
                    .or_else(|| obj.get("path"))
                    .or_else(|| obj.get("url"))
                    .and_then(|l| l.as_str());

                if let Some(loc) = location {
                    let url = if loc.starts_with("http") {
                        loc.to_string()
                    } else if let Ok(u) = Url::parse(source_url) {
                        let base = u.origin().ascii_serialization();
                        format!("{}{}", base, loc)
                    } else {
                        continue;
                    };
                    targets.push(ScanTarget {
                        url,
                        method: method.to_uppercase(),
                        params: Vec::new(),
                        source: "api_index".to_string(),
                        content_type: Some("application/json".to_string()),
                        body: Some("{}".to_string()),
                    });
                    debug!("Added endpoint from JSON API index: {} {}", method, name.unwrap_or(loc));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fetch_regex() {
        let text = r#"fetch("/api/users").then(r => r.json())"#;
        let caps: Vec<_> = FETCH_RE.captures_iter(text).collect();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].get(1).unwrap().as_str(), "/api/users");
    }

    #[test]
    fn test_axios_regex() {
        let text = r#"axios.post('/api/login', {user: 'x'})"#;
        let caps: Vec<_> = AXIOS_RE.captures_iter(text).collect();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].get(1).unwrap().as_str(), "/api/login");
    }

    #[test]
    fn test_xhr_regex() {
        let text = r#"xhr.open("POST", "/api/submit")"#;
        let caps: Vec<_> = XHR_RE.captures_iter(text).collect();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].get(1).unwrap().as_str(), "POST");
        assert_eq!(caps[0].get(2).unwrap().as_str(), "/api/submit");
    }

    #[test]
    fn test_route_regex() {
        let text = r#"{path: "/users/:id", component: Users}"#;
        let caps: Vec<_> = ROUTE_PATH_RE.captures_iter(text).collect();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].get(1).unwrap().as_str(), "/users/:id");
    }

    #[test]
    fn test_looks_like_api_path() {
        assert!(looks_like_api_path("/api/users"));
        assert!(looks_like_api_path("/v1/login"));
        assert!(looks_like_api_path("/graphql"));
        assert!(!looks_like_api_path("/static/css/main.css"));
        assert!(!looks_like_api_path("/favicon.ico"));
    }

    #[test]
    fn test_resolve_url() {
        assert_eq!(
            resolve_url("http://example.com/api/", "/users"),
            Some("http://example.com/users".to_string())
        );
        assert_eq!(
            resolve_url("http://example.com", "http://other.com/x"),
            Some("http://other.com/x".to_string())
        );
    }
}
