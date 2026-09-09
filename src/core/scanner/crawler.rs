use std::collections::HashSet;

use reqwest::Client;
use serde_json::Value;
use tracing::info;
use url::Url;

/// Represents an input field discovered inside an HTML form.
#[derive(Debug, Clone)]
pub struct FormField {
    pub name: String,
    pub field_type: String,
    pub value: String,
}

/// Represents a form target that the scanner should test.
#[derive(Debug, Clone)]
pub struct FormTarget {
    pub action_url: String,
    pub method: String,
    pub fields: Vec<FormField>,
}

/// A discovered URL to test (either a link or a form).
#[derive(Debug, Clone)]
pub struct ScanTarget {
    pub url: String,
    pub method: String,
    pub body: Option<String>,
    pub content_type: Option<String>,
    pub source: String,
    pub params: Vec<String>,
}

/// Crawl a page and extract links and forms.
pub async fn crawl_page(
    url: &str,
    client: &Client,
    base_host: &str,
) -> (Vec<String>, Vec<FormTarget>) {
    let body = match client.get(url).send().await {
        Ok(resp) => resp.text().await.unwrap_or_default(),
        Err(_) => return (Vec::new(), Vec::new()),
    };

    // Only parse HTML if the response looks like HTML
    // Otherwise skip link/form extraction for JSON, XML, etc.
    let links = if looks_like_html(&body) {
        extract_links(&body, url, base_host)
    } else {
        Vec::new()
    };

    let forms = if looks_like_html(&body) {
        extract_forms(&body, url, base_host)
    } else {
        Vec::new()
    };

    (links, forms)
}

/// Check if the response body looks like HTML (not JSON, XML, or other content).
fn looks_like_html(body: &str) -> bool {
    let trimmed = body.trim_start();
    // HTML typically starts with <!DOCTYPE, <html, <head, <body, <div, etc.
    // JSON starts with { or [
    // XML starts with < but not <!DOCTYPE or <html
    if trimmed.is_empty() {
        return false;
    }
    let starts_with_angle = trimmed.starts_with('<');
    if !starts_with_angle {
        return false; // JSON, plain text, etc.
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("<!doctype") || lower.starts_with("<html") || lower.starts_with("<head")
        || lower.starts_with("<body") || lower.starts_with("<div") || lower.starts_with("<form")
}

/// Extract <a href> links from HTML body, resolving relative URLs.
pub fn extract_links(body: &str, base_url: &str, base_host: &str) -> Vec<String> {
    let document = scraper::Html::parse_document(body);
    let selector = scraper::Selector::parse("a[href]").unwrap();

    let base = match Url::parse(base_url) {
        Ok(u) => u,
        Err(_) => return Vec::new(),
    };

    let mut links = Vec::new();
    let mut seen = HashSet::new();

    for element in document.select(&selector) {
        if let Some(href) = element.value().attr("href") {
            let href = href.trim();
            if href.is_empty()
                || href.starts_with('#')
                || href.starts_with("javascript:")
                || href.starts_with("mailto:")
            {
                continue;
            }

            let resolved = if let Ok(abs) = base.join(href) {
                // Only follow same-host links
                if abs.host_str() == Some(base_host) {
                    // Strip fragment, keep path
                    let mut clean = abs;
                    clean.set_fragment(None);
                    clean.to_string()
                } else {
                    continue;
                }
            } else {
                continue;
            };

            if seen.insert(resolved.clone()) {
                links.push(resolved);
            }
        }
    }

    links
}

/// Extract <form> tags from HTML body, returning FormTarget structs.
pub fn extract_forms(body: &str, base_url: &str, _base_host: &str) -> Vec<FormTarget> {
    let document = scraper::Html::parse_document(body);
    let form_selector = scraper::Selector::parse("form").unwrap();
    let input_selector = scraper::Selector::parse("input, textarea, select").unwrap();

    let base = match Url::parse(base_url) {
        Ok(u) => u,
        Err(_) => return Vec::new(),
    };

    let mut forms = Vec::new();

    for form_el in document.select(&form_selector) {
        let action = form_el.value().attr("action").unwrap_or(".");
        let method = form_el
            .value()
            .attr("method")
            .unwrap_or("GET")
            .to_uppercase();

        let action_url = if let Ok(abs) = base.join(action) {
            abs.to_string()
        } else {
            continue;
        };

        let mut fields = Vec::new();

        for input_el in form_el.select(&input_selector) {
            let name = match input_el.value().attr("name") {
                Some(n) => n.to_string(),
                None => continue,
            };

            let field_type = input_el.value().attr("type").unwrap_or("text").to_string();

            let value = input_el.value().attr("value").unwrap_or("").to_string();

            // Skip submit buttons and image inputs (they don't carry data)
            if field_type == "submit" || field_type == "image" || field_type == "button" {
                continue;
            }

            fields.push(FormField {
                name,
                field_type,
                value,
            });
        }

        if !fields.is_empty() {
            forms.push(FormTarget {
                action_url,
                method,
                fields,
            });
        }
    }

    forms
}

/// Try to discover API endpoints from OpenAPI/Swagger specs and common API paths.
pub async fn discover_api_endpoints(base_url: &str, client: &Client, base_host: &str) -> Vec<ScanTarget> {
    let mut targets = Vec::new();

    // Try common OpenAPI/Swagger spec locations
    let spec_paths = [
        "/swagger.json",
        "/swagger/v1/swagger.json",
        "/openapi.json",
        "/api-docs",
        "/api/swagger.json",
        "/api/openapi.json",
        "/docs/openapi.json",
        "/v1/openapi.json",
        "/v2/openapi.json",
    ];

    for path in &spec_paths {
        if let Ok(mut base) = Url::parse(base_url) {
            base.set_path(path);
            let spec_url = base.as_str();
            if let Ok(resp) = client.get(spec_url).send().await {
                let status = resp.status();
                if status.is_success() {
                    if let Ok(text) = resp.text().await {
                        if let Ok(spec) = serde_json::from_str::<Value>(&text) {
                            let path_count = spec.get("paths").and_then(|p| p.as_object()).map(|p| p.len()).unwrap_or(0);
                            info!("Found OpenAPI spec at {}, parsing {} paths", spec_url, path_count);
                            let api_targets = parse_openapi_spec(&spec, base_url, base_host);
                            let count = api_targets.len();
                            info!("parse_openapi_spec returned {} targets", count);
                            targets.extend(api_targets);
                            if count > 0 {
                                break; // Found a spec with targets, stop searching
                            }
                        } else {
                            info!("Response at {} was not valid JSON", spec_url);
                        }
                    }
                } else {
                    info!("Spec URL {} returned status {}", spec_url, status);
                }
            } else {
                info!("Failed to fetch spec URL {}", spec_url);
            }
        }
    }

    // Also discover endpoints from JSON responses
    let json_targets = discover_endpoints_from_json(base_url, client, base_host).await;
    targets.extend(json_targets);

    // NEW: Discover endpoints from JavaScript bundles (SPA support)
    let js_targets = crate::core::scanner::js_crawler::discover_endpoints_from_js(
        base_url, client, base_host,
    ).await;
    info!("JS discovery returned {} targets", js_targets.len());
    targets.extend(js_targets);

    // NEW: Try JSON API index paths
    let api_index_targets = crate::core::scanner::js_crawler::discover_json_api_paths(
        base_url, client, base_host,
    ).await;
    info!("API index discovery returned {} targets", api_index_targets.len());
    targets.extend(api_index_targets);

    info!("API discovery found {} targets", targets.len());
    targets
}

/// Parse an OpenAPI/Swagger spec and extract endpoints as ScanTargets.
fn parse_openapi_spec(spec: &Value, base_url: &str, _base_host: &str) -> Vec<ScanTarget> {
    let mut targets = Vec::new();

    // Get base path from spec
    // OpenAPI 2.0 uses "basePath", OpenAPI 3.x uses "servers"
    let base_path = spec
        .get("basePath")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    // For OpenAPI 3.x, try to get server URL from servers array
    let server_url = spec
        .get("servers")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|srv| srv.as_str().or_else(|| srv.get("url").and_then(|u| u.as_str())))
        .map(|s| s.trim_end_matches('/'))
        .unwrap_or(base_url);

    info!("parse_openapi_spec: base_path='{}', server_url='{}', base_url='{}'", base_path, server_url, base_url);

    // Get paths object
    if let Some(paths) = spec.get("paths").and_then(|v| v.as_object()) {
        for (path, methods) in paths {
            let full_path = format!("{}{}", base_path, path);
            info!("parse_openapi_spec: processing path '{}', full_path='{}'", path, full_path);

            // Check each HTTP method
            for method in &["get", "post", "put", "delete", "patch"] {
                if methods.get(*method).is_some() {
                    let url = if server_url != base_url && !server_url.is_empty() && !server_url.starts_with("http") {
                        format!("{}{}", base_url.trim_end_matches('/'), server_url)
                    } else if server_url.starts_with("http") {
                        format!("{}{}", server_url, path)
                    } else {
                        format!("{}{}", base_url.trim_end_matches('/'), full_path)
                    };
                    info!("parse_openapi_spec:   method={}, url='{}'", method, url);

                    let body = if ["post", "put", "patch"].contains(method) {
                        // Extract parameters from spec to build a sample body
                        let body = extract_sample_body_from_spec(methods.get(*method).unwrap());
                        Some(body)
                    } else {
                        None
                    };

                    let content_type = if body.is_some() {
                        Some("application/json".to_string())
                    } else {
                        None
                    };

                    targets.push(ScanTarget {
                        url,
                        method: method.to_uppercase(),
                        body,
                        content_type,
                        source: "openapi".to_string(),
                        params: Vec::new(),
                    });
                }
            }
        }
    }

    targets
}

/// Extract a sample JSON body from OpenAPI spec parameters.
/// Handles both OpenAPI 2.0 (parameters array) and OpenAPI 3.x (requestBody).
fn extract_sample_body_from_spec(endpoint: &Value) -> String {
    let mut body = serde_json::Map::new();

    // OpenAPI 2.0: "parameters" array with name/type
    if let Some(params) = endpoint.get("parameters").and_then(|v| v.as_array()) {
        for param in params {
            if let Some(name) = param.get("name").and_then(|v| v.as_str()) {
                // Skip body params (they're handled by requestBody)
                if param.get("in").and_then(|v| v.as_str()) == Some("body") {
                    continue;
                }
                let default_value = match param.get("type").and_then(|v| v.as_str()) {
                    Some("integer") | Some("number") => serde_json::json!(1),
                    Some("boolean") => serde_json::json!(true),
                    Some("array") => serde_json::json!([]),
                    Some("object") => serde_json::json!({}),
                    _ => serde_json::json!("test"),
                };
                body.insert(name.to_string(), default_value);
            }
        }
    }

    // OpenAPI 3.x: "requestBody" -> "content" -> "application/json" -> "schema" -> "properties"
    if body.is_empty() {
        if let Some(schema) = endpoint
            .get("requestBody")
            .and_then(|rb| rb.get("content"))
            .and_then(|c| c.get("application/json"))
            .and_then(|ct| ct.get("schema"))
        {
            extract_properties_from_schema(schema, &mut body);
        }
    }

    // If still empty, try schema within parameters (body param)
    if body.is_empty() {
        if let Some(params) = endpoint.get("parameters").and_then(|v| v.as_array()) {
            for param in params {
                if param.get("in").and_then(|v| v.as_str()) == Some("body") {
                    if let Some(schema) = param.get("schema") {
                        extract_properties_from_schema(schema, &mut body);
                    } else if let Some(_schema_ref) = param.get("$ref") {
                        // Handle schema.$ref - simplified, just add generic test param
                        body.insert("data".to_string(), serde_json::json!("test"));
                    }
                }
            }
        }
    }

    serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_string())
}

/// Recursively extract properties from an OpenAPI schema.
fn extract_properties_from_schema(schema: &Value, body: &mut serde_json::Map<String, serde_json::Value>) {
    // Direct properties
    if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
        for (name, prop_schema) in props {
            let value = match prop_schema.get("type").and_then(|v| v.as_str()) {
                Some("integer") | Some("number") => serde_json::json!(1),
                Some("boolean") => serde_json::json!(true),
                Some("array") => serde_json::json!([]),
                Some("object") => {
                    let mut nested = serde_json::Map::new();
                    extract_properties_from_schema(prop_schema, &mut nested);
                    serde_json::Value::Object(nested)
                }
                Some(t) if t.starts_with("string") || t.starts_with("email") || t.starts_with("password") || t.starts_with("name") => {
                    serde_json::json!("test")
                }
                _ => serde_json::json!("test"),
            };
            body.insert(name.clone(), value);
        }
    }

    // Schema with example/default
    if body.is_empty() {
        if let Some(example) = schema.get("example").or_else(|| schema.get("default")) {
            if let Some(obj) = example.as_object() {
                for (name, value) in obj {
                    body.insert(name.clone(), value.clone());
                }
            }
        }
    }

    // AllOf/OneOf/AnyOf - recurse into each
    for key in &["allOf", "oneOf", "anyOf"] {
        if let Some(arr) = schema.get(*key).and_then(|v| v.as_array()) {
            for sub_schema in arr {
                extract_properties_from_schema(sub_schema, body);
            }
        }
    }
}

/// Discover endpoints by analyzing JSON responses for URLs/paths.
async fn discover_endpoints_from_json(
    base_url: &str,
    client: &Client,
    base_host: &str,
) -> Vec<ScanTarget> {
    let mut targets = Vec::new();

    // Common API path patterns to probe
    let api_paths = [
        "/api",
        "/api/v1",
        "/api/v2",
        "/api/users",
        "/api/user",
        "/api/login",
        "/api/auth",
        "/api/search",
        "/api/products",
        "/api/items",
        "/api/data",
        "/graphql",
        "/v1/graphql",
        "/query",
    ];

    let base = match Url::parse(base_url) {
        Ok(u) => u,
        Err(_) => return targets,
    };

    for path in &api_paths {
        let mut url = base.clone();
        url.set_path(path);

        if let Ok(resp) = client.get(url.as_str()).send().await {
            let status = resp.status();
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            if status.is_success() && content_type.contains("json") {
                if let Ok(text) = resp.text().await {
                    if let Ok(json) = serde_json::from_str::<Value>(&text) {
                        // Extract URLs from JSON response
                        let discovered_urls = extract_urls_from_json(&json, base_host);
                        for discovered_url in discovered_urls {
                            targets.push(ScanTarget {
                                url: discovered_url,
                                method: "GET".to_string(),
                                body: None,
                                content_type: None,
                                source: "json_response".to_string(),
                                params: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
    }

    targets
}

/// Extract URLs from JSON values recursively.
fn extract_urls_from_json(json: &Value, base_host: &str) -> Vec<String> {
    let mut urls = Vec::new();

    match json {
        Value::String(s) => {
            // Check if it looks like a URL or path
            if s.starts_with('/') || s.starts_with("http") {
                if let Ok(url) = Url::parse(s) {
                    if url.host_str() == Some(base_host) {
                        urls.push(url.to_string());
                    }
                } else if s.starts_with('/') {
                    // Relative path, construct full URL
                    urls.push(format!("http://{}{}", base_host, s));
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                urls.extend(extract_urls_from_json(item, base_host));
            }
        }
        Value::Object(map) => {
            for (_, value) in map {
                urls.extend(extract_urls_from_json(value, base_host));
            }
        }
        _ => {}
    }

    urls
}

/// Convert discovered forms into ScanTarget objects for the scanner.
pub fn forms_to_targets(forms: &[FormTarget]) -> Vec<ScanTarget> {
    let mut targets = Vec::new();

    for form in forms {
        let mut params: Vec<String> = Vec::new();
        let mut has_file = false;

        for field in &form.fields {
            if field.field_type == "file" {
                has_file = true;
                break;
            }
            // Use a test value for each field
            let test_value = match field.field_type.as_str() {
                "email" => "test@test.com".to_string(),
                "number" | "range" => "1".to_string(),
                "hidden" => field.value.clone(),
                _ => "test".to_string(),
            };
            params.push(format!(
                "{}={}",
                urlencoding::encode(&field.name),
                urlencoding::encode(&test_value)
            ));
        }

        if has_file {
            continue; // Skip file upload forms
        }

        match form.method.as_str() {
            "POST" => {
                let body = params.join("&");
                targets.push(ScanTarget {
                    url: form.action_url.clone(),
                    method: "POST".to_string(),
                    body: Some(body),
                    content_type: Some("application/x-www-form-urlencoded".to_string()),
                    source: "form".to_string(),
                    params,
                });
            }
            _ => {
                // GET form — append params to URL
                let sep = if form.action_url.contains('?') {
                    "&"
                } else {
                    "?"
                };
                let url = format!("{}{}{}", form.action_url, sep, params.join("&"));
                targets.push(ScanTarget {
                    url,
                    method: "GET".to_string(),
                    body: None,
                    content_type: None,
                    source: "form".to_string(),
                    params,
                });
            }
        }
    }

    targets
}

/// Recursively crawl a site up to `depth` levels, returning all discovered scan targets.
pub async fn crawl_site(
    start_url: &str,
    client: &Client,
    depth: u32,
    max_urls: usize,
) -> Vec<ScanTarget> {
    let base = match Url::parse(start_url) {
        Ok(u) => u,
        Err(_) => return Vec::new(),
    };
    let base_host = match base.host_str() {
        Some(h) => h.to_string(),
        None => return Vec::new(),
    };

    let mut visited: HashSet<String> = HashSet::new();
    let mut all_targets: Vec<ScanTarget> = Vec::new();
    let mut queue: Vec<(String, u32)> = vec![(start_url.to_string(), 0)];

    while let Some((current_url, current_depth)) = queue.pop() {
        if visited.contains(&current_url) || visited.len() >= max_urls {
            continue;
        }
        visited.insert(current_url.clone());

        let (links, forms) = crawl_page(&current_url, client, &base_host).await;

        // Add the current URL as a scan target
        all_targets.push(ScanTarget {
            url: current_url.clone(),
            method: "GET".to_string(),
            body: None,
            content_type: None,
            source: "link".to_string(),
            params: Vec::new(),
        });

        // Add form targets
        let form_targets = forms_to_targets(&forms);
        all_targets.extend(form_targets);

        // Queue discovered links for further crawling (if depth allows)
        if current_depth < depth {
            for link in links {
                if !visited.contains(&link) {
                    queue.push((link, current_depth + 1));
                }
            }
        }
    }

    // Phase 2: Discover API endpoints from OpenAPI specs and JSON responses
    info!("Starting API-aware endpoint discovery...");
    let api_targets = discover_api_endpoints(start_url, client, &base_host).await;
    info!("API discovery returned {} targets", api_targets.len());
    all_targets.extend(api_targets);

    all_targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_links_basic() {
        let html = r##"
            <html><body>
                <a href="/page1">Page 1</a>
                <a href="/page2?q=test">Page 2</a>
                <a href="http://other.com/external">External</a>
                <a href="#anchor">Anchor</a>
                <a href="javascript:void(0)">JS</a>
            </body></html>
        "##;
        let links = extract_links(html, "http://example.com/", "example.com");
        assert!(links.contains(&"http://example.com/page1".to_string()));
        assert!(links.contains(&"http://example.com/page2?q=test".to_string()));
        // External links should be filtered out
        assert!(!links.iter().any(|l| l.contains("other.com")));
        // Anchors and JS should be filtered
        assert_eq!(links.len(), 2);
    }

    #[test]
    fn extract_links_no_duplicates() {
        let html = r#"
            <html><body>
                <a href="/page1">Link 1</a>
                <a href="/page1">Link 2</a>
            </body></html>
        "#;
        let links = extract_links(html, "http://example.com/", "example.com");
        assert_eq!(links.len(), 1);
    }

    #[test]
    fn extract_links_resolves_relative() {
        let html = r#"<html><body><a href="page1">Link</a></body></html>"#;
        let links = extract_links(html, "http://example.com/dir/current/", "example.com");
        assert!(links.contains(&"http://example.com/dir/current/page1".to_string()));
    }

    #[test]
    fn extract_forms_basic() {
        let html = r#"
            <html><body>
                <form action="/login" method="POST">
                    <input type="text" name="username" value="">
                    <input type="password" name="password" value="">
                    <input type="submit" value="Login">
                </form>
            </body></html>
        "#;
        let forms = extract_forms(html, "http://example.com/", "example.com");
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].action_url, "http://example.com/login");
        assert_eq!(forms[0].method, "POST");
        assert_eq!(forms[0].fields.len(), 2);
        assert_eq!(forms[0].fields[0].name, "username");
        assert_eq!(forms[0].fields[1].name, "password");
    }

    #[test]
    fn extract_forms_skips_submit() {
        let html = r#"
            <html><body>
                <form action="/test" method="GET">
                    <input type="text" name="q">
                    <input type="submit" name="go" value="Search">
                    <button type="submit">OK</button>
                </form>
            </body></html>
        "#;
        let forms = extract_forms(html, "http://example.com/", "example.com");
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].fields.len(), 1);
        assert_eq!(forms[0].fields[0].name, "q");
    }

    #[test]
    fn extract_forms_default_method() {
        let html = r#"
            <html><body>
                <form action="/search">
                    <input type="text" name="q">
                </form>
            </body></html>
        "#;
        let forms = extract_forms(html, "http://example.com/", "example.com");
        assert_eq!(forms[0].method, "GET");
    }

    #[test]
    fn forms_to_targets_get() {
        let forms = vec![FormTarget {
            action_url: "http://example.com/search".to_string(),
            method: "GET".to_string(),
            fields: vec![FormField {
                name: "q".to_string(),
                field_type: "text".to_string(),
                value: "".to_string(),
            }],
        }];
        let targets = forms_to_targets(&forms);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].method, "GET");
        assert!(targets[0].url.contains("q=test"));
    }

    #[test]
    fn forms_to_targets_post() {
        let forms = vec![FormTarget {
            action_url: "http://example.com/login".to_string(),
            method: "POST".to_string(),
            fields: vec![
                FormField {
                    name: "user".to_string(),
                    field_type: "text".to_string(),
                    value: "".to_string(),
                },
                FormField {
                    name: "pass".to_string(),
                    field_type: "password".to_string(),
                    value: "".to_string(),
                },
            ],
        }];
        let targets = forms_to_targets(&forms);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].method, "POST");
        let body = targets[0].body.as_ref().unwrap();
        assert!(body.contains("user=test"));
        assert!(body.contains("pass=test"));
    }

    #[test]
    fn forms_to_targets_skips_file_upload() {
        let forms = vec![FormTarget {
            action_url: "http://example.com/upload".to_string(),
            method: "POST".to_string(),
            fields: vec![FormField {
                name: "file".to_string(),
                field_type: "file".to_string(),
                value: "".to_string(),
            }],
        }];
        let targets = forms_to_targets(&forms);
        assert!(targets.is_empty());
    }

    #[test]
    fn extract_forms_hidden_fields() {
        let html = r#"
            <html><body>
                <form action="/api" method="POST">
                    <input type="hidden" name="token" value="abc123">
                    <input type="text" name="data">
                </form>
            </body></html>
        "#;
        let forms = extract_forms(html, "http://example.com/", "example.com");
        assert_eq!(forms[0].fields.len(), 2);
        assert_eq!(forms[0].fields[0].name, "token");
        assert_eq!(forms[0].fields[0].value, "abc123");
    }
}
