use std::collections::HashSet;

use reqwest::Client;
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

    let links = extract_links(&body, url, base_host);
    let forms = extract_forms(&body, url, base_host);

    (links, forms)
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
