//! Technology fingerprinting: detect server, framework, CMS, language.

use std::collections::HashMap;

/// Detected technology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Technology {
    pub name: String,
    pub version: Option<String>,
    pub category: TechCategory,
    pub confidence: u8, // 0-100
}

/// Technology categories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TechCategory {
    WebServer,
    Language,
    Framework,
    Cms,
    Database,
    Os,
    Cdn,
    Cache,
    Security,
    Analytics,
    Other,
}

impl std::fmt::Display for TechCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WebServer => write!(f, "Web Server"),
            Self::Language => write!(f, "Language"),
            Self::Framework => write!(f, "Framework"),
            Self::Cms => write!(f, "CMS"),
            Self::Database => write!(f, "Database"),
            Self::Os => write!(f, "OS"),
            Self::Cdn => write!(f, "CDN"),
            Self::Cache => write!(f, "Cache"),
            Self::Security => write!(f, "Security"),
            Self::Analytics => write!(f, "Analytics"),
            Self::Other => write!(f, "Other"),
        }
    }
}

/// Fingerprinting rules based on header patterns.
struct HeaderFingerprint {
    header: &'static str,
    patterns: Vec<(&'static str, &'static str, TechCategory)>, // (pattern, tech_name, category)
}

fn header_rules() -> Vec<HeaderFingerprint> {
    vec![
        HeaderFingerprint {
            header: "server",
            patterns: vec![
                ("nginx", "Nginx", TechCategory::WebServer),
                ("apache", "Apache", TechCategory::WebServer),
                ("iis", "IIS", TechCategory::WebServer),
                ("lighttpd", "Lighttpd", TechCategory::WebServer),
                ("caddy", "Caddy", TechCategory::WebServer),
                ("openresty", "OpenResty", TechCategory::WebServer),
                ("litespeed", "LiteSpeed", TechCategory::WebServer),
            ],
        },
        HeaderFingerprint {
            header: "x-powered-by",
            patterns: vec![
                ("php", "PHP", TechCategory::Language),
                ("express", "Express.js", TechCategory::Framework),
                ("asp.net", "ASP.NET", TechCategory::Framework),
                ("coldfusion", "ColdFusion", TechCategory::Framework),
                ("jsp", "JSP", TechCategory::Framework),
                ("next.js", "Next.js", TechCategory::Framework),
                ("nuxt", "Nuxt.js", TechCategory::Framework),
            ],
        },
        HeaderFingerprint {
            header: "x-generator",
            patterns: vec![
                ("wordpress", "WordPress", TechCategory::Cms),
                ("drupal", "Drupal", TechCategory::Cms),
                ("joomla", "Joomla", TechCategory::Cms),
                ("wix", "Wix", TechCategory::Cms),
                ("squarespace", "Squarespace", TechCategory::Cms),
                ("shopify", "Shopify", TechCategory::Cms),
                ("ghost", "Ghost", TechCategory::Cms),
            ],
        },
        HeaderFingerprint {
            header: "x-aspnet-version",
            patterns: vec![("asp.net", "ASP.NET", TechCategory::Framework)],
        },
        HeaderFingerprint {
            header: "x-powered-by",
            patterns: vec![("express", "Express.js", TechCategory::Framework)],
        },
    ]
}

/// Fingerprinting rules based on body patterns.
fn body_rules() -> Vec<(&'static str, &'static str, TechCategory)> {
    vec![
        // CMS
        ("wp-content/", "WordPress", TechCategory::Cms),
        ("wp-includes/", "WordPress", TechCategory::Cms),
        ("wp-json/", "WordPress", TechCategory::Cms),
        ("content=\"wordpress", "WordPress", TechCategory::Cms),
        ("content='wordpress", "WordPress", TechCategory::Cms),
        ("joomla.", "Joomla", TechCategory::Cms),
        ("/sites/default/files/", "Drupal", TechCategory::Cms),
        ("content=\"Drupal\"", "Drupal", TechCategory::Cms),
        ("shopify", "Shopify", TechCategory::Cms),
        ("wix.com", "Wix", TechCategory::Cms),
        ("squarespace", "Squarespace", TechCategory::Cms),
        ("webflow.io", "Webflow", TechCategory::Cms),
        ("ghost.io", "Ghost", TechCategory::Cms),
        // Frameworks
        ("__next", "Next.js", TechCategory::Framework),
        ("_nuxt", "Nuxt.js", TechCategory::Framework),
        ("ng-version", "Angular", TechCategory::Framework),
        ("data-reactroot", "React", TechCategory::Framework),
        ("__vue__", "Vue.js", TechCategory::Framework),
        ("ember", "Ember.js", TechCategory::Framework),
        ("__gatsby", "Gatsby", TechCategory::Framework),
        ("astro-", "Astro", TechCategory::Framework),
        // Languages
        ("php", "PHP", TechCategory::Language),
        ("python", "Python", TechCategory::Language),
        ("ruby", "Ruby", TechCategory::Language),
        ("perl", "Perl", TechCategory::Language),
        ("node", "Node.js", TechCategory::Language),
        // Analytics / CDN
        (
            "google-analytics",
            "Google Analytics",
            TechCategory::Analytics,
        ),
        ("gtag", "Google Tag Manager", TechCategory::Analytics),
        ("hotjar", "Hotjar", TechCategory::Analytics),
        ("cloudflare", "Cloudflare", TechCategory::Cdn),
        ("akamai", "Akamai", TechCategory::Cdn),
        ("fastly", "Fastly", TechCategory::Cdn),
        // Security
        ("recaptcha", "reCAPTCHA", TechCategory::Security),
        ("hcaptcha", "hCaptcha", TechCategory::Security),
        ("turnstile", "Turnstile", TechCategory::Security),
        // Cache
        ("varnish", "Varnish", TechCategory::Cache),
        ("fastcgi-cache", "FastCGI Cache", TechCategory::Cache),
        ("wp-super-cache", "WP Super Cache", TechCategory::Cache),
        ("w3-total-cache", "W3 Total Cache", TechCategory::Cache),
    ]
}

/// Fingerprint technologies from response headers.
pub fn fingerprint_from_headers(headers: &HashMap<String, String>) -> Vec<Technology> {
    let mut technologies = Vec::new();
    let rules = header_rules();

    for rule in &rules {
        if let Some(value) = headers.get(rule.header) {
            let value_lower = value.to_lowercase();
            for (pattern, name, category) in &rule.patterns {
                if value_lower.contains(pattern) {
                    // Extract version if possible
                    let version = extract_version_from_header(value, pattern);
                    technologies.push(Technology {
                        name: name.to_string(),
                        version,
                        category: category.clone(),
                        confidence: 90,
                    });
                }
            }
        }
    }

    technologies
}

/// Fingerprint technologies from response body.
pub fn fingerprint_from_body(body: &str) -> Vec<Technology> {
    let mut technologies = Vec::new();
    let body_lower = body.to_lowercase();

    for (pattern, name, category) in body_rules() {
        if body_lower.contains(pattern) {
            // Avoid duplicates
            if !technologies.iter().any(|t: &Technology| t.name == name) {
                technologies.push(Technology {
                    name: name.to_string(),
                    version: None,
                    category: category.clone(),
                    confidence: 70,
                });
            }
        }
    }

    technologies
}

/// Fingerprint technologies from URL path.
pub fn fingerprint_from_url(url: &str) -> Vec<Technology> {
    let mut technologies = Vec::new();
    let url_lower = url.to_lowercase();

    let url_patterns = vec![
        ("/wp-", "WordPress", TechCategory::Cms, 95),
        ("/wp-content/", "WordPress", TechCategory::Cms, 95),
        ("/wp-admin/", "WordPress", TechCategory::Cms, 95),
        ("/administrator/", "Joomla", TechCategory::Cms, 85),
        ("/modules/", "Drupal", TechCategory::Cms, 60),
        ("/sites/", "Drupal", TechCategory::Cms, 60),
        ("/api/", "REST API", TechCategory::Framework, 50),
        ("/graphql", "GraphQL", TechCategory::Framework, 80),
        ("/.next/", "Next.js", TechCategory::Framework, 90),
        ("/_next/", "Next.js", TechCategory::Framework, 90),
        ("/_nuxt/", "Nuxt.js", TechCategory::Framework, 90),
        ("/static/", "Static Files", TechCategory::Other, 30),
    ];

    for (pattern, name, category, confidence) in url_patterns {
        if url_lower.contains(pattern) && !technologies.iter().any(|t: &Technology| t.name == name)
        {
            technologies.push(Technology {
                name: name.to_string(),
                version: None,
                category,
                confidence,
            });
        }
    }

    technologies
}

/// Extract version string from header value.
fn extract_version_from_header(header_value: &str, tech_pattern: &str) -> Option<String> {
    let lower = header_value.to_lowercase();
    if let Some(pos) = lower.find(tech_pattern) {
        let after = &header_value[pos + tech_pattern.len()..];
        let after = after.trim_start_matches('/');
        let version: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .collect();
        if !version.is_empty() {
            return Some(version);
        }
    }
    None
}

/// Combine all fingerprinting sources.
pub fn fingerprint_all(
    headers: &HashMap<String, String>,
    body: &str,
    url: &str,
) -> Vec<Technology> {
    let mut all = Vec::new();
    all.extend(fingerprint_from_headers(headers));
    all.extend(fingerprint_from_body(body));
    all.extend(fingerprint_from_url(url));

    // Deduplicate by name, keeping highest confidence
    all.sort_by_key(|a| std::cmp::Reverse(a.confidence));
    all.dedup_by(|a, b| a.name == b.name);

    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_nginx_from_header() {
        let mut headers = HashMap::new();
        headers.insert("server".to_string(), "nginx/1.18.0".to_string());
        let techs = fingerprint_from_headers(&headers);
        assert!(techs.iter().any(|t| t.name == "Nginx"));
    }

    #[test]
    fn fingerprint_apache_from_header() {
        let mut headers = HashMap::new();
        headers.insert("server".to_string(), "Apache/2.4.41 (Ubuntu)".to_string());
        let techs = fingerprint_from_headers(&headers);
        assert!(techs.iter().any(|t| t.name == "Apache"));
    }

    #[test]
    fn fingerprint_php_from_header() {
        let mut headers = HashMap::new();
        headers.insert("x-powered-by".to_string(), "PHP/7.4.3".to_string());
        let techs = fingerprint_from_headers(&headers);
        assert!(techs.iter().any(|t| t.name == "PHP"));
    }

    #[test]
    fn fingerprint_wordpress_from_generator() {
        let mut headers = HashMap::new();
        headers.insert("x-generator".to_string(), "WordPress".to_string());
        let techs = fingerprint_from_headers(&headers);
        assert!(techs.iter().any(|t| t.name == "WordPress"));
    }

    #[test]
    fn fingerprint_wordpress_from_body() {
        let body = "<link rel='stylesheet' href='https://example.com/wp-content/themes/style.css'>";
        let techs = fingerprint_from_body(body);
        assert!(techs.iter().any(|t| t.name == "WordPress"));
    }

    #[test]
    fn fingerprint_nextjs_from_body() {
        let body = r#"<script id="__NEXT_DATA__">"#;
        let techs = fingerprint_from_body(body);
        assert!(techs.iter().any(|t| t.name == "Next.js"));
    }

    #[test]
    fn fingerprint_wordpress_from_url() {
        let url = "https://example.com/wp-content/plugins/custom.js";
        let techs = fingerprint_from_url(url);
        assert!(techs.iter().any(|t| t.name == "WordPress"));
    }

    #[test]
    fn fingerprint_graphql_from_url() {
        let url = "https://example.com/graphql";
        let techs = fingerprint_from_url(url);
        assert!(techs.iter().any(|t| t.name == "GraphQL"));
    }

    #[test]
    fn fingerprint_version_extracted() {
        let mut headers = HashMap::new();
        headers.insert("server".to_string(), "nginx/1.18.0".to_string());
        let techs = fingerprint_from_headers(&headers);
        let nginx = techs.iter().find(|t| t.name == "Nginx").unwrap();
        assert_eq!(nginx.version, Some("1.18.0".to_string()));
    }

    #[test]
    fn fingerprint_deduplication() {
        let mut headers = HashMap::new();
        headers.insert("x-generator".to_string(), "WordPress".to_string());
        let body = "wp-content/themes/twentytwentythree/style.css";
        let url = "https://example.com/wp-admin/";
        let all = fingerprint_all(&headers, body, url);
        let wp_count = all.iter().filter(|t| t.name == "WordPress").count();
        assert_eq!(wp_count, 1);
    }

    #[test]
    fn fingerprint_empty_headers() {
        let headers = HashMap::new();
        let techs = fingerprint_from_headers(&headers);
        assert!(techs.is_empty());
    }

    #[test]
    fn fingerprint_body_no_match() {
        let body = "Hello world";
        let techs = fingerprint_from_body(body);
        assert!(techs.is_empty());
    }

    #[test]
    fn fingerprint_url_no_match() {
        let url = "https://example.com/about";
        let techs = fingerprint_from_url(url);
        assert!(techs.is_empty());
    }

    #[test]
    fn tech_category_display() {
        assert_eq!(TechCategory::WebServer.to_string(), "Web Server");
        assert_eq!(TechCategory::Cms.to_string(), "CMS");
        assert_eq!(TechCategory::Cdn.to_string(), "CDN");
    }

    #[test]
    fn fingerprint_multiple_technologies() {
        let mut headers = HashMap::new();
        headers.insert("server".to_string(), "nginx/1.18.0".to_string());
        headers.insert("x-generator".to_string(), "WordPress".to_string());
        let body = "<meta name='generator' content='WordPress 6.4'>";
        let all = fingerprint_all(&headers, body, "");
        assert!(all.len() >= 2);
        assert!(all.iter().any(|t| t.name == "Nginx"));
        assert!(all.iter().any(|t| t.name == "WordPress"));
    }
}
