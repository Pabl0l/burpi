use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;
use crate::shared::text_utils::extract_context;

pub struct InfoDisclosureCheck;

pub struct InfoPath {
    pub path: &'static str,
    pub description: &'static str,
    pub severity: Severity,
}

pub const INFO_PATHS: &[InfoPath] = &[
    // Environment / Config files
    InfoPath {
        path: "/.env",
        description: "Environment file",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/.env.local",
        description: "Local environment file",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/.env.production",
        description: "Production environment file",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/.env.backup",
        description: "Backup environment file",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/config.yml",
        description: "YAML configuration",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/config.json",
        description: "JSON configuration",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/config.php",
        description: "PHP configuration",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/config.py",
        description: "Python configuration",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/config.ini",
        description: "INI configuration",
        severity: Severity::High,
    },
    InfoPath {
        path: "/database.yml",
        description: "Database configuration",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/db.php",
        description: "Database configuration",
        severity: Severity::Critical,
    },
    // Git / VCS
    InfoPath {
        path: "/.git/config",
        description: "Git configuration",
        severity: Severity::High,
    },
    InfoPath {
        path: "/.git/HEAD",
        description: "Git HEAD reference",
        severity: Severity::High,
    },
    InfoPath {
        path: "/.gitignore",
        description: "Git ignore rules",
        severity: Severity::Low,
    },
    InfoPath {
        path: "/.svn/entries",
        description: "SVN metadata",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/.svn/wc.db",
        description: "SVN working copy",
        severity: Severity::High,
    },
    InfoPath {
        path: "/.hg/dirstate",
        description: "Mercurial metadata",
        severity: Severity::Medium,
    },
    // Server files
    InfoPath {
        path: "/server-status",
        description: "Apache server status",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/server-info",
        description: "Apache server info",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/.htaccess",
        description: "Apache .htaccess",
        severity: Severity::High,
    },
    InfoPath {
        path: "/.htpasswd",
        description: "Apache .htpasswd",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/nginx.conf",
        description: "Nginx configuration",
        severity: Severity::High,
    },
    InfoPath {
        path: "/phpinfo.php",
        description: "PHP info page",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/info.php",
        description: "PHP info page",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/test.php",
        description: "PHP test page",
        severity: Severity::Low,
    },
    // Backup files
    InfoPath {
        path: "/backup.zip",
        description: "Backup archive",
        severity: Severity::High,
    },
    InfoPath {
        path: "/backup.sql",
        description: "SQL backup",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/backup.tar.gz",
        description: "Tarball backup",
        severity: Severity::High,
    },
    InfoPath {
        path: "/dump.sql",
        description: "SQL dump file",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/database.sql",
        description: "Database dump",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/data.sql",
        description: "Data dump",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/export.csv",
        description: "CSV export",
        severity: Severity::High,
    },
    // CMS specific
    InfoPath {
        path: "/wp-config.php.bak",
        description: "WordPress config backup",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/wp-config.php.old",
        description: "WordPress config old",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/wp-config.php~",
        description: "WordPress config temp",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/wp-config.php.save",
        description: "WordPress config save",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/wp-config.php.swp",
        description: "WordPress config swap",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/wp-config.php.orig",
        description: "WordPress config orig",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/wp-config.bak",
        description: "WordPress config backup",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/config.php.bak",
        description: "PHP config backup",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/config.php.old",
        description: "PHP config old",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/config.php~",
        description: "PHP config temp",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/settings.php.bak",
        description: "PHP settings backup",
        severity: Severity::Critical,
    },
    // Java / Tomcat
    InfoPath {
        path: "/WEB-INF/web.xml",
        description: "Java web app config",
        severity: Severity::High,
    },
    InfoPath {
        path: "/WEB-INF/classes/application.properties",
        description: "Java app properties",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/WEB-INF/classes/application.yml",
        description: "Java app YAML config",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/manager/html",
        description: "Tomcat manager",
        severity: Severity::High,
    },
    InfoPath {
        path: "/host-manager/html",
        description: "Tomcat host manager",
        severity: Severity::High,
    },
    // Python / Ruby
    InfoPath {
        path: "/settings.py",
        description: "Django settings",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/database.yml",
        description: "Rails database config",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/credentials.yml",
        description: "Rails credentials",
        severity: Severity::Critical,
    },
    // Node.js
    InfoPath {
        path: "/.env.development",
        description: "Dev environment file",
        severity: Severity::High,
    },
    InfoPath {
        path: "/.env.staging",
        description: "Staging environment file",
        severity: Severity::Critical,
    },
    InfoPath {
        path: "/package.json",
        description: "Node.js package config",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/package-lock.json",
        description: "Node.js lock file",
        severity: Severity::Low,
    },
    // Misc files
    InfoPath {
        path: "/.DS_Store",
        description: "macOS directory metadata",
        severity: Severity::Low,
    },
    InfoPath {
        path: "/Thumbs.db",
        description: "Windows thumbnail cache",
        severity: Severity::Info,
    },
    InfoPath {
        path: "/crossdomain.xml",
        description: "Flash cross-domain policy",
        severity: Severity::Low,
    },
    InfoPath {
        path: "/clientaccesspolicy.xml",
        description: "Silverlight cross-domain",
        severity: Severity::Low,
    },
    InfoPath {
        path: "/robots.txt",
        description: "Robots exclusion",
        severity: Severity::Info,
    },
    InfoPath {
        path: "/sitemap.xml",
        description: "XML sitemap",
        severity: Severity::Info,
    },
    InfoPath {
        path: "/.well-known/security.txt",
        description: "Security contact info",
        severity: Severity::Info,
    },
    InfoPath {
        path: "/api/swagger.json",
        description: "Swagger API documentation",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/api/swagger.yaml",
        description: "Swagger YAML documentation",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/api/docs",
        description: "API documentation",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/graphql",
        description: "GraphQL endpoint",
        severity: Severity::Medium,
    },
    // Debug / Testing
    InfoPath {
        path: "/debug",
        description: "Debug endpoint",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/debug/vars",
        description: "Go debug vars",
        severity: Severity::High,
    },
    InfoPath {
        path: "/debug/pprof",
        description: "Go profiling endpoint",
        severity: Severity::High,
    },
    InfoPath {
        path: "/trace",
        description: "Trace endpoint",
        severity: Severity::Medium,
    },
    InfoPath {
        path: "/test",
        description: "Test page",
        severity: Severity::Low,
    },
    InfoPath {
        path: "/test/",
        description: "Test directory",
        severity: Severity::Low,
    },
];

pub struct VersionPattern {
    pub pattern: &'static str,
    pub description: &'static str,
}

pub const VERSION_PATTERNS: &[VersionPattern] = &[
    VersionPattern {
        pattern: "Server: Apache/",
        description: "Apache version",
    },
    VersionPattern {
        pattern: "Server: nginx/",
        description: "Nginx version",
    },
    VersionPattern {
        pattern: "X-Powered-By: PHP/",
        description: "PHP version",
    },
    VersionPattern {
        pattern: "X-AspNet-Version:",
        description: "ASP.NET version",
    },
    VersionPattern {
        pattern: "X-Generator: WordPress",
        description: "WordPress detected",
    },
    VersionPattern {
        pattern: "X-Generator: Drupal",
        description: "Drupal detected",
    },
];

pub struct ErrorPattern {
    pub pattern: &'static str,
    pub description: &'static str,
}

pub const ERROR_PATTERNS: &[ErrorPattern] = &[
    ErrorPattern {
        pattern: "Stack trace",
        description: "Stack trace exposed",
    },
    ErrorPattern {
        pattern: "Exception",
        description: "Exception details exposed",
    },
    ErrorPattern {
        pattern: "Debug:",
        description: "Debug output exposed",
    },
    ErrorPattern {
        pattern: "Warning:",
        description: "Warning message exposed",
    },
    ErrorPattern {
        pattern: "Fatal error",
        description: "Fatal error exposed",
    },
    ErrorPattern {
        pattern: "traceback",
        description: "Python traceback exposed",
    },
    ErrorPattern {
        pattern: "at line",
        description: "Line number exposed",
    },
    ErrorPattern {
        pattern: "on line",
        description: "Line number exposed",
    },
];

/// Check if a response body looks like an error page (404, 403, etc.)
pub fn is_error_page(body: &str) -> bool {
    let lower = body.to_lowercase();
    (lower.contains("404") && lower.contains("not found"))
        || (lower.contains("403") && lower.contains("forbidden"))
        || (lower.len() < 100 && lower.contains("error"))
}

/// Check if a body contains directory listing indicators.
pub fn has_directory_listing(body: &str) -> bool {
    body.contains("Index of /") && body.contains("<pre>")
}

/// Check if any header string matches a version pattern.
pub fn detect_version_disclosure(header_str: &str) -> Option<&'static str> {
    for vp in VERSION_PATTERNS {
        if header_str.contains(vp.pattern) {
            return Some(vp.description);
        }
    }
    None
}

/// Check if a body contains error/debug patterns.
pub fn detect_error_disclosure(body: &str) -> Option<(&'static str, &'static str)> {
    let lower = body.to_lowercase();
    for ep in ERROR_PATTERNS {
        if lower.contains(&ep.pattern.to_lowercase()) {
            return Some((ep.pattern, ep.description));
        }
    }
    None
}

/// Extract context around a pattern match in body.
/// Extract context around a pattern match with 100 chars of context.
pub fn extract_pattern_context(body: &str, pattern: &str) -> Option<String> {
    extract_context(body, pattern, 100)
}

#[async_trait]
impl VulnerabilityCheck for InfoDisclosureCheck {
    fn name(&self) -> &str {
        "info_disc"
    }

    fn description(&self) -> &str {
        "Detects information disclosure through files, headers, and error messages"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![
            VulnerabilityType::InformationDisclosure,
            VulnerabilityType::DirectoryListing,
            VulnerabilityType::BackupFileExposed,
            VulnerabilityType::DebugModeEnabled,
            VulnerabilityType::SensitiveDataExposure,
        ]
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();
        let parsed_url = url::Url::parse(url)
            .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;
        let base_url = match parsed_url.port() {
            Some(port) => format!(
                "{}://{}:{}",
                parsed_url.scheme(),
                parsed_url.host_str().unwrap_or(""),
                port
            ),
            None => format!(
                "{}://{}",
                parsed_url.scheme(),
                parsed_url.host_str().unwrap_or("")
            ),
        };

        // Check for exposed files
        for info_path in INFO_PATHS {
            let test_url = format!("{}{}", base_url, info_path.path);

            if let Ok(response) = client.get(&test_url).send().await {
                let status = response.status().as_u16();
                let body = response.text().await.unwrap_or_default();

                if status == 200 && !body.is_empty() && !is_error_page(&body) {
                    findings.push(
                        Finding::new(
                            VulnerabilityType::BackupFileExposed,
                            info_path.severity.clone(),
                            Confidence::Certain,
                            format!("Exposed file: {}", info_path.description),
                            url.to_string(),
                            Evidence {
                                request: format!("GET {}", test_url),
                                response: format!("{} ({} bytes)", status, body.len()),
                                response_snippet: Some(body.chars().take(500).collect()),
                                payload: None,
                                highlighting: None,
                            },
                        )
                        .with_description(&format!(
                            "The file '{}' is publicly accessible. This may expose sensitive configuration data.",
                            info_path.path
                        ))
                        .with_remediation(&format!(
                            "Remove or restrict access to '{}'. Add access controls in your web server configuration.",
                            info_path.path
                        ))
                        .with_cwe("CWE-538"),
                    );
                }
            }
        }

        // Check response headers and body for version/error disclosure
        if let Ok(response) = client.get(url).send().await {
            let status_code = response.status().as_u16();
            let resp_headers = response.headers().clone();
            let body = response.text().await.unwrap_or_default();

            // Version disclosure in headers
            for (header_name, header_value) in resp_headers.iter() {
                if let Ok(val_str) = header_value.to_str() {
                    let header_str = format!("{}: {}", header_name, val_str);
                    if let Some(desc) = detect_version_disclosure(&header_str) {
                        findings.push(
                            Finding::new(
                                VulnerabilityType::InformationDisclosure,
                                Severity::Low,
                                Confidence::Certain,
                                format!("Version disclosure: {}", desc),
                                url.to_string(),
                                Evidence {
                                    request: format!("GET {}", url),
                                    response: header_str.clone(),
                                    response_snippet: Some(header_str),
                                    payload: None,
                                    highlighting: None,
                                },
                            )
                            .with_remediation("Remove version information from headers.")
                            .with_cwe("CWE-200"),
                        );
                    }
                }
            }

            // Error/debug patterns in body
            if let Some((pattern, desc)) = detect_error_disclosure(&body) {
                findings.push(
                    Finding::new(
                        VulnerabilityType::DebugModeEnabled,
                        Severity::Medium,
                        Confidence::Tentative,
                        format!("Information disclosure: {}", desc),
                        url.to_string(),
                        Evidence {
                            request: format!("GET {}", url),
                            response: format!("Pattern '{}' found in response", pattern),
                            response_snippet: extract_pattern_context(&body, pattern),
                            payload: None,
                            highlighting: Some(pattern.to_string()),
                        },
                    )
                    .with_remediation(
                        "Disable debug mode in production. Implement proper error handling.",
                    )
                    .with_cwe("CWE-200")
                    .with_cvss(5.3),
                );
            }

            // Directory listing
            if has_directory_listing(&body) {
                findings.push(
                    Finding::new(
                        VulnerabilityType::DirectoryListing,
                        Severity::Medium,
                        Confidence::Certain,
                        "Directory listing enabled".to_string(),
                        url.to_string(),
                        Evidence {
                            request: format!("GET {}", url),
                            response: format!("{} (directory listing detected)", status_code),
                            response_snippet: Some(body.chars().take(500).collect()),
                            payload: None,
                            highlighting: Some("Index of /".to_string()),
                        },
                    )
                    .with_remediation("Disable directory listing in your web server configuration.")
                    .with_cwe("CWE-548"),
                );
            }
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── InfoDisclosureCheck metadata ───────────────────────────

    #[test]
    fn info_disc_check_name() {
        let check = InfoDisclosureCheck;
        assert_eq!(check.name(), "info_disc");
    }

    #[test]
    fn info_disc_check_description() {
        let check = InfoDisclosureCheck;
        assert!(!check.description().is_empty());
    }

    #[test]
    fn info_disc_check_vuln_types() {
        let check = InfoDisclosureCheck;
        let types = check.vulnerability_types();
        assert_eq!(types.len(), 5);
        assert!(types.contains(&VulnerabilityType::InformationDisclosure));
        assert!(types.contains(&VulnerabilityType::DirectoryListing));
        assert!(types.contains(&VulnerabilityType::BackupFileExposed));
        assert!(types.contains(&VulnerabilityType::DebugModeEnabled));
        assert!(types.contains(&VulnerabilityType::SensitiveDataExposure));
    }

    #[test]
    fn info_disc_check_does_not_need_params() {
        let check = InfoDisclosureCheck;
        assert!(!check.needs_params());
    }

    // ── INFO_PATHS ─────────────────────────────────────────────

    #[test]
    fn info_paths_non_empty() {
        assert!(!INFO_PATHS.is_empty());
    }

    #[test]
    fn info_paths_have_required_fields() {
        for ip in INFO_PATHS {
            assert!(ip.path.starts_with('/'));
            assert!(!ip.description.is_empty());
        }
    }

    #[test]
    fn info_paths_contain_env() {
        assert!(INFO_PATHS.iter().any(|ip| ip.path == "/.env"));
    }

    #[test]
    fn info_paths_contain_git() {
        assert!(INFO_PATHS.iter().any(|ip| ip.path == "/.git/config"));
        assert!(INFO_PATHS.iter().any(|ip| ip.path == "/.git/HEAD"));
    }

    #[test]
    fn info_paths_contain_htpasswd() {
        assert!(INFO_PATHS.iter().any(|ip| ip.path == "/.htpasswd"));
    }

    // ── is_error_page ──────────────────────────────────────────

    #[test]
    fn error_page_404() {
        assert!(is_error_page("404 Not Found"));
    }

    #[test]
    fn error_page_403() {
        assert!(is_error_page("403 Forbidden"));
    }

    #[test]
    fn error_page_short_with_error() {
        assert!(is_error_page("error"));
    }

    #[test]
    fn error_page_normal_not_error() {
        let body = "A".repeat(200);
        assert!(!is_error_page(&body));
    }

    #[test]
    fn error_page_empty() {
        assert!(!is_error_page(""));
    }

    #[test]
    fn error_page_case_insensitive() {
        assert!(is_error_page("404 NOT FOUND"));
    }

    // ── has_directory_listing ───────────────────────────────────

    #[test]
    fn directory_listing_detected() {
        let body = "<html><pre>\nIndex of /\n<a href=\"file.txt\">file.txt</a>\n</pre></html>";
        assert!(has_directory_listing(body));
    }

    #[test]
    fn directory_listing_no_pre() {
        let body = "Index of / something";
        assert!(!has_directory_listing(body));
    }

    #[test]
    fn directory_listing_no_index_of() {
        let body = "<pre>some content</pre>";
        assert!(!has_directory_listing(body));
    }

    #[test]
    fn directory_listing_empty() {
        assert!(!has_directory_listing(""));
    }

    // ── detect_version_disclosure ──────────────────────────────

    #[test]
    fn version_disclosure_apache() {
        let header = "Server: Apache/2.4.41 (Ubuntu)";
        assert_eq!(detect_version_disclosure(header), Some("Apache version"));
    }

    #[test]
    fn version_disclosure_nginx() {
        let header = "Server: nginx/1.18.0";
        assert_eq!(detect_version_disclosure(header), Some("Nginx version"));
    }

    #[test]
    fn version_disclosure_php() {
        let header = "X-Powered-By: PHP/7.4.3";
        assert_eq!(detect_version_disclosure(header), Some("PHP version"));
    }

    #[test]
    fn version_disclosure_wordpress() {
        let header = "X-Generator: WordPress";
        assert_eq!(
            detect_version_disclosure(header),
            Some("WordPress detected")
        );
    }

    #[test]
    fn version_disclosure_not_found() {
        let header = "Content-Type: text/html";
        assert!(detect_version_disclosure(header).is_none());
    }

    // ── detect_error_disclosure ────────────────────────────────

    #[test]
    fn error_disclosure_stack_trace() {
        let body = "Something went wrong\nStack trace:\nat com.example.Main.main";
        let result = detect_error_disclosure(body);
        assert!(result.is_some());
        assert_eq!(result.unwrap().1, "Stack trace exposed");
    }

    #[test]
    fn error_disclosure_exception() {
        let body = "java.lang.NullPointerException: Exception in thread";
        let result = detect_error_disclosure(body);
        assert!(result.is_some());
    }

    #[test]
    fn error_disclosure_debug() {
        let body = "Debug: variable x = 42";
        let result = detect_error_disclosure(body);
        assert!(result.is_some());
    }

    #[test]
    fn error_disclosure_warning() {
        let body = "Warning: require(): Invalid argument";
        let result = detect_error_disclosure(body);
        assert!(result.is_some());
    }

    #[test]
    fn error_disclosure_not_found() {
        let body = "Hello world, everything is fine";
        assert!(detect_error_disclosure(body).is_none());
    }

    #[test]
    fn error_disclosure_case_insensitive() {
        let body = "STACK TRACE at com.example.Main";
        let result = detect_error_disclosure(body);
        assert!(result.is_some());
    }

    // ── extract_pattern_context ─────────────────────────────────

    #[test]
    fn pattern_context_found() {
        let body = "A".repeat(100) + "STACK TRACE" + &"B".repeat(100);
        let result = extract_pattern_context(&body, "STACK TRACE");
        assert!(result.is_some());
        let ctx = result.unwrap();
        assert!(ctx.contains("STACK TRACE"));
        assert!(ctx.starts_with("..."));
        assert!(ctx.ends_with("..."));
    }

    #[test]
    fn pattern_context_not_found() {
        let body = "Hello world";
        assert!(extract_pattern_context(body, "MISSING").is_none());
    }

    #[test]
    fn pattern_context_at_start() {
        let body = "Pattern found here and more content after";
        let result = extract_pattern_context(body, "Pattern");
        assert!(result.is_some());
    }

    #[test]
    fn pattern_context_at_end() {
        let body = "Content before and Pattern";
        let result = extract_pattern_context(body, "Pattern");
        assert!(result.is_some());
    }

    #[test]
    fn pattern_context_empty_body() {
        assert!(extract_pattern_context("", "test").is_none());
    }

    // ── VERSION_PATTERNS ───────────────────────────────────────

    #[test]
    fn version_patterns_non_empty() {
        assert!(!VERSION_PATTERNS.is_empty());
    }

    #[test]
    fn version_patterns_have_fields() {
        for vp in VERSION_PATTERNS {
            assert!(!vp.pattern.is_empty());
            assert!(!vp.description.is_empty());
        }
    }

    // ── ERROR_PATTERNS ─────────────────────────────────────────

    #[test]
    fn error_patterns_non_empty() {
        assert!(!ERROR_PATTERNS.is_empty());
    }

    #[test]
    fn error_patterns_have_fields() {
        for ep in ERROR_PATTERNS {
            assert!(!ep.pattern.is_empty());
            assert!(!ep.description.is_empty());
        }
    }
}
