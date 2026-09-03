use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct EndpointDiscoveryCheck;

/// Common sensitive endpoints that may be exposed.
const COMMON_ENDPOINTS: &[(&str, &str, Severity)] = &[
    ("/.env", "Environment file with secrets", Severity::High),
    (
        "/.git/config",
        "Git repository config exposed",
        Severity::High,
    ),
    ("/.git/HEAD", "Git HEAD exposed", Severity::Medium),
    (
        "/robots.txt",
        "Robots.txt (information disclosure)",
        Severity::Low,
    ),
    (
        "/sitemap.xml",
        "Sitemap (information disclosure)",
        Severity::Low,
    ),
    ("/.htaccess", "Apache config file", Severity::High),
    ("/server-status", "Apache server status", Severity::Medium),
    ("/server-info", "Apache server info", Severity::Medium),
    ("/.DS_Store", "macOS directory metadata", Severity::Medium),
    (
        "/wp-config.php.bak",
        "WordPress config backup",
        Severity::Critical,
    ),
    ("/web.config", "IIS configuration", Severity::Low),
    (
        "/crossdomain.xml",
        "Flash cross-domain policy",
        Severity::Low,
    ),
    (
        "/clientaccesspolicy.xml",
        "Silverlight cross-domain",
        Severity::Low,
    ),
    ("/.svn/entries", "SVN metadata exposed", Severity::Medium),
    ("/.svn/wc.db", "SVN working copy database", Severity::High),
    ("/backup.sql", "SQL backup file", Severity::Critical),
    ("/dump.sql", "SQL dump file", Severity::Critical),
    ("/database.sql", "SQL database dump", Severity::Critical),
    ("/phpinfo.php", "PHP info disclosure", Severity::Medium),
    ("/info.php", "PHP info disclosure", Severity::Medium),
    ("/actuator", "Spring Boot Actuator", Severity::Medium),
    ("/actuator/env", "Spring Boot env endpoint", Severity::High),
    (
        "/actuator/heapdump",
        "Spring Boot heap dump",
        Severity::High,
    ),
    ("/swagger.json", "Swagger/OpenAPI spec", Severity::Low),
    ("/swagger-ui.html", "Swagger UI exposed", Severity::Low),
    ("/api-docs", "API documentation", Severity::Low),
    ("/graphql", "GraphQL endpoint", Severity::Low),
    ("/debug", "Debug endpoint", Severity::Medium),
    ("/admin", "Admin panel", Severity::Medium),
    ("/admin/login", "Admin login page", Severity::Medium),
    ("/console", "Debug console", Severity::High),
    ("/.well-known/security.txt", "Security.txt", Severity::Info),
    ("/favicon.ico", "Favicon (informational)", Severity::Info),
    ("/.bash_history", "Bash history", Severity::Critical),
    (
        "/.ssh/authorized_keys",
        "SSH authorized keys",
        Severity::Critical,
    ),
    ("/.ssh/id_rsa", "SSH private key", Severity::Critical),
    ("/.ssh/id_rsa.pub", "SSH public key", Severity::Medium),
    ("/id_rsa", "SSH private key in web root", Severity::Critical),
    ("/.aws/credentials", "AWS credentials", Severity::Critical),
    ("/.aws/config", "AWS config", Severity::High),
    ("/package.json", "Node.js package.json", Severity::Low),
    ("/composer.json", "PHP composer.json", Severity::Low),
    ("/Gemfile", "Ruby Gemfile", Severity::Low),
    (
        "/requirements.txt",
        "Python requirements.txt",
        Severity::Low,
    ),
    ("/.idea/", "JetBrains IDE config", Severity::Medium),
    ("/.vscode/", "VS Code config", Severity::Medium),
    ("/.env.local", "Local environment file", Severity::High),
    (
        "/.env.production",
        "Production environment file",
        Severity::Critical,
    ),
    ("/.env.backup", "Backup environment file", Severity::High),
];

#[async_trait]
impl VulnerabilityCheck for EndpointDiscoveryCheck {
    fn name(&self) -> &str {
        "endpoints"
    }

    fn description(&self) -> &str {
        "Discovers sensitive endpoints and files exposed on the target"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::SensitiveDataExposure]
    }

    fn needs_params(&self) -> bool {
        false
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        // Extract base URL (scheme + host + port)
        let base_url = match url::Url::parse(url) {
            Ok(parsed) => {
                let mut base = parsed.clone();
                base.set_path("");
                base.set_query(None);
                base.set_fragment(None);
                base.to_string().trim_end_matches('/').to_string()
            }
            Err(_) => return Ok(findings),
        };

        for (path, description, severity) in COMMON_ENDPOINTS {
            let endpoint_url = format!("{}{}", base_url, path);

            if let Ok(resp) = client.get(&endpoint_url).send().await {
                let status = resp.status().as_u16();
                let content_type = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let content_length = resp
                    .headers()
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("unknown")
                    .to_string();

                // Consider 200, 301, 302, 403 as "found" endpoints
                // 404 and 500 are not found
                let found = match status {
                    200 => {
                        let body = resp.text().await.unwrap_or_default();
                        !body.is_empty() && body.len() > 50
                    }
                    301 | 302 => true,
                    403 => true,
                    _ => false,
                };

                if found {
                    let finding = Finding::new(
                        VulnerabilityType::SensitiveDataExposure,
                        severity.clone(),
                        Confidence::Firm,
                        format!("Endpoint exposed: {}", path),
                        endpoint_url.clone(),
                        Evidence {
                            request: format!("GET {}", path),
                            response: format!("{} {}", status, status_text(status)),
                            response_snippet: Some(format!(
                                "Content-Type: {}\nSize: {} bytes",
                                content_type, content_length
                            )),
                            payload: None,
                            highlighting: None,
                        },
                    )
                    .with_description(description)
                    .with_remediation(match severity {
                        Severity::Critical | Severity::High => {
                            "Restrict access to this endpoint. Remove from production. \
                             Use proper access controls."
                        }
                        Severity::Medium => {
                            "Review if this endpoint should be publicly accessible. \
                             Restrict access if not intended."
                        }
                        _ => "Ensure this endpoint does not leak sensitive information.",
                    })
                    .with_cwe("CWE-538");

                    findings.push(finding);
                }
            }
        }

        Ok(findings)
    }
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_check_name() {
        let check = EndpointDiscoveryCheck;
        assert_eq!(check.name(), "endpoints");
    }

    #[test]
    fn endpoint_check_description() {
        let check = EndpointDiscoveryCheck;
        assert!(!check.description().is_empty());
    }

    #[test]
    fn endpoint_check_vuln_types() {
        let check = EndpointDiscoveryCheck;
        let types = check.vulnerability_types();
        assert_eq!(types.len(), 1);
        assert_eq!(types[0], VulnerabilityType::SensitiveDataExposure);
    }

    #[test]
    fn endpoint_check_does_not_need_params() {
        let check = EndpointDiscoveryCheck;
        assert!(!check.needs_params());
    }

    #[test]
    fn common_endpoints_non_empty() {
        assert!(!COMMON_ENDPOINTS.is_empty());
    }

    #[test]
    fn common_endpoints_have_descriptions() {
        for (path, desc, _) in COMMON_ENDPOINTS {
            assert!(!path.is_empty());
            assert!(!desc.is_empty());
        }
    }

    #[test]
    fn status_text_known() {
        assert_eq!(status_text(200), "OK");
        assert_eq!(status_text(301), "Moved Permanently");
        assert_eq!(status_text(403), "Forbidden");
        assert_eq!(status_text(404), "Not Found");
    }

    #[test]
    fn status_text_unknown() {
        assert_eq!(status_text(999), "Unknown");
    }

    #[tokio::test]
    async fn endpoint_check_invalid_url() {
        let check = EndpointDiscoveryCheck;
        let client = Client::new();
        let findings = check.check("not-a-valid-url", &client).await.unwrap();
        assert!(findings.is_empty());
    }
}
