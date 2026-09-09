use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct FileUploadCheck;

pub const DANGEROUS_EXTENSIONS: &[(&str, &str)] = &[
    ("php", "PHP script - server-side code execution"),
    ("php3", "PHP v3 script - server-side code execution"),
    ("php4", "PHP v4 script - server-side code execution"),
    ("php5", "PHP v5 script - server-side code execution"),
    ("php7", "PHP v7 script - server-side code execution"),
    ("phtml", "PHP template - server-side code execution"),
    ("phps", "PHP source - source code exposure"),
    ("phar", "PHP archive - deserialization risk"),
    ("jsp", "Java Server Pages - server-side code execution"),
    ("jspx", "Java Server Pages XML - server-side code execution"),
    ("jsw", "Java Server Web - server-side code execution"),
    ("jsv", "Java Server V - server-side code execution"),
    ("jspf", "Java Server Pages Fragment - server-side code execution"),
    ("asp", "Active Server Pages - server-side code execution"),
    ("aspx", "Active Server Pages .NET - server-side code execution"),
    ("asa", "ASP application - server-side code execution"),
    ("ascx", "ASP.NET user control - server-side code execution"),
    ("cer", "Certificate file - may indicate upload bypass"),
    ("cgi", "Common Gateway Interface - server-side code execution"),
    ("pl", "Perl script - server-side code execution"),
    ("py", "Python script - server-side code execution"),
    ("pyw", "Python windowless script - server-side code execution"),
    ("rb", "Ruby script - server-side code execution"),
    ("sh", "Shell script - server-side code execution"),
    ("bash", "Bash script - server-side code execution"),
    ("csh", "C shell script - server-side code execution"),
    ("ksh", "Korn shell script - server-side code execution"),
    ("bat", "Windows batch file - server-side code execution"),
    ("cmd", "Windows command file - server-side code execution"),
    ("com", "DOS command file - server-side code execution"),
    ("vbs", "VBScript file - server-side code execution"),
    ("vbe", "VBScript encoded - server-side code execution"),
    ("js", "JavaScript file - may indicate XSS or server-side execution"),
    ("wsf", "Windows Script File - server-side code execution"),
    ("war", "Java Web Archive - deployment risk"),
    ("ear", "Enterprise Archive - deployment risk"),
    ("jar", "Java Archive - deployment risk"),
    ("class", "Java class file - code execution risk"),
    ("exe", "Executable - malware risk"),
    ("dll", "Dynamic Link Library - code execution risk"),
    ("so", "Shared Object - code execution risk"),
    ("dylib", "Dynamic Library - code execution risk"),
    ("msi", "Windows Installer - malware risk"),
    ("scr", "Screensaver (executable) - malware risk"),
    ("pif", "Program Information File - malware risk"),
    ("application", "Application file - malware risk"),
    ("hta", "HTML Application - code execution risk"),
    ("cpl", "Control Panel file - code execution risk"),
    ("inf", "Setup information file - code execution risk"),
    ("reg", "Registry file - system modification risk"),
    ("msc", "Microsoft Management Console - system risk"),
    ("printer", "Printer file - may bypass filters"),
    ("sh", "Shell script - code execution risk"),
];

pub const UPLOAD_PARAM_NAMES: &[&str] = &[
    "file",
    "upload",
    "attachment",
    "document",
    "image",
    "photo",
    "avatar",
    "import",
    "data",
    "content",
    "media",
    "filedata",
    "uploadfile",
    "upload_file",
    "userfile",
    "picture",
    "thumbnail",
    "resume",
    "csv",
    "excel",
    "spreadsheet",
];

pub const UPLOAD_PATHS: &[&str] = &[
    "/upload",
    "/uploads",
    "/files",
    "/attachments",
    "/api/upload",
    "/api/files",
    "/api/import",
    "/api/attachment",
    "/api/media",
    "/import",
    "/file/upload",
    "/admin/upload",
    "/wp-content/uploads",
    "/static/uploads",
    "/tmp",
    "/temp",
    "/api/documents",
    "/documents",
];

pub const BYPASS_TECHNIQUES: &[(&str, &str)] = &[
    (".php.jpg", "Double extension bypass"),
    (".php.png", "Double extension bypass"),
    (".php%00.jpg", "Null byte injection bypass"),
    (".PhP", "Case variation bypass"),
    (".pHp", "Case variation bypass"),
    (".php5", "Alternative PHP extension"),
    (".phtml", "Alternative PHP extension"),
    (".pht", "Alternative PHP extension"),
    (".php.jpg", "Double extension with image"),
    (".asp;.jpg", "Semicolon bypass (IIS)"),
    (".aspx;.jpg", "Semicolon bypass (IIS)"),
    (".php:", "Colon stream bypass (Windows)"),
    (".php::$DATA", "NTFS stream bypass (Windows)"),
    (".CVD", "Case variation for dangerous ext"),
];

pub const UPLOAD_SUCCESS_INDICATORS: &[&str] = &[
    "uploaded successfully",
    "upload complete",
    "file uploaded",
    "upload success",
    "file received",
    "file saved",
    "saved to",
    "moved to",
    "upload_id",
    "file_path",
    "file_name",
    "file_url",
    "download_url",
    "file_size",
    "original_name",
    "stored in",
];

pub const UPLOAD_ERROR_INDICATORS: &[&str] = &[
    "file type not allowed",
    "invalid file type",
    "unsupported file format",
    "not a valid file",
    "file extension not allowed",
    "disallowed file type",
    "file type is not permitted",
    "only the following types are allowed",
    "mime type not allowed",
    "content-type not allowed",
    "upload failed",
    "could not process file",
    "security error",
    "virus detected",
    "malware detected",
];

fn find_upload_forms(html: &str) -> Vec<String> {
    let mut params = Vec::new();
    let html_lower = html.to_lowercase();

    let file_input_pattern = regex::Regex::new(r#"<input[^>]+type\s*=\s*["']file["'][^>]*name\s*=\s*["']([^"']+)["']"#).unwrap();
    for cap in file_input_pattern.captures_iter(&html_lower) {
        if let Some(name) = cap.get(1) {
            let param = name.as_str().to_string();
            if !params.contains(&param) {
                params.push(param);
            }
        }
    }

    let file_input_pattern2 = regex::Regex::new(r#"<input[^>]+name\s*=\s*["']([^"']+)["'][^>]*type\s*=\s*["']file["']"#).unwrap();
    for cap in file_input_pattern2.captures_iter(&html_lower) {
        if let Some(name) = cap.get(1) {
            let param = name.as_str().to_string();
            if !params.contains(&param) {
                params.push(param);
            }
        }
    }

    params
}

fn find_form_action(html: &str) -> Option<String> {
    let form_pattern = regex::Regex::new(r#"<form[^>]+action\s*=\s*["']([^"']+)["']"#).unwrap();
    form_pattern
        .captures(html)
        .and_then(|cap| cap.get(1))
        .map(|m| m.as_str().to_string())
}

#[allow(dead_code)]
fn is_upload_response_positive(body: &str) -> bool {
    let body_lower = body.to_lowercase();
    UPLOAD_SUCCESS_INDICATORS
        .iter()
        .any(|&indicator| body_lower.contains(indicator))
}

fn is_upload_rejected(body: &str) -> bool {
    let body_lower = body.to_lowercase();
    UPLOAD_ERROR_INDICATORS
        .iter()
        .any(|&indicator| body_lower.contains(indicator))
}

fn truncate_str(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        format!("{}...", &s[..max_len])
    }
}

async fn check_upload_endpoints(url: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();
    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return findings,
    };

    let base = format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""));

    for upload_path in UPLOAD_PATHS {
        let endpoint_url = format!("{}{}", base, upload_path);

        if let Ok(resp) = client.get(&endpoint_url).send().await {
            let status = resp.status().as_u16();
            if let Ok(body) = resp.text().await {
                if status == 200 || status == 301 || status == 302 {
                    let has_upload_form = body.to_lowercase().contains("file")
                        || body.to_lowercase().contains("upload")
                        || body.to_lowercase().contains("enctype");

                    if has_upload_form && body.len() > 50 {
                        findings.push(
                            Finding::new(
                                VulnerabilityType::SensitiveDataExposure,
                                Severity::Medium,
                                Confidence::Tentative,
                                format!("Upload endpoint discovered: {}", upload_path),
                                url.to_string(),
                                Evidence {
                                    request: format!("GET {}", endpoint_url),
                                    response: format!("{} - upload-related content", status),
                                    response_snippet: Some(truncate_str(&body, 500)),
                                    payload: None,
                                    highlighting: None,
                                },
                            )
                            .with_description(&format!(
                                "Upload endpoint '{}' was discovered (HTTP {}). \
                                 This endpoint may accept file uploads.",
                                upload_path, status
                            ))
                            .with_remediation(
                                "Restrict access to upload endpoints. \
                                 Implement file type validation, size limits, and content inspection. \
                                 Store uploads outside the web root.",
                            )
                            .with_cwe("CWE-434")
                            .with_cvss(5.0),
                        );
                    }
                }
            }
        }
    }

    findings
}

async fn check_page_upload_forms(url: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Ok(resp) = client.get(url).send().await {
        if let Ok(body) = resp.text().await {
            let upload_params = find_upload_forms(&body);

            if !upload_params.is_empty() {
                let form_action = find_form_action(&body).unwrap_or_else(|| url.to_string());

                findings.push(
                    Finding::new(
                        VulnerabilityType::SensitiveDataExposure,
                        Severity::Info,
                        Confidence::Firm,
                        format!("File upload form discovered ({} params)", upload_params.len()),
                        url.to_string(),
                        Evidence {
                            request: format!("GET {}", url),
                            response: format!("Upload form with params: {}", upload_params.join(", ")),
                            response_snippet: Some(truncate_str(&body, 500)),
                            payload: None,
                            highlighting: None,
                        },
                    )
                    .with_description(&format!(
                        "Page contains a file upload form with parameters: {}. \
                         Form action: {}. Testing for unrestricted upload bypass.",
                        upload_params.join(", "),
                        form_action
                    ))
                    .with_remediation(
                        "Validate file types on both client and server side. \
                         Use allow-lists (not deny-lists) for permitted extensions. \
                         Rename uploaded files. Store outside web root.",
                    )
                    .with_cwe("CWE-434")
                    .with_cvss(3.0),
                );

                for param in &upload_params {
                    for &(bypass_ext, technique) in BYPASS_TECHNIQUES.iter().take(5) {
                        let _dummy_content = "GIF89a<?php echo 'test'; ?>".to_string();
                        let test_url = format!("{}?{}=test{}", url, param, bypass_ext);

                        if let Ok(test_resp) = client.get(&test_url).send().await {
                            let test_status = test_resp.status().as_u16();
                            if test_status == 200 || test_status == 301 || test_status == 302 {
                                if let Ok(test_body) = test_resp.text().await {
                                    if !is_upload_rejected(&test_body) && !test_body.is_empty() {
                                        findings.push(
                                            Finding::new(
                                                VulnerabilityType::SensitiveDataExposure,
                                                Severity::High,
                                                Confidence::Tentative,
                                                format!("Upload bypass possible: {} on param '{}'", technique, param),
                                                url.to_string(),
                                                Evidence {
                                                    request: format!("GET {}?{}={}", url, param, bypass_ext),
                                                    response: format!("{} - {} not rejected", test_status, technique),
                                                    response_snippet: Some(truncate_str(&test_body, 300)),
                                                    payload: Some(bypass_ext.to_string()),
                                                    highlighting: None,
                                                },
                                            )
                                            .with_description(&format!(
                                                "Parameter '{}' may accept dangerous file type '{}' via {}. \
                                                 The server did not reject the request.",
                                                param, bypass_ext, technique
                                            ))
                                            .with_remediation(
                                                "Use allow-lists for permitted file types. \
                                                 Validate both extension AND content type. \
                                                 Inspect file content, not just the extension.",
                                            )
                                            .with_cwe("CWE-434")
                                            .with_cvss(8.0),
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    findings
}

async fn check_bypass_techniques(url: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();

    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return findings,
    };

    let base = format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""));

    for upload_path in &UPLOAD_PATHS[..5] {
        for &(bypass_ext, technique) in BYPASS_TECHNIQUES.iter().take(6) {
            let test_url = format!("{}{}?filename=test{}", base, upload_path, bypass_ext);

            if let Ok(resp) = client.get(&test_url).send().await {
                let status = resp.status().as_u16();
                if let Ok(body) = resp.text().await {
                    if status == 200 && !is_upload_rejected(&body) && !body.is_empty() {
                        let body_lower = body.to_lowercase();
                        if body_lower.contains("upload")
                            || body_lower.contains("file")
                            || body_lower.contains("saved")
                            || body_lower.contains("stored")
                        {
                            findings.push(
                                Finding::new(
                                    VulnerabilityType::SensitiveDataExposure,
                                    Severity::High,
                                    Confidence::Tentative,
                                    format!("Upload bypass via {} at {}", technique, upload_path),
                                    url.to_string(),
                                    Evidence {
                                        request: format!("GET {}?filename=test{}", test_url, bypass_ext),
                                        response: format!("{} - bypass not rejected", status),
                                        response_snippet: Some(truncate_str(&body, 300)),
                                        payload: Some(bypass_ext.to_string()),
                                        highlighting: None,
                                    },
                                )
                                .with_description(&format!(
                                    "Upload endpoint '{}' may accept '{}' via {}. \
                                     The server did not properly reject the dangerous extension.",
                                    upload_path, bypass_ext, technique
                                ))
                                .with_remediation(
                                    "Implement server-side file type validation using allow-lists. \
                                     Validate file content (magic bytes), not just extension. \
                                     Rename files on upload. Store outside web root.",
                                )
                                .with_cwe("CWE-434")
                                .with_cvss(8.0),
                            );
                            break;
                        }
                    }
                }
            }
        }
    }

    findings
}

#[async_trait]
impl VulnerabilityCheck for FileUploadCheck {
    fn name(&self) -> &str {
        "file_upload"
    }

    fn description(&self) -> &str {
        "Detects unrestricted file upload vulnerabilities and bypass techniques"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::SensitiveDataExposure]
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        findings.extend(check_page_upload_forms(url, client).await);
        findings.extend(check_upload_endpoints(url, client).await);
        findings.extend(check_bypass_techniques(url, client).await);

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_name() {
        assert_eq!(FileUploadCheck.name(), "file_upload");
    }

    #[test]
    fn check_description() {
        assert!(!FileUploadCheck.description().is_empty());
    }

    #[test]
    fn check_types() {
        let types = FileUploadCheck.vulnerability_types();
        assert_eq!(types.len(), 1);
        assert!(types.contains(&VulnerabilityType::SensitiveDataExposure));
    }

    #[test]
    fn check_no_params() {
        assert!(!FileUploadCheck.needs_params());
    }

    #[test]
    fn find_upload_forms_basic() {
        let html = r#"<form action="/upload"><input type="file" name="avatar"></form>"#;
        let params = find_upload_forms(html);
        assert_eq!(params, vec!["avatar"]);
    }

    #[test]
    fn find_upload_forms_multiple() {
        let html = r#"<input type="file" name="file1"><input type="file" name="file2">"#;
        let params = find_upload_forms(html);
        assert_eq!(params.len(), 2);
        assert!(params.contains(&"file1".to_string()));
        assert!(params.contains(&"file2".to_string()));
    }

    #[test]
    fn find_upload_forms_none() {
        let html = r#"<input type="text" name="username">"#;
        let params = find_upload_forms(html);
        assert!(params.is_empty());
    }

    #[test]
    fn find_upload_forms_name_before_type() {
        let html = r#"<input name="doc" type="file">"#;
        let params = find_upload_forms(html);
        assert_eq!(params, vec!["doc"]);
    }

    #[test]
    fn find_form_action_basic() {
        let html = r#"<form action="/api/upload" method="post">"#;
        let action = find_form_action(html);
        assert_eq!(action, Some("/api/upload".to_string()));
    }

    #[test]
    fn find_form_action_none() {
        let html = r#"<form method="post">"#;
        let action = find_form_action(html);
        assert!(action.is_none());
    }

    #[test]
    fn is_upload_response_positive_found() {
        assert!(is_upload_response_positive("File uploaded successfully!"));
        assert!(is_upload_response_positive("Upload complete. File saved to /tmp/"));
    }

    #[test]
    fn is_upload_response_positive_none() {
        assert!(!is_upload_response_positive("Hello world"));
        assert!(!is_upload_response_positive("404 Not Found"));
    }

    #[test]
    fn is_upload_rejected_found() {
        assert!(is_upload_rejected("File type not allowed"));
        assert!(is_upload_rejected("Invalid file type. Only images accepted."));
    }

    #[test]
    fn is_upload_rejected_none() {
        assert!(!is_upload_rejected("Upload successful"));
        assert!(!is_upload_rejected("Hello world"));
    }

    #[test]
    fn dangerous_extensions_include_php() {
        let php_exts: Vec<&str> = DANGEROUS_EXTENSIONS
            .iter()
            .filter(|(ext, _)| ext.starts_with("php") || *ext == "phtml")
            .map(|(ext, _)| *ext)
            .collect();
        assert!(php_exts.len() >= 5);
    }

    #[test]
    fn dangerous_extensions_include_jsp() {
        assert!(DANGEROUS_EXTENSIONS.iter().any(|(ext, _)| *ext == "jsp"));
    }

    #[test]
    fn dangerous_extensions_include_asp() {
        assert!(DANGEROUS_EXTENSIONS.iter().any(|(ext, _)| *ext == "asp"));
    }

    #[test]
    fn upload_param_names_include_file() {
        assert!(UPLOAD_PARAM_NAMES.contains(&"file"));
    }

    #[test]
    fn upload_param_names_include_upload() {
        assert!(UPLOAD_PARAM_NAMES.contains(&"upload"));
    }

    #[test]
    fn upload_paths_include_common() {
        assert!(UPLOAD_PATHS.contains(&"/upload"));
        assert!(UPLOAD_PATHS.contains(&"/api/upload"));
    }

    #[test]
    fn bypass_techniques_include_double_ext() {
        assert!(BYPASS_TECHNIQUES.iter().any(|(_, desc)| desc.contains("Double extension")));
    }

    #[test]
    fn bypass_techniques_include_null_byte() {
        assert!(BYPASS_TECHNIQUES.iter().any(|(_, desc)| desc.contains("Null byte")));
    }

    #[test]
    fn success_indicators_count() {
        assert!(UPLOAD_SUCCESS_INDICATORS.len() >= 10);
    }

    #[test]
    fn error_indicators_count() {
        assert!(UPLOAD_ERROR_INDICATORS.len() >= 10);
    }

    #[test]
    fn dangerous_extensions_have_descriptions() {
        for &(ext, desc) in DANGEROUS_EXTENSIONS {
            assert!(!desc.is_empty(), "Extension '{}' has empty description", ext);
        }
    }
}
