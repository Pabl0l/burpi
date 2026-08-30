# Fase 4: Scanner Automático de Vulnerabilidades

## Objetivo

Implementar el motor de escaneo automático con un sistema de checks extensible (trait-based). Incluye checks para XSS, SQL Injection, Open Redirect, Security Headers, e Information Disclosure.

---

## Arquitectura

```
┌─────────────────────────────────────────────────────────────┐
│                    Scanner Engine                             │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐   │
│  │                  Check Registry                       │   │
│  │                                                       │   │
│  │  ┌─────┐ ┌─────┐ ┌─────────┐ ┌─────────┐ ┌───────┐ │   │
│  │  │ XSS │ │SQLi │ │Redirect │ │ Headers │ │ Info  │ │   │
│  │  │     │ │     │ │         │ │         │ │ Disc  │ │   │
│  │  └─────┘ └─────┘ └─────────┘ └─────────┘ └───────┘ │   │
│  └──────────────────────────────────────────────────────┘   │
│                          │                                    │
│                          ▼                                    │
│  ┌──────────────────────────────────────────────────────┐   │
│  │                  Scan Runner                          │   │
│  │                                                       │   │
│  │  • URL Discovery (crawling básico)                    │   │
│  │  • Parameter Detection                                │   │
│  │  • Concurrent Check Execution                         │   │
│  │  • Rate Limiting                                      │   │
│  └──────────────────────────────────────────────────────┘   │
│                          │                                    │
│                          ▼                                    │
│  ┌──────────────────────────────────────────────────────┐   │
│  │                  Finding Model                        │   │
│  │                                                       │   │
│  │  • Vulnerability type                                 │   │
│  │  • Severity (Critical/High/Medium/Low/Info)           │   │
│  │  • Evidence (request/response)                        │   │
│  │  • Remediation advice                                 │   │
│  └──────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

---

## Plan de Implementación

### 4.1 Finding Model (`src/core/scanner/findings.rs`)

```rust
use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};
use uuid::Uuid;

pub type FindingId = Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub vulnerability_type: VulnerabilityType,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub description: String,
    pub url: String,
    pub parameter: Option<String>,
    pub evidence: Evidence,
    pub remediation: String,
    pub references: Vec<String>,
    pub timestamp: DateTime<Utc>,
    pub cvss_score: Option<f64>,
    pub cwe_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum VulnerabilityType {
    XssReflected,
    XssStored,
    XssDom,
    SqlInjection,
    SqlInjectionBlind,
    SqlInjectionTime,
    OpenRedirect,
    MissingSecurityHeader,
    InformationDisclosure,
    DirectoryListing,
    BackupFileExposed,
    DebugModeEnabled,
    SensitiveDataExposure,
}

impl std::fmt::Display for VulnerabilityType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::XssReflected => write!(f, "Reflected XSS"),
            Self::XssStored => write!(f, "Stored XSS"),
            Self::XssDom => write!(f, "DOM XSS"),
            Self::SqlInjection => write!(f, "SQL Injection"),
            Self::SqlInjectionBlind => write!(f, "Blind SQL Injection"),
            Self::SqlInjectionTime => write!(f, "Time-based SQL Injection"),
            Self::OpenRedirect => write!(f, "Open Redirect"),
            Self::MissingSecurityHeader => write!(f, "Missing Security Header"),
            Self::InformationDisclosure => write!(f, "Information Disclosure"),
            Self::DirectoryListing => write!(f, "Directory Listing"),
            Self::BackupFileExposed => write!(f, "Backup File Exposed"),
            Self::DebugModeEnabled => write!(f, "Debug Mode Enabled"),
            Self::SensitiveDataExposure => write!(f, "Sensitive Data Exposure"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, PartialOrd, Eq, Ord)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Critical => write!(f, "CRITICAL"),
            Self::High => write!(f, "HIGH"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::Low => write!(f, "LOW"),
            Self::Info => write!(f, "INFO"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Confidence {
    Certain,
    Firm,
    Tentative,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub request: String,
    pub response: String,
    pub response_snippet: Option<String>,
    pub payload: Option<String>,
    pub highlighting: Option<String>,
}

impl Finding {
    pub fn new(
        vulnerability_type: VulnerabilityType,
        severity: Severity,
        confidence: Confidence,
        title: String,
        url: String,
        evidence: Evidence,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            vulnerability_type,
            severity,
            confidence,
            title,
            description: String::new(),
            url,
            parameter: None,
            evidence,
            remediation: String::new(),
            references: Vec::new(),
            timestamp: Utc::now(),
            cvss_score: None,
            cwe_id: None,
        }
    }

    pub fn with_description(mut self, desc: &str) -> Self {
        self.description = desc.to_string();
        self
    }

    pub fn with_parameter(mut self, param: &str) -> Self {
        self.parameter = Some(param.to_string());
        self
    }

    pub fn with_remediation(mut self, rem: &str) -> Self {
        self.remediation = rem.to_string();
        self
    }

    pub fn with_cwe(mut self, cwe: &str) -> Self {
        self.cwe_id = Some(cwe.to_string());
        self
    }

    pub fn with_cvss(mut self, score: f64) -> Self {
        self.cvss_score = Some(score);
        self
    }
}
```

### 4.2 Check Trait (`src/core/scanner/checks/mod.rs`)

```rust
use async_trait::async_trait;
use crate::shared::error::BurpResult;
use crate::shared::http_types::HttpRequest;
use super::findings::Finding;

pub mod xss;
pub mod sqli;
pub mod redirect;
pub mod headers;
pub mod info_disc;

/// Trait que todo check de vulnerabilidad debe implementar
#[async_trait]
pub trait VulnerabilityCheck: Send + Sync {
    /// Nombre del check
    fn name(&self) -> &str;
    
    /// Descripción del check
    fn description(&self) -> &str;
    
    /// Vulnerabilidades que detecta este check
    fn vulnerability_types(&self) -> Vec<super::findings::VulnerabilityType>;
    
    /// Ejecutar el check contra una URL
    async fn check(&self, url: &str, client: &reqwest::Client) -> BurpResult<Vec<Finding>>;
    
    /// Si el check necesita parámetros detectados
    fn needs_params(&self) -> bool {
        false
    }
    
    /// Ejecutar el check con parámetros detectados
    async fn check_with_params(
        &self,
        url: &str,
        params: &[String],
        client: &reqwest::Client,
    ) -> BurpResult<Vec<Finding>> {
        self.check(url, client).await
    }
}

/// Registry de checks disponibles
pub struct CheckRegistry {
    checks: Vec<Box<dyn VulnerabilityCheck>>,
}

impl CheckRegistry {
    pub fn new() -> Self {
        let mut registry = Self { checks: Vec::new() };
        registry.register_defaults();
        registry
    }

    fn register_defaults(&mut self) {
        self.register(Box::new(xss::XssCheck));
        self.register(Box::new(sqli::SqlInjectionCheck));
        self.register(Box::new(redirect::OpenRedirectCheck));
        self.register(Box::new(headers::SecurityHeadersCheck));
        self.register(Box::new(info_disc::InfoDisclosureCheck));
    }

    pub fn register(&mut self, check: Box<dyn VulnerabilityCheck>) {
        self.checks.push(check);
    }

    pub fn get_enabled(&self, enabled_names: &[String]) -> Vec<&dyn VulnerabilityCheck> {
        self.checks.iter()
            .filter(|c| enabled_names.iter().any(|n| n == c.name()))
            .map(|c| c.as_ref())
            .collect()
    }

    pub fn list_checks(&self) -> Vec<(&str, &str)> {
        self.checks.iter().map(|c| (c.name(), c.description())).collect()
    }
}

impl Default for CheckRegistry {
    fn default() -> Self {
        Self::new()
    }
}
```

### 4.3 XSS Check (`src/core/scanner/checks/xss.rs`)

```rust
use async_trait::async_trait;
use reqwest::Client;
use crate::shared::error::BurpResult;
use crate::shared::http_types::HttpRequest;
use super::super::findings::{Finding, VulnerabilityType, Severity, Confidence, Evidence};
use super::VulnerabilityCheck;

pub struct XssCheck;

const XSS_PAYLOADS: &[(&str, &str)] = &[
    // Basic payloads
    ("<script>alert('XSS')</script>", "Basic script tag"),
    ("<img src=x onerror=alert('XSS')>", "Image onerror"),
    ("<svg onload=alert('XSS')>", "SVG onload"),
    ("javascript:alert('XSS')", "JavaScript URI"),
    ("<body onload=alert('XSS')>", "Body onload"),
    // Event handlers
    ("\" onmouseover=\"alert('XSS')\"", "Onmouseover attribute"),
    ("' onmouseover='alert('XSS')'", "Onmouseover attribute (single quote)"),
    // Encoded payloads
    ("%3Cscript%3Ealert('XSS')%3C/script%3E", "URL encoded script tag"),
    ("&lt;script&gt;alert('XSS')&lt;/script&gt;", "HTML entity encoded"),
    // Polyglots
    ("jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcLiCk=alert() )//", "Polyglot XSS"),
    // Filter bypass
    ("<scr<script>ipt>alert('XSS')</scr</script>ipt>", "Double tag bypass"),
    ("<SCRIPT>alert('XSS')</SCRIPT>", "Uppercase tags"),
    ("<ScRiPt>alert('XSS')</ScRiPt>", "Mixed case tags"),
];

#[async_trait]
impl VulnerabilityCheck for XssCheck {
    fn name(&self) -> &str {
        "xss"
    }

    fn description(&self) -> &str {
        "Detects reflected Cross-Site Scripting (XSS) vulnerabilities"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::XssReflected]
    }

    fn needs_params(&self) -> bool {
        true
    }

    async fn check_with_params(
        &self,
        url: &str,
        params: &[String],
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        for param in params {
            for (payload, desc) in XSS_PAYLOADS {
                let mut test_url = url::Url::parse(url)
                    .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;
                
                test_url.query_pairs_mut().append_pair(param, payload);
                
                let response = client.get(test_url.as_str()).send().await;
                
                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    let body = resp.text().await.unwrap_or_default();
                    
                    // Check if payload is reflected
                    if body.contains(payload) {
                        let finding = Finding::new(
                            VulnerabilityType::XssReflected,
                            Severity::High,
                            Confidence::Firm,
                            format!("Reflected XSS in parameter '{}'", param),
                            url.to_string(),
                            Evidence {
                                request: format!("GET {}?{}={}", url, param, payload),
                                response: format!("{} {}", status, &body[..body.len().min(500)]),
                                response_snippet: find_reflection(&body, payload),
                                payload: Some(payload.to_string()),
                                highlighting: Some(payload.to_string()),
                            },
                        )
                        .with_parameter(param)
                        .with_description(&format!(
                            "The parameter '{}' reflects the input without proper sanitization. {}",
                            param, desc
                        ))
                        .with_remediation(
                            "Encode all user input before rendering in HTML. \
                             Use Content Security Policy headers. \
                             Validate and sanitize input on both client and server side."
                        )
                        .with_cwe("CWE-79")
                        .with_cvss(6.1);
                        
                        findings.push(finding);
                    }
                }
            }
        }

        Ok(findings)
    }

    async fn check(&self, _url: &str, _client: &Client) -> BurpResult<Vec<Finding>> {
        Ok(Vec::new())
    }
}

fn find_reflection(body: &str, payload: &str) -> Option<String> {
    if let Some(pos) = body.find(payload) {
        let start = pos.saturating_sub(50);
        let end = (pos + payload.len() + 50).min(body.len());
        Some(format!("...{}...", &body[start..end]))
    } else {
        None
    }
}
```

### 4.4 SQL Injection Check (`src/core/scanner/checks/sqli.rs`)

```rust
use async_trait::async_trait;
use reqwest::Client;
use crate::shared::error::BurpResult;
use super::super::findings::{Finding, VulnerabilityType, Severity, Confidence, Evidence};
use super::VulnerabilityCheck;

pub struct SqlInjectionCheck;

const SQLI_ERROR_PAYLOADS: &[(&str, &str, &[&str])] = &[
    // Basic error-based
    ("'", "Single quote", &["sql", "mysql", "syntax", "error", "query", "warning"]),
    ("' OR '1'='1", "OR tautology", &["sql", "mysql", "syntax", "error", "query"]),
    ("1' OR 1=1 --", "Comment bypass", &["sql", "mysql", "syntax", "error", "query"]),
    ("1' UNION SELECT NULL--", "UNION SELECT", &["sql", "mysql", "syntax", "error", "query"]),
    // Time-based blind
    ("' OR SLEEP(5)--", "MySQL SLEEP", &[]), // Will check timing
    ("'; WAITFOR DELAY '0:0:5'--", "MSSQL WAITFOR", &[]), // Will check timing
    ("' OR pg_sleep(5)--", "PostgreSQL pg_sleep", &[]), // Will check timing
    // Boolean-based blind
    ("' AND 1=1--", "True condition", &[]),
    ("' AND 1=2--", "False condition", &[]),
];

const SQLI_ERROR_SIGNATURES: &[&str] = &[
    "you have an error in your sql syntax",
    "mysql_fetch",
    "mysql_num_rows",
    "pg_query",
    "pg_exec",
    "sqlite3::",
    "ORA-01756",
    "Microsoft OLE DB",
    "ODBC SQL Server",
    "Unclosed quotation mark",
    "quoted string not properly terminated",
    "SQL command not properly ended",
    "sql error",
    "syntax error",
    "unexpected end of SQL command",
    "Invalid column name",
    "Column count doesn't match",
];

#[async_trait]
impl VulnerabilityCheck for SqlInjectionCheck {
    fn name(&self) -> &str {
        "sqli"
    }

    fn description(&self) -> &str {
        "Detects SQL Injection vulnerabilities (error-based, blind, time-based)"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![
            VulnerabilityType::SqlInjection,
            VulnerabilityType::SqlInjectionBlind,
            VulnerabilityType::SqlInjectionTime,
        ]
    }

    fn needs_params(&self) -> bool {
        true
    }

    async fn check_with_params(
        &self,
        url: &str,
        params: &[String],
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        // First, get baseline response
        let baseline = get_baseline(url, client).await;
        let baseline_length = baseline.len();

        for param in params {
            // Error-based detection
            for (payload, desc, error_keywords) in SQLI_ERROR_PAYLOADS {
                let mut test_url = url::Url::parse(url)
                    .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;
                
                test_url.query_pairs_mut().append_pair(param, payload);
                
                let start = std::time::Instant::now();
                let response = client.get(test_url.as_str()).send().await;
                let elapsed = start.elapsed();
                
                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    let body = resp.text().await.unwrap_or_default();
                    let body_lower = body.to_lowercase();
                    
                    // Check for time-based injection
                    if payload.contains("SLEEP") || payload.contains("WAITFOR") || payload.contains("pg_sleep") {
                        if elapsed.as_secs() >= 4 {
                            findings.push(Finding::new(
                                VulnerabilityType::SqlInjectionTime,
                                Severity::Critical,
                                Confidence::Firm,
                                format!("Time-based SQL Injection in parameter '{}'", param),
                                url.to_string(),
                                Evidence {
                                    request: format!("GET {}?{}={}", url, param, payload),
                                    response: format!("Response time: {}ms (baseline: ~0ms)", elapsed.as_millis()),
                                    response_snippet: None,
                                    payload: Some(payload.to_string()),
                                    highlighting: None,
                                },
                            )
                            .with_parameter(param)
                            .with_description(&format!(
                                "The parameter '{}' is vulnerable to time-based blind SQL injection. \
                                 Response was delayed by {}ms after injecting '{}'.",
                                param, elapsed.as_millis(), desc
                            ))
                            .with_remediation(
                                "Use parameterized queries (prepared statements). \
                                 Never concatenate user input into SQL queries. \
                                 Implement input validation."
                            )
                            .with_cwe("CWE-89")
                            .with_cvss(9.8));
                            continue;
                        }
                    }
                    
                    // Check for error-based injection
                    let has_error_keyword = error_keywords.iter()
                        .any(|kw| body_lower.contains(kw));
                    let has_sql_error = SQLI_ERROR_SIGNATURES.iter()
                        .any(|sig| body_lower.contains(sig));
                    
                    if has_error_keyword || has_sql_error {
                        let error_snippet = extract_error_snippet(&body);
                        
                        findings.push(Finding::new(
                            VulnerabilityType::SqlInjection,
                            Severity::Critical,
                            Confidence::Firm,
                            format!("SQL Injection in parameter '{}'", param),
                            url.to_string(),
                            Evidence {
                                request: format!("GET {}?{}={}", url, param, payload),
                                response: format!("{} {}", status, error_snippet),
                                response_snippet: Some(error_snippet),
                                payload: Some(payload.to_string()),
                                highlighting: None,
                            },
                        )
                        .with_parameter(param)
                        .with_description(&format!(
                            "The parameter '{}' is vulnerable to error-based SQL injection. \
                             Error message: {}",
                            param, desc
                        ))
                        .with_remediation(
                            "Use parameterized queries (prepared statements). \
                             Implement proper error handling that doesn't expose SQL errors. \
                             Use an ORM or query builder."
                        )
                        .with_cwe("CWE-89")
                        .with_cvss(9.8));
                    }
                }
            }

            // Boolean-based blind detection
            let true_response = send_with_param(url, param, "' AND 1=1--", client).await;
            let false_response = send_with_param(url, param, "' AND 1=2--", client).await;
            
            if let (Some(true_body), Some(false_body)) = (true_response, false_response) {
                if true_body != false_body && true_body.len() != false_body.len() {
                    let length_diff = (true_body.len() as f64 - false_body.len() as f64).abs();
                    if length_diff > 10.0 {
                        findings.push(Finding::new(
                            VulnerabilityType::SqlInjectionBlind,
                            Severity::High,
                            Confidence::Tentative,
                            format!("Boolean-based blind SQL Injection in parameter '{}'", param),
                            url.to_string(),
                            Evidence {
                                request: format!("GET {}?{}=' AND 1=1--", url, param),
                                response: format!("True response length: {}, False response length: {}", 
                                    true_body.len(), false_body.len()),
                                response_snippet: None,
                                payload: Some("' AND 1=1--".to_string()),
                                highlighting: None,
                            },
                        )
                        .with_parameter(param)
                        .with_remediation("Use parameterized queries.")
                        .with_cwe("CWE-89")
                        .with_cvss(8.6));
                    }
                }
            }
        }

        Ok(findings)
    }

    async fn check(&self, _url: &str, _client: &Client) -> BurpResult<Vec<Finding>> {
        Ok(Vec::new())
    }
}

async fn get_baseline(url: &str, client: &Client) -> String {
    client.get(url).send().await
        .and_then(|r| r.text())
        .unwrap_or_default()
}

async fn send_with_param(url: &str, param: &str, payload: &str, client: &Client) -> Option<String> {
    let mut test_url = url::Url::parse(url).ok()?;
    test_url.query_pairs_mut().append_pair(param, payload);
    
    client.get(test_url.as_str()).send().await.ok()?.text().await.ok()
}

fn extract_error_snippet(body: &str) -> String {
    let lines: Vec<&str> = body.lines().collect();
    for line in &lines {
        let lower = line.to_lowercase();
        if SQLI_ERROR_SIGNATURES.iter().any(|sig| lower.contains(sig)) {
            return line.trim().to_string();
        }
    }
    body.chars().take(200).collect()
}
```

### 4.5 Open Redirect Check (`src/core/scanner/checks/redirect.rs`)

```rust
use async_trait::async_trait;
use reqwest::Client;
use crate::shared::error::BurpResult;
use super::super::findings::{Finding, VulnerabilityType, Severity, Confidence, Evidence};
use super::VulnerabilityCheck;

pub struct OpenRedirectCheck;

const REDIRECT_PAYLOADS: &[&str] = &[
    "https://evil.com",
    "//evil.com",
    "https://evil.com%00.example.com",
    "https://evil.com%0d%0aLocation:%20evil.com",
    "/\\evil.com",
    "https://evil.com@trusted.com",
    "https://trusted.com.evil.com",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
];

const REDIRECT_PARAMS: &[&str] = &[
    "url", "redirect", "return", "return_to", "next", "continue",
    "dest", "destination", "redir", "redirect_url", "redirect_uri",
    "return_url", "go", "goto", "out", "view", "to", "link",
];

#[async_trait]
impl VulnerabilityCheck for OpenRedirectCheck {
    fn name(&self) -> &str {
        "redirect"
    }

    fn description(&self) -> &str {
        "Detects Open Redirect vulnerabilities"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::OpenRedirect]
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();
        let parsed_url = url::Url::parse(url)
            .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;
        let original_host = parsed_url.host_str().unwrap_or("");

        // Check existing parameters
        for (param, _) in parsed_url.query_pairs() {
            for payload in REDIRECT_PAYLOADS {
                let mut test_url = parsed_url.clone();
                test_url.query_pairs_mut().append_pair(&param, payload);
                
                let response = client.get(test_url.as_str())
                    .redirect(reqwest::redirect::Policy::none())
                    .send()
                    .await;
                
                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    if status == 301 || status == 302 || status == 303 || status == 307 || status == 308 {
                        if let Some(location) = resp.headers().get("location") {
                            let location_str = location.to_str().unwrap_or("");
                            if is_external_redirect(location_str, original_host) {
                                findings.push(Finding::new(
                                    VulnerabilityType::OpenRedirect,
                                    Severity::Medium,
                                    Confidence::Firm,
                                    format!("Open Redirect via parameter '{}'", param),
                                    url.to_string(),
                                    Evidence {
                                        request: format!("GET {}?{}={}", url, param, payload),
                                        response: format!("{} Location: {}", status, location_str),
                                        response_snippet: Some(format!("Redirects to: {}", location_str)),
                                        payload: Some(payload.to_string()),
                                        highlighting: Some(location_str.to_string()),
                                    },
                                )
                                .with_parameter(&param)
                                .with_description(&format!(
                                    "The application redirects to '{}' based on user input in '{}'. \
                                     An attacker could use this to redirect users to malicious sites.",
                                    location_str, param
                                ))
                                .with_remediation(
                                    "Validate redirect URLs against a whitelist of allowed domains. \
                                     Use relative URLs or internal redirect identifiers instead of user-supplied URLs."
                                )
                                .with_cwe("CWE-601")
                                .with_cvss(6.1));
                            }
                        }
                    }
                }
            }
        }

        // Check common redirect parameters
        for param in REDIRECT_PARAMS {
            if parsed_url.query_pairs().any(|(k, _)| k == param) {
                continue; // Already tested
            }
            
            for payload in &REDIRECT_PAYLOADS[0..3] { // Test top 3 payloads only
                let mut test_url = parsed_url.clone();
                test_url.query_pairs_mut().append_pair(param, payload);
                
                let response = client.get(test_url.as_str())
                    .redirect(reqwest::redirect::Policy::none())
                    .send()
                    .await;
                
                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    if status == 301 || status == 302 || status == 307 {
                        if let Some(location) = resp.headers().get("location") {
                            let location_str = location.to_str().unwrap_or("");
                            if is_external_redirect(location_str, original_host) {
                                findings.push(Finding::new(
                                    VulnerabilityType::OpenRedirect,
                                    Severity::Medium,
                                    Confidence::Tentative,
                                    format!("Potential Open Redirect via parameter '{}'", param),
                                    url.to_string(),
                                    Evidence {
                                        request: format!("GET {}?{}={}", url, param, payload),
                                        response: format!("{} Location: {}", status, location_str),
                                        response_snippet: None,
                                        payload: Some(payload.to_string()),
                                        highlighting: None,
                                    },
                                )
                                .with_parameter(param)
                                .with_remediation("Validate redirect URLs against a whitelist.")
                                .with_cwe("CWE-601")
                                .with_cvss(6.1));
                                break; // One finding per parameter is enough
                            }
                        }
                    }
                }
            }
        }

        Ok(findings)
    }
}

fn is_external_redirect(location: &str, original_host: &str) -> bool {
    if location.starts_with("//") && !location.starts_with(&format!("//{}", original_host)) {
        return true;
    }
    
    if let Ok(parsed) = url::Url::parse(location) {
        if let Some(host) = parsed.host_str() {
            return host != original_host;
        }
    }
    
    location.starts_with("javascript:") || location.starts_with("data:")
}
```

### 4.6 Security Headers Check (`src/core/scanner/checks/headers.rs`)

```rust
use async_trait::async_trait;
use reqwest::Client;
use crate::shared::error::BurpResult;
use super::super::findings::{Finding, VulnerabilityType, Severity, Confidence, Evidence};
use super::VulnerabilityCheck;

pub struct SecurityHeadersCheck;

struct HeaderCheck {
    name: &'static str,
    recommended_value: &'static str,
    severity: Severity,
    description: &'static str,
    cwe: &'static str,
    cvss: f64,
}

const HEADER_CHECKS: &[HeaderCheck] = &[
    HeaderCheck {
        name: "strict-transport-security",
        recommended_value: "max-age=31536000; includeSubDomains; preload",
        severity: Severity::High,
        description: "Missing HSTS header. This allows downgrade attacks to HTTP.",
        cwe: "CWE-319",
        cvss: 7.5,
    },
    HeaderCheck {
        name: "content-security-policy",
        recommended_value: "default-src 'self'",
        severity: Severity::High,
        description: "Missing CSP header. This increases exposure to XSS attacks.",
        cwe: "CWE-693",
        cvss: 6.1,
    },
    HeaderCheck {
        name: "x-content-type-options",
        recommended_value: "nosniff",
        severity: Severity::Medium,
        description: "Missing X-Content-Type-Options header. Browsers may MIME-sniff responses.",
        cwe: "CWE-693",
        cvss: 5.0,
    },
    HeaderCheck {
        name: "x-frame-options",
        recommended_value: "DENY",
        severity: Severity::Medium,
        description: "Missing X-Frame-Options header. Page may be framed (clickjacking).",
        cwe: "CWE-1021",
        cvss: 5.0,
    },
    HeaderCheck {
        name: "x-xss-protection",
        recommended_value: "1; mode=block",
        severity: Severity::Low,
        description: "Missing X-XSS-Protection header.",
        cwe: "CWE-79",
        cvss: 3.0,
    },
    HeaderCheck {
        name: "referrer-policy",
        recommended_value: "strict-origin-when-cross-origin",
        severity: Severity::Low,
        description: "Missing Referrer-Policy header. May leak sensitive URL information.",
        cwe: "CWE-200",
        cvss: 3.0,
    },
    HeaderCheck {
        name: "permissions-policy",
        recommended_value: "geolocation=(), camera=(), microphone=()",
        severity: Severity::Low,
        description: "Missing Permissions-Policy header.",
        cwe: "CWE-693",
        cvss: 3.0,
    },
];

#[async_trait]
impl VulnerabilityCheck for SecurityHeadersCheck {
    fn name(&self) -> &str {
        "headers"
    }

    fn description(&self) -> &str {
        "Audits security-related HTTP headers"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::MissingSecurityHeader]
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();
        
        let response = client.get(url).send().await?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        
        for check in HEADER_CHECKS {
            let header_value = headers.get(check.name).and_then(|v| v.to_str().ok());
            
            match header_value {
                None => {
                    // Header is missing
                    findings.push(Finding::new(
                        VulnerabilityType::MissingSecurityHeader,
                        check.severity.clone(),
                        Confidence::Certain,
                        format!("Missing header: {}", check.name),
                        url.to_string(),
                        Evidence {
                            request: format!("GET {}", url),
                            response: format!("{} (header '{}' not present)", status, check.name),
                            response_snippet: None,
                            payload: None,
                            highlighting: None,
                        },
                    )
                    .with_description(check.description)
                    .with_remediation(&format!(
                        "Add the header '{}' with value: {}",
                        check.name, check.recommended_value
                    ))
                    .with_cwe(check.cwe)
                    .with_cvss(check.cvss));
                }
                Some(value) => {
                    // Header exists but might have weak value
                    if check.name == "x-xss-protection" && value == "0" {
                        // X-XSS-Protection: 0 is actually recommended in modern apps
                        // with CSP, so we might skip this or mark as Info
                    }
                    if check.name == "x-frame-options" && value == "ALLOWALL" {
                        findings.push(Finding::new(
                            VulnerabilityType::MissingSecurityHeader,
                            Severity::Medium,
                            Confidence::Certain,
                            format!("Weak header value: {}", check.name),
                            url.to_string(),
                            Evidence {
                                request: format!("GET {}", url),
                                response: format!("{} {} = {}", status, check.name, value),
                                response_snippet: Some(format!("Current value: {}", value)),
                                payload: None,
                                highlighting: Some(value.to_string()),
                            },
                        )
                        .with_description(&format!(
                            "The header '{}' has a weak value '{}'. Recommended: {}",
                            check.name, value, check.recommended_value
                        ))
                        .with_remediation(&format!(
                            "Update '{}' to: {}",
                            check.name, check.recommended_value
                        ))
                        .with_cwe(check.cwe)
                        .with_cvss(check.cvss));
                    }
                }
            }
        }

        Ok(findings)
    }
}
```

### 4.7 Information Disclosure Check (`src/core/scanner/checks/info_disc.rs`)

```rust
use async_trait::async_trait;
use reqwest::Client;
use crate::shared::error::BurpResult;
use super::super::findings::{Finding, VulnerabilityType, Severity, Confidence, Evidence};
use super::VulnerabilityCheck;

pub struct InfoDisclosureCheck;

const INFO_PATHS: &[(&str, &str, Severity)] = &[
    ("/.env", "Environment file", Severity::Critical),
    ("/.git/config", "Git configuration", Severity::High),
    ("/.git/HEAD", "Git HEAD reference", Severity::High),
    ("/server-status", "Apache server status", Severity::Medium),
    ("/server-info", "Apache server info", Severity::Medium),
    ("/phpinfo.php", "PHP info page", Severity::Medium),
    ("/.htaccess", "Apache .htaccess file", Severity::High),
    ("/.htpasswd", "Apache .htpasswd file", Severity::Critical),
    ("/wp-config.php.bak", "WordPress config backup", Severity::Critical),
    ("/config.php.bak", "PHP config backup", Severity::Critical),
    ("/database.yml", "Database configuration", Severity::Critical),
    ("/.DS_Store", "macOS directory metadata", Severity::Low),
    ("/Thumbs.db", "Windows thumbnail cache", Severity::Info),
    ("/crossdomain.xml", "Flash cross-domain policy", Severity::Low),
    ("/WEB-INF/web.xml", "Java web app config", Severity::High),
    ("/WEB-INF/classes/application.properties", "Java app properties", Severity::Critical),
    ("/.svn/entries", "SVN metadata", Severity::Medium),
    ("/.hg/dirstate", "Mercurial metadata", Severity::Medium),
    ("/backup.zip", "Backup archive", Severity::High),
    ("/dump.sql", "SQL dump file", Severity::Critical),
    ("/api/swagger.json", "API documentation", Severity::Medium),
    ("/graphql", "GraphQL endpoint", Severity::Medium),
];

const VERSION_PATTERNS: &[(&str, &str)] = &[
    (r#"Server:\s*Apache/[\d.]+"#, "Apache version"),
    (r#"Server:\s*nginx/[\d.]+"#, "Nginx version"),
    (r#"X-Powered-By:\s*PHP/[\d.]+"#, "PHP version"),
    (r#"X-AspNet-Version:\s*[\d.]+"#, "ASP.NET version"),
    (r#"X-Generator:\s*WordPress"#, "WordPress detected"),
    (r#"X-Generator:\s*Drupal"#, "Drupal detected"),
];

const ERROR_PATTERNS: &[(&str, &str)] = &[
    ("Stack trace", "Stack trace exposed"),
    ("Exception", "Exception details exposed"),
    ("Debug:", "Debug output exposed"),
    ("Warning:", "Warning message exposed"),
    ("Fatal error", "Fatal error exposed"),
    ("traceback", "Python traceback exposed"),
    ("at line", "Line number exposed"),
    ("on line", "Line number exposed"),
];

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
        let base_url = format!("{}://{}", parsed_url.scheme(), parsed_url.host_str().unwrap_or(""));

        // Check for exposed files
        for (path, desc, severity) in INFO_PATHS {
            let test_url = format!("{}{}", base_url, path);
            
            if let Ok(response) = client.get(&test_url).send().await {
                let status = response.status().as_u16();
                let body = response.text().await.unwrap_or_default();
                
                if status == 200 && !body.is_empty() && !is_error_page(&body) {
                    findings.push(Finding::new(
                        VulnerabilityType::BackupFileExposed,
                        severity.clone(),
                        Confidence::Certain,
                        format!("Exposed file: {}", desc),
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
                        path
                    ))
                    .with_remediation(&format!(
                        "Remove or restrict access to '{}'. Add access controls in your web server configuration.",
                        path
                    ))
                    .with_cwe("CWE-538"));
                }
            }
        }

        // Check response headers for version info
        if let Ok(response) = client.get(url).send().await {
            let headers = response.headers().clone();
            let body = response.text().await.unwrap_or_default();
            
            // Check for version disclosure in headers
            for (header_name, header_value) in headers.iter() {
                let header_str = format!("{}: {}", header_name, header_value);
                for (pattern, desc) in VERSION_PATTERNS {
                    if regex::Regex::new(pattern)
                        .map(|re| re.is_match(&header_str))
                        .unwrap_or(false) 
                    {
                        findings.push(Finding::new(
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
                        .with_cwe("CWE-200"));
                    }
                }
            }

            // Check for error messages in response
            for (pattern, desc) in ERROR_PATTERNS {
                if body.to_lowercase().contains(&pattern.to_lowercase()) {
                    findings.push(Finding::new(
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
                    .with_remediation("Disable debug mode in production. Implement proper error handling.")
                    .with_cwe("CWE-200")
                    .with_cvss(5.3));
                    break; // One finding per type
                }
            }

            // Check for directory listing
            if body.contains("Index of /") && body.contains("<pre>") {
                findings.push(Finding::new(
                    VulnerabilityType::DirectoryListing,
                    Severity::Medium,
                    Confidence::Certain,
                    "Directory listing enabled".to_string(),
                    url.to_string(),
                    Evidence {
                        request: format!("GET {}", url),
                        response: format!("{} (directory listing detected)", response.status()),
                        response_snippet: Some(body.chars().take(500).collect()),
                        payload: None,
                        highlighting: Some("Index of /".to_string()),
                    },
                )
                .with_remediation("Disable directory listing in your web server configuration.")
                .with_cwe("CWE-548"));
            }
        }

        Ok(findings)
    }
}

fn is_error_page(body: &str) -> bool {
    let lower = body.to_lowercase();
    lower.contains("404") && lower.contains("not found")
        || lower.contains("403") && lower.contains("forbidden")
        || lower.len() < 100 && lower.contains("error")
}

fn extract_pattern_context(body: &str, pattern: &str) -> Option<String> {
    if let Some(pos) = body.find(pattern) {
        let start = pos.saturating_sub(100);
        let end = (pos + pattern.len() + 100).min(body.len());
        Some(format!("...{}...", &body[start..end]))
    } else {
        None
    }
}
```

### 4.8 Scan Engine (`src/core/scanner/engine.rs`)

```rust
use std::sync::Arc;
use reqwest::Client;
use tokio::sync::Semaphore;
use futures::stream::{self, StreamExt};
use tracing::{info, warn, debug};
use crate::shared::error::BurpResult;
use crate::shared::config::ScannerConfig;
use super::checks::CheckRegistry;
use super::findings::Finding;
use url::Url;

pub struct ScanEngine {
    config: ScannerConfig,
    registry: CheckRegistry,
    client: Client,
}

impl ScanEngine {
    pub fn new(config: ScannerConfig) -> BurpResult<Self> {
        let client = Client::builder()
            .user_agent(&config.user_agent)
            .timeout(std::time::Duration::from_millis(config.timeout_ms))
            .danger_accept_invalid_certs(true) // For testing
            .build()
            .map_err(|e| crate::shared::error::BurpError::Connection(e.to_string()))?;

        Ok(Self {
            config,
            registry: CheckRegistry::new(),
            client,
        })
    }

    pub async fn scan(&self, target_url: &str) -> BurpResult<ScanResult> {
        info!("Starting scan against: {}", target_url);
        let start = std::time::Instant::now();

        // Discover parameters
        let params = self.discover_params(target_url).await;
        debug!("Discovered {} parameters", params.len());

        // Get enabled checks
        let enabled_checks: Vec<String> = self.config.enabled_checks.iter().cloned().collect();
        let checks = self.registry.get_enabled(&enabled_checks);

        info!("Running {} checks", checks.len());

        // Run checks concurrently with rate limiting
        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrent_requests));
        let mut all_findings = Vec::new();

        for check in &checks {
            let permit = semaphore.clone().acquire_owned().await.unwrap();
            let check_name = check.name().to_string();
            
            let findings = if check.needs_params() && !params.is_empty() {
                check.check_with_params(target_url, &params, &self.client).await?
            } else {
                check.check(target_url, &self.client).await?
            };

            debug!("Check '{}' found {} vulnerabilities", check_name, findings.len());
            all_findings.extend(findings);
            
            drop(permit);
        }

        let elapsed = start.elapsed();
        info!(
            "Scan completed in {:.2}s: {} findings",
            elapsed.as_secs_f64(),
            all_findings.len()
        );

        Ok(ScanResult {
            target: target_url.to_string(),
            findings: all_findings,
            duration: elapsed,
            checks_run: checks.len(),
            parameters_found: params.len(),
        })
    }

    async fn discover_params(&self, url: &str) -> Vec<String> {
        let mut params = Vec::new();
        let parsed = Url::parse(url).ok();
        
        // Extract existing URL parameters
        if let Some(parsed_url) = &parsed {
            for (key, _) in parsed_url.query_pairs() {
                params.push(key.to_string());
            }
        }

        // Try common parameters
        let common_params = &[
            "id", "page", "search", "q", "query", "user", "name",
            "email", "file", "path", "url", "redirect", "callback",
            "action", "cmd", "type", "format", "lang", "debug",
        ];

        for param in common_params {
            if !params.contains(&param.to_string()) {
                params.push(param.to_string());
            }
        }

        params
    }
}

#[derive(Debug)]
pub struct ScanResult {
    pub target: String,
    pub findings: Vec<Finding>,
    pub duration: std::time::Duration,
    pub checks_run: usize,
    pub parameters_found: usize,
}

impl ScanResult {
    pub fn by_severity(&self) -> std::collections::HashMap<String, Vec<&Finding>> {
        let mut map = std::collections::HashMap::new();
        for finding in &self.findings {
            let key = finding.severity.to_string();
            map.entry(key).or_insert_with(Vec::new).push(finding);
        }
        map
    }

    pub fn summary(&self) -> String {
        let by_severity = self.by_severity();
        let mut summary = format!(
            "\n=== Scan Results for {} ===\n\
             Duration: {:.2}s\n\
             Checks run: {}\n\
             Parameters found: {}\n\
             Total findings: {}\n\n",
            self.target,
            self.duration.as_secs_f64(),
            self.checks_run,
            self.parameters_found,
            self.findings.len()
        );

        for severity in &["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] {
            if let Some(findings) = by_severity.get(*severity) {
                summary.push_str(&format!("  {}: {}\n", severity, findings.len()));
            }
        }

        summary
    }
}
```

### 4.9 Scan Command Handler (`src/commands/scan.rs`)

```rust
use crate::cli::scan::ScanArgs;
use crate::shared::error::BurpResult;
use crate::shared::config::BurpConfig;
use crate::core::scanner::engine::ScanEngine;
use crate::output::terminal;

pub async fn execute(args: ScanArgs) -> BurpResult<()> {
    // Load config
    let mut config = BurpConfig::default()?;
    config.scanner.max_concurrent_requests = args.concurrency;
    config.scanner.timeout_ms = args.timeout;
    
    if let Some(ua) = &args.user_agent {
        config.scanner.user_agent = ua.clone();
    }

    // Parse checks
    let enabled_checks: Vec<String> = args.checks
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    config.scanner.enabled_checks = enabled_checks;

    // Create engine
    let engine = ScanEngine::new(config.scanner)?;

    // Run scan
    println!("[*] Starting scan against: {}\n", args.target);
    
    let result = engine.scan(&args.target).await?;

    // Display results
    terminal::print_scan_results(&result)?;

    // Save to file if requested
    if let Some(output_path) = &args.output {
        let json = serde_json::to_string_pretty(&result.findings)?;
        std::fs::write(output_path, json)?;
        println!("\n[+] Findings saved to: {}", output_path.display());
    }

    Ok(())
}
```

---

## Verificación de la Fase 4

```bash
# 1. Compilar
cargo build --release

# 2. Scan a target vulnerable (DVWA, WebGoat, etc.)
./target/release/burpi scan \
    --target "http://localhost/dvwa/vulnerabilities/xss_r/?name=test" \
    --checks "xss,sqli,headers,info_disc" \
    --concurrency 5

# 3. Scan a real site (with permission)
./target/release/burpi scan \
    --target "https://httpbin.org" \
    --checks "headers" \
    --output scan_results.json

# 4. Verify findings
cat scan_results.json | jq '.[] | {title, severity, url}'
```

---

## Archivos a Crear en esta Fase

| Archivo | Contenido |
|---------|-----------|
| `src/core/scanner/mod.rs` | Module declarations |
| `src/core/scanner/findings.rs` | Finding model |
| `src/core/scanner/engine.rs` | Scan orchestration |
| `src/core/scanner/checks/mod.rs` | Check trait + registry |
| `src/core/scanner/checks/xss.rs` | XSS detection |
| `src/core/scanner/checks/sqli.rs` | SQL injection detection |
| `src/core/scanner/checks/redirect.rs` | Open redirect detection |
| `src/core/scanner/checks/headers.rs` | Security headers audit |
| `src/core/scanner/checks/info_disc.rs` | Information disclosure |
| `src/commands/scan.rs` | Scan command handler |

---

*Fase 4 creada: 2026-08-29*
