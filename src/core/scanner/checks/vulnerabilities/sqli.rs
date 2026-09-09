use async_trait::async_trait;
use reqwest::Client;
use tracing::debug;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::crawler::ScanTarget;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct SqlInjectionCheck;

pub const SQLI_ERROR_SIGNATURES: &[&str] = &[
    "you have an error in your sql syntax",
    "mysql_fetch",
    "mysql_num_rows",
    "pg_query",
    "pg_exec",
    "sqlite3::",
    "ora-01756",
    "microsoft oledb",
    "odbc sql server",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sql command not properly ended",
    "sql error",
    "syntax error",
    "unexpected end of sql command",
    "invalid column name",
    "column count doesn't match",
];

/// Patterns that look like SQL errors but are NOT ÔÇö known false positives.
/// These are framework-specific error messages that always appear when
/// ASP.NET viewstate/validation is tampered with, regardless of DB errors.
pub const SQLI_FALSE_POSITIVE_PATTERNS: &[&str] = &[
    "the state information is invalid for this page",
    "viewstate validation failed",
    "validation of viewstate mac failed",
    "invalid viewstate",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseType {
    Generic,
    MySql,
    PostgreSql,
    Oracle,
    SqlServer,
    Sqlite,
}

#[derive(Debug, Clone)]
pub struct SqliPayload {
    pub payload: &'static str,
    pub description: &'static str,
    pub error_keywords: &'static [&'static str],
    pub is_time_based: bool,
    pub is_boolean_based: bool,
    pub is_error_based: bool,
    pub database_type: DatabaseType,
}

pub const SQLI_PAYLOADS: &[SqliPayload] = &[
    SqliPayload {
        payload: "'",
        description: "Single quote",
        error_keywords: &["sql", "mysql", "syntax", "error", "query", "warning"],
        is_time_based: false,
        is_boolean_based: false,
        is_error_based: true,
        database_type: DatabaseType::Generic,
    },
    SqliPayload {
        payload: "' OR '1'='1",
        description: "OR tautology",
        error_keywords: &["sql", "mysql", "syntax", "error", "query"],
        is_time_based: false,
        is_boolean_based: false,
        is_error_based: true,
        database_type: DatabaseType::Generic,
    },
    SqliPayload {
        payload: "1' OR 1=1 --",
        description: "Comment bypass",
        error_keywords: &["sql", "mysql", "syntax", "error", "query"],
        is_time_based: false,
        is_boolean_based: false,
        is_error_based: true,
        database_type: DatabaseType::Generic,
    },
    SqliPayload {
        payload: "1' UNION SELECT NULL--",
        description: "UNION SELECT",
        error_keywords: &["sql", "mysql", "syntax", "error", "query"],
        is_time_based: false,
        is_boolean_based: false,
        is_error_based: true,
        database_type: DatabaseType::Generic,
    },
    SqliPayload {
        payload: "' OR SLEEP(5)--",
        description: "MySQL SLEEP",
        error_keywords: &[],
        is_time_based: true,
        is_boolean_based: false,
        is_error_based: false,
        database_type: DatabaseType::MySql,
    },
    SqliPayload {
        payload: "'; WAITFOR DELAY '0:0:5'--",
        description: "MSSQL WAITFOR",
        error_keywords: &[],
        is_time_based: true,
        is_boolean_based: false,
        is_error_based: false,
        database_type: DatabaseType::SqlServer,
    },
    SqliPayload {
        payload: "' OR pg_sleep(5)--",
        description: "PostgreSQL pg_sleep",
        error_keywords: &[],
        is_time_based: true,
        is_boolean_based: false,
        is_error_based: false,
        database_type: DatabaseType::PostgreSql,
    },
    SqliPayload {
        payload: "' AND 1=1--",
        description: "True condition",
        error_keywords: &[],
        is_time_based: false,
        is_boolean_based: true,
        is_error_based: false,
        database_type: DatabaseType::Generic,
    },
    SqliPayload {
        payload: "' AND 1=2--",
        description: "False condition",
        error_keywords: &[],
        is_time_based: false,
        is_boolean_based: true,
        is_error_based: false,
        database_type: DatabaseType::Generic,
    },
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

        // Baseline: request without payload to compare responses
        let baseline_body = get_baseline(url, client).await;

        for param in params {
            for sqli_payload in SQLI_PAYLOADS {
                let test_url = crate::core::scanner::checks::base::utils::replace_url_param(url, param, sqli_payload.payload)
                    .ok_or_else(|| crate::shared::error::BurpError::InvalidInput("Failed to build URL".into()))?;

                let start = std::time::Instant::now();
                let response = client.get(&test_url).send().await;
                let elapsed = start.elapsed();

                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    let content_type = resp
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_lowercase();
                    let body = resp.text().await.unwrap_or_default();
                    let body_lower = body.to_lowercase();

                    // Skip JSON/text responses ÔÇö they echo payloads but aren't SQL errors
                    if content_type.contains("application/json")
                        || content_type.contains("text/plain")
                    {
                        continue;
                    }

                    // Time-based detection: require BOTH delay AND body change
                    if sqli_payload.is_time_based && elapsed.as_secs() >= 4 {
                        // Verify the body actually changed (not just a slow static page)
                        if body != baseline_body {
                            findings.push(
                                Finding::new(
                                    VulnerabilityType::SqlInjectionTime,
                                    Severity::Critical,
                                    Confidence::Firm,
                                    format!("Time-based SQL Injection in parameter '{}'", param),
                                    url.to_string(),
                                    Evidence {
                                        request: format!(
                                            "GET {}?{}={}",
                                            url, param, sqli_payload.payload
                                        ),
                                        response: format!(
                                            "Response time: {}ms (baseline: ~0ms)",
                                            elapsed.as_millis()
                                        ),
                                        response_snippet: None,
                                        payload: Some(sqli_payload.payload.to_string()),
                                        highlighting: None,
                                    },
                                )
                                .with_parameter(param)
                                .with_description(&format!(
                                    "The parameter '{}' is vulnerable to time-based blind SQL injection. \
                                     Response was delayed by {}ms after injecting '{}'.",
                                    param,
                                    elapsed.as_millis(),
                                    sqli_payload.description
                                ))
                                .with_remediation(
                                    "Use parameterized queries (prepared statements). \
                                     Never concatenate user input into SQL queries. \
                                     Implement input validation.",
                                )
                                .with_cwe("CWE-89")
                                .with_cvss(9.8),
                            );
                            continue;
                        }
                    }

                    // Error-based detection: body MUST differ from baseline
                    // Same body = static HTML content, not a SQL error
                    if body == baseline_body {
                        continue;
                    }

                    // Body changed ÔÇö now check if the NEW content contains SQL errors
                    let has_sql_error = SQLI_ERROR_SIGNATURES
                        .iter()
                        .any(|sig| body_lower.contains(sig));

                    let has_error_keyword = sqli_payload.error_keywords.iter().any(|kw| {
                        if !body_lower.contains(kw) {
                            return false;
                        }
                        // Skip keywords that are part of the payload or param name
                        let payload_lower = sqli_payload.payload.to_lowercase();
                        let param_lower = param.to_lowercase();
                        if payload_lower.contains(kw) || param_lower.contains(kw) {
                            return false;
                        }
                        true
                    });

                    // Filter known false positives (ASP.NET viewstate, generic errors, etc.)
                    let is_false_positive = SQLI_FALSE_POSITIVE_PATTERNS
                        .iter()
                        .any(|pat| body_lower.contains(pat));

                    if (has_error_keyword || has_sql_error) && !is_false_positive {
                        let error_snippet = extract_error_snippet(&body);

                        findings.push(
                            Finding::new(
                                VulnerabilityType::SqlInjection,
                                Severity::Critical,
                                Confidence::Firm,
                                format!("SQL Injection in parameter '{}'", param),
                                url.to_string(),
                                Evidence {
                                    request: format!(
                                        "GET {}?{}={}",
                                        url, param, sqli_payload.payload
                                    ),
                                    response: format!("{} {}", status, error_snippet),
                                    response_snippet: Some(error_snippet),
                                    payload: Some(sqli_payload.payload.to_string()),
                                    highlighting: None,
                                },
                            )
                            .with_parameter(param)
                            .with_description(&format!(
                                "The parameter '{}' is vulnerable to error-based SQL injection. \
                                 Error message: {}",
                                param, sqli_payload.description
                            ))
                            .with_remediation(
                                "Use parameterized queries (prepared statements). \
                                 Implement proper error handling that doesn't expose SQL errors. \
                                 Use an ORM or query builder.",
                            )
                            .with_cwe("CWE-89")
                            .with_cvss(9.8),
                        );
                    }
                }
            }

            // Boolean-based blind detection
            let true_response = send_with_param(url, param, "' AND 1=1--", client).await;
            let false_response = send_with_param(url, param, "' AND 1=2--", client).await;

            if let (Some(true_body), Some(false_body)) = (true_response, false_response) {
                if true_body != false_body {
                    let length_diff = (true_body.len() as f64 - false_body.len() as f64).abs();
                    // Any measurable difference in body length suggests the DB is processing the condition
                    if length_diff > 0.0 {
                        findings.push(
                            Finding::new(
                                VulnerabilityType::SqlInjectionBlind,
                                Severity::High,
                                Confidence::Tentative,
                                format!(
                                    "Boolean-based blind SQL Injection in parameter '{}'",
                                    param
                                ),
                                url.to_string(),
                                Evidence {
                                    request: format!("GET {}?{}=' AND 1=1--", url, param),
                                    response: format!(
                                        "True response length: {}, False response length: {}",
                                        true_body.len(),
                                        false_body.len()
                                    ),
                                    response_snippet: None,
                                    payload: Some("' AND 1=1--".to_string()),
                                    highlighting: None,
                                },
                            )
                            .with_parameter(param)
                            .with_remediation("Use parameterized queries.")
                            .with_cwe("CWE-89")
                            .with_cvss(8.6),
                        );
                    }
                }
            }
        }

        Ok(findings)
    }

    async fn check_with_target(
        &self,
        target: &ScanTarget,
        _params: &[String],
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        let is_json = target
            .content_type
            .as_ref()
            .map(|ct| ct.contains("json"))
            .unwrap_or(false);

        debug!("SQLi check_with_target: method={}, url={}, is_json={}, body={:?}", target.method, target.url, is_json, target.body);

        if target.method == "POST" && is_json {
            self.check_json_body(target, client).await
        } else if target.method == "POST" {
            self.check_post_body(target, client).await
        } else {
            let params: Vec<String> = url::Url::parse(&target.url)
                .map(|u| u.query_pairs().map(|(k, _)| k.to_string()).collect())
                .unwrap_or_default();
            self.check_with_params(&target.url, &params, client).await
        }
    }

    async fn check(&self, _url: &str, _client: &Client) -> BurpResult<Vec<Finding>> {
        Ok(Vec::new())
    }
}

impl SqlInjectionCheck {
    /// Test JSON body parameters for SQL injection.
    async fn check_json_body(
        &self,
        target: &ScanTarget,
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();
        let body_str = target.body.as_deref().unwrap_or("{}");

        // Parse JSON
        let mut json_body: serde_json::Value =
            serde_json::from_str(body_str).unwrap_or_else(|_| serde_json::json!({}));

        let json_params: Vec<String> = if let serde_json::Value::Object(map) = &json_body {
            map.keys().cloned().collect()
        } else {
            debug!("check_json_body: body '{}' is not a JSON object, returning early", body_str);
            return Ok(findings);
        };

        debug!("check_json_body: json_params={:?}, body={}", json_params, body_str);

        if json_params.is_empty() {
            debug!("check_json_body: no params found, returning early");
            return Ok(findings);
        }

        // Get baseline
        let method = reqwest::Method::from_bytes(target.method.as_bytes())
            .unwrap_or(reqwest::Method::POST);
        let baseline_body = match client
            .request(method.clone(), &target.url)
            .header("Content-Type", "application/json")
            .json(&json_body)
            .send()
            .await
        {
            Ok(resp) => resp.text().await.unwrap_or_default(),
            Err(_) => String::new(),
        };

        for param in &json_params {
            for sqli_payload in SQLI_PAYLOADS.iter() {
                // Inject payload into JSON param
                if let Some(map) = json_body.as_object_mut() {
                    map.insert(
                        param.clone(),
                        serde_json::Value::String(sqli_payload.payload.to_string()),
                    );
                }

                let start = std::time::Instant::now();
                let response = client
                    .request(method.clone(), &target.url)
                    .header("Content-Type", "application/json")
                    .json(&json_body)
                    .send()
                    .await;
                let elapsed = start.elapsed();

                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    let resp_body = resp.text().await.unwrap_or_default();
                    let body_lower = resp_body.to_lowercase();

                    // Time-based detection
                    if sqli_payload.is_time_based
                        && elapsed.as_secs() >= 4
                        && resp_body != baseline_body
                    {
                        findings.push(
                            Finding::new(
                                VulnerabilityType::SqlInjectionTime,
                                Severity::Critical,
                                Confidence::Firm,
                                format!("Time-based SQL Injection in JSON parameter '{}'", param),
                                target.url.clone(),
                                Evidence {
                                    request: format!("{} {} (JSON body)", target.method, target.url),
                                    response: format!("Response time: {}ms", elapsed.as_millis()),
                                    response_snippet: None,
                                    payload: Some(sqli_payload.payload.to_string()),
                                    highlighting: None,
                                },
                            )
                            .with_parameter(param)
                            .with_description(&format!(
                                "JSON parameter '{}' is vulnerable to time-based SQL injection.",
                                param
                            ))
                            .with_remediation(
                                "Use parameterized queries. Never concatenate user input into SQL.",
                            )
                            .with_cwe("CWE-89")
                            .with_cvss(9.8),
                        );
                        continue;
                    }

                    // Error-based detection: look for SQL error signatures
                    if resp_body != baseline_body && !resp_body.is_empty() {
                        for sig in SQLI_ERROR_SIGNATURES {
                            if body_lower.contains(sig) {
                                findings.push(
                                    Finding::new(
                                        VulnerabilityType::SqlInjection,
                                        Severity::Critical,
                                        Confidence::Firm,
                                        format!("SQL Injection in JSON parameter '{}'", param),
                                        target.url.clone(),
                                        Evidence {
                                            request: format!("{} {} (JSON body)", target.method, target.url),
                                            response: format!("{} {}", status, resp_body.chars().take(200).collect::<String>()),
                                            response_snippet: Some(resp_body.chars().take(500).collect()),
                                            payload: Some(sqli_payload.payload.to_string()),
                                            highlighting: None,
                                        },
                                    )
                                    .with_parameter(param)
                                    .with_description(&format!(
                                        "JSON parameter '{}' triggers SQL error: {}",
                                        param, sig
                                    ))
                                    .with_remediation(
                                        "Use parameterized queries (prepared statements). Never concatenate user input into SQL queries.",
                                    )
                                    .with_cwe("CWE-89")
                                    .with_cvss(9.8),
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }

        Ok(findings)
    }

    /// Test POST body parameters for SQL injection.
    async fn check_post_body(
        &self,
        target: &ScanTarget,
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();
        let body = target.body.as_deref().unwrap_or("");
        let ct = target
            .content_type
            .as_deref()
            .unwrap_or("application/x-www-form-urlencoded");

        // Parse param names from the body
        let param_names: Vec<String> = body
            .split('&')
            .filter_map(|pair| {
                let key = pair.split('=').next()?;
                Some(urlencoding::decode(key).ok()?.to_string())
            })
            .collect();

        if param_names.is_empty() {
            return Ok(findings);
        }

        // Baseline: send POST with original body
        let baseline_body = match client
            .post(&target.url)
            .header("Content-Type", ct)
            .body(body.to_string())
            .send()
            .await
        {
            Ok(resp) => resp.text().await.unwrap_or_default(),
            Err(_) => String::new(),
        };

        for param in &param_names {
            for sqli_payload in SQLI_PAYLOADS {
                // Replace the param value with the payload
                let test_body = replace_form_param(body, param, sqli_payload.payload);

                let start = std::time::Instant::now();
                let response = client
                    .post(&target.url)
                    .header("Content-Type", ct)
                    .body(test_body)
                    .send()
                    .await;
                let elapsed = start.elapsed();

                if let Ok(resp) = response {
                    let status = resp.status().as_u16();
                    let resp_ct = resp
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_lowercase();
                    let resp_body = resp.text().await.unwrap_or_default();
                    let body_lower = resp_body.to_lowercase();

                    // Skip JSON/text responses
                    if resp_ct.contains("application/json") || resp_ct.contains("text/plain") {
                        continue;
                    }

                    // Time-based: require delay AND body change
                    if sqli_payload.is_time_based
                        && elapsed.as_secs() >= 4
                        && resp_body != baseline_body
                    {
                        findings.push(
                            Finding::new(
                                VulnerabilityType::SqlInjectionTime,
                                Severity::Critical,
                                Confidence::Firm,
                                format!("Time-based SQL Injection in POST parameter '{}'", param),
                                target.url.clone(),
                                Evidence {
                                    request: format!("POST {} (body: {}={})", target.url, param, sqli_payload.payload),
                                    response: format!("Response time: {}ms", elapsed.as_millis()),
                                    response_snippet: None,
                                    payload: Some(sqli_payload.payload.to_string()),
                                    highlighting: None,
                                },
                            )
                            .with_parameter(param)
                            .with_description(&format!(
                                "The POST parameter '{}' is vulnerable to time-based blind SQL injection. \
                                 Response delayed by {}ms after injecting '{}'.",
                                param, elapsed.as_millis(), sqli_payload.description
                            ))
                            .with_remediation("Use parameterized queries (prepared statements).")
                            .with_cwe("CWE-89")
                            .with_cvss(9.8),
                        );
                        continue;
                    }

                    // Error-based: body MUST differ from baseline
                    if resp_body == baseline_body {
                        continue;
                    }

                    let has_sql_error = SQLI_ERROR_SIGNATURES
                        .iter()
                        .any(|sig| body_lower.contains(sig));

                    let has_error_keyword = sqli_payload.error_keywords.iter().any(|kw| {
                        if !body_lower.contains(kw) {
                            return false;
                        }
                        let payload_lower = sqli_payload.payload.to_lowercase();
                        let param_lower = param.to_lowercase();
                        if payload_lower.contains(kw) || param_lower.contains(kw) {
                            return false;
                        }
                        true
                    });

                    // Filter known false positives (ASP.NET viewstate, generic errors, etc.)
                    let is_false_positive = SQLI_FALSE_POSITIVE_PATTERNS
                        .iter()
                        .any(|pat| body_lower.contains(pat));

                    if (has_error_keyword || has_sql_error) && !is_false_positive {
                        let error_snippet = extract_error_snippet(&resp_body);
                        findings.push(
                            Finding::new(
                                VulnerabilityType::SqlInjection,
                                Severity::Critical,
                                Confidence::Firm,
                                format!("SQL Injection in POST parameter '{}'", param),
                                target.url.clone(),
                                Evidence {
                                    request: format!("POST {} (body: {}={})", target.url, param, sqli_payload.payload),
                                    response: format!("{} {}", status, error_snippet),
                                    response_snippet: Some(error_snippet),
                                    payload: Some(sqli_payload.payload.to_string()),
                                    highlighting: None,
                                },
                            )
                            .with_parameter(param)
                            .with_description(&format!(
                                "The POST parameter '{}' is vulnerable to error-based SQL injection. \
                                 Error: {}",
                                param, sqli_payload.description
                            ))
                            .with_remediation("Use parameterized queries (prepared statements).")
                            .with_cwe("CWE-89")
                            .with_cvss(9.8),
                        );
                    }
                }
            }
        }

        Ok(findings)
    }
}

async fn get_baseline(url: &str, client: &Client) -> String {
    match client.get(url).send().await {
        Ok(resp) => resp.text().await.unwrap_or_default(),
        Err(_) => String::new(),
    }
}

async fn send_with_param(url: &str, param: &str, payload: &str, client: &Client) -> Option<String> {
    let test_url = crate::core::scanner::checks::base::utils::replace_url_param(url, param, payload)?;
    let resp = client.get(&test_url).send().await.ok()?;
    resp.text().await.ok()
}

pub fn extract_error_snippet(body: &str) -> String {
    for line in body.lines() {
        let lower = line.to_lowercase();
        if SQLI_ERROR_SIGNATURES.iter().any(|sig| lower.contains(sig)) {
            return line.trim().to_string();
        }
    }
    body.chars().take(200).collect()
}

pub fn detect_sqli_error(body: &str) -> bool {
    let lower = body.to_lowercase();
    SQLI_ERROR_SIGNATURES.iter().any(|sig| lower.contains(sig))
}

/// Replace a form parameter value in a URL-encoded body string.
fn replace_form_param(body: &str, param: &str, new_value: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    // ÔöÇÔöÇ SqlInjectionCheck metadata ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[test]
    fn sqli_check_name() {
        let check = SqlInjectionCheck;
        assert_eq!(check.name(), "sqli");
    }

    #[test]
    fn sqli_check_description() {
        let check = SqlInjectionCheck;
        assert!(!check.description().is_empty());
    }

    #[test]
    fn sqli_check_vuln_types() {
        let check = SqlInjectionCheck;
        let types = check.vulnerability_types();
        assert_eq!(types.len(), 3);
        assert!(types.contains(&VulnerabilityType::SqlInjection));
        assert!(types.contains(&VulnerabilityType::SqlInjectionBlind));
        assert!(types.contains(&VulnerabilityType::SqlInjectionTime));
    }

    #[test]
    fn sqli_check_needs_params() {
        let check = SqlInjectionCheck;
        assert!(check.needs_params());
    }

    // ÔöÇÔöÇ SQLI_ERROR_SIGNATURES ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[test]
    fn error_signatures_non_empty() {
        assert!(!SQLI_ERROR_SIGNATURES.is_empty());
    }

    #[test]
    fn error_signatures_are_lowercase() {
        for sig in SQLI_ERROR_SIGNATURES {
            assert_eq!(sig, &sig.to_lowercase());
        }
    }

    // ÔöÇÔöÇ detect_sqli_error ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[test]
    fn detect_sqli_error_mysql() {
        let body = "You have an error in your SQL syntax near 'test'";
        assert!(detect_sqli_error(body));
    }

    #[test]
    fn detect_sqli_error_postgres() {
        let body = "ERROR: pg_query(): query failed";
        assert!(detect_sqli_error(body));
    }

    #[test]
    fn detect_sqli_error_oracle() {
        let body = "ORA-01756: quoted string not properly terminated";
        assert!(detect_sqli_error(body));
    }

    #[test]
    fn detect_sqli_error_mssql() {
        let body = "Unclosed quotation mark after the character string";
        assert!(detect_sqli_error(body));
    }

    #[test]
    fn detect_sqli_error_sqlite() {
        let body = "sqlite3::query error";
        assert!(detect_sqli_error(body));
    }

    #[test]
    fn detect_sqli_error_case_insensitive() {
        let body = "You Have An Error In Your SQL Syntax";
        assert!(detect_sqli_error(body));
    }

    #[test]
    fn detect_sqli_error_not_found() {
        let body = "Hello world, everything is fine";
        assert!(!detect_sqli_error(body));
    }

    #[test]
    fn detect_sqli_error_empty() {
        assert!(!detect_sqli_error(""));
    }

    // ÔöÇÔöÇ extract_error_snippet ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[test]
    fn extract_error_snippet_finds_line() {
        let body = "Normal HTML\nYou have an error in your SQL syntax\nMore HTML";
        let snippet = extract_error_snippet(body);
        assert!(snippet.contains("error in your SQL syntax"));
    }

    #[test]
    fn extract_error_snippet_returns_first_match() {
        let body = "line1\nmysql_fetch error\nanother mysql_fetch";
        let snippet = extract_error_snippet(body);
        assert!(snippet.contains("mysql_fetch"));
    }

    #[test]
    fn extract_error_snippet_no_match_truncates() {
        let body = "A".repeat(300);
        let snippet = extract_error_snippet(&body);
        assert_eq!(snippet.len(), 200);
    }

    #[test]
    fn extract_error_snippet_empty_body() {
        let snippet = extract_error_snippet("");
        assert!(snippet.is_empty());
    }

    #[test]
    fn extract_error_snippet_trims_whitespace() {
        let body = "  You have an error in your SQL syntax  ";
        let snippet = extract_error_snippet(body);
        assert!(!snippet.starts_with(' '));
        assert!(!snippet.ends_with(' '));
    }

    // ÔöÇÔöÇ SQLI_PAYLOADS ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[test]
    fn sqli_payloads_non_empty() {
        assert!(!SQLI_PAYLOADS.is_empty());
    }

    #[test]
    fn sqli_payloads_have_descriptions() {
        for p in SQLI_PAYLOADS {
            assert!(!p.description.is_empty());
        }
    }

    #[test]
    fn sqli_payloads_time_based_marked() {
        let time_based: Vec<&str> = SQLI_PAYLOADS
            .iter()
            .filter(|p| p.is_time_based)
            .map(|p| p.payload)
            .collect();
        assert!(time_based.contains(&"' OR SLEEP(5)--"));
        assert!(time_based.contains(&"'; WAITFOR DELAY '0:0:5'--"));
        assert!(time_based.contains(&"' OR pg_sleep(5)--"));
    }

    #[test]
    fn sqli_payloads_have_keywords_or_are_time_based_or_boolean() {
        for p in SQLI_PAYLOADS {
            assert!(
                !p.error_keywords.is_empty() || p.is_time_based || p.payload.contains("AND"),
                "Payload '{}' has no error keywords, is not time-based, and is not boolean",
                p.payload
            );
        }
    }

    // ÔöÇÔöÇ check() without params returns empty ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ

    #[tokio::test]
    async fn sqli_check_without_params_returns_empty() {
        let check = SqlInjectionCheck;
        let client = Client::new();
        let findings = check.check("http://example.com", &client).await.unwrap();
        assert!(findings.is_empty());
    }
}
