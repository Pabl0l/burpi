//! IDOR (Insecure Direct Object Reference) detection.
//!
//! Detects:
//! - Access to resources by changing user/ID parameters in query strings
//! - Path-based IDOR (e.g. `/users/1/profile` → `/users/2/profile`)
//! - POST body IDOR (e.g. `user_id=1` → `user_id=2`)
//! - Horizontal privilege escalation
//! - Predictable resource identifiers

use async_trait::async_trait;
use reqwest::Client;
use url::Url;

use crate::shared::error::BurpResult;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::core::scanner::crawler::ScanTarget;

use super::super::VulnerabilityCheck;

pub struct IdorCheck;

/// Parameter names that commonly hold resource identifiers
const ID_PARAM_KEYWORDS: &[&str] = &["id", "user", "account", "profile", "uid", "pid", "oid"];

/// Test IDs to try when replacing ID parameters
const TEST_IDS: &[&str] = &["1", "2", "3", "4", "5", "0", "999", "admin", "test", "user"];

/// Increment/decrement offsets for path-based IDOR
const PATH_ID_OFFSETS: &[i64] = &[-1, 1, -100, 100, 0];

#[async_trait]
impl VulnerabilityCheck for IdorCheck {
    fn name(&self) -> &str {
        "idor"
    }

    fn description(&self) -> &str {
        "Insecure Direct Object Reference detection"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::InformationDisclosure]
    }

    fn needs_params(&self) -> bool {
        false
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        // Baseline response for comparison
        let baseline = match client.get(url).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                (status, body)
            }
            Err(_) => return Ok(findings),
        };

        // 1. Query parameter IDOR
        findings.extend(self.test_query_param_idor(url, client, &baseline).await);

        // 2. Path-based IDOR
        findings.extend(self.test_path_idor(url, client, &baseline).await);

        Ok(findings)
    }

    async fn check_with_target(
        &self,
        target: &ScanTarget,
        _params: &[String],
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        // Baseline response for comparison
        let baseline = match client.get(&target.url).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                (status, body)
            }
            Err(_) => return Ok(findings),
        };

        // 1. Query parameter IDOR
        findings.extend(self.test_query_param_idor(&target.url, client, &baseline).await);

        // 2. Path-based IDOR
        findings.extend(self.test_path_idor(&target.url, client, &baseline).await);

        // 3. POST body IDOR (if target has a body)
        if let Some(body) = &target.body {
            findings.extend(self.test_post_body_idor(&target.url, body, client, &baseline).await);
        }

        Ok(findings)
    }
}

impl IdorCheck {
    /// Test IDOR by replacing ID-like parameters in the query string
    async fn test_query_param_idor(
        &self,
        url: &str,
        client: &Client,
        baseline: &(u16, String),
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        let parsed_url = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return findings,
        };

        for (key, value) in parsed_url.query_pairs() {
            let key_lower = key.to_lowercase();
            let is_id_param = ID_PARAM_KEYWORDS.iter().any(|kw| key_lower.contains(kw));
            if !is_id_param {
                continue;
            }

            // Skip if the value looks like a non-numeric string (e.g. "my-profile")
            let original_value = value.to_string();
            if original_value.parse::<u64>().is_err() && original_value.len() > 20 {
                continue;
            }

            // Try each test ID
            for test_id in TEST_IDS {
                // Skip if test_id equals original value
                if *test_id == original_value {
                    continue;
                }

                let test_url = match crate::core::scanner::checks::base::utils::replace_url_param(url, &key, test_id) {
                    Some(u) => u,
                    None => continue,
                };

                let resp = match client.get(&test_url).send().await {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();

                if !(200..300).contains(&status) || body.is_empty() {
                    continue;
                }

                // Check if response differs meaningfully from baseline
                if self.is_idor_indicated(baseline, status, &body) {
                    findings.push(Finding::new(
                        VulnerabilityType::InformationDisclosure,
                        Severity::High,
                        Confidence::Tentative,
                        format!("Potential IDOR: parameter '{}' accepts different IDs", key),
                        url.to_string(),
                        Evidence {
                            request: format!("GET {}", test_url),
                            response: format!("{} OK (body length: {})", status, body.len()),
                            response_snippet: Some(format!(
                                "Original '{}' returned {} bytes, test '{}' returned {} bytes",
                                original_value, baseline.1.len(), test_id, body.len()
                            )),
                            payload: Some(format!("{}={}", key, test_id)),
                            highlighting: None,
                        },
                    ).with_parameter(&key));
                    break; // One finding per parameter is enough
                }
            }
        }

        findings
    }

    /// Test IDOR by modifying numeric path segments
    /// e.g. `/users/1/profile` → `/users/2/profile`
    async fn test_path_idor(
        &self,
        url: &str,
        client: &Client,
        baseline: &(u16, String),
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        let parsed_url = match Url::parse(url) {
            Ok(u) => u,
            Err(_) => return findings,
        };

        let path = parsed_url.path();
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

        for (i, segment) in segments.iter().enumerate() {
            // Only test segments that look like numeric IDs
            let original_num = match segment.parse::<i64>() {
                Ok(n) => n,
                Err(_) => continue,
            };

            for offset in PATH_ID_OFFSETS {
                let new_id = original_num + offset;
                if new_id < 0 || new_id == original_num {
                    continue;
                }

                // Reconstruct path with modified segment
                let mut new_segments: Vec<String> = segments.iter().map(|s| s.to_string()).collect();
                new_segments[i] = new_id.to_string();
                let new_path = format!("/{}", new_segments.join("/"));

                let mut new_url = parsed_url.clone();
                new_url.set_path(&new_path);

                let test_url = new_url.to_string();

                let resp = match client.get(&test_url).send().await {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();

                if !(200..300).contains(&status) || body.is_empty() {
                    continue;
                }

                if self.is_idor_indicated(baseline, status, &body) {
                    findings.push(Finding::new(
                        VulnerabilityType::InformationDisclosure,
                        Severity::High,
                        Confidence::Tentative,
                        format!("Potential path-based IDOR: segment '{}' changed to '{}'", segment, new_id),
                        url.to_string(),
                        Evidence {
                            request: format!("GET {}", test_url),
                            response: format!("{} OK (body length: {})", status, body.len()),
                            response_snippet: Some(format!(
                                "Path segment '{}' (={}) changed to {}, response differs from baseline",
                                segment, original_num, new_id
                            )),
                            payload: Some(new_path),
                            highlighting: None,
                        },
                    ));
                    break; // One finding per segment
                }
            }
        }

        findings
    }

    /// Test IDOR by modifying ID parameters in POST body
    async fn test_post_body_idor(
        &self,
        url: &str,
        body: &str,
        client: &Client,
        baseline: &(u16, String),
    ) -> Vec<Finding> {
        let mut findings = Vec::new();

        // Parse form-encoded body
        let params: Vec<(String, String)> = body
            .split('&')
            .filter_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                let decoded_key = urlencoding::decode(key).ok()?;
                let decoded_value = urlencoding::decode(value).ok()?;
                Some((decoded_key.to_string(), decoded_value.to_string()))
            })
            .collect();

        for (param_name, original_value) in &params {
            let param_lower = param_name.to_lowercase();
            let is_id_param = ID_PARAM_KEYWORDS.iter().any(|kw| param_lower.contains(kw));
            if !is_id_param {
                continue;
            }

            for test_id in TEST_IDS {
                if *test_id == *original_value {
                    continue;
                }

                // Rebuild body with replaced parameter
                let new_body: Vec<(&str, &str)> = params
                    .iter()
                    .map(|(k, v)| {
                        if k == param_name {
                            (k.as_str(), *test_id)
                        } else {
                            (k.as_str(), v.as_str())
                        }
                    })
                    .collect();

                let resp = match client
                    .post(url)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .form(&new_body)
                    .send()
                    .await
                {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                let status = resp.status().as_u16();
                let resp_body = resp.text().await.unwrap_or_default();

                if !(200..300).contains(&status) || resp_body.is_empty() {
                    continue;
                }

                if self.is_idor_indicated(baseline, status, &resp_body) {
                    findings.push(Finding::new(
                        VulnerabilityType::InformationDisclosure,
                        Severity::High,
                        Confidence::Tentative,
                        format!("Potential IDOR in POST body: parameter '{}' accepts different IDs", param_name),
                        url.to_string(),
                        Evidence {
                            request: format!("POST {} (body: {}={})", url, param_name, test_id),
                            response: format!("{} OK (body length: {})", status, resp_body.len()),
                            response_snippet: Some(format!(
                                "POST body param '{}' changed from '{}' to '{}', response differs from baseline",
                                param_name, original_value, test_id
                            )),
                            payload: Some(format!("{}={}", param_name, test_id)),
                            highlighting: None,
                        },
                    ).with_parameter(param_name));
                    break;
                }
            }
        }

        findings
    }

    /// Determine if the response difference indicates a potential IDOR
    fn is_idor_indicated(
        &self,
        baseline: &(u16, String),
        test_status: u16,
        test_body: &str,
    ) -> bool {
        // Status must be success
        if !(200..300).contains(&test_status) {
            return false;
        }

        let baseline_body = &baseline.1;

        // Body must differ from baseline
        if test_body == baseline_body {
            return false;
        }

        // Check if there's meaningful user-specific data in the response
        // (indicates we accessed a different user's resource)
        let has_user_data = self.contains_user_specific_content(test_body);

        // Body changed significantly (more than 10% and at least 50 bytes different)
        let len_diff = (test_body.len() as i64 - baseline_body.len() as i64).abs();
        let threshold = (baseline_body.len() as f64 * 0.1).max(50.0);
        let body_changed = len_diff as f64 > threshold;

        body_changed || has_user_data
    }

    /// Check if response body contains user-specific content indicators
    fn contains_user_specific_content(&self, body: &str) -> bool {
        let body_lower = body.to_lowercase();
        let indicators = [
            "email",
            "phone",
            "address",
            "profile",
            "username",
            "user_id",
            "account",
            "balance",
            "order",
            "invoice",
            "payment",
            "credit_card",
            "ssn",
            "social_security",
        ];
        indicators.iter().any(|ind| body_lower.contains(ind))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idor_check_name() {
        let check = IdorCheck;
        assert_eq!(check.name(), "idor");
    }

    #[test]
    fn idor_check_needs_params() {
        let check = IdorCheck;
        assert!(!check.needs_params());
    }

    #[test]
    fn idor_vulnerability_types() {
        let check = IdorCheck;
        let types = check.vulnerability_types();
        assert!(types.contains(&VulnerabilityType::InformationDisclosure));
    }

    #[test]
    fn idor_check_description() {
        let check = IdorCheck;
        assert!(!check.description().is_empty());
    }

    #[test]
    fn test_ids_not_empty() {
        assert!(!TEST_IDS.is_empty());
        assert!(TEST_IDS.len() >= 5);
    }

    #[test]
    fn id_param_keywords_cover_common_names() {
        let _check = IdorCheck;
        // Should detect common ID parameter names
        assert!(ID_PARAM_KEYWORDS.contains(&"id"));
        assert!(ID_PARAM_KEYWORDS.contains(&"user"));
        assert!(ID_PARAM_KEYWORDS.contains(&"account"));
        assert!(ID_PARAM_KEYWORDS.contains(&"profile"));
    }

    #[test]
    fn is_idor_indicated_same_body_returns_false() {
        let check = IdorCheck;
        let baseline = (200u16, "same content here with enough bytes to pass length check".repeat(3));
        assert!(!check.is_idor_indicated(&baseline, 200, &baseline.1));
    }

    #[test]
    fn is_idor_indicated_different_body_with_user_data() {
        let check = IdorCheck;
        let baseline = (200u16, "some baseline content here with enough bytes to pass".repeat(3));
        let test = "user email: john@example.com, phone: 555-0123, address: 123 Main St. Some extra content to make it longer than baseline threshold.";
        assert!(check.is_idor_indicated(&baseline, 200, test));
    }

    #[test]
    fn is_idor_indicated_different_body_longer() {
        let check = IdorCheck;
        let baseline = (200u16, "x".repeat(100));
        let test = "x".repeat(300); // 200% increase
        assert!(check.is_idor_indicated(&baseline, 200, &test));
    }

    #[test]
    fn is_idor_indicated_error_status_returns_false() {
        let check = IdorCheck;
        let baseline = (200u16, "baseline content".to_string());
        assert!(!check.is_idor_indicated(&baseline, 404, "different content"));
        assert!(!check.is_idor_indicated(&baseline, 500, "error"));
    }

    #[test]
    fn contains_user_specific_content() {
        let check = IdorCheck;
        assert!(check.contains_user_specific_content("Email: user@test.com"));
        assert!(check.contains_user_specific_content("Your balance is $100"));
        assert!(check.contains_user_specific_content("Order #12345 confirmed"));
        assert!(!check.contains_user_specific_content("Welcome to our website"));
    }

    #[test]
    fn path_segments_detection() {
        // Verify we can identify numeric path segments
        let path = "/api/v1/users/42/profile";
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        assert_eq!(segments, vec!["api", "v1", "users", "42", "profile"]);

        // "42" should be parseable as i64
        assert!("42".parse::<i64>().is_ok());
        // "profile" should not
        assert!("profile".parse::<i64>().is_err());
    }

    #[test]
    fn path_id_offsets_not_empty() {
        assert!(!PATH_ID_OFFSETS.is_empty());
    }

    #[test]
    fn post_body_parsing() {
        let body = "user_id=42&action=view&token=abc123";
        let params: Vec<(String, String)> = body
            .split('&')
            .filter_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                let decoded_key = urlencoding::decode(key).ok()?;
                let decoded_value = urlencoding::decode(value).ok()?;
                Some((decoded_key.to_string(), decoded_value.to_string()))
            })
            .collect();
        assert_eq!(params.len(), 3);
        assert_eq!(params[0].0, "user_id");
        assert_eq!(params[0].1, "42");
    }
}
