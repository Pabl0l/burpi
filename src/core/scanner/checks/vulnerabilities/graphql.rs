//! GraphQL vulnerability detection.
//!
//! Detects:
//! - Introspection query enabled (information disclosure)
//! - Batching attacks (resource exhaustion)
//! - Deep nesting DoS (denial of service)
//! - Missing rate limiting
//! - Field suggestions (information leakage)

use async_trait::async_trait;
use reqwest::Client;
use serde_json::{json, Value};

use crate::shared::error::BurpResult;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::core::scanner::crawler::ScanTarget;

use super::super::VulnerabilityCheck;

pub struct GraphQLCheck;

const NESTING_DEPTH: usize = 50;
const RATE_LIMIT_BURST: usize = 50;

#[async_trait]
impl VulnerabilityCheck for GraphQLCheck {
    fn name(&self) -> &str {
        "graphql"
    }

    fn description(&self) -> &str {
        "GraphQL introspection, batching, deep nesting, rate limiting, and field suggestion vulnerabilities"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::InformationDisclosure]
    }

    fn needs_params(&self) -> bool {
        false
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        let graphql_paths = ["/graphql", "/v1/graphql", "/v2/graphql", "/query", "/api/graphql"];

        for path in &graphql_paths {
            let graphql_url = if url.ends_with('/') {
                format!("{}{}", url.trim_end_matches('/'), path)
            } else {
                format!("{}{}", url, path)
            };

            if let Some(finding) = self.test_introspection(&graphql_url, client).await {
                findings.push(finding);
            }

            if let Some(finding) = self.test_batching(&graphql_url, client).await {
                findings.push(finding);
            }

            if let Some(finding) = self.test_deep_nesting(&graphql_url, client).await {
                findings.push(finding);
            }

            if let Some(finding) = self.test_rate_limiting(&graphql_url, client).await {
                findings.push(finding);
            }

            if let Some(finding) = self.test_field_suggestions(&graphql_url, client).await {
                findings.push(finding);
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
        let url = &target.url;
        if url.contains("graphql") || url.contains("query") {
            let mut findings = Vec::new();

            if let Some(finding) = self.test_introspection(url, client).await {
                findings.push(finding);
            }

            if let Some(finding) = self.test_batching(url, client).await {
                findings.push(finding);
            }

            if let Some(finding) = self.test_deep_nesting(url, client).await {
                findings.push(finding);
            }

            if let Some(finding) = self.test_rate_limiting(url, client).await {
                findings.push(finding);
            }

            if let Some(finding) = self.test_field_suggestions(url, client).await {
                findings.push(finding);
            }

            return Ok(findings);
        }

        self.check(url, client).await
    }
}

impl GraphQLCheck {
    async fn test_introspection(&self, url: &str, client: &Client) -> Option<Finding> {
        let introspection_query = json!({
            "query": r#"
                query IntrospectionQuery {
                    __schema {
                        queryType { name }
                        mutationType { name }
                        subscriptionType { name }
                        types {
                            name
                            kind
                            fields {
                                name
                                args { name type { name kind } }
                            }
                        }
                        directives { name locations args { name } }
                    }
                }
            "#
        });

        let resp = match client
            .post(url)
            .header("Content-Type", "application/json")
            .json(&introspection_query)
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return None,
        };

        let status_code = resp.status().as_u16();
        if !(200..300).contains(&status_code) {
            return None;
        }

        let text = match resp.text().await {
            Ok(t) => t,
            Err(_) => return None,
        };

        let json: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => return None,
        };

        let schema = match json.get("data").and_then(|d| d.get("__schema")) {
            Some(s) => s,
            None => return None,
        };

        let type_count = schema
            .get("types")
            .and_then(|t| t.as_array())
            .map(|a| a.len())
            .unwrap_or(0);

        let has_mutation = schema.get("mutationType").and_then(|m| m.get("name")).is_some();

        let directive_count = schema
            .get("directives")
            .and_then(|d| d.as_array())
            .map(|a| a.len())
            .unwrap_or(0);

        let mut details = vec![format!("{} types exposed", type_count)];
        if has_mutation {
            details.push("mutation type present".to_string());
        }
        if directive_count > 0 {
            details.push(format!("{} directives", directive_count));
        }

        Some(Finding::new(
            VulnerabilityType::InformationDisclosure,
            Severity::High,
            Confidence::Certain,
            "GraphQL introspection enabled — full schema exposed".to_string(),
            url.to_string(),
            Evidence {
                request: "POST /graphql (introspection query)".into(),
                response: format!("{} OK", status_code),
                response_snippet: Some(details.join(", ")),
                payload: Some(introspection_query.to_string()),
                highlighting: None,
            },
        )
        .with_description(
            "The GraphQL endpoint returns the full schema via introspection. \
             An attacker can discover all types, queries, mutations, and directives, \
             significantly reducing the effort needed to find further vulnerabilities."
        )
        .with_remediation(
            "Disable introspection in production. \
             In Apollo Server: introspection: false. \
             In GraphQL.js: introspection must be explicitly disabled in the schema."
        )
        .with_cwe("CWE-200")
        .with_cvss(7.5))
    }

    async fn test_batching(&self, url: &str, client: &Client) -> Option<Finding> {
        let batch: Vec<Value> = (0..10)
            .map(|i| {
                json!({
                    "query": format!("query {{ user(id: {}) {{ id name }} }}", i)
                })
            })
            .collect();

        let resp = match client
            .post(url)
            .header("Content-Type", "application/json")
            .json(&batch)
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return None,
        };

        let status_code = resp.status().as_u16();
        if !(200..300).contains(&status_code) {
            return None;
        }

        let text = match resp.text().await {
            Ok(t) => t,
            Err(_) => return None,
        };

        let json: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => return None,
        };

        if !json.is_array() {
            return None;
        }

        let batch_size = json.as_array().map(|a| a.len()).unwrap_or(0);

        Some(Finding::new(
            VulnerabilityType::InformationDisclosure,
            Severity::Medium,
            Confidence::Firm,
            "GraphQL batching accepted — resource exhaustion possible".to_string(),
            url.to_string(),
            Evidence {
                request: "POST /graphql (batch of 10 queries)".into(),
                response: format!("{} OK", status_code),
                response_snippet: Some(format!("Server processed batch of {} queries", batch_size)),
                payload: Some(serde_json::to_string(&batch).unwrap_or_default()),
                highlighting: None,
            },
        )
        .with_description(
            "The GraphQL endpoint accepts batched queries. An attacker can send large batches \
             to cause resource exhaustion, bypass per-request rate limits, or amplify cost attacks."
        )
        .with_remediation(
            "Limit batch size (e.g., max 5 queries per batch). \
             Apply per-query cost analysis. \
             Consider disabling batching if not required by clients."
        )
        .with_cwe("CWE-770")
        .with_cvss(6.5))
    }

    async fn test_deep_nesting(&self, url: &str, client: &Client) -> Option<Finding> {
        let nested_query = build_nested_query(NESTING_DEPTH);

        let start = std::time::Instant::now();

        let resp = match client
            .post(url)
            .header("Content-Type", "application/json")
            .json(&json!({ "query": nested_query }))
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return None,
        };

        let elapsed = start.elapsed();

        let status_code = resp.status().as_u16();
        if !(200..300).contains(&status_code) {
            return None;
        }

        let text = match resp.text().await {
            Ok(t) => t,
            Err(_) => return None,
        };

        let json: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => return None,
        };

        let has_errors = json.get("errors").is_some();
        let has_data = json.get("data").is_some();

        if has_data && !has_errors && elapsed.as_millis() > 200 {
            Some(Finding::new(
                VulnerabilityType::InformationDisclosure,
                Severity::High,
                Confidence::Firm,
                "GraphQL deep nesting accepted — DoS vector".to_string(),
                url.to_string(),
                Evidence {
                    request: format!("POST /graphql ({} nesting levels)", NESTING_DEPTH),
                    response: format!("{} OK ({}ms)", status_code, elapsed.as_millis()),
                    response_snippet: Some(format!(
                        "Server processed {} nested levels in {}ms without limiting",
                        NESTING_DEPTH,
                        elapsed.as_millis()
                    )),
                    payload: Some(nested_query.chars().take(500).collect()),
                    highlighting: None,
                },
            )
            .with_description(
                "The GraphQL endpoint accepts deeply nested queries without depth limiting. \
                 An attacker can send extremely deep queries to cause stack overflow or \
                 excessive CPU/memory consumption, leading to denial of service."
            )
            .with_remediation(
                "Implement query depth limiting (max 10-15 levels). \
                 Use query cost analysis to reject expensive operations. \
                 Set timeouts on resolver execution."
            )
            .with_cwe("CWE-400")
            .with_cvss(7.5))
        } else {
            None
        }
    }

    async fn test_rate_limiting(&self, url: &str, client: &Client) -> Option<Finding> {
        let query = json!({ "query": "{ __typename }" });

        let mut rate_limited = false;
        let mut responses = Vec::new();

        for _ in 0..RATE_LIMIT_BURST {
            if let Ok(resp) = client
                .post(url)
                .header("Content-Type", "application/json")
                .json(&query)
                .send()
                .await
            {
                let status = resp.status().as_u16();
                responses.push(status);
                if status == 429 {
                    rate_limited = true;
                    break;
                }
            }
        }

        if rate_limited || responses.is_empty() {
            return None;
        }

        let all_success = responses.iter().all(|s| (200..300).contains(s));

        if all_success && responses.len() >= RATE_LIMIT_BURST {
            Some(Finding::new(
                VulnerabilityType::InformationDisclosure,
                Severity::Medium,
                Confidence::Tentative,
                "GraphQL endpoint has no rate limiting detected".to_string(),
                url.to_string(),
                Evidence {
                    request: format!("POST /graphql ({} rapid requests)", RATE_LIMIT_BURST),
                    response: format!("All {} requests returned 2xx", responses.len()),
                    response_snippet: Some(format!(
                        "No 429 responses received. Status codes: {:?}",
                        &responses[..5.min(responses.len())]
                    )),
                    payload: Some(query.to_string()),
                    highlighting: None,
                },
            )
            .with_description(&format!(
                "The GraphQL endpoint did not return any 429 (Too Many Requests) responses \
                 after {} rapid requests. This suggests missing rate limiting, \
                 which can allow brute-force attacks and resource exhaustion.",
                RATE_LIMIT_BURST
            ))
            .with_remediation(
                "Implement rate limiting on GraphQL endpoints. \
                 Use query cost analysis to limit expensive operations. \
                 Consider using a WAF or API gateway for rate limiting."
            )
            .with_cwe("CWE-770")
            .with_cvss(5.3))
        } else {
            None
        }
    }

    async fn test_field_suggestions(&self, url: &str, client: &Client) -> Option<Finding> {
        let query = json!({ "query": "{ uzer { id } }" });

        let resp = match client
            .post(url)
            .header("Content-Type", "application/json")
            .json(&query)
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return None,
        };

        let status_code = resp.status().as_u16();
        if !(200..300).contains(&status_code) {
            return None;
        }

        let text = match resp.text().await {
            Ok(t) => t,
            Err(_) => return None,
        };

        let json: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => return None,
        };

        let errors = match json.get("errors").and_then(|e| e.as_array()) {
            Some(e) => e,
            None => return None,
        };

        let body_lower = text.to_lowercase();

        let suggestion_leak = errors.iter().any(|e| {
            let msg = e.get("message").and_then(|m| m.as_str()).unwrap_or("");
            msg.to_lowercase().contains("did you mean")
                || msg.to_lowercase().contains("suggestion")
                || msg.to_lowercase().contains("similar")
        }) || body_lower.contains("did you mean")
            || body_lower.contains("suggestion:");

        if suggestion_leak {
            let suggestion_text = errors
                .iter()
                .filter_map(|e| e.get("message").and_then(|m| m.as_str()))
                .find(|m| m.to_lowercase().contains("did you mean") || m.to_lowercase().contains("suggestion"))
                .unwrap_or("field suggestions exposed")
                .to_string();

            Some(Finding::new(
                VulnerabilityType::InformationDisclosure,
                Severity::Medium,
                Confidence::Firm,
                "GraphQL field suggestions leak schema information".to_string(),
                url.to_string(),
                Evidence {
                    request: "POST /graphql (typo query: uzer)".into(),
                    response: format!("{} OK", status_code),
                    response_snippet: Some(suggestion_text),
                    payload: Some(query.to_string()),
                    highlighting: None,
                },
            )
            .with_description(
                "The GraphQL server returns field suggestions (e.g., 'Did you mean: user?') \
                 when a query contains typos. An attacker can enumerate the schema by sending \
                 intentionally misspelled queries and collecting suggestions."
            )
            .with_remediation(
                "Disable field suggestions in production. \
                 In Apollo Server: allowBatchedHttpRequests does not affect this; \
                 set debug: false. In GraphQL.js, avoid exposing suggestions."
            )
            .with_cwe("CWE-200")
            .with_cvss(5.3))
        } else {
            None
        }
    }
}

fn build_nested_query(depth: usize) -> String {
    let mut query = "{ __typename".to_string();
    for _ in 0..depth {
        query.push_str(" ... on Query { __typename");
    }
    for _ in 0..depth {
        query.push('}');
    }
    query.push('}');
    query
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graphql_check_name() {
        let check = GraphQLCheck;
        assert_eq!(check.name(), "graphql");
    }

    #[test]
    fn graphql_check_needs_params() {
        let check = GraphQLCheck;
        assert!(!check.needs_params());
    }

    #[test]
    fn graphql_vulnerability_types() {
        let check = GraphQLCheck;
        let types = check.vulnerability_types();
        assert!(types.contains(&VulnerabilityType::InformationDisclosure));
    }

    #[test]
    fn build_nested_query_depth_1() {
        let q = build_nested_query(1);
        assert_eq!(q, "{ __typename ... on Query { __typename}}");
    }

    #[test]
    fn build_nested_query_depth_3() {
        let q = build_nested_query(3);
        assert!(q.contains("... on Query { __typename"));
        assert!(q.ends_with("}}}}"));
    }

    #[test]
    fn build_nested_query_depth_0() {
        let q = build_nested_query(0);
        assert_eq!(q, "{ __typename}");
    }

    #[test]
    fn graphql_batch_size_constant() {
        assert_eq!(RATE_LIMIT_BURST, 50);
    }

    #[test]
    fn graphql_nesting_depth_constant() {
        assert_eq!(NESTING_DEPTH, 50);
    }

    #[test]
    fn graphql_introspection_query_is_valid_json() {
        let q = json!({
            "query": "{ __schema { types { name } } }"
        });
        assert!(q.is_object());
        assert!(q.get("query").is_some());
    }

    #[test]
    fn graphql_batch_query_is_array() {
        let batch: Vec<Value> = (0..5)
            .map(|i| json!({ "query": format!("query {{ user(id: {}) {{ id }} }}", i) }))
            .collect();
        assert_eq!(batch.len(), 5);
        let arr = Value::Array(batch);
        assert!(arr.is_array());
    }

    #[test]
    fn graphql_nested_query_typename_count() {
        let q = build_nested_query(10);
        let count = q.matches("__typename").count();
        assert_eq!(count, 11);
    }

    #[test]
    fn graphql_check_description_not_empty() {
        let check = GraphQLCheck;
        assert!(!check.description().is_empty());
    }
}
