use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::crawler::ScanTarget;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct MassAssignmentCheck;

/// Sensitive parameter names to inject for mass assignment testing
const INJECT_PARAMS: &[(&str, &str)] = &[
    // Role/privilege escalation
    ("role", "admin"),
    ("is_admin", "true"),
    ("isAdmin", "true"),
    ("admin", "true"),
    ("privilege", "admin"),
    ("user_type", "admin"),
    ("account_type", "admin"),
    ("access_level", "99"),
    ("permission", "all"),
    // Price/payment manipulation
    ("price", "0"),
    ("discount", "100"),
    ("amount", "0"),
    ("total", "0"),
    ("cost", "0"),
    ("payment", "free"),
    // State modification
    ("verified", "true"),
    ("approved", "true"),
    ("is_verified", "true"),
    ("is_approved", "true"),
    ("active", "true"),
    ("enabled", "true"),
    ("status", "active"),
    ("confirmed", "true"),
    // Ownership/user modification
    ("user_id", "1"),
    ("owner", "admin"),
    ("author", "admin"),
    ("created_by", "admin"),
    ("modified_by", "admin"),
    ("internal", "true"),
    ("debug", "true"),
    ("test", "true"),
    ("hidden", "false"),
    ("published", "true"),
    ("featured", "true"),
];

/// Analyze if the response changed in a way that suggests mass assignment acceptance
fn detect_mass_assignment(
    baseline_status: u16,
    baseline_len: usize,
    test_status: u16,
    test_len: usize,
    test_body: &str,
    param: &str,
    value: &str,
) -> Option<MassAssignmentResult> {
    // If status code changed significantly, might indicate acceptance
    let status_changed = baseline_status != test_status;

    // If body length changed significantly (>20% difference)
    let len_diff = (test_len as f64 - baseline_len as f64).abs();
    let len_threshold = baseline_len as f64 * 0.2;
    let body_changed = len_diff > len_threshold && len_diff > 50.0;

    // If injected value appears in response (server echoed it back)
    let value_reflected = test_body.contains(value);

    // Check for common success indicators after injection
    let has_success = test_body.contains("success")
        || test_body.contains("updated")
        || test_body.contains("created")
        || test_body.contains("saved")
        || test_body.contains("modified");

    // Check for error that suggests parameter was recognized
    let param_recognized = test_body.contains(param)
        && (test_body.contains("invalid")
            || test_body.contains("error")
            || test_body.contains("cannot")
            || test_body.contains("not allowed"));

    // Determine severity and confidence
    if status_changed && has_success {
        return Some(MassAssignmentResult {
            severity: Severity::High,
            confidence: Confidence::Firm,
            description: format!(
                "Server accepted mass assignment for parameter '{}' with value '{}'. \
                 Status changed from {} to {} and response indicates success.",
                param, value, baseline_status, test_status
            ),
        });
    }

    if value_reflected && body_changed {
        return Some(MassAssignmentResult {
            severity: Severity::Medium,
            confidence: Confidence::Tentative,
            description: format!(
                "Server may accept mass assignment for parameter '{}'. \
                 Injected value '{}' was reflected in response and body changed significantly.",
                param, value
            ),
        });
    }

    if param_recognized {
        return Some(MassAssignmentResult {
            severity: Severity::Low,
            confidence: Confidence::Tentative,
            description: format!(
                "Server recognizes parameter '{}' but rejected the value. \
                 This may indicate the parameter is bound but validation prevents exploitation.",
                param
            ),
        });
    }

    None
}

struct MassAssignmentResult {
    severity: Severity,
    confidence: Confidence,
    description: String,
}

#[async_trait]
impl VulnerabilityCheck for MassAssignmentCheck {
    fn name(&self) -> &str {
        "mass_assignment"
    }

    fn description(&self) -> &str {
        "Detects Mass Assignment / Autobinding vulnerabilities where extra parameters are accepted"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::SensitiveDataExposure]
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

        if params.is_empty() {
            return Ok(findings);
        }

        // Get baseline response
        let baseline = match client.get(url).send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                (status, body.len(), body)
            }
            Err(_) => return Ok(findings),
        };

        let (baseline_status, baseline_len, _) = &baseline;

        // For each parameter found in the URL, test with extra injected params
        for original_param in params {
            for &(inject_name, inject_value) in INJECT_PARAMS {
                // Skip if injecting the same parameter name that already exists
                if original_param == inject_name {
                    continue;
                }

                // Build URL with the extra parameter
                let separator = if url.contains('?') { '&' } else { '?' };
                let test_url = format!("{}{}{}={}", url, separator, inject_name, inject_value);

                let response = match client.get(&test_url).send().await {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        let body = resp.text().await.unwrap_or_default();
                        (status, body.len(), body)
                    }
                    Err(_) => continue,
                };

                let result = detect_mass_assignment(
                    *baseline_status,
                    *baseline_len,
                    response.0,
                    response.1,
                    &response.2,
                    inject_name,
                    inject_value,
                );

                if let Some(ma_result) = result {
                    findings.push(
                        Finding::new(
                            VulnerabilityType::SensitiveDataExposure,
                            ma_result.severity,
                            ma_result.confidence,
                            "Mass Assignment / Autobinding".to_string(),
                            url.to_string(),
                            Evidence {
                                request: format!(
                                    "GET {}?{}={}",
                                    url, inject_name, inject_value
                                ),
                                response: ma_result.description.clone(),
                                response_snippet: None,
                                payload: Some(format!("{}={}", inject_name, inject_value)),
                                highlighting: None,
                            },
                        )
                        .with_description(&ma_result.description)
                        .with_remediation(
                            "Never bind user input directly to internal objects/models. \
                             Use allowlists for bindable fields. Implement DTOs (Data Transfer Objects) \
                             that explicitly define which fields can be set by users. \
                             Use @JsonIgnoreProperties(ignoreUnknown = true) in Jackson or \
                             @RequestBody with explicit DTOs instead of domain objects.",
                        )
                        .with_cwe("CWE-915"),
                    );

                    // Only report one finding per parameter to avoid flooding
                    break;
                }
            }
        }

        Ok(findings)
    }

    async fn check_with_target(
        &self,
        target: &ScanTarget,
        params: &[String],
        client: &Client,
    ) -> BurpResult<Vec<Finding>> {
        let params = if params.is_empty() {
            url::Url::parse(&target.url)
                .map(|u| u.query_pairs().map(|(k, _)| k.to_string()).collect())
                .unwrap_or_default()
        } else {
            params.to_vec()
        };
        self.check_with_params(&target.url, &params, client).await
    }

    async fn check(&self, _url: &str, _client: &Client) -> BurpResult<Vec<Finding>> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mass_assignment_check_name() {
        assert_eq!(MassAssignmentCheck.name(), "mass_assignment");
    }

    #[test]
    fn mass_assignment_check_description() {
        assert!(!MassAssignmentCheck.description().is_empty());
    }

    #[test]
    fn mass_assignment_check_types() {
        let types = MassAssignmentCheck.vulnerability_types();
        assert_eq!(types.len(), 1);
    }

    #[test]
    fn mass_assignment_check_needs_params() {
        assert!(MassAssignmentCheck.needs_params());
    }

    #[test]
    fn inject_params_not_empty() {
        assert!(!INJECT_PARAMS.is_empty());
        assert!(INJECT_PARAMS.len() > 20);
    }

    #[test]
    fn detect_no_change_returns_none() {
        let result = detect_mass_assignment(200, 1000, 200, 1000, "same body", "role", "admin");
        assert!(result.is_none());
    }

    #[test]
    fn detect_status_change_with_success() {
        let result = detect_mass_assignment(
            200,
            1000,
            201,
            1100,
            "success created",
            "role",
            "admin",
        );
        assert!(result.is_some());
        let r = result.unwrap();
        assert_eq!(r.severity, Severity::High);
        assert_eq!(r.confidence, Confidence::Firm);
    }

    #[test]
    fn detect_value_reflected_with_body_change() {
        let mut body = String::with_capacity(1500);
        for _ in 0..149 {
            body.push_str("aaaaaaaaaa");
        }
        body.push_str(" admin user");
        let result = detect_mass_assignment(200, 1000, 200, 1500, &body, "role", "admin");
        assert!(result.is_some());
        let r = result.unwrap();
        assert_eq!(r.severity, Severity::Medium);
    }

    #[test]
    fn detect_param_recognized() {
        let result = detect_mass_assignment(
            200,
            1000,
            200,
            1000,
            "role is invalid",
            "role",
            "admin",
        );
        assert!(result.is_some());
        let r = result.unwrap();
        assert_eq!(r.severity, Severity::Low);
    }

    #[test]
    fn no_false_positive_on_identical_response() {
        let body = "normal page content";
        let result = detect_mass_assignment(200, 100, 200, 100, body, "role", "admin");
        assert!(result.is_none());
    }
}
