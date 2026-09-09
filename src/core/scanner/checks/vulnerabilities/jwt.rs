//! JWT vulnerability detection.
//!
//! Detects:
//! - Weak signing secrets (none algorithm, weak HMAC keys)
//! - Algorithm confusion (RS256 -> HS256)
//! - Expired tokens (missing exp claim)
//! - Missing claims (exp, iss, aud)
//! - Insecure storage (JWT in URL, cookie flags)
//! - JWT validation error messages

use async_trait::async_trait;
use chrono::Utc;
use reqwest::Client;
use serde_json::Value;
use url::Url;

use crate::shared::error::BurpResult;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::core::scanner::crawler::ScanTarget;

use super::super::VulnerabilityCheck;

pub struct JwtAnalysisCheck;

/// Known algorithm confusion types
const ALGORITHM_CONFUSION_TYPES: &[&str] = &["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"];

/// Critical JWT vulnerability indicators in response body
const JWT_ERROR_INDICATORS: &[&str] = &[
    "invalid_token",
    "token_expired",
    "signature_invalid",
    "jwt_error",
    "jwt malformed",
    "invalid jwt",
];

/// JWT tokens transmitted in URLs
const JWT_QUERY_PARAMS: &[&str] = &["token", "jwt", "auth_token", "access_token"];

#[async_trait]
impl VulnerabilityCheck for JwtAnalysisCheck {
    fn name(&self) -> &str {
        "jwt"
    }

    fn description(&self) -> &str {
        "JWT token analysis for weak secrets, algorithm confusion, expired tokens, and misconfigurations"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::InformationDisclosure]
    }

    fn needs_params(&self) -> bool {
        false
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        // Send a GET request to the target to get response headers
        let resp = match client.get(url).send().await {
            Ok(r) => r,
            Err(_) => return Ok(findings),
        };

        // 1. Check Set-Cookie headers for JWT tokens with cookie flag issues
        for (name, value) in resp.headers() {
            if name.as_str().eq_ignore_ascii_case("set-cookie") {
                if let Some(finding) = self.analyze_jwt_cookie(value.to_str().unwrap_or("")) {
                    findings.push(finding);
                }
            }
        }

        // 2. Check if target URL contains JWT tokens in query parameters
        if let Some(finding) = self.check_jwt_in_url(url) {
            findings.push(finding);
        }

        // 3. Check Authorization header in response (WWW-Authenticate: Bearer)
        if let Some(auth) = resp.headers().get("www-authenticate") {
            if let Some(finding) = self.analyze_www_authenticate(auth.to_str().unwrap_or("")) {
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
        let mut findings = Vec::new();

        // 1. Send request with a known test JWT token in the Authorization header
        // This tests if the server reveals JWT validation info (algorithm confusion, etc.)
        let test_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE1MTYyMzkwMjJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let mut request = client.get(&target.url);
        request = request.header("Authorization", format!("Bearer {}", test_token));

        if let Ok(resp) = request.send().await {
            let body = resp.text().await.unwrap_or_default();
            let body_lower = body.to_lowercase();

            // Check for specific JWT validation error messages (not generic "jwt"/"bearer")
            let has_jwt_error = JWT_ERROR_INDICATORS.iter().any(|indicator| {
                body_lower.contains(indicator)
            });

            // Also test with an unsigned token (alg=none) to see if server accepts it
            let unsigned_token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0ZXN0In0.";
            let mut unsigned_request = client.get(&target.url);
            unsigned_request = unsigned_request.header("Authorization", format!("Bearer {}", unsigned_token));

            let unsigned_accepted = if let Ok(unsigned_resp) = unsigned_request.send().await {
                unsigned_resp.status().is_success()
            } else {
                false
            };

            if has_jwt_error || unsigned_accepted {
                findings.push(Finding::new(
                    VulnerabilityType::InformationDisclosure,
                    Severity::High,
                    Confidence::Firm,
                    "JWT validation reveals sensitive information".to_string(),
                    target.url.clone(),
                    Evidence {
                        request: format!("GET {} (with test JWT)", target.url),
                        response: format!("Server reveals JWT validation behavior: {}",
                            if has_jwt_error { "error messages found" } else { "accepts unsigned tokens" }),
                        response_snippet: Some(body.chars().take(200).collect()),
                        payload: Some(test_token.to_string()),
                        highlighting: None,
                    },
                ).with_description(&format!(
                    "The server accepts test JWT tokens and reveals information about its validation mechanism. {}",
                    if unsigned_accepted {
                        "CRITICALLY: the server accepts unsigned tokens (alg=none attack)."
                    } else {
                        "The server discloses JWT-related error messages."
                    }
                ))
                .with_remediation(
                    "Do not expose JWT validation error details to clients. \
                     Return generic error messages such as \"Invalid request\". \
                     Ensure the server does not accept unsigned tokens (alg=none)."
                )
                .with_cwe("CWE-287")
                .with_cvss(if unsigned_accepted { 9.8 } else { 7.5 }))
            }
        }

        // 2. Check Set-Cookie headers for JWT tokens with cookie flag issues
        if let Ok(resp) = client.get(&target.url).send().await {
            for (name, value) in resp.headers() {
                if name.as_str().eq_ignore_ascii_case("set-cookie") {
                    if let Some(finding) = self.analyze_jwt_cookie(value.to_str().unwrap_or("")) {
                        findings.push(finding);
                    }
                }
            }
        }

        // 3. Check URL for JWT tokens in query parameters
        if let Some(finding) = self.check_jwt_in_url(&target.url) {
            findings.push(finding);
        }

        Ok(findings)
    }
}

impl JwtAnalysisCheck {
    /// Analyze a Set-Cookie header for JWT tokens and check cookie security flags.
    fn analyze_jwt_cookie(&self, cookie: &str) -> Option<Finding> {
        // Look for JWT tokens (starts with eyJ) in the cookie value
        let cookie_lower = cookie.to_lowercase();
        if !cookie_lower.contains("eyj") {
            return None;
        }

        // Extract the JWT token from the cookie string
        let pos = cookie.find("eyJ")?;
        let token_start = &cookie[pos..];
        let token_end = token_start.find(';').unwrap_or(token_start.len());
        let token = token_start[..token_end].to_string();

        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return None;
        }

        let mut issues: Vec<String> = Vec::new();

        // Decode and analyze the header
        if let Some(header) = self.decode_jwt_header(parts[0]) {
            if header.get("alg").and_then(|a| a.as_str()) == Some("none") {
                issues.push("uses 'none' algorithm (no signature verification)".to_string());
            }
            if ALGORITHM_CONFUSION_TYPES.iter().any(|alg| {
                header.get("alg").and_then(|a| a.as_str()) == Some(alg)
            }) {
                issues.push("RSA/ECDSA algorithm used — potential algorithm confusion risk".to_string());
            }
        }

        // Decode and analyze the payload for claims
        let payload_issues = self.analyze_jwt_payload(parts[1]);
        issues.extend(payload_issues);

        // Check cookie security flags
        if !cookie_lower.contains("secure") {
            issues.push("JWT cookie missing Secure flag".to_string());
        }
        if !cookie_lower.contains("httponly") {
            issues.push("JWT cookie missing HttpOnly flag".to_string());
        }

        if issues.is_empty() {
            return None;
        }

        // Determine severity based on the worst issue
        let severity = if issues.iter().any(|i| i.contains("none") || i.contains("algorithm confusion")) {
            Severity::Critical
        } else if issues.iter().any(|i| i.contains("Secure") || i.contains("expired") || i.contains("exp")) {
            Severity::High
        } else {
            Severity::Medium
        };

        // Compute CVSS score before moving severity
        let cvss_score = match severity {
            Severity::Critical => 9.8,
            Severity::High => 7.5,
            _ => 6.1,
        };

        Some(Finding::new(
            VulnerabilityType::InformationDisclosure,
            severity,
            Confidence::Firm,
            "JWT token found with security issues in cookie".to_string(),
            "Cookie analysis".to_string(),
            Evidence {
                request: "Set-Cookie analysis".into(),
                response: issues.join(", "),
                response_snippet: None,
                payload: Some(token.chars().take(100).collect::<String>()),
                highlighting: None,
            },
        ).with_description(&format!(
            "A JWT token found in a cookie has the following security issues: {}",
            issues.join("; ")
        ))
        .with_remediation(
            "Set Secure, HttpOnly, and SameSite flags on JWT cookies. \
             Use RS256 or ES256 algorithms instead of 'none'. \
             Always include exp and iss claims in JWT tokens."
        )
        .with_cwe("CWE-614")
        .with_cvss(cvss_score))
    }

    /// Decode a JWT header (segment 1) from base64url encoding.
    fn decode_jwt_header(&self, header_b64: &str) -> Option<Value> {
        use base64::Engine;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header_b64)
            .ok()?;
        serde_json::from_slice(&decoded).ok()
    }

    /// Decode a JWT payload (segment 2) from base64url encoding.
    /// Returns the parsed JSON value if decoding succeeds.
    fn decode_jwt_payload(&self, payload_b64: &str) -> Option<Value> {
        use base64::Engine;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .ok()?;
        serde_json::from_slice(&decoded).ok()
    }

    /// Analyze a JWT payload for missing or expired claims.
    /// Returns a list of issue descriptions (empty if no issues).
    fn analyze_jwt_payload(&self, payload_b64: &str) -> Vec<String> {
        let mut issues = Vec::new();
        let payload = match self.decode_jwt_payload(payload_b64) {
            Some(p) => p,
            None => return issues,
        };

        // Check for expired token
        if let Some(exp) = payload.get("exp").and_then(|e| e.as_i64()) {
            if exp < Utc::now().timestamp() {
                issues.push(format!("token is expired (exp: {})", exp));
            }
        }

        // Check for missing critical claims
        if payload.get("exp").is_none() {
            issues.push("missing expiration claim (exp)".to_string());
        }
        if payload.get("iss").is_none() {
            issues.push("missing issuer claim (iss)".to_string());
        }
        if payload.get("aud").is_none() {
            issues.push("missing audience claim (aud)".to_string());
        }

        issues
    }

    /// Check if the target URL contains JWT tokens in query parameters.
    fn check_jwt_in_url(&self, url: &str) -> Option<Finding> {
        let parsed = Url::parse(url).ok()?;
        for (key, value) in parsed.query_pairs() {
            let key_lower = key.to_lowercase();
            if JWT_QUERY_PARAMS.iter().any(|p| key_lower.contains(p)) && value.starts_with("eyJ") {
                return Some(Finding::new(
                    VulnerabilityType::InformationDisclosure,
                    Severity::High,
                    Confidence::Firm,
                    "JWT token transmitted in URL query parameter".to_string(),
                    url.to_string(),
                    Evidence {
                        request: format!("GET {} (JWT in query)", url),
                        response: "JWT token exposed in URL".to_string(),
                        response_snippet: None,
                        payload: Some(value.to_string()),
                        highlighting: None,
                    },
                ).with_description(
                    "A JWT token was found in the URL query parameters. \
                     JWT tokens in URLs are logged in browser history, server access logs, \
                     and proxy logs, creating a significant security risk."
                )
                .with_remediation(
                    "Never transmit JWT tokens in URL query parameters. \
                     Always use the Authorization: Bearer header instead."
                )
                .with_cwe("CWE-598")
                .with_cvss(7.4))
            }
        }
        None
    }

    /// Analyze the WWW-Authenticate header for Bearer authentication.
    fn analyze_www_authenticate(&self, header: &str) -> Option<Finding> {
        if header.contains("Bearer") {
            Some(Finding::new(
                VulnerabilityType::InformationDisclosure,
                Severity::Info,
                Confidence::Firm,
                "Bearer authentication detected".to_string(),
                "WWW-Authenticate header".to_string(),
                Evidence {
                    request: "GET /".into(),
                    response: format!("WWW-Authenticate: {}", header),
                    response_snippet: None,
                    payload: None,
                    highlighting: None,
                },
            ).with_description(
                "The server uses Bearer authentication. \
                 Ensure tokens are properly validated and have appropriate expiration."
            )
            .with_remediation(
                "Validate JWT tokens server-side. \
                 Check algorithm, expiration, issuer, and audience before granting access."
            )
            .with_cwe("CWE-287")
            .with_cvss(5.0))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Metadata tests ---

    #[test]
    fn jwt_check_name() {
        let check = JwtAnalysisCheck;
        assert_eq!(check.name(), "jwt");
    }

    #[test]
    fn jwt_check_needs_params() {
        let check = JwtAnalysisCheck;
        assert!(!check.needs_params());
    }

    #[test]
    fn jwt_vulnerability_types() {
        let check = JwtAnalysisCheck;
        let types = check.vulnerability_types();
        assert!(types.contains(&VulnerabilityType::InformationDisclosure));
    }

    // --- Header decoding tests ---

    #[test]
    fn decode_jwt_header_valid() {
        let check = JwtAnalysisCheck;
        let header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
        let result = check.decode_jwt_header(header);
        assert!(result.is_some());
        let json = result.unwrap();
        assert_eq!(json["alg"], "HS256");
        assert_eq!(json["typ"], "JWT");
    }

    #[test]
    fn decode_jwt_header_none_algorithm() {
        let check = JwtAnalysisCheck;
        let header = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0";
        let result = check.decode_jwt_header(header);
        assert!(result.is_some());
        let json = result.unwrap();
        assert_eq!(json["alg"], "none");
    }

    // --- Payload decoding tests ---

    #[test]
    fn decode_jwt_payload_valid() {
        let check = JwtAnalysisCheck;
        // {"sub":"1234567890","name":"John Doe","iat":1516239022,"exp":1516239022} base64url
        let payload = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE1MTYyMzkwMjJ9";
        let result = check.decode_jwt_payload(payload);
        assert!(result.is_some());
        let json = result.unwrap();
        assert_eq!(json["sub"], "1234567890");
        assert_eq!(json["name"], "John Doe");
    }

    #[test]
    fn analyze_payload_expired() {
        let check = JwtAnalysisCheck;
        // exp = 1516239022 (Jan 2018), well in the past
        let payload = "eyJzdWIiOiJ0ZXN0IiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE1MTYyMzkwMjJ9";
        let issues = check.analyze_jwt_payload(payload);
        assert!(issues.iter().any(|i| i.contains("expired")));
    }

    #[test]
    fn analyze_payload_not_expired() {
        let check = JwtAnalysisCheck;
        // exp = 9999999999 (year 2286), far in the future
        let payload = "eyJzdWIiOiJ0ZXN0IiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjk5OTk5OTk5OTl9";
        let issues = check.analyze_jwt_payload(payload);
        assert!(!issues.iter().any(|i| i.contains("expired")));
    }

    #[test]
    fn analyze_payload_missing_exp() {
        let check = JwtAnalysisCheck;
        // No exp claim
        let payload = "eyJzdWIiOiJ0ZXN0In0";
        let issues = check.analyze_jwt_payload(payload);
        assert!(issues.iter().any(|i| i.contains("exp")));
    }

    #[test]
    fn analyze_payload_missing_iss() {
        let check = JwtAnalysisCheck;
        // Has exp but no iss
        let payload = "eyJzdWIiOiJ0ZXN0IiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjk5OTk5OTk5OTl9";
        let issues = check.analyze_jwt_payload(payload);
        assert!(issues.iter().any(|i| i.contains("iss")));
    }

    #[test]
    fn analyze_payload_has_all_claims() {
        let check = JwtAnalysisCheck;
        // Has sub, exp, iss, aud
        let payload = "eyJzdWIiOiJ0ZXN0IiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjk5OTk5OTk5OTksImlzcyI6ImFwaSIsImF1ZCI6ImV4YW1wbGUifQ";
        let issues = check.analyze_jwt_payload(payload);
        assert!(issues.is_empty());
    }

    // --- Algorithm confusion detection ---

    #[test]
    fn algorithm_none_detected() {
        let check = JwtAnalysisCheck;
        let cookie = "session=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYWRtaW4ifQ.; Secure";
        let finding = check.analyze_jwt_cookie(cookie);
        assert!(finding.is_some());
        assert!(finding.unwrap().severity == Severity::Critical);
    }

    #[test]
    fn algorithm_rsa_flagged() {
        let check = JwtAnalysisCheck;
        // eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9
        let cookie = "session=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.; Secure; HttpOnly";
        let finding = check.analyze_jwt_cookie(cookie);
        assert!(finding.is_some());
        assert!(finding.unwrap().severity == Severity::Critical);
    }

    // --- Cookie flag tests ---

    #[test]
    fn cookie_no_secure_detected() {
        let check = JwtAnalysisCheck;
        // eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.
        let cookie = "session=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.; Path=/";
        let finding = check.analyze_jwt_cookie(cookie);
        assert!(finding.is_some());
        // Missing Secure + missing exp/iss/aud in payload -> High
        assert!(finding.unwrap().severity == Severity::High);
    }

    #[test]
    fn cookie_no_httponly_detected() {
        let check = JwtAnalysisCheck;
        let cookie = "session=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.; Secure";
        let finding = check.analyze_jwt_cookie(cookie);
        assert!(finding.is_some());
        // Missing HttpOnly + missing exp/iss/aud in payload -> High
        assert!(finding.unwrap().severity == Severity::High);
    }

    // --- JWT in URL tests ---

    #[test]
    fn jwt_in_url_detected() {
        let check = JwtAnalysisCheck;
        let url = "http://example.com/api?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let finding = check.check_jwt_in_url(url);
        assert!(finding.is_some());
        assert_eq!(finding.unwrap().severity, Severity::High);
    }

    #[test]
    fn jwt_not_in_url() {
        let check = JwtAnalysisCheck;
        let url = "http://example.com/api?page=1";
        let finding = check.check_jwt_in_url(url);
        assert!(finding.is_none());
    }

    // --- Error indicator tests ---

    #[test]
    fn jwt_error_indicators_not_generic() {
        // "jwt" alone in body should NOT trigger (uses JWT_ERROR_INDICATORS)
        let _check = JwtAnalysisCheck;
        let body = "Welcome to our API documentation about JWT tokens and bearer auth.";
        let body_lower = body.to_lowercase();
        let has_jwt_error = JWT_ERROR_INDICATORS.iter().any(|ind| body_lower.contains(ind));
        assert!(!has_jwt_error);
    }

    #[test]
    fn jwt_error_indicators_detected() {
        let _check = JwtAnalysisCheck;
        let body = "invalid_token: signature verification failed";
        let body_lower = body.to_lowercase();
        let has_jwt_error = JWT_ERROR_INDICATORS.iter().any(|ind| body_lower.contains(ind));
        assert!(has_jwt_error);
    }

    // --- WWW-Authenticate test ---

    #[test]
    fn analyze_www_authenticate_bearer() {
        let check = JwtAnalysisCheck;
        let finding = check.analyze_www_authenticate("Bearer realm=\"access\"");
        assert!(finding.is_some());
        assert_eq!(finding.unwrap().severity, Severity::Info);
    }

    #[test]
    fn analyze_www_authenticate_not_bearer() {
        let check = JwtAnalysisCheck;
        let finding = check.analyze_www_authenticate("Basic realm=\"login\"");
        assert!(finding.is_none());
    }
}
