use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct BruteForceCheck;

pub const LOGIN_ENDPOINTS: &[&str] = &[
    "/login",
    "/signin",
    "/signin/",
    "/login/",
    "/auth",
    "/auth/login",
    "/api/login",
    "/api/auth",
    "/api/auth/login",
    "/api/v1/login",
    "/api/v1/auth",
    "/api/v1/auth/login",
    "/api/sessions",
    "/api/token",
    "/wp-login.php",
    "/wp-admin/",
    "/administrator/",
    "/admin/login",
    "/user/login",
    "/account/login",
    "/accounts/login",
    "/session/new",
    "/sessions/new",
    "/sign_in",
    "/log_in",
    "/authenticate",
    "/identity/login",
    "/member/login",
    "/portal/login",
    "/system/login",
    "/console/login",
    "/j_security_check",
    "/j_spring_security_check",
    "/cas/login",
    "/oauth/authorize",
    "/oauth2/authorize",
];

pub const RATE_LIMIT_HEADERS: &[&str] = &[
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "x-ratelimit-policy",
    "retry-after",
    "x-rate-limit-limit",
    "x-rate-limit-remaining",
    "x-rate-limit-reset",
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-reset",
    "x-content-rate-limit",
    "x-requests-limit",
    "x-requests-remaining",
];

pub const LOCKOUT_MESSAGES: &[&str] = &[
    "too many attempts",
    "too many failed",
    "too many login",
    "too many requests",
    "account locked",
    "account temporarily locked",
    "account has been locked",
    "account has been disabled",
    "account suspended",
    "temporarily locked",
    "temporarily disabled",
    "temporarily blocked",
    "rate limit exceeded",
    "rate limiting",
    "brute force",
    "brute-force",
    "maximum retries",
    "exceeded maximum",
    "maximum login attempts",
    "maximum number of",
    "you have exceeded",
    "try again later",
    "try again in",
    "wait before trying",
    "please wait",
    "slow down",
    "throttled",
    "throttle limit",
    "security lock",
    "login attempts exceeded",
    "failed login attempts",
    "incorrect password",
    "invalid credentials",
    "authentication failed",
];

pub const COMMON_CREDENTIALS: &[(&str, &str)] = &[
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("admin", "admin123"),
    ("root", "root"),
    ("root", "toor"),
    ("root", "password"),
    ("test", "test"),
    ("test", "password"),
    ("user", "user"),
    ("user", "password"),
    ("guest", "guest"),
    ("guest", "password"),
    ("administrator", "administrator"),
    ("administrator", "password"),
    ("demo", "demo"),
    ("demo", "password"),
    ("admin", "pass"),
    ("admin", "1234"),
    ("admin", "12345"),
];

pub const COMMON_LOGIN_PARAMS: &[&str] = &[
    "username",
    "user",
    "email",
    "login",
    "name",
    "userid",
    "user_id",
    "account",
    "usr",
    "id",
];

pub const COMMON_PASSWORD_PARAMS: &[&str] = &[
    "password",
    "pass",
    "passwd",
    "pwd",
    "secret",
    "credential",
    "key",
    "passw",
    "pw",
];

fn detect_login_form(html: &str) -> bool {
    let html_lower = html.to_lowercase();
    let has_password_input = html_lower.contains(r#"type="password""#)
        || html_lower.contains(r#"type='password'"#)
        || html_lower.contains("type=\"password\"")
        || html_lower.contains("input_type_password");
    let has_login_indicators = html_lower.contains("login")
        || html_lower.contains("sign in")
        || html_lower.contains("signin")
        || html_lower.contains("log in")
        || html_lower.contains("authenticate")
        || html_lower.contains("credential");
    has_password_input && has_login_indicators
}

fn detect_lockout(body: &str) -> Option<&'static str> {
    let body_lower = body.to_lowercase();
    LOCKOUT_MESSAGES
        .iter()
        .find(|&&msg| body_lower.contains(msg))
        .copied()
}

fn detect_rate_limit_headers(headers: &std::collections::HashMap<String, String>) -> Option<String> {
    let mut found = Vec::new();

    for header_name in RATE_LIMIT_HEADERS {
        if let Some(value) = headers.get(*header_name) {
            found.push(format!("{}: {}", header_name, value));
        }
    }

    if found.is_empty() {
        None
    } else {
        Some(found.join(", "))
    }
}

fn has_rate_limit_response(status: u16, body: &str) -> bool {
    if status == 429 {
        return true;
    }
    let body_lower = body.to_lowercase();
    if status == 403 || status == 503 {
        return LOCKOUT_MESSAGES
            .iter()
            .any(|&msg| body_lower.contains(msg));
    }
    false
}

fn extract_login_params(html: &str) -> (Vec<String>, Vec<String>) {
    let mut usernames = Vec::new();
    let mut passwords = Vec::new();

    let input_pattern = regex::Regex::new(r#"<input[^>]+name\s*=\s*["']([^"']+)["']"#).unwrap();

    for cap in input_pattern.captures_iter(html) {
        if let Some(name) = cap.get(1) {
            let name_str = name.as_str().to_lowercase();
            if COMMON_LOGIN_PARAMS.contains(&name_str.as_str()) && !usernames.contains(&name_str) {
                usernames.push(name_str.clone());
            }
            if COMMON_PASSWORD_PARAMS.contains(&name_str.as_str()) && !passwords.contains(&name_str) {
                passwords.push(name_str);
            }
        }
    }

    (usernames, passwords)
}

fn truncate_str(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        format!("{}...", &s[..max_len])
    }
}

async fn detect_login_endpoints(url: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();
    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return findings,
    };

    let base = format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""));

    for endpoint in LOGIN_ENDPOINTS {
        let endpoint_url = format!("{}{}", base, endpoint);

        if let Ok(resp) = client.get(&endpoint_url).send().await {
            let status = resp.status().as_u16();
            if status == 200 || status == 302 || status == 301 {
                let headers: std::collections::HashMap<String, String> = resp
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                    .collect();

                if let Ok(body) = resp.text().await {
                    if detect_login_form(&body) {
                        let has_rate_limit = detect_rate_limit_headers(&headers);
                        let (user_params, pass_params) = extract_login_params(&body);

                        findings.push(
                            Finding::new(
                                VulnerabilityType::MissingSecurityHeader,
                                if has_rate_limit.is_some() { Severity::Info } else { Severity::Medium },
                                Confidence::Firm,
                                format!("Login endpoint found: {}", endpoint),
                                url.to_string(),
                                Evidence {
                                    request: format!("GET {}", endpoint_url),
                                    response: format!(
                                        "{} - Login form detected. Rate limiting: {}",
                                        status,
                                        has_rate_limit.as_deref().unwrap_or("NOT DETECTED")
                                    ),
                                    response_snippet: Some(truncate_str(&body, 500)),
                                    payload: None,
                                    highlighting: None,
                                },
                            )
                            .with_description(&format!(
                                "Login endpoint '{}' was found with {} username params and {} password params. \
                                 Rate limiting: {}.",
                                endpoint,
                                user_params.len(),
                                pass_params.len(),
                                has_rate_limit.as_deref().unwrap_or("NOT DETECTED")
                            ))
                            .with_remediation(
                                "Implement rate limiting on login endpoints. \
                                 Add account lockout after failed attempts. \
                                 Use CAPTCHA after multiple failures. \
                                 Implement progressive delays.",
                            )
                            .with_cwe("CWE-307")
                            .with_cvss(if has_rate_limit.is_some() { 3.0 } else { 7.5 }),
                        );
                    }
                }
            }
        }
    }

    findings
}

async fn test_rate_limiting(url: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut blocked = false;
    let mut rate_limit_detected = false;
    let mut lockout_msg = None;
    let mut last_status = 0;
    let mut last_headers = std::collections::HashMap::new();

    for (username, password) in COMMON_CREDENTIALS.iter().take(10) {
        let mut form_data = std::collections::HashMap::new();
        form_data.insert("username", *username);
        form_data.insert("password", *password);
        form_data.insert("user", *username);
        form_data.insert("pass", *password);

        if let Ok(resp) = client.post(url).form(&form_data).send().await {
            last_status = resp.status().as_u16();

            last_headers = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();

            if let Ok(body) = resp.text().await {
                if let Some(msg) = detect_lockout(&body) {
                    lockout_msg = Some(msg);
                    blocked = true;
                    break;
                }

                if has_rate_limit_response(last_status, &body) {
                    blocked = true;
                    break;
                }

                if detect_rate_limit_headers(&last_headers).is_some() {
                    rate_limit_detected = true;
                }
            }
        }
    }

    if blocked {
        findings.push(
            Finding::new(
                VulnerabilityType::MissingSecurityHeader,
                Severity::Low,
                Confidence::Certain,
                "Rate limiting / account lockout detected on login".to_string(),
                url.to_string(),
                Evidence {
                    request: format!("POST {} (10 login attempts)", url),
                    response: format!(
                        "Blocked after attempts. Status: {}. Lockout: {}. Rate headers: {}",
                        last_status,
                        lockout_msg.unwrap_or("none"),
                        detect_rate_limit_headers(&last_headers).unwrap_or_else(|| "none".to_string())
                    ),
                    response_snippet: None,
                    payload: None,
                    highlighting: None,
                },
            )
            .with_description(&format!(
                "The login endpoint has rate limiting or account lockout. \
                 Lockout message: {}. This is a positive security control.",
                lockout_msg.unwrap_or("N/A")
            ))
            .with_remediation(
                "Rate limiting is properly implemented. \
                 Consider adding CAPTCHA and progressive delays for better UX.",
            )
            .with_cwe("CWE-307")
            .with_cvss(0.0),
        );
    } else if rate_limit_detected {
        findings.push(
            Finding::new(
                VulnerabilityType::MissingSecurityHeader,
                Severity::Info,
                Confidence::Firm,
                "Rate limit headers present but no lockout detected".to_string(),
                url.to_string(),
                Evidence {
                    request: format!("POST {} (10 login attempts)", url),
                    response: format!(
                        "No lockout after 10 attempts. Status: {}. Rate headers: {}",
                        last_status,
                        detect_rate_limit_headers(&last_headers).unwrap_or_else(|| "none".to_string())
                    ),
                    response_snippet: None,
                    payload: None,
                    highlighting: None,
                },
            )
            .with_description(
                "Rate limit headers are present but the server did not lock out after 10 failed attempts. \
                 The rate limit may not be properly enforced.",
            )
            .with_remediation(
                "Ensure rate limiting is enforced server-side. \
                 Implement account lockout after a reasonable number of failed attempts.",
            )
            .with_cwe("CWE-307")
            .with_cvss(5.0),
        );
    } else {
        findings.push(
            Finding::new(
                VulnerabilityType::MissingSecurityHeader,
                Severity::High,
                Confidence::Firm,
                "No rate limiting detected on login endpoint".to_string(),
                url.to_string(),
                Evidence {
                    request: format!("POST {} (10 login attempts)", url),
                    response: format!(
                        "No lockout or rate limiting after 10 attempts. Last status: {}",
                        last_status
                    ),
                    response_snippet: None,
                    payload: None,
                    highlighting: None,
                },
            )
            .with_description(
                "The login endpoint does not implement rate limiting or account lockout. \
                 An attacker can perform unlimited brute force attempts.",
            )
            .with_remediation(
                "Implement rate limiting (e.g., 5 attempts per minute). \
                 Add account lockout after 3-5 failed attempts. \
                 Use CAPTCHA after multiple failures. \
                 Implement progressive delays between attempts.",
            )
            .with_cwe("CWE-307")
            .with_cvss(7.5),
        );
    }

    findings
}

async fn check_rate_limit_headers(url: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Ok(resp) = client.get(url).send().await {
        let headers: std::collections::HashMap<String, String> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();

        let rate_headers = detect_rate_limit_headers(&headers);
        if let Some(header_info) = rate_headers {
            let remaining = headers
                .get("x-ratelimit-remaining")
                .or_else(|| headers.get("x-rate-limit-remaining"))
                .or_else(|| headers.get("ratelimit-remaining"));

            if let Some(remaining_val) = remaining {
                if let Ok(val) = remaining_val.parse::<i64>() {
                    if val <= 0 {
                        findings.push(
                            Finding::new(
                                VulnerabilityType::MissingSecurityHeader,
                                Severity::Low,
                                Confidence::Certain,
                                "Rate limit exceeded on endpoint".to_string(),
                                url.to_string(),
                                Evidence {
                                    request: format!("GET {}", url),
                                    response: format!("Rate limit headers: {}", header_info),
                                    response_snippet: None,
                                    payload: None,
                                    highlighting: None,
                                },
                            )
                            .with_description(&format!(
                                "The endpoint has rate limiting and the limit has been reached. \
                                 Headers: {}",
                                header_info
                            ))
                            .with_remediation(
                                "Rate limiting is properly configured. \
                                 Monitor for brute force attempts.",
                            )
                            .with_cwe("CWE-307")
                            .with_cvss(0.0),
                        );
                    }
                }
            }
        }
    }

    findings
}

#[async_trait]
impl VulnerabilityCheck for BruteForceCheck {
    fn name(&self) -> &str {
        "brute_force"
    }

    fn description(&self) -> &str {
        "Detects missing rate limiting and account lockout on login endpoints (CWE-307)"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::MissingSecurityHeader]
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        findings.extend(detect_login_endpoints(url, client).await);
        findings.extend(test_rate_limiting(url, client).await);
        findings.extend(check_rate_limit_headers(url, client).await);

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_name() {
        assert_eq!(BruteForceCheck.name(), "brute_force");
    }

    #[test]
    fn check_description() {
        assert!(!BruteForceCheck.description().is_empty());
    }

    #[test]
    fn check_types() {
        let types = BruteForceCheck.vulnerability_types();
        assert_eq!(types.len(), 1);
        assert!(types.contains(&VulnerabilityType::MissingSecurityHeader));
    }

    #[test]
    fn check_no_params() {
        assert!(!BruteForceCheck.needs_params());
    }

    #[test]
    fn detect_login_form_with_password() {
        let html = r#"<form><input type="text" name="username"><input type="password" name="password"><input type="submit" value="Login"></form>"#;
        assert!(detect_login_form(html));
    }

    #[test]
    fn detect_login_form_without_password() {
        let html = r#"<form><input type="text" name="query"><input type="submit" value="Search"></form>"#;
        assert!(!detect_login_form(html));
    }

    #[test]
    fn detect_login_form_with_login_text() {
        let html = r#"<form><input type="password" name="pwd"><button>Sign In</button></form>"#;
        assert!(detect_login_form(html));
    }

    #[test]
    fn detect_lockout_found() {
        assert!(detect_lockout("Account temporarily locked").is_some());
        assert!(detect_lockout("Too many failed attempts").is_some());
        assert!(detect_lockout("Rate limit exceeded").is_some());
        assert!(detect_lockout("Your account has been locked due to too many attempts").is_some());
    }

    #[test]
    fn detect_lockout_not_found() {
        assert!(detect_lockout("Login successful").is_none());
        assert!(detect_lockout("Welcome back").is_none());
    }

    #[test]
    fn detect_rate_limit_headers_present() {
        let mut headers = std::collections::HashMap::new();
        headers.insert("x-ratelimit-limit".to_string(), "100".to_string());
        headers.insert("x-ratelimit-remaining".to_string(), "95".to_string());
        let result = detect_rate_limit_headers(&headers);
        assert!(result.is_some());
        assert!(result.unwrap().contains("x-ratelimit-limit"));
    }

    #[test]
    fn detect_rate_limit_headers_absent() {
        let headers = std::collections::HashMap::new();
        assert!(detect_rate_limit_headers(&headers).is_none());
    }

    #[test]
    fn has_rate_limit_response_429() {
        assert!(has_rate_limit_response(429, ""));
    }

    #[test]
    fn has_rate_limit_response_403_with_lockout() {
        assert!(has_rate_limit_response(403, "Account temporarily locked"));
    }

    #[test]
    fn has_rate_limit_response_403_without_lockout() {
        assert!(!has_rate_limit_response(403, "Forbidden"));
    }

    #[test]
    fn has_rate_limit_response_200() {
        assert!(!has_rate_limit_response(200, ""));
    }

    #[test]
    fn extract_login_params_basic() {
        let html = r#"<input name="username"><input name="password">"#;
        let (users, passes) = extract_login_params(html);
        assert!(users.contains(&"username".to_string()));
        assert!(passes.contains(&"password".to_string()));
    }

    #[test]
    fn extract_login_params_email() {
        let html = r#"<input name="email"><input name="pass">"#;
        let (users, passes) = extract_login_params(html);
        assert!(users.contains(&"email".to_string()));
        assert!(passes.contains(&"pass".to_string()));
    }

    #[test]
    fn extract_login_params_none() {
        let html = r#"<input name="search"><input name="q">"#;
        let (users, passes) = extract_login_params(html);
        assert!(users.is_empty());
        assert!(passes.is_empty());
    }

    #[test]
    fn login_endpoints_count() {
        assert!(LOGIN_ENDPOINTS.len() >= 30);
    }

    #[test]
    fn rate_limit_headers_count() {
        assert!(RATE_LIMIT_HEADERS.len() >= 10);
    }

    #[test]
    fn lockout_messages_count() {
        assert!(LOCKOUT_MESSAGES.len() >= 25);
    }

    #[test]
    fn common_credentials_count() {
        assert!(COMMON_CREDENTIALS.len() >= 15);
    }

    #[test]
    fn common_login_params_include_username() {
        assert!(COMMON_LOGIN_PARAMS.contains(&"username"));
    }

    #[test]
    fn common_password_params_include_password() {
        assert!(COMMON_PASSWORD_PARAMS.contains(&"password"));
    }

    #[test]
    fn login_endpoints_have_slash() {
        for endpoint in LOGIN_ENDPOINTS {
            assert!(endpoint.starts_with('/'), "Login endpoint '{}' should start with /", endpoint);
        }
    }
}
