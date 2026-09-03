//! Cookie security analysis.
//!
//! Analyzes cookies for security issues: missing Secure, HttpOnly, SameSite flags.

use std::collections::HashMap;

/// SameSite attribute values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SameSiteValue {
    Strict,
    Lax,
    None,
    Unset,
}

impl std::fmt::Display for SameSiteValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Strict => write!(f, "Strict"),
            Self::Lax => write!(f, "Lax"),
            Self::None => write!(f, "None"),
            Self::Unset => write!(f, "Unset"),
        }
    }
}

/// Security properties of a cookie.
#[derive(Debug, Clone)]
pub struct CookieSecurity {
    pub name: String,
    pub secure: bool,
    pub httponly: bool,
    pub samesite: SameSiteValue,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub max_age: Option<i64>,
    pub is_session: bool,
}

/// Security issues found with a cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieIssue {
    MissingSecure,
    MissingHttpOnly,
    MissingSameSite,
    SameSiteNoneWithoutSecure,
    ExcessiveMaxAge(i64),
    OverlyBroadPath,
    SensitiveName(String),
}

impl CookieIssue {
    pub fn description(&self) -> String {
        match self {
            Self::MissingSecure => "Cookie missing Secure flag (sent over HTTP)".to_string(),
            Self::MissingHttpOnly => {
                "Cookie missing HttpOnly flag (accessible via JavaScript)".to_string()
            }
            Self::MissingSameSite => "Cookie missing SameSite attribute (CSRF risk)".to_string(),
            Self::SameSiteNoneWithoutSecure => "SameSite=None without Secure flag".to_string(),
            Self::ExcessiveMaxAge(age) => format!("Cookie has excessive Max-Age: {} seconds", age),
            Self::OverlyBroadPath => "Cookie path is too broad (/)".to_string(),
            Self::SensitiveName(name) => format!("Cookie '{}' may contain sensitive data", name),
        }
    }

    pub fn severity(&self) -> crate::core::scanner::findings::Severity {
        use crate::core::scanner::findings::Severity;
        match self {
            Self::SameSiteNoneWithoutSecure | Self::SensitiveName(_) => Severity::High,
            Self::MissingSecure | Self::MissingHttpOnly => Severity::Medium,
            Self::MissingSameSite | Self::ExcessiveMaxAge(_) => Severity::Low,
            Self::OverlyBroadPath => Severity::Info,
        }
    }
}

/// Sensitive cookie names that should have strict security.
const SENSITIVE_NAMES: &[&str] = &[
    "session",
    "sid",
    "token",
    "auth",
    "jwt",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "secret",
    "password",
    "credentials",
    "cookie",
    "csrf",
    "xsrf",
];

/// Parse a Set-Cookie header value into CookieSecurity.
pub fn parse_set_cookie(value: &str) -> CookieSecurity {
    let mut parts = value.splitn(2, '=');
    let name = parts.next().unwrap_or("").trim().to_string();
    let rest = parts.next().unwrap_or("");

    let mut secure = false;
    let mut httponly = false;
    let mut samesite = SameSiteValue::Unset;
    let mut domain = None;
    let mut path = None;
    let mut max_age = None;
    let mut is_session = true;

    for part in rest.split(';') {
        let part = part.trim().to_lowercase();
        if part == "secure" {
            secure = true;
        } else if part == "httponly" {
            httponly = true;
        } else if part.starts_with("samesite=") {
            let val = part.split_once('=').map(|x| x.1).unwrap_or("");
            samesite = match val {
                "strict" => SameSiteValue::Strict,
                "lax" => SameSiteValue::Lax,
                "none" => SameSiteValue::None,
                _ => SameSiteValue::Unset,
            };
        } else if part.starts_with("domain=") {
            domain = part.split_once('=').map(|x| x.1.to_string());
        } else if part.starts_with("path=") {
            path = part.split_once('=').map(|x| x.1.to_string());
        } else if part.starts_with("max-age=") {
            if let Some(val) = part.split_once('=').map(|x| x.1) {
                max_age = val.parse().ok();
                is_session = false;
            }
        } else if part.starts_with("expires=") {
            is_session = false;
        }
    }

    CookieSecurity {
        name,
        secure,
        httponly,
        samesite,
        domain,
        path,
        max_age,
        is_session,
    }
}

/// Analyze a cookie for security issues.
pub fn analyze_cookie(cookie: &CookieSecurity, is_https: bool) -> Vec<CookieIssue> {
    let mut issues = Vec::new();

    // Check Secure flag
    if is_https && !cookie.secure {
        issues.push(CookieIssue::MissingSecure);
    }

    // Check HttpOnly flag
    if !cookie.httponly {
        issues.push(CookieIssue::MissingHttpOnly);
    }

    // Check SameSite
    if cookie.samesite == SameSiteValue::Unset {
        issues.push(CookieIssue::MissingSameSite);
    }

    // SameSite=None without Secure
    if cookie.samesite == SameSiteValue::None && !cookie.secure {
        issues.push(CookieIssue::SameSiteNoneWithoutSecure);
    }

    // Excessive Max-Age (> 1 year)
    if let Some(max_age) = cookie.max_age {
        if max_age > 31536000 {
            issues.push(CookieIssue::ExcessiveMaxAge(max_age));
        }
    }

    // Overly broad path
    if cookie.path.as_deref() == Some("/") {
        issues.push(CookieIssue::OverlyBroadPath);
    }

    // Sensitive cookie names
    let name_lower = cookie.name.to_lowercase();
    if SENSITIVE_NAMES.iter().any(|s| name_lower.contains(s)) {
        issues.push(CookieIssue::SensitiveName(cookie.name.clone()));
    }

    issues
}

/// Analyze all Set-Cookie headers from a response.
pub fn analyze_cookies_from_headers(
    headers: &HashMap<String, String>,
    is_https: bool,
) -> Vec<(CookieSecurity, Vec<CookieIssue>)> {
    let mut results = Vec::new();

    for (key, value) in headers {
        if key.to_lowercase() == "set-cookie" {
            let cookie = parse_set_cookie(value);
            let issues = analyze_cookie(&cookie, is_https);
            results.push((cookie, issues));
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_set_cookie_basic() {
        let cookie = parse_set_cookie("session=abc123; Path=/; HttpOnly; Secure; SameSite=Strict");
        assert_eq!(cookie.name, "session");
        assert!(cookie.secure);
        assert!(cookie.httponly);
        assert_eq!(cookie.samesite, SameSiteValue::Strict);
        assert_eq!(cookie.path, Some("/".to_string()));
    }

    #[test]
    fn parse_set_cookie_minimal() {
        let cookie = parse_set_cookie("token=xyz");
        assert_eq!(cookie.name, "token");
        assert!(!cookie.secure);
        assert!(!cookie.httponly);
        assert_eq!(cookie.samesite, SameSiteValue::Unset);
    }

    #[test]
    fn parse_set_cookie_samesite_none() {
        let cookie = parse_set_cookie("id=123; SameSite=None; Secure");
        assert_eq!(cookie.samesite, SameSiteValue::None);
        assert!(cookie.secure);
    }

    #[test]
    fn analyze_cookie_missing_secure() {
        let cookie = CookieSecurity {
            name: "session".to_string(),
            secure: false,
            httponly: true,
            samesite: SameSiteValue::Lax,
            domain: None,
            path: None,
            max_age: None,
            is_session: true,
        };
        let issues = analyze_cookie(&cookie, true);
        assert!(issues.contains(&CookieIssue::MissingSecure));
    }

    #[test]
    fn analyze_cookie_missing_httponly() {
        let cookie = CookieSecurity {
            name: "session".to_string(),
            secure: true,
            httponly: false,
            samesite: SameSiteValue::Lax,
            domain: None,
            path: None,
            max_age: None,
            is_session: true,
        };
        let issues = analyze_cookie(&cookie, true);
        assert!(issues.contains(&CookieIssue::MissingHttpOnly));
    }

    #[test]
    fn analyze_cookie_samesite_none_without_secure() {
        let cookie = CookieSecurity {
            name: "session".to_string(),
            secure: false,
            httponly: true,
            samesite: SameSiteValue::None,
            domain: None,
            path: None,
            max_age: None,
            is_session: true,
        };
        let issues = analyze_cookie(&cookie, true);
        assert!(issues.contains(&CookieIssue::SameSiteNoneWithoutSecure));
    }

    #[test]
    fn analyze_cookie_sensitive_name() {
        let cookie = CookieSecurity {
            name: "session_id".to_string(),
            secure: true,
            httponly: true,
            samesite: SameSiteValue::Strict,
            domain: None,
            path: None,
            max_age: None,
            is_session: true,
        };
        let issues = analyze_cookie(&cookie, true);
        assert!(issues
            .iter()
            .any(|i| matches!(i, CookieIssue::SensitiveName(_))));
    }

    #[test]
    fn analyze_cookie_excessive_max_age() {
        let cookie = CookieSecurity {
            name: "id".to_string(),
            secure: true,
            httponly: true,
            samesite: SameSiteValue::Strict,
            domain: None,
            path: None,
            max_age: Some(63072000), // 2 years
            is_session: false,
        };
        let issues = analyze_cookie(&cookie, true);
        assert!(issues
            .iter()
            .any(|i| matches!(i, CookieIssue::ExcessiveMaxAge(_))));
    }

    #[test]
    fn analyze_cookie_no_issues() {
        let cookie = CookieSecurity {
            name: "theme".to_string(),
            secure: true,
            httponly: true,
            samesite: SameSiteValue::Strict,
            domain: None,
            path: Some("/app".to_string()),
            max_age: Some(3600),
            is_session: false,
        };
        let issues = analyze_cookie(&cookie, true);
        assert!(issues.is_empty());
    }

    #[test]
    fn cookie_issue_descriptions() {
        assert!(!CookieIssue::MissingSecure.description().is_empty());
        assert!(!CookieIssue::MissingHttpOnly.description().is_empty());
        assert!(!CookieIssue::MissingSameSite.description().is_empty());
    }

    #[test]
    fn same_site_display() {
        assert_eq!(SameSiteValue::Strict.to_string(), "Strict");
        assert_eq!(SameSiteValue::Lax.to_string(), "Lax");
        assert_eq!(SameSiteValue::None.to_string(), "None");
        assert_eq!(SameSiteValue::Unset.to_string(), "Unset");
    }
}
