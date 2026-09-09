use async_trait::async_trait;
use reqwest::Client;

use crate::core::scanner::checks::VulnerabilityCheck;
use crate::core::scanner::findings::{Confidence, Evidence, Finding, Severity, VulnerabilityType};
use crate::shared::error::BurpResult;

pub struct InsecureDeserializationCheck;

pub const DESER_ERROR_SIGNATURES: &[(&str, &str, &str)] = &[
    ("ClassNotFoundException", "Java deserialization - class not found", "CWE-502"),
    ("InvalidClassException", "Java deserialization - invalid class", "CWE-502"),
    ("StreamCorruptedException", "Java deserialization - corrupted stream", "CWE-502"),
    ("NotSerializableException", "Java serialization - object not serializable", "CWE-502"),
    ("ObjectInputStream", "Java ObjectInputStream exposed", "CWE-502"),
    ("readObject()", "Java readObject method exposed in stack trace", "CWE-502"),
    ("php_unserialize()", "PHP unserialize error exposed", "CWE-502"),
    ("unserialize(): Error", "PHP unserialize error exposed", "CWE-502"),
    ("__wakeup()", "PHP magic method exposed in error", "CWE-502"),
    ("__unserialize()", "PHP8 unserialize method exposed", "CWE-502"),
    ("pickle.loads", "Python pickle deserialization error", "CWE-502"),
    ("UnpickleError", "Python unpickle error exposed", "CWE-502"),
    ("cPickle", "Python cPickle error exposed", "CWE-502"),
    ("marshal.loads", "Python marshal deserialization error", "CWE-502"),
    ("yaml.load", "Python YAML unsafe load error", "CWE-502"),
    ("yaml.YAMLError", "Python YAML parsing error exposed", "CWE-502"),
    ("SafeConstructor", "YAML SafeConstructor error", "CWE-502"),
    ("jsonpickle", "Python jsonpickle error exposed", "CWE-502"),
    ("marshmallow", "Python marshmallow deserialization error", "CWE-502"),
    ("ActiveModel::Deserialization", "Ruby deserialization error", "CWE-502"),
    ("Marshal.load", "Ruby Marshal load error", "CWE-502"),
    ("Psych::DisallowedClass", "Ruby YAML deserialization blocked", "CWE-502"),
    ("Newtonsoft.Json", ".NET Newtonsoft deserialization error", "CWE-502"),
    ("BinaryFormatter", ".NET BinaryFormatter exposed", "CWE-502"),
    ("ObjectStateFormatter", ".NET ObjectStateFormatter exposed", "CWE-502"),
    ("DataContractSerializer", ".NET DataContractSerializer error", "CWE-502"),
    ("NetDataContractSerializer", "NET error", "CWE-502"),
    ("JavaScriptSerializer", "ASP.NET JavaScriptSerializer error", "CWE-502"),
    ("TypeNameHandling", ".NET TypeNameHandling exposed", "CWE-502"),
];

pub const DESER_CONTENT_TYPES: &[&str] = &[
    "application/x-java-serialized-object",
    "application/x-php",
    "application/x-python",
    "application/x-ruby",
    "application/x-dotnet",
    "application/x-tar",
    "application/java-serialized-object",
    "application/x-java-class",
    "application/x-java",
    "application/x-yaml",
    "application/x-python-serialized",
];

pub const DESER_PROBE_PAYLOADS: &[&str] = &[
    "rO0AB",
    "aced0005",
    "%00%00%00%00",
    "YToxOntpOjA7YToxOntpOjA7czoxOjAiYSI7fX0=",
    "gAN9cQAAAAkBc3ABcQBJAQ==",
    "UEsDBBQAAAAIAA==",
    "H4sIAAAAAAAAA",
    "TVqQAAMAAAAEAAAA",
    "TVoBAQEAAAAAAAA",
];

pub const DESER_ENDPOINTS: &[&str] = &[
    "/api/deserialize",
    "/api/object",
    "/api/restore",
    "/api/import",
    "/api/data",
    "/api/session",
    "/rest/object",
    "/rest/import",
    "/object/deserialize",
    "/session/restore",
    "/deserialize",
    "/restore",
    "/import",
    "/api/export",
    "/api/objects",
];

fn detect_deser_errors(body: &str) -> Vec<(&str, &str, &str)> {
    let body_lower = body.to_lowercase();
    DESER_ERROR_SIGNATURES
        .iter()
        .filter(|(sig, _, _)| body_lower.contains(&sig.to_lowercase()))
        .map(|&(sig, desc, cwe)| (sig, desc, cwe))
        .collect()
}

fn is_serialized_cookie(value: &str) -> bool {
    if value.len() < 20 {
        return false;
    }
    if value.starts_with("rO0AB") {
        return true;
    }
    if value.starts_with("O:") && value.contains(':') {
        return true;
    }
    if value.starts_with("a:") && value.contains(':') {
        return true;
    }
    if value.contains("\\x") || value.contains("\\u") {
        return true;
    }
    let non_alnum = value.chars().filter(|c| !c.is_alphanumeric() && *c != '_' && *c != '-').count();
    let ratio = non_alnum as f64 / value.len() as f64;
    if ratio > 0.1 && value.len() > 40 {
        return true;
    }
    false
}

fn is_dangerous_content_type(ct: &str) -> bool {
    let ct_lower = ct.to_lowercase();
    DESER_CONTENT_TYPES.iter().any(|&dct| ct_lower.contains(dct))
}

fn is_java_session_cookie(name: &str, value: &str) -> bool {
    let name_upper = name.to_uppercase();
    if name_upper == "JSESSIONID" && value.len() > 32 {
        return true;
    }
    if name_upper.starts_with("JSESSION") && value.len() > 20 {
        return true;
    }
    false
}

fn truncate_str(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        format!("{}...", &s[..max_len])
    }
}

async fn probe_deserialization(url: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();

    for payload in DESER_PROBE_PAYLOADS {
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, payload.as_bytes());
        let test_url = format!("{}?data={}", url, encoded);

        if let Ok(resp) = client.get(&test_url).send().await {
            if let Ok(body) = resp.text().await {
                let errors = detect_deser_errors(&body);
                if !errors.is_empty() {
                    let (sig, desc, cwe) = &errors[0];
                    findings.push(
                        Finding::new(
                            VulnerabilityType::SensitiveDataExposure,
                            Severity::Critical,
                            Confidence::Firm,
                            format!("Insecure Deserialization: {} detected", sig),
                            url.to_string(),
                            Evidence {
                                request: format!("GET {}?data={}", url, encoded),
                                response: format!("Deserialization error: {}", desc),
                                response_snippet: Some(truncate_str(&body, 500)),
                                payload: Some(payload.to_string()),
                                highlighting: None,
                            },
                        )
                        .with_description(&format!(
                            "The application appears vulnerable to insecure deserialization. \
                             Error signature '{}' was found, indicating the server processes serialized data unsafely.",
                            sig
                        ))
                        .with_remediation(
                            "Avoid deserializing untrusted data. Use safe serialization formats (JSON, MessagePack). \
                             Implement input validation and integrity checks on serialized data. \
                             Consider using allow-lists for permitted classes.",
                        )
                        .with_cwe(cwe)
                        .with_cvss(9.8),
                    );
                    break;
                }
            }
        }
    }

    findings
}

async fn check_endpoints(url: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();
    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(_) => return findings,
    };

    let base = format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""));

    for endpoint in DESER_ENDPOINTS {
        let endpoint_url = format!("{}{}", base, endpoint);

        if let Ok(resp) = client.get(&endpoint_url).send().await {
            let status = resp.status().as_u16();
            if let Ok(body) = resp.text().await {
                let errors = detect_deser_errors(&body);
                if !errors.is_empty() {
                    let (sig, desc, cwe) = &errors[0];
                    findings.push(
                        Finding::new(
                            VulnerabilityType::SensitiveDataExposure,
                            Severity::Critical,
                            Confidence::Firm,
                            format!("Insecure Deserialization endpoint: {}", endpoint),
                            url.to_string(),
                            Evidence {
                                request: format!("GET {}", endpoint_url),
                                response: format!("{} - {}", status, desc),
                                response_snippet: Some(truncate_str(&body, 500)),
                                payload: None,
                                highlighting: None,
                            },
                        )
                        .with_description(&format!(
                            "Endpoint '{}' exposes deserialization errors ({}). \
                             This may indicate the application deserializes untrusted data.",
                            endpoint, sig
                        ))
                        .with_remediation(
                            "Remove or restrict access to deserialization endpoints. \
                             Implement authentication and input validation. \
                             Use safe serialization formats.",
                        )
                        .with_cwe(cwe)
                        .with_cvss(9.8),
                    );
                }

                if status == 200 && !body.is_empty() {
                    let body_lower = body.to_lowercase();
                    if body_lower.contains("deserializ")
                        || body_lower.contains("unserialize")
                        || body_lower.contains("pickle")
                        || body_lower.contains("marshal")
                    {
                        findings.push(
                            Finding::new(
                                VulnerabilityType::SensitiveDataExposure,
                                Severity::High,
                                Confidence::Tentative,
                                format!("Deserialization functionality exposed: {}", endpoint),
                                url.to_string(),
                                Evidence {
                                    request: format!("GET {}", endpoint_url),
                                    response: format!("{} OK - deserialization-related content", status),
                                    response_snippet: Some(truncate_str(&body, 500)),
                                    payload: None,
                                    highlighting: None,
                                },
                            )
                            .with_description(&format!(
                                "Endpoint '{}' returns content related to deserialization. \
                                 This may expose dangerous functionality.",
                                endpoint
                            ))
                            .with_remediation(
                                "Restrict access to deserialization endpoints. \
                                 Implement proper access controls.",
                            )
                            .with_cwe("CWE-502")
                            .with_cvss(7.5),
                        );
                    }
                }
            }
        }
    }

    findings
}

async fn check_content_type(url: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Ok(resp) = client.get(url).send().await {
        if let Some(ct) = resp.headers().get("content-type") {
            let ct_str = ct.to_str().unwrap_or("");
            if is_dangerous_content_type(ct_str) {
                findings.push(
                    Finding::new(
                        VulnerabilityType::SensitiveDataExposure,
                        Severity::High,
                        Confidence::Firm,
                        "Dangerous content-type for deserialization detected".to_string(),
                        url.to_string(),
                        Evidence {
                            request: format!("GET {}", url),
                            response: format!("Content-Type: {}", ct_str),
                            response_snippet: None,
                            payload: None,
                            highlighting: None,
                        },
                    )
                    .with_description(&format!(
                        "Response Content-Type '{}' indicates the application handles serialized objects. \
                         This increases the risk of insecure deserialization.",
                        ct_str
                    ))
                    .with_remediation(
                        "Use safe content types (application/json, text/plain). \
                         Avoid Java serialized objects, PHP serialized data, or Python pickle over HTTP.",
                    )
                    .with_cwe("CWE-502")
                    .with_cvss(7.5),
                );
            }
        }
    }

    findings
}

async fn check_cookies(url: &str, client: &Client) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Ok(resp) = client.get(url).send().await {
        let cookie_headers: Vec<String> = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .collect();

        let mut cookies: Vec<(String, String)> = Vec::new();
        for header in &cookie_headers {
            if let Some(name_value) = header.split(';').next() {
                if let Some(eq_pos) = name_value.find('=') {
                    let name = name_value[..eq_pos].trim().to_string();
                    let value = name_value[eq_pos + 1..].trim().to_string();
                    cookies.push((name, value));
                }
            }
        }

        for (name, value) in &cookies {
            if is_java_session_cookie(name, value) && value.len() > 48 {
                findings.push(
                    Finding::new(
                        VulnerabilityType::SensitiveDataExposure,
                        Severity::Medium,
                        Confidence::Tentative,
                        "Oversized JSESSIONID cookie: possible serialized data".to_string(),
                        url.to_string(),
                        Evidence {
                            request: format!("GET {}", url),
                            response: format!("Cookie: {}={}", name, &value[..48.min(value.len())]),
                            response_snippet: None,
                            payload: None,
                            highlighting: None,
                        },
                    )
                    .with_description(&format!(
                        "Cookie '{}' has an unusually large value ({} bytes), \
                         which may contain serialized Java objects.",
                        name,
                        value.len()
                    ))
                    .with_remediation(
                        "Ensure session cookies contain only random session IDs, not serialized objects. \
                         Use short, opaque session identifiers.",
                    )
                    .with_cwe("CWE-502")
                    .with_cvss(5.0),
                );
            }

            if is_serialized_cookie(value) {
                findings.push(
                    Finding::new(
                        VulnerabilityType::SensitiveDataExposure,
                        Severity::High,
                        Confidence::Firm,
                        format!("Serialized data detected in cookie '{}'", name),
                        url.to_string(),
                        Evidence {
                            request: format!("GET {}", url),
                            response: format!("Cookie: {}=<serialized data, {} bytes>", name, value.len()),
                            response_snippet: None,
                            payload: None,
                            highlighting: None,
                        },
                    )
                    .with_description(&format!(
                        "Cookie '{}' appears to contain serialized data. \
                         If deserialized by the server, this could lead to remote code execution.",
                        name
                    ))
                    .with_remediation(
                        "Never store serialized objects in cookies. \
                         Use signed/encrypted tokens (JWT) or server-side sessions.",
                    )
                    .with_cwe("CWE-502")
                    .with_cvss(8.0),
                );
            }
        }
    }

    findings
}

#[async_trait]
impl VulnerabilityCheck for InsecureDeserializationCheck {
    fn name(&self) -> &str {
        "insecure_deserialization"
    }

    fn description(&self) -> &str {
        "Detects insecure deserialization vulnerabilities (Java, PHP, Python, .NET, Ruby)"
    }

    fn vulnerability_types(&self) -> Vec<VulnerabilityType> {
        vec![VulnerabilityType::SensitiveDataExposure]
    }

    async fn check(&self, url: &str, client: &Client) -> BurpResult<Vec<Finding>> {
        let mut findings = Vec::new();

        findings.extend(probe_deserialization(url, client).await);
        findings.extend(check_endpoints(url, client).await);
        findings.extend(check_content_type(url, client).await);
        findings.extend(check_cookies(url, client).await);

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_name() {
        assert_eq!(InsecureDeserializationCheck.name(), "insecure_deserialization");
    }

    #[test]
    fn check_description() {
        assert!(!InsecureDeserializationCheck.description().is_empty());
    }

    #[test]
    fn check_types() {
        let types = InsecureDeserializationCheck.vulnerability_types();
        assert_eq!(types.len(), 1);
        assert!(types.contains(&VulnerabilityType::SensitiveDataExposure));
    }

    #[test]
    fn check_no_params() {
        assert!(!InsecureDeserializationCheck.needs_params());
    }

    #[test]
    fn detect_deser_errors_java() {
        let body = "java.lang.ClassNotFoundException: com.example.Foo";
        let errors = detect_deser_errors(body);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].0, "ClassNotFoundException");
    }

    #[test]
    fn detect_deser_errors_php() {
        let body = "PHP Warning: unserialize(): Error at offset 0";
        let errors = detect_deser_errors(body);
        assert!(!errors.is_empty());
    }

    #[test]
    fn detect_deser_errors_python_pickle() {
        let body = "pickle.UnpickleError: invalid load key, 'x'";
        let errors = detect_deser_errors(body);
        assert!(!errors.is_empty());
    }

    #[test]
    fn detect_deser_errors_yaml() {
        let body = "yaml.YAMLError: could not determine a constructor";
        let errors = detect_deser_errors(body);
        assert!(!errors.is_empty());
    }

    #[test]
    fn detect_deser_errors_dotnet() {
        let body = "System.Runtime.Serialization.SerializationException";
        let errors = detect_deser_errors(body);
        assert!(errors.is_empty());
    }

    #[test]
    fn detect_deser_errors_none() {
        let body = "Hello world, no errors here";
        let errors = detect_deser_errors(body);
        assert!(errors.is_empty());
    }

    #[test]
    fn is_serialized_cookie_java_base64() {
        assert!(is_serialized_cookie("rO0ABXNyABNqYXZhLnV0aWwuSGFzaE1hc"));
    }

    #[test]
    fn is_serialized_cookie_php() {
        assert!(is_serialized_cookie("O:8:\"stdClass\":1:{s:3:\"foo\";s:3:\"bar\";}"));
    }

    #[test]
    fn is_serialized_cookie_php_array() {
        assert!(is_serialized_cookie("a:1:{i:0;s:3:\"foo\";}"));
    }

    #[test]
    fn is_serialized_cookie_short() {
        assert!(!is_serialized_cookie("abc123"));
    }

    #[test]
    fn is_serialized_cookie_normal() {
        assert!(!is_serialized_cookie("session_id_abc123def456"));
    }

    #[test]
    fn is_dangerous_content_type_java() {
        assert!(is_dangerous_content_type("application/x-java-serialized-object"));
    }

    #[test]
    fn is_dangerous_content_type_php() {
        assert!(is_dangerous_content_type("application/x-php"));
    }

    #[test]
    fn is_dangerous_content_type_normal() {
        assert!(!is_dangerous_content_type("text/html"));
        assert!(!is_dangerous_content_type("application/json"));
    }

    #[test]
    fn is_java_session_cookie_valid() {
        assert!(is_java_session_cookie("JSESSIONID", "ABCDEF1234567890ABCDEF1234567890"));
    }

    #[test]
    fn is_java_session_cookie_short() {
        assert!(!is_java_session_cookie("JSESSIONID", "abc123"));
    }

    #[test]
    fn is_java_session_cookie_other_name() {
        assert!(!is_java_session_cookie("PHPSESSID", "ABCDEF1234567890ABCDEF1234567890"));
    }

    #[test]
    fn deserialization_content_types_count() {
        assert!(DESER_CONTENT_TYPES.len() >= 10);
    }

    #[test]
    fn deserialization_endpoints_count() {
        assert!(DESER_ENDPOINTS.len() >= 15);
    }

    #[test]
    fn probe_payloads_count() {
        assert!(DESER_PROBE_PAYLOADS.len() >= 8);
    }

    #[test]
    fn error_signatures_have_cwe() {
        for &(sig, _, cwe) in DESER_ERROR_SIGNATURES {
            assert!(cwe.starts_with("CWE-"), "Signature '{}' has invalid CWE: {}", sig, cwe);
        }
    }
}
