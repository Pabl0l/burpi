use chrono::Utc;
use uuid::Uuid;

pub type FindingId = Uuid;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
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

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl PartialOrd for Severity {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Severity {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl Severity {
    fn rank(&self) -> u8 {
        match self {
            Self::Critical => 5,
            Self::High => 4,
            Self::Medium => 3,
            Self::Low => 2,
            Self::Info => 1,
        }
    }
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

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub enum Confidence {
    Certain,
    Firm,
    Tentative,
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Certain => write!(f, "Certain"),
            Self::Firm => write!(f, "Firm"),
            Self::Tentative => write!(f, "Tentative"),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Evidence {
    pub request: String,
    pub response: String,
    pub response_snippet: Option<String>,
    pub payload: Option<String>,
    pub highlighting: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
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
    pub timestamp: chrono::DateTime<Utc>,
    pub cvss_score: Option<f64>,
    pub cwe_id: Option<String>,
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

    pub fn with_references(mut self, refs: Vec<String>) -> Self {
        self.references = refs;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_evidence() -> Evidence {
        Evidence {
            request: "GET /test HTTP/1.1".into(),
            response: "200 OK".into(),
            response_snippet: None,
            payload: None,
            highlighting: None,
        }
    }

    // ── VulnerabilityType ──────────────────────────────────────

    #[test]
    fn vuln_type_display_xss() {
        assert_eq!(VulnerabilityType::XssReflected.to_string(), "Reflected XSS");
        assert_eq!(VulnerabilityType::XssStored.to_string(), "Stored XSS");
        assert_eq!(VulnerabilityType::XssDom.to_string(), "DOM XSS");
    }

    #[test]
    fn vuln_type_display_sqli() {
        assert_eq!(VulnerabilityType::SqlInjection.to_string(), "SQL Injection");
        assert_eq!(
            VulnerabilityType::SqlInjectionBlind.to_string(),
            "Blind SQL Injection"
        );
        assert_eq!(
            VulnerabilityType::SqlInjectionTime.to_string(),
            "Time-based SQL Injection"
        );
    }

    #[test]
    fn vuln_type_display_all() {
        assert_eq!(VulnerabilityType::OpenRedirect.to_string(), "Open Redirect");
        assert_eq!(
            VulnerabilityType::MissingSecurityHeader.to_string(),
            "Missing Security Header"
        );
        assert_eq!(
            VulnerabilityType::InformationDisclosure.to_string(),
            "Information Disclosure"
        );
        assert_eq!(
            VulnerabilityType::DirectoryListing.to_string(),
            "Directory Listing"
        );
        assert_eq!(
            VulnerabilityType::BackupFileExposed.to_string(),
            "Backup File Exposed"
        );
        assert_eq!(
            VulnerabilityType::DebugModeEnabled.to_string(),
            "Debug Mode Enabled"
        );
        assert_eq!(
            VulnerabilityType::SensitiveDataExposure.to_string(),
            "Sensitive Data Exposure"
        );
    }

    #[test]
    fn vuln_type_eq() {
        assert_eq!(
            VulnerabilityType::XssReflected,
            VulnerabilityType::XssReflected
        );
        assert_ne!(
            VulnerabilityType::XssReflected,
            VulnerabilityType::SqlInjection
        );
    }

    #[test]
    fn vuln_type_clone() {
        let v = VulnerabilityType::OpenRedirect.clone();
        assert_eq!(v, VulnerabilityType::OpenRedirect);
    }

    // ── Severity ───────────────────────────────────────────────

    #[test]
    fn severity_display() {
        assert_eq!(Severity::Critical.to_string(), "CRITICAL");
        assert_eq!(Severity::High.to_string(), "HIGH");
        assert_eq!(Severity::Medium.to_string(), "MEDIUM");
        assert_eq!(Severity::Low.to_string(), "LOW");
        assert_eq!(Severity::Info.to_string(), "INFO");
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn severity_eq() {
        assert_eq!(Severity::High, Severity::High);
        assert_ne!(Severity::High, Severity::Low);
    }

    #[test]
    fn severity_clone() {
        let s = Severity::Critical.clone();
        assert_eq!(s, Severity::Critical);
    }

    // ── Confidence ─────────────────────────────────────────────

    #[test]
    fn confidence_display() {
        assert_eq!(Confidence::Certain.to_string(), "Certain");
        assert_eq!(Confidence::Firm.to_string(), "Firm");
        assert_eq!(Confidence::Tentative.to_string(), "Tentative");
    }

    #[test]
    fn confidence_eq() {
        assert_eq!(Confidence::Certain, Confidence::Certain);
        assert_ne!(Confidence::Certain, Confidence::Tentative);
    }

    // ── Finding ────────────────────────────────────────────────

    #[test]
    fn finding_new_has_id() {
        let f = Finding::new(
            VulnerabilityType::XssReflected,
            Severity::High,
            Confidence::Firm,
            "Test".into(),
            "http://example.com".into(),
            make_evidence(),
        );
        assert!(!f.id.is_nil());
    }

    #[test]
    fn finding_new_has_timestamp() {
        let before = Utc::now();
        let f = Finding::new(
            VulnerabilityType::SqlInjection,
            Severity::Critical,
            Confidence::Certain,
            "SQLi".into(),
            "http://target.com".into(),
            make_evidence(),
        );
        let after = Utc::now();
        assert!(f.timestamp >= before);
        assert!(f.timestamp <= after);
    }

    #[test]
    fn finding_new_defaults() {
        let f = Finding::new(
            VulnerabilityType::OpenRedirect,
            Severity::Medium,
            Confidence::Firm,
            "Redirect".into(),
            "http://example.com".into(),
            make_evidence(),
        );
        assert!(f.description.is_empty());
        assert!(f.parameter.is_none());
        assert!(f.remediation.is_empty());
        assert!(f.references.is_empty());
        assert!(f.cvss_score.is_none());
        assert!(f.cwe_id.is_none());
    }

    #[test]
    fn finding_builder_description() {
        let f = Finding::new(
            VulnerabilityType::XssReflected,
            Severity::High,
            Confidence::Firm,
            "XSS".into(),
            "http://example.com".into(),
            make_evidence(),
        )
        .with_description("Reflected XSS found");
        assert_eq!(f.description, "Reflected XSS found");
    }

    #[test]
    fn finding_builder_parameter() {
        let f = Finding::new(
            VulnerabilityType::XssReflected,
            Severity::High,
            Confidence::Firm,
            "XSS".into(),
            "http://example.com".into(),
            make_evidence(),
        )
        .with_parameter("q");
        assert_eq!(f.parameter.as_deref(), Some("q"));
    }

    #[test]
    fn finding_builder_remediation() {
        let f = Finding::new(
            VulnerabilityType::SqlInjection,
            Severity::Critical,
            Confidence::Certain,
            "SQLi".into(),
            "http://example.com".into(),
            make_evidence(),
        )
        .with_remediation("Use parameterized queries");
        assert_eq!(f.remediation, "Use parameterized queries");
    }

    #[test]
    fn finding_builder_cwe() {
        let f = Finding::new(
            VulnerabilityType::XssReflected,
            Severity::High,
            Confidence::Firm,
            "XSS".into(),
            "http://example.com".into(),
            make_evidence(),
        )
        .with_cwe("CWE-79");
        assert_eq!(f.cwe_id.as_deref(), Some("CWE-79"));
    }

    #[test]
    fn finding_builder_cvss() {
        let f = Finding::new(
            VulnerabilityType::SqlInjection,
            Severity::Critical,
            Confidence::Certain,
            "SQLi".into(),
            "http://example.com".into(),
            make_evidence(),
        )
        .with_cvss(9.8);
        assert_eq!(f.cvss_score, Some(9.8));
    }

    #[test]
    fn finding_builder_references() {
        let f = Finding::new(
            VulnerabilityType::XssReflected,
            Severity::High,
            Confidence::Firm,
            "XSS".into(),
            "http://example.com".into(),
            make_evidence(),
        )
        .with_references(vec!["https://owasp.org/xss".into()]);
        assert_eq!(f.references, vec!["https://owasp.org/xss"]);
    }

    #[test]
    fn finding_builder_chained() {
        let f = Finding::new(
            VulnerabilityType::SqlInjection,
            Severity::Critical,
            Confidence::Certain,
            "SQLi".into(),
            "http://target.com".into(),
            make_evidence(),
        )
        .with_description("SQL injection via id param")
        .with_parameter("id")
        .with_remediation("Use prepared statements")
        .with_cwe("CWE-89")
        .with_cvss(9.8);

        assert_eq!(f.description, "SQL injection via id param");
        assert_eq!(f.parameter.as_deref(), Some("id"));
        assert_eq!(f.remediation, "Use prepared statements");
        assert_eq!(f.cwe_id.as_deref(), Some("CWE-89"));
        assert_eq!(f.cvss_score, Some(9.8));
    }

    #[test]
    fn finding_unique_ids() {
        let f1 = Finding::new(
            VulnerabilityType::XssReflected,
            Severity::High,
            Confidence::Firm,
            "XSS".into(),
            "http://example.com".into(),
            make_evidence(),
        );
        let f2 = Finding::new(
            VulnerabilityType::XssReflected,
            Severity::High,
            Confidence::Firm,
            "XSS".into(),
            "http://example.com".into(),
            make_evidence(),
        );
        assert_ne!(f1.id, f2.id);
    }

    // ── Evidence ───────────────────────────────────────────────

    #[test]
    fn evidence_fields() {
        let e = Evidence {
            request: "POST /login".into(),
            response: "200 OK".into(),
            response_snippet: Some("<script>alert(1)</script>".into()),
            payload: Some("<script>alert(1)</script>".into()),
            highlighting: Some("alert".into()),
        };
        assert_eq!(e.request, "POST /login");
        assert!(e.response_snippet.is_some());
        assert!(e.payload.is_some());
        assert!(e.highlighting.is_some());
    }

    // ── Serialization ──────────────────────────────────────────

    #[test]
    fn finding_serializes_json() {
        let f = Finding::new(
            VulnerabilityType::XssReflected,
            Severity::High,
            Confidence::Firm,
            "XSS".into(),
            "http://example.com".into(),
            make_evidence(),
        );
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.contains("XssReflected"));
        assert!(json.contains("\"High\""));
        assert!(json.contains("Firm"));
    }

    #[test]
    fn finding_deserializes_json() {
        let f = Finding::new(
            VulnerabilityType::SqlInjection,
            Severity::Critical,
            Confidence::Certain,
            "SQLi".into(),
            "http://target.com".into(),
            make_evidence(),
        )
        .with_cwe("CWE-89")
        .with_cvss(9.8);

        let json = serde_json::to_string(&f).unwrap();
        let deserialized: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(
            deserialized.vulnerability_type,
            VulnerabilityType::SqlInjection
        );
        assert_eq!(deserialized.severity, Severity::Critical);
        assert_eq!(deserialized.cvss_score, Some(9.8));
        assert_eq!(deserialized.cwe_id.as_deref(), Some("CWE-89"));
    }

    #[test]
    fn finding_clone() {
        let f = Finding::new(
            VulnerabilityType::OpenRedirect,
            Severity::Medium,
            Confidence::Firm,
            "Redirect".into(),
            "http://example.com".into(),
            make_evidence(),
        );
        let cloned = f.clone();
        assert_eq!(cloned.id, f.id);
        assert_eq!(cloned.vulnerability_type, f.vulnerability_type);
        assert_eq!(cloned.severity, f.severity);
    }
}
