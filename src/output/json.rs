use serde::{Deserialize, Serialize};

use crate::core::scanner::engine::ScanResult;
use crate::core::scanner::findings::Finding;
use crate::shared::http_types::HttpFlow;

#[derive(Debug, Serialize, Deserialize)]
pub struct JsonOutput<T: Serialize> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
    pub metadata: OutputMetadata,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OutputMetadata {
    pub tool: String,
    pub version: String,
    pub timestamp: String,
}

impl<T: Serialize> JsonOutput<T> {
    pub fn success(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
            metadata: OutputMetadata {
                tool: "burpi".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                timestamp: chrono::Utc::now().to_rfc3339(),
            },
        }
    }
}

impl JsonOutput<()> {
    pub fn error(msg: &str) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(msg.to_string()),
            metadata: OutputMetadata {
                tool: "burpi".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                timestamp: chrono::Utc::now().to_rfc3339(),
            },
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanResultJson {
    pub target: String,
    pub findings: Vec<Finding>,
    pub stats: ScanStats,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanStats {
    pub duration_ms: u64,
    pub checks_run: usize,
    pub parameters_found: usize,
    pub findings_by_severity: std::collections::HashMap<String, usize>,
}

pub fn scan_result_to_json(result: &ScanResult) -> JsonOutput<ScanResultJson> {
    let by_severity_counts = result
        .by_severity()
        .into_iter()
        .map(|(k, v)| (k, v.len()))
        .collect();

    JsonOutput::success(ScanResultJson {
        target: result.target.clone(),
        findings: result.findings.clone(),
        stats: ScanStats {
            duration_ms: result.duration.as_millis() as u64,
            checks_run: result.checks_run,
            parameters_found: result.parameters_found,
            findings_by_severity: by_severity_counts,
        },
    })
}

pub fn flows_to_json(flows: &[HttpFlow]) -> JsonOutput<Vec<HttpFlow>> {
    JsonOutput::success(flows.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scanner::findings::{Confidence, Evidence, Severity, VulnerabilityType};
    use std::time::Duration;

    fn make_finding(severity: Severity) -> Finding {
        Finding::new(
            VulnerabilityType::XssReflected,
            severity,
            Confidence::Firm,
            "Test finding".into(),
            "http://example.com".into(),
            Evidence {
                request: "GET / HTTP/1.1".into(),
                response: "200 OK".into(),
                response_snippet: None,
                payload: None,
                highlighting: None,
            },
        )
    }

    fn make_result(findings: Vec<Finding>) -> ScanResult {
        ScanResult {
            target: "http://example.com".into(),
            findings,
            duration: Duration::from_secs(2),
            checks_run: 5,
            parameters_found: 10,
        }
    }

    #[test]
    fn json_output_success_metadata() {
        let output = JsonOutput::success("test_data");
        assert!(output.success);
        assert!(output.error.is_none());
        assert!(output.data.is_some());
        assert_eq!(output.metadata.tool, "burpi");
        assert!(!output.metadata.version.is_empty());
        assert!(!output.metadata.timestamp.is_empty());
    }

    #[test]
    fn json_output_error_metadata() {
        let output: JsonOutput<()> = JsonOutput::error("something failed");
        assert!(!output.success);
        assert!(output.data.is_none());
        assert_eq!(output.error.unwrap(), "something failed");
        assert_eq!(output.metadata.tool, "burpi");
    }

    #[test]
    fn scan_result_to_json_empty() {
        let result = make_result(vec![]);
        let json_output = scan_result_to_json(&result);
        assert!(json_output.success);
        let data = json_output.data.unwrap();
        assert_eq!(data.target, "http://example.com");
        assert!(data.findings.is_empty());
        assert_eq!(data.stats.duration_ms, 2000);
        assert_eq!(data.stats.checks_run, 5);
    }

    #[test]
    fn scan_result_to_json_with_findings() {
        let result = make_result(vec![
            make_finding(Severity::Critical),
            make_finding(Severity::High),
            make_finding(Severity::High),
            make_finding(Severity::Medium),
        ]);
        let json_output = scan_result_to_json(&result);
        let data = json_output.data.unwrap();
        assert_eq!(data.findings.len(), 4);
        assert_eq!(data.stats.findings_by_severity.get("CRITICAL"), Some(&1));
        assert_eq!(data.stats.findings_by_severity.get("HIGH"), Some(&2));
        assert_eq!(data.stats.findings_by_severity.get("MEDIUM"), Some(&1));
    }

    #[test]
    fn scan_result_to_json_serializes() {
        let result = make_result(vec![make_finding(Severity::High)]);
        let json_output = scan_result_to_json(&result);
        let json_str = serde_json::to_string(&json_output).unwrap();
        assert!(json_str.contains("\"success\":true"));
        assert!(json_str.contains("http://example.com"));
        assert!(json_str.contains("XssReflected"));
    }

    #[test]
    fn scan_result_to_json_deserializes() {
        let result = make_result(vec![
            make_finding(Severity::Critical),
            make_finding(Severity::Low),
        ]);
        let json_output = scan_result_to_json(&result);
        let json_str = serde_json::to_string(&json_output).unwrap();
        let deserialized: JsonOutput<ScanResultJson> = serde_json::from_str(&json_str).unwrap();
        assert!(deserialized.success);
        assert_eq!(deserialized.data.unwrap().findings.len(), 2);
    }

    #[test]
    fn error_output_serializes() {
        let output: JsonOutput<()> = JsonOutput::error("test error");
        let json_str = serde_json::to_string(&output).unwrap();
        assert!(json_str.contains("\"success\":false"));
        assert!(json_str.contains("test error"));
    }

    #[test]
    fn flows_to_json_empty() {
        let flows: Vec<HttpFlow> = vec![];
        let output = flows_to_json(&flows);
        assert!(output.success);
        assert!(output.data.unwrap().is_empty());
    }

    #[test]
    fn scan_stats_severity_counts() {
        let result = make_result(vec![
            make_finding(Severity::Critical),
            make_finding(Severity::Critical),
            make_finding(Severity::High),
        ]);
        let json_output = scan_result_to_json(&result);
        let stats = &json_output.data.unwrap().stats;
        assert_eq!(stats.findings_by_severity.get("CRITICAL"), Some(&2));
        assert_eq!(stats.findings_by_severity.get("HIGH"), Some(&1));
    }
}
