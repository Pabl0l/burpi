use crate::cli::report::{ReportArgs, ReportFormat};
use crate::core::scanner::engine::ScanResult;
use crate::core::scanner::findings::Finding;
use crate::shared::error::BurpResult;
use std::time::Duration;

pub fn execute(args: ReportArgs) -> BurpResult<()> {
    let content = std::fs::read_to_string(&args.input).map_err(|e| {
        crate::shared::error::BurpError::Storage(format!(
            "Cannot read {}: {e}",
            args.input.display()
        ))
    })?;

    let mut findings: Vec<Finding> = serde_json::from_str(&content).map_err(|e| {
        crate::shared::error::BurpError::InvalidInput(format!(
            "Invalid JSON in {}: {e}",
            args.input.display()
        ))
    })?;

    // Filter by severity if specified
    if let Some(ref severity) = args.severity {
        let sev_lower = severity.to_lowercase();
        findings.retain(|f| f.severity.to_string().to_lowercase() == sev_lower);
    }

    // Create a scan result for report generation
    let result = ScanResult {
        target: "Multiple targets".to_string(),
        findings,
        duration: Duration::ZERO,
        checks_run: 0,
        parameters_found: 0,
    };

    // Generate report
    let report = match args.format {
        ReportFormat::Text => {
            // Text format: print summary to stdout
            println!("[*] Burpi Report — {} findings", result.findings.len());
            for (i, finding) in result.findings.iter().enumerate() {
                println!(
                    "  {}. [{}] {} — {}",
                    i + 1,
                    finding.severity,
                    finding.title,
                    finding.url
                );
            }
            return Ok(());
        }
        ReportFormat::Json => serde_json::to_string_pretty(&result.findings)?,
        ReportFormat::Html => crate::shared::report::generate_html_report(&result)?,
        ReportFormat::Markdown => crate::shared::report::generate_markdown_report(&result)?,
    };

    // Output
    if let Some(output_path) = &args.output {
        std::fs::write(output_path, &report)?;
        println!("[+] Report saved to: {}", output_path.display());
    } else {
        println!("{report}");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scanner::findings::{Confidence, Evidence, Severity, VulnerabilityType};
    use std::io::Write;
    use std::path::PathBuf;
    use tempfile::NamedTempFile;

    fn make_finding_json(severity: &str, title: &str) -> String {
        let finding = Finding::new(
            VulnerabilityType::XssReflected,
            match severity {
                "critical" => Severity::Critical,
                "high" => Severity::High,
                "medium" => Severity::Medium,
                "low" => Severity::Low,
                _ => Severity::Info,
            },
            Confidence::Firm,
            title.into(),
            "http://example.com".into(),
            Evidence {
                request: "GET / HTTP/1.1".into(),
                response: "200 OK".into(),
                response_snippet: None,
                payload: None,
                highlighting: None,
            },
        );
        serde_json::to_string(&finding).unwrap()
    }

    fn make_findings_json(items: &[(&str, &str)]) -> String {
        let json_items: Vec<String> = items
            .iter()
            .map(|(sev, title)| make_finding_json(sev, title))
            .collect();
        format!("[{}]", json_items.join(","))
    }

    fn write_findings_file(items: &[(&str, &str)]) -> NamedTempFile {
        let mut file = NamedTempFile::new().unwrap();
        let json = make_findings_json(items);
        file.write_all(json.as_bytes()).unwrap();
        file
    }

    #[test]
    fn report_nonexistent_file() {
        let args = ReportArgs {
            input: PathBuf::from("/tmp/burpi_nonexistent_report_12345.json"),
            format: ReportFormat::Json,
            output: None,
            severity: None,
            include_evidence: false,
            include_remediation: false,
        };
        let result = execute(args);
        assert!(result.is_err());
    }

    #[test]
    fn report_invalid_json() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(b"not valid json {{{").unwrap();

        let args = ReportArgs {
            input: file.path().to_path_buf(),
            format: ReportFormat::Json,
            output: None,
            severity: None,
            include_evidence: false,
            include_remediation: false,
        };
        let result = execute(args);
        assert!(result.is_err());
    }

    #[test]
    fn report_json_format_passthrough() {
        let file = write_findings_file(&[("high", "XSS")]);
        let output_file = NamedTempFile::new().unwrap();
        let args = ReportArgs {
            input: file.path().to_path_buf(),
            format: ReportFormat::Json,
            output: Some(output_file.path().to_path_buf()),
            severity: None,
            include_evidence: false,
            include_remediation: false,
        };
        execute(args).unwrap();

        let output = std::fs::read_to_string(output_file.path()).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed.len(), 1);
    }

    #[test]
    fn report_html_format() {
        let file = write_findings_file(&[("high", "XSS"), ("critical", "SQLi")]);
        let output_file = NamedTempFile::new().unwrap();
        let args = ReportArgs {
            input: file.path().to_path_buf(),
            format: ReportFormat::Html,
            output: Some(output_file.path().to_path_buf()),
            severity: None,
            include_evidence: false,
            include_remediation: false,
        };
        execute(args).unwrap();

        let output = std::fs::read_to_string(output_file.path()).unwrap();
        assert!(output.contains("<!DOCTYPE html>"));
        assert!(output.contains("Burpi Security Report"));
        assert!(output.contains("XSS"));
        assert!(output.contains("SQLi"));
    }

    #[test]
    fn report_markdown_format() {
        let file = write_findings_file(&[("medium", "Missing HSTS")]);
        let output_file = NamedTempFile::new().unwrap();
        let args = ReportArgs {
            input: file.path().to_path_buf(),
            format: ReportFormat::Markdown,
            output: Some(output_file.path().to_path_buf()),
            severity: None,
            include_evidence: false,
            include_remediation: false,
        };
        execute(args).unwrap();

        let output = std::fs::read_to_string(output_file.path()).unwrap();
        assert!(output.starts_with("# Burpi Security Report"));
        assert!(output.contains("Missing HSTS"));
        assert!(output.contains("| MEDIUM | 1 |"));
    }

    #[test]
    fn report_with_severity_filter() {
        let file =
            write_findings_file(&[("high", "XSS"), ("critical", "SQLi"), ("low", "Info leak")]);
        let output_file = NamedTempFile::new().unwrap();
        let args = ReportArgs {
            input: file.path().to_path_buf(),
            format: ReportFormat::Json,
            output: Some(output_file.path().to_path_buf()),
            severity: Some("high".into()),
            include_evidence: false,
            include_remediation: false,
        };
        execute(args).unwrap();

        let output = std::fs::read_to_string(output_file.path()).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0]["title"], "XSS");
    }

    #[test]
    fn report_severity_filter_case_insensitive() {
        let file = write_findings_file(&[("high", "XSS"), ("high", "CSRF")]);
        let output_file = NamedTempFile::new().unwrap();
        let args = ReportArgs {
            input: file.path().to_path_buf(),
            format: ReportFormat::Json,
            output: Some(output_file.path().to_path_buf()),
            severity: Some("High".into()),
            include_evidence: false,
            include_remediation: false,
        };
        execute(args).unwrap();

        let output = std::fs::read_to_string(output_file.path()).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn report_text_format_stdout() {
        let file = write_findings_file(&[("high", "XSS")]);
        let args = ReportArgs {
            input: file.path().to_path_buf(),
            format: ReportFormat::Text,
            output: None,
            severity: None,
            include_evidence: false,
            include_remediation: false,
        };
        execute(args).unwrap();
    }
}
