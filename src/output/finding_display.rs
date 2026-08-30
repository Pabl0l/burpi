use colored::Colorize;

use crate::core::scanner::findings::{Finding, Severity};
use super::messages::severity_color;

/// Print all findings in detail.
pub fn print_findings(findings: &[Finding]) {
    if findings.is_empty() {
        println!("  {}", "No vulnerabilities found.".bright_green().bold());
        return;
    }

    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| b.severity.cmp(&a.severity));

    println!(
        "{}",
        "──────────────────────────────────────────".bright_cyan()
    );
    println!("  {}", "Detailed Findings".bright_white().bold());
    println!(
        "{}",
        "──────────────────────────────────────────".bright_cyan()
    );

    for (i, finding) in sorted.iter().enumerate() {
        println!();
        println!(
            "  {} #{} {} [{}]",
            "●".bright_red(),
            i + 1,
            finding.title.bright_white().bold(),
            severity_color(&finding.severity)
        );

        println!(
            "    {}: {}",
            "Type".bright_blue(),
            finding.vulnerability_type.to_string().bright_yellow()
        );
        println!(
            "    {}: {}",
            "URL".bright_blue(),
            finding.url.bright_yellow()
        );

        if let Some(ref param) = finding.parameter {
            println!(
                "    {}: {}",
                "Parameter".bright_blue(),
                param.bright_yellow()
            );
        }

        println!(
            "    {}: {}",
            "Confidence".bright_blue(),
            finding.confidence.to_string().bright_white()
        );

        if let Some(cvss) = finding.cvss_score {
            println!(
                "    {}: {}",
                "CVSS".bright_blue(),
                format!("{cvss:.1}").bright_red()
            );
        }

        if let Some(ref cwe) = finding.cwe_id {
            println!("    {}: {}", "CWE".bright_blue(), cwe.bright_white());
        }

        if !finding.description.is_empty() {
            println!(
                "    {}: {}",
                "Description".bright_blue(),
                finding.description.bright_white()
            );
        }

        println!("    {}:", "Evidence".bright_blue());
        println!(
            "      {}: {}",
            "Request".bright_blue(),
            super::messages::truncate(&finding.evidence.request, 120).bright_white()
        );
        println!(
            "      {}: {}",
            "Response".bright_blue(),
            super::messages::truncate(&finding.evidence.response, 120).bright_white()
        );

        if let Some(ref snippet) = finding.evidence.response_snippet {
            println!(
                "      {}: {}",
                "Snippet".bright_blue(),
                super::messages::truncate(snippet, 120).bright_yellow()
            );
        }

        if let Some(ref payload) = finding.evidence.payload {
            println!(
                "      {}: {}",
                "Payload".bright_blue(),
                super::messages::truncate(payload, 120).bright_red()
            );
        }

        if !finding.remediation.is_empty() {
            println!(
                "    {}: {}",
                "Remediation".bright_blue(),
                finding.remediation.bright_green()
            );
        }

        if !finding.references.is_empty() {
            for reference in &finding.references {
                println!(
                    "    {}: {}",
                    "Reference".bright_blue(),
                    reference.bright_white()
                );
            }
        }
    }
    println!();
}

/// Print a single finding in detailed format.
pub fn print_finding_detailed(finding: &Finding) {
    let sev_color = match finding.severity {
        Severity::Critical | Severity::High => finding.severity.to_string().bright_red().bold(),
        Severity::Medium => finding.severity.to_string().bright_yellow().bold(),
        Severity::Low | Severity::Info => finding.severity.to_string().bright_blue(),
    };

    println!("\n{}", "=".repeat(60).bright_black());
    println!(
        "{} {} [{}]",
        "FINDING:".bright_cyan().bold(),
        finding.title.bright_white().bold(),
        sev_color
    );
    println!("{}", "=".repeat(60).bright_black());

    println!("  {} {}", "Type:".bright_blue(), finding.vulnerability_type);
    println!("  {} {}", "URL:".bright_blue(), finding.url.bright_yellow());
    if let Some(param) = &finding.parameter {
        println!("  {} {}", "Parameter:".bright_blue(), param.bright_cyan());
    }
    if let Some(cwe) = &finding.cwe_id {
        println!("  {} {}", "CWE:".bright_blue(), cwe.bright_magenta());
    }
    if let Some(cvss) = finding.cvss_score {
        println!(
            "  {} {}",
            "CVSS:".bright_blue(),
            cvss.to_string().bright_magenta()
        );
    }

    if !finding.description.is_empty() {
        println!("\n{}:", "Description".bright_white().bold());
        println!("  {}", finding.description);
    }

    println!("\n{}:", "Evidence".bright_white().bold());
    println!(
        "  {} {}",
        "Request:".bright_blue(),
        finding.evidence.request
    );
    println!(
        "  {} {}",
        "Response:".bright_blue(),
        finding.evidence.response
    );
    if let Some(snippet) = &finding.evidence.response_snippet {
        println!("  {} {}", "Snippet:".bright_blue(), snippet.bright_yellow());
    }
    if let Some(payload) = &finding.evidence.payload {
        println!("  {} {}", "Payload:".bright_blue(), payload.bright_red());
    }

    if !finding.remediation.is_empty() {
        println!("\n{}:", "Remediation".bright_green().bold());
        println!("  {}", finding.remediation);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scanner::findings::{Confidence, Evidence, VulnerabilityType};
    use crate::shared::test_utils::make_finding_rich;

    #[test]
    fn print_findings_empty_doesnt_panic() {
        print_findings(&[]);
    }

    #[test]
    fn print_findings_with_findings_doesnt_panic() {
        let findings = vec![
            make_finding_rich(Severity::Critical, "SQLi in id"),
            make_finding_rich(Severity::High, "XSS in q"),
            make_finding_rich(Severity::Low, "Missing header"),
        ];
        print_findings(&findings);
    }

    #[test]
    fn print_finding_detailed_doesnt_panic() {
        let finding = make_finding_rich(Severity::Critical, "SQL Injection");
        print_finding_detailed(&finding);
    }

    #[test]
    fn print_finding_detailed_minimal_doesnt_panic() {
        let finding = Finding::new(
            VulnerabilityType::InformationDisclosure,
            Severity::Info,
            Confidence::Tentative,
            "Info disclosure".into(),
            "http://example.com".into(),
            Evidence {
                request: "GET /".into(),
                response: "200".into(),
                response_snippet: None,
                payload: None,
                highlighting: None,
            },
        );
        print_finding_detailed(&finding);
    }

    #[test]
    fn finding_has_all_fields_for_print() {
        let f = make_finding_rich(Severity::High, "XSS");
        assert!(!f.title.is_empty());
        assert!(!f.url.is_empty());
        assert!(!f.description.is_empty());
        assert!(f.parameter.is_some());
        assert!(f.cvss_score.is_some());
        assert!(f.cwe_id.is_some());
        assert!(!f.evidence.request.is_empty());
        assert!(!f.evidence.response.is_empty());
    }
}
