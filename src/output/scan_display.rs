use colored::Colorize;

use crate::core::scanner::engine::ScanResult;
use crate::core::scanner::findings::Severity;

use super::messages::colorize_severity_label;

/// Print scan banner.
pub fn print_scan_banner(target: &str) {
    println!(
        "{}",
        "╔══════════════════════════════════════════╗".bright_cyan()
    );
    println!(
        "{} {}",
        "║".bright_cyan(),
        "Burpi Scanner".bright_white().bold()
    );
    println!(
        "{} {}",
        "║".bright_cyan(),
        format!("Target: {target}").bright_yellow()
    );
    println!(
        "{}",
        "╚══════════════════════════════════════════╝".bright_cyan()
    );
    println!();
}

/// Print check progress line.
pub fn print_check_progress(check_name: &str, index: usize, total: usize) {
    println!(
        "  {} {}/{} Running {} ...",
        "▸".bright_blue(),
        index,
        total,
        check_name.bright_white()
    );
}

/// Print check completion with finding count.
pub fn print_check_done(check_name: &str, finding_count: usize, index: usize, total: usize) {
    if finding_count > 0 {
        println!(
            "  {} {}/{} {} — {}",
            "✓".bright_green(),
            index,
            total,
            check_name.bright_white(),
            format!("{finding_count} finding(s)").bright_red()
        );
    } else {
        println!(
            "  {} {}/{} {} — {}",
            "✓".bright_green(),
            index,
            total,
            check_name.bright_white(),
            "clean".bright_green()
        );
    }
}

/// Print scan summary header.
pub fn print_scan_summary(result: &ScanResult) {
    println!();
    println!(
        "{}",
        "══════════════════════════════════════════".bright_cyan()
    );
    println!("  {}", "Scan Results".bright_white().bold());
    println!(
        "{}",
        "══════════════════════════════════════════".bright_cyan()
    );
    println!(
        "  {}: {}",
        "Target".bright_blue(),
        result.target.bright_yellow()
    );
    println!(
        "  {}: {:.2}s",
        "Duration".bright_blue(),
        result.duration.as_secs_f64()
    );
    println!("  {}: {}", "Checks run".bright_blue(), result.checks_run);
    println!(
        "  {}: {}",
        "Parameters found".bright_blue(),
        result.parameters_found
    );
    println!(
        "  {}: {}",
        "Total findings".bright_blue(),
        result.findings.len()
    );
    println!();

    let by_severity = result.by_severity();
    for severity_name in &["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] {
        if let Some(findings) = by_severity.get(*severity_name) {
            let colored = colorize_severity_label(severity_name);
            println!("  {}: {}", colored, findings.len());
        }
    }
    println!();
}

/// Print scan completion message.
pub fn print_scan_complete(result: &ScanResult) {
    let total = result.findings.len();
    if total == 0 {
        println!(
            "  {}",
            "✓ Scan complete — no vulnerabilities found."
                .bright_green()
                .bold()
        );
    } else {
        let crit = result
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count();
        let high = result
            .findings
            .iter()
            .filter(|f| f.severity == Severity::High)
            .count();

        println!(
            "  {}",
            format!("✓ Scan complete — {total} finding(s) found.")
                .bright_white()
                .bold()
        );

        if crit > 0 {
            println!(
                "    {}",
                format!("⚠ {crit} CRITICAL finding(s) require immediate attention!")
                    .bright_red()
                    .bold()
            );
        }
        if high > 0 {
            println!(
                "    {}",
                format!("⚠ {high} HIGH finding(s) should be reviewed.")
                    .bright_yellow()
                    .bold()
            );
        }
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scanner::engine::ScanResult;
    use crate::shared::test_utils::make_finding_rich;

    fn make_result(findings: Vec<crate::core::scanner::findings::Finding>) -> ScanResult {
        ScanResult {
            target: "http://example.com".into(),
            findings,
            duration: std::time::Duration::from_secs_f64(2.5),
            checks_run: 5,
            parameters_found: 10,
        }
    }

    #[test]
    fn print_scan_banner_doesnt_panic() {
        print_scan_banner("http://example.com");
    }

    #[test]
    fn print_check_progress_doesnt_panic() {
        print_check_progress("xss", 1, 5);
    }

    #[test]
    fn print_check_done_with_findings_doesnt_panic() {
        print_check_done("xss", 3, 1, 5);
    }

    #[test]
    fn print_check_done_clean_doesnt_panic() {
        print_check_done("headers", 0, 2, 5);
    }

    #[test]
    fn print_scan_summary_empty_doesnt_panic() {
        let result = make_result(vec![]);
        print_scan_summary(&result);
    }

    #[test]
    fn print_scan_summary_with_findings_doesnt_panic() {
        let result = make_result(vec![
            make_finding_rich(Severity::Critical, "SQL Injection"),
            make_finding_rich(Severity::High, "XSS"),
            make_finding_rich(Severity::Medium, "Missing HSTS"),
        ]);
        print_scan_summary(&result);
    }

    #[test]
    fn print_scan_complete_clean_doesnt_panic() {
        let result = make_result(vec![]);
        print_scan_complete(&result);
    }

    #[test]
    fn print_scan_complete_with_findings_doesnt_panic() {
        let result = make_result(vec![
            make_finding_rich(Severity::Critical, "SQLi"),
            make_finding_rich(Severity::High, "XSS"),
        ]);
        print_scan_complete(&result);
    }
}
