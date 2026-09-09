use colored::Colorize;

use crate::cli::scan::ScanArgs;
use crate::core::scanner::checks::vulnerabilities::nuclei::NucleiCheck;
use crate::core::scanner::engine::ScanEngine;
use crate::output::terminal;
use crate::shared::config::ScannerConfig;
use crate::shared::error::BurpResult;
use crate::shared::storage::ProjectStorage;

pub async fn execute(args: ScanArgs) -> BurpResult<()> {
    terminal::print_scan_banner(&args.target);

    // Parse checks
    let check_names: Vec<String> = args
        .checks
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .collect();

    let enabled_checks = if check_names.contains(&"all".to_string()) {
        vec![
            "xss".into(),
            "sqli".into(),
            "redirect".into(),
            "headers".into(),
            "info_disc".into(),
            "endpoints".into(),
            "csrf".into(),
            "ssrf".into(),
            "cmd_inj".into(),
            "path_traversal".into(),
            "cookie_security".into(),
            "cors".into(),
            "method_tamper".into(),
            "dom_intruder".into(),
            "insecure_deserialization".into(),
            "file_upload".into(),
            "brute_force".into(),
            "graphql".into(),
            "jwt".into(),
            "idor".into(),
        ]
    } else {
        check_names
    };

    println!(
        "  {}: {}",
        "Checks".bright_blue(),
        enabled_checks.join(", ").bright_white()
    );
    println!(
        "  {}: {}",
        "Concurrency".bright_blue(),
        args.concurrency.to_string().bright_white()
    );
    println!(
        "  {}: {}ms",
        "Timeout".bright_blue(),
        args.timeout.to_string().bright_white()
    );
    if let Some(ref ua) = args.user_agent {
        println!("  {}: {}", "User-Agent".bright_blue(), ua.bright_white());
    }
    if args.follow_redirects {
        println!(
            "  {}: {}",
            "Follow redirects".bright_blue(),
            "yes".bright_green()
        );
    }
    if let Some(ref cookie) = args.cookie {
        println!(
            "  {}: {}",
            "Cookies".bright_blue(),
            cookie[..cookie.len().min(40)].bright_white()
        );
    }
    if args.method != "GET" {
        println!(
            "  {}: {}",
            "Method".bright_blue(),
            args.method.bright_white()
        );
    }
    if let Some(ref data) = args.data {
        println!(
            "  {}: {}",
            "Body".bright_blue(),
            data[..data.len().min(40)].bright_white()
        );
    }
    if let Some(ref ct) = args.content_type {
        println!("  {}: {}", "Content-Type".bright_blue(), ct.bright_white());
    }
    if args.discover_params {
        println!(
            "  {}: {}",
            "Discover params".bright_blue(),
            "yes".bright_green()
        );
    }
    if args.depth > 0 {
        println!(
            "  {}: {}",
            "Crawl depth".bright_blue(),
            args.depth.to_string().bright_white()
        );
    }
    println!();

    // Build scanner config
    let config = ScannerConfig {
        max_concurrent_requests: args.concurrency,
        timeout_ms: args.timeout,
        user_agent: args.user_agent.unwrap_or_else(|| "Burpi/0.1.0".into()),
        follow_redirects: args.follow_redirects,
        max_redirect_depth: 3,
        enabled_checks: enabled_checks.clone(),
        method: args.method.to_uppercase(),
        data: args.data,
        content_type: args.content_type,
        discover_params: args.discover_params,
        cookie: args.cookie.clone(),
        depth: args.depth,
    };

    // Create engine
    let mut engine = ScanEngine::new(config)?;

    // Register nuclei check if enabled
    if enabled_checks.contains(&"nuclei".to_string()) || args.nuclei {
        let nuclei_check = NucleiCheck {
            binary_path: args.nuclei_binary.clone(),
            templates_path: args.nuclei_templates.clone(),
            severity_filter: args.nuclei_severity.clone(),
            tags: args.nuclei_tags.clone(),
            rate_limit: args.nuclei_rate_limit,
            extra_args: Vec::new(),
            cookie: args.cookie.clone(),
        };
        engine.registry_mut().register(Box::new(nuclei_check));
        println!(
            "  {}: {} (binary: {})",
            "Nuclei".bright_green(),
            "enabled".bright_green(),
            args.nuclei_binary.bright_white()
        );
        if let Some(ref templates) = args.nuclei_templates {
            println!(
                "  {}: {}",
                "Nuclei templates".bright_blue(),
                templates.bright_white()
            );
        }
        if let Some(ref severity) = args.nuclei_severity {
            println!(
                "  {}: {}",
                "Nuclei severity".bright_blue(),
                severity.bright_white()
            );
        }
        if let Some(ref tags) = args.nuclei_tags {
            println!("  {}: {}", "Nuclei tags".bright_blue(), tags.bright_white());
        }
        println!();
    }

    // List available checks
    let available = engine.registry().list_checks();
    println!("  {}:", "Available checks".bright_blue());
    for (name, desc) in &available {
        println!(
            "    {} {} — {}",
            "•".bright_cyan(),
            name.bright_white(),
            desc.bright_white()
        );
    }
    println!();

    // Run scan
    println!("  {}", "Starting scan...".bright_yellow().bold());
    println!();

    let result = engine.scan(&args.target).await?;

    // Print results
    terminal::print_scan_summary(&result);
    terminal::print_findings(&result.findings);
    terminal::print_scan_complete(&result);

    // Save findings to project storage so web panel can display them
    {
        let storage_path = std::path::PathBuf::from(".burpi");
        std::fs::create_dir_all(&storage_path).ok();
        if let Ok(storage) = ProjectStorage::open(&storage_path) {
            let mut saved = 0;
            for finding in &result.findings {
                if let Ok(json) = serde_json::to_vec(finding) {
                    let id = finding.id.to_string();
                    if storage.save_finding(&id, &json).is_ok() {
                        saved += 1;
                    }
                }
            }
            if saved > 0 {
                println!(
                    "  {}",
                    format!("{} findings saved to .burpi/ storage", saved).bright_green()
                );
            }
        }
    }

    // Save to JSON if requested
    if let Some(ref output_path) = args.output {
        let json = serde_json::to_string_pretty(&result.findings)
            .map_err(|e| crate::shared::error::BurpError::Serialization(e.to_string()))?;
        std::fs::write(output_path, &json)?;
        println!(
            "  {}",
            format!("Findings saved to {}", output_path.display()).bright_green()
        );
    }

    // Filter by severity if requested
    if let Some(ref min_severity) = args.severity {
        let filtered = filter_by_severity(&result.findings, min_severity);
        if filtered.len() < result.findings.len() {
            println!(
                "  {}",
                format!(
                    "Filtered to {} finding(s) with severity >= {}",
                    filtered.len(),
                    min_severity.to_uppercase()
                )
                .bright_yellow()
            );
        }
    }

    Ok(())
}

fn filter_by_severity<'a>(
    findings: &'a [crate::core::scanner::findings::Finding],
    min_severity: &str,
) -> Vec<&'a crate::core::scanner::findings::Finding> {
    let min_rank = match min_severity.to_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    };

    findings
        .iter()
        .filter(|f| {
            let rank = match f.severity {
                crate::core::scanner::findings::Severity::Critical => 5,
                crate::core::scanner::findings::Severity::High => 4,
                crate::core::scanner::findings::Severity::Medium => 3,
                crate::core::scanner::findings::Severity::Low => 2,
                crate::core::scanner::findings::Severity::Info => 1,
            };
            rank >= min_rank
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::scanner::findings::{
        Confidence, Evidence, Finding, Severity, VulnerabilityType,
    };

    fn make_finding(severity: Severity) -> Finding {
        Finding::new(
            VulnerabilityType::XssReflected,
            severity,
            Confidence::Firm,
            "Test".into(),
            "http://example.com".into(),
            Evidence {
                request: "GET /".into(),
                response: "200".into(),
                response_snippet: None,
                payload: None,
                highlighting: None,
            },
        )
    }

    #[test]
    fn filter_by_severity_critical_only() {
        let findings = vec![
            make_finding(Severity::Critical),
            make_finding(Severity::High),
            make_finding(Severity::Medium),
            make_finding(Severity::Low),
            make_finding(Severity::Info),
        ];
        let filtered = filter_by_severity(&findings, "critical");
        assert_eq!(filtered.len(), 1);
    }

    #[test]
    fn filter_by_severity_high_and_above() {
        let findings = vec![
            make_finding(Severity::Critical),
            make_finding(Severity::High),
            make_finding(Severity::Medium),
            make_finding(Severity::Low),
        ];
        let filtered = filter_by_severity(&findings, "high");
        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn filter_by_severity_medium_and_above() {
        let findings = vec![
            make_finding(Severity::Critical),
            make_finding(Severity::High),
            make_finding(Severity::Medium),
            make_finding(Severity::Low),
        ];
        let filtered = filter_by_severity(&findings, "medium");
        assert_eq!(filtered.len(), 3);
    }

    #[test]
    fn filter_by_severity_all() {
        let findings = vec![
            make_finding(Severity::Critical),
            make_finding(Severity::High),
            make_finding(Severity::Medium),
            make_finding(Severity::Low),
            make_finding(Severity::Info),
        ];
        let filtered = filter_by_severity(&findings, "info");
        assert_eq!(filtered.len(), 5);
    }

    #[test]
    fn filter_by_severity_empty() {
        let findings: Vec<Finding> = vec![];
        let filtered = filter_by_severity(&findings, "high");
        assert!(filtered.is_empty());
    }

    #[test]
    fn filter_by_severity_unknown_treats_as_all() {
        let findings = vec![
            make_finding(Severity::Critical),
            make_finding(Severity::Info),
        ];
        let filtered = filter_by_severity(&findings, "unknown");
        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn filter_by_severity_case_insensitive() {
        let findings = vec![
            make_finding(Severity::Critical),
            make_finding(Severity::High),
            make_finding(Severity::Low),
        ];
        let filtered = filter_by_severity(&findings, "HIGH");
        assert_eq!(filtered.len(), 2);
    }
}
