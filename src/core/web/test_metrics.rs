use serde::Serialize;
use std::collections::HashMap;
use std::process::Command;

#[derive(Serialize, Clone)]
pub struct TestMetrics {
    pub summary: TestSummary,
    pub modules: Vec<ModuleMetrics>,
    pub clippy: ClippyMetrics,
    pub checks_coverage: Vec<CheckCoverage>,
    pub last_run: String,
}

#[derive(Serialize, Clone)]
pub struct TestSummary {
    pub total: u32,
    pub passed: u32,
    pub failed: u32,
    pub ignored: u32,
    pub duration_ms: u64,
    pub pass_rate: f64,
}

#[derive(Serialize, Clone)]
pub struct ModuleMetrics {
    pub name: String,
    pub total: u32,
    pub passed: u32,
    pub failed: u32,
    pub tests: Vec<TestResult>,
}

#[derive(Serialize, Clone)]
pub struct TestResult {
    pub name: String,
    pub status: String,
    pub duration_ms: Option<u64>,
}

#[derive(Serialize, Clone)]
pub struct ClippyMetrics {
    pub warnings: u32,
    pub errors: u32,
    pub details: Vec<ClippyIssue>,
}

#[derive(Serialize, Clone)]
pub struct ClippyIssue {
    pub level: String,
    pub message: String,
    pub file: String,
    pub line: u32,
}

#[derive(Serialize, Clone)]
pub struct CheckCoverage {
    pub name: String,
    pub tests_count: u32,
    pub has_e2e: bool,
    pub has_property: bool,
}

pub fn collect_test_metrics() -> TestMetrics {
    let test_output = run_cargo_test();
    let clippy_output = run_cargo_clippy();

    let (summary, modules) = parse_test_output(&test_output);
    let clippy = parse_clippy_output(&clippy_output);
    let checks_coverage = analyze_check_coverage(&modules);

    let last_run = chrono::Utc::now().to_rfc3339();

    TestMetrics {
        summary,
        modules,
        clippy,
        checks_coverage,
        last_run,
    }
}

fn run_cargo_test() -> String {
    let vs_path = r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat";

    // Try VS dev environment first, fallback to plain cargo
    let output = if std::path::Path::new(vs_path).exists() {
        Command::new("cmd")
            .args([
                "/C",
                &format!("call \"{vs_path}\" >nul 2>&1 && set PATH=%USERPROFILE%\\.cargo\\bin;%PATH%&& cargo test --lib 2>&1"),
            ])
            .output()
    } else {
        Command::new("cargo").args(["test", "--lib"]).output()
    };

    match output {
        Ok(o) => {
            let mut result = String::from_utf8_lossy(&o.stdout).to_string();
            result.push_str(&String::from_utf8_lossy(&o.stderr));
            result
        }
        Err(e) => format!("Failed to run cargo test: {e}"),
    }
}

fn run_cargo_clippy() -> String {
    let vs_path = r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat";

    let output = if std::path::Path::new(vs_path).exists() {
        Command::new("cmd")
            .args([
                "/C",
                &format!("call \"{vs_path}\" >nul 2>&1 && set PATH=%USERPROFILE%\\.cargo\\bin;%PATH%&& cargo clippy 2>&1"),
            ])
            .output()
    } else {
        Command::new("cargo").args(["clippy"]).output()
    };

    match output {
        Ok(o) => {
            let mut result = String::from_utf8_lossy(&o.stdout).to_string();
            result.push_str(&String::from_utf8_lossy(&o.stderr));
            result
        }
        Err(e) => format!("Failed to run cargo clippy: {e}"),
    }
}

fn parse_test_output(output: &str) -> (TestSummary, Vec<ModuleMetrics>) {
    let mut passed = 0u32;
    let mut failed = 0u32;
    let mut ignored = 0u32;
    let mut duration_ms = 0u64;

    let mut module_map: HashMap<String, Vec<TestResult>> = HashMap::new();

    for line in output.lines() {
        // Parse test result line: "test module::path::name ... ok"
        if line.starts_with("test ") {
            let parts: Vec<&str> = line.splitn(2, " ... ").collect();
            if parts.len() == 2 {
                let test_path = parts[0].trim_start_matches("test ").trim();
                let status_str = parts[1].trim();

                let status = if status_str.starts_with("ok") {
                    passed += 1;
                    "passed".to_string()
                } else if status_str.starts_with("FAILED") {
                    failed += 1;
                    "failed".to_string()
                } else if status_str.starts_with("ignored") {
                    ignored += 1;
                    "ignored".to_string()
                } else {
                    status_str.to_string()
                };

                // Extract module (everything except last component which is test name)
                let module = test_path
                    .rsplit_once("::")
                    .map(|(module, _)| module.to_string())
                    .unwrap_or_else(|| "root".to_string());

                let test_name = test_path
                    .rsplit_once("::")
                    .map(|(_, name)| name.to_string())
                    .unwrap_or_else(|| test_path.to_string());

                // Parse duration from status like "ok 0.00s"
                let duration = if let Some(time_str) = status_str.strip_prefix("ok ") {
                    parse_duration_ms(time_str)
                } else {
                    None
                };

                module_map.entry(module).or_default().push(TestResult {
                    name: test_name,
                    status,
                    duration_ms: duration,
                });
            }
        }

        // Parse summary line: "test result: ok. 612 passed; 0 failed; ..."
        if line.starts_with("test result:") {
            if let Some(rest) = line.strip_prefix("test result: ") {
                for part in rest.split(';') {
                    let part = part.trim();
                    if let Some(n) = part.strip_suffix(" passed") {
                        // Summary line: "ok. 612 passed" — strip leading "ok. " or similar
                        let num_str = n.trim().trim_start_matches(|c: char| {
                            c.is_alphabetic() || c == '.' || c == ' '
                        });
                        if let Ok(v) = num_str.parse::<u32>() {
                            passed = v;
                        }
                    }
                    if let Some(n) = part.strip_suffix(" failed") {
                        if let Ok(v) = n.trim().parse() {
                            failed = v;
                        }
                    }
                    if let Some(n) = part.strip_suffix(" ignored") {
                        if let Ok(v) = n.trim().parse() {
                            ignored = v;
                        }
                    }
                    if let Some(t) = part.strip_suffix(')') {
                        if let Some(time_part) = t.split("finished in ").last() {
                            duration_ms = parse_duration_ms(time_part).unwrap_or(0);
                        }
                    }
                }
            }
        }
    }

    let total = passed + failed + ignored;
    let pass_rate = if total > 0 {
        (passed as f64 / total as f64) * 100.0
    } else {
        0.0
    };

    let mut modules: Vec<ModuleMetrics> = module_map
        .into_iter()
        .map(|(name, tests)| {
            let m_passed = tests.iter().filter(|t| t.status == "passed").count() as u32;
            let m_failed = tests.iter().filter(|t| t.status == "failed").count() as u32;
            ModuleMetrics {
                name,
                total: tests.len() as u32,
                passed: m_passed,
                failed: m_failed,
                tests,
            }
        })
        .collect();

    modules.sort_by_key(|a| std::cmp::Reverse(a.total));

    let summary = TestSummary {
        total,
        passed,
        failed,
        ignored,
        duration_ms,
        pass_rate,
    };

    (summary, modules)
}

fn parse_duration_ms(s: &str) -> Option<u64> {
    let s = s.trim().trim_end_matches('s').trim();
    if let Ok(secs) = s.parse::<f64>() {
        Some((secs * 1000.0) as u64)
    } else {
        None
    }
}

fn parse_clippy_output(output: &str) -> ClippyMetrics {
    let mut warnings = 0u32;
    let mut errors = 0u32;
    let mut details = Vec::new();

    for line in output.lines() {
        if line.contains("warning:") && !line.contains("generated") {
            warnings += 1;
            if let Some((file, line_num, msg)) = parse_clippy_issue(line) {
                details.push(ClippyIssue {
                    level: "warning".into(),
                    message: msg,
                    file,
                    line: line_num,
                });
            }
        }
        if line.contains("error[") {
            errors += 1;
            if let Some((file, line_num, msg)) = parse_clippy_issue(line) {
                details.push(ClippyIssue {
                    level: "error".into(),
                    message: msg,
                    file,
                    line: line_num,
                });
            }
        }
    }

    ClippyMetrics {
        warnings,
        errors,
        details,
    }
}

fn parse_clippy_issue(line: &str) -> Option<(String, u32, String)> {
    // Format: "warning: message\n  --> src/file.rs:42:10"
    // Or: "error[E0308]: message\n  --> src/file.rs:42:10"
    let parts: Vec<&str> = line.splitn(2, " --> ").collect();
    if parts.len() == 2 {
        let msg = parts[0]
            .trim_start_matches("warning: ")
            .trim_start_matches("error")
            .trim_start_matches("[E")
            .trim_start_matches("]: ")
            .trim()
            .to_string();

        let loc = parts[1].trim();
        let loc_parts: Vec<&str> = loc.split(':').collect();
        let file = loc_parts.first().unwrap_or(&"unknown").to_string();
        let line_num = loc_parts.get(1).and_then(|l| l.parse().ok()).unwrap_or(0);

        return Some((file, line_num, msg));
    }
    None
}

fn analyze_check_coverage(modules: &[ModuleMetrics]) -> Vec<CheckCoverage> {
    let scanner_checks = vec![
        "xss",
        "sqli",
        "redirect",
        "headers",
        "info_disc",
        "endpoints",
        "nuclei",
    ];

    let mut coverage = Vec::new();

    for check in &scanner_checks {
        let tests_count = modules
            .iter()
            .filter(|m| {
                m.name.contains(&format!("checks::{check}"))
                    || m.name.contains(&format!("checks\\{check}"))
            })
            .map(|m| m.total)
            .sum();

        let has_e2e = modules
            .iter()
            .any(|m| m.name.contains("e2e") && m.tests.iter().any(|t| t.name.contains(check)));

        let has_property = modules
            .iter()
            .any(|m| m.name.contains("property") && m.tests.iter().any(|t| t.name.contains(check)));

        coverage.push(CheckCoverage {
            name: check.to_string(),
            tests_count,
            has_e2e,
            has_property,
        });
    }

    coverage
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_test_output_summary() {
        let output = "test result: ok. 612 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.54s\n";
        let (summary, modules) = parse_test_output(output);
        assert_eq!(summary.total, 612);
        assert_eq!(summary.passed, 612);
        assert_eq!(summary.failed, 0);
        assert!((summary.pass_rate - 100.0).abs() < f64::EPSILON);
        assert!(modules.is_empty());
    }

    #[test]
    fn parse_test_output_with_failures() {
        let output = "test foo::bar ... ok\ntest foo::baz ... FAILED\n\ntest result: ok. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s\n";
        let (summary, modules) = parse_test_output(output);
        assert_eq!(summary.total, 2);
        assert_eq!(summary.passed, 1);
        assert_eq!(summary.failed, 1);
        assert!((summary.pass_rate - 50.0).abs() < f64::EPSILON);
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].name, "foo");
        assert_eq!(modules[0].tests.len(), 2);
    }

    #[test]
    fn parse_duration_ms_valid() {
        assert_eq!(parse_duration_ms("0.54s"), Some(540));
        assert_eq!(parse_duration_ms("1.234s"), Some(1234));
        assert_eq!(parse_duration_ms("0s"), Some(0));
    }

    #[test]
    fn parse_clippy_empty() {
        let m = parse_clippy_output("Finished dev profile");
        assert_eq!(m.warnings, 0);
        assert_eq!(m.errors, 0);
        assert!(m.details.is_empty());
    }

    #[test]
    fn analyze_checks_empty_modules() {
        let coverage = analyze_check_coverage(&[]);
        assert_eq!(coverage.len(), 7);
        for c in &coverage {
            assert_eq!(c.tests_count, 0);
        }
    }
}
