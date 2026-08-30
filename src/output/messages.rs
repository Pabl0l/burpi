use colored::Colorize;

use crate::core::scanner::findings::Severity;

/// Print generic info message.
pub fn print_info(msg: &str) {
    println!("{} {}", "[*]".bright_cyan(), msg.bright_white());
}

/// Print success message.
pub fn print_success(msg: &str) {
    println!("{} {}", "[+]".bright_green().bold(), msg.bright_green());
}

/// Print warning message.
pub fn print_warning(msg: &str) {
    println!("{} {}", "[-]".bright_yellow(), msg.bright_yellow());
}

/// Print error message to stderr.
pub fn print_error(msg: &str) {
    eprintln!("{} {}", "[!]".bright_red().bold(), msg.bright_red());
}

pub(crate) fn severity_color(severity: &Severity) -> colored::ColoredString {
    match severity {
        Severity::Critical => "CRITICAL".bright_red().bold(),
        Severity::High => "HIGH".bright_red(),
        Severity::Medium => "MEDIUM".bright_yellow(),
        Severity::Low => "LOW".bright_blue(),
        Severity::Info => "INFO".bright_white(),
    }
}

pub(crate) fn colorize_severity_label(label: &str) -> colored::ColoredString {
    match label {
        "CRITICAL" => "CRITICAL".bright_red().bold(),
        "HIGH" => "HIGH".bright_red(),
        "MEDIUM" => "MEDIUM".bright_yellow(),
        "LOW" => "LOW".bright_blue(),
        "INFO" => "INFO".bright_white(),
        _ => label.normal(),
    }
}

pub(crate) fn truncate(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        format!("{}...", &s[..max_len - 3])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn truncate_short_string_unchanged() {
        assert_eq!(truncate("hello", 10), "hello");
    }

    #[test]
    fn truncate_exact_length_unchanged() {
        assert_eq!(truncate("12345", 5), "12345");
    }

    #[test]
    fn truncate_long_string_cut() {
        let result = truncate("this is a very long string", 10);
        assert_eq!(result, "this is...");
        assert_eq!(result.len(), 10);
    }

    #[test]
    fn truncate_empty_string() {
        assert_eq!(truncate("", 5), "");
    }

    #[test]
    fn truncate_with_ellipsis() {
        let result = truncate("abcdefghij", 7);
        assert!(result.ends_with("..."));
        assert_eq!(result.len(), 7);
    }

    #[test]
    fn truncate_finding_request() {
        let long_req = "A".repeat(200);
        let truncated = truncate(&long_req, 120);
        assert_eq!(truncated.len(), 120);
        assert!(truncated.ends_with("..."));
    }

    #[test]
    fn severity_color_crit() {
        let s = severity_color(&Severity::Critical);
        let text = format!("{s}");
        assert!(text.contains("CRITICAL"));
    }

    #[test]
    fn severity_color_high() {
        let s = severity_color(&Severity::High);
        let text = format!("{s}");
        assert!(text.contains("HIGH"));
    }

    #[test]
    fn severity_color_medium() {
        let s = severity_color(&Severity::Medium);
        let text = format!("{s}");
        assert!(text.contains("MEDIUM"));
    }

    #[test]
    fn severity_color_low() {
        let s = severity_color(&Severity::Low);
        let text = format!("{s}");
        assert!(text.contains("LOW"));
    }

    #[test]
    fn severity_color_info() {
        let s = severity_color(&Severity::Info);
        let text = format!("{s}");
        assert!(text.contains("INFO"));
    }

    #[test]
    fn print_info_doesnt_panic() {
        print_info("test info message");
    }

    #[test]
    fn print_success_doesnt_panic() {
        print_success("test success message");
    }

    #[test]
    fn print_warning_doesnt_panic() {
        print_warning("test warning message");
    }

    #[test]
    fn print_error_doesnt_panic() {
        print_error("test error message");
    }
}
