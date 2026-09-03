//! HTTP Parameter Pollution (HPP) detection.
//!
//! Tests for parameter duplication that may cause security issues.

/// HPP test result for a parameter.
#[derive(Debug, Clone)]
pub struct HppResult {
    pub parameter: String,
    pub original_value: String,
    pub hpp_value: String,
    pub behavior: HppBehavior,
    pub severity: HppSeverity,
}

/// How the server handles duplicate parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HppBehavior {
    /// Uses first occurrence
    FirstWins,
    /// Uses last occurrence
    LastWins,
    /// Concatenates values (e.g., with comma or space)
    Concatenated,
    /// Both values appear in response
    BothReflected,
    /// Error or different behavior
    ErrorProne,
}

impl std::fmt::Display for HppBehavior {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FirstWins => write!(f, "First wins"),
            Self::LastWins => write!(f, "Last wins"),
            Self::Concatenated => write!(f, "Concatenated"),
            Self::BothReflected => write!(f, "Both reflected"),
            Self::ErrorProne => write!(f, "Error prone"),
        }
    }
}

/// HPP severity levels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HppSeverity {
    High,
    Medium,
    Low,
    Info,
}

/// Parameters to test for HPP.
pub const HPP_TEST_PARAMS: &[&str] = &[
    "id", "user", "admin", "debug", "test", "redirect", "url", "next", "callback", "price",
    "quantity", "amount", "action", "mode", "type", "sort", "order", "filter", "page", "limit",
    "offset",
];

/// Generate HPP test pairs for a given parameter.
/// Returns (first_value, second_value) pairs to test.
pub fn generate_hpp_test_values() -> Vec<(&'static str, &'static str)> {
    vec![
        ("1", "2"),                 // Different numeric values
        ("normal", "admin"),        // Role escalation
        ("false", "true"),          // Boolean bypass
        ("user", "admin"),          // Privilege escalation
        ("public", "private"),      // Access control
        ("safe", "unsafe"),         // Security flag
        ("0", "99999"),             // Range bypass
        ("legitimate", "evil.com"), // Injection
        ("a", "b"),                 // Simple differentiation
    ]
}

/// Analyze response to determine HPP behavior.
pub fn analyze_hpp_behavior(
    first_response: &str,
    second_response: &str,
    first_val: &str,
    second_val: &str,
    concat_indicator: &str,
) -> HppBehavior {
    let first_has_first = first_response.contains(first_val);
    let first_has_second = first_response.contains(second_val);
    let second_has_first = second_response.contains(first_val);
    let second_has_second = second_response.contains(second_val);

    if first_has_second && second_has_second && !first_has_first {
        // Both responses have second value, first doesn't have first → Last wins
        HppBehavior::LastWins
    } else if first_has_first && second_has_first && !first_has_second {
        // Both responses have first value → First wins
        HppBehavior::FirstWins
    } else if !concat_indicator.is_empty() && second_response.contains(concat_indicator) {
        HppBehavior::Concatenated
    } else if first_has_first && first_has_second && second_has_first && second_has_second {
        HppBehavior::BothReflected
    } else {
        HppBehavior::ErrorProne
    }
}

/// Determine HPP severity based on parameter and behavior.
pub fn hpp_severity(param: &str, behavior: &HppBehavior) -> HppSeverity {
    let critical_params = ["admin", "debug", "action", "mode", "type"];
    let high_params = ["id", "user", "redirect", "url", "next", "callback"];

    match behavior {
        HppBehavior::LastWins if critical_params.contains(&param) => HppSeverity::High,
        HppBehavior::LastWins if high_params.contains(&param) => HppSeverity::Medium,
        HppBehavior::BothReflected => HppSeverity::Medium,
        HppBehavior::ErrorProne => HppSeverity::Low,
        _ => HppSeverity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpp_test_params_not_empty() {
        assert!(!HPP_TEST_PARAMS.is_empty());
        assert!(HPP_TEST_PARAMS.len() >= 10);
    }

    #[test]
    fn hpp_test_values_not_empty() {
        let values = generate_hpp_test_values();
        assert!(!values.is_empty());
        assert!(values.len() >= 5);
    }

    #[test]
    fn analyze_hpp_last_wins() {
        // Both responses contain second_val ("2"), first doesn't have first_val ("1") → Last wins
        let behavior = analyze_hpp_behavior("Value: 2", "Value: 2", "1", "2", "");
        assert_eq!(behavior, HppBehavior::LastWins);
    }

    #[test]
    fn analyze_hpp_first_wins() {
        // Both responses contain first_val ("1"), first doesn't have second_val ("2") → First wins
        let behavior = analyze_hpp_behavior("Value: 1", "Value: 1", "1", "2", "");
        assert_eq!(behavior, HppBehavior::FirstWins);
    }

    #[test]
    fn analyze_hpp_concatenated() {
        let behavior = analyze_hpp_behavior("Value: 1, 2", "Value: 1, 2", "1", "2", ",");
        assert_eq!(behavior, HppBehavior::Concatenated);
    }

    #[test]
    fn analyze_hpp_both_reflected() {
        // All values appear in both responses
        let behavior = analyze_hpp_behavior("1 and 2", "1 and 2", "1", "2", "");
        assert_eq!(behavior, HppBehavior::BothReflected);
    }

    #[test]
    fn hpp_severity_admin_last_wins() {
        let sev = hpp_severity("admin", &HppBehavior::LastWins);
        assert_eq!(sev, HppSeverity::High);
    }

    #[test]
    fn hpp_severity_id_last_wins() {
        let sev = hpp_severity("id", &HppBehavior::LastWins);
        assert_eq!(sev, HppSeverity::Medium);
    }

    #[test]
    fn hpp_severity_unknown_param() {
        let sev = hpp_severity("foo", &HppBehavior::FirstWins);
        assert_eq!(sev, HppSeverity::Info);
    }

    #[test]
    fn hpp_behavior_display() {
        assert_eq!(HppBehavior::FirstWins.to_string(), "First wins");
        assert_eq!(HppBehavior::LastWins.to_string(), "Last wins");
    }
}
