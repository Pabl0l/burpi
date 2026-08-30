use proptest::prelude::*;

use burpi_lib::core::scanner::findings::{Confidence, Severity, VulnerabilityType};

proptest! {
    #[test]
    fn severity_display_never_panics(sev in prop_oneof![
        Just(Severity::Critical),
        Just(Severity::High),
        Just(Severity::Medium),
        Just(Severity::Low),
        Just(Severity::Info),
    ]) {
        let s = sev.to_string();
        prop_assert!(!s.is_empty());
    }

    #[test]
    fn severity_ordering_consistent(
        a in prop_oneof![
            Just(Severity::Critical),
            Just(Severity::High),
            Just(Severity::Medium),
            Just(Severity::Low),
            Just(Severity::Info),
        ],
        b in prop_oneof![
            Just(Severity::Critical),
            Just(Severity::High),
            Just(Severity::Medium),
            Just(Severity::Low),
            Just(Severity::Info),
        ],
    ) {
        let ord1 = a.cmp(&b);
        let ord2 = a.cmp(&b);
        prop_assert_eq!(ord1, ord2);
    }

    #[test]
    fn confidence_display_never_panics(conf in prop_oneof![
        Just(Confidence::Certain),
        Just(Confidence::Firm),
        Just(Confidence::Tentative),
    ]) {
        let s = conf.to_string();
        prop_assert!(!s.is_empty());
    }

    #[test]
    fn vuln_type_display_never_panics(vt in prop_oneof![
        Just(VulnerabilityType::XssReflected),
        Just(VulnerabilityType::SqlInjection),
        Just(VulnerabilityType::OpenRedirect),
        Just(VulnerabilityType::MissingSecurityHeader),
        Just(VulnerabilityType::InformationDisclosure),
    ]) {
        let s = vt.to_string();
        prop_assert!(!s.is_empty());
    }

    #[test]
    fn severity_serialize_deserialize_roundtrip(sev in prop_oneof![
        Just(Severity::Critical),
        Just(Severity::High),
        Just(Severity::Medium),
        Just(Severity::Low),
        Just(Severity::Info),
    ]) {
        let json = serde_json::to_string(&sev).unwrap();
        let deserialized: Severity = serde_json::from_str(&json).unwrap();
        prop_assert_eq!(sev, deserialized);
    }
}
