use proptest::prelude::*;

use burpi_lib::shared::scope::Scope;

proptest! {
    #[test]
    fn scope_is_in_scope_consistent(domain in "[a-z0-9]+\\.[a-z]{2,10}", path in "/[a-z0-9/]{0,20}") {
        let mut scope = Scope::empty();
        scope.add_domain(&domain);

        let url = url::Url::parse(&format!("https://{domain}{path}")).unwrap();
        let result1 = scope.is_in_scope(&url);
        let result2 = scope.is_in_scope(&url);
        prop_assert_eq!(result1, result2);
    }

    #[test]
    fn scope_add_domain_never_panics(domain in "[a-z0-9.-]+") {
        let mut scope = Scope::empty();
        scope.add_domain(&domain);
        // Should not panic regardless of input
        let _ = scope.is_in_scope(&url::Url::parse("https://example.com").unwrap());
    }

    #[test]
    fn scope_empty_always_in_scope(path in "/[a-z]{0,30}") {
        let scope = Scope::empty();
        let url = url::Url::parse(&format!("https://anything.example.com{path}")).unwrap();
        prop_assert!(scope.is_in_scope(&url));
    }
}
