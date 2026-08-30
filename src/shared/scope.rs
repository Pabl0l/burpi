use serde::{Deserialize, Serialize};
use url::Url;

/// Scope de testing — define qué targets están dentro/fuera del alcance.
///
/// Si `in_scope` está vacío, todo se considera in-scope.
/// `out_of_scope` siempre tiene prioridad sobre `in_scope`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scope {
    pub in_scope: Vec<ScopeEntry>,
    pub out_of_scope: Vec<ScopeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeEntry {
    pub pattern: String,
    pub entry_type: ScopeEntryType,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ScopeEntryType {
    Domain,
    Ip,
    Path,
    Url,
    Regex,
}

impl Scope {
    /// Crea un scope vacío (todo fuera de scope).
    pub fn empty() -> Self {
        Self {
            in_scope: Vec::new(),
            out_of_scope: Vec::new(),
        }
    }

    /// Crea un scope que permite todo.
    pub fn permissive() -> Self {
        Self {
            in_scope: Vec::new(),
            out_of_scope: Vec::new(),
        }
    }

    /// Agrega un dominio al scope.
    pub fn add_domain(&mut self, domain: &str) {
        self.in_scope.push(ScopeEntry {
            pattern: domain.to_string(),
            entry_type: ScopeEntryType::Domain,
        });
    }

    /// Agrega una IP al scope.
    pub fn add_ip(&mut self, ip: &str) {
        self.in_scope.push(ScopeEntry {
            pattern: ip.to_string(),
            entry_type: ScopeEntryType::Ip,
        });
    }

    /// Agrega un path al scope.
    pub fn add_path(&mut self, path: &str) {
        self.in_scope.push(ScopeEntry {
            pattern: path.to_string(),
            entry_type: ScopeEntryType::Path,
        });
    }

    /// Agrega un dominio fuera de scope.
    pub fn exclude_domain(&mut self, domain: &str) {
        self.out_of_scope.push(ScopeEntry {
            pattern: domain.to_string(),
            entry_type: ScopeEntryType::Domain,
        });
    }

    /// Agrega un regex fuera de scope.
    pub fn exclude_regex(&mut self, pattern: &str) {
        self.out_of_scope.push(ScopeEntry {
            pattern: pattern.to_string(),
            entry_type: ScopeEntryType::Regex,
        });
    }

    /// Evalúa si una URL está dentro del scope.
    pub fn is_in_scope(&self, url: &Url) -> bool {
        let host = match url.host_str() {
            Some(h) => h,
            None => return false,
        };

        // out_of_scope tiene prioridad
        for entry in &self.out_of_scope {
            if self.matches_entry(host, url, entry) {
                return false;
            }
        }

        // Si in_scope está vacío, todo está permitido
        if self.in_scope.is_empty() {
            return true;
        }

        // Verificar que coincida con al menos un entry
        self.in_scope
            .iter()
            .any(|entry| self.matches_entry(host, url, entry))
    }

    fn matches_entry(&self, host: &str, url: &Url, entry: &ScopeEntry) -> bool {
        match entry.entry_type {
            ScopeEntryType::Domain => {
                host == entry.pattern || host.ends_with(&format!(".{}", entry.pattern))
            }
            ScopeEntryType::Ip => host == entry.pattern,
            ScopeEntryType::Path => url.path().starts_with(&entry.pattern),
            ScopeEntryType::Url => url.as_str().starts_with(&entry.pattern),
            ScopeEntryType::Regex => regex::Regex::new(&entry.pattern)
                .map(|re| re.is_match(url.as_str()))
                .unwrap_or(false),
        }
    }

    /// Retorna true si no hay targets configurados.
    pub fn is_empty(&self) -> bool {
        self.in_scope.is_empty() && self.out_of_scope.is_empty()
    }

    /// Retorna el número total de entries.
    pub fn len(&self) -> usize {
        self.in_scope.len() + self.out_of_scope.len()
    }
}

impl Default for Scope {
    fn default() -> Self {
        Self::empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn empty_scope_everything_in_scope() {
        let scope = Scope::empty();
        assert!(scope.is_in_scope(&url("https://example.com")));
        assert!(scope.is_in_scope(&url("http://10.0.0.1:8080/admin")));
    }

    #[test]
    fn domain_scope() {
        let mut scope = Scope::empty();
        scope.add_domain("example.com");

        assert!(scope.is_in_scope(&url("https://example.com")));
        assert!(scope.is_in_scope(&url("https://sub.example.com")));
        assert!(scope.is_in_scope(&url("https://deep.sub.example.com")));
        assert!(!scope.is_in_scope(&url("https://other.com")));
        assert!(!scope.is_in_scope(&url("http://example.com.evil.com")));
    }

    #[test]
    fn exclude_domain_overrides() {
        let mut scope = Scope::empty();
        scope.add_domain("example.com");
        scope.exclude_domain("api.example.com");

        assert!(scope.is_in_scope(&url("https://example.com")));
        assert!(!scope.is_in_scope(&url("https://api.example.com")));
        assert!(scope.is_in_scope(&url("https://web.example.com")));
    }

    #[test]
    fn path_scope() {
        let mut scope = Scope::empty();
        scope.add_path("/api/");

        assert!(scope.is_in_scope(&url("https://any.com/api/users")));
        assert!(!scope.is_in_scope(&url("https://any.com/web/page")));
    }

    #[test]
    fn ip_scope() {
        let mut scope = Scope::empty();
        scope.add_ip("192.168.1.100");

        assert!(scope.is_in_scope(&url("http://192.168.1.100/admin")));
        assert!(!scope.is_in_scope(&url("http://192.168.1.101/admin")));
    }

    #[test]
    fn regex_scope() {
        let mut scope = Scope::empty();
        scope.in_scope.push(ScopeEntry {
            pattern: r"^https://example\.com/.*$".into(),
            entry_type: ScopeEntryType::Regex,
        });

        assert!(scope.is_in_scope(&url("https://example.com/page")));
        assert!(!scope.is_in_scope(&url("http://example.com/page")));
        assert!(!scope.is_in_scope(&url("https://other.com/page")));
    }

    #[test]
    fn no_host_returns_false() {
        let scope = Scope::empty();
        // data: URLs don't have a host
        assert!(!scope.is_in_scope(&url("data:text/html,<h1>hi</h1>")));
    }

    #[test]
    fn scope_len_and_empty() {
        let mut scope = Scope::empty();
        assert!(scope.is_empty());
        assert_eq!(scope.len(), 0);

        scope.add_domain("a.com");
        assert!(!scope.is_empty());
        assert_eq!(scope.len(), 1);

        scope.exclude_domain("b.com");
        assert_eq!(scope.len(), 2);
    }

    #[test]
    fn permissive_scope_matches_all() {
        let scope = Scope::permissive();
        assert!(scope.is_in_scope(&url("https://anything.com")));
        assert!(scope.is_in_scope(&url("http://10.0.0.1:3000")));
        assert!(scope.is_in_scope(&url("https://sub.domain.co.uk/path")));
    }

    #[test]
    fn default_scope_is_empty() {
        let scope = Scope::default();
        assert!(scope.is_empty());
        assert_eq!(scope.len(), 0);
        assert!(scope.is_in_scope(&url("https://example.com")));
    }

    #[test]
    fn exclude_regex_method() {
        let mut scope = Scope::empty();
        scope.add_domain("example.com");
        scope.exclude_regex(r"^https://example\.com/admin");

        assert!(scope.is_in_scope(&url("https://example.com/api/users")));
        assert!(!scope.is_in_scope(&url("https://example.com/admin/panel")));
    }

    #[test]
    fn invalid_regex_returns_false() {
        let mut scope = Scope::empty();
        scope.out_of_scope.push(ScopeEntry {
            pattern: "[invalid(".into(),
            entry_type: ScopeEntryType::Regex,
        });

        // Invalid regex should not match anything (returns false via unwrap_or)
        assert!(scope.is_in_scope(&url("https://example.com")));
    }

    #[test]
    fn url_entry_type_matching() {
        let mut scope = Scope::empty();
        scope.in_scope.push(ScopeEntry {
            pattern: "https://example.com/api/".into(),
            entry_type: ScopeEntryType::Url,
        });

        assert!(scope.is_in_scope(&url("https://example.com/api/users")));
        assert!(!scope.is_in_scope(&url("https://example.com/web/page")));
        assert!(!scope.is_in_scope(&url("http://example.com/api/users")));
    }

    #[test]
    fn multiple_in_scope_entries() {
        let mut scope = Scope::empty();
        scope.add_domain("example.com");
        scope.add_ip("10.0.0.1");

        assert!(scope.is_in_scope(&url("https://example.com")));
        assert!(scope.is_in_scope(&url("http://10.0.0.1/admin")));
        assert!(!scope.is_in_scope(&url("https://other.com")));
    }

    #[test]
    fn exclude_overrides_multiple_in_scope() {
        let mut scope = Scope::empty();
        scope.add_domain("example.com");
        scope.add_domain("api.example.com");
        scope.exclude_domain("api.example.com");

        assert!(scope.is_in_scope(&url("https://example.com")));
        assert!(!scope.is_in_scope(&url("https://api.example.com")));
    }

    #[test]
    fn scope_serialization_roundtrip() {
        let mut scope = Scope::empty();
        scope.add_domain("example.com");
        scope.exclude_regex(r"^https://example\.com/admin");

        let json = serde_json::to_string(&scope).unwrap();
        let deserialized: Scope = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.in_scope.len(), 1);
        assert_eq!(deserialized.out_of_scope.len(), 1);
        assert_eq!(deserialized.in_scope[0].pattern, "example.com");
        assert_eq!(
            deserialized.out_of_scope[0].entry_type,
            ScopeEntryType::Regex
        );
    }
}
