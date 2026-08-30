use std::fmt;

/// Error principal de Burpi
///
/// Cada variante representa una categoría de error que la herramienta
/// puede encontrar durante su ejecución. Los errores son tipados para
/// permitir manejo granular en cada capa de la aplicación.
#[derive(Debug)]
pub enum BurpError {
    /// Errores de I/O (archivos, red, etc.)
    Io(std::io::Error),

    /// Errores relacionados con TLS/SSL
    Tls(String),

    /// Errores al parsear HTTP (request/response malformados)
    HttpParse(String),

    /// Errores de conexión con targets upstream
    Connection(String),

    /// El target está fuera del scope definido
    OutOfScope(String),

    /// Errores de configuración (archivos, valores inválidos)
    Config(String),

    /// Errores del storage engine (sled)
    Storage(String),

    /// Errores en generación de payloads
    Payload(String),

    /// Un check de scanner falló
    CheckFailed { check: String, reason: String },

    /// Input del usuario inválido
    InvalidInput(String),

    /// Timeout después de N milisegundos
    Timeout(u64),

    /// Feature no implementada todavía
    NotImplemented(String),

    /// Error de serialización/deserialización
    Serialization(String),
}

/// Result type alias para todo el crate
pub type BurpResult<T> = Result<T, BurpError>;

impl fmt::Display for BurpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Tls(e) => write!(f, "TLS error: {e}"),
            Self::HttpParse(e) => write!(f, "HTTP parse error: {e}"),
            Self::Connection(e) => write!(f, "Connection error: {e}"),
            Self::OutOfScope(target) => write!(f, "Target not in scope: {target}"),
            Self::Config(e) => write!(f, "Configuration error: {e}"),
            Self::Storage(e) => write!(f, "Storage error: {e}"),
            Self::Payload(e) => write!(f, "Payload error: {e}"),
            Self::CheckFailed { check, reason } => {
                write!(f, "Scanner check '{check}' failed: {reason}")
            }
            Self::InvalidInput(e) => write!(f, "Invalid input: {e}"),
            Self::Timeout(ms) => write!(f, "Timeout after {ms}ms"),
            Self::NotImplemented(feat) => write!(f, "Not implemented: {feat}"),
            Self::Serialization(e) => write!(f, "Serialization error: {e}"),
        }
    }
}

impl std::error::Error for BurpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

// --- Conversiones desde errores de dependencias ---

impl From<std::io::Error> for BurpError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rustls::Error> for BurpError {
    fn from(e: rustls::Error) -> Self {
        Self::Tls(e.to_string())
    }
}

impl From<rcgen::Error> for BurpError {
    fn from(e: rcgen::Error) -> Self {
        Self::Tls(e.to_string())
    }
}

impl From<hyper::Error> for BurpError {
    fn from(e: hyper::Error) -> Self {
        Self::HttpParse(e.to_string())
    }
}

impl From<sled::Error> for BurpError {
    fn from(e: sled::Error) -> Self {
        Self::Storage(e.to_string())
    }
}

impl From<serde_json::Error> for BurpError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serialization(e.to_string())
    }
}

impl From<toml::de::Error> for BurpError {
    fn from(e: toml::de::Error) -> Self {
        Self::Config(e.to_string())
    }
}

impl From<toml::ser::Error> for BurpError {
    fn from(e: toml::ser::Error) -> Self {
        Self::Config(e.to_string())
    }
}

impl From<url::ParseError> for BurpError {
    fn from(e: url::ParseError) -> Self {
        Self::InvalidInput(e.to_string())
    }
}

impl From<reqwest::Error> for BurpError {
    fn from(e: reqwest::Error) -> Self {
        Self::Connection(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn display_all_variants() {
        let cases: Vec<(BurpError, &str)> = vec![
            (
                BurpError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "nope")),
                "I/O error: nope",
            ),
            (
                BurpError::Tls("cert expired".into()),
                "TLS error: cert expired",
            ),
            (
                BurpError::HttpParse("bad header".into()),
                "HTTP parse error: bad header",
            ),
            (
                BurpError::Connection("refused".into()),
                "Connection error: refused",
            ),
            (
                BurpError::OutOfScope("evil.com".into()),
                "Target not in scope: evil.com",
            ),
            (
                BurpError::Config("missing key".into()),
                "Configuration error: missing key",
            ),
            (
                BurpError::Storage("db corrupted".into()),
                "Storage error: db corrupted",
            ),
            (
                BurpError::Payload("invalid char".into()),
                "Payload error: invalid char",
            ),
            (
                BurpError::CheckFailed {
                    check: "sqli".into(),
                    reason: "timeout".into(),
                },
                "Scanner check 'sqli' failed: timeout",
            ),
            (
                BurpError::InvalidInput("empty body".into()),
                "Invalid input: empty body",
            ),
            (BurpError::Timeout(5000), "Timeout after 5000ms"),
            (
                BurpError::NotImplemented("HTTP/3".into()),
                "Not implemented: HTTP/3",
            ),
            (
                BurpError::Serialization("trailing comma".into()),
                "Serialization error: trailing comma",
            ),
        ];

        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected, "Failed for: {expected}");
        }
    }

    #[test]
    fn source_returns_inner_for_io() {
        let io_err = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe");
        let burp_err = BurpError::Io(io_err);
        let source = Error::source(&burp_err);
        assert!(source.is_some());
        // The inner error message is "pipe" (the custom message we passed)
        let source_msg = source.unwrap().to_string();
        assert!(
            source_msg.contains("pipe"),
            "Expected 'pipe' in: {source_msg}"
        );
    }

    #[test]
    fn source_returns_none_for_non_io() {
        let cases: Vec<BurpError> = vec![
            BurpError::Tls("x".into()),
            BurpError::HttpParse("x".into()),
            BurpError::Connection("x".into()),
            BurpError::OutOfScope("x".into()),
            BurpError::Config("x".into()),
            BurpError::Storage("x".into()),
            BurpError::Payload("x".into()),
            BurpError::CheckFailed {
                check: "x".into(),
                reason: "x".into(),
            },
            BurpError::InvalidInput("x".into()),
            BurpError::Timeout(1),
            BurpError::NotImplemented("x".into()),
            BurpError::Serialization("x".into()),
        ];
        for err in cases {
            assert!(
                Error::source(&err).is_none(),
                "source() should be None for: {err}"
            );
        }
    }

    #[test]
    fn io_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file missing");
        let burp_err: BurpError = io_err.into();
        assert!(matches!(burp_err, BurpError::Io(_)));
        assert!(burp_err.to_string().contains("file missing"));
    }

    #[test]
    fn from_rustls_error() {
        let rustls_err = rustls::Error::General("handshake failed".into());
        let burp_err: BurpError = rustls_err.into();
        assert!(matches!(burp_err, BurpError::Tls(_)));
        assert!(burp_err.to_string().contains("handshake failed"));
    }

    #[test]
    fn from_rcgen_error() {
        // rcgen 0.13: trigger a real error by using invalid params
        let result = rcgen::CertificateParams::new(vec!["".into()]);
        match result {
            Ok(_) => {
                // If params are valid, try to generate with bad usage
                // This test just verifies the From impl compiles
            }
            Err(rcgen_err) => {
                let burp_err: BurpError = rcgen_err.into();
                assert!(matches!(burp_err, BurpError::Tls(_)));
            }
        }
    }

    #[test]
    fn from_hyper_error() {
        // hyper 1.x has private Error::new, so we test the From impl via compilation
        // The From impl is verified at compile time. If it compiles, it works.
        // We can't easily construct a hyper::Error in tests since the constructor is private.
    }

    #[test]
    fn from_sled_error() {
        let sled_err =
            sled::Error::Io(std::io::Error::other("corruption"));
        let burp_err: BurpError = sled_err.into();
        assert!(matches!(burp_err, BurpError::Storage(_)));
    }

    #[test]
    fn from_serde_json_error() {
        let json_err = serde_json::from_str::<serde_json::Value>("{invalid}").unwrap_err();
        let burp_err: BurpError = json_err.into();
        assert!(matches!(burp_err, BurpError::Serialization(_)));
    }

    #[test]
    fn from_toml_de_error() {
        let toml_err = toml::from_str::<crate::shared::config::BurpConfig>("???").unwrap_err();
        let burp_err: BurpError = toml_err.into();
        assert!(matches!(burp_err, BurpError::Config(_)));
    }

    #[test]
    fn from_toml_ser_error() {
        // toml::ser::Error is hard to trigger with valid types.
        // The From impl is verified at compile time.
    }

    #[test]
    fn from_url_parse_error() {
        let url_err = url::Url::parse("not-a-url").unwrap_err();
        let burp_err: BurpError = url_err.into();
        assert!(matches!(burp_err, BurpError::InvalidInput(_)));
    }

    #[test]
    fn error_is_std_error() {
        let err = BurpError::InvalidInput("bad".into());
        let as_std: &dyn std::error::Error = &err;
        assert!(!as_std.to_string().is_empty());
    }

    #[test]
    fn result_ok_and_err() {
        let ok: BurpResult<i32> = Ok(42);
        assert_eq!(*ok.as_ref().unwrap(), 42);

        let err: BurpResult<i32> = Err(BurpError::Timeout(1000));
        assert!(err.is_err());
    }

    #[test]
    fn display_timeout_special_case() {
        assert_eq!(BurpError::Timeout(0).to_string(), "Timeout after 0ms");
        assert_eq!(
            BurpError::Timeout(999999).to_string(),
            "Timeout after 999999ms"
        );
    }

    #[test]
    fn display_check_failed_format() {
        let err = BurpError::CheckFailed {
            check: "open_redirect".into(),
            reason: "302 to external".into(),
        };
        let msg = err.to_string();
        assert!(msg.contains("open_redirect"));
        assert!(msg.contains("302 to external"));
    }
}
