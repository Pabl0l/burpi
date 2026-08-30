use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use super::error::BurpResult;

// ---------------------------------------------------------------------------
// Top-level config
// ---------------------------------------------------------------------------

/// Configuración global de Burpi.
///
/// Se carga desde un archivo TOML o se usa `Default::default()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BurpConfig {
    pub proxy: ProxyConfig,
    pub scanner: ScannerConfig,
    pub intruder: IntruderConfig,
    pub storage: StorageConfig,
    pub output: OutputConfig,
}

// ---------------------------------------------------------------------------
// Proxy config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// Dirección de escucha (e.g. "127.0.0.1").
    pub listen_addr: String,
    /// Puerto de escucha.
    pub listen_port: u16,
    /// Proxy upstream opcional (e.g. "socks5://127.0.0.1:9050").
    pub upstream_proxy: Option<String>,
    /// Si es true, el proxy muestra los requests y espera confirmación.
    pub intercept_requests: bool,
    /// Si es true, intercepta responses también.
    pub intercept_responses: bool,
    /// Número máximo de conexiones concurrentes al upstream.
    pub max_connections: usize,
    /// Timeout por conexión en milisegundos.
    pub timeout_ms: u64,
}

// ---------------------------------------------------------------------------
// Scanner config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerConfig {
    /// Requests concorrentes máximo durante un scan.
    pub max_concurrent_requests: usize,
    /// Timeout por request individual (ms).
    pub timeout_ms: u64,
    /// User-Agent a usar en los requests de scan.
    pub user_agent: String,
    /// Si es true, seguir redirects automáticamente.
    pub follow_redirects: bool,
    /// Profundidad máxima de redirects a seguir.
    pub max_redirect_depth: u32,
    /// IDs de checks habilitados (e.g. ["xss", "sqli", "headers"]).
    pub enabled_checks: Vec<String>,
    /// HTTP method to use for scanning (GET, POST, PUT, PATCH).
    #[serde(default = "default_method")]
    pub method: String,
    /// Request body for POST/PUT/PATCH requests.
    #[serde(default)]
    pub data: Option<String>,
    /// Custom Content-Type header for request body.
    #[serde(default)]
    pub content_type: Option<String>,
    /// Force discovery of common params even if URL already has params.
    #[serde(default)]
    pub discover_params: bool,
    /// Cookie header to include in all requests.
    #[serde(default)]
    pub cookie: Option<String>,
    /// Crawl depth: 0 = only the given URL, 1+ = discover URLs up to that depth.
    #[serde(default)]
    pub depth: u32,
}

fn default_method() -> String {
    "GET".into()
}

// ---------------------------------------------------------------------------
// Intruder config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntruderConfig {
    /// Número máximo de threads para fuzzing paralelo.
    pub max_threads: usize,
    /// Delay entre requests en milisegundos (0 = sin delay).
    pub delay_between_requests_ms: u64,
    /// Timeout por request individual (ms).
    pub timeout_ms: u64,
    /// Tamaño del chunk de payloads a procesar por batch.
    pub chunk_size: usize,
}

// ---------------------------------------------------------------------------
// Storage config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    /// Directorio donde se guardan los proyectos.
    pub project_dir: PathBuf,
    /// Número máximo de flows en el historial.
    pub max_history_size: usize,
}

// ---------------------------------------------------------------------------
// Output config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputConfig {
    /// Si es true, usar colores en la terminal.
    pub color: bool,
    /// Nivel de verbosidad (0=silent, 1=normal, 2=verbose, 3=debug).
    pub verbosity: u8,
    /// Formato de output por defecto.
    pub format: OutputFormat,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Html,
    Markdown,
}

impl Default for BurpConfig {
    fn default() -> Self {
        Self {
            proxy: ProxyConfig {
                listen_addr: "127.0.0.1".into(),
                listen_port: 8080,
                upstream_proxy: None,
                intercept_requests: true,
                intercept_responses: true,
                max_connections: 256,
                timeout_ms: 30_000,
            },
            scanner: ScannerConfig {
                max_concurrent_requests: 10,
                timeout_ms: 10_000,
                user_agent: "Burpi/0.1.0".into(),
                follow_redirects: true,
                max_redirect_depth: 5,
                enabled_checks: vec![
                    "xss".into(),
                    "sqli".into(),
                    "redirect".into(),
                    "headers".into(),
                    "info_disc".into(),
                ],
                method: "GET".into(),
                data: None,
                content_type: None,
                discover_params: false,
                cookie: None,
                depth: 0,
            },
            intruder: IntruderConfig {
                max_threads: 10,
                delay_between_requests_ms: 0,
                timeout_ms: 10_000,
                chunk_size: 100,
            },
            storage: StorageConfig {
                project_dir: PathBuf::from("./burpi-project"),
                max_history_size: 10_000,
            },
            output: OutputConfig {
                color: true,
                verbosity: 1,
                format: OutputFormat::Text,
            },
        }
    }
}

impl BurpConfig {
    /// Carga configuración desde un archivo TOML.
    ///
    /// Si `path` es None, retorna la configuración por defecto.
    pub fn load(path: Option<&str>) -> BurpResult<Self> {
        match path {
            None => Ok(Self::default()),
            Some(p) => {
                let content = std::fs::read_to_string(p)?;
                let config: BurpConfig = toml::from_str(&content)?;
                Ok(config)
            }
        }
    }

    /// Guarda la configuración actual a un archivo TOML.
    pub fn save(&self, path: &str) -> BurpResult<()> {
        let content = toml::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }

    /// Retorna la dirección de escucha completa (addr:port).
    pub fn listen_address(&self) -> String {
        format!("{}:{}", self.proxy.listen_addr, self.proxy.listen_port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn default_config_values() {
        let config = BurpConfig::default();
        assert_eq!(config.proxy.listen_addr, "127.0.0.1");
        assert_eq!(config.proxy.listen_port, 8080);
        assert_eq!(config.scanner.max_concurrent_requests, 10);
        assert!(config.scanner.enabled_checks.contains(&"xss".to_string()));
    }

    #[test]
    fn config_serialization_roundtrip() {
        let config = BurpConfig::default();
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let deserialized: BurpConfig = toml::from_str(&toml_str).unwrap();

        assert_eq!(config.proxy.listen_port, deserialized.proxy.listen_port);
        assert_eq!(config.scanner.user_agent, deserialized.scanner.user_agent);
    }

    #[test]
    fn config_save_and_load() {
        let mut file = NamedTempFile::new().unwrap();
        let config = BurpConfig::default();
        let toml_str = toml::to_string_pretty(&config).unwrap();
        file.write_all(toml_str.as_bytes()).unwrap();

        let loaded = BurpConfig::load(Some(file.path().to_str().unwrap())).unwrap();
        assert_eq!(loaded.proxy.listen_port, 8080);
    }

    #[test]
    fn listen_address_format() {
        let config = BurpConfig::default();
        assert_eq!(config.listen_address(), "127.0.0.1:8080");
    }

    #[test]
    fn load_none_returns_default() {
        let config = BurpConfig::load(None).unwrap();
        assert_eq!(config.proxy.listen_port, 8080);
        assert_eq!(config.scanner.user_agent, "Burpi/0.1.0");
    }

    #[test]
    fn load_nonexistent_file_error() {
        let result = BurpConfig::load(Some("/tmp/burpi_nonexistent_config_12345.toml"));
        assert!(result.is_err());
    }

    #[test]
    fn load_invalid_toml_error() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(b"this is not valid toml {{{").unwrap();
        let result = BurpConfig::load(Some(file.path().to_str().unwrap()));
        assert!(result.is_err());
    }

    #[test]
    fn save_creates_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test_config.toml");
        let config = BurpConfig::default();
        config.save(path.to_str().unwrap()).unwrap();
        assert!(path.exists());

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("listen_port = 8080"));
    }

    #[test]
    fn non_default_values_roundtrip() {
        let mut config = BurpConfig::default();
        config.proxy.listen_port = 9999;
        config.proxy.listen_addr = "0.0.0.0".into();
        config.scanner.user_agent = "CustomAgent/1.0".into();
        config.intruder.max_threads = 50;

        let toml_str = toml::to_string_pretty(&config).unwrap();
        let deserialized: BurpConfig = toml::from_str(&toml_str).unwrap();

        assert_eq!(deserialized.proxy.listen_port, 9999);
        assert_eq!(deserialized.proxy.listen_addr, "0.0.0.0");
        assert_eq!(deserialized.scanner.user_agent, "CustomAgent/1.0");
        assert_eq!(deserialized.intruder.max_threads, 50);
    }

    #[test]
    fn output_format_roundtrip() {
        // Test output format as part of a config struct (since TOML needs a container)
        let formats = vec![
            OutputFormat::Text,
            OutputFormat::Json,
            OutputFormat::Html,
            OutputFormat::Markdown,
        ];
        for format in formats {
            let mut config = BurpConfig::default();
            config.output.format = format.clone();
            let toml_str = toml::to_string_pretty(&config).unwrap();
            let deserialized: BurpConfig = toml::from_str(&toml_str).unwrap();
            assert_eq!(config.output.format, deserialized.output.format);
        }
    }
}
