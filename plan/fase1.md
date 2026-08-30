# Fase 1: Arquitectura & Scaffolding

## Objetivo

Establecer la foundation completa del proyecto Burpi: estructura de directorios, tipos compartidos, trait definitions, CLI skeleton, y configuración. Al finalizar esta fase, el proyecto compila y ejecuta `burpi --help` mostrando todos los subcomandos.

---

## Plan de Trabajo

### 1.1 Setup del Proyecto Cargo

**Acción**: Inicializar proyecto Cargo y configurar dependencias.

```bash
# Crear proyecto
cargo init burpi
cd burpi

# Configurar Cargo.toml con todas las dependencias
```

**Cargo.toml** - Configuración completa:

```toml
[package]
name = "burpi"
version = "0.1.0"
edition = "2021"
authors = ["Burpi Contributors"]
description = "Open-source CLI web security testing toolkit"
license = "MIT"
readme = "README.md"
repository = "https://github.com/burpi/burpi"

[[bin]]
name = "burpi"
path = "src/main.rs"

[lib]
name = "burpi_lib"
path = "src/lib.rs"

[dependencies]
tokio = { version = "1", features = ["full"] }
hyper = { version = "1", features = ["full"] }
hyper-util = { version = "0.1", features = ["full"] }
http-body-util = "0.1"
bytes = "1"
rustls = "0.23"
rcgen = "0.13"
rustls-pemfile = "2"
webpki-roots = "0.26"
tokio-rustls = "0.26"
clap = { version = "4", features = ["derive", "color"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
toml = "0.8"
sled = "0.34"
colored = "2"
indicatif = "0.17"
console = "0.15"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }
thiserror = "1"
anyhow = "1"
url = "2"
uuid = { version = "1", features = ["v4"] }
chrono = { version = "0.4", features = ["serde"] }
base64 = "0.22"
hex = "0.4"
regex = "1"
rand = "0.8"
futures = "0.3"

[dev-dependencies]
mockall = "0.12"
proptest = "1"
tempfile = "3"
assert_cmd = "2"
predicates = "3"
wiremock = "0.6"

[profile.release]
opt-level = 3
lto = true
codegen-units = 1
strip = true
panic = "abort"
```

### 1.2 Estructura de Directorios

Crear la estructura completa:

```
src/
├── main.rs
├── lib.rs
├── cli/
│   ├── mod.rs
│   ├── proxy.rs
│   ├── repeater.rs
│   ├── intruder.rs
│   ├── scan.rs
│   ├── decoder.rs
│   ├── report.rs
│   └── config.rs
├── commands/
│   ├── mod.rs
│   ├── proxy.rs
│   ├── repeater.rs
│   ├── intruder.rs
│   ├── scan.rs
│   ├── decoder.rs
│   └── report.rs
├── core/
│   ├── mod.rs
│   ├── proxy/
│   │   ├── mod.rs
│   │   ├── listener.rs
│   │   ├── mitm.rs
│   │   ├── handler.rs
│   │   ├── connector.rs
│   │   └── filters.rs
│   ├── repeater/
│   │   ├── mod.rs
│   │   ├── builder.rs
│   │   └── sender.rs
│   ├── intruder/
│   │   ├── mod.rs
│   │   ├── payload_generator.rs
│   │   ├── attack_modes.rs
│   │   ├── runner.rs
│   │   └── result_analyzer.rs
│   ├── scanner/
│   │   ├── mod.rs
│   │   ├── engine.rs
│   │   └── checks/
│   │       ├── mod.rs
│   │       ├── xss.rs
│   │       ├── sqli.rs
│   │       ├── redirect.rs
│   │       ├── headers.rs
│   │       └── info_disc.rs
│   └── decoder/
│       ├── mod.rs
│       └── encodings.rs
├── shared/
│   ├── mod.rs
│   ├── http_types.rs
│   ├── tls.rs
│   ├── storage.rs
│   ├── config.rs
│   ├── error.rs
│   ├── scope.rs
│   └── report.rs
└── output/
    ├── mod.rs
    ├── terminal.rs
    └── json.rs
```

### 1.3 Error Types (`src/shared/error.rs`)

Definición de errores tipados para todo el proyecto:

```rust
use std::fmt;
use thiserror::Error;

/// Error principal de Burpi
#[derive(Error, Debug)]
pub enum BurpError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("HTTP parse error: {0}")]
    HttpParse(String),

    #[error("Connection error: {0}")]
    Connection(String),

    #[error("Target not in scope: {0}")]
    OutOfScope(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Storage error: {0}")]
    Storage(String),

    #[error("Payload generation error: {0}")]
    Payload(String),

    #[error("Scanner check failed: {check} - {reason}")]
    CheckFailed { check: String, reason: String },

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Timeout after {0}ms")]
    Timeout(u64),

    #[error("Feature not implemented: {0}")]
    NotImplemented(String),
}

/// Result type alias para Burpi
pub type BurpResult<T> = Result<T, BurpError>;

// Implementar conversiones de errores comunes
impl From<rustls::Error> for BurpError {
    fn from(e: rustls::Error) -> Self {
        BurpError::Tls(e.to_string())
    }
}

impl From<rcgen::Error> for BurpError {
    fn from(e: rcgen::Error) -> Self {
        BurpError::Tls(e.to_string())
    }
}

impl From<hyper::Error> for BurpError {
    fn from(e: hyper::Error) -> Self {
        BurpError::HttpParse(e.to_string())
    }
}

impl From<sled::Error> for BurpError {
    fn from(e: sled::Error) -> Self {
        BurpError::Storage(e.to_string())
    }
}

impl From<serde_json::Error> for BurpError {
    fn from(e: serde_json::Error) -> Self {
        BurpError::Config(e.to_string())
    }
}
```

### 1.4 HTTP Types (`src/shared/http_types.rs`)

Tipos compartidos para representar requests y responses:

```rust
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Identificador único de un flow (request/response pair)
pub type FlowId = Uuid;

/// Método HTTP
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Head,
    Options,
    Connect,
    Trace,
}

impl std::fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpMethod::Get => write!(f, "GET"),
            HttpMethod::Post => write!(f, "POST"),
            HttpMethod::Put => write!(f, "PUT"),
            HttpMethod::Delete => write!(f, "DELETE"),
            HttpMethod::Patch => write!(f, "PATCH"),
            HttpMethod::Head => write!(f, "HEAD"),
            HttpMethod::Options => write!(f, "OPTIONS"),
            HttpMethod::Connect => write!(f, "CONNECT"),
            HttpMethod::Trace => write!(f, "TRACE"),
        }
    }
}

impl HttpMethod {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_uppercase().as_str() {
            "GET" => Some(HttpMethod::Get),
            "POST" => Some(HttpMethod::Post),
            "PUT" => Some(HttpMethod::Put),
            "DELETE" => Some(HttpMethod::Delete),
            "PATCH" => Some(HttpMethod::Patch),
            "HEAD" => Some(HttpMethod::Head),
            "OPTIONS" => Some(HttpMethod::Options),
            "CONNECT" => Some(HttpMethod::Connect),
            "TRACE" => Some(HttpMethod::Trace),
            _ => None,
        }
    }
}

/// Representa un HTTP Request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequest {
    pub id: FlowId,
    pub method: HttpMethod,
    pub url: url::Url,
    pub headers: HashMap<String, String>,
    pub body: Option<Bytes>,
    pub timestamp: DateTime<Utc>,
    pub source: RequestSource,
}

/// Representa un HTTP Response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub body: Option<Bytes>,
    pub timestamp: DateTime<Utc>,
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
}

/// Pair request-response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpFlow {
    pub id: FlowId,
    pub request: HttpRequest,
    pub response: Option<HttpResponse>,
    pub elapsed_ms: Option<u64>,
    pub tags: Vec<String>,
    pub notes: Option<String>,
}

/// Indica de dónde viene el request
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RequestSource {
    Proxy,
    Repeater,
    Intruder,
    Scanner,
}

/// Información de una conexión TLS
#[derive(Debug, Clone)]
pub struct TlsInfo {
    pub server_name: Option<String>,
    pub protocol_version: String,
    pub cipher_suite: String,
    pub alpn_protocol: Option<String>,
}

/// Representa un header HTTP
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

impl HttpHeader {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Parse raw HTTP request bytes into HttpRequest
pub fn parse_request(raw: &[u8], source: RequestSource) -> crate::shared::error::BurpResult<HttpRequest> {
    let raw_str = std::str::from_utf8(raw)
        .map_err(|e| crate::shared::error::BurpError::HttpParse(e.to_string()))?;

    let mut lines = raw_str.lines();
    let request_line = lines.next()
        .ok_or_else(|| crate::shared::error::BurpError::HttpParse("Empty request".into()))?;

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(crate::shared::error::BurpError::HttpParse(
            format!("Invalid request line: {}", request_line)
        ));
    }

    let method = HttpMethod::from_str(parts[0])
        .ok_or_else(|| crate::shared::error::BurpError::HttpParse(
            format!("Invalid method: {}", parts[0])
        ))?;

    let uri = parts[1];
    // Parse absolute or relative URL
    let parsed_url = if uri.starts_with("http") {
        url::Url::parse(uri)
    } else {
        // Relative URL, use localhost as placeholder
        url::Url::parse(&format!("http://localhost{}", uri))
    }.map_err(|e| crate::shared::error::BurpError::HttpParse(e.to_string()))?;

    let mut headers = HashMap::new();
    let mut body_start = false;
    let mut body = Vec::new();

    for line in lines {
        if body_start {
            body.extend_from_slice(line.as_bytes());
            body.push(b'\n');
        } else if line.is_empty() {
            body_start = true;
        } else {
            if let Some(pos) = line.find(':') {
                let name = line[..pos].trim().to_string();
                let value = line[pos + 1..].trim().to_string();
                headers.insert(name, value);
            }
        }
    }

    let body_bytes = if body.is_empty() { None } else { Some(Bytes::from(body)) };

    Ok(HttpRequest {
        id: Uuid::new_v4(),
        method,
        url: parsed_url,
        headers,
        body: body_bytes,
        timestamp: Utc::now(),
        source,
    })
}
```

### 1.5 Config Types (`src/shared/config.rs`)

```rust
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Configuración global de Burpi
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BurpConfig {
    pub proxy: ProxyConfig,
    pub scanner: ScannerConfig,
    pub intruder: IntruderConfig,
    pub storage: StorageConfig,
    pub output: OutputConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub listen_addr: String,
    pub listen_port: u16,
    pub upstream_proxy: Option<String>,
    pub intercept_requests: bool,
    pub intercept_responses: bool,
    pub max_connections: usize,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerConfig {
    pub max_concurrent_requests: usize,
    pub timeout_ms: u64,
    pub user_agent: String,
    pub follow_redirects: bool,
    pub max_redirect_depth: u32,
    pub enabled_checks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntruderConfig {
    pub max_threads: usize,
    pub delay_between_requests_ms: u64,
    pub timeout_ms: u64,
    pub chunk_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub project_dir: PathBuf,
    pub max_history_size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputConfig {
    pub color: bool,
    pub verbosity: u8,
    pub format: OutputFormat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
                listen_addr: "127.0.0.1".to_string(),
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
                user_agent: "Burpi/0.1.0".to_string(),
                follow_redirects: true,
                max_redirect_depth: 5,
                enabled_checks: vec![
                    "xss".to_string(),
                    "sqli".to_string(),
                    "redirect".to_string(),
                    "headers".to_string(),
                    "info_disc".to_string(),
                ],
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
    pub fn load(path: Option<&str>) -> crate::shared::error::BurpResult<Self> {
        match path {
            Some(p) => {
                let content = std::fs::read_to_string(p)
                    .map_err(|e| crate::shared::error::BurpError::Config(e.to_string()))?;
                let config: BurpConfig = toml::from_str(&content)
                    .map_err(|e| crate::shared::error::BurpError::Config(e.to_string()))?;
                Ok(config)
            }
            None => Ok(Self::default()),
        }
    }

    pub fn save(&self, path: &str) -> crate::shared::error::BurpResult<()> {
        let content = toml::to_string_pretty(self)
            .map_err(|e| crate::shared::error::BurpError::Config(e.to_string()))?;
        std::fs::write(path, content)
            .map_err(|e| crate::shared::error::BurpError::Config(e.to_string()))?;
        Ok(())
    }
}
```

### 1.6 Scope Types (`src/shared/scope.rs`)

```rust
use serde::{Deserialize, Serialize};
use url::Url;

/// Representa el scope de testing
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ScopeEntryType {
    Domain,
    Ip,
    Path,
    Url,
    Regex,
}

impl Scope {
    pub fn new() -> Self {
        Self {
            in_scope: Vec::new(),
            out_of_scope: Vec::new(),
        }
    }

    pub fn add_target(&mut self, target: &str) {
        self.in_scope.push(ScopeEntry {
            pattern: target.to_string(),
            entry_type: ScopeEntryType::Domain,
        });
    }

    pub fn is_in_scope(&self, url: &Url) -> bool {
        let host = match url.host_str() {
            Some(h) => h,
            None => return false,
        };

        // Check out of scope first
        for entry in &self.out_of_scope {
            if self.matches_entry(host, url, entry) {
                return false;
            }
        }

        // Check in scope
        if self.in_scope.is_empty() {
            return true; // Empty scope = everything in scope
        }

        for entry in &self.in_scope {
            if self.matches_entry(host, url, entry) {
                return true;
            }
        }

        false
    }

    fn matches_entry(&self, host: &str, url: &Url, entry: &ScopeEntry) -> bool {
        match entry.entry_type {
            ScopeEntryType::Domain => {
                host == entry.pattern || host.ends_with(&format!(".{}", entry.pattern))
            }
            ScopeEntryType::Ip => host == entry.pattern,
            ScopeEntryType::Path => url.path().starts_with(&entry.pattern),
            ScopeEntryType::Url => url.as_str().starts_with(&entry.pattern),
            ScopeEntryType::Regex => {
                regex::Regex::new(&entry.pattern)
                    .map(|re| re.is_match(url.as_str()))
                    .unwrap_or(false)
            }
        }
    }
}

impl Default for Scope {
    fn default() -> Self {
        Self::new()
    }
}
```

### 1.7 TLS Module Stub (`src/shared/tls.rs`)

```rust
use rustls::ServerConfig;
use rcgen::{Certificate, CertificateParams, KeyPair};
use std::sync::Arc;
use std::collections::HashMap;
use parking_lot::RwLock;

/// Generador y cache de certificados TLS
pub struct TlsManager {
    ca_cert: Certificate,
    ca_key: KeyPair,
    cert_cache: RwLock<HashMap<String, Arc<ServerConfig>>>,
}

impl TlsManager {
    pub fn new() -> crate::shared::error::BurpResult<Self> {
        let mut params = CertificateParams::new(vec!["burpi-ca".to_string()])
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
        
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        
        let ca_key = KeyPair::generate()
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
        
        let ca_cert = params.self_signed(&ca_key)
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;

        Ok(Self {
            ca_cert,
            ca_key,
            cert_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Generar certificado para un hostname específico
    pub fn generate_cert_for_host(&self, hostname: &str) -> crate::shared::error::BurpResult<Arc<ServerConfig>> {
        // Check cache first
        {
            let cache = self.cert_cache.read();
            if let Some(config) = cache.get(hostname) {
                return Ok(Arc::clone(config));
            }
        }

        // Generate new cert
        let mut params = CertificateParams::new(vec![hostname.to_string()])
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
        
        let key = KeyPair::generate()
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
        
        let cert = params.signed_by(&key, &self.ca_cert, &self.ca_key)
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;

        // Build rustls ServerConfig
        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(self.ca_cert_der())
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;

        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                key.serialize_der().into(),
            )
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;

        let config = Arc::new(config);
        
        // Cache it
        {
            let mut cache = self.cert_cache.write();
            cache.insert(hostname.to_string(), Arc::clone(&config));
        }

        Ok(config)
    }

    /// Exportar CA certificate para que el usuario lo instale
    pub fn export_ca_cert(&self) -> crate::shared::error::BurpResult<Vec<u8>> {
        Ok(self.ca_cert.der().to_vec())
    }

    fn ca_cert_der(&self) -> rustls::pki_types::CertificateDer<'static> {
        rustls::pki_types::CertificateDer::from(self.ca_cert.der().clone())
    }
}
```

### 1.8 Storage Module Stub (`src/shared/storage.rs`)

```rust
use sled::Db;
use std::path::Path;
use crate::shared::http_types::HttpFlow;
use crate::shared::error::BurpResult;

/// Storage engine basado en Sled
pub struct ProjectStorage {
    db: Db,
    flows_tree: sled::Tree,
    findings_tree: sled::Tree,
    config_tree: sled::Tree,
}

impl ProjectStorage {
    pub fn open(path: &Path) -> BurpResult<Self> {
        let db = sled::open(path)
            .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;
        
        let flows_tree = db.open_tree("flows")
            .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;
        let findings_tree = db.open_tree("findings")
            .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;
        let config_tree = db.open_tree("config")
            .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;

        Ok(Self { db, flows_tree, findings_tree, config_tree })
    }

    pub fn save_flow(&self, flow: &HttpFlow) -> BurpResult<()> {
        let key = flow.id.to_string();
        let value = serde_json::to_vec(flow)
            .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;
        self.flows_tree.insert(key.as_bytes(), value)
            .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_flow(&self, id: &str) -> BurpResult<Option<HttpFlow>> {
        match self.flows_tree.get(id.as_bytes())
            .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))? {
            Some(data) => {
                let flow: HttpFlow = serde_json::from_slice(&data)
                    .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;
                Ok(Some(flow))
            }
            None => Ok(None),
        }
    }

    pub fn list_flows(&self, limit: usize) -> BurpResult<Vec<HttpFlow>> {
        let mut flows = Vec::new();
        for entry in self.flows_tree.iter().take(limit) {
            let (_, value) = entry.map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;
            let flow: HttpFlow = serde_json::from_slice(&value)
                .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;
            flows.push(flow);
        }
        Ok(flows)
    }

    pub fn flush(&self) -> BurpResult<()> {
        self.db.flush()
            .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;
        Ok(())
    }
}
```

### 1.9 Module Declarations

**`src/shared/mod.rs`**:
```rust
pub mod error;
pub mod http_types;
pub mod tls;
pub mod storage;
pub mod config;
pub mod scope;
pub mod report;

pub use error::{BurpError, BurpResult};
```

**`src/core/mod.rs`**:
```rust
pub mod proxy;
pub mod repeater;
pub mod intruder;
pub mod scanner;
pub mod decoder;
```

**`src/lib.rs`**:
```rust
pub mod cli;
pub mod commands;
pub mod core;
pub mod shared;
pub mod output;

// Re-exports públicos
pub use shared::error::{BurpError, BurpResult};
pub use shared::config::BurpConfig;
```

### 1.10 CLI Skeleton (`src/cli/mod.rs`)

```rust
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "burpi",
    about = "Open-source CLI web security testing toolkit",
    version,
    long_about = None
)]
pub struct Cli {
    /// Configuración personalizada
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,

    /// Modo verbose
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Modo silencioso
    #[arg(short, long, global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Iniciar proxy MITM para interceptar tráfico
    Proxy(crate::cli::proxy::ProxyArgs),

    /// Reenviar requests modificados (Repeater)
    Repeater(crate::cli::repeater::RepeaterArgs),

    /// Fuzzing automatizado con payloads (Intruder)
    Intruder(crate::cli::intruder::IntruderArgs),

    /// Escaneo automático de vulnerabilidades
    Scan(crate::cli::scan::ScanArgs),

    /// Encoding/Decoding de strings
    Decoder(crate::cli::decoder::DecoderArgs),

    /// Generar reportes de findings
    Report(crate::cli::report::ReportArgs),

    /// Gestionar configuración
    Config(crate::cli::config::ConfigArgs),
}
```

**`src/cli/proxy.rs`**:
```rust
use clap::Args;

#[derive(Args)]
pub struct ProxyArgs {
    /// Dirección de escucha
    #[arg(short, long, default_value = "127.0.0.1")]
    pub listen: String,

    /// Puerto de escucha
    #[arg(short = 'p', long, default_value = "8080")]
    pub port: u16,

    /// No interceptar, solo loguear
    #[arg(long)]
    pub no_intercept: bool,

    /// Guardar tráfico a archivo
    #[arg(short, long)]
    pub save: Option<String>,

    /// Formato de output
    #[arg(long, default_value = "text")]
    pub format: String,
}
```

**`src/cli/repeater.rs`**:
```rust
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct RepeaterArgs {
    /// Target URL
    #[arg(short, long)]
    pub target: String,

    /// Método HTTP
    #[arg(short, long, default_value = "GET")]
    pub method: String,

    /// Headers (formato: "Name: Value")
    #[arg(short = 'H', long, action = clap::ArgAction::Append)]
    pub header: Vec<String>,

    /// Body del request
    #[arg(short, long)]
    pub data: Option<String>,

    /// Archivo con request raw
    #[arg(long)]
    pub raw: Option<PathBuf>,

    /// Timeout en ms
    #[arg(long, default_value = "10000")]
    pub timeout: u64,
}
```

**`src/cli/intruder.rs`**:
```rust
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct IntruderArgs {
    /// Target URL (use § para marcar posiciones de payload)
    #[arg(short, long)]
    pub target: String,

    /// Método HTTP
    #[arg(short, long, default_value = "GET")]
    pub method: String,

    /// Headers
    #[arg(short = 'H', long, action = clap::ArgAction::Append)]
    pub header: Vec<String>,

    /// Body del request (usa § para marcar posiciones)
    #[arg(short, long)]
    pub data: Option<String>,

    /// Wordlist o payload file
    #[arg(short, long)]
    pub wordlist: Option<PathBuf>,

    /// Payloads inline separados por coma
    #[arg(long)]
    pub payloads: Option<String>,

    /// Modo de ataque
    #[arg(long, value_enum, default_value = "sniper")]
    pub mode: AttackMode,

    /// Número máximo de threads
    #[arg(long, default_value = "10")]
    pub threads: usize,

    /// Delay entre requests (ms)
    #[arg(long, default_value = "0")]
    pub delay: u64,

    /// Timeout por request (ms)
    #[arg(long, default_value = "10000")]
    pub timeout: u64,

    /// Output file (JSON)
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(clap::ValueEnum, Clone)]
pub enum AttackMode {
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}
```

**`src/cli/scan.rs`**:
```rust
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct ScanArgs {
    /// Target URL
    #[arg(short, long)]
    pub target: String,

    /// Checks a ejecutar (separados por coma)
    #[arg(long, default_value = "xss,sqli,redirect,headers,info_disc")]
    pub checks: String,

    /// Seguir redirects
    #[arg(long)]
    pub follow_redirects: bool,

    /// Archivo con cookies (formato: name=value)
    #[arg(long)]
    pub cookie: Option<String>,

    /// Archivo con request raw para autenticación
    #[arg(long)]
    pub auth_request: Option<PathBuf>,

    /// Número máximo de concurrencia
    #[arg(long, default_value = "10")]
    pub concurrency: usize,

    /// Timeout por request (ms)
    #[arg(long, default_value = "10000")]
    pub timeout: u64,

    /// Output file (JSON)
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// User-Agent personalizado
    #[arg(long)]
    pub user_agent: Option<String>,
}
```

**`src/cli/decoder.rs`**:
```rust
use clap::Args;

#[derive(Args)]
pub struct DecoderArgs {
    /// Modo de decoding
    #[arg(short, long)]
    pub mode: DecodeMode,

    /// Input a decodificar
    #[arg(short, long)]
    pub input: String,

    /// Encoding adicional (para double-encoding)
    #[arg(long)]
    pub decode: bool,
}

#[derive(clap::ValueEnum, Clone)]
pub enum DecodeMode {
    Url,
    Base64,
    Html,
    Hex,
    Utf8,
}
```

**`src/cli/report.rs`**:
```rust
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct ReportArgs {
    /// Archivo de input (findings JSON)
    #[arg(short, long)]
    pub input: PathBuf,

    /// Formato de output
    #[arg(short, long, value_enum, default_value = "text")]
    pub format: ReportFormat,

    /// Output file
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Filtrar por severidad
    #[arg(long)]
    pub severity: Option<String>,
}

#[derive(clap::ValueEnum, Clone)]
pub enum ReportFormat {
    Text,
    Json,
    Html,
    Markdown,
}
```

**`src/cli/config.rs`**:
```rust
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub action: ConfigAction,
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Mostrar configuración actual
    Show,
    /// Generar archivo de configuración por defecto
    Init {
        #[arg(short, long, default_value = "burpi.toml")]
        output: PathBuf,
    },
    /// Validar archivo de configuración
    Validate {
        #[arg(short, long)]
        file: PathBuf,
    },
}
```

### 1.11 Entry Point (`src/main.rs`)

```rust
use clap::Parser;
use tracing_subscriber::{fmt, EnvFilter};
use tracing::info;

use burpi_lib::cli::Cli;
use burpi_lib::commands;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Setup logging
    let log_level = match cli.verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };

    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(log_level))
        )
        .init();

    info!("Burpi v{}", env!("CARGO_PKG_VERSION"));

    // Execute command
    match cli.command {
        burpi_lib::cli::Commands::Proxy(args) => {
            commands::proxy::execute(args).await?;
        }
        burpi_lib::cli::Commands::Repeater(args) => {
            commands::repeater::execute(args).await?;
        }
        burpi_lib::cli::Commands::Intruder(args) => {
            commands::intruder::execute(args).await?;
        }
        burpi_lib::cli::Commands::Scan(args) => {
            commands::scan::execute(args).await?;
        }
        burpi_lib::cli::Commands::Decoder(args) => {
            commands::decoder::execute(args)?;
        }
        burpi_lib::cli::Commands::Report(args) => {
            commands::report::execute(args)?;
        }
        burpi_lib::cli::Commands::Config(args) => {
            commands::config::execute(args)?;
        }
    }

    Ok(())
}
```

### 1.12 Command Handler Stubs

Cada command handler es un stub que imprime "Not implemented" por ahora:

**`src/commands/mod.rs`**:
```rust
pub mod proxy;
pub mod repeater;
pub mod intruder;
pub mod scan;
pub mod decoder;
pub mod report;
pub mod config;
```

**`src/commands/proxy.rs`** (ejemplo del patrón):
```rust
use crate::cli::proxy::ProxyArgs;
use crate::shared::error::BurpResult;

pub async fn execute(args: ProxyArgs) -> BurpResult<()> {
    println!("[*] Burpi Proxy starting on {}:{}", args.listen, args.port);
    println!("[*] Install CA certificate from ~/.burpi/ca-cert.pem");
    println!("[*] Press Ctrl+C to stop");
    // Phase 2: Implementar proxy core
    Ok(())
}
```

---

## Verificación

Al finalizar la Fase 1, verificar que:

```bash
# Compila sin errores
cargo build

# Help funciona
cargo run -- --help
cargo run -- proxy --help
cargo run -- intruder --help

# Tests pasan
cargo test

# Clippy limpio
cargo clippy -- -D warnings

# Formato correcto
cargo fmt -- --check
```

---

## Archivos a Crear en esta Fase

| Archivo | Contenido |
|---------|-----------|
| `Cargo.toml` | Dependencias y metadata |
| `src/main.rs` | Entry point + CLI dispatch |
| `src/lib.rs` | Re-exports |
| `src/cli/mod.rs` | CLI definition (clap) |
| `src/cli/proxy.rs` | Proxy args |
| `src/cli/repeater.rs` | Repeater args |
| `src/cli/intruder.rs` | Intruder args |
| `src/cli/scan.rs` | Scan args |
| `src/cli/decoder.rs` | Decoder args |
| `src/cli/report.rs` | Report args |
| `src/cli/config.rs` | Config args |
| `src/commands/mod.rs` | Module declarations |
| `src/commands/proxy.rs` | Stub |
| `src/commands/repeater.rs` | Stub |
| `src/commands/intruder.rs` | Stub |
| `src/commands/scan.rs` | Stub |
| `src/commands/decoder.rs` | Stub |
| `src/commands/report.rs` | Stub |
| `src/commands/config.rs` | Stub |
| `src/shared/mod.rs` | Module declarations |
| `src/shared/error.rs` | Error types |
| `src/shared/http_types.rs` | HTTP types |
| `src/shared/config.rs` | Config types |
| `src/shared/scope.rs` | Scope types |
| `src/shared/tls.rs` | TLS manager stub |
| `src/shared/storage.rs` | Storage engine stub |
| `src/shared/report.rs` | Report types (empty) |
| `src/core/mod.rs` | Module declarations |
| `src/output/mod.rs` | Module declarations |
| `src/output/terminal.rs` | Empty |
| `src/output/json.rs` | Empty |
| `.gitignore` | Standard Rust gitignore |
| `config/default.toml` | Default config |

---

*Fase 1 creada: 2026-08-29*
