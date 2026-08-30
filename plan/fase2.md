# Fase 2: Proxy Core (MITM/TLS)

## Objetivo

Implementar el proxy MITM (Man-in-the-Middle) completo que intercepta tráfico HTTP y HTTPS, genera certificados dinámicamente por hostname, y almacena el historial de tráfico. Esta es la foundation de todas las demás herramientas.

---

## Arquitectura del Proxy

```
┌─────────────────────────────────────────────────────────────┐
│                        Proxy Core                             │
│                                                              │
│  ┌──────────────┐     ┌──────────────┐    ┌──────────────┐  │
│  │   TCP        │     │    TLS       │    │   HTTP       │  │
│  │   Listener   │────▶│   MITM       │───▶│   Handler    │  │
│  │              │     │              │    │              │  │
│  │ • bind()     │     │ • SNI parse  │    │ • parse req  │  │
│  │ • accept()   │     │ • cert gen   │    │ • forward    │  │
│  │ • spawn()    │     │ • decrypt    │    │ • intercept  │  │
│  └──────────────┘     └──────────────┘    └──────────────┘  │
│         │                    │                    │           │
│         ▼                    ▼                    ▼           │
│  ┌──────────────────────────────────────────────────────┐   │
│  │              Connector (Connection Pool)              │   │
│  │                                                       │   │
│  │  • Reutiliza conexiones upstream                       │   │
│  │  • Soporta HTTP/1.1 y HTTP/2                          │   │
│  │  • Rate limiting por target                            │   │
│  └──────────────────────────────────────────────────────┘   │
│                          │                                    │
│                          ▼                                    │
│  ┌──────────────────────────────────────────────────────┐   │
│  │              Storage (Flow History)                    │   │
│  │                                                       │   │
│  │  • Guarda cada request/response en sled                │   │
│  │  • Tags automáticos (status, content-type, etc.)       │   │
│  │  • Búsqueda por URL, method, status                    │   │
│  └──────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

---

## Flujo Detallado de una Conexión

```
1. Cliente (browser/curl) se conecta al proxy (127.0.0.1:8080)
2. TCP Listener acepta la conexión
3. Se lee el primer byte para determinar:
   a. Si es HTTP directo → HTTP passthrough
   b. Si es CONNECT tunnel → HTTPS MITM
4. Para HTTPS:
   a. Responder 200 Connection Established al cliente
   b. Iniciar handshake TLS con el cliente
   c. Extraer SNI (Server Name Indication) del ClientHello
   d. Generar certificado para ese hostname
   e. Completar handshake TLS con el cliente
5. Parsear el HTTP request del tunnel descifrado
6. Decidir: forward, intercept, o drop
7. Conectar al servidor real (con TLS si el original era HTTPS)
8. Forward del request al servidor
9. Recibir response del servidor
10. Decidir: forward, intercept, o drop
11. Enviar response al cliente
12. Guardar el flow (request + response) en storage
13. Log del evento
```

---

## Plan de Implementación

### 2.1 TLS Listener (`src/core/proxy/listener.rs`)

```rust
use tokio::net::TcpListener;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{info, warn, error, debug};
use std::sync::Arc;
use crate::shared::error::BurpResult;
use crate::shared::config::ProxyConfig;
use super::handler::ConnectionHandler;
use super::mitm::MitmEngine;

pub struct ProxyListener {
    config: ProxyConfig,
    mitm: Arc<MitmEngine>,
    handler: Arc<ConnectionHandler>,
}

impl ProxyListener {
    pub fn new(
        config: ProxyConfig,
        mitm: Arc<MitmEngine>,
        handler: Arc<ConnectionHandler>,
    ) -> Self {
        Self { config, mitm, handler }
    }

    pub async fn start(&self) -> BurpResult<()> {
        let addr = format!("{}:{}", self.config.listen_addr, self.config.listen_port);
        let listener = TcpListener::bind(&addr).await?;
        
        info!("Burpi Proxy listening on {}", addr);
        info!("Install CA certificate from ~/.burpi/ca-cert.pem");

        loop {
            match listener.accept().await {
                Ok((stream, peer_addr)) => {
                    debug!("New connection from {}", peer_addr);
                    
                    let mitm = Arc::clone(&self.mitm);
                    let handler = Arc::clone(&self.handler);
                    let config = self.config.clone();
                    
                    tokio::spawn(async move {
                        if let Err(e) = Self::handle_connection(stream, peer_addr, mitm, handler, config).await {
                            warn!("Connection error from {}: {}", peer_addr, e);
                        }
                    });
                }
                Err(e) => {
                    error!("Accept error: {}", e);
                    // Brief pause before retrying
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }

    async fn handle_connection(
        mut stream: tokio::net::TcpStream,
        peer_addr: std::net::SocketAddr,
        mitm: Arc<MitmEngine>,
        handler: Arc<ConnectionHandler>,
        config: ProxyConfig,
    ) -> BurpResult<()> {
        // Peek at first bytes to determine protocol
        let mut peek_buf = [0u8; 1];
        stream.peek(&mut peek_buf).await?;
        
        if peek_buf[0] == b'C' {
            // Likely CONNECT method (HTTPS)
            Self::handle_connect(stream, mitm, handler, config).await
        } else {
            // Plain HTTP
            Self::handle_http(stream, handler, config).await
        }
    }

    async fn handle_connect(
        mut client_stream: tokio::net::TcpStream,
        mitm: Arc<MitmEngine>,
        handler: Arc<ConnectionHandler>,
        config: ProxyConfig,
    ) -> BurpResult<()> {
        // Read CONNECT request
        let mut buf = vec![0u8; 4096];
        let n = client_stream.read(&mut buf).await?;
        let request = String::from_utf8_lossy(&buf[..n]);
        
        // Parse "CONNECT host:port HTTP/1.1"
        let first_line = request.lines().next().unwrap_or("");
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() < 2 {
            return Err(crate::shared::error::BurpError::HttpParse(
                "Invalid CONNECT request".into()
            ));
        }
        
        let target_host = parts[1];
        let hostname = target_host.split(':').next().unwrap_or(target_host);

        debug!("CONNECT to {}", target_host);

        // Send 200 Connection Established
        client_stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;

        // Perform MITM TLS interception
        let (decrypted_client, tls_info) = mitm.intercept_tls(client_stream, hostname).await?;
        
        // Handle the decrypted HTTP traffic
        handler.handle_https_traffic(decrypted_client, tls_info, config).await?;

        Ok(())
    }

    async fn handle_http(
        mut client_stream: tokio::net::TcpStream,
        handler: Arc<ConnectionHandler>,
        config: ProxyConfig,
    ) -> BurpResult<()> {
        // Read full HTTP request
        let mut buf = vec![0u8; 65535];
        let n = client_stream.read(&mut buf).await?;
        
        // Handle the HTTP request
        handler.handle_http_request(&buf[..n], &mut client_stream, config).await?;

        Ok(())
    }
}
```

### 2.2 MITM Engine (`src/core/proxy/mitm.rs`)

```rust
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, client::TlsStream};
use rustls::ServerConfig;
use rcgen::{Certificate, CertificateParams, KeyPair};
use std::sync::Arc;
use parking_lot::RwLock;
use std::collections::HashMap;
use tracing::{debug, warn};
use crate::shared::error::BurpResult;
use crate::shared::tls::TlsInfo;

pub struct MitmEngine {
    ca_cert: Certificate,
    ca_key: KeyPair,
    cert_cache: RwLock<HashMap<String, Arc<ServerConfig>>>,
}

impl MitmEngine {
    pub fn new() -> BurpResult<Self> {
        // Generate CA certificate
        let mut params = CertificateParams::new(vec!["Burpi CA".to_string()])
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

    /// Intercept TLS handshake and return decrypted stream
    pub async fn intercept_tls(
        &self,
        client_stream: TcpStream,
        hostname: &str,
    ) -> BurpResult<(TlsStream<TcpStream>, TlsInfo)> {
        // Get or generate server config for this hostname
        let server_config = self.get_or_generate_cert(hostname)?;
        
        // Create TLS acceptor
        let acceptor = TlsAcceptor::from(server_config);
        
        // Perform TLS handshake with client
        let tls_stream = acceptor.accept(client_stream).await
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
        
        // Extract TLS info
        let tls_info = TlsInfo {
            server_name: Some(hostname.to_string()),
            protocol_version: format!("{:?}", tls_stream.get_ref().1.protocol_version()),
            cipher_suite: format!("{:?}", tls_stream.get_ref().1.negotiated_cipher_suite()),
            alpn_protocol: tls_stream.get_ref().1.alpn_protocol().map(|p| String::from_utf8_lossy(p).to_string()),
        };

        debug!("TLS intercepted for {}: {:?}", hostname, tls_info);

        Ok((tls_stream, tls_info))
    }

    fn get_or_generate_cert(&self, hostname: &str) -> BurpResult<Arc<ServerConfig>> {
        // Check cache
        {
            let cache = self.cert_cache.read();
            if let Some(config) = cache.get(hostname) {
                return Ok(Arc::clone(config));
            }
        }

        // Generate new certificate
        debug!("Generating certificate for {}", hostname);
        
        let mut params = CertificateParams::new(vec![hostname.to_string()])
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
        
        let key = KeyPair::generate()
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
        
        let cert = params.signed_by(&key, &self.ca_cert, &self.ca_key)
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;

        // Build root cert store
        let mut root_store = rustls::RootCertStore::empty();
        let ca_der = rustls::pki_types::CertificateDer::from(self.ca_cert.der().clone());
        root_store.add(ca_der)
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;

        // Build server config
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert.der().clone())],
                rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der())
                    .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?,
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

    /// Export CA certificate for user installation
    pub fn export_ca_cert_pem(&self) -> BurpResult<String> {
        let pem = self.ca_cert.pem();
        Ok(pem)
    }

    /// Save CA certificate to file
    pub fn save_ca_cert(&self, path: &std::path::Path) -> BurpResult<()> {
        let pem = self.export_ca_cert_pem()?;
        std::fs::write(path, pem)?;
        Ok(())
    }
}
```

### 2.3 HTTP Handler (`src/core/proxy/handler.rs`)

```rust
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::client::TlsStream;
use std::sync::Arc;
use tracing::{debug, info, warn};
use crate::shared::error::BurpResult;
use crate::shared::config::ProxyConfig;
use crate::shared::http_types::{HttpFlow, HttpRequest, HttpResponse, RequestSource, parse_request};
use crate::shared::storage::ProjectStorage;
use crate::shared::scope::Scope;
use super::connector::UpstreamConnector;
use super::filters::{RequestFilter, ResponseFilter};

pub struct ConnectionHandler {
    storage: Arc<ProjectStorage>,
    scope: Scope,
    connector: UpstreamConnector,
    request_filters: Vec<Box<dyn RequestFilter>>,
    response_filters: Vec<Box<dyn ResponseFilter>>,
}

impl ConnectionHandler {
    pub fn new(
        storage: Arc<ProjectStorage>,
        scope: Scope,
        connector: UpstreamConnector,
    ) -> Self {
        Self {
            storage,
            scope,
            connector,
            request_filters: Vec::new(),
            response_filters: Vec::new(),
        }
    }

    pub async fn handle_https_traffic(
        &self,
        mut client_stream: TlsStream<TcpStream>,
        tls_info: TlsInfo,
        config: ProxyConfig,
    ) -> BurpResult<()> {
        loop {
            // Read HTTP request from decrypted stream
            let mut buf = vec![0u8; 65535];
            let n = match client_stream.read(&mut buf).await {
                Ok(0) => break, // Connection closed
                Ok(n) => n,
                Err(e) => {
                    warn!("Read error from client: {}", e);
                    break;
                }
            };

            // Parse request
            let mut request = parse_request(&buf[..n], RequestSource::Proxy)?;
            
            // Set full URL from request line
            if request.url.host_str().is_none() {
                if let Some(host) = request.headers.get("host") {
                    let scheme = if tls_info.server_name.is_some() { "https" } else { "http" };
                    request.url = url::Url::parse(&format!("{}://{}{}", scheme, host, request.url.path()))
                        .map_err(|e| crate::shared::error::BurpError::HttpParse(e.to_string()))?;
                }
            }

            // Check scope
            if !self.scope.is_in_scope(&request.url) {
                debug!("Out of scope: {}", request.url);
                continue;
            }

            // Apply request filters
            for filter in &self.request_filters {
                match filter.apply(&mut request) {
                    FilterAction::Continue => {}
                    FilterAction::Drop => return Ok(()),
                    FilterAction::Modify(modified) => {
                        request = modified;
                    }
                }
            }

            // Forward to upstream
            let response = self.connector.send_request(&request).await?;

            // Apply response filters
            let mut response = response;
            for filter in &self.response_filters {
                match filter.apply(&mut response) {
                    FilterAction::Continue => {}
                    FilterAction::Drop => return Ok(()),
                    FilterAction::Modify(modified) => {
                        response = modified;
                    }
                }
            }

            // Log the flow
            let flow = HttpFlow {
                id: request.id,
                request: request.clone(),
                response: Some(response.clone()),
                elapsed_ms: None,
                tags: Vec::new(),
                notes: None,
            };

            self.storage.save_flow(&flow)?;
            
            info!(
                "{} {} {} {}",
                request.method,
                request.url,
                response.status_code,
                response.content_length.unwrap_or(0)
            );

            // Forward response to client
            let response_bytes = self.format_response(&response)?;
            client_stream.write_all(&response_bytes).await?;
        }

        Ok(())
    }

    pub async fn handle_http_request(
        &self,
        raw_request: &[u8],
        client_stream: &mut TcpStream,
        config: ProxyConfig,
    ) -> BurpResult<()> {
        let mut request = parse_request(raw_request, RequestSource::Proxy)?;

        // Check scope
        if !self.scope.is_in_scope(&request.url) {
            debug!("Out of scope: {}", request.url);
            return Ok(());
        }

        // Apply request filters
        for filter in &self.request_filters {
            match filter.apply(&mut request) {
                FilterAction::Continue => {}
                FilterAction::Drop => return Ok(()),
                FilterAction::Modify(modified) => {
                    request = modified;
                }
            }
        }

        // Forward to upstream
        let response = self.connector.send_request(&request).await?;

        // Apply response filters
        let mut response = response;
        for filter in &self.response_filters {
            match filter.apply(&mut response) {
                FilterAction::Continue => {}
                FilterAction::Drop => return Ok(()),
                FilterAction::Modify(modified) => {
                    response = modified;
                }
            }
        }

        // Log the flow
        let flow = HttpFlow {
            id: request.id,
            request: request.clone(),
            response: Some(response.clone()),
            elapsed_ms: None,
            tags: Vec::new(),
            notes: None,
        };

        self.storage.save_flow(&flow)?;

        info!(
            "{} {} {} {}",
            request.method,
            request.url,
            response.status_code,
            response.content_length.unwrap_or(0)
        );

        // Forward response to client
        let response_bytes = self.format_response(&response)?;
        client_stream.write_all(&response_bytes).await?;

        Ok(())
    }

    fn format_response(&self, response: &HttpResponse) -> BurpResult<Vec<u8>> {
        let mut raw = format!("HTTP/1.1 {}\r\n", response.status_code).into_bytes();
        
        for (name, value) in &response.headers {
            raw.extend_from_slice(format!("{}: {}\r\n", name, value).as_bytes());
        }
        raw.extend_from_slice(b"\r\n");
        
        if let Some(body) = &response.body {
            raw.extend_from_slice(body);
        }

        Ok(raw)
    }

    pub fn add_request_filter(&mut self, filter: Box<dyn RequestFilter>) {
        self.request_filters.push(filter);
    }

    pub fn add_response_filter(&mut self, filter: Box<dyn ResponseFilter>) {
        self.response_filters.push(filter);
    }
}

pub enum FilterAction {
    Continue,
    Drop,
    Modify(HttpRequest), // or HttpResponse depending on context
}
```

### 2.4 Upstream Connector (`src/core/proxy/connector.rs`)

```rust
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio_rustls::{TlsConnector, client::TlsStream};
use rustls::{ClientConfig, RootCertStore};
use webpki_roots::TLS_SERVER_ROOTS;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use hyper_util::client::legacy::Client;
use tracing::{debug, warn};
use crate::shared::error::BurpResult;
use crate::shared::http_types::{HttpRequest, HttpMethod, HttpResponse};
use crate::shared::config::ProxyConfig;

pub struct UpstreamConnector {
    http_client: Client<TokioIo<TcpStream>, Full<bytes::Bytes>>,
    tls_connector: TlsConnector,
    config: ProxyConfig,
}

impl UpstreamConnector {
    pub fn new(config: ProxyConfig) -> BurpResult<Self> {
        // Build TLS connector with system roots
        let mut root_store = RootCertStore::empty();
        root_store.extend(TLS_SERVER_ROOTS.iter().cloned());
        
        let client_config = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        
        let tls_connector = TlsConnector::from(Arc::new(client_config));

        // Build HTTP client
        let http_client = Client::builder(TokioExecutor::new())
            .build_http();

        Ok(Self {
            http_client,
            tls_connector,
            config,
        })
    }

    pub async fn send_request(&self, request: &HttpRequest) -> BurpResult<HttpResponse> {
        let url = &request.url;
        let is_https = url.scheme() == "https";
        let host = url.host_str().unwrap_or("localhost");
        let port = url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
        
        let addr = format!("{}:{}", host, port);
        
        debug!("Connecting to upstream: {}", addr);

        if is_https {
            self.send_https_request(&addr, host, request).await
        } else {
            self.send_http_request(&addr, request).await
        }
    }

    async fn send_http_request(
        &self,
        addr: &str,
        request: &HttpRequest,
    ) -> BurpResult<HttpResponse> {
        let stream = TcpStream::connect(addr).await?;
        let io = TokioIo::new(stream);

        let mut hyper_request = hyper::Request::builder()
            .method(request.method.to_string())
            .uri(request.url.as_str())
            .version(hyper::Version::HTTP_11);

        for (name, value) in &request.headers {
            hyper_request = hyper_request.header(name.as_str(), value.as_str());
        }

        let body = request.body.clone().unwrap_or_default();
        let hyper_request = hyper_request.body(Full::new(body))
            .map_err(|e| crate::shared::error::BurpError::HttpParse(e.to_string()))?;

        let response = self.http_client.request(io, hyper_request).await
            .map_err(|e| crate::shared::error::BurpError::Connection(e.to_string()))?;

        self.convert_response(response).await
    }

    async fn send_https_request(
        &self,
        addr: &str,
        hostname: &str,
        request: &HttpRequest,
    ) -> BurpResult<HttpResponse> {
        let stream = TcpStream::connect(addr).await?;
        
        let domain = rustls::pki_types::ServerName::try_from(hostname.to_string())
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
        
        let tls_stream = self.tls_connector.connect(domain, stream).await
            .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
        
        let io = TokioIo::new(tls_stream);

        let mut hyper_request = hyper::Request::builder()
            .method(request.method.to_string())
            .uri(request.url.as_str())
            .version(hyper::Version::HTTP_11);

        for (name, value) in &request.headers {
            hyper_request = hyper_request.header(name.as_str(), value.as_str());
        }

        let body = request.body.clone().unwrap_or_default();
        let hyper_request = hyper_request.body(Full::new(body))
            .map_err(|e| crate::shared::error::BurpError::HttpParse(e.to_string()))?;

        let response = self.http_client.request(io, hyper_request).await
            .map_err(|e| crate::shared::error::BurpError::Connection(e.to_string()))?;

        self.convert_response(response).await
    }

    async fn convert_response(
        &self,
        response: hyper::Response<http_body_util::Full<bytes::Bytes>>,
    ) -> BurpResult<HttpResponse> {
        let status_code = response.status().as_u16();
        
        let mut headers = HashMap::new();
        for (name, value) in response.headers() {
            if let Ok(v) = value.to_str() {
                headers.insert(name.to_string(), v.to_string());
            }
        }

        let (parts, body) = response.into_parts();
        let body_bytes = body.collect().await
            .map_err(|e| crate::shared::error::BurpError::HttpParse(e.to_string()))?
            .to_bytes();

        let content_length = headers.get("content-length")
            .and_then(|v| v.parse::<u64>().ok());
        let content_type = headers.get("content-type").cloned();

        Ok(HttpResponse {
            status_code,
            headers,
            body: if body_bytes.is_empty() { None } else { Some(body_bytes) },
            timestamp: chrono::Utc::now(),
            content_length,
            content_type,
        })
    }
}

struct TokioExecutor;

impl hyper_util::rt::Executor<TokioIo<TcpStream>> for TokioExecutor {
    fn spawn<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        tokio::spawn(future);
    }
}
```

### 2.5 Request/Response Filters (`src/core/proxy/filters.rs`)

```rust
use crate::shared::http_types::{HttpRequest, HttpResponse};

pub trait RequestFilter: Send + Sync {
    fn apply(&self, request: &mut HttpRequest) -> FilterAction;
}

pub trait ResponseFilter: Send + Sync {
    fn apply(&self, response: &mut HttpResponse) -> FilterAction;
}

pub enum FilterAction {
    Continue,
    Drop,
}

// Example: User-Agent override filter
pub struct UserAgentFilter {
    pub user_agent: String,
}

impl RequestFilter for UserAgentFilter {
    fn apply(&self, request: &mut HttpRequest) -> FilterAction {
        request.headers.insert(
            "User-Agent".to_string(),
            self.user_agent.clone(),
        );
        FilterAction::Continue
    }
}

// Example: Header injection filter
pub struct HeaderInjectFilter {
    pub headers: Vec<(String, String)>,
}

impl RequestFilter for HeaderInjectFilter {
    fn apply(&self, request: &mut HttpRequest) -> FilterAction {
        for (name, value) in &self.headers {
            request.headers.insert(name.clone(), value.clone());
        }
        FilterAction::Continue
    }
}

// Example: Drop response bodies filter
pub struct DropBodyFilter;

impl ResponseFilter for DropBodyFilter {
    fn apply(&self, response: &mut HttpResponse) -> FilterAction {
        response.body = None;
        response.headers.remove("content-length");
        FilterAction::Continue
    }
}
```

### 2.6 CA Certificate Auto-Installation Script

El proxy debe generar un script que el usuario pueda ejecutar para instalar el CA cert:

```rust
// src/core/proxy/cert_installer.rs
use std::path::Path;
use crate::shared::error::BurpResult;

pub fn generate_install_script(ca_cert_path: &Path) -> BurpResult<String> {
    let script = format!(r#"#!/bin/bash
# Burpi CA Certificate Installer
# Ejecutar como root: sudo bash install-cert.sh

CERT_PATH="{}"
CERT_NAME="burpi-ca"

# Linux (Debian/Ubuntu)
if command -v update-ca-certificates &> /dev/null; then
    cp "$CERT_PATH" /usr/local/share/ca-certificates/${{CERT_NAME}}.crt
    update-ca-certificates
    echo "[+] CA certificate installed for system-wide trust"
fi

# Firefox
if command -v certutil &> /dev/null; then
    certutil -d sql:$HOME/.mozilla/firefox/*.default -A -t "C,," -n "Burpi CA" -i "$CERT_PATH"
    echo "[+] CA certificate installed for Firefox"
fi

echo "[*] Restart your browser for changes to take effect"
echo "[*] For curl: export CURL_CA_BUNDLE=$CERT_PATH"
"#, ca_cert_path.display());
    
    Ok(script)
}

pub fn generate_powershell_script(ca_cert_path: &Path) -> BurpResult<String> {
    let script = format!(r#"# Burpi CA Certificate Installer for Windows
$certPath = "{}"
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certPath)
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root", "LocalMachine")
$store.Open("ReadWrite")
$store.Add($cert)
$store.Close()
Write-Host "[+] CA certificate installed to Trusted Root Certification Authorities"
"#, ca_cert_path.display().to_string().replace('\\', "\\\\"));
    
    Ok(script)
}
```

### 2.7 Command Handler (`src/commands/proxy.rs`)

```rust
use crate::cli::proxy::ProxyArgs;
use crate::shared::error::BurpResult;
use crate::shared::config::{BurpConfig, ProxyConfig};
use crate::shared::storage::ProjectStorage;
use crate::shared::scope::Scope;
use crate::core::proxy::listener::ProxyListener;
use crate::core::proxy::mitm::MitmEngine;
use crate::core::proxy::handler::ConnectionHandler;
use crate::core::proxy::connector::UpstreamConnector;
use std::sync::Arc;
use std::path::Path;
use tracing::info;

pub async fn execute(args: ProxyArgs) -> BurpResult<()> {
    // Load config
    let mut config = BurpConfig::default()?;
    config.proxy.listen_addr = args.listen.clone();
    config.proxy.listen_port = args.port;
    config.proxy.intercept_requests = !args.no_intercept;

    // Create storage
    let storage_path = config.storage.project_dir.join("proxy");
    std::fs::create_dir_all(&storage_path)?;
    let storage = Arc::new(ProjectStorage::open(&storage_path)?);

    // Create scope (everything in scope for now)
    let scope = Scope::new();

    // Initialize MITM engine
    info!("Generating CA certificate...");
    let mitm = Arc::new(MitmEngine::new()?);

    // Save CA cert
    let ca_dir = dirs::home_dir()
        .unwrap_or_else(|| Path::new(".").to_path_buf())
        .join(".burpi");
    std::fs::create_dir_all(&ca_dir)?;
    let ca_path = ca_dir.join("ca-cert.pem");
    mitm.save_ca_cert(&ca_path)?;
    info!("CA certificate saved to: {}", ca_path.display());

    // Generate install scripts
    let install_script = super::super::core::proxy::cert_installer::generate_install_script(&ca_path)?;
    let install_path = ca_dir.join("install-cert.sh");
    std::fs::write(&install_path, install_script)?;
    info!("Install script saved to: {}", install_path.display());

    // Create connector
    let connector = UpstreamConnector::new(config.proxy.clone())?;

    // Create handler
    let handler = Arc::new(ConnectionHandler::new(storage, scope, connector));

    // Create and start listener
    let listener = ProxyListener::new(config.proxy.clone(), mitm, handler);
    
    // Handle graceful shutdown
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    
    ctrlc::set_handler(move || {
        let _ = shutdown_tx.send(true);
    })?;

    tokio::select! {
        result = listener.start() => {
            if let Err(e) = result {
                eprintln!("Proxy error: {}", e);
            }
        }
        _ = shutdown_rx.changed() => {
            info!("Shutting down proxy...");
        }
    }

    Ok(())
}
```

---

## Configuración del Browser

El usuario debe configurar su browser para usar el proxy:

### Chrome/Firefox
1. Settings → Network → Proxy
2. Manual proxy: `127.0.0.1:8080`
3. No proxy para: `localhost,127.0.0.1`

### curl
```bash
curl -x http://127.0.0.1:8080 https://example.com
```

### System-wide (Linux)
```bash
export http_proxy=http://127.0.0.1:8080
export https_proxy=http://127.0.0.1:8080
```

---

## Verificación de la Fase 2

```bash
# 1. Compilar
cargo build --release

# 2. Iniciar proxy
./target/release/burpi proxy --listen 127.0.0.1 --port 8080

# 3. Verificar CA cert generado
ls -la ~/.burpi/ca-cert.pem

# 4. Instalar CA cert (Linux)
sudo bash ~/.burpi/install-cert.sh

# 5. Test con curl
curl -x http://127.0.0.1:8080 http://httpbin.org/get

# 6. Test HTTPS
curl -x http://127.0.0.1:8080 https://httpbin.org/get

# 7. Verificar que el tráfico se muestra en el proxy
# Debería ver: GET http://httpbin.org/get 200

# 8. Abrir browser y verificar que puede navegar
# Configurar proxy en browser → visit any https site
```

---

## Archivos a Crear en esta Fase

| Archivo | Contenido |
|---------|-----------|
| `src/core/proxy/mod.rs` | Module declarations + re-exports |
| `src/core/proxy/listener.rs` | TCP listener + accept loop |
| `src/core/proxy/mitm.rs` | TLS interception engine |
| `src/core/proxy/handler.rs` | HTTP request/response handler |
| `src/core/proxy/connector.rs` | Upstream connection pooling |
| `src/core/proxy/filters.rs` | Request/Response filter traits |
| `src/core/proxy/cert_installer.rs` | CA cert installation scripts |
| `src/commands/proxy.rs` | Full command handler |

---

## Notas de Implementación

### Certificados TLS
- Generar CA una vez por sesión
- Cache de certificados por hostname (HashMap)
- Usar `rcgen` para generación rápida de certs
- CA exportable para instalación en browser

### Performance
- Connection pooling para reutilizar conexiones upstream
- Async I/O en todo el pipeline
- Cap de conexiones concurrentes (default: 256)
- Timeout configurable por conexión

### Seguridad del Tool
- Nunca loguear credenciales (Basic Auth, tokens)
- Respetar scope (no requests fuera del scope)
- CA privada generada en memoria, nunca persistida sin password

---

*Fase 2 creada: 2026-08-29*
