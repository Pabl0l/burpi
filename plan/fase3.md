# Fase 3: Repeater + Intruder

## Objetivo

Implementar el Repeater (reenvío manual de requests modificados) y el Intruder (fuzzing automatizado con 4 modos de ataque). Ambos tools reutilizan el HTTP client del proxy y comparten el modelo de datos de requests.

---

## Arquitectura

```
┌─────────────────────────────────────────────────────────────┐
│                    Repeater                                  │
│                                                              │
│  User Input → HTTP Builder → Sender → Response Display       │
│                                                              │
│  • Construir request desde CLI flags                         │
│  • O parsear raw HTTP request                                │
│  • Enviar al target                                          │
│  • Mostrar response completa (headers + body)                │
│  • Guardar en historial                                      │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│                    Intruder                                   │
│                                                              │
│  User Input → Template Parse → Payload Gen → Attack Runner   │
│                                                              │
│  • Parsear request con marcadores §                           │
│  • Generar payloads (wordlist, custom, ranges)               │
│  • Ejecutar requests en paralelo (con rate limit)            │
│  • Analizar respuestas (diff, status, length, regex)         │
│  • Exportar resultados a JSON                                │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐   │
│  │ Attack Modes                                          │   │
│  │                                                       │   │
│  │ Sniper      → Un payload set, una posición §          │   │
│  │ Battering Ram → Un payload set, todas las posiciones  │   │
│  │ Pitchfork   → Múltiples payload sets, paralelos       │   │
│  │ Cluster Bomb → Múltiples payload sets, combinatorio   │   │
│  └──────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

---

## Plan de Implementación

### 3.1 Request Builder (`src/core/repeater/builder.rs`)

```rust
use crate::shared::http_types::{HttpRequest, HttpMethod, RequestSource};
use crate::shared::error::BurpResult;
use url::Url;
use std::collections::HashMap;
use bytes::Bytes;
use uuid::Uuid;
use chrono::Utc;

/// Builder para construir HTTP requests desde CLI args
pub struct RequestBuilder {
    method: HttpMethod,
    url: Option<Url>,
    headers: HashMap<String, String>,
    body: Option<Bytes>,
}

impl RequestBuilder {
    pub fn new() -> Self {
        Self {
            method: HttpMethod::Get,
            url: None,
            headers: HashMap::new(),
            body: None,
        }
    }

    pub fn method(mut self, method: &str) -> Self {
        self.method = HttpMethod::from_str(method).unwrap_or(HttpMethod::Get);
        self
    }

    pub fn url(mut self, url: &str) -> BurpResult<Self> {
        self.url = Some(Url::parse(url)
            .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?);
        Ok(self)
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.insert(name.to_string(), value.to_string());
        self
    }

    pub fn headers(mut self, headers: Vec<(String, String)>) -> Self {
        for (name, value) in headers {
            self.headers.insert(name, value);
        }
        self
    }

    pub fn body(mut self, body: &str) -> Self {
        self.body = Some(Bytes::from(body.to_string()));
        self
    }

    pub fn body_bytes(mut self, body: Vec<u8>) -> Self {
        self.body = Some(Bytes::from(body));
        self
    }

    pub fn build(self) -> BurpResult<HttpRequest> {
        let url = self.url
            .ok_or_else(|| crate::shared::error::BurpError::InvalidInput("URL is required".into()))?;

        // Auto-set Content-Length if body is present
        let mut headers = self.headers;
        if let Some(ref body) = self.body {
            if !headers.contains_key("content-length") {
                headers.insert("content-length".to_string(), body.len().to_string());
            }
            if !headers.contains_key("content-type") && self.method == HttpMethod::Post {
                headers.insert("content-type".to_string(), "application/x-www-form-urlencoded".to_string());
            }
        }

        Ok(HttpRequest {
            id: Uuid::new_v4(),
            method: self.method,
            url,
            headers,
            body: self.body,
            timestamp: Utc::now(),
            source: RequestSource::Repeater,
        })
    }
}

/// Parse raw HTTP request string into HttpRequest
pub fn parse_raw_request(raw: &str) -> BurpResult<HttpRequest> {
    let raw_bytes = raw.as_bytes();
    crate::shared::http_types::parse_request(raw_bytes, RequestSource::Repeater)
}

/// Parse headers from CLI format "Name: Value"
pub fn parse_cli_headers(header_args: &[String]) -> Vec<(String, String)> {
    header_args.iter()
        .filter_map(|h| {
            let mut parts = h.splitn(2, ':');
            let name = parts.next()?.trim().to_string();
            let value = parts.next()?.trim().to_string();
            Some((name, value))
        })
        .collect()
}
```

### 3.2 Request Sender (`src/core/repeater/sender.rs`)

```rust
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsConnector, client::TlsStream};
use rustls::{ClientConfig, RootCertStore};
use webpki_roots::TLS_SERVER_ROOTS;
use tracing::{debug, warn};
use crate::shared::error::BurpResult;
use crate::shared::http_types::{HttpRequest, HttpResponse, HttpMethod};
use crate::shared::tls::TlsManager;

pub struct RequestSender {
    tls_manager: Arc<TlsManager>,
    timeout: Duration,
}

impl RequestSender {
    pub fn new(tls_manager: Arc<TlsManager>, timeout_ms: u64) -> Self {
        Self {
            tls_manager,
            timeout: Duration::from_millis(timeout_ms),
        }
    }

    pub async fn send(&self, request: &HttpRequest) -> BurpResult<(HttpResponse, Duration)> {
        let start = Instant::now();
        
        let result = tokio::time::timeout(
            self.timeout,
            self.send_inner(request),
        ).await;
        
        let elapsed = start.elapsed();
        
        match result {
            Ok(Ok(response)) => Ok((response, elapsed)),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(crate::shared::error::BurpError::Timeout(self.timeout.as_millis() as u64)),
        }
    }

    async fn send_inner(&self, request: &HttpRequest) -> BurpResult<HttpResponse> {
        let url = &request.url;
        let is_https = url.scheme() == "https";
        let host = url.host_str().unwrap_or("localhost");
        let port = url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
        let addr = format!("{}:{}", host, port);

        debug!("Sending {} {} to {}", request.method, url, addr);

        let stream = TcpStream::connect(&addr).await?;

        if is_https {
            let server_config = self.tls_manager.get_or_generate_config(host)?;
            let connector = TlsConnector::from(server_config);
            let domain = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
            let tls_stream = connector.connect(domain, stream).await?;
            self.send_on_stream(tls_stream, request).await
        } else {
            self.send_on_stream(stream, request).await
        }
    }

    async fn send_on_stream<S>(
        &self,
        mut stream: S,
        request: &HttpRequest,
    ) -> BurpResult<HttpResponse>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        // Build raw HTTP request
        let mut raw_request = format!(
            "{} {} HTTP/1.1\r\n",
            request.method,
            request.url.path()
        ).into_bytes();

        // Add Host header if missing
        let mut headers = request.headers.clone();
        if !headers.contains_key("host") {
            if let Some(host) = request.url.host_str() {
                headers.insert("host".to_string(), host.to_string());
            }
        }

        // Add Connection: close for simplicity
        headers.insert("connection".to_string(), "close".to_string());

        for (name, value) in &headers {
            raw_request.extend_from_slice(format!("{}: {}\r\n", name, value).as_bytes());
        }
        raw_request.extend_from_slice(b"\r\n");

        if let Some(body) = &request.body {
            raw_request.extend_from_slice(body);
        }

        // Send request
        stream.write_all(&raw_request).await?;

        // Read response
        let mut response_buf = vec![0u8; 65535];
        let n = stream.read(&mut response_buf).await?;

        if n == 0 {
            return Err(crate::shared::error::BurpError::Connection("Empty response".into()));
        }

        // Parse response
        self.parse_response(&response_buf[..n])
    }

    fn parse_response(&self, raw: &[u8]) -> BurpResult<HttpResponse> {
        let raw_str = std::str::from_utf8(raw)
            .map_err(|e| crate::shared::error::BurpError::HttpParse(e.to_string()))?;

        let mut lines = raw_str.lines();
        
        // Parse status line
        let status_line = lines.next()
            .ok_or_else(|| crate::shared::error::BurpError::HttpParse("Empty response".into()))?;
        
        let parts: Vec<&str> = status_line.splitn(3, ' ').collect();
        if parts.len() < 2 {
            return Err(crate::shared::error::BurpError::HttpParse(
                format!("Invalid status line: {}", status_line)
            ));
        }

        let status_code: u16 = parts[1].parse()
            .map_err(|_| crate::shared::error::BurpError::HttpParse(
                format!("Invalid status code: {}", parts[1])
            ))?;

        // Parse headers
        let mut headers = std::collections::HashMap::new();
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
                    headers.insert(name.to_lowercase(), value);
                }
            }
        }

        let content_length = headers.get("content-length")
            .and_then(|v| v.parse::<u64>().ok());
        let content_type = headers.get("content-type").cloned();

        Ok(HttpResponse {
            status_code,
            headers,
            body: if body.is_empty() { None } else { Some(bytes::Bytes::from(body)) },
            timestamp: chrono::Utc::now(),
            content_length,
            content_type,
        })
    }
}
```

### 3.3 Repeater Command Handler (`src/commands/repeater.rs`)

```rust
use crate::cli::repeater::RepeaterArgs;
use crate::shared::error::BurpResult;
use crate::shared::tls::TlsManager;
use crate::core::repeater::builder::{RequestBuilder, parse_cli_headers};
use crate::core::repeater::sender::RequestSender;
use crate::output::terminal;
use std::sync::Arc;
use std::time::Duration;

pub async fn execute(args: RepeaterArgs) -> BurpResult<()> {
    // Parse headers
    let headers = parse_cli_headers(&args.header);

    // Build request
    let mut builder = RequestBuilder::new()
        .method(&args.method)
        .url(&args.target)?
        .headers(headers);

    if let Some(data) = &args.data {
        builder = builder.body(data);
    }

    let request = builder.build()?;

    // Initialize TLS manager
    let tls_manager = Arc::new(TlsManager::new()?);
    let sender = RequestSender::new(tls_manager, args.timeout);

    // Send request
    println!("[*] Sending {} {}...\n", request.method, request.url);

    let (response, elapsed) = sender.send(&request).await?;

    // Display response
    terminal::print_response(&response, elapsed)?;

    // Save to history if requested
    // TODO: Save to project storage

    Ok(())
}
```

### 3.4 Payload Generator (`src/core/intruder/payload_generator.rs`)

```rust
use std::fs;
use std::path::Path;
use crate::shared::error::BurpResult;

pub enum PayloadSource {
    Wordlist(Vec<String>),
    Inline(Vec<String>),
    Range {
        start: u64,
        end: u64,
        step: u64,
        prefix: String,
        suffix: String,
    },
    Charset {
        charset: Vec<char>,
        length: usize,
    },
}

pub struct PayloadGenerator {
    sources: Vec<PayloadSource>,
    current_index: usize,
}

impl PayloadGenerator {
    pub fn new() -> Self {
        Self {
            sources: Vec::new(),
            current_index: 0,
        }
    }

    pub fn from_wordlist(path: &Path) -> BurpResult<Self> {
        let content = fs::read_to_string(path)
            .map_err(|e| crate::shared::error::BurpError::Payload(e.to_string()))?;
        
        let payloads: Vec<String> = content.lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect();

        Ok(Self {
            sources: vec![PayloadSource::Wordlist(payloads)],
            current_index: 0,
        })
    }

    pub fn from_inline(comma_separated: &str) -> Self {
        let payloads: Vec<String> = comma_separated
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Self {
            sources: vec![PayloadSource::Inline(payloads)],
            current_index: 0,
        }
    }

    pub fn from_range(start: u64, end: u64, step: u64, prefix: &str, suffix: &str) -> Self {
        Self {
            sources: vec![PayloadSource::Range {
                start,
                end,
                step,
                prefix: prefix.to_string(),
                suffix: suffix.to_string(),
            }],
            current_index: 0,
        }
    }

    pub fn total_payloads(&self) -> usize {
        self.sources.iter().map(|s| match s {
            PayloadSource::Wordlist(v) => v.len(),
            PayloadSource::Inline(v) => v.len(),
            PayloadSource::Range { start, end, step, .. } => {
                ((*end - *start) / *step + 1) as usize
            }
            PayloadSource::Charset { charset, length } => {
                charset.len().pow(*length as u32)
            }
        }).sum()
    }
}

impl Iterator for PayloadGenerator {
    type Item = String;

    fn next(&mut self) -> Option<Self::Item> {
        if self.sources.is_empty() {
            return None;
        }

        // Simple: iterate through first source
        match &self.sources[0] {
            PayloadSource::Wordlist(payloads) => {
                if self.current_index < payloads.len() {
                    let payload = payloads[self.current_index].clone();
                    self.current_index += 1;
                    Some(payload)
                } else {
                    None
                }
            }
            PayloadSource::Inline(payloads) => {
                if self.current_index < payloads.len() {
                    let payload = payloads[self.current_index].clone();
                    self.current_index += 1;
                    Some(payload)
                } else {
                    None
                }
            }
            PayloadSource::Range { start, end, step, prefix, suffix } => {
                let current = *start + (self.current_index as u64 * *step);
                if current <= *end {
                    self.current_index += 1;
                    Some(format!("{}{}{}", prefix, current, suffix))
                } else {
                    None
                }
            }
            PayloadSource::Charset { .. } => {
                // TODO: Implement charset permutation
                None
            }
        }
    }
}
```

### 3.5 Attack Modes (`src/core/intruder/attack_modes.rs`)

```rust
use crate::shared::http_types::HttpRequest;
use super::payload_generator::PayloadGenerator;

/// Represents a position marker § in the request template
#[derive(Debug, Clone)]
pub struct PayloadPosition {
    pub field: PayloadField, // header name, body, url, etc.
    pub start: usize,
    pub end: usize,
    pub original_value: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PayloadField {
    Url,
    Header(String),
    Body,
}

/// Attack mode trait
pub trait AttackMode: Send + Sync {
    /// Generate the next request template with payloads injected
    fn next_request(&mut self, request: &HttpRequest, positions: &[PayloadPosition]) 
        -> Option<HttpRequest>;
    
    /// Total number of requests to send
    fn total_requests(&self) -> usize;
}

// ─────────────────────────────────────────────────────────────
// SNIPER MODE
// One payload set, one position at a time
// ─────────────────────────────────────────────────────────────

pub struct SniperMode {
    payloads: Vec<String>,
    current_position: usize,
    current_payload: usize,
}

impl SniperMode {
    pub fn new(payloads: Vec<String>) -> Self {
        Self {
            payloads,
            current_position: 0,
            current_payload: 0,
        }
    }
}

impl AttackMode for SniperMode {
    fn next_request(&mut self, request: &HttpRequest, positions: &[PayloadPosition]) 
        -> Option<HttpRequest> 
    {
        if self.current_position >= positions.len() {
            return None;
        }

        if self.current_payload >= self.payloads.len() {
            self.current_payload = 0;
            self.current_position += 1;
            if self.current_position >= positions.len() {
                return None;
            }
        }

        let payload = &self.payloads[self.current_payload];
        let position = &positions[self.current_position];
        
        self.current_payload += 1;

        Some(inject_payload(request, position, payload))
    }

    fn total_requests(&self) -> usize {
        self.payloads.len() * 1 // Simplified: positions counted separately
    }
}

// ─────────────────────────────────────────────────────────────
// BATTERING RAM MODE
// One payload set, same payload in ALL positions
// ─────────────────────────────────────────────────────────────

pub struct BatteringRamMode {
    payloads: Vec<String>,
    current_payload: usize,
}

impl BatteringRamMode {
    pub fn new(payloads: Vec<String>) -> Self {
        Self {
            payloads,
            current_payload: 0,
        }
    }
}

impl AttackMode for BatteringRamMode {
    fn next_request(&mut self, request: &HttpRequest, positions: &[PayloadPosition]) 
        -> Option<HttpRequest> 
    {
        if self.current_payload >= self.payloads.len() {
            return None;
        }

        let payload = &self.payloads[self.current_payload];
        self.current_payload += 1;

        let mut modified = request.clone();
        for position in positions {
            modified = inject_payload(&modified, position, payload);
        }

        Some(modified)
    }

    fn total_requests(&self) -> usize {
        self.payloads.len()
    }
}

// ─────────────────────────────────────────────────────────────
// PITCHFORK MODE
// Multiple payload sets, iterate in parallel (zip)
// ─────────────────────────────────────────────────────────────

pub struct PitchforkMode {
    payload_sets: Vec<Vec<String>>,
    current_index: usize,
}

impl PitchforkMode {
    pub fn new(payload_sets: Vec<Vec<String>>) -> Self {
        Self {
            payload_sets,
            current_index: 0,
        }
    }
}

impl AttackMode for PitchforkMode {
    fn next_request(&mut self, request: &HttpRequest, positions: &[PayloadPosition]) 
        -> Option<HttpRequest> 
    {
        if self.payload_sets.is_empty() || self.current_index >= self.payload_sets[0].len() {
            return None;
        }

        let mut modified = request.clone();
        
        for (i, position) in positions.iter().enumerate() {
            if let Some(payload_set) = self.payload_sets.get(i) {
                if let Some(payload) = payload_set.get(self.current_index) {
                    modified = inject_payload(&modified, position, payload);
                }
            }
        }

        self.current_index += 1;
        Some(modified)
    }

    fn total_requests(&self) -> usize {
        self.payload_sets.iter().map(|s| s.len()).min().unwrap_or(0)
    }
}

// ─────────────────────────────────────────────────────────────
// CLUSTER BOMB MODE
// Multiple payload sets, combinatorial (cartesian product)
// ─────────────────────────────────────────────────────────────

pub struct ClusterBombMode {
    payload_sets: Vec<Vec<String>>,
    indices: Vec<usize>,
    first: bool,
}

impl ClusterBombMode {
    pub fn new(payload_sets: Vec<Vec<String>>) -> Self {
        let len = payload_sets.len();
        Self {
            payload_sets,
            indices: vec![0; len],
            first: true,
        }
    }
}

impl AttackMode for ClusterBombMode {
    fn next_request(&mut self, request: &HttpRequest, positions: &[PayloadPosition]) 
        -> Option<HttpRequest> 
    {
        if self.payload_sets.is_empty() {
            return None;
        }

        if self.first {
            self.first = false;
        } else {
            // Increment the last set
            let mut carry = true;
            for i in (0..self.payload_sets.len()).rev() {
                if carry {
                    self.indices[i] += 1;
                    if self.indices[i] >= self.payload_sets[i].len() {
                        self.indices[i] = 0;
                    } else {
                        carry = false;
                    }
                }
            }
            if carry {
                return None; // All combinations exhausted
            }
        }

        let mut modified = request.clone();
        
        for (i, position) in positions.iter().enumerate() {
            if let Some(payload_set) = self.payload_sets.get(i) {
                if let Some(payload) = payload_set.get(self.indices[i]) {
                    modified = inject_payload(&modified, position, payload);
                }
            }
        }

        Some(modified)
    }

    fn total_requests(&self) -> usize {
        self.payload_sets.iter().map(|s| s.len()).product()
    }
}

// ─────────────────────────────────────────────────────────────
// Helper: Inject payload at position
// ─────────────────────────────────────────────────────────────

fn inject_payload(request: &HttpRequest, position: &PayloadPosition, payload: &str) -> HttpRequest {
    let mut modified = request.clone();
    
    match &position.field {
        PayloadField::Url => {
            // Replace in URL
            let url_str = modified.url.to_string();
            let new_url = format!(
                "{}{}{}",
                &url_str[..position.start],
                payload,
                &url_str[position.end..]
            );
            if let Ok(parsed) = url::Url::parse(&new_url) {
                modified.url = parsed;
            }
        }
        PayloadField::Header(name) => {
            if let Some(value) = modified.headers.get(name) {
                let new_value = format!(
                    "{}{}{}",
                    &value[..position.start],
                    payload,
                    &value[position.end..]
                );
                modified.headers.insert(name.clone(), new_value);
            }
        }
        PayloadField::Body => {
            if let Some(ref body) = modified.body {
                let body_str = String::from_utf8_lossy(body);
                let new_body = format!(
                    "{}{}{}",
                    &body_str[..position.start],
                    payload,
                    &body_str[position.end..]
                );
                modified.body = Some(bytes::Bytes::from(new_body));
            }
        }
    }

    modified
}

/// Parse § markers in request template to find positions
pub fn find_payload_positions(request: &HttpRequest) -> Vec<PayloadPosition> {
    let mut positions = Vec::new();

    // Check URL
    let url_str = request.url.to_string();
    if let Some(start) = url_str.find('§') {
        if let Some(end) = url_str[start + 1..].find('§') {
            positions.push(PayloadPosition {
                field: PayloadField::Url,
                start,
                end: start + 1 + end + 1,
                original_value: url_str[start..=start + 1 + end].to_string(),
            });
        }
    }

    // Check headers
    for (name, value) in &request.headers {
        if let Some(start) = value.find('§') {
            if let Some(end) = value[start + 1..].find('§') {
                positions.push(PayloadPosition {
                    field: PayloadField::Header(name.clone()),
                    start,
                    end: start + 1 + end + 1,
                    original_value: value[start..=start + 1 + end].to_string(),
                });
            }
        }
    }

    // Check body
    if let Some(ref body) = request.body {
        let body_str = String::from_utf8_lossy(body);
        if let Some(start) = body_str.find('§') {
            if let Some(end) = body_str[start + 1..].find('§') {
                positions.push(PayloadPosition {
                    field: PayloadField::Body,
                    start,
                    end: start + 1 + end + 1,
                    original_value: body_str[start..=start + 1 + end].to_string(),
                });
            }
        }
    }

    positions
}
```

### 3.6 Intruder Runner (`src/core/intruder/runner.rs`)

```rust
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use futures::stream::{self, StreamExt};
use tracing::{info, warn, debug};
use crate::shared::error::BurpResult;
use crate::shared::http_types::{HttpRequest, HttpResponse};
use crate::shared::tls::TlsManager;
use super::attack_modes::AttackMode;
use super::result_analyzer::IntruderResult;

pub struct IntruderRunner {
    tls_manager: Arc<TlsManager>,
    max_concurrent: usize,
    delay: Duration,
    timeout: Duration,
}

impl IntruderRunner {
    pub fn new(
        tls_manager: Arc<TlsManager>,
        max_concurrent: usize,
        delay_ms: u64,
        timeout_ms: u64,
    ) -> Self {
        Self {
            tls_manager,
            max_concurrent,
            delay: Duration::from_millis(delay_ms),
            timeout: Duration::from_millis(timeout_ms),
        }
    }

    pub async fn run(
        &self,
        mut attack: Box<dyn AttackMode>,
        template: &HttpRequest,
        positions: &[super::attack_modes::PayloadPosition],
    ) -> BurpResult<Vec<IntruderResult>> {
        let total = attack.total_requests();
        info!("Starting attack with {} requests", total);

        let semaphore = Arc::new(Semaphore::new(self.max_concurrent));
        let sender = Arc::new(super::sender::IntruderSender::new(
            self.tls_manager.clone(),
            self.timeout,
        ));

        let mut results = Vec::new();
        let mut index = 0;

        while let Some(request) = attack.next_request(template, positions) {
            let permit = semaphore.clone().acquire_owned().await.unwrap();
            let sender = sender.clone();
            let delay = self.delay;
            index += 1;

            let current_index = index;
            let result = tokio::spawn(async move {
                let _permit = permit;
                
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }

                let start = std::time::Instant::now();
                match sender.send(&request).await {
                    Ok((response, _)) => {
                        let elapsed = start.elapsed();
                        debug!(
                            "[{}/{}] {} {} {} {}ms",
                            current_index, total,
                            request.method,
                            request.url,
                            response.status_code,
                            elapsed.as_millis()
                        );
                        IntruderResult {
                            index: current_index,
                            request,
                            response: Some(response),
                            elapsed,
                            error: None,
                        }
                    }
                    Err(e) => {
                        warn!("[{}/{}] Error: {}", current_index, total, e);
                        IntruderResult {
                            index: current_index,
                            request,
                            response: None,
                            elapsed: start.elapsed(),
                            error: Some(e.to_string()),
                        }
                    }
                }
            }).await?;

            results.push(result);
        }

        info!("Attack completed: {} requests sent", results.len());
        Ok(results)
    }
}
```

### 3.7 Result Analyzer (`src/core/intruder/result_analyzer.rs`)

```rust
use std::time::Duration;
use serde::{Deserialize, Serialize};
use crate::shared::http_types::{HttpRequest, HttpResponse};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntruderResult {
    pub index: usize,
    pub request: HttpRequest,
    pub response: Option<HttpResponse>,
    pub elapsed: Duration,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntruderAnalysis {
    pub results: Vec<IntruderResult>,
    pub anomalies: Vec<Anomaly>,
    pub stats: AttackStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    pub index: usize,
    pub anomaly_type: AnomalyType,
    pub description: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AnomalyType {
    StatusChange,
    LengthChange,
    TimeAnomaly,
    ErrorPattern,
    ReflectedPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackStats {
    pub total_requests: usize,
    pub successful_requests: usize,
    pub failed_requests: usize,
    pub avg_response_time: Duration,
    pub min_response_time: Duration,
    pub max_response_time: Duration,
    pub status_distribution: std::collections::HashMap<u16, usize>,
    pub avg_response_length: usize,
}

/// Analyze intruder results for anomalies
pub fn analyze_results(results: &[IntruderResult]) -> IntruderAnalysis {
    let anomalies = find_anomalies(results);
    let stats = compute_stats(results);

    IntruderAnalysis {
        results: results.to_vec(),
        anomalies,
        stats,
    }
}

fn find_anomalies(results: &[IntruderResult]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();

    if results.is_empty() {
        return anomalies;
    }

    // Compute baseline (first successful response)
    let baseline = results.iter()
        .find(|r| r.response.is_some() && r.error.is_none())
        .and_then(|r| r.response.as_ref());

    if let Some(baseline) = baseline {
        let baseline_status = baseline.status_code;
        let baseline_length = baseline.body.as_ref().map(|b| b.len()).unwrap_or(0);

        for result in results {
            if let Some(response) = &result.response {
                // Check status code change
                if response.status_code != baseline_status {
                    anomalies.push(Anomaly {
                        index: result.index,
                        anomaly_type: AnomalyType::StatusChange,
                        description: format!(
                            "Status changed: {} → {}",
                            baseline_status, response.status_code
                        ),
                        severity: if response.status_code == 200 { Severity::High } else { Severity::Medium },
                    });
                }

                // Check response length change (>20% difference)
                let current_length = response.body.as_ref().map(|b| b.len()).unwrap_or(0);
                if baseline_length > 0 {
                    let diff = (current_length as f64 - baseline_length as f64).abs() / baseline_length as f64;
                    if diff > 0.2 {
                        anomalies.push(Anomaly {
                            index: result.index,
                            anomaly_type: AnomalyType::LengthChange,
                            description: format!(
                                "Response length changed: {} → {} ({:.0}% diff)",
                                baseline_length, current_length, diff * 100.0
                            ),
                            severity: Severity::Medium,
                        });
                    }
                }

                // Check for reflected payloads in response
                if let Some(body) = &response.body {
                    let body_str = String::from_utf8_lossy(body);
                    // This is simplified - in reality you'd check for the actual payload
                    if body_str.contains("error") || body_str.contains("exception") {
                        anomalies.push(Anomaly {
                            index: result.index,
                            anomaly_type: AnomalyType::ErrorPattern,
                            description: "Response contains error message".to_string(),
                            severity: Severity::Low,
                        });
                    }
                }

                // Check time anomaly (>3x baseline)
                if result.elapsed > Duration::from_secs(3) {
                    anomalies.push(Anomaly {
                        index: result.index,
                        anomaly_type: AnomalyType::TimeAnomaly,
                        description: format!(
                            "Slow response: {}ms",
                            result.elapsed.as_millis()
                        ),
                        severity: Severity::Info,
                    });
                }
            }
        }
    }

    anomalies
}

fn compute_stats(results: &[IntruderResult]) -> AttackStats {
    let total = results.len();
    let successful = results.iter().filter(|r| r.response.is_some() && r.error.is_none()).count();
    let failed = total - successful;

    let times: Vec<Duration> = results.iter().map(|r| r.elapsed).collect();
    let avg_time = if !times.is_empty() {
        times.iter().sum::<Duration>() / times.len() as u32
    } else {
        Duration::ZERO
    };
    let min_time = times.iter().copied().min().unwrap_or(Duration::ZERO);
    let max_time = times.iter().copied().max().unwrap_or(Duration::ZERO);

    let mut status_dist = std::collections::HashMap::new();
    for result in results {
        if let Some(response) = &result.response {
            *status_dist.entry(response.status_code).or_insert(0) += 1;
        }
    }

    let total_length: usize = results.iter()
        .filter_map(|r| r.response.as_ref())
        .filter_map(|r| r.body.as_ref())
        .map(|b| b.len())
        .sum();
    let avg_length = if successful > 0 { total_length / successful } else { 0 };

    AttackStats {
        total_requests: total,
        successful_requests: successful,
        failed_requests: failed,
        avg_response_time: avg_time,
        min_response_time: min_time,
        max_response_time: max_time,
        status_distribution: status_dist,
        avg_response_length: avg_length,
    }
}
```

### 3.8 Intruder Sender (`src/core/intruder/sender.rs`)

```rust
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tracing::debug;
use crate::shared::error::BurpResult;
use crate::shared::http_types::{HttpRequest, HttpResponse};
use crate::shared::tls::TlsManager;

pub struct IntruderSender {
    tls_manager: Arc<TlsManager>,
    timeout: Duration,
}

impl IntruderSender {
    pub fn new(tls_manager: Arc<TlsManager>, timeout: Duration) -> Self {
        Self { tls_manager, timeout }
    }

    pub async fn send(&self, request: &HttpRequest) -> BurpResult<(HttpResponse, Duration)> {
        let start = std::time::Instant::now();
        
        let result = tokio::time::timeout(
            self.timeout,
            self.send_inner(request),
        ).await;
        
        let elapsed = start.elapsed();
        
        match result {
            Ok(Ok(response)) => Ok((response, elapsed)),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(crate::shared::error::BurpError::Timeout(self.timeout.as_millis() as u64)),
        }
    }

    async fn send_inner(&self, request: &HttpRequest) -> BurpResult<HttpResponse> {
        let url = &request.url;
        let is_https = url.scheme() == "https";
        let host = url.host_str().unwrap_or("localhost");
        let port = url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
        let addr = format!("{}:{}", host, port);

        let stream = TcpStream::connect(&addr).await?;

        if is_https {
            let server_config = self.tls_manager.get_or_generate_config(host)?;
            let connector = TlsConnector::from(server_config);
            let domain = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| crate::shared::error::BurpError::Tls(e.to_string()))?;
            let tls_stream = connector.connect(domain, stream).await?;
            self.send_on_stream(tls_stream, request).await
        } else {
            self.send_on_stream(stream, request).await
        }
    }

    async fn send_on_stream<S>(
        &self,
        mut stream: S,
        request: &HttpRequest,
    ) -> BurpResult<HttpResponse>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        // Build raw HTTP request
        let mut raw_request = format!(
            "{} {} HTTP/1.1\r\n",
            request.method,
            request.url.path()
        ).into_bytes();

        let mut headers = request.headers.clone();
        if !headers.contains_key("host") {
            if let Some(host) = request.url.host_str() {
                headers.insert("host".to_string(), host.to_string());
            }
        }
        headers.insert("connection".to_string(), "close".to_string());

        for (name, value) in &headers {
            raw_request.extend_from_slice(format!("{}: {}\r\n", name, value).as_bytes());
        }
        raw_request.extend_from_slice(b"\r\n");

        if let Some(body) = &request.body {
            raw_request.extend_from_slice(body);
        }

        stream.write_all(&raw_request).await?;

        let mut response_buf = vec![0u8; 65535];
        let n = stream.read(&mut response_buf).await?;

        if n == 0 {
            return Err(crate::shared::error::BurpError::Connection("Empty response".into()));
        }

        // Parse response (simplified - reuse from repeater)
        crate::core::repeater::sender::RequestSender::parse_response_static(&response_buf[..n])
    }
}
```

### 3.9 Intruder Command Handler (`src/commands/intruder.rs`)

```rust
use crate::cli::intruder::{IntruderArgs, AttackMode as CliAttackMode};
use crate::shared::error::BurpResult;
use crate::shared::tls::TlsManager;
use crate::core::repeater::builder::{RequestBuilder, parse_cli_headers};
use crate::core::intruder::payload_generator::PayloadGenerator;
use crate::core::intruder::attack_modes::{
    SniperMode, BatteringRamMode, PitchforkMode, ClusterBombMode, find_payload_positions,
};
use crate::core::intruder::runner::IntruderRunner;
use crate::core::intruder::result_analyzer::{analyze_results, IntruderAnalysis};
use crate::output::terminal;
use std::sync::Arc;
use std::path::Path;

pub async fn execute(args: IntruderArgs) -> BurpResult<()> {
    // Parse headers
    let headers = parse_cli_headers(&args.header);

    // Build request template (with § markers)
    let mut builder = RequestBuilder::new()
        .method(&args.method)
        .url(&args.target)?
        .headers(headers);

    if let Some(data) = &args.data {
        builder = builder.body(data);
    }

    let template = builder.build()?;

    // Find payload positions
    let positions = find_payload_positions(&template);
    if positions.is_empty() {
        return Err(crate::shared::error::BurpError::InvalidInput(
            "No payload positions found. Use § markers in your request.".into()
        ));
    }

    println!("[*] Found {} payload position(s)", positions.len());

    // Load payloads
    let payloads = if let Some(wordlist_path) = &args.wordlist {
        PayloadGenerator::from_wordlist(Path::new(wordlist_path))?
    } else if let Some(inline_payloads) = &args.payloads {
        PayloadGenerator::from_inline(inline_payloads)
    } else {
        return Err(crate::shared::error::BurpError::InvalidInput(
            "Provide either --wordlist or --payloads".into()
        ));
    };

    let payload_count = payloads.total_payloads();
    println!("[*] Loaded {} payloads", payload_count);

    // Create attack mode
    let attack: Box<dyn crate::core::intruder::attack_modes::AttackMode> = match args.mode {
        CliAttackMode::Sniper => Box::new(SniperMode::new(payloads.collect())),
        CliAttackMode::BatteringRam => Box::new(BatteringRamMode::new(payloads.collect())),
        CliAttackMode::Pitchfork => Box::new(PitchforkMode::new(vec![payloads.collect()])),
        CliAttackMode::ClusterBomb => Box::new(ClusterBombMode::new(vec![payloads.collect()])),
    };

    // Initialize runner
    let tls_manager = Arc::new(TlsManager::new()?);
    let runner = IntruderRunner::new(
        tls_manager,
        args.threads,
        args.delay,
        args.timeout,
    );

    // Run attack
    println!("[*] Starting {} attack...\n", format!("{:?}", args.mode));
    
    let results = runner.run(attack, &template, &positions).await?;

    // Analyze results
    let analysis = analyze_results(&results);

    // Display results
    terminal::print_intruder_results(&analysis)?;

    // Save to file if requested
    if let Some(output_path) = &args.output {
        let json = serde_json::to_string_pretty(&analysis)?;
        std::fs::write(output_path, json)?;
        println!("\n[+] Results saved to: {}", output_path.display());
    }

    Ok(())
}
```

---

## Verificación de la Fase 3

```bash
# 1. Compilar
cargo build --release

# 2. Test Repeater
./target/release/burpi repeater \
    --target http://httpbin.org/get \
    --method GET \
    --header "Authorization: Bearer test123"

# 3. Test Intruder con wordlist
./target/release/burpi intruder \
    --target "http://httpbin.org/get?user=§" \
    --wordlist /usr/share/wordlists/rockyou.txt \
    --mode sniper \
    --threads 5 \
    --output results.json

# 4. Test Intruder con payloads inline
./target/release/burpi intruder \
    --target "http://httpbin.org/get?id=§" \
    --payloads "1,2,3,admin,test,1337" \
    --mode sniper

# 5. Verificar resultados
cat results.json | jq '.anomalies'
```

---

## Archivos a Crear en esta Fase

| Archivo | Contenido |
|---------|-----------|
| `src/core/repeater/mod.rs` | Module declarations |
| `src/core/repeater/builder.rs` | HTTP request builder |
| `src/core/repeater/sender.rs` | Request sender con TLS |
| `src/core/intruder/mod.rs` | Module declarations |
| `src/core/intruder/payload_generator.rs` | Payload generation engine |
| `src/core/intruder/attack_modes.rs` | 4 modos de ataque |
| `src/core/intruder/runner.rs` | Parallel attack execution |
| `src/core/intruder/result_analyzer.rs` | Anomaly detection |
| `src/core/intruder/sender.rs` | Intruder-specific sender |
| `src/commands/repeater.rs` | Repeater command handler |
| `src/commands/intruder.rs` | Intruder command handler |

---

*Fase 3 creada: 2026-08-29*
