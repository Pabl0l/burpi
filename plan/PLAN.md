# BURPI - Plan General del Proyecto

## Visión General

**Burpi** es una herramienta CLI de testing de seguridad web, open-source, escrita en Rust. Busca ser la alternativa open-source y multiplataforma a Burp Suite Professional, enfocada en pentesting manual y automatizado para profesionales de seguridad y bug bounty hunters.

### Problema que resuelve

Burp Suite Professional cuesta $499/año por usuario. Las alternativas open-source existentes (OWASP ZAP, mitmproxy) tienen limitaciones:
- **ZAP**: GUI pesada (Java), no es CLI-first, complejo de automatizar
- **mitmproxy**: Enfocado en desarrollo/debugging, no en security testing
- **Nuclei**: Solo scanning basado en templates, no tiene proxy manual
- **Caido**: No es open-source completo, tiene tier de pago

Burpi llena este gap: **proxy MITM + repeater + intruder + scanner automático**, todo desde CLI, en un binario single-file compilado en Rust.

### Stack Técnico

| Componente | Tecnología | Justificación |
|-----------|-----------|---------------|
| Runtime | tokio | Async estándar en Rust, performance probada |
| HTTP engine | hyper 1.x | Soporte HTTP/1.1 + HTTP/2 nativo |
| TLS | rustls + rcgen | Pure Rust, sin dependencias del sistema (OpenSSL) |
| CLI | clap 4.x | Subcomandos, auto-generación de help, type-safe |
| Storage | sled | Embedded DB, zero-config, alto rendimiento |
| Serialización | serde + serde_json | Estándar de la industria Rust |
| Terminal | colored + indicatif | Output con colores y progress bars |
| Logging | tracing + tracing-subscriber | Logging estructurado con filtros dinámicos |
| Config | toml + serde | Configuración legible y tipada |
| Testing | proptest + mockall | Property-based testing + mocking |

### Plataformas

- **Desarrollo**: Windows 10/11 (WSL2 opcional)
- **Entrega primaria**: Debian 13 (Trixie)
- **Compilación cruzada**: `cargo build --release --target x86_64-unknown-linux-gnu` desde Windows
- **Binario**: Single-file, sin dependencias runtime

---

## Arquitectura de Alto Nivel

```
┌─────────────────────────────────────────────────────────────┐
│                        CLI Layer (clap)                      │
│                                                              │
│  burpi proxy    [options]    → Iniciar proxy MITM            │
│  burpi repeater [options]    → Reenviar requests             │
│  burpi intruder [options]    → Fuzzing automatizado          │
│  burpi scan     [options]    → Escaneo de vulnerabilidades   │
│  burpi decoder  [options]    → Encoding/Decoding             │
│  burpi report   [options]    → Generación de reportes        │
│  burpi config   [options]    → Gestión de configuración      │
├─────────────────────────────────────────────────────────────┤
│                    Command Handlers (src/commands/)           │
│                                                              │
│  proxy.rs    → Flujo del proxy: accept → MITM → forward      │
│  repeater.rs → Construir request, enviar, mostrar respuesta  │
│  intruder.rs → Payloads generados, requests paralelos        │
│  scan.rs     → Orquestar checks contra target                │
│  decoder.rs  → Transformaciones de encoding                   │
│  report.rs   → Leer findings, generar output                  │
├─────────────────────────────────────────────────────────────┤
│                     Core Engine (src/core/)                   │
│                                                              │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐           │
│  │   Proxy     │ │  Repeater   │ │  Intruder   │           │
│  │   Core      │ │  Engine     │ │  Engine     │           │
│  │             │ │             │ │             │           │
│  │ • Listener  │ │ • Builder   │ │ • Payloads  │           │
│  │ • MITM TLS  │ │ • Sender    │ │ • Threading │           │
│  │ • Handler   │ │ • Parser    │ │ • Results   │           │
│  └─────────────┘ └─────────────┘ └─────────────┘           │
│                                                              │
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐           │
│  │  Scanner    │ │  Decoder    │ │  Reporter   │           │
│  │  Engine     │ │  Engine     │ │  Engine     │           │
│  │             │ │             │ │             │           │
│  │ • Checks    │ │ • URL       │ │ • JSON      │           │
│  │ • Runner    │ │ • Base64    │ │ • HTML      │           │
│  │ • Findings  │ │ • HTML      │ │ • Markdown  │           │
│  └─────────────┘ └─────────────┘ └─────────────┘           │
├─────────────────────────────────────────────────────────────┤
│                   Shared Layer (src/shared/)                  │
│                                                              │
│  http_types.rs  → Request/Response tipados                   │
│  tls.rs         → Cert generation y management               │
│  storage.rs     → Proyectos, findings, history (sled)        │
│  config.rs      → Configuración global y por-proyecto        │
│  error.rs       → Error types tipados (thiserror)            │
│  scope.rs       → Scope/target management                    │
├─────────────────────────────────────────────────────────────┤
│                    Runtime Layer                              │
│                                                              │
│  tokio (async runtime)  │  hyper (HTTP)  │  rustls (TLS)    │
└─────────────────────────────────────────────────────────────┘
```

---

## Estructura del Repositorio

```
burpi/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── LICENSE
├── .gitignore
├── build.rs                          # Build script (si necesario)
├── config/
│   └── default.toml                  # Configuración por defecto
├── wordlists/
│   ├── common.txt                    # Wordlist para intruder
│   ├── sqli.txt                      # Payloads SQL injection
│   ├── xss.txt                       # Payloads XSS
│   └── paths.txt                     # Common paths
├── src/
│   ├── main.rs                       # Entry point, CLI parsing
│   ├── lib.rs                        # Re-exports públicos
│   ├── cli/
│   │   ├── mod.rs                    # CLI definition (clap)
│   │   ├── proxy.rs                  # Proxy subcommand
│   │   ├── repeater.rs               # Repeater subcommand
│   │   ├── intruder.rs               # Intruder subcommand
│   │   ├── scan.rs                   # Scan subcommand
│   │   ├── decoder.rs                # Decoder subcommand
│   │   ├── report.rs                 # Report subcommand
│   │   └── config.rs                 # Config subcommand
│   ├── commands/
│   │   ├── mod.rs
│   │   ├── proxy.rs                  # Proxy command handler
│   │   ├── repeater.rs               # Repeater command handler
│   │   ├── intruder.rs               # Intruder command handler
│   │   ├── scan.rs                   # Scan command handler
│   │   ├── decoder.rs                # Decoder command handler
│   │   └── report.rs                 # Report command handler
│   ├── core/
│   │   ├── mod.rs
│   │   ├── proxy/
│   │   │   ├── mod.rs
│   │   │   ├── listener.rs           # TCP listener + accept loop
│   │   │   ├── mitm.rs               # TLS interception
│   │   │   ├── handler.rs            # Request/Response handling
│   │   │   ├── connector.rs          # Upstream connection pooling
│   │   │   └── filters.rs            # Request/Response filters
│   │   ├── repeater/
│   │   │   ├── mod.rs
│   │   │   ├── builder.rs            # HTTP request builder
│   │   │   └── sender.rs             # Request sender + response parser
│   │   ├── intruder/
│   │   │   ├── mod.rs
│   │   │   ├── payload_generator.rs  # Payload injection engine
│   │   │   ├── attack_modes.rs       # Sniper, Battering Ram, etc.
│   │   │   ├── runner.rs             # Parallel attack execution
│   │   │   └── result_analyzer.rs    # Diff + anomaly detection
│   │   ├── scanner/
│   │   │   ├── mod.rs
│   │   │   ├── engine.rs             # Scan orchestration
│   │   │   ├── checks/
│   │   │   │   ├── mod.rs
│   │   │   │   ├── xss.rs            # XSS detection
│   │   │   │   ├── sqli.rs           # SQL injection detection
│   │   │   │   ├── redirect.rs       # Open redirect detection
│   │   │   │   ├── headers.rs        # Security headers audit
│   │   │   │   └── info_disc.rs      # Information disclosure
│   │   │   └── report.rs             # Scan results aggregation
│   │   └── decoder/
│   │       ├── mod.rs
│   │       └── encodings.rs          # URL, Base64, HTML, Hex
│   ├── shared/
│   │   ├── mod.rs
│   │   ├── http_types.rs             # Request/Response types
│   │   ├── tls.rs                    # CA + cert generation
│   │   ├── storage.rs                # Sled project storage
│   │   ├── config.rs                 # Configuration management
│   │   ├── error.rs                  # Error types (thiserror)
│   │   ├── scope.rs                  # Target scope management
│   │   └── report.rs                 # Report generation engine
│   └── output/
│       ├── mod.rs
│       ├── terminal.rs               # Colored terminal output
│       └── json.rs                   # JSON structured output
├── tests/
│   ├── integration/
│   │   ├── proxy_test.rs
│   │   ├── repeater_test.rs
│   │   ├── intruder_test.rs
│   │   └── scanner_test.rs
│   └── fixtures/
│       ├── requests/
│       │   ├── get_simple.txt
│       │   ├── post_form.txt
│       │   └── https_handshake.txt
│       └── responses/
│           ├── 200_ok.txt
│           ├── 301_redirect.txt
│           └── 500_error.txt
└── docs/
    ├── ARCHITECTURE.md
    ├── CONTRIBUTING.md
    └── USAGE.md
```

---

## Roadmap por Fases

### Fase 1: Arquitectura & Scaffolding
**Archivo**: `fase1.md`
- Setup del proyecto Cargo con workspace
- Definición de tipos compartidos (HTTP, errors, config)
- Estructura de módulos y trait definitions
- Configuración por defecto
- CLI skeleton con clap

### Fase 2: Proxy Core (MITM/TLS)
**Archivo**: `fase2.md`
- TCP listener con tokio
- TLS MITM con rustls + rcgen
- HTTP/1.1 y HTTP/2 passthrough
- Request/Response interception
- CA certificate generation
- Storage de historial de tráfico

### Fase 3: Repeater + Intruder
**Archivo**: `fase3.md`
- Repeater: HTTP request builder + sender
- Intruder: 4 modos de ataque
- Payload generators (wordlists, custom)
- Parallel execution con rate limiting
- Result diff y anomaly detection

### Fase 4: Scanner Automático
**Archivo**: `fase4.md`
- Check framework (trait + registration)
- Checks: XSS, SQLi, Open Redirect, Headers, Info Disclosure
- Scan engine con concurrency control
- Finding model y severity scoring
- Scan report generation

### Fase 5: CLI, Reportería & Packaging
**Archivo**: `fase5.md`
- CLI completo con todos los subcomandos
- Reportería: JSON, HTML, Markdown
- Configuración global y por-proyecto
- Cross-compilation para Debian 13
- Release binaries y packaging

### Fase 6: Testing
**Archivo**: `fase6.md`
- Unit tests por módulo
- Integration tests con servers mock
- Property-based testing para parsers
- Benchmarking de performance
- Security audit del propio tool
- E2E test suite

---

## Dependencias Principales (Cargo.toml)

```toml
[dependencies]
# Async runtime
tokio = { version = "1", features = ["full"] }

# HTTP
hyper = { version = "1", features = ["full"] }
hyper-util = { version = "0.1", features = ["full"] }
http-body-util = "0.1"
bytes = "1"

# TLS
rustls = "0.23"
rcgen = "0.13"
rustls-pemfile = "2"
webpki-roots = "0.26"

# CLI
clap = { version = "4", features = ["derive", "color"] }

# Serialization
serde = { version = "1", features = ["derive"] }
serde_json = "1"
toml = "0.8"

# Storage
sled = "0.34"

# Terminal output
colored = "2"
indicatif = "0.17"
console = "0.15"

# Logging
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }

# Error handling
thiserror = "1"
anyhow = "1"

# Utilities
url = "2"
uuid = { version = "1", features = ["v4"] }
chrono = { version = "0.4", features = ["serde"] }
base64 = "0.22"
hex = "0.4"
regex = "1"
rand = "0.8"
futures = "0.3"
tokio-rustls = "0.26"

[dev-dependencies]
mockall = "0.12"
proptest = "1"
tempfile = "3"
assert_cmd = "2"
predicates = "3"
wiremock = "0.6"
```

---

## Convenciones de Código

1. **Naming**: snake_case para variables/functions, PascalCase para types
2. **Errors**: Usar `thiserror` para errores tipados, `anyhow` en binarios
3. **Async**: Todo I/O es async con tokio, nunca blocking en el runtime
4. **Testing**: Cada módulo tiene sus tests en el mismo archivo (`#[cfg(test)]`)
5. **Documentation**: Todo público tiene `/// doc comments`
6. **Clippy**: `#![deny(clippy::all, clippy::pedantic)]`
7. **Format**: `cargo fmt` antes de cada commit

---

## Criterios de Éxito

### MVP (Fases 1-5)
- [ ] Proxy MITM intercepta HTTP y HTTPS
- [ ] CA cert genera y maneja certificados por-host
- [ ] Repeater permite construir, enviar y ver responses
- [ ] Intruder ejecuta los 4 modos de ataque
- [ ] Scanner detecta XSS, SQLi, Open Redirect, Headers
- [ ] CLI funcional con help, completion, y output formateado
- [ ] Binario cross-compila de Windows a Debian 13
- [ ] Todos los tests pasan

### Post-MVP
- [ ] WebSocket interception
- [ ] HTTP/3 (QUIC) support
- [ ] Plugin system (WASM o dynamic loading)
- [ ] Collaborator/OAST integration
- [ ] Session handling (macros, cookie jars)
- [ ] Comparer tool (diff de responses)
- [ ] Decoder tool completo

---

*Plan creado: 2026-08-29*
*Última actualización: 2026-08-29*
