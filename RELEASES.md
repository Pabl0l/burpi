# Changelog — Burpi

All notable changes to this project will be documented in this file.

Format based on [Keep a Changelog](https://keepachangelog.com/).

---

## [v1.1.1] — 2026-08-31

### Added
- **Interactive mode**: ejecutar `burpi` sin argumentos abre un fuzzy finder interactivo
- Selección de comando con `FuzzySelect` (dialoguer crate)
- Prompts guiados por comando:
  - **proxy**: listen address, port, no-intercept, upstream, save file
  - **repeater**: target URL, method, headers, body, timeout
  - **intruder**: target, method, attack mode, payload source, threads
  - **scan**: target, checks, follow redirects, concurrency, depth, output
  - **decoder**: encoding mode, input, encode/decode toggle
  - **report**: findings file, format, output, severity filter
- Nuevo módulo `src/cli/interactive.rs` (350 líneas)
- Test `parse_no_subcommand_returns_none`

### Changed
- `Commands` enum ahora es `Option<Commands>` en CLI (subcomando opcional)
- Banner solo se muestra en modo directo (no en interactivo)

### Dependencies
- Added `dialoguer 0.11` (fuzzy-select feature)

### Tests
- 599 tests (582 unit + 17 E2E)

---

## [v1.1.0] — 2026-08-30

### Added
- **Crawler**: descubrimiento automático de links y forms (`src/core/scanner/crawler.rs`, 439 líneas)
  - `crawl_page()` — extrae links y forms de una página
  - `extract_links()` — resuelve URLs relativas
  - `extract_forms()` — parsea forms HTML con campos ocultos
  - `ScanTarget` — struct para targets con method/body/content_type
  - `FormField` / `FormTarget` — modelos de forms
- **Endpoint Discovery check** (`checks/endpoints.rs`, 242 líneas)
  - 30+ endpoints sensibles: `.env`, `.git/config`, `phpinfo.php`, `actuator`, `backup.sql`, etc.
  - Detección de Spring Boot Actuator, WordPress backups, SVN metadata
- **POST body testing**: scanner ahora testea parámetros en bodies POST/PUT/PATCH
- **Parameter discovery**: flags `--discover-force` y lógica de deduplicación de params
- **Finding deduplication**: `ScanResult` deduplica findings por URL + tipo + parámetro
- **Severity filter**: `--severity` flag para filtrar output por severidad mínima
- **CLI flags nuevos en scan**: `--method`, `--data`, `--content-type`, `--discover-params`

### Changed
- `VulnerabilityCheck` trait: nuevo método `check_with_target()` para targets POST
- `CheckRegistry::with_defaults()` ahora registra 6 checks (antes 5)
- `ScanEngine::scan()` acepta `target_url: &str` y maneja crawling internamente
- SQLi check: 342 líneas de mejoras, payloads time-based y blind
- XSS check: 849 líneas, 12+ variantes de payload, detección de contexto

### Fixed
- Reducción de falsos positivos en XSS y SQLi
- Mejor detección de content-type para XSS

### Tests
- 582 tests (v1.1.0 era 628 en AGENTS.md, refactoring redujo a 582 tests limpios)

---

## [v1.0.0] — 2026-08-28

### Added — Initial Release

#### Core Features
- **Proxy MITM**: interceptación HTTP/HTTPS con certificados TLS dinámicos por host
  - Generación de CA local con `rcgen`
  - Certificados por-host firmados por la CA
  - Request/response filtering y modification
  - Traffic logging con sled DB
  - Scripts de instalación de CA cert (Linux/Windows)

- **Repeater**: reenvío manual de requests
  - RequestBuilder con API fluida
  - Todos los métodos HTTP
  - Headers custom, raw HTTP parsing
  - Response display con timing

- **Intruder**: fuzzing automatizado
  - 4 modos de ataque: Sniper, Battering Ram, Pitchfork, Cluster Bomb
  - Fuentes de payloads: wordlists, inline lists, numeric ranges
  - Ejecución concurrente con rate limiting
  - Detección de anomalías (status changes, length changes, time anomalies)

- **Scanner**: detección automática de vulnerabilidades
  - XSS reflejado (12+ variantes de payload)
  - SQL Injection (error-based, blind, time-based)
  - Open Redirect (9 payloads, 18 parámetros comunes)
  - Security Headers audit (HSTS, CSP, X-Frame-Options, etc.)
  - Information Disclosure (archivos expuestos, versiones, debug output)
  - Sistema extensible de checks (trait-based)

- **Decoder**: encoding/decoding
  - URL encoding/decoding
  - Base64 encoding/decoding
  - HTML entity encoding/decoding
  - Hex encoding/decoding
  - UTF-8 escape sequence decoding
  - Double-decode support

- **Reporter**: generación de reportes
  - HTML con dark theme
  - Markdown
  - JSON estructurado
  - Terminal con colores
  - Filtrado por severidad

- **Config**: gestión de configuración
  - `config show` — mostrar config default
  - `config init` — generar archivo TOML
  - `config validate` — validar archivo TOML

#### Architecture
- CLI (clap) → Commands → Core Engine → Shared Layer
- 5 módulos: cli/, commands/, core/, shared/, output/
- Async con tokio, TLS con rustls
- Storage con sled (embedded DB)

#### Testing
- 534 tests iniciales (551 unit + 17 E2E + 14 integration + 16 property)
- 0 clippy warnings
- Release binary: ~4.1 MB

---

*Last updated: 2026-08-31*
