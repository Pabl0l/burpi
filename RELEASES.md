# Burpi — Changelog

## [1.1.1] - 2026-08-30

### Added
- Crawler for automatic URL discovery during scans
- POST body parameter testing in scanner
- False positive reduction heuristics
- 628 tests passing (581 unit + 17 e2e + 14 integration + 16 property)

### Fixed
- Reduced false positives in XSS and SQLi detection
- Improved crawler URL deduplication

## [1.1.0] - 2026-08-29

### Added
- Modularization & refactoring of all core engines
- Scanner checks registry pattern
- Property-based testing with proptest
- 598 tests passing

### Changed
- Migrated scanner checks to registry-based architecture
- Improved error handling across all modules

## [1.0.0] - 2026-08-28

### Added
- **Proxy MITM**: HTTP/HTTPS interception with dynamic per-host certificate generation
- **Repeater**: Manual HTTP request re-sending with fluent builder API
- **Intruder**: Automated fuzzing with 4 attack modes (Sniper, Battering Ram, Pitchfork, Cluster Bomb)
- **Scanner**: Vulnerability detection engine (XSS, SQLi, Open Redirect, Security Headers, Info Disclosure)
- **Decoder**: URL/Base64/HTML/Hex/UTF-8 encoding and decoding
- **Reporter**: HTML, Markdown, and JSON report generation
- **Config**: TOML configuration management (show, init, validate)
- **Interactive Mode**: Fuzzy-select TUI for command selection
- sled-based project storage for flows, findings, and config
- TLS certificate management with CA generation and install scripts
- Scope management (in-scope/out-of-scope filtering)
- Shared HTTP client for scanner and repeater
- Terminal output formatting with color-coded severity
- JSON output mode for all commands

### Security
- Dynamic TLS certificate generation per target host
- CA certificate management for MITM interception
- Scope-based filtering to prevent accidental out-of-scope requests

## [0.9.0] - 2026-08-25

### Added
- Initial project scaffolding
- CLI framework with clap (derive)
- Architecture design (CLI → Commands → Core → Shared)
- Basic project structure and module layout
- 138 tests for foundation layer

### Changed
- Defined type contracts (HttpRequest, HttpResponse, HttpFlow, Finding)
- Established error handling patterns with thiserror
