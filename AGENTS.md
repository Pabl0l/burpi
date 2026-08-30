# AGENTS.md — Burpi AI Agent Reference

> This is the single-source reference for AI coding agents working on the Burpi project.
> Consolidated from the full plan files (PLAN.md, fase1-7.md). Updated: 2026-08-30.

## Project Overview

**Burpi** is an open-source CLI web security testing toolkit written in Rust. It is the open-source, multiplatform alternative to Burp Suite Professional, aimed at pentesters and bug bounty hunters.

### What it does
- **Proxy MITM**: Intercept HTTP/HTTPS traffic with dynamic per-host cert generation
- **Repeater**: Resend modified HTTP requests manually
- **Intruder**: Automated fuzzing with 4 attack modes (Sniper, Battering Ram, Pitchfork, Cluster Bomb)
- **Scanner**: Vulnerability detection (XSS, SQLi, Open Redirect, Security Headers, Info Disclosure)
- **Decoder**: URL/Base64/HTML/Hex/UTF-8 encoding/decoding
- **Reporter**: HTML, Markdown, and JSON report generation

### Target platforms
- **Development**: Windows 10/11
- **Primary delivery**: Debian 13 (Trixie)
- Binary is single-file, no runtime dependencies

## Build & Compilation

**IMPORTANT**: On Windows, `link.exe` is only available inside a VS Developer Command Prompt. The project must be compiled via PowerShell with the VS environment loaded:

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
$vs = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cmd /c "call `\"$vs`\" >nul 2>&1 && set PATH=$env:USERPROFILE\.cargo\bin;%PATH%&& cargo ..."
```

- VS Build Tools 2022 at `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools` (MSVC 14.44.35207)
- Default toolchain: `stable-x86_64-pc-windows-msvc`
- Release binary: ~4.1 MB

### Compilation commands
```powershell
# Build debug
cargo build

# Build release
cargo build --release

# Run tests
cargo test

# Clippy
cargo clippy -- -D warnings

# Format
cargo fmt
```

## Architecture

```
CLI (clap) → Commands → Core Engine → Shared Layer (types, storage, TLS)
```

### Directory structure
```
src/
├── main.rs                    # Entry point, CLI dispatch, banner
├── lib.rs                     # Re-exports (pub mod cli/commands/core/output/shared)
├── cli/                       # clap argument definitions
│   ├── mod.rs                 # Cli struct, Commands enum
│   ├── proxy.rs               # ProxyArgs
│   ├── repeater.rs            # RepeaterArgs
│   ├── intruder.rs            # IntruderArgs
│   ├── scan.rs                # ScanArgs
│   ├── decoder.rs             # DecoderArgs, DecodeMode (clap::ValueEnum)
│   ├── report.rs              # ReportArgs, ReportFormat
│   └── config.rs              # ConfigArgs, ConfigAction
├── commands/                  # Command handlers (one per subcommand)
│   ├── mod.rs
│   ├── proxy.rs               # execute(args) → runs proxy
│   ├── repeater.rs            # execute(args) → sends single request
│   ├── intruder.rs            # execute(args) → runs attack
│   ├── scan.rs                # execute(args) → runs scan
│   ├── decoder.rs             # execute(args) → encode/decode
│   ├── report.rs              # execute(args) → generates report
│   └── config.rs              # execute(args) → show/init/validate config
├── core/                      # Engine implementations
│   ├── mod.rs
│   ├── proxy/                 # MITM proxy
│   │   ├── mod.rs
│   │   ├── mitm.rs            # TLS interception, cert generation (rcgen)
│   │   ├── handler.rs         # Request/Response handling + forwarding
│   │   ├── connector.rs       # Upstream connection (reqwest-based)
│   │   ├── filters.rs         # RequestFilter/ResponseFilter traits
│   │   └── cert_installer.rs  # CA cert install scripts (Linux/Windows)
│   ├── repeater/              # Manual request re-send
│   │   ├── mod.rs
│   │   ├── builder.rs         # RequestBuilder (fluent API)
│   │   └── sender.rs          # RequestSender (delegates to SharedHttpClient)
│   ├── intruder/              # Automated fuzzing
│   │   ├── mod.rs
│   │   ├── payload_generator.rs  # PayloadSource, PayloadGenerator
│   │   ├── attack_modes.rs    # Sniper, BatteringRam, Pitchfork, ClusterBomb
│   │   ├── runner.rs          # IntruderRunner (parallel execution)
│   │   └── result_analyzer.rs # IntruderResult, Anomaly, AttackStats
│   ├── scanner/               # Vulnerability scanning
│   │   ├── mod.rs
│   │   ├── engine.rs          # ScanEngine, ScanResult
│   │   ├── findings.rs        # Finding, VulnerabilityType, Severity, Confidence, Evidence
│   │   └── checks/
│   │       ├── mod.rs         # VulnerabilityCheck trait, CheckRegistry
│   │       ├── xss.rs         # XssCheck (reflected XSS detection)
│   │       ├── sqli.rs        # SqlInjectionCheck (error/blind/time-based)
│   │       ├── redirect.rs    # OpenRedirectCheck
│   │       ├── headers.rs     # SecurityHeadersCheck
│   │       └── info_disc.rs   # InfoDisclosureCheck (files, headers, errors)
│   └── decoder/               # Encoding/decoding
│       ├── mod.rs
│       └── encodings.rs       # URL, Base64, HTML, Hex, UTF-8 decode/encode
├── shared/                    # Shared types and utilities
│   ├── mod.rs                 # Re-exports: DecodeMode, BurpError, BurpResult, SharedHttpClient
│   ├── http_types.rs          # HttpRequest, HttpResponse, HttpFlow, HttpMethod, etc.
│   ├── http_client.rs         # SharedHttpClient (unified HTTP client for repeater/intruder)
│   ├── tls.rs                 # TlsManager (CA + cert generation, cert cache)
│   ├── storage.rs             # ProjectStorage (sled DB: flows, findings, config trees)
│   ├── config.rs              # BurpConfig, ProxyConfig, ScannerConfig, IntruderConfig, etc.
│   ├── error.rs               # BurpError enum (thiserror), BurpResult type alias
│   ├── scope.rs               # Scope (in_scope/out_of_scope entries, is_in_scope check)
│   ├── report.rs              # HTML/Markdown report generation
│   ├── decode_mode.rs         # DecodeMode enum (Url, Base64, Html, Hex, Utf8)
│   ├── text_utils.rs          # extract_context() — shared context extraction
│   └── test_utils.rs          # #[cfg(test)] make_finding(), make_request(), make_response()
└── output/                    # Terminal/JSON output formatting
    ├── mod.rs
    ├── terminal.rs            # Re-exports from sub-modules + severity_color()
    ├── scan_display.rs        # Scan output (banner, progress, summary)
    ├── finding_display.rs     # Finding display (list, detailed)
    ├── flow_display.rs        # HTTP flow display (request, response)
    ├── intruder_display.rs    # Intruder results display
    ├── messages.rs            # print_info, print_success, print_warning, print_error
    └── json.rs                # JsonOutput, scan_result_to_json, intruder_result_to_json
```

### Tests structure
```
tests/
├── e2e/main.rs               # E2E CLI tests (assert_cmd)
├── integration/              # Integration tests
│   ├── scanner/
│   │   └── main.rs
│   ├── http_client/
│   │   └── main.rs
│   └── ...
└── property/
    └── http_types.rs          # Property-based tests (proptest)
```

**IMPORTANT**: Cargo requires `tests/<name>/main.rs` (NOT `mod.rs`) for directory-based integration test targets.

## Key Type Signatures

These types and their exact fields are the project's API contract. Do not change them without updating all dependent code.

### HttpRequest
```rust
pub struct HttpRequest {
    pub id: FlowId,           // FlowId = Uuid
    pub method: HttpMethod,
    pub url: url::Url,
    pub headers: HashMap<String, String>,
    pub body: Option<Bytes>,
    pub timestamp: DateTime<Utc>,
    pub source: RequestSource,
}
```

### HttpResponse
```rust
pub struct HttpResponse {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub body: Option<Bytes>,
    pub timestamp: DateTime<Utc>,
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
}
```

**NO `status_text` field.** Display uses format like `200 OK` manually.

### HttpFlow
```rust
pub struct HttpFlow {
    pub id: FlowId,
    pub request: HttpRequest,
    pub response: Option<HttpResponse>,
    pub elapsed_ms: Option<u64>,
    pub tags: Vec<String>,
    pub notes: Option<String>,
}
```

### Finding
```rust
pub struct Finding {
    pub id: FindingId,
    pub vulnerability_type: VulnerabilityType,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub description: String,
    pub url: String,
    pub parameter: Option<String>,
    pub evidence: Evidence,
    pub remediation: String,
    pub references: Vec<String>,
    pub timestamp: DateTime<Utc>,
    pub cvss_score: Option<f64>,
    pub cwe_id: Option<String>,
}
```

### VulnerabilityType variants
```rust
pub enum VulnerabilityType {
    XssReflected,
    XssStored,
    XssDom,
    SqlInjection,
    SqlInjectionBlind,
    SqlInjectionTime,
    OpenRedirect,
    MissingSecurityHeader,
    InformationDisclosure,
    DirectoryListing,
    BackupFileExposed,
    DebugModeEnabled,
    SensitiveDataExposure,
}
```

### Severity
```rust
pub enum Severity { Critical, High, Medium, Low, Info }
```
- Display returns: `"CRITICAL"`, `"HIGH"`, `"MEDIUM"`, `"LOW"`, `"INFO"` (all caps)
- Manual `Ord` impl with `rank()` method (Critical=5, High=4, Medium=3, Low=2, Info=1)
- Imported from `core::scanner::findings` (single source, also used in intruder)

### DecodeMode
```rust
pub enum DecodeMode { Url, Base64, Html, Hex, Utf8 }
```
- Defined in `shared::decode_mode`
- `cli/decoder.rs` implements `clap::ValueEnum` for it
- `core/decoder/encodings.rs` imports from `shared::decode_mode`

### ScannerConfig
```rust
pub struct ScannerConfig {
    pub max_concurrent_requests: usize,
    pub timeout_ms: u64,
    pub user_agent: String,
    pub follow_redirects: bool,
    pub max_redirect_depth: u32,
    pub enabled_checks: Vec<String>,
}
```
- Plain struct, no `Default` impl, no `new()` method
- `ScanEngine::scan()` takes single `target_url: &str`

### ProxyConfig
```rust
pub struct ProxyConfig {
    pub listen_addr: String,
    pub listen_port: u16,
    pub upstream_proxy: Option<String>,
    pub intercept_requests: bool,
    pub intercept_responses: bool,
    pub max_connections: usize,
    pub timeout_ms: u64,
}
```
- No `Default` impl

### ConfigAction enum
```rust
pub enum ConfigAction { Show, Init { output }, Validate { file } }
```
- NO `Paths` variant

## API Constraints & Gotchas

### rcgen 0.13
- No `subject()` method on CertificateParams
- CA subject stored as `ca_subject: String` field in TlsManager
- `IsCa::Ca(BasicConstraints::Unconstrained)` for CA certs

### TlsManager
- Generates `ServerConfig` (for accepting TLS as server — MITM side)
- Outbound clients use `ClientConfig` with `webpki_roots::TLS_SERVER_ROOTS`

### reqwest 0.12
- `ClientBuilder::redirect()` for redirect policy
- `.send().await` then `.text().await`

### Intruder marker
- Uses `[*]` ASCII (NOT `§` — 2 bytes UTF-8, gets percent-encoded by `Url::parse`)

### Severity Display
- Always returns ALL CAPS: `"CRITICAL"`, `"HIGH"`, `"MEDIUM"`, `"LOW"`, `"INFO"`

### `escape_html()`
- Must be applied to ALL user data in HTML reports

### TLS crypto provider
```toml
rustls = { version = "0.23", default-features = false, features = ["ring", "std", "logging", "tls12"] }
tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "logging", "tls12"] }
```

## Testing

### Test stats
- **628 tests** passing (581 unit + 17 e2e + 14 integration + 16 property)
- **0 clippy warnings**
- Release build succeeds (~4.1 MB)

### Running tests
```bash
cargo test --lib              # Unit tests
cargo test --test e2e         # E2E tests (requires running binary)
cargo test --test integration # Integration tests
cargo test --test property    # Property-based tests
cargo test                    # All tests
```

### Test conventions
- Unit tests in `#[cfg(test)] mod tests` inside each source file
- Test utilities in `src/shared/test_utils.rs` (`#[cfg(test)]`)
- `make_finding(severity, vuln_type)` — creates a test Finding
- `make_request(url)` — creates a test HttpRequest
- `make_response(status)` — creates a test HttpResponse

### Makefile targets
- `make test` — runs all tests
- `make test-unit` — unit tests only
- `make test-integration` — integration tests only
- `make test-property` — property tests only
- `make test-e2e` — E2E tests only
- `make test-all` — all test categories
- `make test-coverage` — coverage report (cargo-tarpaulin)
- `make fmt` — format check
- `make clippy` — clippy lint
- `make bench` — benchmarks
- `make build-release` — release build
- `make help` — show all targets

## Dependencies

### Key runtime dependencies
- `tokio` (full), `hyper` 1.x (full), `hyper-util` (full), `http-body-util`
- `rustls` 0.23 (ring), `rcgen` 0.13, `tokio-rustls` 0.26
- `clap` 4 (derive), `clap_complete` 4
- `reqwest` 0.12 (json, rustls-tls) — for scanner HTTP requests
- `sled` 0.34 — embedded database
- `serde`, `serde_json`, `toml` 0.8
- `colored` 2, `indicatif` 0.17, `console` 0.15
- `tracing`, `tracing-subscriber`
- `thiserror` 1, `anyhow` 1
- `url` 2 (serde), `uuid` 1 (v4, serde), `chrono` 0.4 (serde)
- `base64` 0.22, `hex` 0.4, `regex` 1, `rand` 0.8, `futures` 0.3
- `async-trait`, `dirs` 5, `urlencoding` 2, `parking_lot` 0.12

### Dev dependencies
- `mockall` 0.12, `proptest` 1, `tempfile` 3
- `assert_cmd` 2, `predicates` 3, `wiremock` 0.6
- `tokio-test`, `criterion` 0.5 (html_reports)

## Code Conventions

1. **Naming**: `snake_case` for variables/functions, `PascalCase` for types
2. **Errors**: `thiserror` for typed errors, `anyhow` in binary
3. **Async**: All I/O is async with tokio, never blocking in runtime
4. **Testing**: Each module has tests in same file (`#[cfg(test)]`)
5. **Documentation**: All public items have `/// doc comments`
6. **Clippy**: `#![deny(clippy::all, clippy::pedantic)]`
7. **Format**: `cargo fmt` before every commit
8. **Comments**: No comments unless explicitly asked

## Phases Completed

| Phase | Description | Status |
|-------|-------------|--------|
| 1 | Architecture & Scaffolding (138 tests) | ✅ Done |
| 2 | Proxy MITM/TLS (37 tests) | ✅ Done |
| 3 | Repeater + Intruder (98 tests) | ✅ Done |
| 4 | Scanner (208 tests) | ✅ Done |
| 5 | UI/Reporting (53 tests, 534 total) | ✅ Done |
| 6 | Testing Completo (581 tests, 0 clippy) | ✅ Done |
| 7 | Modularization & Refactoring (598 tests) | ✅ Done |
| 8 | Scanner Improvements v2 (571 tests, 0 clippy) | ✅ Done |
| 9 | Crawler, POST body testing, FP reduction (628 tests, 0 clippy) | ✅ Done |
| 10 | Documentation & v1.0 publication | 🔄 In Progress |

## Post-MVP Roadmap

- WebSocket interception
- HTTP/3 (QUIC) support
- Plugin system (WASM or dynamic loading)
- Collaborator/OAST integration
- Session handling (macros, cookie jars)
- Comparer tool (response diff)
- Full Decoder tool

---

*Last updated: 2026-08-30*
