# Burpi

Open-source CLI web security testing toolkit — the multiplatform alternative to Burp Suite Professional.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Rust](https://img.shields.io/badge/Rust-2021-blue.svg)](https://www.rust-lang.org/)

## What is Burpi?

Burpi is a command-line web security testing tool written in Rust. It provides the core functionality of Burp Suite Professional — **proxy, repeater, intruder, and scanner** — in a single, fast, cross-platform binary.

### Why Burpi?

| Tool | Limitation |
|------|-----------|
| Burp Suite Pro | $499/year per user |
| OWASP ZAP | Heavy Java GUI, not CLI-first |
| mitmproxy | Focused on dev/debug, not security testing |
| Nuclei | Templates only, no manual proxy |
| Caido | Not fully open-source |

**Burpi fills the gap**: Proxy MITM + Repeater + Intruder + automated Scanner, all from CLI, in a single Rust binary (~4 MB).

## Features

### Proxy (MITM)
- HTTP and HTTPS interception with dynamic certificate generation
- Per-host TLS certificates signed by a local CA
- Request/response filtering and modification
- Traffic logging and history storage (sled DB)

### Repeater
- Build and send custom HTTP requests
- Support for all HTTP methods, headers, and bodies
- Raw HTTP request parsing
- Response display with timing information

### Intruder
- 4 attack modes: **Sniper**, **Battering Ram**, **Pitchfork**, **Cluster Bomb**
- Payload sources: wordlists, inline lists, numeric ranges
- Concurrent execution with rate limiting
- Anomaly detection (status changes, length changes, time anomalies)

### Scanner
- **XSS** detection (reflected, with 12+ payload variants)
- **SQL Injection** (error-based, blind, time-based)
- **Open Redirect** (9 redirect payloads, 18 common parameters)
- **Security Headers** audit (HSTS, CSP, X-Frame-Options, etc.)
- **Information Disclosure** (exposed files, version leaks, debug output)
- Extensible check system (trait-based)

### Decoder
- URL encoding/decoding
- Base64 encoding/decoding
- HTML entity encoding/decoding
- Hex encoding/decoding
- UTF-8 escape sequence decoding
- Double-decode support

### Reporter
- HTML reports with dark theme
- Markdown reports
- JSON structured output
- Terminal colored output

## Installation

### From source

```bash
# Install Rust (if not already installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Clone the repository
git clone https://github.com/Pabl0l/burpi.git
cd burpi

# Build release binary
cargo build --release

# The binary will be at target/release/burpi
# Copy it to your PATH
cp target/release/burpi /usr/local/bin/
```

### Pre-built binaries

Download the latest release from [GitHub Releases](https://github.com/Pabl0l/burpi/releases).

## Usage

### Proxy

```bash
# Start proxy on default port 8080
burpi proxy

# Custom listen address and port
burpi proxy --listen 0.0.0.0 --port 9090

# Use with curl
curl -x http://127.0.0.1:8080 https://example.com

# Use with browser
# Configure proxy: 127.0.0.1:8080
```

### Repeater

```bash
# Simple GET request
burpi repeater --target https://example.com/api/users

# POST with JSON body
burpi repeater \
  --target https://example.com/api/login \
  --method POST \
  --header "Content-Type: application/json" \
  --data '{"username":"admin","password":"test"}'

# Custom timeout
burpi repeater --target https://example.com --timeout 30000
```

### Intruder

```bash
# Sniper mode with inline payloads
burpi intruder \
  --target "https://example.com/search?q=[*]" \
  --payloads "admin,test,1337,root" \
  --mode sniper

# With wordlist
burpi intruder \
  --target "https://example.com/api/users?id=[*]" \
  --wordlist /usr/share/wordlists/rockyou.txt \
  --mode sniper \
  --threads 10 \
  --output results.json

# Cluster bomb (multiple positions)
burpi intruder \
  --target "https://example.com/login?user=[*]&pass=[*]" \
  --payloads "admin,root" \
  --wordlist /usr/share/wordlists passwords.txt \
  --mode cluster-bomb
```

### Scanner

```bash
# Full scan
burpi scan --target https://example.com

# Specific checks only
burpi scan --target https://example.com --checks xss,sqli,headers

# With output
burpi scan --target https://example.com --output findings.json

# Custom concurrency
burpi scan --target https://example.com --concurrency 20
```

### Decoder

```bash
# URL decode
burpi decoder --mode url --input "%3Cscript%3Ealert(1)%3C/script%3E"

# Base64 decode
burpi decoder --mode base64 --input "SGVsbG8gV29ybGQ="

# HTML decode
burpi decoder --mode html --input "&lt;script&gt;alert(1)&lt;/script&gt;"

# Hex decode
burpi decoder --mode hex --input "48656c6c6f"

# Encode (use --decode flag)
burpi decoder --mode url --input "<script>alert(1)</script>" --decode
```

### Reporter

```bash
# Generate HTML report
burpi report --input findings.json --format html --output report.html

# Generate Markdown report
burpi report --input findings.json --format markdown --output report.md

# Filter by severity
burpi report --input findings.json --severity high --format html
```

### Config

```bash
# Show default configuration
burpi config show

# Generate config file
burpi config init --output burpi.toml

# Validate config file
burpi config validate --file burpi.toml
```

## Building

### Requirements

- Rust 2021 edition (stable)
- On Windows: Visual Studio Build Tools 2022

### Build commands

```bash
# Debug build
cargo build

# Release build (optimized, ~4MB binary)
cargo build --release

# Run tests (598 tests)
cargo test

# Lint
cargo clippy -- -D warnings

# Format
cargo fmt

# Cross-compile for Linux
rustup target add x86_64-unknown-linux-gnu
cross build --release --target x86_64-unknown-linux-gnu
```

### Make targets

```bash
make help          # Show all targets
make test          # Run all tests
make test-unit     # Unit tests only
make test-e2e      # E2E tests only
make clippy        # Lint
make fmt           # Format check
make bench         # Benchmarks
make build-release # Release build
```

## Architecture

```
CLI (clap) → Commands → Core Engine → Shared Layer (types, storage, TLS)
```

- **cli/**: clap argument definitions
- **commands/**: Command handlers (one per subcommand)
- **core/**: Engine implementations (proxy, repeater, intruder, scanner, decoder)
- **shared/**: Types, storage, TLS, config, errors
- **output/**: Terminal and JSON output formatting

## Testing

Burpi has **598 tests** across four categories:

- **Unit tests** (551): Per-module tests in `#[cfg(test)]` blocks
- **E2E tests** (17): CLI integration tests with `assert_cmd`
- **Integration tests** (14): Service-level tests with `wiremock`
- **Property tests** (16): Fuzz testing with `proptest`

```bash
cargo test                    # Run all
cargo test --lib              # Unit only
cargo test --test e2e         # E2E only
cargo test --test integration # Integration only
cargo test --test property    # Property only
```

## Roadmap

### Completed
- [x] Proxy MITM with TLS interception
- [x] Repeater with request builder
- [x] Intruder with 4 attack modes
- [x] Scanner (XSS, SQLi, Open Redirect, Headers, Info Disclosure)
- [x] Decoder (URL, Base64, HTML, Hex, UTF-8)
- [x] Reporter (HTML, Markdown, JSON)
- [x] 598 tests, 0 clippy warnings
- [x] Modularized architecture

### Planned
- [ ] WebSocket interception
- [ ] HTTP/3 (QUIC) support
- [ ] Plugin system (WASM)
- [ ] Collaborator/OAST integration
- [ ] Session handling (macros, cookie jars)
- [ ] Comparer tool (response diff)

## Contributing

Contributions are welcome! Please follow the existing code style and ensure all tests pass before submitting a PR.

```bash
# Before committing
cargo fmt
cargo clippy -- -D warnings
cargo test
```

## License

MIT License. See [LICENSE](LICENSE) for details.

## Acknowledgments

Built with Rust and the amazing open-source ecosystem: tokio, hyper, rustls, rcgen, clap, sled, reqwest, and more.
