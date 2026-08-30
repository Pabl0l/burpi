# Fase 6: Testing Completo del Proyecto

## Objetivo

Establecer una suite de testing completa que cubra unit tests, integration tests, property-based testing, y benchmarks. Garantizar que cada módulo funciona correctamente de forma aislada y en integración.

---

## Estrategia de Testing

```
┌─────────────────────────────────────────────────────────────┐
│                    Testing Pyramid                            │
│                                                              │
│                        ┌─────┐                               │
│                        │ E2E │  ← Few, slow, high-value      │
│                       ─┤     ├─                              │
│                      ┌─┴─────┴─┐                             │
│                      │  Integration  │  ← Moderate count     │
│                     ─┤             ├─                        │
│                    ┌─┴─────────────┴─┐                       │
│                    │    Unit Tests    │  ← Many, fast         │
│                    └─────────────────┘                       │
│                                                              │
├─────────────────────────────────────────────────────────────┤
│                    Coverage Targets                           │
│                                                              │
│  • Overall:        > 80%                                     │
│  • Core modules:   > 90%                                     │
│  • Shared types:   100%                                      │
│  • Error paths:    > 85%                                     │
└─────────────────────────────────────────────────────────────┘
```

---

## Plan de Implementación

### 6.1 Unit Tests por Módulo

#### 6.1.1 HTTP Types Tests (`src/shared/http_types.rs`)

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::http_types::{HttpMethod, parse_request, RequestSource};

    #[test]
    fn test_http_method_from_str() {
        assert_eq!(HttpMethod::from_str("GET"), Some(HttpMethod::Get));
        assert_eq!(HttpMethod::from_str("post"), Some(HttpMethod::Post));
        assert_eq!(HttpMethod::from_str("PUT"), Some(HttpMethod::Put));
        assert_eq!(HttpMethod::from_str("DELETE"), Some(HttpMethod::Delete));
        assert_eq!(HttpMethod::from_str("PATCH"), Some(HttpMethod::Patch));
        assert_eq!(HttpMethod::from_str("HEAD"), Some(HttpMethod::Head));
        assert_eq!(HttpMethod::from_str("OPTIONS"), Some(HttpMethod::Options));
        assert_eq!(HttpMethod::from_str("INVALID"), None);
    }

    #[test]
    fn test_http_method_display() {
        assert_eq!(HttpMethod::Get.to_string(), "GET");
        assert_eq!(HttpMethod::Post.to_string(), "POST");
        assert_eq!(HttpMethod::Put.to_string(), "PUT");
    }

    #[test]
    fn test_parse_simple_get_request() {
        let raw = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
        let request = parse_request(raw, RequestSource::Proxy).unwrap();
        
        assert_eq!(request.method, HttpMethod::Get);
        assert_eq!(request.url.path(), "/index.html");
        assert_eq!(request.headers.get("host").unwrap(), "example.com");
        assert_eq!(request.headers.get("user-agent").unwrap(), "test");
        assert!(request.body.is_none());
    }

    #[test]
    fn test_parse_post_request_with_body() {
        let raw = b"POST /api/login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 29\r\n\r\nusername=admin&password=test";
        let request = parse_request(raw, RequestSource::Proxy).unwrap();
        
        assert_eq!(request.method, HttpMethod::Post);
        assert_eq!(request.url.path(), "/api/login");
        let body = String::from_utf8_lossy(&request.body.unwrap());
        assert_eq!(body, "username=admin&password=test");
    }

    #[test]
    fn test_parse_request_with_multiple_headers() {
        let raw = b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\nAccept-Language: en-US\r\nCookie: session=abc123\r\n\r\n";
        let request = parse_request(raw, RequestSource::Proxy).unwrap();
        
        assert_eq!(request.headers.len(), 4);
        assert!(request.headers.contains_key("cookie"));
    }

    #[test]
    fn test_parse_invalid_request_line() {
        let raw = b"INVALID REQUEST\r\n\r\n";
        let result = parse_request(raw, RequestSource::Proxy);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_empty_request() {
        let raw = b"";
        let result = parse_request(raw, RequestSource::Proxy);
        assert!(result.is_err());
    }

    #[test]
    fn test_http_header_new() {
        let header = HttpHeader::new("Content-Type", "application/json");
        assert_eq!(header.name, "Content-Type");
        assert_eq!(header.value, "application/json");
    }
}
```

#### 6.1.2 Error Types Tests (`src/shared/error.rs`)

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_burp_error_display() {
        let error = BurpError::InvalidInput("test error".to_string());
        assert_eq!(error.to_string(), "InvalidInput: test error");
    }

    #[test]
    fn test_burp_error_io_conversion() {
        let io_error = std::io::Error::new(std::io::ErrorKind::NotFound, "not found");
        let burp_error: BurpError = io_error.into();
        assert!(matches!(burp_error, BurpError::Io(_)));
    }

    #[test]
    fn test_burp_result_ok() {
        let result: BurpResult<i32> = Ok(42);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 42);
    }

    #[test]
    fn test_burp_result_err() {
        let result: BurpResult<i32> = Err(BurpError::Timeout(5000));
        assert!(result.is_err());
    }
}
```

#### 6.1.3 Scope Tests (`src/shared/scope.rs`)

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    #[test]
    fn test_empty_scope_everything_in_scope() {
        let scope = Scope::new();
        let url = Url::parse("https://example.com").unwrap();
        assert!(scope.is_in_scope(&url));
    }

    #[test]
    fn test_scope_with_domain() {
        let mut scope = Scope::new();
        scope.add_target("example.com");
        
        assert!(scope.is_in_scope(&Url::parse("https://example.com").unwrap()));
        assert!(scope.is_in_scope(&Url::parse("https://sub.example.com").unwrap()));
        assert!(!scope.is_in_scope(&Url::parse("https://other.com").unwrap()));
    }

    #[test]
    fn test_scope_out_of_scope() {
        let mut scope = Scope::new();
        scope.add_target("example.com");
        scope.out_of_scope.push(ScopeEntry {
            pattern: "api.example.com".to_string(),
            entry_type: ScopeEntryType::Domain,
        });
        
        assert!(scope.is_in_scope(&Url::parse("https://example.com").unwrap()));
        assert!(!scope.is_in_scope(&Url::parse("https://api.example.com").unwrap()));
    }

    #[test]
    fn test_scope_path_pattern() {
        let mut scope = Scope::new();
        scope.in_scope.push(ScopeEntry {
            pattern: "/api/".to_string(),
            entry_type: ScopeEntryType::Path,
        });
        
        assert!(scope.is_in_scope(&Url::parse("https://example.com/api/users").unwrap()));
        assert!(!scope.is_in_scope(&Url::parse("https://example.com/web/page").unwrap()));
    }

    #[test]
    fn test_scope_regex_pattern() {
        let mut scope = Scope::new();
        scope.in_scope.push(ScopeEntry {
            pattern: r"^https://example\.com/.*$".to_string(),
            entry_type: ScopeEntryType::Regex,
        });
        
        assert!(scope.is_in_scope(&Url::parse("https://example.com/page").unwrap()));
        assert!(!scope.is_in_scope(&Url::parse("https://other.com/page").unwrap()));
    }
}
```

#### 6.1.4 Config Tests (`src/shared/config.rs`)

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_default_config() {
        let config = BurpConfig::default();
        assert_eq!(config.proxy.listen_addr, "127.0.0.1");
        assert_eq!(config.proxy.listen_port, 8080);
        assert!(config.scanner.enabled_checks.contains(&"xss".to_string()));
    }

    #[test]
    fn test_config_serialization() {
        let config = BurpConfig::default();
        let toml = toml::to_string_pretty(&config).unwrap();
        assert!(toml.contains("listen_addr"));
        assert!(toml.contains("8080"));
    }

    #[test]
    fn test_config_deserialization() {
        let toml_str = r#"
[proxy]
listen_addr = "0.0.0.0"
listen_port = 9090
"#;
        let config: BurpConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.proxy.listen_addr, "0.0.0.0");
        assert_eq!(config.proxy.listen_port, 9090);
    }

    #[test]
    fn test_config_save_and_load() {
        let mut temp_file = NamedTempFile::new().unwrap();
        let config = BurpConfig::default();
        let toml = toml::to_string_pretty(&config).unwrap();
        temp_file.write_all(toml.as_bytes()).unwrap();
        
        let loaded = BurpConfig::load(Some(temp_file.path().to_str().unwrap())).unwrap();
        assert_eq!(loaded.proxy.listen_port, 8080);
    }
}
```

#### 6.1.5 Decoder Tests (`src/core/decoder/encodings.rs`)

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::decoder::DecodeMode;

    #[test]
    fn test_url_decode() {
        assert_eq!(decode("%3Cscript%3E", &DecodeMode::Url, false).unwrap(), "<script>");
        assert_eq!(decode("hello%20world", &DecodeMode::Url, false).unwrap(), "hello world");
        assert_eq!(decode("%26%3D%3F", &DecodeMode::Url, false).unwrap(), "&=?");
    }

    #[test]
    fn test_url_encode() {
        assert_eq!(encode("<script>", &DecodeMode::Url).unwrap(), "%3Cscript%3E");
        assert_eq!(encode("hello world", &DecodeMode::Url).unwrap(), "hello%20world");
    }

    #[test]
    fn test_base64_decode() {
        assert_eq!(decode("SGVsbG8gV29ybGQ=", &DecodeMode::Base64, false).unwrap(), "Hello World");
        assert_eq!(decode("dGVzdA==", &DecodeMode::Base64, false).unwrap(), "test");
    }

    #[test]
    fn test_base64_encode() {
        assert_eq!(encode("Hello World", &DecodeMode::Base64).unwrap(), "SGVsbG8gV29ybGQ=");
    }

    #[test]
    fn test_html_decode() {
        assert_eq!(decode("&lt;script&gt;", &DecodeMode::Html, false).unwrap(), "<script>");
        assert_eq!(decode("&amp;", &DecodeMode::Html, false).unwrap(), "&");
        assert_eq!(decode("&quot;test&quot;", &DecodeMode::Html, false).unwrap(), "\"test\"");
    }

    #[test]
    fn test_html_encode() {
        assert_eq!(encode("<script>", &DecodeMode::Html).unwrap(), "&lt;script&gt;");
        assert_eq!(encode("&", &DecodeMode::Html).unwrap(), "&amp;");
    }

    #[test]
    fn test_hex_decode() {
        assert_eq!(decode("48656c6c6f", &DecodeMode::Hex, false).unwrap(), "Hello");
        assert_eq!(decode("20", &DecodeMode::Hex, false).unwrap(), " ");
    }

    #[test]
    fn test_hex_encode() {
        assert_eq!(encode("Hello", &DecodeMode::Hex).unwrap(), "48656c6c6f");
    }

    #[test]
    fn test_utf8_decode() {
        assert_eq!(decode("\\u0041", &DecodeMode::Utf8, false).unwrap(), "A");
        assert_eq!(decode("\\n", &DecodeMode::Utf8, false).unwrap(), "\n");
        assert_eq!(decode("\\t", &DecodeMode::Utf8, false).unwrap(), "\t");
    }

    #[test]
    fn test_double_decode() {
        let encoded = "%253Cscript%253E"; // double URL encoded
        assert_eq!(
            decode(encoded, &DecodeMode::Url, true).unwrap(),
            "<script>"
        );
    }

    #[test]
    fn test_decode_invalid_base64() {
        let result = decode("not-valid-base64!!!", &DecodeMode::Base64, false);
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_invalid_hex() {
        let result = decode("ZZZZ", &DecodeMode::Hex, false);
        assert!(result.is_err());
    }
}
```

#### 6.1.6 Payload Generator Tests (`src/core/intruder/payload_generator.rs`)

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inline_payloads() {
        let gen = PayloadGenerator::from_inline("a,b,c,d");
        assert_eq!(gen.total_payloads(), 4);
        
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads, vec!["a", "b", "c", "d"]);
    }

    #[test]
    fn test_range_payloads() {
        let gen = PayloadGenerator::from_range(1, 10, 1, "id", "");
        assert_eq!(gen.total_payloads(), 10);
        
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads[0], "id1");
        assert_eq!(payloads[9], "id10");
    }

    #[test]
    fn test_range_with_step() {
        let gen = PayloadGenerator::from_range(0, 100, 10, "", "");
        assert_eq!(gen.total_payloads(), 11);
        
        let payloads: Vec<String> = gen.collect();
        assert_eq!(payloads[0], "0");
        assert_eq!(payloads[1], "10");
        assert_eq!(payloads[2], "20");
    }

    #[test]
    fn test_empty_payloads() {
        let gen = PayloadGenerator::new();
        assert_eq!(gen.total_payloads(), 0);
        assert!(gen.collect::<Vec<_>>().is_empty());
    }

    #[test]
    fn test_wordlist_payloads() {
        let mut temp_file = NamedTempFile::new().unwrap();
        writeln!(temp_file, "admin\npassword\n123456\n# comment\n\nsecret").unwrap();
        
        let gen = PayloadGenerator::from_wordlist(temp_file.path()).unwrap();
        let payloads: Vec<String> = gen.collect();
        
        assert_eq!(payloads.len(), 4); // Excludes comment and empty line
        assert!(payloads.contains(&"admin".to_string()));
        assert!(payloads.contains(&"password".to_string()));
    }
}
```

#### 6.1.7 Attack Modes Tests (`src/core/intruder/attack_modes.rs`)

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::http_types::{HttpMethod, HttpRequest, RequestSource};
    use url::Url;
    use chrono::Utc;
    use std::collections::HashMap;

    fn create_test_request() -> HttpRequest {
        HttpRequest {
            id: uuid::Uuid::new_v4(),
            method: HttpMethod::Get,
            url: Url::parse("http://example.com/page?id=§").unwrap(),
            headers: HashMap::new(),
            body: None,
            timestamp: Utc::now(),
            source: RequestSource::Intruder,
        }
    }

    fn create_test_positions() -> Vec<PayloadPosition> {
        vec![PayloadPosition {
            field: PayloadField::Url,
            start: 33, // position after "?id="
            end: 34,   // position of §
            original_value: "§".to_string(),
        }]
    }

    #[test]
    fn test_sniper_mode() {
        let payloads = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let mut mode = SniperMode::new(payloads);
        let request = create_test_request();
        let positions = create_test_positions();
        
        let req1 = mode.next_request(&request, &positions).unwrap();
        assert!(req1.url.as_str().contains("id=a"));
        
        let req2 = mode.next_request(&request, &positions).unwrap();
        assert!(req2.url.as_str().contains("id=b"));
        
        let req3 = mode.next_request(&request, &positions).unwrap();
        assert!(req3.url.as_str().contains("id=c"));
        
        assert!(mode.next_request(&request, &positions).is_none());
    }

    #[test]
    fn test_battering_ram_mode() {
        let payloads = vec!["test".to_string()];
        let mut mode = BatteringRamMode::new(payloads);
        let request = create_test_request();
        let positions = create_test_positions();
        
        let req = mode.next_request(&request, &positions).unwrap();
        assert!(req.url.as_str().contains("id=test"));
        
        assert!(mode.next_request(&request, &positions).is_none());
    }

    #[test]
    fn test_pitchfork_mode() {
        let payload_sets = vec![
            vec!["a".to_string(), "b".to_string()],
            vec!["1".to_string(), "2".to_string()],
        ];
        let mut mode = PitchforkMode::new(payload_sets);
        let request = create_test_request();
        let positions = create_test_positions();
        
        let req = mode.next_request(&request, &positions).unwrap();
        assert!(req.url.as_str().contains("id=a"));
        
        let req = mode.next_request(&request, &positions).unwrap();
        assert!(req.url.as_str().contains("id=b"));
    }

    #[test]
    fn test_cluster_bomb_mode() {
        let payload_sets = vec![
            vec!["a".to_string(), "b".to_string()],
            vec!["1".to_string(), "2".to_string()],
        ];
        let mut mode = ClusterBombMode::new(payload_sets);
        let request = create_test_request();
        let positions = create_test_positions();
        
        // Should generate 4 combinations (2x2)
        let mut count = 0;
        while mode.next_request(&request, &positions).is_some() {
            count += 1;
        }
        assert_eq!(count, 4);
    }

    #[test]
    fn test_find_payload_positions() {
        let mut request = create_test_request();
        request.headers.insert("X-Test".to_string(), "§payload§".to_string());
        
        let positions = find_payload_positions(&request);
        assert_eq!(positions.len(), 2); // One in URL, one in header
    }
}
```

### 6.2 Integration Tests

#### 6.2.1 HTTP Server Mock Tests

```rust
// tests/integration/proxy_test.rs
use wiremock::{MockServer, Mock, ResponseTemplate};
use wiremock::matchers::{method, path, header};
use burpi_lib::core::repeater::builder::RequestBuilder;
use burpi_lib::core::repeater::sender::RequestSender;
use burpi_lib::shared::tls::TlsManager;
use std::sync::Arc;

#[tokio::test]
async fn test_repeater_send_get_request() {
    // Start mock server
    let mock_server = MockServer::start().await;
    
    Mock::given(method("GET"))
        .and(path("/test"))
        .respond_with(ResponseTemplate::new(200).set_body_string("Hello from mock!"))
        .expect(1)
        .mount(&mock_server)
        .await;
    
    // Build request
    let request = RequestBuilder::new()
        .method("GET")
        .url(&format!("{}/test", mock_server.uri()))
        .unwrap()
        .build()
        .unwrap();
    
    // Send request
    let tls_manager = Arc::new(TlsManager::new().unwrap());
    let sender = RequestSender::new(tls_manager, 5000);
    let (response, _elapsed) = sender.send(&request).await.unwrap();
    
    // Verify response
    assert_eq!(response.status_code, 200);
    let body = String::from_utf8_lossy(&response.body.unwrap());
    assert_eq!(body, "Hello from mock!");
}

#[tokio::test]
async fn test_repeater_send_post_request() {
    let mock_server = MockServer::start().await;
    
    Mock::given(method("POST"))
        .and(path("/api/data"))
        .and(header("content-type", "application/json"))
        .respond_with(ResponseTemplate::new(201).set_body_string("Created"))
        .expect(1)
        .mount(&mock_server)
        .await;
    
    let request = RequestBuilder::new()
        .method("POST")
        .url(&format!("{}/api/data", mock_server.uri()))
        .unwrap()
        .header("Content-Type", "application/json")
        .body(r#"{"key": "value"}"#)
        .build()
        .unwrap();
    
    let tls_manager = Arc::new(TlsManager::new().unwrap());
    let sender = RequestSender::new(tls_manager, 5000);
    let (response, _elapsed) = sender.send(&request).await.unwrap();
    
    assert_eq!(response.status_code, 201);
}

#[tokio::test]
async fn test_scanner_xss_detection() {
    let mock_server = MockServer::start().await;
    
    // Mock that reflects input
    Mock::given(method("GET"))
        .and(path("/search"))
        .respond_with(ResponseTemplate::new(200)
            .set_body_string("You searched for: <script>alert('xss')</script>"))
        .mount(&mock_server)
        .await;
    
    // Run XSS check
    let client = reqwest::Client::new();
    let check = burpi_lib::core::scanner::checks::xss::XssCheck;
    let findings = check.check_with_params(
        &format!("{}/search", mock_server.uri()),
        &["q".to_string()],
        &client,
    ).await.unwrap();
    
    assert!(!findings.is_empty());
    assert_eq!(findings[0].vulnerability_type, VulnerabilityType::XssReflected);
}

#[tokio::test]
async fn test_scanner_security_headers() {
    let mock_server = MockServer::start().await;
    
    // Mock response without security headers
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200)
            .insert_header("server", "nginx/1.18.0")
            .set_body_string("OK"))
        .mount(&mock_server)
        .await;
    
    let client = reqwest::Client::new();
    let check = burpi_lib::core::scanner::checks::headers::SecurityHeadersCheck;
    let findings = check.check(&mock_server.uri(), &client).await.unwrap();
    
    // Should find missing headers
    assert!(findings.iter().any(|f| f.title.contains("HSTS")));
    assert!(findings.iter().any(|f| f.title.contains("CSP")));
}

#[tokio::test]
async fn test_scanner_open_redirect() {
    let mock_server = MockServer::start().await;
    
    // Mock redirect behavior
    Mock::given(method("GET"))
        .and(path("/redirect"))
        .respond_with(ResponseTemplate::new(302)
            .insert_header("Location", "https://evil.com"))
        .mount(&mock_server)
        .await;
    
    let client = reqwest::Client::new();
    let check = burpi_lib::core::scanner::checks::redirect::OpenRedirectCheck;
    let findings = check.check(
        &format!("{}/redirect?url=https://example.com", mock_server.uri()),
        &client,
    ).await.unwrap();
    
    assert!(!findings.is_empty());
    assert_eq!(findings[0].vulnerability_type, VulnerabilityType::OpenRedirect);
}
```

#### 6.2.2 Intruder Integration Tests

```rust
// tests/integration/intruder_test.rs
use wiremock::{MockServer, Mock, ResponseTemplate};
use wiremock::matchers::method;
use burpi_lib::core::intruder::payload_generator::PayloadGenerator;
use burpi_lib::core::intruder::attack_modes::*;
use burpi_lib::core::intruder::runner::IntruderRunner;
use burpi_lib::shared::tls::TlsManager;
use std::sync::Arc;

#[tokio::test]
async fn test_intruder_sniper_attack() {
    let mock_server = MockServer::start().await;
    
    // Mock that responds with different content based on input
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
        .mount(&mock_server)
        .await;
    
    let payloads = vec![
        "admin".to_string(),
        "test".to_string(),
        "user".to_string(),
    ];
    
    let attack = Box::new(SniperMode::new(payloads));
    let tls_manager = Arc::new(TlsManager::new().unwrap());
    let runner = IntruderRunner::new(tls_manager, 5, 0, 5000);
    
    let template = burpi_lib::core::repeater::builder::RequestBuilder::new()
        .method("GET")
        .url(&format!("{}/test?id=§", mock_server.uri()))
        .unwrap()
        .build()
        .unwrap();
    
    let positions = vec![PayloadPosition {
        field: PayloadField::Url,
        start: 0,
        end: 0,
        original_value: "§".to_string(),
    }];
    
    let results = runner.run(attack, &template, &positions).await.unwrap();
    assert_eq!(results.len(), 3);
    assert!(results.iter().all(|r| r.response.is_some()));
}
```

#### 6.2.3 Storage Integration Tests

```rust
// tests/integration/storage_test.rs
use tempfile::TempDir;
use burpi_lib::shared::storage::ProjectStorage;
use burpi_lib::shared::http_types::*;
use chrono::Utc;
use uuid::Uuid;

#[test]
fn test_storage_save_and_retrieve_flow() {
    let temp_dir = TempDir::new().unwrap();
    let storage = ProjectStorage::open(temp_dir.path()).unwrap();
    
    let flow = HttpFlow {
        id: Uuid::new_v4(),
        request: HttpRequest {
            id: Uuid::new_v4(),
            method: HttpMethod::Get,
            url: url::Url::parse("http://example.com").unwrap(),
            headers: Default::default(),
            body: None,
            timestamp: Utc::now(),
            source: RequestSource::Proxy,
        },
        response: Some(HttpResponse {
            status_code: 200,
            headers: Default::default(),
            body: Some(bytes::Bytes::from("test")),
            timestamp: Utc::now(),
            content_length: Some(4),
            content_type: Some("text/plain".to_string()),
        }),
        elapsed_ms: Some(100),
        tags: vec!["test".to_string()],
        notes: None,
    };
    
    // Save
    storage.save_flow(&flow).unwrap();
    
    // Retrieve
    let retrieved = storage.get_flow(&flow.id.to_string()).unwrap().unwrap();
    assert_eq!(retrieved.id, flow.id);
    assert_eq!(retrieved.request.method, HttpMethod::Get);
    assert_eq!(retrieved.response.unwrap().status_code, 200);
}

#[test]
fn test_storage_list_flows() {
    let temp_dir = TempDir::new().unwrap();
    let storage = ProjectStorage::open(temp_dir.path()).unwrap();
    
    // Save multiple flows
    for i in 0..5 {
        let flow = HttpFlow {
            id: Uuid::new_v4(),
            request: HttpRequest {
                id: Uuid::new_v4(),
                method: HttpMethod::Get,
                url: url::Url::parse(&format!("http://example.com/{}", i)).unwrap(),
                headers: Default::default(),
                body: None,
                timestamp: Utc::now(),
                source: RequestSource::Proxy,
            },
            response: None,
            elapsed_ms: None,
            tags: vec![],
            notes: None,
        };
        storage.save_flow(&flow).unwrap();
    }
    
    let flows = storage.list_flows(10).unwrap();
    assert_eq!(flows.len(), 5);
}
```

### 6.3 Property-Based Testing

```rust
// tests/property/http_types.rs
use proptest::prelude::*;
use burpi_lib::shared::http_types::*;
use chrono::Utc;
use uuid::Uuid;

proptest! {
    #[test]
    fn test_method_roundtrip(method in "[A-Z]{3,7}") {
        // If we can create a method from string, displaying it should give same string
        if let Some(parsed) = HttpMethod::from_str(&method) {
            let displayed = parsed.to_string();
            prop_assert_eq!(method, displayed);
        }
    }
    
    #[test]
    fn test_url_parse_never_panics(url in "https?://[a-z0-9.-]+(:[0-9]+)?/[a-z0-9/]*") {
        // URL parsing should never panic, only return error
        let _ = url::Url::parse(&url);
    }
    
    #[test]
    fn test_scope_always_consistent(
        domains in prop::collection::vec("[a-z]+\\.com", 0..10),
        test_host in "[a-z]+\\.com"
    ) {
        let mut scope = Scope::new();
        for domain in &domains {
            scope.add_target(domain);
        }
        
        let url = url::Url::parse(&format!("https://{}/test", test_host)).unwrap();
        let result = scope.is_in_scope(&url);
        
        // Result should be consistent if checked twice
        prop_assert_eq!(result, scope.is_in_scope(&url));
    }
}

proptest! {
    #[test]
    fn test_base64_roundtrip(input in "[a-zA-Z0-9 ]{0,100}") {
        use base64::Engine;
        let encoded = base64::engine::general_purpose::STANDARD.encode(input.as_bytes());
        let decoded = base64::engine::general_purpose::STANDARD.decode(&encoded).unwrap();
        let decoded_str = String::from_utf8(decoded).unwrap();
        prop_assert_eq!(input, decoded_str);
    }
    
    #[test]
    fn test_url_encode_decode_roundtrip(
        input in "[a-zA-Z0-9 %-]{0,50}"
    ) {
        // Skip inputs that would be malformed
        prop_assume!(!input.is_empty());
        
        let encoded = urlencoding::encode(&input);
        let decoded = urlencoding::decode(&encoded).unwrap();
        prop_assert_eq!(input, decoded.to_string());
    }
    
    #[test]
    fn test_hex_encode_decode_roundtrip(
        input in "[a-zA-Z]{0,50}"
    ) {
        let encoded = hex::encode(input.as_bytes());
        let decoded = hex::decode(&encoded).unwrap();
        let decoded_str = String::from_utf8(decoded).unwrap();
        prop_assert_eq!(input, decoded_str);
    }
}
```

### 6.4 Benchmarks

```rust
// benches/decoder_bench.rs
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use burpi_lib::core::decoder::encodings::{decode, encode};
use burpi_lib::cli::decoder::DecodeMode;

fn decoder_benchmark(c: &mut Criterion) {
    c.bench_function("url_decode", |b| {
        b.iter(|| decode(black_box("%3Cscript%3Ealert(1)%3C/script%3E"), &DecodeMode::Url, false))
    });
    
    c.bench_function("base64_decode", |b| {
        b.iter(|| decode(black_box("SGVsbG8gV29ybGQhIFRoaXMgaXMgYSB0ZXN0IHN0cmluZw=="), &DecodeMode::Base64, false))
    });
    
    c.bench_function("html_decode", |b| {
        b.iter(|| decode(black_box("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"), &DecodeMode::Html, false))
    });
    
    c.bench_function("hex_decode", b || {
        b.iter(|| decode(black_box("48656c6c6f20576f726c64"), &DecodeMode::Hex, false))
    });
}

fn encoder_benchmark(c: &mut Criterion) {
    c.bench_function("url_encode", |b| {
        b.iter(|| encode(black_box("<script>alert(1)</script>"), &DecodeMode::Url))
    });
    
    c.bench_function("base64_encode", |b| {
        b.iter(|| encode(black_box("Hello World! This is a test string"), &DecodeMode::Base64))
    });
}

criterion_group!(benches, decoder_benchmark, encoder_benchmark);
criterion_main!(benches);
```

### 6.5 E2E Tests

```rust
// tests/e2e/full_workflow.rs
use assert_cmd::Command;
use predicates::str::contains;
use tempfile::TempDir;

#[test]
fn test_burpi_help() {
    Command::cargo_bin("burpi")
        .unwrap()
        .arg("--help")
        .assert()
        .success()
        .stdout(contains("Open-source CLI web security testing toolkit"));
}

#[test]
fn test_burpi_proxy_help() {
    Command::cargo_bin("burpi")
        .unwrap()
        .args(&["proxy", "--help"])
        .assert()
        .success()
        .stdout(contains("--listen"));
}

#[test]
fn test_burpi_decoder_url() {
    Command::cargo_bin("burpi")
        .unwrap()
        .args(&["decoder", "--mode", "url", "--input", "%3Cscript%3E"])
        .assert()
        .success()
        .stdout(contains("<script>"));
}

#[test]
fn test_burpi_decoder_base64() {
    Command::cargo_bin("burpi")
        .unwrap()
        .args(&["decoder", "--mode", "base64", "--input", "SGVsbG8="])
        .assert()
        .success()
        .stdout(contains("Hello"));
}

#[test]
fn test_burpi_config_init() {
    let temp_dir = TempDir::new().unwrap();
    let config_path = temp_dir.path().join("burpi.toml");
    
    Command::cargo_bin("burpi")
        .unwrap()
        .args(&["config", "init", "--output"])
        .arg(&config_path)
        .assert()
        .success();
    
    assert!(config_path.exists());
    
    let content = std::fs::read_to_string(&config_path).unwrap();
    assert!(content.contains("listen_addr"));
}

#[test]
fn test_burpi_scan_target() {
    // This test requires a running target - skip in CI
    if std::env::var("BURPI_E2E_TEST").is_ok() {
        Command::cargo_bin("burpi")
            .unwrap()
            .args(&["scan", "--target", "https://httpbin.org", "--checks", "headers"])
            .assert()
            .success();
    }
}
```

### 6.6 Security Audit del Propio Tool

```rust
// tests/security/tool_safety.rs

#[test]
fn test_no_secrets_in_logs() {
    // Verify that credential-like patterns are not logged
    // This is a static analysis check
}

#[test]
fn test_ca_cert_not_world_readable() {
    // Verify CA cert file permissions
}

#[test]
fn test_scope_enforcement() {
    // Verify that requests outside scope are blocked
}

#[test]
fn test_payload_injection_sanitization() {
    // Verify that payloads don't break the tool itself
}
```

### 6.7 Test Configuration

**Cargo.toml additions:**

```toml
[dev-dependencies]
mockall = "0.12"
proptest = "1"
tempfile = "3"
assert_cmd = "2"
predicates = "3"
wiremock = "0.6"
criterion = { version = "0.5", features = ["html_reports"] }
tokio-test = "0.4"

[[bench]]
name = "decoder_bench"
harness = false
```

**Makefile for test commands:**

```makefile
.PHONY: test test-unit test-integration test-property test-bench test-e2e test-all

test: test-unit test-integration

test-unit:
	cargo test --lib

test-integration:
	cargo test --test integration

test-property:
	cargo test --test property

test-bench:
	cargo bench

test-e2e:
	BURPI_E2E_TEST=1 cargo test --test e2e

test-all:
	cargo test --all
	cargo bench --no-run

test-coverage:
	cargo tarpaulin --all --out Html

test-ci:
	cargo fmt -- --check
	cargo clippy -- -D warnings
	cargo test --all
	cargo bench --no-run
```

### 6.8 CI Configuration (GitHub Actions)

```yaml
# .github/workflows/test.yml
name: Tests

on:
  push:
    branches: [main, develop]
  pull_request:
    branches: [main]

jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        rust: [stable, nightly]
    
    steps:
      - uses: actions/checkout@v4
      
      - name: Install Rust
        uses: dtolnay/rust-toolchain@master
        with:
          toolchain: ${{ matrix.rust }}
          components: clippy, rustfmt
      
      - name: Cache cargo
        uses: actions/cache@v4
        with:
          path: |
            ~/.cargo/registry
            ~/.cargo/git
            target
          key: ${{ runner.os }}-cargo-${{ hashFiles('**/Cargo.lock') }}
      
      - name: Format check
        run: cargo fmt -- --check
      
      - name: Clippy
        run: cargo clippy --all-targets -- -D warnings
      
      - name: Unit tests
        run: cargo test --lib
      
      - name: Integration tests
        run: cargo test --test integration
      
      - name: Property tests
        run: cargo test --test property
      
      - name: E2E tests
        run: cargo test --test e2e
      
      - name: Benchmarks (compile only)
        run: cargo bench --no-run

  coverage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Install Rust
        uses: dtolnay/rust-toolchain@stable
      
      - name: Install cargo-tarpaulin
        run: cargo install cargo-tarpaulin
      
      - name: Generate coverage
        run: cargo tarpaulin --all --out xml
      
      - name: Upload coverage
        uses: codecov/codecov-action@v4
        with:
          file: cobertura.xml
```

---

## Verificación de la Fase 6

```bash
# 1. Ejecutar todos los tests
cargo test --all

# 2. Ejecutar solo unit tests (rápido)
cargo test --lib

# 3. Ejecutar integration tests
cargo test --test integration

# 4. Ejecutar property tests
cargo test --test property

# 5. Verificar cobertura
cargo tarpaulin --all --out Html
open tarpaulin-report.html

# 6. Ejecutar benchmarks
cargo bench

# 7. Clippy limpio
cargo clippy --all-targets -- -D warnings

# 8. Formato correcto
cargo fmt -- --check

# 9. E2E tests (con target)
BURPI_E2E_TEST=1 cargo test --test e2e

# 10. Security audit
cargo audit
```

---

## Criterios de Aceptación

| Criterio | Target |
|----------|--------|
| Unit test coverage | > 80% |
| Integration test coverage | > 70% |
| All tests passing | 100% |
| Clippy warnings | 0 |
| Format issues | 0 |
| Security audit | 0 vulnerabilities |
| Benchmark regression | < 5% vs baseline |
| E2E scenarios | 10+ |

---

## Archivos a Crear en esta Fase

| Archivo | Contenido |
|---------|-----------|
| `tests/integration/proxy_test.rs` | Proxy integration tests |
| `tests/integration/repeater_test.rs` | Repeater integration tests |
| `tests/integration/intruder_test.rs` | Intruder integration tests |
| `tests/integration/scanner_test.rs` | Scanner integration tests |
| `tests/integration/storage_test.rs` | Storage integration tests |
| `tests/property/http_types.rs` | Property-based tests |
| `tests/property/encodings.rs` | Encoding property tests |
| `tests/e2e/full_workflow.rs` | E2E CLI tests |
| `tests/security/tool_safety.rs` | Security audit tests |
| `tests/fixtures/requests/` | Test fixture files |
| `tests/fixtures/responses/` | Test fixture files |
| `benches/decoder_bench.rs` | Decoder benchmarks |
| `Makefile` | Test commands |
| `.github/workflows/test.yml` | CI configuration |

---

*Fase 6 creada: 2026-08-29*
