use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate, Request, Respond};

use burpi_lib::core::scanner::checks::headers::SecurityHeadersCheck;
use burpi_lib::core::scanner::checks::info_disc::InfoDisclosureCheck;
use burpi_lib::core::scanner::checks::redirect::OpenRedirectCheck;
use burpi_lib::core::scanner::checks::VulnerabilityCheck;
use burpi_lib::core::scanner::findings::VulnerabilityType;

fn reqwest_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

#[tokio::test]
async fn headers_check_detects_missing_hsts() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("server", "nginx/1.18")
                .set_body_string("OK"),
        )
        .mount(&server)
        .await;

    let client = reqwest_client();
    let check = SecurityHeadersCheck;
    let findings = check.check(&server.uri(), &client).await.unwrap();

    let has_hsts = findings
        .iter()
        .any(|f| f.title.to_lowercase().contains("strict-transport-security"));
    assert!(has_hsts, "Expected HSTS finding, got: {findings:?}");
}

#[tokio::test]
async fn headers_check_detects_missing_csp() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
        .mount(&server)
        .await;

    let client = reqwest_client();
    let check = SecurityHeadersCheck;
    let findings = check.check(&server.uri(), &client).await.unwrap();

    let has_csp = findings
        .iter()
        .any(|f| f.title.to_lowercase().contains("content-security-policy"));
    assert!(has_csp, "Expected CSP finding, got: {findings:?}");
}

#[tokio::test]
async fn headers_check_no_false_positive_on_good_headers() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("strict-transport-security", "max-age=31536000")
                .insert_header("content-security-policy", "default-src 'self'")
                .insert_header("x-content-type-options", "nosniff")
                .insert_header("x-frame-options", "DENY")
                .set_body_string("OK"),
        )
        .mount(&server)
        .await;

    let client = reqwest_client();
    let check = SecurityHeadersCheck;
    let findings = check.check(&server.uri(), &client).await.unwrap();

    let missing_core: Vec<_> = findings
        .iter()
        .filter(|f| {
            let t = f.title.to_lowercase();
            t.contains("hsts")
                || t.contains("strict-transport-security")
                || t.contains("content-security-policy")
                || t.contains("x-content-type-options")
                || t.contains("x-frame-options")
        })
        .collect();
    assert!(
        missing_core.is_empty(),
        "Unexpected missing header findings: {missing_core:?}"
    );
}

#[tokio::test]
async fn redirect_check_detects_external_redirect() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/redirect"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("Location", "https://evil.com/stolen"),
        )
        .mount(&server)
        .await;

    let client = reqwest_client();
    let check = OpenRedirectCheck;

    let findings = check
        .check_with_params(
            &format!("{}/redirect", server.uri()),
            &["url".to_string()],
            &client,
        )
        .await
        .unwrap();

    let has_redirect = findings
        .iter()
        .any(|f| matches!(f.vulnerability_type, VulnerabilityType::OpenRedirect));
    assert!(
        has_redirect,
        "Expected OpenRedirect finding, got: {findings:?}"
    );
}

#[tokio::test]
async fn info_disclosure_check_detects_exposed_file() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/.env"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("DB_PASSWORD=secret123\nAPI_KEY=abc123"),
        )
        .mount(&server)
        .await;

    let client = reqwest_client();
    let check = InfoDisclosureCheck;
    let findings = check.check(&server.uri(), &client).await.unwrap();

    let has_exposed = findings
        .iter()
        .any(|f| f.title.to_lowercase().contains("exposed"));
    assert!(
        has_exposed,
        "Expected exposed file finding, got: {findings:?}"
    );
}

#[tokio::test]
async fn info_disclosure_check_detects_directory_listing() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                "<html><body><h1>Index of /</h1>\
                 <pre><a href=\"file1.txt\">file1.txt</a></pre>\
                 </body></html>",
            ),
        )
        .mount(&server)
        .await;

    let client = reqwest_client();
    let check = InfoDisclosureCheck;
    let findings = check.check(&server.uri(), &client).await.unwrap();

    let has_listing = findings
        .iter()
        .any(|f| f.title.to_lowercase().contains("directory listing"));
    assert!(
        has_listing,
        "Expected directory listing finding, got: {findings:?}"
    );
}

#[tokio::test]
async fn xss_check_detects_reflected_payload() {
    let server = MockServer::start().await;

    // Custom responder that reflects the `q` query parameter in the body
    // so the baseline (no q) doesn't contain the payload, but requests with q do.
    struct ReflectQ;
    impl Respond for ReflectQ {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let url = request.url.clone();
            let q = url
                .query_pairs()
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v.to_string())
                .unwrap_or_default();
            if q.is_empty() {
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "text/html; charset=utf-8")
                    .set_body_string("<html><body>Search page</body></html>")
            } else {
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "text/html; charset=utf-8")
                    .set_body_string(format!("<html><body>Results: {q}</body></html>"))
            }
        }
    }

    Mock::given(method("GET"))
        .and(path("/search"))
        .respond_with(ReflectQ)
        .mount(&server)
        .await;

    let client = reqwest_client();
    let check = burpi_lib::core::scanner::checks::xss::XssCheck;

    let findings = check
        .check_with_params(
            &format!("{}/search", server.uri()),
            &["q".to_string()],
            &client,
        )
        .await
        .unwrap();

    let has_xss = findings
        .iter()
        .any(|f| matches!(f.vulnerability_type, VulnerabilityType::XssReflected));
    assert!(has_xss, "Expected XSS finding, got: {findings:?}");
}

#[tokio::test]
async fn scanner_engine_full_scan_with_mock() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("server", "nginx/1.18.0")
                .set_body_string("Welcome to our site"),
        )
        .mount(&server)
        .await;

    let config = burpi_lib::shared::config::ScannerConfig {
        max_concurrent_requests: 5,
        timeout_ms: 5000,
        user_agent: "Burpi-Test/0.1.0".into(),
        follow_redirects: false,
        max_redirect_depth: 3,
        enabled_checks: vec!["headers".into(), "info_disc".into()],
        method: "GET".into(),
        data: None,
        content_type: None,
        discover_params: false,
        cookie: None,
        depth: 0,
    };
    let engine = burpi_lib::core::scanner::engine::ScanEngine::new(config).unwrap();

    let result = engine
        .scan(&format!("{}/", server.uri()))
        .await
        .unwrap();

    assert!(
        result.checks_run > 0,
        "Expected at least one check to run"
    );
}
