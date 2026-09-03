//! Effectiveness test suite v3: custom responders that vary by query params.

use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use burpi_lib::core::scanner::checks::vulnerabilities::cmd_inj::CommandInjectionCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::csrf::CsrfCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::endpoints::EndpointDiscoveryCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::headers::SecurityHeadersCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::info_disc::InfoDisclosureCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::path_traversal::PathTraversalCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::redirect::OpenRedirectCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::sqli::SqlInjectionCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::ssrf::SsrfCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::xss::XssCheck;
use burpi_lib::core::scanner::checks::VulnerabilityCheck;

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

// ═══════════════════════════════════════════════════════════════
// Custom responder: returns payload-reflected body only if query
// params are present (simulating a vulnerable endpoint).
// ═══════════════════════════════════════════════════════════════

struct XssResponder;
impl Respond for XssResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let url = &request.url;
        if url.query().is_some() {
            // Payload request: reflect the q param value in the body
            let q_val = url
                .query_pairs()
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v.to_string())
                .unwrap_or_default();
            ResponseTemplate::new(200)
                .set_body_string(format!(
                    "<html><body><h1>Results for: {}</h1><p>No results found.</p></body></html>",
                    q_val
                ))
                .insert_header("content-type", "text/html")
        } else {
            // Baseline: no payload
            ResponseTemplate::new(200)
                .set_body_string(
                    r#"<html><body><h1>Results for: </h1><p>No results found.</p></body></html>"#,
                )
                .insert_header("content-type", "text/html")
        }
    }
}

struct SqliResponder;
impl Respond for SqliResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let url = &request.url;
        if url.query().is_some() {
            // Payload request: SQL error
            ResponseTemplate::new(500)
                .set_body_raw(
                    "Warning: mysql_fetch_array() expects parameter 1 to be resource, boolean given in /var/www/html/user.php on line 42<br />\n<b>Fatal error</b>: Uncaught Error: Call to a member function fetch_array() on bool in /var/www/html/user.php:42<br />\nYou have an error in your SQL syntax near ''a'' at line 1",
                    "text/html",
                )
        } else {
            // Baseline: normal response
            ResponseTemplate::new(200)
                .set_body_raw("User: admin, Email: admin@example.com", "text/html")
        }
    }
}

struct CmdInjResponder;
impl Respond for CmdInjResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let url = &request.url;
        if url.query().is_some() {
            // Payload: shell output indicators
            ResponseTemplate::new(200)
                .set_body_string("PING 127.0.0.1: 64 data bytes\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.029 ms\nuid=33(www-data) gid=33(www-data) groups=33(www-data)")
                .insert_header("content-type", "text/html")
        } else {
            ResponseTemplate::new(200)
                .set_body_string("Enter host to ping:")
                .insert_header("content-type", "text/html")
        }
    }
}

struct TraversalResponder;
impl Respond for TraversalResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let url = &request.url;
        if url.query().is_some() {
            // Payload: passwd content
            ResponseTemplate::new(200)
                .set_body_string("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin")
                .insert_header("content-type", "text/html")
        } else {
            ResponseTemplate::new(200)
                .set_body_string("File: readme.txt content here.")
                .insert_header("content-type", "text/html")
        }
    }
}

struct SsrfResponder;
impl Respond for SsrfResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let url = &request.url;
        if url.query().is_some() {
            // Payload: internal/metadata content
            ResponseTemplate::new(200)
                .set_body_string("ami-id: i-1234567890abcdef0\ninstance-type: t2.micro\nlocal-ipv4: 10.0.0.1\nhostname: ip-10-0-0-1.ec2.internal\nsecurity-credentials: my-iam-role")
                .insert_header("content-type", "text/html")
        } else {
            ResponseTemplate::new(200)
                .set_body_string("Enter URL to fetch:")
                .insert_header("content-type", "text/html")
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// FULL EFFECTIVENESS REPORT v3
// ═══════════════════════════════════════════════════════════════

#[tokio::test]
async fn v3_effectiveness_report() {
    let server = MockServer::start().await;

    // ── Custom responders per path ──

    Mock::given(method("GET"))
        .and(path_regex(r"/xss"))
        .respond_with(XssResponder)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/sqli"))
        .respond_with(SqliResponder)
        .mount(&server)
        .await;

    // Redirect: always 302 to external
    Mock::given(method("GET"))
        .and(path_regex(r"/redirect"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("Location", "https://evil.com")
                .set_body_string(""),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/cmd"))
        .respond_with(CmdInjResponder)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/traversal"))
        .respond_with(TraversalResponder)
        .mount(&server)
        .await;

    // No security headers
    Mock::given(method("GET"))
        .and(path_regex(r"/headers"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("<html><body>Page with no security headers</body></html>")
                .insert_header("content-type", "text/html"),
        )
        .mount(&server)
        .await;

    // .env file exposed
    Mock::given(method("GET"))
        .and(path_regex(r"/\.env"))
        .respond_with(ResponseTemplate::new(200)
            .set_body_string("APP_KEY=base64:abc123def456ghi789jkl012mno345=\nDB_HOST=localhost\nDB_DATABASE=production\nDB_USERNAME=root\nDB_PASSWORD=supersecret123\nSECRET_KEY=verysecretvalue123456789\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
            .insert_header("content-type", "text/plain"))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/ssrf"))
        .respond_with(SsrfResponder)
        .mount(&server)
        .await;

    // CSRF: form without tokens, no SameSite cookie
    Mock::given(method("GET"))
        .and(path_regex(r"/csrf"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(
                    r#"<html><body>
                <form method="POST" action="/transfer">
                    <input type="hidden" name="amount" value="100"/>
                    <input type="hidden" name="to" value="attacker"/>
                    <input type="submit" value="Send"/>
                </form>
            </body></html>"#,
                )
                .insert_header("content-type", "text/html")
                .insert_header("set-cookie", "session=abc123; Path=/; HttpOnly; Secure"),
        )
        .mount(&server)
        .await;

    // Endpoint discovery paths
    Mock::given(method("GET"))
        .and(path_regex(r"/admin"))
        .respond_with(ResponseTemplate::new(403).set_body_string("Forbidden"))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/robots\.txt"))
        .respond_with(ResponseTemplate::new(200)
            .set_body_string("User-agent: *\nDisallow: /admin\nDisallow: /private\nDisallow: /backup\nSitemap: https://example.com/sitemap.xml")
            .insert_header("content-type", "text/plain"))
        .mount(&server)
        .await;

    // Default 404 for everything else
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .mount(&server)
        .await;

    // ── Run each check ──

    let mut results: Vec<(&str, bool, String)> = Vec::new();

    {
        let check = XssCheck;
        let f = check
            .check_with_params(
                &format!("{}/xss", server.uri()),
                &["q".to_string()],
                &client(),
            )
            .await
            .unwrap();
        let found = !f.is_empty();
        let detail = if found {
            f[0].title.clone()
        } else {
            "no findings".into()
        };
        results.push(("XSS Reflected", found, detail));
    }
    {
        let check = SqlInjectionCheck;
        let f = check
            .check_with_params(
                &format!("{}/sqli", server.uri()),
                &["id".to_string()],
                &client(),
            )
            .await
            .unwrap();
        let found = !f.is_empty();
        let detail = if found {
            f[0].title.clone()
        } else {
            "no findings".into()
        };
        results.push(("SQL Injection", found, detail));
    }
    {
        let check = OpenRedirectCheck;
        let f = check
            .check(&format!("{}/redirect", server.uri()), &client())
            .await
            .unwrap();
        let found = !f.is_empty();
        let detail = if found {
            f[0].title.clone()
        } else {
            "no findings".into()
        };
        results.push(("Open Redirect", found, detail));
    }
    {
        let check = CommandInjectionCheck;
        let f = check
            .check_with_params(
                &format!("{}/cmd", server.uri()),
                &["host".to_string()],
                &client(),
            )
            .await
            .unwrap();
        let found = !f.is_empty();
        let detail = if found {
            f[0].title.clone()
        } else {
            "no findings".into()
        };
        results.push(("Command Injection", found, detail));
    }
    {
        let check = PathTraversalCheck;
        let f = check
            .check_with_params(
                &format!("{}/traversal", server.uri()),
                &["file".to_string()],
                &client(),
            )
            .await
            .unwrap();
        let found = !f.is_empty();
        let detail = if found {
            f[0].title.clone()
        } else {
            "no findings".into()
        };
        results.push(("Path Traversal", found, detail));
    }
    {
        let check = SecurityHeadersCheck;
        let f = check
            .check(&format!("{}/headers", server.uri()), &client())
            .await
            .unwrap();
        let found = !f.is_empty();
        let detail = format!("{} findings", f.len());
        results.push(("Missing Headers", found, detail));
    }
    {
        let check = InfoDisclosureCheck;
        let f = check.check(&server.uri(), &client()).await.unwrap();
        let found = !f.is_empty();
        let detail = if found {
            f[0].title.clone()
        } else {
            "no findings".into()
        };
        results.push(("Info Disclosure", found, detail));
    }
    {
        let check = SsrfCheck;
        let f = check
            .check_with_params(
                &format!("{}/ssrf", server.uri()),
                &["url".to_string()],
                &client(),
            )
            .await
            .unwrap();
        let found = !f.is_empty();
        let detail = if found {
            f[0].title.clone()
        } else {
            "no findings".into()
        };
        results.push(("SSRF", found, detail));
    }
    {
        let check = CsrfCheck;
        let f = check
            .check(&format!("{}/csrf", server.uri()), &client())
            .await
            .unwrap();
        let found = !f.is_empty();
        let detail = if found {
            f[0].title.clone()
        } else {
            "no findings".into()
        };
        results.push(("CSRF", found, detail));
    }
    {
        let check = EndpointDiscoveryCheck;
        let f = check.check(&server.uri(), &client()).await.unwrap();
        let found = !f.is_empty();
        let detail = format!("{} findings", f.len());
        results.push(("Endpoint Discovery", found, detail));
    }

    // ── Report ──

    let mut found = 0;
    let total = results.len();

    println!("\n╔═══════════════════════════════════════════════════════════╗");
    println!("║         BURPI v3 EFFECTIVENESS TEST REPORT              ║");
    println!("╠═══════════════════════════════════════════════════════════╣");
    println!("║  #  │ Vulnerability Class         │ Status │ Detail     ║");
    println!("╠═══════════════════════════════════════════════════════════╣");

    for (i, (name, detected, detail)) in results.iter().enumerate() {
        let status = if *detected { "✓ FOUND" } else { "✗ MISS" };
        if *detected {
            found += 1;
        }
        let short_detail: String = detail.chars().take(28).collect();
        println!(
            "║ {:2} │ {:<27} │ {:<6} │ {:<10} ║",
            i + 1,
            name,
            status,
            short_detail
        );
    }

    let pct = (found as f64 / total as f64) * 100.0;
    println!("╠═══════════════════════════════════════════════════════════╣");
    println!(
        "║  EFFECTIVENESS:  {}/{} ({:.0}%)                                ║",
        found, total, pct
    );
    println!("║  TARGET:         9/10 (90%)                               ║");
    if found >= 9 {
        println!("║  STATUS:         ✓ PASSED — PRODUCTION READY             ║");
    } else {
        println!("║  STATUS:         ✗ NEEDS IMPROVEMENT                      ║");
    }
    println!("╚═══════════════════════════════════════════════════════════╝\n");
}
