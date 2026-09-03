//! Full vulnerability test: 10 real-world vulnerable endpoints.
//! Compares REAL vulnerabilities vs DETECTED by Burpi scanner.
//! Also tests DOM Intruder and Nuclei integration.

use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use burpi_lib::core::scanner::checks::base::dom_analysis::{Sink, Source};
use burpi_lib::core::scanner::checks::vulnerabilities::cmd_inj::CommandInjectionCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::csrf::CsrfCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::dom_intruder::analyze_page;
use burpi_lib::core::scanner::checks::vulnerabilities::endpoints::EndpointDiscoveryCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::headers::SecurityHeadersCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::info_disc::InfoDisclosureCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::nuclei::NucleiCheck;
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
// 10 VULNERABLE ENDPOINT RESPONDERS
// Each simulates a real-world vulnerability class.
// ═══════════════════════════════════════════════════════════════

// 1. XSS Reflected — echoes user input without sanitization
struct XssReflected;
impl Respond for XssReflected {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let q = req
            .url
            .query_pairs()
            .find(|(k, _)| k == "q")
            .map(|(_, v)| v.to_string())
            .unwrap_or_default();
        if q.is_empty() {
            ResponseTemplate::new(200)
                .set_body_raw(
                    r#"<html><body><h1>Search</h1><form><input name="q"><button>Go</button></form></body></html>"#,
                    "text/html",
                )
        } else {
            // Vulnerable: reflects input directly into HTML
            ResponseTemplate::new(200).set_body_raw(
                format!(
                    r#"<html><body><h1>Results for: {}</h1><p>No results found.</p></body></html>"#,
                    q
                ),
                "text/html",
            )
        }
    }
}

// 2. SQL Injection — returns SQL error on payload
struct SqliError;
impl Respond for SqliError {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if req.url.query().is_some() {
            ResponseTemplate::new(500).set_body_raw(
                r#"Warning: mysql_fetch_array() expects parameter 1 to be resource, boolean given in /var/www/html/user.php on line 42
<b>Fatal error</b>: Uncaught Error: Call to a member function fetch_array() on bool in /var/www/html/user.php:42
You have an error in your SQL syntax near ''a'' at line 1"#,
                "text/html",
            )
        } else {
            ResponseTemplate::new(200).set_body_raw("User: admin", "text/html")
        }
    }
}

// 3. Open Redirect — 302 to external domain based on param
struct OpenRedirect;
impl Respond for OpenRedirect {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let next = req
            .url
            .query_pairs()
            .find(|(k, _)| k == "next")
            .map(|(_, v)| v.to_string());
        if let Some(url) = next {
            ResponseTemplate::new(302)
                .insert_header("Location", url.as_str())
                .set_body_raw("", "text/html")
        } else {
            ResponseTemplate::new(200).set_body_raw(
                r#"<html><body>Login OK. <a href="/dashboard">Dashboard</a></body></html>"#,
                "text/html",
            )
        }
    }
}

// 4. Command Injection — reflects shell output
struct CmdInjection;
impl Respond for CmdInjection {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if req.url.query().is_some() {
            ResponseTemplate::new(200).set_body_raw(
                "PING 127.0.0.1: 64 data bytes\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.029 ms\nuid=33(www-data) gid=33(www-data) groups=33(www-data)",
                "text/html",
            )
        } else {
            ResponseTemplate::new(200).set_body_raw("Enter host to ping:", "text/html")
        }
    }
}

// 5. Path Traversal — returns /etc/passwd content
struct PathTraversal;
impl Respond for PathTraversal {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if req.url.query().is_some() {
            ResponseTemplate::new(200).set_body_raw(
                "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin",
                "text/html",
            )
        } else {
            ResponseTemplate::new(200).set_body_raw("File: readme.txt", "text/html")
        }
    }
}

// 6. Missing Security Headers — no CSP, X-Frame-Options, HSTS, etc.
struct MissingHeaders;
impl Respond for MissingHeaders {
    fn respond(&self, _req: &Request) -> ResponseTemplate {
        ResponseTemplate::new(200)
            .set_body_raw(r#"<html><body><h1>Welcome</h1><p>Public page with no security headers.</p></body></html>"#, "text/html")
    }
}

// 7. Information Disclosure — .env file exposed
struct InfoDisclosure;
impl Respond for InfoDisclosure {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let path = req.url.path();
        if path.contains(".env") {
            ResponseTemplate::new(200).set_body_raw(
                "APP_KEY=base64:abc123def456ghi789jkl012mno345=\nDB_HOST=localhost\nDB_DATABASE=production\nDB_USERNAME=root\nDB_PASSWORD=supersecret123\nSECRET_KEY=verysecretvalue123456789\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
                "text/plain",
            )
        } else if path.contains("debug") {
            ResponseTemplate::new(200).set_body_raw(
                "DEBUG MODE: ON\nStack trace: at UserController::login in /src/controllers/user.php:42\nDB connection: mysql://root:password@localhost:3306/production",
                "text/plain",
            )
        } else {
            ResponseTemplate::new(404).set_body_raw("Not Found", "text/html")
        }
    }
}

// 8. SSRF — fetches internal resources
struct SsrfEndpoint;
impl Respond for SsrfEndpoint {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if req.url.query().is_some() {
            ResponseTemplate::new(200).set_body_raw(
                "ami-id: i-1234567890abcdef0\ninstance-type: t2.micro\nlocal-ipv4: 10.0.0.1\nhostname: ip-10-0-0-1.ec2.internal\nsecurity-credentials: my-iam-role",
                "text/html",
            )
        } else {
            ResponseTemplate::new(200).set_body_raw("Enter URL to fetch:", "text/html")
        }
    }
}

// 9. CSRF — form without anti-CSRF tokens
struct CsrfForm;
impl Respond for CsrfForm {
    fn respond(&self, _req: &Request) -> ResponseTemplate {
        ResponseTemplate::new(200)
            .set_body_raw(
                r#"<html><body>
                <form method="POST" action="/transfer">
                    <input type="hidden" name="amount" value="100"/>
                    <input type="hidden" name="to" value="attacker"/>
                    <input type="submit" value="Send"/>
                </form>
            </body></html>"#,
                "text/html",
            )
            .insert_header("set-cookie", "session=abc123; Path=/; HttpOnly; Secure")
    }
}

// 10. DOM XSS — vulnerable JavaScript with source→sink flows
struct DomXssPage;
impl Respond for DomXssPage {
    fn respond(&self, _req: &Request) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_raw(
            r#"<!DOCTYPE html>
<html>
<head><title>App</title></head>
<body>
<div id="output"></div>
<iframe id="frame"></iframe>
<div id="bind"></div>
<script>
    // Source 1: location.hash → sink: innerHTML
    var hash = location.hash.substring(1);
    document.getElementById("output").innerHTML = hash;

    // Source 2: location.search → sink: eval
    var params = new URLSearchParams(location.search);
    var cmd = params.get("cmd");
    if (cmd) { eval(cmd); }

    // Source 3: document.referrer → sink: document.write
    var ref = document.referrer;
    document.write("<p>Welcome from: " + ref + "</p>");

    // Source 4: window.name → sink: .html() (jQuery)
    var name = window.name;
    $("body").html(name);
</script>
<script>
    // Cross-block: source in this script, sink in previous
    var userInput = location.hash.substring(1);
    document.getElementById("output").innerHTML = userInput;
</script>
</body>
</html>"#,
            "text/html",
        )
    }
}

// Endpoint discovery paths
struct EndpointPaths;
impl Respond for EndpointPaths {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        match req.url.path() {
            "/admin" => ResponseTemplate::new(403).set_body_raw("Forbidden", "text/html"),
            "/robots.txt" => ResponseTemplate::new(200)
                .set_body_raw("User-agent: *\nDisallow: /admin\nDisallow: /private\nSitemap: https://example.com/sitemap.xml", "text/plain"),
            "/.git/config" => ResponseTemplate::new(200)
                .set_body_raw("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = https://github.com/user/repo.git", "text/plain"),
            "/api/config" => ResponseTemplate::new(200)
                .set_body_raw(r#"{"db_host":"localhost","db_user":"admin","db_pass":"secret123","api_key":"sk-1234567890"}"#, "application/json"),
            "/backup.sql" => ResponseTemplate::new(200)
                .set_body_raw("CREATE TABLE users (id INT, name VARCHAR(255), password VARCHAR(255));\nINSERT INTO users VALUES (1, 'admin', 'admin123');", "text/plain"),
            "/phpinfo.php" => ResponseTemplate::new(200)
                .set_body_raw("<!phpinfo()\nPHP Version 7.4.3\nSystem: Ubuntu 20.04\nLoaded Configuration File: /etc/php/7.4/apache2/php.ini", "text/html"),
            _ => ResponseTemplate::new(404).set_body_raw("Not Found", "text/html"),
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// THE TEST
// ═══════════════════════════════════════════════════════════════

#[tokio::test]
async fn full_10_target_vulnerability_test() {
    let server = MockServer::start().await;

    // Mount all 10 vulnerable endpoints
    Mock::given(method("GET"))
        .and(path_regex(r"/xss"))
        .respond_with(XssReflected)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/sqli"))
        .respond_with(SqliError)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/redirect"))
        .respond_with(OpenRedirect)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/cmd"))
        .respond_with(CmdInjection)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/traversal"))
        .respond_with(PathTraversal)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/headers"))
        .respond_with(MissingHeaders)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/\.env|/debug"))
        .respond_with(InfoDisclosure)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/ssrf"))
        .respond_with(SsrfEndpoint)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/csrf"))
        .respond_with(CsrfForm)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(r"/dom-xss"))
        .respond_with(DomXssPage)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path_regex(
            r"/admin|/robots\.txt|/\.git|/api/config|/backup\.sql|/phpinfo",
        ))
        .respond_with(EndpointPaths)
        .mount(&server)
        .await;

    // Default 404
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404).set_body_raw("Not Found", "text/html"))
        .mount(&server)
        .await;

    let base = server.uri();
    let c = client();

    // ═══════════════════════════════════════════════════════════
    // DEFINE REAL VULNERABILITIES (ground truth)
    // ═══════════════════════════════════════════════════════════
    let real_vulns: Vec<(&str, &str, &str)> = vec![
        (
            "XSS Reflected",
            "GET /xss?q=<script>alert(1)</script>",
            "Reflected XSS in search parameter",
        ),
        (
            "SQL Injection",
            "GET /sqli?id=1' OR 1=1--",
            "SQL error泄露 database structure",
        ),
        (
            "Open Redirect",
            "GET /redirect?next=https://evil.com",
            "302 redirect to external domain",
        ),
        (
            "Command Injection",
            "GET /cmd?host=127.0.0.1;id",
            "Shell output in response",
        ),
        (
            "Path Traversal",
            "GET /traversal?file=../../../etc/passwd",
            "/etc/passwd content exposed",
        ),
        (
            "Missing Security Headers",
            "GET /headers",
            "No CSP, X-Frame-Options, HSTS",
        ),
        (
            "Information Disclosure",
            "GET /.env",
            "AWS keys, DB passwords exposed",
        ),
        (
            "SSRF",
            "GET /ssrf?url=http://169.254.169.254",
            "AWS metadata endpoint accessible",
        ),
        ("CSRF", "GET /csrf", "Form without anti-CSRF tokens"),
        (
            "DOM XSS",
            "GET /dom-xss",
            "4 source→sink flows in JavaScript",
        ),
    ];

    // ═══════════════════════════════════════════════════════════
    // RUN SCANNER CHECKS
    // ═══════════════════════════════════════════════════════════
    let mut detected: Vec<(&str, bool, String, usize)> = Vec::new();

    // 1. XSS
    {
        let check = XssCheck;
        let f = check
            .check_with_params(&format!("{}/xss", base), &["q".into()], &c)
            .await
            .unwrap();
        detected.push((
            "XSS Reflected",
            !f.is_empty(),
            f.first().map(|x| x.title.clone()).unwrap_or_default(),
            f.len(),
        ));
    }

    // 2. SQL Injection
    {
        let check = SqlInjectionCheck;
        let f = check
            .check_with_params(&format!("{}/sqli", base), &["id".into()], &c)
            .await
            .unwrap();
        detected.push((
            "SQL Injection",
            !f.is_empty(),
            f.first().map(|x| x.title.clone()).unwrap_or_default(),
            f.len(),
        ));
    }

    // 3. Open Redirect
    {
        let check = OpenRedirectCheck;
        let f = check
            .check(&format!("{}/redirect", base), &c)
            .await
            .unwrap();
        detected.push((
            "Open Redirect",
            !f.is_empty(),
            f.first().map(|x| x.title.clone()).unwrap_or_default(),
            f.len(),
        ));
    }

    // 4. Command Injection
    {
        let check = CommandInjectionCheck;
        let f = check
            .check_with_params(&format!("{}/cmd", base), &["host".into()], &c)
            .await
            .unwrap();
        detected.push((
            "Command Injection",
            !f.is_empty(),
            f.first().map(|x| x.title.clone()).unwrap_or_default(),
            f.len(),
        ));
    }

    // 5. Path Traversal
    {
        let check = PathTraversalCheck;
        let f = check
            .check_with_params(&format!("{}/traversal", base), &["file".into()], &c)
            .await
            .unwrap();
        detected.push((
            "Path Traversal",
            !f.is_empty(),
            f.first().map(|x| x.title.clone()).unwrap_or_default(),
            f.len(),
        ));
    }

    // 6. Missing Security Headers
    {
        let check = SecurityHeadersCheck;
        let f = check.check(&format!("{}/headers", base), &c).await.unwrap();
        detected.push((
            "Missing Security Headers",
            !f.is_empty(),
            format!("{} findings", f.len()),
            f.len(),
        ));
    }

    // 7. Information Disclosure
    {
        let check = InfoDisclosureCheck;
        let f = check.check(&base, &c).await.unwrap();
        detected.push((
            "Information Disclosure",
            !f.is_empty(),
            f.first().map(|x| x.title.clone()).unwrap_or_default(),
            f.len(),
        ));
    }

    // 8. SSRF
    {
        let check = SsrfCheck;
        let f = check
            .check_with_params(&format!("{}/ssrf", base), &["url".into()], &c)
            .await
            .unwrap();
        detected.push((
            "SSRF",
            !f.is_empty(),
            f.first().map(|x| x.title.clone()).unwrap_or_default(),
            f.len(),
        ));
    }

    // 9. CSRF
    {
        let check = CsrfCheck;
        let f = check.check(&format!("{}/csrf", base), &c).await.unwrap();
        detected.push((
            "CSRF",
            !f.is_empty(),
            f.first().map(|x| x.title.clone()).unwrap_or_default(),
            f.len(),
        ));
    }

    // 10. Endpoint Discovery
    {
        let check = EndpointDiscoveryCheck;
        let f = check.check(&base, &c).await.unwrap();
        detected.push((
            "Endpoint Discovery",
            !f.is_empty(),
            format!("{} findings", f.len()),
            f.len(),
        ));
    }

    // ═══════════════════════════════════════════════════════════
    // DOM INTRUDER TEST (static analysis, no HTTP needed)
    // ═══════════════════════════════════════════════════════════
    let dom_xss_html = r#"<!DOCTYPE html>
<html>
<head><title>App</title></head>
<body>
<div id="output"></div>
<iframe id="frame"></iframe>
<div id="bind"></div>
<script>
    var hash = location.hash.substring(1);
    document.getElementById("output").innerHTML = hash;

    var params = new URLSearchParams(location.search);
    var cmd = params.get("cmd");
    if (cmd) { eval(cmd); }

    var ref = document.referrer;
    document.write("<p>Welcome from: " + ref + "</p>");

    var name = window.name;
    $("body").html(name);
</script>
<script>
    var userInput = location.hash.substring(1);
    document.getElementById("output").innerHTML = userInput;
</script>
</body>
</html>"#;

    let dom_vulns = analyze_page(dom_xss_html);
    let dom_found = !dom_vulns.is_empty();
    let dom_detail = format!("{} flows detected", dom_vulns.len());
    detected.push((
        "DOM XSS (DOM Intruder)",
        dom_found,
        dom_detail,
        dom_vulns.len(),
    ));

    // ═══════════════════════════════════════════════════════════
    // NUCLEI TEST (graceful skip if not installed)
    // ═══════════════════════════════════════════════════════════
    let nuclei_check = NucleiCheck::default();
    match nuclei_check.check(&base, &c).await {
        Ok(f) => {
            detected.push((
                "Nuclei",
                !f.is_empty(),
                format!("{} findings", f.len()),
                f.len(),
            ));
        }
        Err(e) => {
            detected.push((
                "Nuclei (not installed)",
                false,
                format!("Skipped: {}", e),
                0,
            ));
        }
    }

    // ═══════════════════════════════════════════════════════════
    // ACCURACY REPORT
    // ═══════════════════════════════════════════════════════════
    let mut hits = 0;
    let total = real_vulns.len();

    println!();
    println!(
        "╔══════════════════════════════════════════════════════════════════════════════════╗"
    );
    println!("║                    BURPI — FULL VULNERABILITY TEST (10 TARGETS)                ║");
    println!(
        "╠══════════════════════════════════════════════════════════════════════════════════╣"
    );
    println!("║  #  │ Real Vuln Class          │ Detected? │ Detail                            ║");
    println!(
        "╠══════════════════════════════════════════════════════════════════════════════════╣"
    );

    for (i, ((real_name, _, _), (_, found, detail, _))) in
        real_vulns.iter().zip(detected.iter()).enumerate()
    {
        let status = if *found { "✓ HIT" } else { "✗ MISS" };
        if *found {
            hits += 1;
        }
        let short_detail: String = detail.chars().take(35).collect();
        println!(
            "║ {:2} │ {:<24} │ {:<8} │ {:<33} ║",
            i + 1,
            real_name,
            status,
            short_detail
        );
    }

    let pct = (hits as f64 / total as f64) * 100.0;
    println!(
        "╠══════════════════════════════════════════════════════════════════════════════════╣"
    );
    println!(
        "║  ACCURACY:  {}/{} ({:.0}%)  │  Target: ≥9/10                                    ║",
        hits, total, pct
    );

    if hits >= 9 {
        println!(
            "║  STATUS:     ✓ PASSED — PRODUCTION READY                                     ║"
        );
    } else {
        println!(
            "║  STATUS:     ✗ NEEDS IMPROVEMENT                                              ║"
        );
    }
    println!(
        "╠══════════════════════════════════════════════════════════════════════════════════╣"
    );

    // DOM Intruder details
    println!("║  DOM INTRUDER RESULTS:                                                        ║");
    for v in &dom_vulns {
        println!(
            "║    [{:?}] {} → {} (confidence: {:?})                       ║",
            v.severity,
            match v.source {
                Source::LocationHash => "location.hash",
                Source::LocationSearch => "location.search",
                Source::DocumentReferrer => "document.referrer",
                Source::WindowName => "window.name",
                Source::LocationHref => "location.href",
                Source::DocumentUrl => "document.URL",
                _ => "other",
            },
            match &v.sink {
                Sink::InnerHtml => "innerHTML",
                Sink::Eval => "eval()",
                Sink::DocumentWrite => "document.write()",
                Sink::JqueryHtml => ".html()",
                Sink::OuterHtml => "outerHTML",
                _ => "other",
            },
            v.confidence,
        );
    }
    println!(
        "╠══════════════════════════════════════════════════════════════════════════════════╣"
    );
    println!("║  NUCLEI:  See result above (requires nuclei binary installed)                 ║");
    println!(
        "╚══════════════════════════════════════════════════════════════════════════════════╝"
    );
    println!();

    // Assert minimum accuracy
    assert!(
        hits >= 9,
        "Accuracy {}/{} ({:.0}%) below threshold (need ≥9/10)",
        hits,
        total,
        pct
    );
}
