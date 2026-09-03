//! Real-world vulnerability test against live vulnerable applications.
//! Tests Burpi scanner against OWASP Juice Shop, Google XSS Game.
//!
//! These are AUTHORIZED security testing targets (publicly hosted vulnerable apps).

use burpi_lib::core::scanner::checks::vulnerabilities::headers::SecurityHeadersCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::sqli::SqlInjectionCheck;
use burpi_lib::core::scanner::checks::vulnerabilities::xss::XssCheck;
use burpi_lib::core::scanner::checks::VulnerabilityCheck;

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
}

// ═══════════════════════════════════════════════════════════════
// OWASP Juice Shop (https://demo.owasp-juice.shop/)
// ═══════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn real_world_juice_shop() {
    let base = "https://demo.owasp-juice.shop";
    let c = client();

    println!();
    println!("============================================================");
    println!("  OWASP Juice Shop — {}", base);
    println!("============================================================");

    let mut results: Vec<(&str, bool, usize)> = Vec::new();

    // XSS via search
    {
        let f = XssCheck
            .check_with_params(&format!("{}/rest/products/search", base), &["q".into()], &c)
            .await
            .unwrap_or_default();
        results.push(("XSS Reflected", !f.is_empty(), f.len()));
    }

    // SQL Injection via search
    {
        let f = SqlInjectionCheck
            .check_with_params(&format!("{}/rest/products/search", base), &["q".into()], &c)
            .await
            .unwrap_or_default();
        results.push(("SQL Injection", !f.is_empty(), f.len()));
    }

    // Missing Security Headers
    {
        let f = SecurityHeadersCheck
            .check(base, &c)
            .await
            .unwrap_or_default();
        results.push(("Missing Headers", !f.is_empty(), f.len()));
    }

    // Report
    let detected = results.iter().filter(|(_, f, _)| *f).count();
    let total: usize = results.iter().map(|(_, _, c)| c).sum();

    println!();
    for (name, found, count) in &results {
        println!(
            "  {:<25} {} ({} findings)",
            name,
            if *found { "✓ DETECTED" } else { "✗ MISS" },
            count
        );
    }

    println!();
    println!("============================================================");
    println!(
        "  JUICE SHOP: {}/3 classes, {} total findings",
        detected, total
    );
    println!("============================================================\n");

    assert!(detected >= 2, "Only {}/3 classes detected", detected);
}

// ═══════════════════════════════════════════════════════════════
// Google XSS Game (https://xss-game.appspot.com/)
// ═══════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn real_world_google_xss_game() {
    let base = "https://xss-game.appspot.com";
    let c = client();

    println!();
    println!("============================================================");
    println!("  Google XSS Game — {}", base);
    println!("============================================================");

    // Test each level for XSS
    let mut xss_detected = 0;
    for level in 1..=6 {
        let f = XssCheck
            .check_with_params(&format!("{}/level{}", base, level), &["query".into()], &c)
            .await
            .unwrap_or_default();
        let found = !f.is_empty();
        if found {
            xss_detected += 1;
        }
        println!(
            "  Level {}: {} ({} findings)",
            level,
            if found {
                "✓ XSS DETECTED"
            } else {
                "✗ MISS"
            },
            f.len()
        );
    }

    // Missing Headers
    let f = SecurityHeadersCheck
        .check(base, &c)
        .await
        .unwrap_or_default();
    println!(
        "\n  Missing Headers: {} ({} findings)",
        if !f.is_empty() {
            "✓ DETECTED"
        } else {
            "✗ MISS"
        },
        f.len()
    );

    println!();
    println!("============================================================");
    println!("  XSS GAME: {}/6 levels detected", xss_detected);
    println!("============================================================\n");
}

// ═══════════════════════════════════════════════════════════════
// COMBINED REPORT
// ═══════════════════════════════════════════════════════════════

#[tokio::test]
#[ignore]
async fn combined_real_world_report() {
    println!();
    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║     BURPI — REAL-WORLD VULNERABILITY TEST RESULTS          ║");
    println!("╚══════════════════════════════════════════════════════════════╝");

    let c = client();

    // ── Juice Shop ──
    println!("\n  [1/2] Scanning OWASP Juice Shop...");
    let js_results = {
        let base = "https://demo.owasp-juice.shop";
        let mut r: Vec<(&str, bool)> = Vec::new();

        let f = XssCheck
            .check_with_params(&format!("{}/rest/products/search", base), &["q".into()], &c)
            .await
            .unwrap_or_default();
        r.push(("XSS", !f.is_empty()));

        let f = SqlInjectionCheck
            .check_with_params(&format!("{}/rest/products/search", base), &["q".into()], &c)
            .await
            .unwrap_or_default();
        r.push(("SQLi", !f.is_empty()));

        let f = SecurityHeadersCheck
            .check(base, &c)
            .await
            .unwrap_or_default();
        r.push(("Headers", !f.is_empty()));

        r
    };

    // ── XSS Game ──
    println!("  [2/2] Scanning Google XSS Game...");
    let xss_results = {
        let base = "https://xss-game.appspot.com";
        let mut detected = false;
        for level in 1..=6 {
            let f = XssCheck
                .check_with_params(&format!("{}/level{}", base, level), &["query".into()], &c)
                .await
                .unwrap_or_default();
            if !f.is_empty() {
                detected = true;
                break;
            }
        }

        let f = SecurityHeadersCheck
            .check(base, &c)
            .await
            .unwrap_or_default();
        let mut r: Vec<(&str, bool)> = Vec::new();
        r.push(("XSS", detected));
        r.push(("Headers", !f.is_empty()));
        r
    };

    // ── Print combined report ──
    println!();
    println!("╔══════════════════════════════════════════════════════════════════════════╗");
    println!("║  Target              │ XSS   │ SQLi  │ Hdrs  │                         ║");
    println!("╠══════════════════════════════════════════════════════════════════════════╣");

    // Juice Shop row
    let js_xss = if js_results[0].1 { "✓" } else { "✗" };
    let js_sqli = if js_results[1].1 { "✓" } else { "✗" };
    let js_hdrs = if js_results[2].1 { "✓" } else { "✗" };
    println!(
        "║ {:<20} │ {:<5} │ {:<5} │ {:<5} │                         ║",
        "Juice Shop", js_xss, js_sqli, js_hdrs
    );

    // XSS Game row
    let xg_xss = if xss_results[0].1 { "✓" } else { "✗" };
    let xg_hdrs = if xss_results[1].1 { "✓" } else { "✗" };
    println!(
        "║ {:<20} │ {:<5} │ {:<5} │ {:<5} │                         ║",
        "XSS Game", xg_xss, "N/A", xg_hdrs
    );

    // Totals
    let total_checks = js_results.len() + xss_results.len();
    let total_detected = js_results.iter().filter(|(_, f)| *f).count()
        + xss_results.iter().filter(|(_, f)| *f).count();
    let pct = (total_detected as f64 / total_checks as f64) * 100.0;

    println!("╠══════════════════════════════════════════════════════════════════════════╣");
    println!(
        "║  ACCURACY: {}/{} checks ({:.0}%)                                              ║",
        total_detected, total_checks, pct
    );
    println!("╚══════════════════════════════════════════════════════════════════════════╝\n");
}
