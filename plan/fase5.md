# Fase 5: CLI, Reportería & Packaging

## Objetivo

Completar el CLI con output formateado (terminal, JSON, HTML, Markdown), implementar el Decoder, el Report generator, y preparar el binario para cross-compilation a Debian 13.

---

## Arquitectura

```
┌─────────────────────────────────────────────────────────────┐
│                    Output Layer                               │
│                                                              │
│  ┌────────────────┐ ┌────────────────┐ ┌────────────────┐   │
│  │   Terminal      │ │     JSON       │ │     HTML       │   │
│  │   (colored)     │ │   (structured) │ │   (report)     │   │
│  └────────────────┘ └────────────────┘ └────────────────┘   │
│                                                              │
├─────────────────────────────────────────────────────────────┤
│                    Decoder Engine                             │
│                                                              │
│  URL | Base64 | HTML | Hex | Unicode | JWT | Hash           │
│                                                              │
├─────────────────────────────────────────────────────────────┤
│                    Report Engine                              │
│                                                              │
│  Findings → Filter → Aggregate → Format → Output             │
│                                                              │
├─────────────────────────────────────────────────────────────┤
│                    Packaging                                  │
│                                                              │
│  Cross-compile → Debian 13 binary                            │
│  cargo-deb → .deb package                                    │
│  Shell completions → bash/zsh/fish                           │
└─────────────────────────────────────────────────────────────┘
```

---

## Plan de Implementación

### 5.1 Terminal Output (`src/output/terminal.rs`)

```rust
use colored::*;
use crate::shared::http_types::{HttpFlow, HttpRequest, HttpResponse};
use crate::shared::error::BurpResult;
use crate::core::scanner::findings::{Finding, Severity};
use crate::core::scanner::engine::ScanResult;
use crate::core::intruder::result_analyzer::IntruderAnalysis;
use std::time::Duration;

pub fn print_request(request: &HttpRequest) -> BurpResult<()> {
    println!(
        "\n{} {} {}",
        ">>>".bright_green().bold(),
        request.method.to_string().bright_cyan().bold(),
        request.url.to_string().bright_white()
    );
    
    for (name, value) in &request.headers {
        println!(
            "    {}: {}",
            name.bright_blue(),
            value.bright_yellow()
        );
    }
    
    if let Some(body) = &request.body {
        let body_str = String::from_utf8_lossy(body);
        if !body_str.is_empty() {
            println!("\n{}", body_str);
        }
    }
    
    Ok(())
}

pub fn print_response(response: &HttpResponse, elapsed: Duration) -> BurpResult<()> {
    let status_color = match response.status_code {
        200..=299 => "green",
        300..=399 => "cyan",
        400..=499 => "yellow",
        500..=599 => "red",
        _ => "white",
    };
    
    let status_str = format!("{}", response.status_code);
    let colored_status = match status_color {
        "green" => status_str.bright_green().bold(),
        "cyan" => status_str.bright_cyan().bold(),
        "yellow" => status_str.bright_yellow().bold(),
        "red" => status_str.bright_red().bold(),
        _ => status_str.bright_white().bold(),
    };
    
    println!(
        "\n{} {} {}",
        "<<<".bright_red().bold(),
        colored_status,
        format!("({:.0}ms)", elapsed.as_millis()).bright_black()
    );
    
    for (name, value) in &response.headers {
        println!(
            "    {}: {}",
            name.bright_blue(),
            value.bright_yellow()
        );
    }
    
    if let Some(body) = &response.body {
        let body_str = String::from_utf8_lossy(body);
        if !body_str.is_empty() {
            println!("\n{}", body_str);
        }
    }
    
    Ok(())
}

pub fn print_flow(flow: &HttpFlow) -> BurpResult<()> {
    print_request(&flow.request)?;
    if let Some(response) = &flow.response {
        let elapsed = flow.elapsed_ms
            .map(|ms| Duration::from_millis(ms))
            .unwrap_or_default();
        print_response(response, elapsed)?;
    }
    println!("\n{}", "-".repeat(60).bright_black());
    Ok(())
}

pub fn print_scan_results(result: &ScanResult) -> BurpResult<()> {
    println!("{}", "\n=== SCAN RESULTS ===".bright_cyan().bold());
    println!("{}", result.summary());
    
    let by_severity = result.by_severity();
    
    for severity in &["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] {
        if let Some(findings) = by_severity.get(*severity) {
            if !findings.is_empty() {
                let colored_severity = match *severity {
                    "CRITICAL" => severity.bright_red().bold(),
                    "HIGH" => severity.red().bold(),
                    "MEDIUM" => severity.yellow().bold(),
                    "LOW" => severity.bright_blue(),
                    "INFO" => severity.bright_black(),
                    _ => severity.normal(),
                };
                
                println!("\n{}:", colored_severity);
                
                for finding in findings {
                    println!(
                        "  {} {} [{}]",
                        "•".bright_white(),
                        finding.title.bright_white(),
                        finding.parameter.as_deref().unwrap_or("n/a").bright_cyan()
                    );
                    println!(
                        "    {} {}",
                        "URL:".bright_black(),
                        finding.url.bright_yellow()
                    );
                    if !finding.description.is_empty() {
                        println!(
                            "    {} {}",
                            "Info:".bright_black(),
                            finding.description.bright_white()
                        );
                    }
                }
            }
        }
    }
    
    Ok(())
}

pub fn print_intruder_results(analysis: &IntruderAnalysis) -> BurpResult<()> {
    println!("{}", "\n=== INTRUDER RESULTS ===".bright_cyan().bold);
    
    let stats = &analysis.stats;
    println!("\n{}:", "Statistics".bright_white().bold());
    println!("  Total requests:    {}", stats.total_requests);
    println!("  Successful:        {}", stats.successful_requests.to_string().bright_green());
    println!("  Failed:            {}", stats.failed_requests.to_string().bright_red());
    println!("  Avg response time: {:.0}ms", stats.avg_response_time.as_millis());
    println!("  Response length:   {} bytes (avg)", stats.avg_response_length);
    
    println!("\n{}:", "Status Distribution".bright_white().bold());
    for (status, count) in &stats.status_distribution {
        let bar = "█".repeat(*count);
        let color = match status {
            200..=299 => bar.bright_green(),
            300..=399 => bar.bright_cyan(),
            400..=499 => bar.bright_yellow(),
            500..=599 => bar.bright_red(),
            _ => bar.bright_white(),
        };
        println!("  {} {} ({})", status, color, count);
    }
    
    if !analysis.anomalies.is_empty() {
        println!("\n{}:", "Anomalies Detected".bright_yellow().bold());
        for anomaly in &analysis.anomalies {
            let severity_color = match anomaly.severity {
                Severity::Critical | Severity::High => anomaly.severity.to_string().bright_red(),
                Severity::Medium => anomaly.severity.to_string().bright_yellow(),
                Severity::Low | Severity::Info => anomaly.severity.to_string().bright_blue(),
            };
            println!(
                "  {} [{}] {}",
                "•".bright_white(),
                severity_color,
                anomaly.description
            );
        }
    }
    
    Ok(())
}

pub fn print_finding_detailed(finding: &Finding) -> BurpResult<()> {
    let severity_color = match finding.severity {
        Severity::Critical | Severity::High => finding.severity.to_string().bright_red().bold(),
        Severity::Medium => finding.severity.to_string().bright_yellow().bold(),
        Severity::Low | Severity::Info => finding.severity.to_string().bright_blue(),
    };
    
    println!("\n{}", "=".repeat(60).bright_black());
    println!(
        "{} {} [{}]",
        "FINDING:".bright_cyan().bold,
        finding.title.bright_white().bold,
        severity_color
    );
    println!("{}", "=".repeat(60).bright_black());
    
    println!("  {} {}", "Type:".bright_blue(), finding.vulnerability_type);
    println!("  {} {}", "URL:".bright_blue(), finding.url.bright_yellow());
    if let Some(param) = &finding.parameter {
        println!("  {} {}", "Parameter:".bright_blue(), param.bright_cyan());
    }
    if let Some(cwe) = &finding.cwe_id {
        println!("  {} {}", "CWE:".bright_blue(), cwe.bright_magenta());
    }
    if let Some(cvss) = finding.cvss_score {
        println!("  {} {}", "CVSS:".bright_blue(), cvss.to_string().bright_magenta());
    }
    
    if !finding.description.is_empty() {
        println!("\n{}:", "Description".bright_white().bold());
        println!("  {}", finding.description);
    }
    
    println!("\n{}:", "Evidence".bright_white().bold());
    println!("  {} {}", "Request:".bright_blue(), finding.evidence.request);
    println!("  {} {}", "Response:".bright_blue(), finding.evidence.response);
    if let Some(snippet) = &finding.evidence.response_snippet {
        println!("  {} {}", "Snippet:".bright_blue(), snippet.bright_yellow());
    }
    if let Some(payload) = &finding.evidence.payload {
        println!("  {} {}", "Payload:".bright_blue(), payload.bright_red());
    }
    
    if !finding.remediation.is_empty() {
        println!("\n{}:", "Remediation".bright_green().bold());
        println!("  {}", finding.remediation);
    }
    
    Ok(())
}

pub fn print_banner() {
    println!("{}", r#"
    ____             __ _       
   / __ \__   _____/ /(_)______
  / / / / | / / _  / // / ___/ 
 / /_/ /| |/ /  __/ // / /__   
/_____/ |___/\___/_//_/ \___/   
                                "#.bright_cyan().bold());
    println!("  {} v{}", "Open-source web security toolkit".bright_white(), env!("CARGO_PKG_VERSION"));
    println!("  {}\n", "https://github.com/burpi/burpi".bright_blue());
}

pub fn print_error(msg: &str) {
    eprintln!("{} {}", "[!]".bright_red().bold(), msg.bright_red());
}

pub fn print_info(msg: &str) {
    println!("{} {}", "[*]".bright_cyan(), msg.bright_white());
}

pub fn print_success(msg: &str) {
    println!("{} {}", "[+]".bright_green().bold(), msg.bright_green());
}

pub fn print_warning(msg: &str) {
    println!("{} {}", "[-]".bright_yellow(), msg.bright_yellow());
}
```

### 5.2 JSON Output (`src/output/json.rs`)

```rust
use serde::{Deserialize, Serialize};
use crate::shared::http_types::HttpFlow;
use crate::core::scanner::findings::Finding;
use crate::core::intruder::result_analyzer::IntruderAnalysis;
use crate::core::scanner::engine::ScanResult;

#[derive(Debug, Serialize, Deserialize)]
pub struct JsonOutput<T: Serialize> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
    pub metadata: OutputMetadata,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OutputMetadata {
    pub tool: String,
    pub version: String,
    pub timestamp: String,
}

impl<T: Serialize> JsonOutput<T> {
    pub fn success(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
            metadata: OutputMetadata {
                tool: "burpi".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                timestamp: chrono::Utc::now().to_rfc3339(),
            },
        }
    }

    pub fn error(msg: &str) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(msg.to_string()),
            metadata: OutputMetadata {
                tool: "burpi".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                timestamp: chrono::Utc::now().to_rfc3339(),
            },
        }
    }
}

pub fn scan_result_to_json(result: &ScanResult) -> JsonOutput<ScanResultJson> {
    JsonOutput::success(ScanResultJson {
        target: result.target.clone(),
        findings: result.findings.clone(),
        stats: ScanStats {
            duration_ms: result.duration.as_millis() as u64,
            checks_run: result.checks_run,
            parameters_found: result.parameters_found,
            findings_by_severity: result.by_severity()
                .into_iter()
                .map(|(k, v)| (k, v.len()))
                .collect(),
        },
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanResultJson {
    pub target: String,
    pub findings: Vec<Finding>,
    pub stats: ScanStats,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanStats {
    pub duration_ms: u64,
    pub checks_run: usize,
    pub parameters_found: usize,
    pub findings_by_severity: std::collections::HashMap<String, usize>,
}

pub fn intruder_result_to_json(analysis: &IntruderAnalysis) -> JsonOutput<IntruderAnalysis> {
    JsonOutput::success(analysis.clone())
}

pub fn flows_to_json(flows: &[HttpFlow]) -> JsonOutput<Vec<HttpFlow>> {
    JsonOutput::success(flows.to_vec())
}
```

### 5.3 HTML Report Generator (`src/shared/report.rs`)

```rust
use crate::core::scanner::findings::{Finding, Severity};
use crate::core::scanner::engine::ScanResult;
use crate::shared::error::BurpResult;

pub fn generate_html_report(result: &ScanResult) -> BurpResult<String> {
    let findings_html = result.findings.iter().map(|f| finding_to_html(f)).collect::<Vec<_>>().join("\n");
    
    let by_severity = result.by_severity();
    let critical_count = by_severity.get("CRITICAL").map(|v| v.len()).unwrap_or(0);
    let high_count = by_severity.get("HIGH").map(|v| v.len()).unwrap_or(0);
    let medium_count = by_severity.get("MEDIUM").map(|v| v.len()).unwrap_or(0);
    let low_count = by_severity.get("LOW").map(|v| v.len()).unwrap_or(0);
    let info_count = by_severity.get("INFO").map(|v| v.len()).unwrap_or(0);

    let html = format!(r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Burpi Security Report - {}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; padding: 20px; }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        .header {{ background: linear-gradient(135deg, #1a1b27 0%, #2d333b 100%); padding: 30px; border-radius: 10px; margin-bottom: 30px; border: 1px solid #30363d; }}
        .header h1 {{ color: #58a6ff; font-size: 2em; margin-bottom: 10px; }}
        .header p {{ color: #8b949e; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 30px; }}
        .stat-card {{ background: #161b22; padding: 20px; border-radius: 8px; border: 1px solid #30363d; text-align: center; }}
        .stat-card h3 {{ color: #8b949e; font-size: 0.9em; margin-bottom: 5px; }}
        .stat-card .number {{ font-size: 2em; font-weight: bold; }}
        .critical {{ color: #f85149; }}
        .high {{ color: #f0883e; }}
        .medium {{ color: #d29922; }}
        .low {{ color: #58a6ff; }}
        .info {{ color: #8b949e; }}
        .findings {{ margin-top: 30px; }}
        .finding {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; margin-bottom: 15px; overflow: hidden; }}
        .finding-header {{ padding: 15px 20px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #30363d; }}
        .finding-title {{ font-size: 1.1em; font-weight: 600; }}
        .badge {{ padding: 4px 12px; border-radius: 20px; font-size: 0.8em; font-weight: 600; text-transform: uppercase; }}
        .badge-critical {{ background: #f85149; color: white; }}
        .badge-high {{ background: #f0883e; color: white; }}
        .badge-medium {{ background: #d29922; color: #0d1117; }}
        .badge-low {{ background: #58a6ff; color: #0d1117; }}
        .badge-info {{ background: #8b949e; color: #0d1117; }}
        .finding-body {{ padding: 20px; }}
        .finding-body p {{ margin-bottom: 10px; }}
        .finding-body .label {{ color: #8b949e; font-weight: 600; }}
        .finding-body .value {{ color: #c9d1d9; }}
        .evidence {{ background: #0d1117; padding: 15px; border-radius: 6px; margin-top: 10px; font-family: 'Monaco', 'Menlo', monospace; font-size: 0.9em; overflow-x: auto; border: 1px solid #21262d; }}
        .remediation {{ background: #0d4429; border: 1px solid #238636; padding: 15px; border-radius: 6px; margin-top: 10px; }}
        .remediation h4 {{ color: #3fb950; margin-bottom: 8px; }}
        .footer {{ text-align: center; margin-top: 40px; padding: 20px; color: #8b949e; border-top: 1px solid #30363d; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 Burpi Security Report</h1>
            <p>Target: {} | Generated: {}</p>
            <p>Scan duration: {:.2}s | Checks run: {} | Parameters found: {}</p>
        </div>

        <div class="stats">
            <div class="stat-card"><h3>CRITICAL</h3><div class="number critical">{}</div></div>
            <div class="stat-card"><h3>HIGH</h3><div class="number high">{}</div></div>
            <div class="stat-card"><h3>MEDIUM</h3><div class="number medium">{}</div></div>
            <div class="stat-card"><h3>LOW</h3><div class="number low">{}</div></div>
            <div class="stat-card"><h3>INFO</h3><div class="number info">{}</div></div>
        </div>

        <div class="findings">
            <h2 style="color: #58a6ff; margin-bottom: 20px;">Findings ({})</h2>
            {}
        </div>

        <div class="footer">
            <p>Generated by Burpi v{} | Open-source web security toolkit</p>
        </div>
    </div>
</body>
</html>"#,
        result.target,
        result.target,
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
        result.duration.as_secs_f64(),
        result.checks_run,
        result.parameters_found,
        critical_count,
        high_count,
        medium_count,
        low_count,
        info_count,
        result.findings.len(),
        findings_html,
        env!("CARGO_PKG_VERSION"),
    );

    Ok(html)
}

fn finding_to_html(finding: &Finding) -> String {
    let badge_class = match finding.severity {
        Severity::Critical => "badge-critical",
        Severity::High => "badge-high",
        Severity::Medium => "badge-medium",
        Severity::Low => "badge-low",
        Severity::Info => "badge-info",
    };

    let cwe_html = finding.cwe_id.as_ref()
        .map(|cwe| format!("<p><span class=\"label\">CWE:</span> <span class=\"value\">{}</span></p>", cwe))
        .unwrap_or_default();

    let cvss_html = finding.cvss_score
        .map(|cvss| format!("<p><span class=\"label\">CVSS:</span> <span class=\"value\">{}</span></p>", cvss))
        .unwrap_or_default();

    let param_html = finding.parameter.as_ref()
        .map(|p| format!("<p><span class=\"label\">Parameter:</span> <span class=\"value\">{}</span></p>", p))
        .unwrap_or_default();

    let payload_html = finding.evidence.payload.as_ref()
        .map(|p| format!("<p><span class=\"label\">Payload:</span> <span class=\"value\"><code>{}</code></span></p>", p))
        .unwrap_or_default();

    format!(r#"
    <div class="finding">
        <div class="finding-header">
            <span class="finding-title">{}</span>
            <span class="badge {}">{}</span>
        </div>
        <div class="finding-body">
            <p><span class="label">Type:</span> <span class="value">{}</span></p>
            <p><span class="label">URL:</span> <span class="value">{}</span></p>
            {}{}{}{}
            <p><span class="label">Description:</span></p>
            <p>{}</p>
            <div class="evidence">
                <strong>Request:</strong><br>{}
            </div>
            <div class="evidence">
                <strong>Response:</strong><br>{}
            </div>
            <div class="remediation">
                <h4>Remediation</h4>
                <p>{}</p>
            </div>
        </div>
    </div>"#,
        finding.title,
        badge_class,
        finding.severity,
        finding.vulnerability_type,
        finding.url,
        param_html,
        cwe_html,
        cvss_html,
        payload_html,
        finding.description,
        finding.evidence.request,
        finding.evidence.response,
        finding.remediation,
    )
}
```

### 5.4 Markdown Report Generator

```rust
use crate::core::scanner::engine::ScanResult;
use crate::shared::error::BurpResult;

pub fn generate_markdown_report(result: &ScanResult) -> BurpResult<String> {
    let by_severity = result.by_severity();
    
    let mut md = format!(
        "# 🔒 Burpi Security Report\n\n\
         **Target:** {} \n\
         **Date:** {} \n\
         **Duration:** {:.2}s \n\
         **Checks Run:** {} \n\
         **Parameters Found:** {} \n\
         **Total Findings:** {}\n\n\
         ---\n\n",
        result.target,
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
        result.duration.as_secs_f64(),
        result.checks_run,
        result.parameters_found,
        result.findings.len(),
    );

    // Summary table
    md.push_str("## Summary\n\n");
    md.push_str("| Severity | Count |\n");
    md.push_str("|----------|-------|\n");
    for severity in &["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] {
        let count = by_severity.get(*severity).map(|v| v.len()).unwrap_or(0);
        if count > 0 {
            md.push_str(&format!("| {} | {} |\n", severity, count));
        }
    }
    md.push_str("\n");

    // Detailed findings
    md.push_str("## Findings\n\n");
    
    for (i, finding) in result.findings.iter().enumerate() {
        md.push_str(&format!(
            "### {}. [{}] {}\n\n\
             - **Type:** {}\n\
             - **URL:** `{}`\n",
            i + 1,
            finding.severity,
            finding.title,
            finding.vulnerability_type,
            finding.url,
        ));
        
        if let Some(param) = &finding.parameter {
            md.push_str(&format!("- **Parameter:** `{}`\n", param));
        }
        if let Some(cwe) = &finding.cwe_id {
            md.push_str(&format!("- **CWE:** {}\n", cwe));
        }
        if let Some(cvss) = finding.cvss_score {
            md.push_str(&format!("- **CVSS:** {}\n", cvss));
        }
        
        if !finding.description.is_empty() {
            md.push_str(&format!("\n{}\n", finding.description));
        }
        
        md.push_str("\n**Evidence:**\n");
        md.push_str(&format!("```\n{}\n```\n", finding.evidence.request));
        
        if !finding.remediation.is_empty() {
            md.push_str(&format!("\n**Remediation:** {}\n", finding.remediation));
        }
        
        md.push_str("\n---\n\n");
    }

    md.push_str(&format!(
        "\n*Generated by Burpi v{}*\n",
        env!("CARGO_PKG_VERSION")
    ));

    Ok(md)
}
```

### 5.5 Decoder Engine (`src/core/decoder/encodings.rs`)

```rust
use crate::cli::decoder::DecodeMode;
use crate::shared::error::BurpResult;

pub fn decode(input: &str, mode: &DecodeMode, double_decode: bool) -> BurpResult<String> {
    let mut result = match mode {
        DecodeMode::Url => url_decode(input)?,
        DecodeMode::Base64 => base64_decode(input)?,
        DecodeMode::Html => html_decode(input),
        DecodeMode::Hex => hex_decode(input)?,
        DecodeMode::Utf8 => utf8_decode(input)?,
    };
    
    if double_decode {
        result = match mode {
            DecodeMode::Url => url_decode(&result)?,
            DecodeMode::Base64 => base64_decode(&result)?,
            DecodeMode::Html => html_decode(&result),
            DecodeMode::Hex => hex_decode(&result)?,
            DecodeMode::Utf8 => utf8_decode(&result)?,
        };
    }
    
    Ok(result)
}

fn url_decode(input: &str) -> BurpResult<String> {
    urlencoding::decode(input)
        .map(|s| s.to_string())
        .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))
}

fn base64_decode(input: &str) -> BurpResult<String> {
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD.decode(input)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input))
        .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;
    String::from_utf8(decoded)
        .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))
}

fn html_decode(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&#x2F;", "/")
        .replace("&#47;", "/")
}

fn hex_decode(input: &str) -> BurpResult<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = hex::decode(&cleaned)
        .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))?;
    String::from_utf8(bytes)
        .map_err(|e| crate::shared::error::BurpError::InvalidInput(e.to_string()))
}

fn utf8_decode(input: &str) -> BurpResult<String> {
    // Try to parse Unicode escape sequences
    let mut result = String::new();
    let mut chars = input.chars();
    
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(code_point) = u32::from_str_radix(&hex, 16) {
                        if let Some(c) = char::from_u32(code_point) {
                            result.push(c);
                        } else {
                            result.push_str(&format!("\\u{}", hex));
                        }
                    } else {
                        result.push_str(&format!("\\u{}", hex));
                    }
                }
                Some('n') => result.push('\n'),
                Some('r') => result.push('\r'),
                Some('t') => result.push('\t'),
                Some('\\') => result.push('\\'),
                Some(other) => {
                    result.push('\\');
                    result.push(other);
                }
                None => result.push('\\'),
            }
        } else {
            result.push(c);
        }
    }
    
    Ok(result)
}

pub fn encode(input: &str, mode: &DecodeMode) -> BurpResult<String> {
    match mode {
        DecodeMode::Url => Ok(urlencoding::encode(input).to_string()),
        DecodeMode::Base64 => {
            use base64::Engine;
            Ok(base64::engine::general_purpose::STANDARD.encode(input.as_bytes()))
        }
        DecodeMode::Html => Ok(input
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")),
        DecodeMode::Hex => Ok(hex::encode(input.as_bytes())),
        DecodeMode::Utf8 => Ok(input.to_string()),
    }
}
```

### 5.6 Decoder Command Handler (`src/commands/decoder.rs`)

```rust
use crate::cli::decoder::{DecoderArgs, DecodeMode};
use crate::shared::error::BurpResult;
use crate::core::decoder::encodings::{decode, encode};
use crate::output::terminal;

pub fn execute(args: DecoderArgs) -> BurpResult<()> {
    let result = if args.decode {
        encode(&args.input, &args.mode)?
    } else {
        decode(&args.input, &args.mode, false)?
    };
    
    terminal::print_info(&format!("Mode: {:?}", args.mode));
    terminal::print_info(&format!("Input: {}", args.input));
    println!("\n{}\n", result.bright_green());
    
    Ok(())
}
```

### 5.7 Report Command Handler (`src/commands/report.rs`)

```rust
use crate::cli::report::{ReportArgs, ReportFormat};
use crate::shared::error::BurpResult;
use crate::core::scanner::findings::Finding;
use crate::core::scanner::engine::ScanResult;
use crate::output::terminal;
use std::time::Duration;

pub fn execute(args: ReportArgs) -> BurpResult<()> {
    // Read findings from file
    let content = std::fs::read_to_string(&args.input)
        .map_err(|e| crate::shared::error::BurpError::Storage(e.to_string()))?;
    let findings: Vec<Finding> = serde_json::from_str(&content)?;
    
    // Filter by severity if specified
    let findings = if let Some(severity) = &args.severity {
        findings.into_iter()
            .filter(|f| f.severity.to_string().to_lowercase() == severity.to_lowercase())
            .collect()
    } else {
        findings
    };
    
    // Create a scan result for report generation
    let result = ScanResult {
        target: "Multiple targets".to_string(),
        findings,
        duration: Duration::ZERO,
        checks_run: 0,
        parameters_found: 0,
    };
    
    // Generate report
    let report = match args.format {
        ReportFormat::Text => {
            terminal::print_scan_results(&result)?;
            return Ok(());
        }
        ReportFormat::Json => {
            serde_json::to_string_pretty(&result.findings)?
        }
        ReportFormat::Html => {
            crate::shared::report::generate_html_report(&result)?
        }
        ReportFormat::Markdown => {
            crate::shared::report::generate_markdown_report(&result)?
        }
    };
    
    // Output
    if let Some(output_path) = &args.output {
        std::fs::write(output_path, &report)?;
        terminal::print_success(&format!("Report saved to: {}", output_path.display()));
    } else {
        println!("{}", report);
    }
    
    Ok(())
}
```

### 5.8 Config Command Handler (`src/commands/config.rs`)

```rust
use crate::cli::config::{ConfigArgs, ConfigAction};
use crate::shared::error::BurpResult;
use crate::shared::config::BurpConfig;
use crate::output::terminal;

pub fn execute(args: ConfigArgs) -> BurpResult<()> {
    match args.action {
        ConfigAction::Show => {
            let config = BurpConfig::default()?;
            let toml = toml::to_string_pretty(&config)?;
            println!("{}", toml);
        }
        ConfigAction::Init { output } => {
            let config = BurpConfig::default()?;
            let toml = toml::to_string_pretty(&config)?;
            std::fs::write(&output, toml)?;
            terminal::print_success(&format!("Config file created: {}", output.display()));
        }
        ConfigAction::Validate { file } => {
            match BurpConfig::load(Some(file.to_str().unwrap_or(""))) {
                Ok(_) => terminal::print_success("Configuration file is valid"),
                Err(e) => terminal::print_error(&format!("Invalid configuration: {}", e)),
            }
        }
    }
    Ok(())
}
```

### 5.9 Cross-Compilation Setup

Para compilar desde Windows hacia Debian 13:

```bash
# 1. Instalar el target de Linux
rustup target add x86_64-unknown-linux-gnu

# 2. Instalar cross-compilation tools (Windows)
# Opción A: Usar cargo-cross (recomendado)
cargo install cross

# Opción B: Instalar manualmente
# Descargar musl-tools para Linux static linking

# 3. Compilar con cross
cross build --release --target x86_64-unknown-linux-gnu

# 4. El binario estará en:
# target/x86_64-unknown-linux-gnu/release/burpi
```

**Cross.toml** para configuración de cross:

```toml
[target.x86_64-unknown-linux-gnu]
image = "rust:latest"
pre-build = [
    "dpkg --add-architecture amd64",
    "apt-get update && apt-get install -y gcc-multilib"
]
```

### 5.10 Package con cargo-deb

```bash
# Instalar cargo-deb
cargo install cargo-deb

# Configurar en Cargo.toml
[package.metadata.deb]
maintainer = "Burpi Contributors"
copyright = "2026, Burpi Contributors"
license-file = ["LICENSE"]
depends = "libc6"
extended-description = "Open-source CLI web security testing toolkit"
section = "net"
priority = "optional"
assets = [
    ["target/release/burpi", "usr/bin/", "755"],
]
```

```bash
# Generar .deb
cargo deb --no-build --target x86_64-unknown-linux-gnu

# El .deb estará en:
# target/x86_64-unknown-linux-gnu/debian/burpi_0.1.0_amd64.deb
```

### 5.11 Shell Completions

```rust
// src/cli/completions.rs
use clap_complete::{generate, shells::{Bash, Zsh, Fish}};
use std::io;
use super::Cli;

pub fn generate_completions(shell: &str) {
    let mut cmd = Cli::command();
    
    match shell {
        "bash" => generate(Bash, &mut cmd, "burpi", &mut io::stdout()),
        "zsh" => generate(Zsh, &mut cmd, "burpi", &mut io::stdout()),
        "fish" => generate(Fish, &mut cmd, "burpi", &mut io::stdout()),
        _ => eprintln!("Unsupported shell: {}", shell),
    }
}
```

---

## Verificación de la Fase 5

```bash
# 1. Compilar
cargo build --release

# 2. Test Decoder
./target/release/burpi decoder --mode url --input "%3Cscript%3Ealert(1)%3C/script%3E"
./target/release/burpi decoder --mode base64 --input "SGVsbG8gV29ybGQ="
./target/release/burpi decoder --mode hex --input "48656c6c6f"

# 3. Test Config
./target/release/burpi config init --output burpi.toml
./target/release/burpi config show
./target/release/burpi config validate --file burpi.toml

# 4. Test Report generation
./target/release/burpi scan --target "https://httpbin.org" --checks headers --output findings.json
./target/release/burpi report --input findings.json --format html --output report.html

# 5. Cross-compile para Debian
cross build --release --target x86_64-unknown-linux-gnu

# 6. Verificar binario
file target/x86_64-unknown-linux-gnu/release/burpi
# Debería mostrar: ELF 64-bit LSB executable, x86-64

# 7. Generar .deb
cargo deb --no-build --target x86_64-unknown-linux-gnu
```

---

## Archivos a Crear en esta Fase

| Archivo | Contenido |
|---------|-----------|
| `src/output/mod.rs` | Module declarations |
| `src/output/terminal.rs` | Colored terminal output |
| `src/output/json.rs` | JSON structured output |
| `src/core/decoder/mod.rs` | Module declarations |
| `src/core/decoder/encodings.rs` | Encoding/decoding engine |
| `src/shared/report.rs` | HTML/Markdown report generation |
| `src/commands/decoder.rs` | Decoder command handler |
| `src/commands/report.rs` | Report command handler |
| `src/commands/config.rs` | Config command handler |
| `src/cli/completions.rs` | Shell completion generation |
| `Cross.toml` | Cross-compilation config |
| `burpi.toml` (example) | Example config file |

---

*Fase 5 creada: 2026-08-29*
