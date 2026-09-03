use std::path::PathBuf;

use console::style;
use dialoguer::{Confirm, Input, Select};

use super::decoder::DecoderArgs;
use super::intruder::{AttackMode, IntruderArgs};
use super::proxy::{ProxyArgs, ProxyFormat};
use super::repeater::RepeaterArgs;
use super::report::{ReportArgs, ReportFormat};
use super::scan::ScanArgs;
use super::Commands;
use crate::shared::decode_mode::DecodeMode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn run_interactive() -> Commands {
    print_banner();

    let commands = vec![
        "proxy     Iniciar proxy MITM para interceptar tráfico HTTP/HTTPS",
        "repeater  Reenviar requests modificados manualmente (Repeater)",
        "intruder  Fuzzing automatizado con payloads (Intruder)",
        "scan      Escaneo automático de vulnerabilidades",
        "decoder   Encoding/Decoding de strings (URL, Base64, HTML, Hex)",
        "report    Generar reportes de findings",
        "web       Dashboard web en tiempo real",
    ];

    let selection = Select::new()
        .with_prompt(style("Select command").bold().to_string())
        .items(&commands)
        .default(0)
        .interact()
        .unwrap_or_else(|e| {
            eprintln!("Error: {e}");
            std::process::exit(1);
        });

    match selection {
        0 => build_proxy(),
        1 => build_repeater(),
        2 => build_intruder(),
        3 => build_scan(),
        4 => build_decoder(),
        5 => build_report(),
        6 => build_web(),
        _ => unreachable!(),
    }
}

fn build_proxy() -> Commands {
    println!("\n{}", style("▸ Proxy MITM").cyan().bold());

    let listen: String = Input::new()
        .with_prompt("Listen address")
        .default("127.0.0.1".into())
        .interact_text()
        .unwrap();

    let port: u16 = Input::new()
        .with_prompt("Port")
        .default(8080)
        .interact_text()
        .unwrap();

    let no_intercept = Confirm::new()
        .with_prompt("No intercept requests (log only)?")
        .default(false)
        .interact()
        .unwrap();

    let upstream: Option<String> = Input::new()
        .with_prompt("Upstream proxy (optional, e.g. socks5://127.0.0.1:9050)")
        .allow_empty(true)
        .default(String::new())
        .interact_text()
        .ok()
        .filter(|s| !s.is_empty());

    let save: Option<String> = Input::new()
        .with_prompt("Save traffic to file (optional)")
        .allow_empty(true)
        .default(String::new())
        .interact_text()
        .ok()
        .filter(|s| !s.is_empty());

    Commands::Proxy(ProxyArgs {
        listen,
        port,
        no_intercept,
        save,
        format: ProxyFormat::Text,
        upstream,
    })
}

fn build_repeater() -> Commands {
    println!("\n{}", style("▸ Repeater").cyan().bold());

    let target: String = Input::new()
        .with_prompt("Target URL")
        .interact_text()
        .unwrap();

    let method: String = Select::new()
        .with_prompt("HTTP Method")
        .items(&["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
        .default(0)
        .interact()
        .map(|i| ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"][i].to_string())
        .unwrap();

    let mut headers = Vec::new();
    loop {
        let add = Confirm::new()
            .with_prompt("Add header?")
            .default(false)
            .interact()
            .unwrap();
        if !add {
            break;
        }
        let header: String = Input::new()
            .with_prompt("Header (Name: Value)")
            .interact_text()
            .unwrap();
        headers.push(header);
    }

    let data = if ["POST", "PUT", "PATCH"].contains(&method.as_str()) {
        let d: String = Input::new()
            .with_prompt("Request body")
            .allow_empty(true)
            .default(String::new())
            .interact_text()
            .unwrap();
        if d.is_empty() {
            None
        } else {
            Some(d)
        }
    } else {
        None
    };

    let timeout: u64 = Input::new()
        .with_prompt("Timeout (ms)")
        .default(10_000)
        .interact_text()
        .unwrap();

    Commands::Repeater(RepeaterArgs {
        target,
        method,
        header: headers,
        data,
        raw: None,
        timeout,
        no_follow: false,
        verbose_headers: false,
    })
}

fn build_intruder() -> Commands {
    println!("\n{}", style("▸ Intruder").cyan().bold());

    let target: String = Input::new()
        .with_prompt("Target URL (use [*] for payload position)")
        .interact_text()
        .unwrap();

    let method: String = Select::new()
        .with_prompt("HTTP Method")
        .items(&["GET", "POST", "PUT", "PATCH"])
        .default(0)
        .interact()
        .map(|i| ["GET", "POST", "PUT", "PATCH"][i].to_string())
        .unwrap();

    let mode_idx = Select::new()
        .with_prompt("Attack mode")
        .items(&["Sniper", "Battering Ram", "Pitchfork", "Cluster Bomb"])
        .default(0)
        .interact()
        .unwrap();
    let mode = match mode_idx {
        0 => AttackMode::Sniper,
        1 => AttackMode::BatteringRam,
        2 => AttackMode::Pitchfork,
        3 => AttackMode::ClusterBomb,
        _ => unreachable!(),
    };

    let payload_source = Select::new()
        .with_prompt("Payload source")
        .items(&["Inline list (comma-separated)", "Wordlist file"])
        .default(0)
        .interact()
        .unwrap();

    let (wordlist, payloads) = match payload_source {
        0 => {
            let p: String = Input::new()
                .with_prompt("Payloads (comma-separated)")
                .interact_text()
                .unwrap();
            (None, Some(p))
        }
        1 => {
            let w: String = Input::new()
                .with_prompt("Wordlist path")
                .interact_text()
                .unwrap();
            (Some(PathBuf::from(w)), None)
        }
        _ => unreachable!(),
    };

    let threads: usize = Input::new()
        .with_prompt("Concurrent threads")
        .default(10)
        .interact_text()
        .unwrap();

    Commands::Intruder(IntruderArgs {
        target,
        method,
        header: Vec::new(),
        data: None,
        wordlist,
        payloads,
        mode,
        threads,
        delay: 0,
        timeout: 10_000,
        output: None,
        filter_status: None,
        sort_by_length: false,
    })
}

fn build_scan() -> Commands {
    println!("\n{}", style("▸ Scanner").cyan().bold());

    let target: String = Input::new()
        .with_prompt("Target URL")
        .interact_text()
        .unwrap();

    let checks: String = Input::new()
        .with_prompt("Checks (comma-separated)")
        .default("xss,sqli,redirect,headers,info_disc,endpoints".into())
        .interact_text()
        .unwrap();

    let follow_redirects = Confirm::new()
        .with_prompt("Follow redirects?")
        .default(false)
        .interact()
        .unwrap();

    let concurrency: usize = Input::new()
        .with_prompt("Max concurrent requests")
        .default(10)
        .interact_text()
        .unwrap();

    let depth: u32 = Input::new()
        .with_prompt("Crawl depth (0 = target only)")
        .default(0)
        .interact_text()
        .unwrap();

    let output: Option<PathBuf> = Input::new()
        .with_prompt("Save findings to file (optional)")
        .allow_empty(true)
        .default(String::new())
        .interact_text()
        .ok()
        .filter(|s: &String| !s.is_empty())
        .map(PathBuf::from);

    Commands::Scan(ScanArgs {
        target,
        checks,
        follow_redirects,
        cookie: None,
        auth_request: None,
        concurrency,
        timeout: 10_000,
        output,
        user_agent: None,
        depth,
        severity: None,
        method: "GET".into(),
        data: None,
        content_type: None,
        discover_params: false,
        nuclei: false,
        nuclei_binary: "nuclei".into(),
        nuclei_templates: None,
        nuclei_severity: None,
        nuclei_tags: None,
        nuclei_rate_limit: None,
    })
}

fn build_decoder() -> Commands {
    println!("\n{}", style("▸ Decoder").cyan().bold());

    let mode_idx = Select::new()
        .with_prompt("Encoding mode")
        .items(&["URL", "Base64", "HTML", "Hex", "UTF-8"])
        .default(0)
        .interact()
        .unwrap();
    let mode = match mode_idx {
        0 => DecodeMode::Url,
        1 => DecodeMode::Base64,
        2 => DecodeMode::Html,
        3 => DecodeMode::Hex,
        4 => DecodeMode::Utf8,
        _ => unreachable!(),
    };

    let input: String = Input::new()
        .with_prompt("Input string")
        .interact_text()
        .unwrap();

    let encode = Confirm::new()
        .with_prompt("Encode instead of decode?")
        .default(false)
        .interact()
        .unwrap();

    Commands::Decoder(DecoderArgs {
        mode,
        input,
        encode,
        double: false,
    })
}

fn build_report() -> Commands {
    println!("\n{}", style("▸ Report Generator").cyan().bold());

    let input: String = Input::new()
        .with_prompt("Findings JSON file")
        .interact_text()
        .unwrap();

    let format_idx = Select::new()
        .with_prompt("Report format")
        .items(&["Text (terminal)", "HTML", "Markdown", "JSON"])
        .default(0)
        .interact()
        .unwrap();
    let format = match format_idx {
        0 => ReportFormat::Text,
        1 => ReportFormat::Html,
        2 => ReportFormat::Markdown,
        3 => ReportFormat::Json,
        _ => unreachable!(),
    };

    let output: Option<PathBuf> = Input::new()
        .with_prompt("Output file (optional, stdout if empty)")
        .allow_empty(true)
        .default(String::new())
        .interact_text()
        .ok()
        .filter(|s: &String| !s.is_empty())
        .map(PathBuf::from);

    let severity: Option<String> = Input::new()
        .with_prompt("Filter by severity (optional: critical,high,medium,low,info)")
        .allow_empty(true)
        .default(String::new())
        .interact_text()
        .ok()
        .filter(|s: &String| !s.is_empty());

    Commands::Report(ReportArgs {
        input: PathBuf::from(input),
        format,
        output,
        severity,
        include_evidence: false,
        include_remediation: false,
    })
}

fn build_web() -> Commands {
    println!("\n{}", style("▸ Web Dashboard").cyan().bold());

    let host: String = Input::new()
        .with_prompt("Host")
        .default("127.0.0.1".into())
        .interact_text()
        .unwrap();

    let port: u16 = Input::new()
        .with_prompt("Port")
        .default(3000)
        .interact_text()
        .unwrap();

    let project_dir: Option<String> = Input::new()
        .with_prompt("Project directory (optional)")
        .allow_empty(true)
        .default(String::new())
        .interact_text()
        .ok()
        .filter(|s: &String| !s.is_empty());

    Commands::Web(super::web::WebArgs {
        host,
        port,
        project_dir,
        reports_dir: None,
    })
}

fn print_banner() {
    println!(
        r#"
{}
{} v{}
{}

"#,
        style("  ⣿ Burpi Interactive Mode").cyan().bold(),
        style("  Open-source CLI web security testing toolkit").dim(),
        style(VERSION).green().bold(),
        style("  >_ Type or select to hack.").dim(),
    );
}
