pub mod config;
pub mod decoder;
pub mod interactive;
pub mod intruder;
pub mod proxy;
pub mod repeater;
pub mod report;
pub mod scan;
pub mod web;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Burpi — Open-source CLI web security testing toolkit.
#[derive(Parser)]
#[command(
    name = "burpi",
    about = "Open-source CLI web security testing toolkit",
    version = env!("CARGO_PKG_VERSION"),
    after_help = "Examples:\n  burpi proxy --listen 127.0.0.1 --port 8080\n  burpi repeater --target https://example.com\n  burpi scan --target https://example.com --checks xss,sqli",
)]
pub struct Cli {
    /// Ruta a archivo de configuración TOML personalizado.
    #[arg(short, long, global = true, env = "BURPI_CONFIG")]
    pub config: Option<PathBuf>,

    /// Nivel de verbosidad (-v info, -vv debug, -vvv trace).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Modo silencioso — suppress一切 output except errors.
    #[arg(short, long, global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Iniciar proxy MITM para interceptar tráfico HTTP/HTTPS.
    Proxy(proxy::ProxyArgs),

    /// Reenviar requests modificados manualmente (Repeater).
    Repeater(repeater::RepeaterArgs),

    /// Fuzzing automatizado con payloads (Intruder).
    Intruder(intruder::IntruderArgs),

    /// Escaneo automático de vulnerabilidades.
    Scan(scan::ScanArgs),

    /// Encoding/Decoding de strings (URL, Base64, HTML, Hex).
    Decoder(decoder::DecoderArgs),

    /// Generar reportes de findings.
    Report(report::ReportArgs),

    /// Gestionar configuración de Burpi.
    Config(config::ConfigArgs),

    /// Dashboard web en tiempo real con métricas, reportes y changelog.
    Web(web::WebArgs),
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn verify_cli() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parse_proxy_defaults() {
        let cli = Cli::try_parse_from(["burpi", "proxy"]).unwrap();
        match cli.command.unwrap() {
            Commands::Proxy(args) => {
                assert_eq!(args.listen, "127.0.0.1");
                assert_eq!(args.port, 8080);
                assert!(!args.no_intercept);
            }
            _ => panic!("Expected Proxy command"),
        }
    }

    #[test]
    fn parse_proxy_custom() {
        let cli = Cli::try_parse_from([
            "burpi",
            "proxy",
            "--listen",
            "0.0.0.0",
            "--port",
            "9090",
            "--no-intercept",
            "--upstream",
            "socks5://127.0.0.1:9050",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Commands::Proxy(args) => {
                assert_eq!(args.listen, "0.0.0.0");
                assert_eq!(args.port, 9090);
                assert!(args.no_intercept);
                assert_eq!(args.upstream, Some("socks5://127.0.0.1:9050".into()));
            }
            _ => panic!("Expected Proxy command"),
        }
    }

    #[test]
    fn parse_repeater() {
        let cli = Cli::try_parse_from([
            "burpi",
            "repeater",
            "--target",
            "https://example.com",
            "--method",
            "POST",
            "--data",
            r#"{"key":"value"}"#,
            "-H",
            "Content-Type: application/json",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Commands::Repeater(args) => {
                assert_eq!(args.target, "https://example.com");
                assert_eq!(args.method, "POST");
                assert_eq!(args.data, Some(r#"{"key":"value"}"#.into()));
                assert_eq!(args.header, vec!["Content-Type: application/json"]);
            }
            _ => panic!("Expected Repeater command"),
        }
    }

    #[test]
    fn parse_scan() {
        let cli = Cli::try_parse_from([
            "burpi",
            "scan",
            "--target",
            "https://example.com",
            "--checks",
            "xss,sqli,headers",
            "--concurrency",
            "20",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Commands::Scan(args) => {
                assert_eq!(args.target, "https://example.com");
                assert_eq!(args.checks, "xss,sqli,headers");
                assert_eq!(args.concurrency, 20);
            }
            _ => panic!("Expected Scan command"),
        }
    }

    #[test]
    fn parse_decoder() {
        let cli = Cli::try_parse_from([
            "burpi",
            "decoder",
            "--mode",
            "url",
            "--input",
            "hello%20world",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Commands::Decoder(args) => {
                assert_eq!(args.input, "hello%20world");
                assert!(!args.encode);
            }
            _ => panic!("Expected Decoder command"),
        }
    }

    #[test]
    fn parse_decoder_encode_flag() {
        let cli = Cli::try_parse_from([
            "burpi", "decoder", "--mode", "base64", "--input", "test", "--encode",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Commands::Decoder(args) => {
                assert!(args.encode);
            }
            _ => panic!("Expected Decoder command"),
        }
    }

    #[test]
    fn parse_intruder_with_wordlist() {
        let cli = Cli::try_parse_from([
            "burpi",
            "intruder",
            "--target",
            "http://x.com/?id=§",
            "--wordlist",
            "/tmp/wordlist.txt",
            "--mode",
            "sniper",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Commands::Intruder(args) => {
                assert_eq!(args.target, "http://x.com/?id=§");
                assert!(args.wordlist.is_some());
            }
            _ => panic!("Expected Intruder command"),
        }
    }

    #[test]
    fn parse_intruder_with_payloads() {
        let cli = Cli::try_parse_from([
            "burpi",
            "intruder",
            "--target",
            "http://x.com/?id=§",
            "--payloads",
            "1,2,3,4,5",
            "--mode",
            "cluster-bomb",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Commands::Intruder(args) => {
                assert_eq!(args.payloads, Some("1,2,3,4,5".into()));
            }
            _ => panic!("Expected Intruder command"),
        }
    }

    #[test]
    fn parse_global_verbose_flags() {
        let cli = Cli::try_parse_from(["burpi", "-vvv", "proxy"]).unwrap();
        assert_eq!(cli.verbose, 3);

        let cli = Cli::try_parse_from(["burpi", "-q", "proxy"]).unwrap();
        assert!(cli.quiet);
    }

    #[test]
    fn parse_config_show() {
        let cli = Cli::try_parse_from(["burpi", "config", "show"]).unwrap();
        match cli.command.unwrap() {
            Commands::Config(args) => match args.action {
                config::ConfigAction::Show => {}
                _ => panic!("Expected Show action"),
            },
            _ => panic!("Expected Config command"),
        }
    }

    #[test]
    fn parse_config_init() {
        let cli = Cli::try_parse_from(["burpi", "config", "init", "-o", "custom.toml"]).unwrap();
        match cli.command.unwrap() {
            Commands::Config(args) => match args.action {
                config::ConfigAction::Init { output } => {
                    assert_eq!(output, PathBuf::from("custom.toml"));
                }
                _ => panic!("Expected Init action"),
            },
            _ => panic!("Expected Config command"),
        }
    }

    #[test]
    fn parse_report() {
        let cli = Cli::try_parse_from([
            "burpi",
            "report",
            "--input",
            "findings.json",
            "--format",
            "html",
            "--severity",
            "high",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Commands::Report(args) => {
                assert_eq!(args.input, PathBuf::from("findings.json"));
                assert_eq!(args.format, report::ReportFormat::Html);
                assert_eq!(args.severity, Some("high".into()));
            }
            _ => panic!("Expected Report command"),
        }
    }

    #[test]
    fn parse_no_subcommand_returns_none() {
        let cli = Cli::try_parse_from(["burpi"]).unwrap();
        assert!(cli.command.is_none());
    }

    #[test]
    fn parse_web_defaults() {
        let cli = Cli::try_parse_from(["burpi", "web"]).unwrap();
        match cli.command.unwrap() {
            Commands::Web(args) => {
                assert_eq!(args.host, "127.0.0.1");
                assert_eq!(args.port, 3000);
                assert!(args.project_dir.is_none());
            }
            _ => panic!("Expected Web command"),
        }
    }

    #[test]
    fn parse_web_custom() {
        let cli =
            Cli::try_parse_from(["burpi", "web", "--host", "0.0.0.0", "--port", "8080"]).unwrap();
        match cli.command.unwrap() {
            Commands::Web(args) => {
                assert_eq!(args.host, "0.0.0.0");
                assert_eq!(args.port, 8080);
            }
            _ => panic!("Expected Web command"),
        }
    }
}
