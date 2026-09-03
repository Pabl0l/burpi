use clap::Parser;
use tracing_subscriber::{fmt, EnvFilter};

use burpi_lib::cli::{Cli, Commands};
use burpi_lib::commands;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    // Setup logging basado en verbosidad
    let log_level = if cli.quiet {
        "error"
    } else {
        match cli.verbose {
            0 => "warn",
            1 => "info",
            2 => "debug",
            _ => "trace",
        }
    };

    let _ = fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level)),
        )
        .try_init();

    // Si no hay subcomando, lanzar modo interactivo
    let command = match cli.command {
        Some(cmd) => {
            // Banner solo para modo directo (no interactivo)
            if !cli.quiet && cli.verbose == 0 {
                print_banner();
            }
            cmd
        }
        None => {
            // El modo interactivo tiene su propio banner
            burpi_lib::cli::interactive::run_interactive()
        }
    };

    // Dispatch del comando
    let result = match command {
        Commands::Proxy(args) => commands::proxy::execute(args).await,
        Commands::Repeater(args) => commands::repeater::execute(args).await,
        Commands::Intruder(args) => commands::intruder::execute(args).await,
        Commands::Scan(args) => commands::scan::execute(args).await,
        Commands::Decoder(args) => commands::decoder::execute(args),
        Commands::Report(args) => commands::report::execute(args),
        Commands::Config(args) => commands::config::execute(args),
        Commands::Web(args) => commands::web::execute(args).await,
    };

    if let Err(e) = result {
        eprintln!("[!] Error: {e}");
        std::process::exit(1);
    }
}

fn print_banner() {
    println!(
        r#"
╭───────────────────────────────────────────────────╮
│                                                   │
│   ██████╗ ██╗   ██╗██████╗ ██████╗ ██╗            │
│   ██╔══██╗██║   ██║██╔══██╗██╔══██╗██║            │
│   ██████╔╝██║   ██║██████╔╝██████╔╝██║            │
│   ██╔══██╗██║   ██║██╔══██╗██╔═══╝ ██║            │
│   ██████╔╝╚██████╔╝██║  ██║██║     ██║            │
│   ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     ╚═╝            │
│                                                   │
╰──[ ADVANCED PENTEST TOOL ]──────[ BY PABL0L ]─────╯
    >_ Ready to hack.
"#
    );
}
