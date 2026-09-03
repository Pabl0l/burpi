use clap::Args;

/// Arguments for the `burpi web` command.
#[derive(Args)]
pub struct WebArgs {
    /// Host address to bind the web server to.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,

    /// Port for the web server.
    #[arg(short, long, default_value = "3000")]
    pub port: u16,

    /// Path to the project storage directory.
    #[arg(long)]
    pub project_dir: Option<String>,

    /// Path to the reports directory (where scan JSON reports are saved).
    #[arg(long)]
    pub reports_dir: Option<String>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn parse_web_defaults() {
        use crate::cli::Cli;
        use clap::Parser;
        let cli = Cli::try_parse_from(["burpi", "web"]).unwrap();
        match cli.command {
            Some(crate::cli::Commands::Web(args)) => {
                assert_eq!(args.host, "127.0.0.1");
                assert_eq!(args.port, 3000);
                assert!(args.project_dir.is_none());
                assert!(args.reports_dir.is_none());
            }
            _ => panic!("Expected Web command"),
        }
    }

    #[test]
    fn parse_web_custom() {
        use crate::cli::Cli;
        use clap::Parser;
        let cli =
            Cli::try_parse_from(["burpi", "web", "--host", "0.0.0.0", "--port", "8080"]).unwrap();
        match cli.command {
            Some(crate::cli::Commands::Web(args)) => {
                assert_eq!(args.host, "0.0.0.0");
                assert_eq!(args.port, 8080);
            }
            _ => panic!("Expected Web command"),
        }
    }
}
