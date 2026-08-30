use crate::cli::config::{ConfigAction, ConfigArgs};
use crate::shared::config::BurpConfig;
use crate::shared::error::BurpResult;

pub fn execute(args: ConfigArgs) -> BurpResult<()> {
    match args.action {
        ConfigAction::Show => {
            let config = BurpConfig::default();
            let toml = toml::to_string_pretty(&config)?;
            println!("[*] Burpi Configuration (defaults):\n");
            println!("{toml}");
        }
        ConfigAction::Init { output } => {
            let config = BurpConfig::default();
            let toml = toml::to_string_pretty(&config)?;
            std::fs::write(&output, toml)?;
            println!("[+] Configuration file created: {}", output.display());
        }
        ConfigAction::Validate { file } => {
            match BurpConfig::load(Some(file.to_str().unwrap_or(""))) {
                Ok(config) => {
                    println!("[+] Configuration file is valid");
                    println!(
                        "[*] Listen: {}:{}",
                        config.proxy.listen_addr, config.proxy.listen_port
                    );
                    println!(
                        "[*] Scanner checks: {}",
                        config.scanner.enabled_checks.join(", ")
                    );
                }
                Err(e) => {
                    eprintln!("[!] Invalid configuration: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
    Ok(())
}
