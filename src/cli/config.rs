use clap::{Args, Subcommand};
use std::path::PathBuf;

/// Gestionar configuración de Burpi.
///
/// Permite inicializar, mostrar, y validar archivos de configuración.
#[derive(Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub action: ConfigAction,
}

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Mostrar la configuración actual (con valores por defecto).
    Show,

    /// Generar archivo de configuración por defecto.
    Init {
        /// Ruta del archivo de salida.
        #[arg(short, long, default_value = "burpi.toml")]
        output: PathBuf,
    },

    /// Validar un archivo de configuración.
    Validate {
        /// Archivo TOML a validar.
        #[arg(short, long)]
        file: PathBuf,
    },
}
