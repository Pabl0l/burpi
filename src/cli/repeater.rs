use clap::Args;
use std::path::PathBuf;

/// Reenviar requests modificados manualmente (Repeater).
///
/// Permite construir un HTTP request completo desde la línea de comandos,
/// enviarlo al target, y ver la respuesta. Ideal para testing manual.
#[derive(Args)]
pub struct RepeaterArgs {
    /// Target URL completa (e.g. https://example.com/api/data).
    #[arg(short, long)]
    pub target: String,

    /// Método HTTP a usar.
    #[arg(short, long, default_value = "GET")]
    pub method: String,

    /// Headers HTTP (formato: "Name: Value"). Se puede repetir.
    #[arg(short = 'H', long, action = clap::ArgAction::Append)]
    pub header: Vec<String>,

    /// Body del request (para POST/PUT/PATCH).
    #[arg(short, long)]
    pub data: Option<String>,

    /// Archivo con request raw en formato HTTP.
    #[arg(long)]
    pub raw: Option<PathBuf>,

    /// Timeout por request en milisegundos.
    #[arg(long, default_value_t = 10_000)]
    pub timeout: u64,

    /// No seguir redirects automáticamente.
    #[arg(long)]
    pub no_follow: bool,

    /// Imprimir headers de response completos.
    #[arg(long)]
    pub verbose_headers: bool,
}
