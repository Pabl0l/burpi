use clap::Args;

/// Iniciar proxy MITM para interceptar tráfico HTTP/HTTPS.
///
/// El proxy escucha en la dirección y puerto especificados, interceptando
/// tráfico entre el navegador y el servidor target. Genera certificados
/// TLS dinámicamente para cada hostname.
#[derive(Args)]
pub struct ProxyArgs {
    /// Dirección de escucha.
    #[arg(short, long, default_value = "127.0.0.1")]
    pub listen: String,

    /// Puerto de escucha.
    #[arg(short = 'p', long, default_value_t = 8080)]
    pub port: u16,

    /// No interceptar requests, solo loguear tráfico.
    #[arg(long)]
    pub no_intercept: bool,

    /// Guardar historial de tráfico a archivo JSON.
    #[arg(short, long)]
    pub save: Option<String>,

    /// Formato de output del proxy.
    #[arg(long, value_enum, default_value = "text")]
    pub format: ProxyFormat,

    /// Proxy upstream para cadena de proxies.
    #[arg(long)]
    pub upstream: Option<String>,
}

#[derive(clap::ValueEnum, Clone, Debug)]
pub enum ProxyFormat {
    /// Output legible en terminal con colores.
    Text,
    /// Output JSON estructurado.
    Json,
    /// Output mínimo (solo stats).
    Minimal,
}
