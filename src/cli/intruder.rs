use clap::Args;
use std::path::PathBuf;

/// Fuzzing automatizado con payloads (Intruder).
///
/// Permite enviar múltiples requests con payloads variados para descubrir
/// vulnerabilidades como XSS, SQLi, IDs inválidos, etc.
///
/// Usa el carácter § para marcar posiciones de payload en la URL, headers o body.
/// Ejemplo: "http://target.com/page?id=§" con wordlist de IDs.
#[derive(Args)]
pub struct IntruderArgs {
    /// Target URL con § marcando posiciones de payload.
    #[arg(short, long)]
    pub target: String,

    /// Método HTTP.
    #[arg(short, long, default_value = "GET")]
    pub method: String,

    /// Headers HTTP (formato: "Name: Value"). Soporta §.
    #[arg(short = 'H', long, action = clap::ArgAction::Append)]
    pub header: Vec<String>,

    /// Body del request. Soporta § para marcar posiciones.
    #[arg(short, long)]
    pub data: Option<String>,

    /// Ruta a archivo wordlist (un payload por línea).
    #[arg(short, long, conflicts_with = "payloads")]
    pub wordlist: Option<PathBuf>,

    /// Payloads inline separados por coma.
    #[arg(long, conflicts_with = "wordlist")]
    pub payloads: Option<String>,

    /// Modo de ataque.
    #[arg(long, value_enum, default_value = "sniper")]
    pub mode: AttackMode,

    /// Número máximo de requests concorrentes.
    #[arg(long, default_value_t = 10)]
    pub threads: usize,

    /// Delay entre requests en milisegundos.
    #[arg(long, default_value_t = 0)]
    pub delay: u64,

    /// Timeout por request individual en milisegundos.
    #[arg(long, default_value_t = 10_000)]
    pub timeout: u64,

    /// Guardar resultados a archivo JSON.
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Filtrar resultados por status code (e.g. "200,302").
    #[arg(long)]
    pub filter_status: Option<String>,

    /// Ordenar resultados por longitud de response.
    #[arg(long)]
    pub sort_by_length: bool,
}

#[derive(clap::ValueEnum, Clone, Debug, PartialEq, Eq)]
pub enum AttackMode {
    /// Un payload set, una posición a la vez.
    Sniper,
    /// Un payload set, inyectado en todas las posiciones.
    BatteringRam,
    /// Múltiples payload sets, iterados en paralelo (zip).
    Pitchfork,
    /// Múltiples payload sets, combinación cartesian (todos contra todos).
    ClusterBomb,
}
