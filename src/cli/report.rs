use clap::Args;
use std::path::PathBuf;

/// Generar reportes de findings.
///
/// Toma un archivo JSON con findings y genera reportes en múltiples formatos
/// (HTML, Markdown, JSON, texto plano) con filtrado por severidad.
#[derive(Args)]
pub struct ReportArgs {
    /// Archivo de input con findings en formato JSON.
    #[arg(short, long)]
    pub input: PathBuf,

    /// Formato de output del reporte.
    #[arg(short, long, value_enum, default_value = "text")]
    pub format: ReportFormat,

    /// Archivo de output. Si no se especifica, imprime a stdout.
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// Filtrar findings por severidad (critical, high, medium, low, info).
    #[arg(long)]
    pub severity: Option<String>,

    /// Incluir evidencia detallada en el reporte.
    #[arg(long)]
    pub include_evidence: bool,

    /// Incluir recomendaciones de remediation.
    #[arg(long)]
    pub include_remediation: bool,
}

#[derive(clap::ValueEnum, Clone, Debug, PartialEq, Eq)]
pub enum ReportFormat {
    /// Texto plano con colores (para terminal).
    Text,
    /// JSON estructurado.
    Json,
    /// Reporte HTML con styling.
    Html,
    /// Markdown legible.
    Markdown,
}
